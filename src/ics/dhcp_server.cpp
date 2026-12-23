#include "starnet/dhcp_server.hpp"
#include "starnet/log.hpp"

#include <cstring>

namespace starnet {

namespace {

constexpr uint8_t BOOTREQUEST = 1;
constexpr uint8_t BOOTREPLY = 2;

constexpr uint8_t DHCP_DISCOVER = 1;
constexpr uint8_t DHCP_OFFER    = 2;
constexpr uint8_t DHCP_REQUEST  = 3;
constexpr uint8_t DHCP_DECLINE  = 4;
constexpr uint8_t DHCP_ACK      = 5;
constexpr uint8_t DHCP_NAK      = 6;
constexpr uint8_t DHCP_RELEASE  = 7;
constexpr uint8_t DHCP_INFORM   = 8;

constexpr uint8_t OPT_SUBNET_MASK  = 1;
constexpr uint8_t OPT_ROUTER       = 3;
constexpr uint8_t OPT_DNS          = 6;
constexpr uint8_t OPT_HOSTNAME     = 12;
constexpr uint8_t OPT_DOMAIN       = 15;
constexpr uint8_t OPT_BROADCAST    = 28;
constexpr uint8_t OPT_REQ_IP       = 50;
constexpr uint8_t OPT_LEASE_TIME   = 51;
constexpr uint8_t OPT_MSG_TYPE     = 53;
constexpr uint8_t OPT_SERVER_ID    = 54;
constexpr uint8_t OPT_RENEWAL_T1   = 58;
constexpr uint8_t OPT_REBINDING_T2 = 59;
constexpr uint8_t OPT_END          = 255;

constexpr uint8_t DHCP_MAGIC[4] = {0x63, 0x82, 0x53, 0x63};
constexpr size_t DHCP_FIXED_HEADER_LEN = 236;

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void push_opt_u8(std::vector<uint8_t>& out, uint8_t code, uint8_t val) {
    out.push_back(code);
    out.push_back(1);
    out.push_back(val);
}

void push_opt_be32(std::vector<uint8_t>& out, uint8_t code, uint32_t val) {
    out.push_back(code);
    out.push_back(4);
    uint8_t b[4];
    write_be32(b, val);
    out.insert(out.end(), b, b + 4);
}

void push_opt_str(std::vector<uint8_t>& out, uint8_t code, const std::string& s) {
    if (s.empty() || s.size() > 250) return;
    out.push_back(code);
    out.push_back(static_cast<uint8_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

} // namespace

DhcpServer::~DhcpServer() {
    stop();
}

void DhcpServer::configure(const DhcpConfig& cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
}

void DhcpServer::set_lease_callback(LeaseCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    on_lease_ = std::move(cb);
}

void DhcpServer::add_static_reservation(const std::string& mac_str, uint32_t ipv4, const std::string& hostname) {
    std::lock_guard<std::mutex> lk(mu_);
    static_reservations_[mac_str] = ipv4;
    DhcpLease lease;
    lease.mac_str = mac_str;
    lease.ipv4 = ipv4;
    lease.hostname = hostname;
    lease.committed = true;
    lease.expires_at = std::chrono::steady_clock::now() + std::chrono::hours(24 * 365);
    leases_[mac_str] = lease;
}

bool DhcpServer::start() {
    if (running_.load()) return true;

    sock_ = create_udp_socket(cfg_.listen_port, 0, true, true);
    if (!sock_.valid()) {
        log_warn("DHCP", "Unable to bind UDP port " + std::to_string(cfg_.listen_port) +
                 " (requires Administrator/root or port free)");
        return false;
    }
    set_socket_recv_timeout(sock_.get(), 250);
    bound_port_.store(get_bound_port(sock_.get()));
    running_.store(true);
    worker_ = std::thread(&DhcpServer::serve_loop, this);
    log_info("DHCP", "DHCPv4 server listening on UDP port " + std::to_string(bound_port_.load()) +
             " (pool " + format_ipv4(cfg_.pool_start) + " - " + format_ipv4(cfg_.pool_end) + ")");
    return true;
}

void DhcpServer::stop() {
    running_.store(false);
    sock_.reset();
    if (worker_.joinable()) {
        worker_.join();
    }
    bound_port_.store(0);
}

void DhcpServer::serve_loop() {
    uint8_t buf[1500];
    while (running_.load()) {
        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(sock_.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(sock_.get(), buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n <= 0) continue;

        auto reply = handle_packet(buf, static_cast<size_t>(n));
        if (!reply.has_value()) continue;

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = (cfg_.listen_port == STARNET_DHCP_SERVER_PORT)
                           ? htons(STARNET_DHCP_CLIENT_PORT)
                           : src.sin_port;
        uint16_t flags = (static_cast<uint16_t>(buf[10]) << 8) | buf[11];
        if ((flags & 0x8000u) != 0 || src.sin_addr.s_addr == 0) {
            dst.sin_addr.s_addr = htonl(INADDR_BROADCAST);
        } else {
            dst.sin_addr = src.sin_addr;
        }

        sendto(sock_.get(), reinterpret_cast<const char*>(reply->data()),
               static_cast<int>(reply->size()), 0,
               reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
    }
}

uint32_t DhcpServer::allocate_ip_locked(const std::string& mac_str, uint32_t requested_ip) {
    auto now = std::chrono::steady_clock::now();

    // Check static reservation first
    auto sit = static_reservations_.find(mac_str);
    if (sit != static_reservations_.end()) {
        return sit->second;
    }

    // Reuse existing lease for this MAC
    auto lit = leases_.find(mac_str);
    if (lit != leases_.end() && lit->second.ipv4 >= cfg_.pool_start && lit->second.ipv4 <= cfg_.pool_end) {
        return lit->second.ipv4;
    }

    auto ip_in_use_by_other = [&](uint32_t candidate) -> bool {
        if (candidate == cfg_.server_ip || candidate == cfg_.gateway_ip) return true;
        for (const auto& [m, lease] : leases_) {
            if (m != mac_str && lease.ipv4 == candidate && lease.expires_at > now) {
                return true;
            }
        }
        return false;
    };

    // Honor client requested IP if in range and free
    if (requested_ip >= cfg_.pool_start && requested_ip <= cfg_.pool_end && !ip_in_use_by_other(requested_ip)) {
        return requested_ip;
    }

    // Scan pool sequentially
    for (uint32_t ip = cfg_.pool_start; ip <= cfg_.pool_end; ++ip) {
        if (!ip_in_use_by_other(ip)) {
            return ip;
        }
    }
    return 0;
}

std::vector<uint8_t> DhcpServer::build_reply_packet(const uint8_t* req, size_t /*req_len*/,
                                                    uint8_t msg_type, uint32_t yiaddr) const {
    std::vector<uint8_t> pkt(DHCP_FIXED_HEADER_LEN, 0);
    pkt[0] = BOOTREPLY;
    pkt[1] = req[1]; // htype
    pkt[2] = req[2]; // hlen
    pkt[3] = 0;      // hops
    std::memcpy(&pkt[4], &req[4], 4);   // xid
    std::memcpy(&pkt[10], &req[10], 2); // flags
    write_be32(&pkt[16], yiaddr);       // yiaddr
    write_be32(&pkt[20], cfg_.server_ip); // siaddr
    std::memcpy(&pkt[24], &req[24], 4); // giaddr
    std::memcpy(&pkt[28], &req[28], 16);// chaddr

    // Magic cookie
    pkt.insert(pkt.end(), DHCP_MAGIC, DHCP_MAGIC + 4);

    push_opt_u8(pkt, OPT_MSG_TYPE, msg_type);
    push_opt_be32(pkt, OPT_SERVER_ID, cfg_.server_ip);

    if (msg_type != DHCP_NAK) {
        push_opt_be32(pkt, OPT_SUBNET_MASK, cfg_.subnet_mask);
        push_opt_be32(pkt, OPT_ROUTER, cfg_.gateway_ip);
        push_opt_be32(pkt, OPT_DNS, cfg_.dns_ip);
        uint32_t bcast = (cfg_.server_ip & cfg_.subnet_mask) | (~cfg_.subnet_mask);
        push_opt_be32(pkt, OPT_BROADCAST, bcast);
        push_opt_str(pkt, OPT_DOMAIN, cfg_.domain);
        if (msg_type != DHCP_INFORM) {
            push_opt_be32(pkt, OPT_LEASE_TIME, cfg_.lease_seconds);
            push_opt_be32(pkt, OPT_RENEWAL_T1, cfg_.lease_seconds / 2);
            push_opt_be32(pkt, OPT_REBINDING_T2, (cfg_.lease_seconds * 7) / 8);
        }
    }
    pkt.push_back(OPT_END);

    // Pad to BOOTP minimum 300 bytes for compatibility with strict NIC/PXE/Windows clients
    if (pkt.size() < 300) {
        pkt.resize(300, 0);
    }
    return pkt;
}

std::optional<std::vector<uint8_t>> DhcpServer::handle_packet(const uint8_t* data, size_t len) {
    if (!data || len < DHCP_FIXED_HEADER_LEN + 4) return std::nullopt;
    if (data[0] != BOOTREQUEST) return std::nullopt;
    if (std::memcmp(data + DHCP_FIXED_HEADER_LEN, DHCP_MAGIC, 4) != 0) return std::nullopt;

    starnet_mac_t mac{};
    std::memcpy(mac.bytes, data + 28, 6);
    std::string mac_str = format_mac(mac);

    uint8_t msg_type = 0;
    uint32_t requested_ip = read_be32(data + 12); // ciaddr
    uint32_t server_id = 0;
    std::string hostname;

    size_t pos = DHCP_FIXED_HEADER_LEN + 4;
    while (pos < len) {
        uint8_t opt = data[pos++];
        if (opt == 0) continue; // pad
        if (opt == OPT_END) break;
        if (pos >= len) break;
        uint8_t olen = data[pos++];
        if (pos + olen > len) break;

        if (opt == OPT_MSG_TYPE && olen == 1) {
            msg_type = data[pos];
        } else if (opt == OPT_REQ_IP && olen == 4) {
            requested_ip = read_be32(data + pos);
        } else if (opt == OPT_SERVER_ID && olen == 4) {
            server_id = read_be32(data + pos);
        } else if (opt == OPT_HOSTNAME && olen > 0) {
            hostname.assign(reinterpret_cast<const char*>(data + pos), olen);
        }
        pos += olen;
    }

    LeaseCallback cb_copy;
    DhcpLease notified_lease;
    bool should_notify = false;
    std::optional<std::vector<uint8_t>> response;

    {
        std::lock_guard<std::mutex> lk(mu_);
        auto now = std::chrono::steady_clock::now();

        if (msg_type == DHCP_DISCOVER) {
            uint32_t offered = allocate_ip_locked(mac_str, requested_ip);
            if (offered == 0) {
                log_warn("DHCP", "Address pool exhausted for " + mac_str);
                return std::nullopt;
            }
            auto& lease = leases_[mac_str];
            lease.mac_str = mac_str;
            lease.ipv4 = offered;
            if (!hostname.empty()) lease.hostname = hostname;
            lease.expires_at = now + std::chrono::seconds(60); // short hold until REQUEST
            response = build_reply_packet(data, len, DHCP_OFFER, offered);
            log_info("DHCP", "OFFER " + format_ipv4(offered) + " to " + mac_str);
        } else if (msg_type == DHCP_REQUEST) {
            if (server_id != 0 && server_id != cfg_.server_ip) {
                return std::nullopt; // Request intended for another server
            }
            uint32_t assigned = allocate_ip_locked(mac_str, requested_ip);
            if (assigned == 0 || (requested_ip != 0 && requested_ip != assigned)) {
                response = build_reply_packet(data, len, DHCP_NAK, 0);
                log_warn("DHCP", "NAK " + format_ipv4(requested_ip) + " for " + mac_str);
            } else {
                auto& lease = leases_[mac_str];
                lease.mac_str = mac_str;
                lease.ipv4 = assigned;
                if (!hostname.empty()) lease.hostname = hostname;
                lease.committed = true;
                lease.expires_at = now + std::chrono::seconds(cfg_.lease_seconds);
                response = build_reply_packet(data, len, DHCP_ACK, assigned);
                cb_copy = on_lease_;
                notified_lease = lease;
                should_notify = true;
                log_info("DHCP", "ACK " + format_ipv4(assigned) + " to " + mac_str +
                         (lease.hostname.empty() ? "" : (" (" + lease.hostname + ")")));
            }
        } else if (msg_type == DHCP_RELEASE) {
            leases_.erase(mac_str);
            log_info("DHCP", "RELEASE from " + mac_str);
        } else if (msg_type == DHCP_INFORM) {
            response = build_reply_packet(data, len, DHCP_ACK, read_be32(data + 12));
        }
    }

    if (should_notify && cb_copy) {
        cb_copy(notified_lease);
    }
    return response;
}

std::vector<DhcpLease> DhcpServer::list_leases() const {
    std::lock_guard<std::mutex> lk(mu_);
    auto now = std::chrono::steady_clock::now();
    std::vector<DhcpLease> out;
    for (const auto& [m, lease] : leases_) {
        if (lease.committed && lease.expires_at > now) {
            out.push_back(lease);
        }
    }
    return out;
}

} // namespace starnet
