#include "starnet/discovery_engine.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <random>
#include <sstream>

namespace starnet {

namespace {

constexpr const char* BEACON_MAGIC = "STARNET1";
constexpr const char* STARNET_MCAST_GROUP = "239.255.47.89";
constexpr const char* MDNS_MCAST_GROUP = "224.0.0.251";

std::string generate_node_id() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    uint64_t v = gen();
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string join_csv(const std::vector<std::string>& items) {
    std::ostringstream oss;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ",";
        for (char c : items[i]) {
            if (c != ',' && c != '\n' && c != '\r' && c != '=') oss << c;
        }
    }
    return oss.str();
}

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ',')) {
        if (!item.empty()) out.push_back(item);
    }
    return out;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

void write_be16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void write_be32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void encode_dns_name(std::vector<uint8_t>& out, const std::string& name) {
    size_t start = 0;
    while (start < name.size()) {
        auto dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        size_t len = dot - start;
        if (len > 0 && len <= 63) {
            out.push_back(static_cast<uint8_t>(len));
            out.insert(out.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                       name.begin() + static_cast<std::ptrdiff_t>(dot));
        }
        start = dot + 1;
    }
    out.push_back(0);
}

bool parse_dns_first_qname(const uint8_t* pkt, size_t len, std::string& out_qname) {
    if (len < 17) return false;
    uint16_t qdcount = static_cast<uint16_t>((static_cast<uint16_t>(pkt[4]) << 8) | pkt[5]);
    if (qdcount == 0) return false;
    // Ignore responses (QR bit set)
    if ((pkt[2] & 0x80u) != 0) return false;

    size_t pos = 12;
    out_qname.clear();
    while (pos < len) {
        uint8_t l = pkt[pos++];
        if (l == 0) return !out_qname.empty();
        if ((l & 0xC0u) != 0 || pos + l > len) return false;
        if (!out_qname.empty()) out_qname.push_back('.');
        out_qname.append(reinterpret_cast<const char*>(pkt + pos), l);
        pos += l;
    }
    return false;
}

} // namespace

DiscoveryEngine::~DiscoveryEngine() {
    stop();
}

void DiscoveryEngine::configure(const DiscoveryConfig& cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
    if (cfg_.node_id.empty()) {
        cfg_.node_id = generate_node_id();
    }
}

void DiscoveryEngine::update_advertisement(uint32_t ipv4, uint32_t capabilities,
                                           const std::vector<std::string>& shares,
                                           const std::vector<std::string>& devices,
                                           const std::string& mac) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_.advertise_ipv4 = ipv4;
    cfg_.capabilities = capabilities;
    cfg_.shares = shares;
    cfg_.devices = devices;
    if (!mac.empty()) cfg_.advertise_mac = mac;
}

void DiscoveryEngine::set_peer_callback(PeerCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    on_peer_ = std::move(cb);
}

std::string DiscoveryEngine::serialize_beacon(const PeerInfo& info) {
    std::ostringstream oss;
    oss << BEACON_MAGIC << "\n"
        << "id=" << info.node_id << "\n"
        << "name=" << info.node_name << "\n"
        << "domain=" << info.domain << "\n"
        << "ip=" << format_ipv4(info.ipv4) << "\n";
    if (!info.mac.empty()) {
        oss << "mac=" << info.mac << "\n";
    }
    oss << "caps=" << info.capabilities << "\n"
        << "fs_port=" << info.file_share_port << "\n"
        << "periph_port=" << info.peripheral_port << "\n"
        << "print_port=" << info.raw_print_port << "\n"
        << "shares=" << join_csv(info.shares) << "\n"
        << "devices=" << join_csv(info.devices) << "\n";
    return oss.str();
}

std::optional<PeerInfo> DiscoveryEngine::parse_beacon(const std::string& payload, uint32_t src_ip) {
    std::istringstream iss(payload);
    std::string header;
    if (!std::getline(iss, header)) return std::nullopt;
    if (!header.empty() && header.back() == '\r') header.pop_back();
    if (header != BEACON_MAGIC) return std::nullopt;

    PeerInfo info;
    info.ipv4 = src_ip;
    info.last_seen = std::chrono::steady_clock::now();

    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        try {
            if (k == "id") info.node_id = v;
            else if (k == "name") info.node_name = v;
            else if (k == "domain") info.domain = v;
            else if (k == "mac") info.mac = v;
            else if (k == "ip") {
                uint32_t advertised = 0;
                if (parse_ipv4(v, advertised) && advertised != 0 && info.ipv4 == 0) {
                    info.ipv4 = advertised;
                }
            } else if (k == "caps") info.capabilities = static_cast<uint32_t>(std::stoul(v));
            else if (k == "fs_port") info.file_share_port = static_cast<uint16_t>(std::stoul(v));
            else if (k == "periph_port") info.peripheral_port = static_cast<uint16_t>(std::stoul(v));
            else if (k == "print_port") info.raw_print_port = static_cast<uint16_t>(std::stoul(v));
            else if (k == "shares") info.shares = split_csv(v);
            else if (k == "devices") info.devices = split_csv(v);
        } catch (...) {
            // Ignore malformed individual field
        }
    }

    if (info.node_id.empty() || info.node_name.empty()) {
        return std::nullopt;
    }
    return info;
}

std::vector<uint8_t> DiscoveryEngine::build_mdns_a_response(const std::string& hostname_local, uint32_t ipv4_host) {
    std::vector<uint8_t> pkt;
    write_be16(pkt, 0);       // mDNS ID = 0
    write_be16(pkt, 0x8400u); // QR=1, AA=1
    write_be16(pkt, 0);       // QDCOUNT=0
    write_be16(pkt, 1);       // ANCOUNT=1
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    encode_dns_name(pkt, to_lower(hostname_local));
    write_be16(pkt, 1);       // TYPE A
    write_be16(pkt, 0x8001u); // CLASS IN + cache-flush bit
    write_be32(pkt, 120);     // TTL 120s
    write_be16(pkt, 4);       // RDLENGTH
    write_be32(pkt, ipv4_host);
    return pkt;
}

bool DiscoveryEngine::ingest_beacon(const std::string& payload, uint32_t src_ip) {
    auto parsed = parse_beacon(payload, src_ip);
    if (!parsed.has_value()) return false;

    PeerCallback cb;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (parsed->node_id == cfg_.node_id) {
            return false; // Ignore self-beacon
        }
        peers_[parsed->node_id] = *parsed;
        if (!parsed->mac.empty()) {
            known_macs_[to_lower(parsed->node_name)] = parsed->mac;
            known_macs_[to_lower(parsed->node_id)] = parsed->mac;
            known_macs_[to_lower(parsed->node_name + "." + parsed->domain)] = parsed->mac;
        }
        cb = on_peer_;
    }

    if (cb) {
        cb(*parsed);
    }
    return true;
}

bool DiscoveryEngine::start() {
    if (running_.load()) return true;

    beacon_sock_ = create_udp_socket(cfg_.discovery_port, 0, true, true);
    if (!beacon_sock_.valid()) {
        log_warn("Discovery", "Failed to bind UDP discovery port " + std::to_string(cfg_.discovery_port));
        return false;
    }
    set_socket_recv_timeout(beacon_sock_.get(), 250);
    join_multicast_group(beacon_sock_.get(), STARNET_MCAST_GROUP);
    bound_port_.store(get_bound_port(beacon_sock_.get()));

    running_.store(true);
    beacon_thread_ = std::thread(&DiscoveryEngine::beacon_loop, this);

    if (cfg_.enable_mdns && cfg_.mdns_port != 0) {
        mdns_sock_ = create_udp_socket(cfg_.mdns_port, 0, false, true);
        if (mdns_sock_.valid()) {
            set_socket_recv_timeout(mdns_sock_.get(), 250);
            join_multicast_group(mdns_sock_.get(), MDNS_MCAST_GROUP);
            mdns_thread_ = std::thread(&DiscoveryEngine::mdns_loop, this);
            log_info("Discovery", "mDNS zero-config responder active on UDP " +
                     std::to_string(get_bound_port(mdns_sock_.get())));
        } else {
            log_warn("Discovery", "mDNS port " + std::to_string(cfg_.mdns_port) +
                     " busy; StarNet UDP discovery beacon still active");
        }
    }

    log_info("Discovery", "Peer discovery active on UDP port " + std::to_string(bound_port_.load()));
    return true;
}

void DiscoveryEngine::stop() {
    running_.store(false);
    beacon_sock_.reset();
    mdns_sock_.reset();
    if (beacon_thread_.joinable()) beacon_thread_.join();
    if (mdns_thread_.joinable()) mdns_thread_.join();
    bound_port_.store(0);
}

void DiscoveryEngine::send_announce_once() {
    PeerInfo self;
    uint16_t port = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        self.node_id = cfg_.node_id;
        self.node_name = cfg_.node_name;
        self.domain = cfg_.domain;
        self.ipv4 = cfg_.advertise_ipv4;
        self.mac = cfg_.advertise_mac;
        self.capabilities = cfg_.capabilities;
        self.file_share_port = cfg_.file_share_port;
        self.peripheral_port = cfg_.peripheral_port;
        self.raw_print_port = cfg_.raw_print_port;
        self.shares = cfg_.shares;
        self.devices = cfg_.devices;
        port = bound_port_.load();
    }
    if (port == 0 || !beacon_sock_.valid()) return;

    std::string payload = serialize_beacon(self);

    // Send to LAN broadcast
    sockaddr_in bcast{};
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons(port);
    bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    sendto(beacon_sock_.get(), payload.data(), static_cast<int>(payload.size()), 0,
           reinterpret_cast<sockaddr*>(&bcast), sizeof(bcast));

    // Send to StarNet multicast group
    sockaddr_in mcast{};
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(port);
    uint32_t mcast_host = 0;
    if (parse_ipv4(STARNET_MCAST_GROUP, mcast_host)) {
        mcast.sin_addr.s_addr = htonl(mcast_host);
        sendto(beacon_sock_.get(), payload.data(), static_cast<int>(payload.size()), 0,
               reinterpret_cast<sockaddr*>(&mcast), sizeof(mcast));
    }
}

void DiscoveryEngine::prune_expired_locked() {
    auto now = std::chrono::steady_clock::now();
    auto timeout = std::chrono::milliseconds(cfg_.peer_timeout_ms);
    for (auto it = peers_.begin(); it != peers_.end(); ) {
        if (now - it->second.last_seen > timeout) {
            log_info("Discovery", "Peer timed out: " + it->second.node_name);
            it = peers_.erase(it);
        } else {
            ++it;
        }
    }
}

void DiscoveryEngine::beacon_loop() {
    auto last_announce = std::chrono::steady_clock::now() - std::chrono::seconds(60);
    char buf[2048];

    while (running_.load()) {
        auto now = std::chrono::steady_clock::now();
        uint32_t interval_ms = 2000;
        {
            std::lock_guard<std::mutex> lk(mu_);
            interval_ms = cfg_.announce_interval_ms;
            prune_expired_locked();
        }
        if (now - last_announce >= std::chrono::milliseconds(interval_ms)) {
            send_announce_once();
            last_announce = now;
        }

        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(beacon_sock_.get(), buf, sizeof(buf) - 1, 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(beacon_sock_.get(), buf, sizeof(buf) - 1, 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n > 0) {
            buf[n] = '\0';
            uint32_t src_ip = ntohl(src.sin_addr.s_addr);
            ingest_beacon(std::string(buf, static_cast<size_t>(n)), src_ip);
        }
    }
}

void DiscoveryEngine::mdns_loop() {
    uint8_t buf[1500];
    while (running_.load()) {
        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(mdns_sock_.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(mdns_sock_.get(), buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n <= 0) continue;

        std::string qname;
        if (!parse_dns_first_qname(buf, static_cast<size_t>(n), qname)) continue;
        std::string qlower = to_lower(qname);

        std::string expected;
        uint32_t ip = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            expected = to_lower(cfg_.node_name) + ".local";
            ip = cfg_.advertise_ipv4;
        }
        if (ip != 0 && qlower == expected) {
            auto resp = build_mdns_a_response(expected, ip);
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_port = htons(STARNET_MDNS_PORT);
            uint32_t mdns_host = 0;
            if (parse_ipv4(MDNS_MCAST_GROUP, mdns_host)) {
                dst.sin_addr.s_addr = htonl(mdns_host);
                sendto(mdns_sock_.get(), reinterpret_cast<const char*>(resp.data()),
                       static_cast<int>(resp.size()), 0,
                       reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            }
        }
    }
}

std::vector<PeerInfo> DiscoveryEngine::list_peers() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<PeerInfo> out;
    out.reserve(peers_.size());
    for (const auto& [id, p] : peers_) {
        out.push_back(p);
    }
    return out;
}

std::optional<PeerInfo> DiscoveryEngine::find_peer(const std::string& name_or_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string target = to_lower(name_or_id);
    for (const auto& [id, p] : peers_) {
        if (to_lower(id) == target || to_lower(p.node_name) == target ||
            to_lower(p.node_name + "." + p.domain) == target) {
            return p;
        }
    }
    return std::nullopt;
}

std::optional<std::string> DiscoveryEngine::lookup_known_mac(const std::string& name_or_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string target = to_lower(name_or_id);
    auto it = known_macs_.find(target);
    if (it != known_macs_.end()) return it->second;
    for (const auto& [id, p] : peers_) {
        if (!p.mac.empty() && (to_lower(id) == target || to_lower(p.node_name) == target)) {
            return p.mac;
        }
    }
    return std::nullopt;
}

} // namespace starnet
