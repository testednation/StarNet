#include "starnet/dhcp_client.hpp"

#include <algorithm>
#include <cstring>

namespace starnet::wifi {

namespace {

inline void put_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void put_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline uint16_t get_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t get_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint16_t ip_checksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
        sum += get_be16(data + i);
    }
    if (i < len) {
        sum += static_cast<uint32_t>(data[i]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

uint16_t udp_checksum(uint32_t src_ip_be, uint32_t dst_ip_be, const uint8_t* udp_seg, size_t udp_len) {
    uint32_t sum = 0;
    sum += (src_ip_be >> 16) & 0xFFFFu;
    sum += src_ip_be & 0xFFFFu;
    sum += (dst_ip_be >> 16) & 0xFFFFu;
    sum += dst_ip_be & 0xFFFFu;
    sum += 17u; // UDP protocol
    sum += static_cast<uint32_t>(udp_len);

    size_t i = 0;
    for (; i + 1 < udp_len; i += 2) {
        sum += get_be16(udp_seg + i);
    }
    if (i < udp_len) {
        sum += static_cast<uint32_t>(udp_seg[i]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    uint16_t res = static_cast<uint16_t>(~sum & 0xFFFFu);
    return res == 0 ? 0xFFFFu : res;
}

std::vector<uint8_t> build_common_dhcp(uint8_t msg_type, const uint8_t mac[6], uint32_t xid,
                                       uint32_t req_ip, uint32_t server_id,
                                       const std::string& hostname) {
    std::vector<uint8_t> pkt(236, 0);
    pkt[0] = 1;  // BOOTREQUEST
    pkt[1] = 1;  // Ethernet (10Mb)
    pkt[2] = 6;  // MAC len
    pkt[3] = 0;  // hops
    put_be32(pkt.data() + 4, xid);
    // Broadcast flag = 0x8000 so routers reply via L2 broadcast while NIC has 0.0.0.0
    put_be16(pkt.data() + 10, 0x8000u);
    std::memcpy(pkt.data() + 28, mac, 6);

    // DHCP Magic Cookie (99.130.83.99)
    pkt.push_back(0x63); pkt.push_back(0x82); pkt.push_back(0x53); pkt.push_back(0x63);

    // Option 53: DHCP Message Type
    pkt.push_back(53); pkt.push_back(1); pkt.push_back(msg_type);

    // Option 61: Client Identifier (0x01 + MAC)
    pkt.push_back(61); pkt.push_back(7); pkt.push_back(1);
    pkt.insert(pkt.end(), mac, mac + 6);

    if (req_ip != 0) {
        pkt.push_back(50); pkt.push_back(4);
        uint8_t b[4]; put_be32(b, req_ip);
        pkt.insert(pkt.end(), b, b + 4);
    }
    if (server_id != 0) {
        pkt.push_back(54); pkt.push_back(4);
        uint8_t b[4]; put_be32(b, server_id);
        pkt.insert(pkt.end(), b, b + 4);
    }

    // Option 12: Hostname
    if (!hostname.empty()) {
        size_t hlen = std::min<size_t>(hostname.size(), 63);
        pkt.push_back(12);
        pkt.push_back(static_cast<uint8_t>(hlen));
        pkt.insert(pkt.end(), hostname.begin(), hostname.begin() + static_cast<std::ptrdiff_t>(hlen));
    }

    // Option 55: Parameter Request List (Subnet, Router, DNS, Domain Name, Lease Time)
    pkt.push_back(55);
    pkt.push_back(5);
    pkt.push_back(1);  // Subnet Mask
    pkt.push_back(3);  // Router
    pkt.push_back(6);  // Domain Name Server
    pkt.push_back(15); // Domain Name
    pkt.push_back(51); // Lease Time

    // Option 255: End
    pkt.push_back(255);

    // Pad to 300 bytes minimum BOOTP/DHCP size for maximum router compatibility
    if (pkt.size() < 300) pkt.resize(300, 0);
    return pkt;
}

} // namespace

std::vector<uint8_t> DhcpClientProtocol::build_discover(const uint8_t mac[6], uint32_t xid,
                                                        const std::string& hostname) {
    return build_common_dhcp(1 /*DHCPDISCOVER*/, mac, xid, 0, 0, hostname);
}

std::vector<uint8_t> DhcpClientProtocol::build_request(const uint8_t mac[6], uint32_t xid,
                                                       uint32_t requested_ip, uint32_t server_id,
                                                       const std::string& hostname) {
    return build_common_dhcp(3 /*DHCPREQUEST*/, mac, xid, requested_ip, server_id, hostname);
}

std::optional<DhcpClientLease> DhcpClientProtocol::parse_reply(const uint8_t* dhcp_pkt, size_t len,
                                                               uint32_t expected_xid) {
    if (!dhcp_pkt || len < 240) return std::nullopt;
    if (dhcp_pkt[0] != 2 /*BOOTREPLY*/) return std::nullopt;
    uint32_t xid = get_be32(dhcp_pkt + 4);
    if (expected_xid != 0 && xid != expected_xid) return std::nullopt;
    if (dhcp_pkt[236] != 0x63 || dhcp_pkt[237] != 0x82 || dhcp_pkt[238] != 0x53 || dhcp_pkt[239] != 0x63) {
        return std::nullopt;
    }

    DhcpClientLease lease;
    lease.xid = xid;
    lease.offered_ip = get_be32(dhcp_pkt + 16); // yiaddr

    size_t i = 240;
    while (i < len) {
        uint8_t opt = dhcp_pkt[i++];
        if (opt == 0) continue;
        if (opt == 255) break;
        if (i >= len) break;
        uint8_t olen = dhcp_pkt[i++];
        if (i + olen > len) break;

        if (opt == 53 && olen == 1) {
            lease.msg_type = dhcp_pkt[i];
        } else if (opt == 1 && olen == 4) {
            lease.subnet_mask = get_be32(dhcp_pkt + i);
        } else if (opt == 3 && olen >= 4) {
            lease.gateway_ip = get_be32(dhcp_pkt + i);
        } else if (opt == 6 && olen >= 4) {
            for (size_t off = 0; off + 4 <= olen; off += 4) {
                lease.dns_servers.push_back(get_be32(dhcp_pkt + i + off));
            }
        } else if (opt == 51 && olen == 4) {
            lease.lease_seconds = get_be32(dhcp_pkt + i);
        } else if (opt == 54 && olen == 4) {
            lease.server_id = get_be32(dhcp_pkt + i);
        }
        i += olen;
    }

    if (lease.msg_type == 0) return std::nullopt;
    if (lease.subnet_mask == 0) lease.subnet_mask = 0xFFFFFF00u; // /24 fallback
    lease.valid = (lease.msg_type == 2 || lease.msg_type == 5) && lease.offered_ip != 0;
    return lease;
}

std::vector<uint8_t> DhcpClientProtocol::wrap_l2_broadcast_frame(const uint8_t src_mac[6],
                                                                 const std::vector<uint8_t>& dhcp_payload,
                                                                 uint16_t ip_id) {
    const size_t udp_len = 8 + dhcp_payload.size();
    const size_t ip_len = 20 + udp_len;
    std::vector<uint8_t> frame(14 + ip_len, 0);

    // Ethernet Header (Dst = FF:FF:FF:FF:FF:FF, Src = src_mac, EtherType = 0x0800)
    std::memset(frame.data(), 0xFF, 6);
    std::memcpy(frame.data() + 6, src_mac, 6);
    put_be16(frame.data() + 12, 0x0800u);

    // IPv4 Header (Src = 0.0.0.0, Dst = 255.255.255.255, Proto = 17 UDP, TTL = 64)
    uint8_t* ip = frame.data() + 14;
    ip[0] = 0x45u;
    ip[1] = 0x10u; // Low-delay TOS
    put_be16(ip + 2, static_cast<uint16_t>(ip_len));
    put_be16(ip + 4, ip_id);
    put_be16(ip + 6, 0x0000u);
    ip[8] = 64;
    ip[9] = 17; // UDP
    put_be32(ip + 12, 0x00000000u);
    put_be32(ip + 16, 0xFFFFFFFFu);
    put_be16(ip + 10, ip_checksum(ip, 20));

    // UDP Header (Src Port = 68, Dst Port = 67)
    uint8_t* udp = ip + 20;
    put_be16(udp + 0, 68);
    put_be16(udp + 2, 67);
    put_be16(udp + 4, static_cast<uint16_t>(udp_len));
    std::memcpy(udp + 8, dhcp_payload.data(), dhcp_payload.size());
    put_be16(udp + 6, udp_checksum(0x00000000u, 0xFFFFFFFFu, udp, udp_len));

    return frame;
}

bool DhcpClientProtocol::unwrap_l2_dhcp_reply(const uint8_t* eth_frame, size_t len,
                                              const uint8_t our_mac[6],
                                              std::vector<uint8_t>& out_dhcp_payload) {
    if (!eth_frame || len < 14 + 20 + 8 + 240) return false;
    // Accept frames destined to our MAC or broadcast
    static constexpr uint8_t kBcast[6]{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    if (our_mac && std::memcmp(eth_frame, our_mac, 6) != 0 && std::memcmp(eth_frame, kBcast, 6) != 0) {
        return false;
    }
    if (get_be16(eth_frame + 12) != 0x0800u) return false; // IPv4

    const uint8_t* ip = eth_frame + 14;
    if ((ip[0] >> 4) != 4) return false;
    size_t ihl = static_cast<size_t>(ip[0] & 0x0Fu) * 4u;
    if (ihl < 20 || 14 + ihl + 8 > len) return false;
    if (ip[9] != 17u) return false; // UDP

    const uint8_t* udp = ip + ihl;
    uint16_t src_port = get_be16(udp + 0);
    uint16_t dst_port = get_be16(udp + 2);
    uint16_t udp_len  = get_be16(udp + 4);
    if (src_port != 67u || dst_port != 68u) return false;
    if (udp_len < 8 + 240 || 14 + ihl + udp_len > len) return false;

    out_dhcp_payload.assign(udp + 8, udp + udp_len);
    return true;
}

uint8_t DhcpClientProtocol::mask_to_prefix_len(uint32_t mask_host) {
    uint8_t bits = 0;
    for (int i = 31; i >= 0; --i) {
        if ((mask_host & (1u << i)) != 0) ++bits;
        else break;
    }
    return bits;
}

} // namespace starnet::wifi
