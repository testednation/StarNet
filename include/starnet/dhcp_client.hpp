#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace starnet::wifi {

// Pure zero-dependency RFC 2131 DHCPv4 Client + Raw L2 Ethernet/IPv4/UDP framer.
// Acquires IPv4, Subnet Mask, Default Gateway, and DNS servers directly over L2
// (or UDP sockets) with ZERO reliance on Windows' Dhcp Client service.

struct DhcpClientLease {
    bool valid = false;
    uint8_t msg_type = 0;         // 2 = OFFER, 5 = ACK, 6 = NAK
    uint32_t xid = 0;
    uint32_t offered_ip = 0;      // Host byte order
    uint32_t subnet_mask = 0;     // Host byte order
    uint32_t gateway_ip = 0;      // Host byte order
    uint32_t server_id = 0;       // Host byte order
    uint32_t lease_seconds = 3600;
    std::vector<uint32_t> dns_servers; // Host byte order
};

class DhcpClientProtocol {
public:
    // Build raw BOOTP/DHCP payload (starting at op=1)
    static std::vector<uint8_t> build_discover(const uint8_t mac[6], uint32_t xid,
                                               const std::string& hostname = "StarNet");

    static std::vector<uint8_t> build_request(const uint8_t mac[6], uint32_t xid,
                                              uint32_t requested_ip, uint32_t server_id,
                                              const std::string& hostname = "StarNet");

    // Parse raw BOOTP/DHCP reply payload (OFFER / ACK / NAK)
    static std::optional<DhcpClientLease> parse_reply(const uint8_t* dhcp_pkt, size_t len,
                                                      uint32_t expected_xid);

    // Wrap a DHCP payload into a complete Layer-2 Ethernet + IPv4 + UDP (68 -> 67) broadcast frame
    static std::vector<uint8_t> wrap_l2_broadcast_frame(const uint8_t src_mac[6],
                                                        const std::vector<uint8_t>& dhcp_payload,
                                                        uint16_t ip_id = 1);

    // Unwrap an incoming Layer-2 Ethernet frame -> DHCP payload if it is IPv4/UDP dst port 68
    static bool unwrap_l2_dhcp_reply(const uint8_t* eth_frame, size_t len,
                                     const uint8_t our_mac[6],
                                     std::vector<uint8_t>& out_dhcp_payload);

    // Compute prefix length (0..32) from host-order IPv4 subnet mask
    static uint8_t mask_to_prefix_len(uint32_t mask_host);
};

} // namespace starnet::wifi
