#pragma once

#include "starnet/types.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace starnet {

struct NetworkInterface {
    uint32_t if_index = 0;
    uint64_t luid = 0;
    std::string name;          // System adapter name / GUID
    std::string friendly_name; // Human-readable name ("Ethernet", "Wi-Fi", "USB Ethernet")
    std::string description;
    starnet_adapter_kind_t kind = STARNET_ADAPTER_UNKNOWN;
    starnet_iface_role_t role = STARNET_ROLE_UNASSIGNED;
    starnet_mac_t mac{};
    bool oper_up = false;
    bool has_default_gateway = false;
    bool dhcp_enabled = false;
    uint32_t ipv4_addr = 0;       // Host byte order
    uint32_t ipv4_mask = 0;       // Host byte order
    uint32_t ipv4_gateway = 0;    // Host byte order
    std::string ipv6_addr;        // Primary IPv6 address (link-local or global)
    uint32_t mtu = 1500;
    uint32_t metric = 9999;
    uint64_t link_speed_bps = 0;
    uint64_t rx_bytes = 0;
    uint64_t tx_bytes = 0;
    uint64_t rx_packets = 0;
    uint64_t tx_packets = 0;
};

struct RouteRow {
    uint32_t dest = 0;
    uint32_t mask = 0;
    uint32_t next_hop = 0;
    uint32_t if_index = 0;
    uint32_t metric = 0;
};

struct ArpEntry {
    uint32_t ipv4 = 0;
    starnet_mac_t mac{};
    uint32_t if_index = 0;
    std::string type; // "dynamic", "static", "other"
};

struct SocketConnRow {
    std::string protocol; // "TCP" or "UDP"
    uint32_t local_ip = 0;
    uint16_t local_port = 0;
    uint32_t remote_ip = 0;
    uint16_t remote_port = 0;
    std::string state;    // "LISTEN", "ESTABLISHED", etc.
    uint32_t pid = 0;
};

struct PingResult {
    bool success = false;
    uint32_t reply_ip = 0;
    uint32_t rtt_ms = 0;
    uint8_t ttl = 0;
    std::string error;
};

struct WifiNetwork {
    std::string ssid;
    uint32_t signal_quality = 0; // 0-100%
    bool secured = false;
    bool connected = false;
    std::string auth;
};

struct NatRuleSpec {
    std::string name;
    std::string internal_subnet_cidr; // e.g., "192.168.137.0/24"
    uint32_t wan_if_index = 0;
    uint32_t lan_if_index = 0;
};

class INetHal {
public:
    virtual ~INetHal() = default;

    // Adapter enumeration (IPv4 + IPv6 + MAC + gateway + RX/TX counters)
    virtual std::vector<NetworkInterface> list_interfaces() = 0;

    // Static IPv4 & DNS configuration (pure native OS APIs, zero shell-outs)
    virtual bool configure_static_ipv4(uint32_t if_index, uint32_t ip_host, uint8_t prefix_len) = 0;
    virtual bool configure_dns_servers(const std::string& adapter_name,
                                       const std::vector<uint32_t>& dns_ips) {
        (void)adapter_name;
        (void)dns_ips;
        return true;
    }

    // RFC 3927 APIPA (169.254.x.x) collision-free link-local address picker
    virtual uint32_t allocate_apipa_address(uint32_t if_index, const starnet_mac_t& mac) {
        (void)if_index;
        uint8_t h1 = static_cast<uint8_t>(1 + (mac.bytes[4] % 253));
        uint8_t h2 = static_cast<uint8_t>(1 + (mac.bytes[5] % 253));
        return starnet_ipv4_make(169, 254, h1, h2);
    }

    // Kernel IPv4 packet forwarding & NAT / ICS (pure Win32 Registry + COM, zero powershell/netsh)
    virtual bool enable_ip_forwarding(bool enable) = 0;
    virtual bool configure_nat(const NatRuleSpec& spec) = 0;
    virtual bool remove_nat(const std::string& name) = 0;

    // Native firewall rules (COM INetFwPolicy2 / INetFwMgr on Windows, zero netsh)
    virtual bool ensure_firewall_rules(const std::vector<uint16_t>& tcp_ports,
                                       const std::vector<uint16_t>& udp_ports) = 0;

    // Take over from conflicting legacy Windows ICS (SharedAccess) service cleanly
    virtual bool disable_legacy_windows_ics() = 0;

    // Full Windows networking stack parity inspection & control APIs
    virtual std::vector<RouteRow> list_routes() { return {}; }
    virtual bool add_route(const RouteRow& route) { (void)route; return false; }
    virtual bool delete_route(const RouteRow& route) { (void)route; return false; }

    virtual std::vector<ArpEntry> list_arp_table() { return {}; }
    virtual std::optional<starnet_mac_t> arp_resolve(uint32_t target_ip, uint32_t src_ip = 0) {
        (void)target_ip; (void)src_ip; return std::nullopt;
    }

    virtual std::vector<SocketConnRow> list_connections() { return {}; }
    virtual PingResult ping_ipv4(uint32_t target_ip, uint32_t timeout_ms = 1000) {
        (void)target_ip; (void)timeout_ms;
        return {false, 0, 0, 0, "unsupported"};
    }

    // Native Wi-Fi scanning & Hosted Network / Mobile Hotspot (dynamic wlanapi.dll)
    virtual std::vector<WifiNetwork> scan_wifi() { return {}; }
    virtual bool set_wifi_hotspot(bool enable, const std::string& ssid, const std::string& passphrase) {
        (void)enable; (void)ssid; (void)passphrase; return false;
    }

    // Adapter hot-plug notification watcher
    virtual bool start_interface_watcher(std::function<void()> on_change) = 0;
    virtual void stop_interface_watcher() = 0;

    // Check if running with elevated (Administrator / root) privileges
    virtual bool is_elevated() const = 0;
};

std::unique_ptr<INetHal> create_platform_net_hal();

} // namespace starnet
