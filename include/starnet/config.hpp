#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace starnet {

struct ShareFolderConfig {
    std::string name;
    std::string path;
    bool read_only = false;
};

struct Config {
    std::string node_name;
    std::string domain = "starnet";
    std::string log_file;
    std::string log_level = "info";

    // Automatic Internet Connection Sharing (ICS / NAT / DHCP / DNS)
    bool auto_ics = true;
    std::string wan_interface;          // Empty = auto-detect best internet gateway NIC
    std::vector<std::string> lan_interfaces; // Empty = auto-share to all non-WAN active NICs
    std::string lan_subnet = "192.168.137.0/24";
    std::string lan_gateway_ip = "192.168.137.1";
    std::string dhcp_pool_start = "192.168.137.50";
    std::string dhcp_pool_end = "192.168.137.240";
    uint32_t dhcp_lease_seconds = 3600;
    uint16_t dhcp_port = 67;

    // DNS forwarder + local LAN hostname resolution
    bool enable_dns = true;
    uint16_t dns_port = 53;
    std::vector<std::string> upstream_dns = {"1.1.1.1", "8.8.8.8"};

    // Zero-config peer discovery (mDNS + StarNet beacon)
    bool enable_discovery = true;
    uint16_t discovery_port = 47890;
    uint16_t mdns_port = 5353;
    uint32_t discovery_interval_ms = 2000;
    uint32_t peer_timeout_ms = 12000;

    // Automatic File & Peer Sharing
    bool enable_file_sharing = true;
    uint16_t file_share_port = 47891;
    std::vector<ShareFolderConfig> shares;

    // Automatic Peripheral & Hardware Sharing (Printers, Serial/COM, USB)
    bool enable_peripheral_sharing = true;
    uint16_t peripheral_port = 47892;
    uint16_t raw_print_port = 9100;
    bool auto_share_printers = true;
    bool auto_share_serial = true;
    bool auto_share_usb = true;

    // Control IPC endpoint
    std::string ipc_endpoint; // Default: \\.\pipe\StarNetControl (Win) or /tmp/starnetd.sock (POSIX)

    static Config load_default();
    static Config load_from_file(const std::string& path);
    bool save_to_file(const std::string& path) const;
};

} // namespace starnet
