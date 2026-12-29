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

    // Automatic File & Peer Sharing (HTTP/WebDAV + native SMB2)
    bool enable_file_sharing = true;
    uint16_t file_share_port = 47891;
    bool enable_smb2 = true;
    uint16_t smb2_port = 4450;
    std::vector<ShareFolderConfig> shares;

    // Built-in Gateway Proxy (HTTP CONNECT / SOCKS5) & Windows LAN protocols (NBNS/LLMNR/WSD/SSDP)
    std::string workgroup = "WORKGROUP";
    bool enable_gateway_proxy = true;
    uint16_t gateway_proxy_port = 47893;
    bool enable_win_protocols = true;
    uint16_t nbns_port = 137;
    uint16_t llmnr_port = 5355;
    uint16_t wsd_port = 3702;
    uint16_t ssdp_port = 1900;

    // Automatic Peripheral & Hardware Sharing (Printers, Serial/COM, USB)
    bool enable_peripheral_sharing = true;
    uint16_t peripheral_port = 47892;
    uint16_t raw_print_port = 9100;
    bool auto_share_printers = true;
    bool auto_share_serial = true;
    bool auto_share_usb = true;

    // Security & Reliability (v1.4.0+)
    std::string pairing_pin;       // Optional LAN sharing PIN (empty = open LAN)
    bool wifi_auto_rescue = true;  // Auto-revive Win11 disappeared/errored Wi-Fi on sleep wake
    bool auto_wan_failover = false;// Auto-adjust route metrics if primary WAN stalls
    std::string last_wifi_ssid;    // Remembered SSID for post-rescue auto-reconnect

    // Flyout UX, Hotspot & Custom DNS (v1.8.0)
    std::string flyout_hotkey = "Ctrl+Alt+W";
    std::string theme_mode = "auto"; // "auto" (follow Windows AppsUseLightTheme), "dark", "light"
    bool compact_flyout = false;
    std::string hotspot_ssid = "StarNet-Hotspot";
    std::string hotspot_pass = "StarNetShare2026";
    std::vector<std::pair<std::string, std::string>> custom_dns_records; // {fqdn, ipv4_or_ipv6}

    // Control IPC endpoint
    std::string ipc_endpoint; // Default: \\.\pipe\StarNetControl (Win) or /tmp/starnetd.sock (POSIX)

    static Config load_default();
    static Config load_from_file(const std::string& path);
    bool save_to_file(const std::string& path) const;
};

// Pure-C++ semantic version comparator (<0 if a<b, 0 if equal, >0 if a>b) & SHA256SUMS verifier
int compare_semver(const std::string& a, const std::string& b);
bool verify_sha256_sums_entry(const std::string& sha256sums_text,
                              const std::string& filename,
                              const uint8_t* data, size_t len);

} // namespace starnet
