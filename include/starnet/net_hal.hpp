#pragma once

#include "starnet/types.h"

#include <atomic>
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
    std::string process_name;
};

struct PingResult {
    bool success = false;
    uint32_t reply_ip = 0;
    uint32_t rtt_ms = 0;
    uint8_t ttl = 0;
    std::string error;
};

struct TracerouteHop {
    int ttl = 0;
    bool reached = false;
    uint32_t ip = 0;
    uint32_t rtt_ms = 0;
};

struct WifiNetwork {
    std::string ssid;
    uint32_t signal_quality = 0; // 0-100%
    bool secured = false;
    bool connected = false;
    bool has_profile = false;
    std::string profile_name;
    std::string auth;            // "OPEN", "WPA2-PSK", "WPA3-SAE", etc.
    std::string cipher;          // "NONE", "AES", "TKIP", "GCMP"
    std::string band;            // "2.4GHz", "5GHz", "6GHz", ""
    uint32_t channel = 0;
    std::string bssid;
    bool connectable = true;
    std::string wifi_gen;        // "Wi-Fi 4", "Wi-Fi 5", "Wi-Fi 6", "Wi-Fi 6E", "Wi-Fi 7"
    uint16_t channel_width_mhz = 20;
    int32_t rssi_dbm = 0;        // Raw dBm if known (e.g. -55), 0 if unavailable
    bool auto_connect = true;
    bool metered = false;
    bool randomize_mac = false;
};

struct WifiProfileInfo {
    std::string name;
    std::string ssid;
    std::string auth;
    std::string key; // Only populated when include_keys=true & privileged
    bool auto_connect = true;
    bool randomize_mac = false;
    bool metered = false;
    std::string custom_dns;
};

struct WifiConnectResult {
    bool ok = false;
    uint32_t error_code = 0;
    std::string message;
};

enum class WifiEngineMode : int {
    Auto = 0,         // Bulletproof: Direct NDIS 802.11 + WlanAPI merge/auto-fallback
    DirectOnly = 1,   // Pure StarNet Direct NDIS 802.11 + 802.11i Supplicant + StarNet DHCP (Zero MS Services)
    WlanApiFirst = 2  // Try WlanAPI first, auto-fallback to Direct NDIS 802.11
};

inline std::string wifi_engine_mode_name(WifiEngineMode m) {
    switch (m) {
        case WifiEngineMode::DirectOnly:   return "direct";
        case WifiEngineMode::WlanApiFirst: return "wlanapi";
        default:                           return "auto";
    }
}

struct WifiAdapterDiag {
    std::string description;
    std::string device_instance_id;
    std::string if_guid;
    bool present_in_wlanapi = false;
    bool ndis_direct_available = false; // True when StarNet can drive NIC directly via \\.\Ndisuio (Zero WlanSvc)
    uint32_t pnp_problem_code = 0; // 0=OK, 10=FailedStart, 22=Disabled, 43=Stopped, 45=Disconnected
    bool radio_hw_on = true;
    bool radio_sw_on = true;
    bool wlansvc_running = false;
    bool pnp_power_hardened = false;
    bool location_access_denied = false; // Win11 24H2/25H2 Location privacy lockout
    std::string diagnosis;
};

struct WifiRescueReport {
    bool ok = false;
    bool wlansvc_restarted = false;
    bool radio_enabled = false;
    bool pnp_reset_performed = false;
    bool reenumerated = false;
    int adapters_found = 0;
    std::string summary;
    std::vector<std::string> steps;
};

struct WifiEnterpriseSpec {
    std::string ssid;
    std::string username;
    std::string password;
    std::string eap_method = "PEAP";   // "PEAP" (EAP-PEAP/MSCHAPv2) or "TTLS" (EAP-TTLS/PAP)
    std::string ca_thumbprint;         // Optional SHA-1/SHA-256 CA thumbprint hex
    std::string auth = "WPA2";         // "WPA2" or "WPA3"
    bool hidden = false;
};

struct WifiHardwareProbeRow {
    std::string layer;
    bool passed = false;
    std::string detail;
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

    // Adapter enumeration (IPv4 + IPv6 + MAC + gateway + 64-bit RX/TX counters)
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
    virtual PingResult ping_ipv4_ttl(uint32_t target_ip, uint8_t ttl, uint32_t timeout_ms = 1000) {
        (void)ttl;
        return ping_ipv4(target_ip, timeout_ms);
    }
    virtual std::vector<TracerouteHop> traceroute_ipv4(uint32_t target_ip, int max_hops = 20, uint32_t timeout_ms = 1000) {
        (void)target_ip; (void)max_hops; (void)timeout_ms;
        return {};
    }

    // Native Wi-Fi scanning, connecting, profile management, Win11 Rescue & Hardening
    virtual bool trigger_wifi_scan() { return false; }
    virtual std::vector<WifiNetwork> scan_wifi() { return {}; }
    virtual WifiConnectResult connect_wifi(const std::string& ssid,
                                           const std::string& passphrase,
                                           const std::string& auth_hint = "",
                                           bool hidden = false) {
        (void)ssid; (void)passphrase; (void)auth_hint; (void)hidden;
        return {false, 0, "Wi-Fi connect unsupported on this platform"};
    }
    virtual bool disconnect_wifi(const std::string& iface_guid = "") {
        (void)iface_guid;
        return false;
    }
    virtual std::vector<WifiProfileInfo> list_wifi_profiles(bool include_keys = false) {
        (void)include_keys;
        return {};
    }
    virtual bool forget_wifi_profile(const std::string& profile_name) {
        (void)profile_name;
        return false;
    }
    virtual std::vector<WifiAdapterDiag> diagnose_wifi() { return {}; }
    virtual WifiRescueReport rescue_wifi(bool deep_pnp_reset = true) {
        (void)deep_pnp_reset;
        return {false, false, false, false, false, 0, "Wi-Fi rescue unsupported on this platform", {}};
    }
    virtual bool harden_wifi_power_management(bool enable) {
        (void)enable;
        return false;
    }
    virtual void set_wifi_engine_mode(WifiEngineMode mode) { wifi_mode_.store(static_cast<int>(mode)); }
    virtual WifiEngineMode wifi_engine_mode() const { return static_cast<WifiEngineMode>(wifi_mode_.load()); }
    virtual bool is_direct_wifi_available() { return false; }
    virtual bool takeover_wifi_direct(bool stop_wlansvc) {
        (void)stop_wlansvc;
        return false;
    }
    virtual void set_wifi_auto_roam(bool enable) { auto_roam_.store(enable); }
    virtual bool is_wifi_auto_roam() const { return auto_roam_.load(); }
    virtual bool start_wifi_pcap(const std::string& path) { (void)path; return false; }
    virtual void stop_wifi_pcap() {}
    virtual bool is_wifi_pcap_active() const { return false; }
    virtual uint64_t wifi_pcap_packet_count() const { return 0; }
    virtual bool set_adapter_mac_override(const std::string& adapter_name, const std::string& mac_hex_or_empty) {
        (void)adapter_name; (void)mac_hex_or_empty; return false;
    }
    virtual bool update_wifi_profile_prefs(const std::string& ssid, bool auto_connect,
                                           bool randomize_mac, bool metered,
                                           const std::string& custom_dns) {
        (void)ssid; (void)auto_connect; (void)randomize_mac; (void)metered; (void)custom_dns;
        return false;
    }

    virtual WifiConnectResult connect_wifi_enterprise(const WifiEnterpriseSpec& spec) {
        (void)spec;
        return {false, 0, "802.1X Enterprise Wi-Fi unsupported on this platform"};
    }
    virtual std::vector<WifiHardwareProbeRow> test_wifi_hardware() {
        return {{"PlatformHAL", true, "Generic platform HAL active"}};
    }

    // Native Wi-Fi Mobile Hotspot (Win10/11 WinRT Tethering + Win7/8 Hosted Network fallback)
    virtual bool set_wifi_hotspot(bool enable, const std::string& ssid, const std::string& passphrase) {
        (void)enable; (void)ssid; (void)passphrase; return false;
    }

    // Per-adapter controls, DNS/ARP flush, DHCP renew, metric control, WoL, Captive Portal
    virtual bool set_adapter_enabled(const std::string& name_or_desc, bool enable) {
        (void)name_or_desc; (void)enable; return false;
    }
    virtual bool renew_dhcp(uint32_t if_index, bool release_first = false) {
        (void)if_index; (void)release_first; return false;
    }
    virtual bool set_interface_metric(uint32_t if_index, uint32_t metric) {
        (void)if_index; (void)metric; return false;
    }
    virtual bool flush_dns_cache() { return false; }
    virtual bool flush_arp_cache(uint32_t if_index = 0) { (void)if_index; return false; }
    virtual std::string network_nuclear_reset() { return "Network reset unsupported on this platform"; }
    virtual bool send_wake_on_lan(const starnet_mac_t& mac, uint32_t broadcast_ip = 0xFFFFFFFFu);
    virtual std::optional<std::string> check_captive_portal();

    // Adapter hot-plug notification watcher
    virtual bool start_interface_watcher(std::function<void()> on_change) = 0;
    virtual void stop_interface_watcher() = 0;

    // Check if running with elevated (Administrator / root) privileges
    virtual bool is_elevated() const = 0;

protected:
    std::atomic<int> wifi_mode_{0};
    std::atomic<bool> auto_roam_{false};
};

// Pure-C++ WLAN XML profile builders (exposed for unit testing & Win32 HAL)
std::string build_wlan_profile_xml(const std::string& ssid,
                                   const std::string& passphrase,
                                   const std::string& auth_hint = "",
                                   bool hidden = false);

std::string build_wlan_enterprise_profile_xml(const WifiEnterpriseSpec& spec);
std::string build_wlan_eap_user_credentials_xml(const WifiEnterpriseSpec& spec);

std::unique_ptr<INetHal> create_platform_net_hal();

} // namespace starnet
