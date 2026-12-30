#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace starnet {

struct PeerInfo {
    std::string node_id;
    std::string node_name;
    std::string domain = STARNET_DEFAULT_DOMAIN;
    uint32_t ipv4 = 0;
    std::string mac; // Advertised MAC for zero-config Wake-on-LAN
    uint32_t capabilities = STARNET_CAP_NONE;
    uint16_t file_share_port = STARNET_FILESHARE_PORT;
    uint16_t peripheral_port = STARNET_PERIPHERAL_PORT;
    uint16_t raw_print_port = STARNET_RAW_PRINT_PORT;
    std::vector<std::string> shares;
    std::vector<std::string> devices;
    std::chrono::steady_clock::time_point last_seen;
};

struct LanDevice {
    std::string id;               // Stable ID ("starnet:<id>", "ls:<fp>", "web:<cid>", "lan:<ip>")
    std::string name;             // Friendly name ("iPhone", "MacBook.local", "Galaxy-S24", etc.)
    uint32_t ipv4 = 0;            // Host-order IPv4
    std::string mac;              // "AA:BB:CC:DD:EE:FF" if known
    std::string vendor;           // OUI hardware vendor (Apple, Samsung, Google, Intel, etc.)
    std::string device_type;      // "StarNet", "LocalSend", "Phone/Browser", "Apple", "Windows", "Linux", "NAS", "Printer", "LAN Device"
    std::string protocol;         // "starnet", "localsend", "web-drop", "mdns", "arp"
    uint16_t port = 0;            // Service port (file_share_port for StarNet, 53317 for LocalSend)
    bool can_direct_push = false; // True for StarNet, LocalSend HTTP, and live Web-Drop browsers
    bool localsend_https = false; // True if LocalSend peer requested HTTPS
    std::chrono::steady_clock::time_point last_seen;
};

struct DiscoveryConfig {
    std::string node_id;
    std::string node_name;
    std::string domain = STARNET_DEFAULT_DOMAIN;
    uint32_t advertise_ipv4 = 0;
    std::string advertise_mac;
    uint32_t capabilities = STARNET_CAP_NONE;
    uint16_t discovery_port = STARNET_DISCOVERY_PORT;
    uint16_t mdns_port = STARNET_MDNS_PORT;
    uint16_t file_share_port = STARNET_FILESHARE_PORT;
    uint16_t peripheral_port = STARNET_PERIPHERAL_PORT;
    uint16_t raw_print_port = STARNET_RAW_PRINT_PORT;
    uint32_t announce_interval_ms = 2000;
    uint32_t peer_timeout_ms = 12000;
    bool enable_mdns = true;
    bool enable_localsend = true;
    uint16_t localsend_port = 53317;
    std::vector<std::string> shares;
    std::vector<std::string> devices;
};

class DiscoveryEngine {
public:
    using PeerCallback = std::function<void(const PeerInfo&)>;

    DiscoveryEngine() = default;
    ~DiscoveryEngine();

    void configure(const DiscoveryConfig& cfg);
    void update_advertisement(uint32_t ipv4, uint32_t capabilities,
                              const std::vector<std::string>& shares,
                              const std::vector<std::string>& devices,
                              const std::string& mac = "");
    void set_peer_callback(PeerCallback cb);

    bool start();
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }

    std::vector<PeerInfo> list_peers() const;
    std::optional<PeerInfo> find_peer(const std::string& name_or_id) const;
    std::optional<std::string> lookup_known_mac(const std::string& name_or_id) const;

    // Universal LAN Device Radar (merges StarNet peers + LocalSend v2 + Web-Drop browsers + mDNS + ARP)
    std::vector<LanDevice> list_all_lan_devices() const;
    std::optional<LanDevice> find_lan_device(const std::string& id_or_name_or_ip) const;
    void ingest_arp_entry(uint32_t ipv4, const std::string& mac, uint32_t local_ipv4 = 0);
    void ingest_mdns_device(uint32_t ipv4, const std::string& hostname, const std::string& service_hint = "");
    void register_web_client(const std::string& client_id, const std::string& name,
                             uint32_t ipv4, const std::string& device_type = "Phone/Browser");
    bool ingest_localsend_announcement(const std::string& json_payload, uint32_t src_ip);

    // Pure unit-testable helpers
    static std::string serialize_beacon(const PeerInfo& info);
    static std::optional<PeerInfo> parse_beacon(const std::string& payload, uint32_t src_ip);
    static std::string lookup_mac_vendor(const std::string& mac);
    static std::string classify_device_type(const std::string& name, const std::string& vendor,
                                            const std::string& service_hint = "");
    static std::string build_localsend_announcement(const std::string& alias, const std::string& fingerprint,
                                                    uint16_t http_port, bool announce = true);
    static std::optional<LanDevice> parse_localsend_announcement(const std::string& json_payload, uint32_t src_ip);
    static bool parse_mdns_response_device(const uint8_t* pkt, size_t len, uint32_t src_ip,
                                           std::string& out_name, std::string& out_service_hint,
                                           uint32_t& out_ipv4);

    // Inject a received beacon (also used internally by UDP listener)
    bool ingest_beacon(const std::string& payload, uint32_t src_ip);

    // Build an mDNS A-record response for <node_name>.local
    static std::vector<uint8_t> build_mdns_a_response(const std::string& hostname_local, uint32_t ipv4_host);

private:
    void beacon_loop();
    void mdns_loop();
    void localsend_loop();
    void send_announce_once();
    void send_localsend_announce_once();
    void prune_expired_locked();

    DiscoveryConfig cfg_{};
    PeerCallback on_peer_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, PeerInfo> peers_;
    std::unordered_map<std::string, LanDevice> localsend_devices_;
    std::unordered_map<std::string, LanDevice> web_clients_;
    std::unordered_map<uint32_t, LanDevice> passive_lan_devices_; // Keyed by host-order IPv4
    std::unordered_map<std::string, std::string> known_macs_; // Survives peer sleep for WoL!

    UniqueSocket beacon_sock_;
    UniqueSocket mdns_sock_;
    UniqueSocket localsend_sock_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread beacon_thread_;
    std::thread mdns_thread_;
    std::thread localsend_thread_;
};

} // namespace starnet
