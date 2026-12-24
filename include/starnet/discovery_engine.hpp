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

    // Beacon wire codec (pure functions, unit-testable)
    static std::string serialize_beacon(const PeerInfo& info);
    static std::optional<PeerInfo> parse_beacon(const std::string& payload, uint32_t src_ip);

    // Inject a received beacon (also used internally by UDP listener)
    bool ingest_beacon(const std::string& payload, uint32_t src_ip);

    // Build an mDNS A-record response for <node_name>.local
    static std::vector<uint8_t> build_mdns_a_response(const std::string& hostname_local, uint32_t ipv4_host);

private:
    void beacon_loop();
    void mdns_loop();
    void send_announce_once();
    void prune_expired_locked();

    DiscoveryConfig cfg_{};
    PeerCallback on_peer_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, PeerInfo> peers_;
    std::unordered_map<std::string, std::string> known_macs_; // Survives peer sleep for WoL!

    UniqueSocket beacon_sock_;
    UniqueSocket mdns_sock_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread beacon_thread_;
    std::thread mdns_thread_;
};

} // namespace starnet
