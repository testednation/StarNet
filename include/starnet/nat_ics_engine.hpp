#pragma once

#include "starnet/config.hpp"
#include "starnet/dhcp_server.hpp"
#include "starnet/dns_forwarder.hpp"
#include "starnet/net_hal.hpp"

#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace starnet {

// User-space NAT 5-tuple session translation table (tracks outbound LAN -> WAN mappings)
struct NatFlowKey {
    uint8_t protocol = 0; // IPPROTO_TCP / IPPROTO_UDP / IPPROTO_ICMP
    uint32_t internal_ip = 0;
    uint16_t internal_port = 0;
    uint32_t remote_ip = 0;
    uint16_t remote_port = 0;

    bool operator==(const NatFlowKey& o) const {
        return protocol == o.protocol && internal_ip == o.internal_ip &&
               internal_port == o.internal_port && remote_ip == o.remote_ip &&
               remote_port == o.remote_port;
    }
};

struct NatFlowKeyHash {
    size_t operator()(const NatFlowKey& k) const {
        size_t h = std::hash<uint8_t>{}(k.protocol);
        h ^= std::hash<uint32_t>{}(k.internal_ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(k.internal_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint32_t>{}(k.remote_ip) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(k.remote_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h;
    }
};

struct NatMapping {
    NatFlowKey key;
    uint32_t external_ip = 0;
    uint16_t external_port = 0;
    uint64_t bytes_tx = 0;
    uint64_t bytes_rx = 0;
    std::chrono::steady_clock::time_point last_seen;
};

class NatSessionTable {
public:
    explicit NatSessionTable(uint16_t port_min = 40000, uint16_t port_max = 60000);

    NatMapping translate_outbound(const NatFlowKey& key, uint32_t external_ip);
    std::optional<NatMapping> lookup_inbound(uint8_t protocol, uint16_t external_port,
                                             uint32_t remote_ip, uint16_t remote_port);
    size_t purge_expired(std::chrono::seconds max_idle);
    size_t active_count() const;

private:
    uint16_t port_min_;
    uint16_t port_max_;
    uint16_t next_port_;
    mutable std::mutex mu_;
    std::unordered_map<NatFlowKey, NatMapping, NatFlowKeyHash> outbound_;
    std::unordered_map<uint32_t, NatFlowKey> inbound_index_; // (proto << 16) | external_port
};

struct IcsTopology {
    std::optional<NetworkInterface> wan;
    std::vector<NetworkInterface> backup_wans; // Multi-WAN ranked failover uplinks
    std::vector<NetworkInterface> lan_shared;
    std::vector<NetworkInterface> all_interfaces;
    uint32_t gateway_ip = 0;
    uint8_t prefix_len = 24;
    bool nat_active = false;
    bool dhcp_active = false;
    bool dns_active = false;
    bool failover_active = false;
};

class NatIcsEngine {
public:
    NatIcsEngine(INetHal& hal, DhcpServer& dhcp, DnsForwarder& dns);
    ~NatIcsEngine();

    bool start(const Config& cfg);
    void stop();

    // Re-evaluate interfaces (called on startup and on Windows adapter hot-plug notifications)
    IcsTopology reconcile();
    IcsTopology current_topology() const;

    // Pure topology planner (testable without live OS adapters)
    static IcsTopology plan_topology(const std::vector<NetworkInterface>& ifaces, const Config& cfg);

    NatSessionTable& nat_table() { return nat_table_; }

private:
    INetHal& hal_;
    DhcpServer& dhcp_;
    DnsForwarder& dns_;
    Config cfg_;
    NatSessionTable nat_table_;

    mutable std::mutex mu_;
    IcsTopology topology_{};
    bool running_ = false;
};

} // namespace starnet
