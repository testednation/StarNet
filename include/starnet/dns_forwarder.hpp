#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace starnet {

struct DnsConfig {
    uint16_t listen_port = STARNET_DNS_PORT;
    uint32_t bind_ip = 0; // 0 = INADDR_ANY
    std::string local_domain = STARNET_DEFAULT_DOMAIN;
    std::vector<std::string> upstreams = {"1.1.1.1", "8.8.8.8"};
    uint32_t upstream_timeout_ms = 1500;
};

class DnsForwarder {
public:
    DnsForwarder() = default;
    ~DnsForwarder();

    void configure(const DnsConfig& cfg);
    bool start();
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }

    // Register/remove local LAN A-record (e.g., "desktop.starnet" or "desktop") and optional AAAA
    void set_local_record(const std::string& hostname, uint32_t ipv4_host);
    void set_local_ipv6_record(const std::string& hostname, const uint8_t ipv6_bytes[16]);
    void remove_local_record(const std::string& hostname);
    std::optional<uint32_t> resolve_local(const std::string& qname) const;
    std::optional<std::string> reverse_lookup(uint32_t ipv4_host) const;
    std::vector<std::pair<std::string, uint32_t>> list_local_records() const;
    size_t flush_cache();

    // Pure wire-format query handler (usable directly in unit tests)
    std::optional<std::vector<uint8_t>> handle_query(const uint8_t* query, size_t len, bool allow_upstream = true);

    // Build standard RFC 1035 query packets (helpers for clients & tests)
    static std::vector<uint8_t> build_a_query(uint16_t txid, const std::string& qname);
    static std::vector<uint8_t> build_ptr_query(uint16_t txid, uint32_t ipv4_host);

private:
    struct CacheEntry {
        std::vector<uint8_t> response_payload; // Full DNS response minus 2-byte txid
        std::chrono::steady_clock::time_point expires_at;
    };

    void serve_loop();
    std::optional<std::vector<uint8_t>> forward_to_upstream(const uint8_t* query, size_t len) const;
    static std::string normalize_name(std::string name);

    DnsConfig cfg_{};
    mutable std::mutex mu_;
    std::unordered_map<std::string, uint32_t> local_records_;
    std::unordered_map<uint32_t, std::string> reverse_records_;
    std::unordered_map<std::string, std::vector<uint8_t>> local_ipv6_records_;
    std::unordered_map<std::string, CacheEntry> cache_;

    UniqueSocket sock_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread worker_;
};

} // namespace starnet
