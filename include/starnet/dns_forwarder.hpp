#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace starnet {

struct DnsCryptStamp {
    bool valid = false;
    uint8_t proto = 0; // 0x01 = DNSCrypt, 0x02 = DoH
    std::string addr;  // IP:port
    uint16_t port = 443;
    std::array<uint8_t, 32> resolver_pk{};
    std::array<uint8_t, 8> client_magic{};
    std::string provider_name;
    std::string doh_host;
    std::string doh_path;
};

struct DnsConfig {
    uint16_t listen_port = STARNET_DNS_PORT;
    uint32_t bind_ip = 0; // 0 = INADDR_ANY
    std::string local_domain = STARNET_DEFAULT_DOMAIN;
    std::vector<std::string> upstreams = {"1.1.1.1", "8.8.8.8"};
    uint32_t upstream_timeout_ms = 1500;
    bool enable_adblock = false;
    bool enable_encrypted_dns = false;
    std::string doh_url; // e.g. "https://1.1.1.1/dns-query"
    DnsCryptStamp dnscrypt{};
};

struct DnsQueryLogEntry {
    std::string domain;
    uint16_t qtype = 1;
    bool blocked = false;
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
    bool set_custom_record(const std::string& fqdn, const std::string& ip_str);
    void remove_local_record(const std::string& hostname);
    std::optional<uint32_t> resolve_local(const std::string& qname) const;
    std::optional<std::string> reverse_lookup(uint32_t ipv4_host) const;
    std::vector<std::pair<std::string, uint32_t>> list_local_records() const;
    std::vector<std::pair<std::string, std::string>> list_local_ipv6_records() const;
    size_t flush_cache();

    // Built-in DNS Ad/Tracker Blocker (denylist + allowlist) & live query log
    void set_adblock_enabled(bool enabled);
    bool adblock_enabled() const { return adblock_enabled_.load(); }
    void add_blocked_domain(const std::string& domain);
    void remove_blocked_domain(const std::string& domain);
    void add_allowed_domain(const std::string& domain);
    void remove_allowed_domain(const std::string& domain);
    std::vector<std::string> list_allowed_domains() const;
    size_t load_blocklist_file(const std::string& path);
    bool is_domain_blocked(const std::string& qname) const;
    size_t blocked_domain_count() const;
    uint64_t blocked_queries_count() const { return blocked_queries_.load(); }
    uint64_t total_queries_count() const { return total_queries_.load(); }
    std::vector<DnsQueryLogEntry> recent_queries() const;

    // Zero-dependency Encrypted DNS: DNSCrypt v2 (X25519 + XChaCha20-Poly1305) & DoH
    void set_encrypted_dns(bool enabled, const std::string& stamp_or_doh_url = "");
    bool encrypted_dns_enabled() const { return encrypted_dns_enabled_.load(); }
    std::string encrypted_dns_status() const;
    static DnsCryptStamp parse_sdns_stamp(const std::string& stamp);
    static std::vector<uint8_t> dnscrypt_seal_query(const std::array<uint8_t, 8>& client_magic,
                                                    const std::array<uint8_t, 32>& client_sk,
                                                    const std::array<uint8_t, 32>& resolver_pk,
                                                    const uint8_t client_nonce[12],
                                                    const uint8_t* dns_query, size_t query_len);
    static std::optional<std::vector<uint8_t>> dnscrypt_unseal_response(const std::array<uint8_t, 32>& client_sk,
                                                                        const std::array<uint8_t, 32>& resolver_pk,
                                                                        const uint8_t expected_client_nonce[12],
                                                                        const uint8_t* resp, size_t resp_len);

    // Pure wire-format query handler (usable directly in unit tests)
    std::optional<std::vector<uint8_t>> handle_query(const uint8_t* query, size_t len, bool allow_upstream = true);

    // Build standard RFC 1035 query packets (helpers for clients & tests)
    static std::vector<uint8_t> build_a_query(uint16_t txid, const std::string& qname);
    static std::vector<uint8_t> build_aaaa_query(uint16_t txid, const std::string& qname);
    static std::vector<uint8_t> build_ptr_query(uint16_t txid, uint32_t ipv4_host);

private:
    struct CacheEntry {
        std::vector<uint8_t> response_payload; // Full DNS response minus 2-byte txid
        std::chrono::steady_clock::time_point expires_at;
    };

    void serve_loop();
    void record_query_log(const std::string& domain, uint16_t qtype, bool blocked);
    std::optional<std::vector<uint8_t>> forward_to_upstream(const uint8_t* query, size_t len) const;
    std::optional<std::vector<uint8_t>> forward_dnscrypt(const uint8_t* query, size_t len) const;
    std::optional<std::vector<uint8_t>> forward_doh(const uint8_t* query, size_t len) const;
    static std::string normalize_name(std::string name);

    DnsConfig cfg_{};
    mutable std::mutex mu_;
    std::unordered_map<std::string, uint32_t> local_records_;
    std::unordered_map<uint32_t, std::string> reverse_records_;
    std::unordered_map<std::string, std::vector<uint8_t>> local_ipv6_records_;
    std::unordered_map<std::string, CacheEntry> cache_;
    std::unordered_set<std::string> blocked_domains_;
    std::unordered_set<std::string> allowed_domains_;
    std::vector<DnsQueryLogEntry> query_log_;

    std::atomic<bool> adblock_enabled_{false};
    std::atomic<bool> encrypted_dns_enabled_{false};
    std::atomic<uint64_t> blocked_queries_{0};
    std::atomic<uint64_t> total_queries_{0};
    std::atomic<uint64_t> encrypted_queries_{0};

    UniqueSocket sock_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread worker_;
};

} // namespace starnet
