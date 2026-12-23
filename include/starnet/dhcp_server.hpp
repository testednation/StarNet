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

struct DhcpConfig {
    uint32_t server_ip = starnet_ipv4_make(192, 168, 137, 1);
    uint32_t subnet_mask = starnet_ipv4_make(255, 255, 255, 0);
    uint32_t gateway_ip = starnet_ipv4_make(192, 168, 137, 1);
    uint32_t dns_ip = starnet_ipv4_make(192, 168, 137, 1);
    uint32_t pool_start = starnet_ipv4_make(192, 168, 137, 50);
    uint32_t pool_end = starnet_ipv4_make(192, 168, 137, 240);
    uint32_t lease_seconds = 3600;
    uint16_t listen_port = STARNET_DHCP_SERVER_PORT;
    std::string domain = STARNET_DEFAULT_DOMAIN;
};

struct DhcpLease {
    std::string mac_str;
    uint32_t ipv4 = 0;
    std::string hostname;
    std::chrono::steady_clock::time_point expires_at;
    bool committed = false;
};

class DhcpServer {
public:
    using LeaseCallback = std::function<void(const DhcpLease&)>;

    DhcpServer() = default;
    ~DhcpServer();

    void configure(const DhcpConfig& cfg);
    void set_lease_callback(LeaseCallback cb);

    bool start();
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }

    // Pure packet handler (testable without privileged sockets)
    std::optional<std::vector<uint8_t>> handle_packet(const uint8_t* data, size_t len);

    // Snapshot of active committed leases
    std::vector<DhcpLease> list_leases() const;

    // Reserve a specific IP for a MAC
    void add_static_reservation(const std::string& mac_str, uint32_t ipv4, const std::string& hostname);

private:
    void serve_loop();
    uint32_t allocate_ip_locked(const std::string& mac_str, uint32_t requested_ip);
    std::vector<uint8_t> build_reply_packet(const uint8_t* req, size_t req_len,
                                            uint8_t msg_type, uint32_t yiaddr) const;

    DhcpConfig cfg_{};
    LeaseCallback on_lease_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, DhcpLease> leases_;
    std::unordered_map<std::string, uint32_t> static_reservations_;

    UniqueSocket sock_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread worker_;
};

} // namespace starnet
