#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace starnet {

struct PortForwardRule {
    std::string id;           // e.g. "tcp:8080->192.168.137.50:80"
    std::string protocol;     // "tcp" or "udp"
    uint16_t listen_port = 0; // 0 = ephemeral
    std::string target_ip;
    uint16_t target_port = 0;
    uint64_t bytes_forwarded = 0;
    uint16_t bound_port = 0;
};

// Pure-C++ zero-dependency replacement for `netsh interface portproxy` + UPnP port forwarding
// plus an optional user-space HTTP CONNECT / SOCKS5 internet sharing proxy (TCP 47893).
class PortForwarder {
public:
    PortForwarder() = default;
    ~PortForwarder();

    // Add/remove live TCP or UDP port forwarding rules
    bool add_rule(const std::string& protocol, uint16_t listen_port,
                  const std::string& target_ip, uint16_t target_port,
                  uint16_t* out_bound_port = nullptr);
    bool remove_rule(const std::string& id);
    std::vector<PortForwardRule> list_rules() const;

    // Built-in user-space HTTP CONNECT & SOCKS5 internet-sharing proxy (works even without kernel NAT)
    bool start_gateway_proxy(uint16_t listen_port = 47893);
    void stop_gateway_proxy();
    bool is_proxy_running() const { return proxy_running_.load(); }
    uint16_t proxy_bound_port() const { return proxy_bound_port_.load(); }

    void stop_all();

private:
    struct ActiveRule {
        PortForwardRule info;
        UniqueSocket sock;
        std::atomic<bool> active{false};
        std::atomic<uint64_t> bytes{0};
        std::thread worker;
    };

    void tcp_forward_loop(ActiveRule* rule);
    void udp_forward_loop(ActiveRule* rule);
    static void relay_bidirectional(starnet_socket_t a, starnet_socket_t b, std::atomic<uint64_t>* counter);

    void proxy_accept_loop();
    void handle_proxy_client(UniqueSocket client);

    mutable std::mutex mu_;
    std::vector<std::unique_ptr<ActiveRule>> rules_;

    UniqueSocket proxy_listener_;
    std::atomic<bool> proxy_running_{false};
    std::atomic<uint16_t> proxy_bound_port_{0};
    std::thread proxy_thread_;
};

} // namespace starnet
