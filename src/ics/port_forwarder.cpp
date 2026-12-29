#include "starnet/port_forwarder.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cstring>
#include <sstream>

#ifndef _WIN32
#include <netdb.h>
#endif

namespace starnet {

namespace {

bool resolve_host_to_ipv4_str(const std::string& host, std::string& out_ip) {
    uint32_t lit = 0;
    if (parse_ipv4(host, lit)) {
        out_ip = format_ipv4(lit);
        return true;
    }
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
        auto* sin = reinterpret_cast<sockaddr_in*>(res->ai_addr);
        out_ip = format_ipv4(ntohl(sin->sin_addr.s_addr));
        freeaddrinfo(res);
        return true;
    }
    return false;
}

} // namespace

PortForwarder::~PortForwarder() {
    stop_all();
}

void PortForwarder::relay_bidirectional(starnet_socket_t a, starnet_socket_t b, std::atomic<uint64_t>* counter) {
    char buf[16384];
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(a, &rfds);
        FD_SET(b, &rfds);
        int nfds = static_cast<int>(std::max(a, b)) + 1;
        timeval tv{10, 0};
        int rc = select(nfds, &rfds, nullptr, nullptr, &tv);
        if (rc <= 0) break;

        if (FD_ISSET(a, &rfds)) {
#ifdef _WIN32
            int n = recv(a, buf, sizeof(buf), 0);
#else
            ssize_t n = recv(a, buf, sizeof(buf), 0);
#endif
            if (n <= 0 || !send_all(b, buf, static_cast<size_t>(n))) break;
            if (counter) counter->fetch_add(static_cast<uint64_t>(n));
        }
        if (FD_ISSET(b, &rfds)) {
#ifdef _WIN32
            int n = recv(b, buf, sizeof(buf), 0);
#else
            ssize_t n = recv(b, buf, sizeof(buf), 0);
#endif
            if (n <= 0 || !send_all(a, buf, static_cast<size_t>(n))) break;
            if (counter) counter->fetch_add(static_cast<uint64_t>(n));
        }
    }
}

bool PortForwarder::add_rule(const std::string& protocol, uint16_t listen_port,
                             const std::string& target_ip, uint16_t target_port,
                             uint16_t* out_bound_port) {
    std::string proto = protocol;
    std::transform(proto.begin(), proto.end(), proto.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if ((proto != "tcp" && proto != "udp") || target_ip.empty() || target_port == 0) {
        return false;
    }

    auto rule = std::make_unique<ActiveRule>();
    rule->info.protocol = proto;
    rule->info.listen_port = listen_port;
    rule->info.target_ip = target_ip;
    rule->info.target_port = target_port;

    if (proto == "tcp") {
        rule->sock = create_tcp_listener(listen_port);
    } else {
        rule->sock = create_udp_socket(listen_port, 0, false, true);
        if (rule->sock.valid()) set_socket_recv_timeout(rule->sock.get(), 200);
    }
    if (!rule->sock.valid()) {
        log_warn("PortFwd", "Cannot bind " + proto + " port " + std::to_string(listen_port));
        return false;
    }

    uint16_t bound = get_bound_port(rule->sock.get());
    rule->info.bound_port = bound;
    rule->info.id = proto + ":" + std::to_string(bound) + "->" + target_ip + ":" + std::to_string(target_port);
    if (out_bound_port) *out_bound_port = bound;

    rule->active.store(true);
    ActiveRule* raw = rule.get();
    if (proto == "tcp") {
        rule->worker = std::thread(&PortForwarder::tcp_forward_loop, this, raw);
    } else {
        rule->worker = std::thread(&PortForwarder::udp_forward_loop, this, raw);
    }

    log_info("PortFwd", "Active port forward: " + rule->info.id);
    std::lock_guard<std::mutex> lk(mu_);
    rules_.push_back(std::move(rule));
    return true;
}

bool PortForwarder::remove_rule(const std::string& id) {
    std::unique_ptr<ActiveRule> removed;
    {
        std::lock_guard<std::mutex> lk(mu_);
        for (auto it = rules_.begin(); it != rules_.end(); ++it) {
            if ((*it)->info.id == id) {
                removed = std::move(*it);
                rules_.erase(it);
                break;
            }
        }
    }
    if (!removed) return false;
    removed->active.store(false);
    if (removed->worker.joinable()) removed->worker.join();
    removed->sock.reset();
    return true;
}

std::vector<PortForwardRule> PortForwarder::list_rules() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<PortForwardRule> out;
    out.reserve(rules_.size());
    for (const auto& r : rules_) {
        PortForwardRule copy = r->info;
        copy.bytes_forwarded = r->bytes.load();
        out.push_back(std::move(copy));
    }
    return out;
}

void PortForwarder::tcp_forward_loop(ActiveRule* rule) {
    while (rule->active.load()) {
        starnet_socket_t lfd = rule->sock.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        if (select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_in peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;

        UniqueSocket client(cfd);
        std::string tip = rule->info.target_ip;
        uint16_t tport = rule->info.target_port;
        auto* counter = &rule->bytes;

        std::thread([c = std::move(client), tip, tport, counter]() mutable {
            auto upstream = tcp_connect(tip, tport, 3000);
            if (!upstream.valid()) return;
            relay_bidirectional(c.get(), upstream.get(), counter);
        }).detach();
    }
}

void PortForwarder::udp_forward_loop(ActiveRule* rule) {
    uint32_t tip_host = 0;
    if (!parse_ipv4(rule->info.target_ip, tip_host)) return;

    sockaddr_in target_addr{};
    target_addr.sin_family = AF_INET;
    target_addr.sin_port = htons(rule->info.target_port);
    target_addr.sin_addr.s_addr = htonl(tip_host);

    UniqueSocket up(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (!up.valid()) return;
    set_socket_recv_timeout(up.get(), 100);

    sockaddr_in last_client{};
    bool has_client = false;
    uint8_t buf[65536];

    while (rule->active.load()) {
        sockaddr_in src{};
#ifdef _WIN32
        int slen = sizeof(src);
        int n = recvfrom(rule->sock.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                         reinterpret_cast<sockaddr*>(&src), &slen);
#else
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(rule->sock.get(), buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&src), &slen);
#endif
        if (n > 0) {
            last_client = src;
            has_client = true;
            sendto(up.get(), reinterpret_cast<const char*>(buf), static_cast<int>(n), 0,
                   reinterpret_cast<sockaddr*>(&target_addr), sizeof(target_addr));
            rule->bytes.fetch_add(static_cast<uint64_t>(n));
        }

        if (has_client) {
            sockaddr_in rsrc{};
#ifdef _WIN32
            int rlen = sizeof(rsrc);
            int rn = recvfrom(up.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                              reinterpret_cast<sockaddr*>(&rsrc), &rlen);
#else
            socklen_t rlen = sizeof(rsrc);
            ssize_t rn = recvfrom(up.get(), buf, sizeof(buf), 0,
                                  reinterpret_cast<sockaddr*>(&rsrc), &rlen);
#endif
            if (rn > 0) {
                sendto(rule->sock.get(), reinterpret_cast<const char*>(buf), static_cast<int>(rn), 0,
                       reinterpret_cast<sockaddr*>(&last_client), sizeof(last_client));
                rule->bytes.fetch_add(static_cast<uint64_t>(rn));
            }
        }
    }
}

bool PortForwarder::start_gateway_proxy(uint16_t listen_port) {
    if (proxy_running_.load()) return true;
    proxy_listener_ = create_tcp_listener_dualstack(listen_port);
    if (!proxy_listener_.valid()) {
        log_warn("Proxy", "Cannot bind gateway proxy TCP port " + std::to_string(listen_port));
        return false;
    }
    proxy_bound_port_.store(get_bound_port(proxy_listener_.get()));
    proxy_running_.store(true);
    proxy_thread_ = std::thread(&PortForwarder::proxy_accept_loop, this);
    log_info("Proxy", "Dual-stack HTTP CONNECT / SOCKS5 gateway proxy active on TCP:" +
             std::to_string(proxy_bound_port_.load()));
    return true;
}

void PortForwarder::stop_gateway_proxy() {
    proxy_running_.store(false);
    if (proxy_thread_.joinable()) proxy_thread_.join();
    proxy_listener_.reset();
    proxy_bound_port_.store(0);
}

void PortForwarder::proxy_accept_loop() {
    while (proxy_running_.load()) {
        starnet_socket_t lfd = proxy_listener_.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        if (select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_storage peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;
        UniqueSocket client(cfd);
        set_socket_recv_timeout(client.get(), 5000);
        std::thread(&PortForwarder::handle_proxy_client, this, std::move(client)).detach();
    }
}

void PortForwarder::handle_proxy_client(UniqueSocket client) {
    uint8_t first = 0;
    if (!recv_exact(client.get(), &first, 1)) return;

    if (first == 0x05) {
        // SOCKS5 (RFC 1928) no-auth handshake
        uint8_t nmethods = 0;
        if (!recv_exact(client.get(), &nmethods, 1)) return;
        std::vector<uint8_t> methods(nmethods);
        if (nmethods > 0 && !recv_exact(client.get(), methods.data(), nmethods)) return;
        uint8_t sel[2] = {0x05, 0x00};
        if (!send_all(client.get(), sel, 2)) return;

        uint8_t req[4];
        if (!recv_exact(client.get(), req, 4) || req[0] != 0x05 || req[1] != 0x01) return;

        std::string host_ip;
        if (req[3] == 0x01) { // IPv4
            uint8_t ipb[4];
            if (!recv_exact(client.get(), ipb, 4)) return;
            uint32_t iph = starnet_ipv4_make(ipb[0], ipb[1], ipb[2], ipb[3]);
            host_ip = format_ipv4(iph);
        } else if (req[3] == 0x03) { // Domain name
            uint8_t dlen = 0;
            if (!recv_exact(client.get(), &dlen, 1)) return;
            std::string domain(dlen, '\0');
            if (!recv_exact(client.get(), domain.data(), dlen)) return;
            if (!resolve_host_to_ipv4_str(domain, host_ip)) return;
        } else {
            return;
        }
        uint8_t portb[2];
        if (!recv_exact(client.get(), portb, 2)) return;
        uint16_t port = static_cast<uint16_t>((static_cast<uint16_t>(portb[0]) << 8) | portb[1]);

        auto up = tcp_connect(host_ip, port, 4000);
        uint8_t rep[10] = {0x05, static_cast<uint8_t>(up.valid() ? 0x00 : 0x05), 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        if (!send_all(client.get(), rep, sizeof(rep)) || !up.valid()) return;
        relay_bidirectional(client.get(), up.get(), nullptr);
        return;
    }

    // HTTP CONNECT tunnel ("CONNECT host:port HTTP/1.1\r\n...\r\n\r\n")
    std::string req(1, static_cast<char>(first));
    char buf[2048];
    while (req.find("\r\n\r\n") == std::string::npos && req.size() < 8192) {
#ifdef _WIN32
        int n = recv(client.get(), buf, sizeof(buf), 0);
#else
        ssize_t n = recv(client.get(), buf, sizeof(buf), 0);
#endif
        if (n <= 0) return;
        req.append(buf, static_cast<size_t>(n));
    }

    std::istringstream iss(req);
    std::string method, target, ver;
    if (!(iss >> method >> target >> ver) || method != "CONNECT") {
        const char* err = "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n";
        send_all(client.get(), err, std::strlen(err));
        return;
    }

    auto colon = target.rfind(':');
    if (colon == std::string::npos) return;
    std::string host = target.substr(0, colon);
    uint16_t port = 443;
    try { port = static_cast<uint16_t>(std::stoul(target.substr(colon + 1))); } catch (...) { return; }

    std::string host_ip;
    if (!resolve_host_to_ipv4_str(host, host_ip)) {
        const char* err = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
        send_all(client.get(), err, std::strlen(err));
        return;
    }
    auto up = tcp_connect(host_ip, port, 4000);
    if (!up.valid()) {
        const char* err = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
        send_all(client.get(), err, std::strlen(err));
        return;
    }

    const char* ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
    if (!send_all(client.get(), ok, std::strlen(ok))) return;
    relay_bidirectional(client.get(), up.get(), nullptr);
}

void PortForwarder::stop_all() {
    stop_gateway_proxy();
    std::vector<std::unique_ptr<ActiveRule>> to_stop;
    {
        std::lock_guard<std::mutex> lk(mu_);
        to_stop = std::move(rules_);
        rules_.clear();
    }
    for (auto& r : to_stop) {
        r->active.store(false);
        if (r->worker.joinable()) r->worker.join();
        r->sock.reset();
    }
}

} // namespace starnet
