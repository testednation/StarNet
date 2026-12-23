#include "starnet/socket_util.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <mstcpip.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace starnet {

namespace {
std::atomic<int> g_socket_init_count{0};

void close_native_socket(starnet_socket_t fd) {
    if (fd == STARNET_INVALID_SOCKET) return;
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}
} // namespace

bool SocketRuntime::init() {
#ifdef _WIN32
    if (g_socket_init_count.fetch_add(1) == 0) {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            g_socket_init_count.fetch_sub(1);
            return false;
        }
    }
#else
    g_socket_init_count.fetch_add(1);
#endif
    return true;
}

void SocketRuntime::shutdown() {
#ifdef _WIN32
    if (g_socket_init_count.fetch_sub(1) == 1) {
        WSACleanup();
    }
#else
    g_socket_init_count.fetch_sub(1);
#endif
}

UniqueSocket::~UniqueSocket() {
    reset();
}

UniqueSocket::UniqueSocket(UniqueSocket&& other) noexcept : fd_(other.fd_) {
    other.fd_ = STARNET_INVALID_SOCKET;
}

UniqueSocket& UniqueSocket::operator=(UniqueSocket&& other) noexcept {
    if (this != &other) {
        reset();
        fd_ = other.fd_;
        other.fd_ = STARNET_INVALID_SOCKET;
    }
    return *this;
}

starnet_socket_t UniqueSocket::release() {
    starnet_socket_t tmp = fd_;
    fd_ = STARNET_INVALID_SOCKET;
    return tmp;
}

void UniqueSocket::reset(starnet_socket_t fd) {
    if (fd_ != STARNET_INVALID_SOCKET) {
        close_native_socket(fd_);
    }
    fd_ = fd;
}

bool parse_ipv4(const std::string& ip_str, uint32_t& out_host_order) {
    in_addr addr{};
    if (inet_pton(AF_INET, ip_str.c_str(), &addr) != 1) {
        return false;
    }
    out_host_order = ntohl(addr.s_addr);
    return true;
}

std::string format_ipv4(uint32_t host_order) {
    in_addr addr{};
    addr.s_addr = htonl(host_order);
    char buf[INET_ADDRSTRLEN] = {};
    if (!inet_ntop(AF_INET, &addr, buf, sizeof(buf))) {
        return "0.0.0.0";
    }
    return std::string(buf);
}

bool parse_cidr(const std::string& cidr, uint32_t& out_network, uint32_t& out_mask, uint8_t& out_prefix) {
    auto slash = cidr.find('/');
    if (slash == std::string::npos) return false;
    uint32_t ip = 0;
    if (!parse_ipv4(cidr.substr(0, slash), ip)) return false;
    int prefix = -1;
    try {
        prefix = std::stoi(cidr.substr(slash + 1));
    } catch (...) {
        return false;
    }
    if (prefix < 0 || prefix > 32) return false;
    out_prefix = static_cast<uint8_t>(prefix);
    out_mask = starnet_prefix_to_mask(out_prefix);
    out_network = ip & out_mask;
    return true;
}

std::string format_mac(const starnet_mac_t& mac) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac.bytes[0], mac.bytes[1], mac.bytes[2],
                  mac.bytes[3], mac.bytes[4], mac.bytes[5]);
    return std::string(buf);
}

bool parse_mac(const std::string& mac_str, starnet_mac_t& out_mac) {
    unsigned int b[6] = {};
    if (std::sscanf(mac_str.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6 &&
        std::sscanf(mac_str.c_str(), "%2x-%2x-%2x-%2x-%2x-%2x",
                    &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        out_mac.bytes[i] = static_cast<uint8_t>(b[i]);
    }
    return true;
}

bool set_socket_reuse(starnet_socket_t fd) {
    int opt = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt)) != 0) {
        return false;
    }
#if !defined(_WIN32) && defined(SO_REUSEPORT)
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, reinterpret_cast<const char*>(&opt), sizeof(opt));
#endif
    return true;
}

bool set_socket_broadcast(starnet_socket_t fd, bool enable) {
    int opt = enable ? 1 : 0;
    return setsockopt(fd, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&opt), sizeof(opt)) == 0;
}

bool set_socket_recv_timeout(starnet_socket_t fd, uint32_t timeout_ms) {
#ifdef _WIN32
    DWORD tv = timeout_ms;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv)) == 0;
#else
    timeval tv{};
    tv.tv_sec = static_cast<long>(timeout_ms / 1000);
    tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0;
#endif
}

bool join_multicast_group(starnet_socket_t fd, const std::string& group_ip, uint32_t local_iface_ip) {
    ip_mreq mreq{};
    if (inet_pton(AF_INET, group_ip.c_str(), &mreq.imr_multiaddr) != 1) {
        return false;
    }
    mreq.imr_interface.s_addr = local_iface_ip ? htonl(local_iface_ip) : htonl(INADDR_ANY);
    return setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP,
                      reinterpret_cast<const char*>(&mreq), sizeof(mreq)) == 0;
}

bool send_all(starnet_socket_t fd, const void* data, size_t len) {
    const auto* ptr = static_cast<const char*>(data);
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int n = send(fd, ptr + sent, static_cast<int>(len - sent), 0);
#else
        ssize_t n = send(fd, ptr + sent, len - sent, MSG_NOSIGNAL);
#endif
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool recv_exact(starnet_socket_t fd, void* data, size_t len) {
    auto* ptr = static_cast<char*>(data);
    size_t got = 0;
    while (got < len) {
#ifdef _WIN32
        int n = recv(fd, ptr + got, static_cast<int>(len - got), 0);
#else
        ssize_t n = recv(fd, ptr + got, len - got, 0);
#endif
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

UniqueSocket create_udp_socket(uint16_t bind_port, uint32_t bind_ip, bool broadcast, bool reuse) {
    SocketRuntime::init();
    UniqueSocket sock(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (!sock.valid()) return {};

    if (reuse) {
        set_socket_reuse(sock.get());
    }
    if (broadcast) {
        set_socket_broadcast(sock.get(), true);
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bind_port);
    addr.sin_addr.s_addr = bind_ip ? htonl(bind_ip) : htonl(INADDR_ANY);

    if (bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        return {};
    }
    return sock;
}

UniqueSocket create_tcp_listener(uint16_t bind_port, uint32_t bind_ip, int backlog) {
    SocketRuntime::init();
    UniqueSocket sock(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!sock.valid()) return {};

    set_socket_reuse(sock.get());

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bind_port);
    addr.sin_addr.s_addr = bind_ip ? htonl(bind_ip) : htonl(INADDR_ANY);

    if (bind(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        return {};
    }
    if (listen(sock.get(), backlog) != 0) {
        return {};
    }
    return sock;
}

UniqueSocket tcp_connect(const std::string& host_ip, uint16_t port, uint32_t timeout_ms) {
    SocketRuntime::init();
    UniqueSocket sock(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
    if (!sock.valid()) return {};

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host_ip.c_str(), &addr.sin_addr) != 1) {
        return {};
    }

#ifdef _WIN32
    u_long non_blocking = 1;
    ioctlsocket(sock.get(), FIONBIO, &non_blocking);
    int rc = connect(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc != 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wfds;
        FD_ZERO(&wfds);
        FD_SET(sock.get(), &wfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(timeout_ms / 1000);
        tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
        rc = select(0, nullptr, &wfds, nullptr, &tv);
        if (rc <= 0) return {};
        int so_err = 0;
        int slen = sizeof(so_err);
        getsockopt(sock.get(), SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
        if (so_err != 0) return {};
    } else if (rc != 0) {
        return {};
    }
    non_blocking = 0;
    ioctlsocket(sock.get(), FIONBIO, &non_blocking);
#else
    int flags = fcntl(sock.get(), F_GETFL, 0);
    fcntl(sock.get(), F_SETFL, flags | O_NONBLOCK);
    int rc = connect(sock.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc != 0 && errno == EINPROGRESS) {
        pollfd pfd{};
        pfd.fd = sock.get();
        pfd.events = POLLOUT;
        rc = poll(&pfd, 1, static_cast<int>(timeout_ms));
        if (rc <= 0) return {};
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        getsockopt(sock.get(), SOL_SOCKET, SO_ERROR, &so_err, &slen);
        if (so_err != 0) return {};
    } else if (rc != 0) {
        return {};
    }
    fcntl(sock.get(), F_SETFL, flags);
#endif
    return sock;
}

uint16_t get_bound_port(starnet_socket_t fd) {
    sockaddr_in addr{};
#ifdef _WIN32
    int len = sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        return 0;
    }
    return ntohs(addr.sin_port);
}

} // namespace starnet
