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
    return starnet_ipv4_parse_c(ip_str.c_str(), &out_host_order);
}

std::string format_ipv4(uint32_t host_order) {
    char buf[16] = {};
    starnet_ipv4_format_c(host_order, buf);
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
    uint32_t grp_host = 0;
    if (!parse_ipv4(group_ip, grp_host)) {
        return false;
    }
    mreq.imr_multiaddr.s_addr = htonl(grp_host);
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
    uint32_t ip_host = 0;
    if (!parse_ipv4(host_ip, ip_host)) {
        return {};
    }
    addr.sin_addr.s_addr = htonl(ip_host);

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

std::vector<uint8_t> build_wol_magic_packet(const starnet_mac_t& mac) {
    std::vector<uint8_t> pkt(102, 0xFF);
    for (int i = 0; i < 16; ++i) {
        std::memcpy(pkt.data() + 6 + i * 6, mac.bytes, 6);
    }
    return pkt;
}

bool send_wake_on_lan(const starnet_mac_t& mac, const std::string& broadcast_ip, uint16_t port) {
    auto pkt = build_wol_magic_packet(mac);
    auto sock = create_udp_socket(0, 0, true, false);
    if (!sock.valid()) return false;

    uint32_t ip_host = 0xFFFFFFFFu;
    if (!broadcast_ip.empty()) {
        parse_ipv4(broadcast_ip, ip_host);
    }
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = htonl(ip_host);
    auto sent = sendto(sock.get(), reinterpret_cast<const char*>(pkt.data()),
                       static_cast<int>(pkt.size()), 0,
                       reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<decltype(sent)>(pkt.size());
}

bool map_network_drive(const std::string& unc_or_url, const std::string& drive_letter, std::string* err_out) {
#ifdef _WIN32
    HMODULE mpr = LoadLibraryA("mpr.dll");
    if (!mpr) {
        if (err_out) *err_out = "Unable to load mpr.dll";
        return false;
    }
    struct SnNetResourceW {
        DWORD dwScope;
        DWORD dwType;
        DWORD dwDisplayType;
        DWORD dwUsage;
        LPWSTR lpLocalName;
        LPWSTR lpRemoteName;
        LPWSTR lpComment;
        LPWSTR lpProvider;
    };
    using WNetAddFn = DWORD (WINAPI*)(SnNetResourceW*, LPCWSTR, LPCWSTR, DWORD);
    FARPROC fp = GetProcAddress(mpr, "WNetAddConnection2W");
    WNetAddFn fn = nullptr;
    if (fp) std::memcpy(&fn, &fp, sizeof(fn));
    if (!fn) {
        FreeLibrary(mpr);
        if (err_out) *err_out = "WNetAddConnection2W unavailable";
        return false;
    }

    auto to_wide = [](const std::string& s) {
        if (s.empty()) return std::wstring();
        int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
        if (n <= 1) return std::wstring();
        std::wstring w(static_cast<size_t>(n - 1), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
        return w;
    };

    std::string drv = drive_letter;
    if (drv.size() == 1) drv.push_back(':');
    std::wstring wdrv = to_wide(drv);
    std::wstring wrem = to_wide(unc_or_url);

    SnNetResourceW nr{};
    nr.dwType = 1; // RESOURCETYPE_DISK
    nr.lpLocalName = wdrv.empty() ? nullptr : wdrv.data();
    nr.lpRemoteName = wrem.data();

    DWORD rc = fn(&nr, nullptr, nullptr, 0);
    FreeLibrary(mpr);
    if (rc != 0) {
        if (err_out) *err_out = "WNetAddConnection2W error " + std::to_string(rc);
        return false;
    }
    return true;
#else
    (void)unc_or_url;
    (void)drive_letter;
    if (err_out) *err_out = "Drive letter mounting is Windows-only (use WebDAV/SMB2 mount on Linux)";
    return false;
#endif
}

bool unmap_network_drive(const std::string& drive_letter) {
#ifdef _WIN32
    HMODULE mpr = LoadLibraryA("mpr.dll");
    if (!mpr) return false;
    using WNetCancelFn = DWORD (WINAPI*)(LPCWSTR, DWORD, BOOL);
    FARPROC fp = GetProcAddress(mpr, "WNetCancelConnection2W");
    WNetCancelFn fn = nullptr;
    if (fp) std::memcpy(&fn, &fp, sizeof(fn));
    if (!fn) { FreeLibrary(mpr); return false; }

    std::string drv = drive_letter;
    if (drv.size() == 1) drv.push_back(':');
    int n = MultiByteToWideChar(CP_UTF8, 0, drv.c_str(), -1, nullptr, 0);
    std::wstring wdrv(n > 1 ? static_cast<size_t>(n - 1) : 0, L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, drv.c_str(), -1, wdrv.data(), n);

    DWORD rc = fn(wdrv.c_str(), 0, TRUE);
    FreeLibrary(mpr);
    return rc == 0;
#else
    (void)drive_letter;
    return false;
#endif
}

} // namespace starnet
