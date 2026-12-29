#pragma once

#include "starnet/types.h"

#include <cstdint>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using starnet_socket_t = SOCKET;
constexpr starnet_socket_t STARNET_INVALID_SOCKET = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
using starnet_socket_t = int;
constexpr starnet_socket_t STARNET_INVALID_SOCKET = -1;
#endif

namespace starnet {

class SocketRuntime {
public:
    static bool init();
    static void shutdown();
};

class UniqueSocket {
public:
    UniqueSocket() = default;
    explicit UniqueSocket(starnet_socket_t fd) : fd_(fd) {}
    ~UniqueSocket();

    UniqueSocket(const UniqueSocket&) = delete;
    UniqueSocket& operator=(const UniqueSocket&) = delete;

    UniqueSocket(UniqueSocket&& other) noexcept;
    UniqueSocket& operator=(UniqueSocket&& other) noexcept;

    starnet_socket_t get() const { return fd_; }
    bool valid() const { return fd_ != STARNET_INVALID_SOCKET; }
    starnet_socket_t release();
    void reset(starnet_socket_t fd = STARNET_INVALID_SOCKET);

private:
    starnet_socket_t fd_ = STARNET_INVALID_SOCKET;
};

// IPv4/IPv6 string helpers (pure C++, zero XP-incompatible inet_pton/inet_ntop imports)
bool parse_ipv4(const std::string& ip_str, uint32_t& out_host_order);
std::string format_ipv4(uint32_t host_order);
bool parse_ipv6(const std::string& ip_str, uint8_t out_bytes[16]);
bool parse_cidr(const std::string& cidr, uint32_t& out_network, uint32_t& out_mask, uint8_t& out_prefix);
std::string format_mac(const starnet_mac_t& mac);
bool parse_mac(const std::string& mac_str, starnet_mac_t& out_mac);

// Socket option helpers
bool set_socket_reuse(starnet_socket_t fd);
bool set_socket_broadcast(starnet_socket_t fd, bool enable);
bool set_socket_recv_timeout(starnet_socket_t fd, uint32_t timeout_ms);
bool join_multicast_group(starnet_socket_t fd, const std::string& group_ip, uint32_t local_iface_ip = 0);

// Reliable TCP send/recv helpers
bool send_all(starnet_socket_t fd, const void* data, size_t len);
bool recv_exact(starnet_socket_t fd, void* data, size_t len);

// Create bound sockets
UniqueSocket create_udp_socket(uint16_t bind_port, uint32_t bind_ip = 0, bool broadcast = false, bool reuse = true);
UniqueSocket create_tcp_listener(uint16_t bind_port, uint32_t bind_ip = 0, int backlog = 32);
UniqueSocket create_tcp_listener_dualstack(uint16_t bind_port, int backlog = 32);
UniqueSocket tcp_connect(const std::string& host_ip, uint16_t port, uint32_t timeout_ms = 3000);
uint16_t get_bound_port(starnet_socket_t fd);

// Wake-on-LAN (Magic Packet: 6x 0xFF + 16x MAC over UDP broadcast)
std::vector<uint8_t> build_wol_magic_packet(const starnet_mac_t& mac);
bool send_wake_on_lan(const starnet_mac_t& mac, const std::string& broadcast_ip = "255.255.255.255", uint16_t port = 9);

// Map/Unmap a peer SMB2 or WebDAV share to a Windows drive letter (e.g. "Z:")
bool map_network_drive(const std::string& unc_or_url, const std::string& drive_letter, std::string* err_out = nullptr);
bool unmap_network_drive(const std::string& drive_letter);

} // namespace starnet
