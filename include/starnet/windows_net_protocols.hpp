#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace starnet {

// 1:1 Windows LAN Name Resolution & Network Neighborhood Responder Suite:
// - NetBIOS Name Service (RFC 1002 NBNS, UDP 137)
// - Link-Local Multicast Name Resolution (RFC 4795 LLMNR, 224.0.0.252:5355)
// - WS-Discovery (SOAP over UDP 239.255.255.250:3702 — Windows Explorer "Network" view)
// - SSDP / UPnP (HTTP-over-UDP 239.255.255.250:1900 — Device Discovery)
struct WindowsNetProtoConfig {
    std::string hostname;
    std::string workgroup = "WORKGROUP";
    std::string uuid;
    uint32_t advertise_ipv4 = 0;
    uint16_t http_port = STARNET_FILESHARE_PORT;
    uint16_t nbns_port = 137;
    uint16_t llmnr_port = 5355;
    uint16_t wsd_port = 3702;
    uint16_t ssdp_port = 1900;
    bool enable_nbns = true;
    bool enable_llmnr = true;
    bool enable_wsd = true;
    bool enable_ssdp = true;
};

class WindowsNetProtocols {
public:
    using NameLookupFn = std::function<std::optional<uint32_t>(const std::string& name)>;

    WindowsNetProtocols() = default;
    ~WindowsNetProtocols();

    void configure(const WindowsNetProtoConfig& cfg, NameLookupFn lookup = nullptr);
    void update_ip(uint32_t ipv4_host);

    bool start();
    void stop();
    bool is_running() const { return running_.load(); }

    // Pure wire-format codecs & packet handlers (fully unit-testable without root/Admin ports)
    static std::string nbns_encode_name(const std::string& name, uint8_t suffix = 0x20);
    static std::optional<std::string> nbns_decode_name(const uint8_t* encoded32);
    static std::vector<uint8_t> build_nbns_query(uint16_t txid, const std::string& name);

    std::optional<std::vector<uint8_t>> handle_nbns_packet(const uint8_t* data, size_t len) const;
    std::optional<std::vector<uint8_t>> handle_llmnr_packet(const uint8_t* data, size_t len) const;
    std::optional<std::string> handle_wsd_packet(const std::string& xml) const;
    std::optional<std::string> handle_ssdp_packet(const std::string& req) const;

    // Unsolicited Explorer Network Pane discovery announcements (WS-Discovery Hello + SSDP NOTIFY)
    std::string build_wsd_hello(const std::string& hostname, const std::string& uuid,
                                uint32_t ipv4_host, uint16_t http_port) const;
    std::string build_ssdp_notify_alive(const std::string& hostname, const std::string& uuid,
                                        uint32_t ipv4_host, uint16_t http_port) const;
    void announce_now();

    // Update discovered LAN peers so StarNet proxies them into Explorer's Network Pane & NetHood shortcuts
    struct PeerAnnouncement {
        std::string hostname;
        std::string uuid;
        uint32_t ipv4_host = 0;
        uint16_t http_port = STARNET_FILESHARE_PORT;
    };
    void update_discovered_peers(const std::vector<PeerAnnouncement>& peers);
    static void sync_explorer_network_shortcuts(const std::vector<PeerAnnouncement>& peers);

private:
    void udp_loop(starnet_socket_t fd, int kind);
    void announce_loop();
    std::optional<uint32_t> resolve_name(const std::string& name) const;

    mutable std::mutex mu_;
    WindowsNetProtoConfig cfg_{};
    NameLookupFn lookup_;
    std::vector<PeerAnnouncement> peers_;

    UniqueSocket nbns_sock_;
    UniqueSocket llmnr_sock_;
    UniqueSocket wsd_sock_;
    UniqueSocket ssdp_sock_;

    std::atomic<bool> running_{false};
    std::vector<std::thread> workers_;
};

} // namespace starnet
