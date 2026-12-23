#pragma once

#include "starnet/types.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace starnet {

struct NetworkInterface {
    uint32_t if_index = 0;
    uint64_t luid = 0;
    std::string name;         // System adapter name / GUID
    std::string friendly_name;// Human-readable name ("Ethernet", "Wi-Fi", "USB Ethernet")
    std::string description;
    starnet_adapter_kind_t kind = STARNET_ADAPTER_UNKNOWN;
    starnet_iface_role_t role = STARNET_ROLE_UNASSIGNED;
    starnet_mac_t mac{};
    bool oper_up = false;
    bool has_default_gateway = false;
    uint32_t ipv4_addr = 0;       // Host byte order
    uint32_t ipv4_mask = 0;       // Host byte order
    uint32_t ipv4_gateway = 0;    // Host byte order
    uint32_t metric = 9999;
    uint64_t link_speed_bps = 0;
};

struct NatRuleSpec {
    std::string name;
    std::string internal_subnet_cidr; // e.g., "192.168.137.0/24"
    uint32_t wan_if_index = 0;
    uint32_t lan_if_index = 0;
};

class INetHal {
public:
    virtual ~INetHal() = default;

    // Enumerate all network adapters and their current IPv4 / route state
    virtual std::vector<NetworkInterface> list_interfaces() = 0;

    // Configure static IPv4 + mask on a downstream shared interface
    virtual bool configure_static_ipv4(uint32_t if_index, uint32_t ip_host, uint8_t prefix_len) = 0;

    // Enable kernel IPv4 packet forwarding (IPEnableRouter on Windows / ip_forward on Linux)
    virtual bool enable_ip_forwarding(bool enable) = 0;

    // Configure OS-level NAT / Masquerade for the shared LAN subnet -> WAN
    virtual bool configure_nat(const NatRuleSpec& spec) = 0;
    virtual bool remove_nat(const std::string& name) = 0;

    // Open firewall rules for StarNet sharing ports (DHCP, DNS, mDNS, Discovery, FileShare, Peripherals)
    virtual bool ensure_firewall_rules(const std::vector<uint16_t>& tcp_ports,
                                       const std::vector<uint16_t>& udp_ports) = 0;

    // Take over from conflicting Windows ICS (SharedAccess) service cleanly when requested
    virtual bool disable_legacy_windows_ics() = 0;

    // Optional adapter hot-plug notification watcher
    virtual bool start_interface_watcher(std::function<void()> on_change) = 0;
    virtual void stop_interface_watcher() = 0;

    // Check if running with elevated (Administrator / root) privileges
    virtual bool is_elevated() const = 0;
};

std::unique_ptr<INetHal> create_platform_net_hal();

} // namespace starnet
