#include "starnet/net_hal.hpp"
#include "starnet/log.hpp"
#include "starnet/socket_util.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <unistd.h>

#ifdef __linux__
#include <netpacket/packet.h>
#endif

#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace starnet {

namespace {

class PosixNetHal : public INetHal {
public:
    std::vector<NetworkInterface> list_interfaces() override {
        std::unordered_map<std::string, NetworkInterface> by_name;

        // Read default routes from /proc/net/route on Linux
        struct RouteEntry {
            uint32_t gw = 0;
            uint32_t metric = 9999;
        };
        std::unordered_map<std::string, RouteEntry> default_routes;
        std::ifstream rf("/proc/net/route");
        std::string line;
        std::getline(rf, line); // header
        while (std::getline(rf, line)) {
            std::istringstream iss(line);
            std::string iface;
            unsigned long dest = 0, gw = 0, flags = 0, ref = 0, use = 0, metric = 0, mask = 0;
            if (iss >> iface >> std::hex >> dest >> gw >> flags >> std::dec >> ref >> use >> metric >> std::hex >> mask) {
                if (dest == 0 && mask == 0) {
                    uint32_t gw_host = ntohl(static_cast<uint32_t>(gw));
                    auto it = default_routes.find(iface);
                    if (it == default_routes.end() || metric < it->second.metric) {
                        default_routes[iface] = {gw_host, static_cast<uint32_t>(metric)};
                    }
                }
            }
        }

        ifaddrs* ifap = nullptr;
        if (getifaddrs(&ifap) != 0) {
            return {};
        }

        for (ifaddrs* ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_name) continue;
            std::string name = ifa->ifa_name;
            auto& entry = by_name[name];
            if (entry.name.empty()) {
                entry.name = name;
                entry.friendly_name = name;
                entry.description = name;
                entry.if_index = if_nametoindex(name.c_str());
                entry.oper_up = (ifa->ifa_flags & IFF_UP) && (ifa->ifa_flags & IFF_RUNNING);
                if (ifa->ifa_flags & IFF_LOOPBACK) {
                    entry.kind = STARNET_ADAPTER_LOOPBACK;
                    entry.role = STARNET_ROLE_LOOPBACK;
                } else if (name.rfind("wl", 0) == 0) {
                    entry.kind = STARNET_ADAPTER_WIFI;
                } else if (name.rfind("usb", 0) == 0 || name.rfind("enx", 0) == 0) {
                    entry.kind = STARNET_ADAPTER_USB_RNDIS;
                } else if (name.rfind("docker", 0) == 0 || name.rfind("veth", 0) == 0 || name.rfind("br-", 0) == 0) {
                    entry.kind = STARNET_ADAPTER_VIRTUAL;
                } else {
                    entry.kind = STARNET_ADAPTER_ETHERNET;
                }
            }

            if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
                entry.ipv4_addr = ntohl(sin->sin_addr.s_addr);
                if (ifa->ifa_netmask) {
                    auto* nm = reinterpret_cast<sockaddr_in*>(ifa->ifa_netmask);
                    entry.ipv4_mask = ntohl(nm->sin_addr.s_addr);
                }
            }
#ifdef __linux__
            if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_PACKET) {
                auto* sll = reinterpret_cast<sockaddr_ll*>(ifa->ifa_addr);
                if (sll->sll_halen == 6) {
                    std::memcpy(entry.mac.bytes, sll->sll_addr, 6);
                }
            }
#endif
        }
        freeifaddrs(ifap);

        std::vector<NetworkInterface> out;
        out.reserve(by_name.size());
        for (auto& [name, iface] : by_name) {
            auto rit = default_routes.find(name);
            if (rit != default_routes.end()) {
                iface.has_default_gateway = true;
                iface.ipv4_gateway = rit->second.gw;
                iface.metric = rit->second.metric;
            }
            out.push_back(std::move(iface));
        }
        return out;
    }

    bool configure_static_ipv4(uint32_t if_index, uint32_t ip_host, uint8_t prefix_len) override {
        log_info("HAL/POSIX", "Simulated/delegated static IPv4 " + format_ipv4(ip_host) + "/" +
                 std::to_string(prefix_len) + " on ifIndex " + std::to_string(if_index));
        return true;
    }

    bool enable_ip_forwarding(bool enable) override {
        std::ofstream f("/proc/sys/net/ipv4/ip_forward");
        if (!f.is_open()) {
            log_warn("HAL/POSIX", "Cannot write /proc/sys/net/ipv4/ip_forward (non-root); continuing in user-space mode");
            return false;
        }
        f << (enable ? "1" : "0") << "\n";
        return f.good();
    }

    bool configure_nat(const NatRuleSpec& spec) override {
        log_info("HAL/POSIX", "NAT rule registered: " + spec.name + " (" + spec.internal_subnet_cidr + ")");
        return true;
    }

    bool remove_nat(const std::string& name) override {
        log_info("HAL/POSIX", "NAT rule removed: " + name);
        return true;
    }

    bool ensure_firewall_rules(const std::vector<uint16_t>& /*tcp_ports*/,
                               const std::vector<uint16_t>& /*udp_ports*/) override {
        return true;
    }

    bool disable_legacy_windows_ics() override {
        return true;
    }

    bool start_interface_watcher(std::function<void()> on_change) override {
        on_change_ = std::move(on_change);
        return true;
    }

    void stop_interface_watcher() override {
        on_change_ = nullptr;
    }

    bool is_elevated() const override {
        return geteuid() == 0;
    }

private:
    std::function<void()> on_change_;
};

} // namespace

std::unique_ptr<INetHal> create_platform_net_hal() {
    return std::make_unique<PosixNetHal>();
}

} // namespace starnet
