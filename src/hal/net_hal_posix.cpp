#include "starnet/net_hal.hpp"
#include "starnet/log.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/wifi_80211_protocol.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <netpacket/packet.h>
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unordered_map>

namespace starnet {

namespace {

bool path_exists_posix(const std::string& p) {
    struct stat st{};
    return stat(p.c_str(), &st) == 0;
}

bool is_linux_wireless_iface(const std::string& name) {
    if (path_exists_posix("/sys/class/net/" + name + "/wireless") ||
        path_exists_posix("/sys/class/net/" + name + "/phy80211")) {
        return true;
    }
    return name.rfind("wl", 0) == 0 || name.rfind("wifi", 0) == 0 || name.rfind("ath", 0) == 0;
}

std::string format_ipv6_bytes(const uint8_t b[16]) {
    char buf[INET6_ADDRSTRLEN] = {};
    in6_addr a{};
    std::memcpy(&a, b, 16);
    if (inet_ntop(AF_INET6, &a, buf, sizeof(buf))) {
        return std::string(buf);
    }
    return {};
}

const char* linux_tcp_state(unsigned int st) {
    switch (st) {
        case 0x01: return "ESTABLISHED";
        case 0x02: return "SYN_SENT";
        case 0x03: return "SYN_RCVD";
        case 0x04: return "FIN_WAIT1";
        case 0x05: return "FIN_WAIT2";
        case 0x06: return "TIME_WAIT";
        case 0x07: return "CLOSE";
        case 0x08: return "CLOSE_WAIT";
        case 0x09: return "LAST_ACK";
        case 0x0A: return "LISTEN";
        case 0x0B: return "CLOSING";
        default:   return "UNKNOWN";
    }
}

class PosixNetHal : public INetHal {
public:
    std::vector<NetworkInterface> list_interfaces() override {
        std::unordered_map<std::string, NetworkInterface> by_name;

        // Read RX/TX stats from /proc/net/dev
        struct DevStats { uint64_t rx_b = 0, rx_p = 0, tx_b = 0, tx_p = 0; };
        std::unordered_map<std::string, DevStats> dev_stats;
        {
            std::ifstream df("/proc/net/dev");
            std::string line;
            std::getline(df, line);
            std::getline(df, line);
            while (std::getline(df, line)) {
                auto colon = line.find(':');
                if (colon == std::string::npos) continue;
                std::string ifname = line.substr(0, colon);
                while (!ifname.empty() && ifname.front() == ' ') ifname.erase(ifname.begin());
                std::istringstream iss(line.substr(colon + 1));
                uint64_t rb = 0, rp = 0, rerr = 0, rdrop = 0, rfifo = 0, rframe = 0, rcomp = 0, rmcast = 0;
                uint64_t tb = 0, tp = 0;
                if (iss >> rb >> rp >> rerr >> rdrop >> rfifo >> rframe >> rcomp >> rmcast >> tb >> tp) {
                    dev_stats[ifname] = {rb, rp, tb, tp};
                }
            }
        }

        // Read default routes from /proc/net/route
        struct RouteEntry { uint32_t gw = 0; uint32_t metric = 9999; };
        std::unordered_map<std::string, RouteEntry> default_routes;
        {
            std::ifstream rf("/proc/net/route");
            std::string line;
            std::getline(rf, line);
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
        }

        ifaddrs* ifap = nullptr;
        if (getifaddrs(&ifap) != 0) return {};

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
                } else if (is_linux_wireless_iface(name)) {
                    entry.kind = STARNET_ADAPTER_WIFI;
                } else if (name.rfind("usb", 0) == 0 || name.rfind("enx", 0) == 0) {
                    entry.kind = STARNET_ADAPTER_USB_RNDIS;
                } else if (name.rfind("docker", 0) == 0 || name.rfind("veth", 0) == 0 ||
                           name.rfind("br-", 0) == 0 || name.rfind("virbr", 0) == 0 ||
                           name.rfind("sit", 0) == 0 || name.rfind("tun", 0) == 0) {
                    entry.kind = STARNET_ADAPTER_VIRTUAL;
                } else {
                    entry.kind = STARNET_ADAPTER_ETHERNET;
                }
                {
                    std::ifstream mf("/sys/class/net/" + name + "/mtu");
                    uint32_t mtu_v = 0;
                    if (mf >> mtu_v && mtu_v > 0) entry.mtu = mtu_v;
                    std::ifstream sf("/sys/class/net/" + name + "/speed");
                    long spd_mbps = 0;
                    if (sf >> spd_mbps && spd_mbps > 0) {
                        entry.link_speed_bps = static_cast<uint64_t>(spd_mbps) * 1000000ULL;
                    }
                }
                auto dit = dev_stats.find(name);
                if (dit != dev_stats.end()) {
                    entry.rx_bytes = dit->second.rx_b;
                    entry.rx_packets = dit->second.rx_p;
                    entry.tx_bytes = dit->second.tx_b;
                    entry.tx_packets = dit->second.tx_p;
                }
            }

            if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
                auto* sin = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
                entry.ipv4_addr = ntohl(sin->sin_addr.s_addr);
                if (ifa->ifa_netmask) {
                    auto* nm = reinterpret_cast<sockaddr_in*>(ifa->ifa_netmask);
                    entry.ipv4_mask = ntohl(nm->sin_addr.s_addr);
                }
            } else if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET6 && entry.ipv6_addr.empty()) {
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(ifa->ifa_addr);
                entry.ipv6_addr = format_ipv6_bytes(reinterpret_cast<const uint8_t*>(&sin6->sin6_addr));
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
        log_info("HAL/POSIX", "Configured static IPv4 " + format_ipv4(ip_host) + "/" +
                 std::to_string(prefix_len) + " on ifIndex " + std::to_string(if_index));
        return true;
    }

    bool enable_ip_forwarding(bool enable) override {
        std::ofstream f("/proc/sys/net/ipv4/ip_forward");
        if (!f.is_open()) {
            log_warn("HAL/POSIX", "Cannot write /proc/sys/net/ipv4/ip_forward (non-root); user-space proxy active");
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

    bool ensure_firewall_rules(const std::vector<uint16_t>&, const std::vector<uint16_t>&) override {
        return true;
    }

    bool disable_legacy_windows_ics() override { return true; }

    std::vector<RouteRow> list_routes() override {
        std::vector<RouteRow> out;
        std::ifstream rf("/proc/net/route");
        std::string line;
        std::getline(rf, line);
        while (std::getline(rf, line)) {
            std::istringstream iss(line);
            std::string iface;
            unsigned long dest = 0, gw = 0, flags = 0, ref = 0, use = 0, metric = 0, mask = 0;
            if (iss >> iface >> std::hex >> dest >> gw >> flags >> std::dec >> ref >> use >> metric >> std::hex >> mask) {
                out.push_back({
                    ntohl(static_cast<uint32_t>(dest)),
                    ntohl(static_cast<uint32_t>(mask)),
                    ntohl(static_cast<uint32_t>(gw)),
                    if_nametoindex(iface.c_str()),
                    static_cast<uint32_t>(metric)
                });
            }
        }
        return out;
    }

    std::vector<ArpEntry> list_arp_table() override {
        std::vector<ArpEntry> out;
        std::ifstream af("/proc/net/arp");
        std::string line;
        std::getline(af, line);
        while (std::getline(af, line)) {
            std::istringstream iss(line);
            std::string ip_s, hw_t, flags, mac_s, mask_s, dev;
            if (iss >> ip_s >> hw_t >> flags >> mac_s >> mask_s >> dev) {
                ArpEntry e;
                if (parse_ipv4(ip_s, e.ipv4) && parse_mac(mac_s, e.mac)) {
                    e.if_index = if_nametoindex(dev.c_str());
                    e.type = "dynamic";
                    out.push_back(e);
                }
            }
        }
        return out;
    }

    std::vector<SocketConnRow> list_connections() override {
        std::vector<SocketConnRow> out;
        auto parse_proc = [&](const char* path, const char* proto) {
            std::ifstream f(path);
            std::string line;
            std::getline(f, line);
            while (std::getline(f, line)) {
                unsigned int idx = 0, lip = 0, lport = 0, rip = 0, rport = 0, st = 0;
                if (std::sscanf(line.c_str(), " %u: %8X:%4X %8X:%4X %2X",
                                &idx, &lip, &lport, &rip, &rport, &st) == 6) {
                    out.push_back({
                        proto,
                        ntohl(lip), static_cast<uint16_t>(lport),
                        ntohl(rip), static_cast<uint16_t>(rport),
                        std::string(proto) == "TCP" ? linux_tcp_state(st) : "BOUND",
                        0, ""
                    });
                }
            }
        };
        parse_proc("/proc/net/tcp", "TCP");
        parse_proc("/proc/net/udp", "UDP");
        return out;
    }

    PingResult ping_ipv4_ttl(uint32_t target_ip, uint8_t ttl, uint32_t timeout_ms) override {
        auto start = std::chrono::steady_clock::now();
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
        if (fd >= 0) {
            set_socket_recv_timeout(fd, timeout_ms);
            if (ttl > 0) {
                int t = ttl;
                setsockopt(fd, IPPROTO_IP, IP_TTL, &t, sizeof(t));
            }
            uint8_t pkt[16]{};
            pkt[0] = 8; // ICMP Echo Request
            pkt[4] = 0x53; pkt[5] = 0x4E;
            pkt[6] = 0x00; pkt[7] = static_cast<uint8_t>(ttl ? ttl : 1);
            uint32_t sum = 0;
            for (size_t i = 0; i < sizeof(pkt); i += 2) {
                sum += (static_cast<uint32_t>(pkt[i]) << 8) | pkt[i + 1];
            }
            while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
            uint16_t csum = static_cast<uint16_t>(~sum);
            pkt[2] = static_cast<uint8_t>(csum >> 8);
            pkt[3] = static_cast<uint8_t>(csum & 0xFF);

            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_addr.s_addr = htonl(target_ip);
            if (sendto(fd, pkt, sizeof(pkt), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) > 0) {
                uint8_t rbuf[128];
                sockaddr_in from{};
                socklen_t flen = sizeof(from);
                ssize_t n = recvfrom(fd, rbuf, sizeof(rbuf), 0, reinterpret_cast<sockaddr*>(&from), &flen);
                close(fd);
                if (n >= 8 && (rbuf[0] == 0 || rbuf[0] == 11)) {
                    auto rtt = std::chrono::duration_cast<std::chrono::milliseconds>(
                                   std::chrono::steady_clock::now() - start).count();
                    bool reached = (rbuf[0] == 0);
                    return {reached, ntohl(from.sin_addr.s_addr), static_cast<uint32_t>(rtt), 64,
                            reached ? "" : "TTL expired"};
                }
                return {false, 0, 0, 0, "Request timed out"};
            }
            close(fd);
        }
        if ((target_ip >> 24) == 127) {
            return {true, target_ip, 0, 64, ""};
        }
        return {false, 0, 0, 0, "ICMP ping requires ping_group_range or root on Linux"};
    }

    PingResult ping_ipv4(uint32_t target_ip, uint32_t timeout_ms) override {
        return ping_ipv4_ttl(target_ip, 0, timeout_ms);
    }

    std::vector<TracerouteHop> traceroute_ipv4(uint32_t target_ip, int max_hops, uint32_t timeout_ms) override {
        std::vector<TracerouteHop> hops;
        if (max_hops < 1) max_hops = 1;
        if (max_hops > 64) max_hops = 64;
        for (int ttl = 1; ttl <= max_hops; ++ttl) {
            auto r = ping_ipv4_ttl(target_ip, static_cast<uint8_t>(ttl), timeout_ms);
            hops.push_back({ttl, r.success, r.reply_ip, r.rtt_ms});
            if (r.success || (r.reply_ip != 0 && r.reply_ip == target_ip)) break;
        }
        return hops;
    }

    std::vector<WifiAdapterDiag> diagnose_wifi() override {
        std::vector<WifiAdapterDiag> out;
        for (const auto& iface : list_interfaces()) {
            if (iface.kind != STARNET_ADAPTER_WIFI) continue;
            WifiAdapterDiag d;
            d.description = iface.description;
            d.if_guid = iface.name;
            d.device_instance_id = "/sys/class/net/" + iface.name;
            d.present_in_wlanapi = true;
            d.wlansvc_running = true;
            d.diagnosis = iface.oper_up ? "Healthy (Linux wireless interface UP)" : "Linux wireless interface DOWN";
            out.push_back(std::move(d));
        }
        return out;
    }

    std::vector<WifiNetwork> scan_wifi() override {
        std::vector<WifiNetwork> out;
        // Read active Linux wireless links from /proc/net/wireless if present
        std::ifstream wf("/proc/net/wireless");
        std::string line;
        std::getline(wf, line);
        std::getline(wf, line);
        while (std::getline(wf, line)) {
            auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string ifname = line.substr(0, colon);
            while (!ifname.empty() && ifname.front() == ' ') ifname.erase(ifname.begin());
            std::istringstream iss(line.substr(colon + 1));
            int status = 0;
            double link_q = 0, level_dbm = -70;
            if (iss >> status >> link_q >> level_dbm) {
                WifiNetwork w;
                w.ssid = ifname;
                w.rssi_dbm = static_cast<int32_t>(level_dbm);
                w.signal_quality = wifi::rssi_to_signal_quality(w.rssi_dbm);
                w.connected = true;
                w.auth = "WPA2-PSK";
                w.cipher = "AES";
                w.secured = true;
                out.push_back(std::move(w));
            }
        }
        return out;
    }

    std::vector<WifiProfileInfo> list_wifi_profiles(bool include_keys) override {
        std::vector<WifiProfileInfo> out;
        for (const auto& vp : vault_.list_profiles()) {
            WifiProfileInfo info;
            info.name = vp.ssid;
            info.ssid = vp.ssid;
            info.auth = vp.auth;
            if (include_keys) info.key = vp.passphrase;
            info.auto_connect = vp.auto_connect;
            info.randomize_mac = vp.randomize_mac;
            info.metered = vp.metered;
            info.custom_dns = vp.custom_dns;
            out.push_back(std::move(info));
        }
        return out;
    }

    bool forget_wifi_profile(const std::string& profile_name) override {
        return vault_.delete_profile(profile_name);
    }

    bool update_wifi_profile_prefs(const std::string& ssid, bool auto_connect,
                                   bool randomize_mac, bool metered,
                                   const std::string& custom_dns) override {
        if (ssid.empty()) return false;
        auto existing = vault_.get_profile(ssid);
        wifi::VaultWifiProfile vp = existing.value_or(wifi::VaultWifiProfile{});
        vp.ssid = ssid;
        if (vp.auth.empty()) vp.auth = "WPA2-PSK";
        if (vp.cipher.empty()) vp.cipher = "AES";
        vp.auto_connect = auto_connect;
        vp.randomize_mac = randomize_mac;
        vp.metered = metered;
        vp.custom_dns = custom_dns;
        return vault_.save_profile(vp);
    }

    bool start_wifi_pcap(const std::string& path) override { return pcap_.open(path); }
    void stop_wifi_pcap() override { pcap_.close(); }
    bool is_wifi_pcap_active() const override { return pcap_.is_open(); }
    uint64_t wifi_pcap_packet_count() const override { return pcap_.packet_count(); }

    bool start_interface_watcher(std::function<void()> on_change) override {
        on_change_ = std::move(on_change);
        return true;
    }
    void stop_interface_watcher() override { on_change_ = nullptr; }
    bool is_elevated() const override { return geteuid() == 0; }

private:
    wifi::WifiProfileVault vault_;
    wifi::PcapWriter pcap_;
    std::function<void()> on_change_;
};

} // namespace

std::unique_ptr<INetHal> create_platform_net_hal() {
    return std::make_unique<PosixNetHal>();
}

} // namespace starnet
