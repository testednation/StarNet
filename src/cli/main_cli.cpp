#include "starnet/config.hpp"
#include "starnet/dll_swap_manager.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/kvm_engine.hpp"
#include "starnet/mesh_overlay.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/netstack_shim.h"
#include "starnet/peripheral_engine.hpp"
#include "starnet/qr_code.hpp"
#include "starnet/service_host.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/wifi_80211_protocol.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <map>
#include <sstream>
#include <string>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#endif

namespace {

std::string executable_dir(const char* argv0) {
#ifdef _WIN32
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        int u = WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
        if (u > 1) {
            std::string s(static_cast<size_t>(u - 1), '\0');
            WideCharToMultiByte(CP_UTF8, 0, buf, -1, s.data(), u, nullptr, nullptr);
            auto pos = s.find_last_of("\\/");
            return (pos == std::string::npos) ? "." : s.substr(0, pos);
        }
    }
#endif
    std::string s = argv0 ? argv0 : ".";
    auto pos = s.find_last_of("\\/");
    return (pos == std::string::npos) ? "." : s.substr(0, pos);
}

std::string to_lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string default_proxy_for_dll(const std::string& exe_dir, const std::string& target_or_name) {
    auto slash = target_or_name.find_last_of("\\/");
    std::string base = to_lower_copy((slash == std::string::npos) ? target_or_name : target_or_name.substr(slash + 1));
#ifdef _WIN32
    constexpr char kSep = '\\';
#else
    constexpr char kSep = '/';
#endif
    if (base == "wlanapi.dll")  return exe_dir + kSep + "starnet_wlanapi_proxy.dll";
    if (base == "dnsapi.dll")   return exe_dir + kSep + "starnet_dnsapi_proxy.dll";
    if (base == "iphlpapi.dll") return exe_dir + kSep + "starnet_iphlpapi_proxy.dll";
    if (base == "ws2_32.dll")   return exe_dir + kSep + "starnet_ws2_32_proxy.dll";
    return "";
}

void print_help() {
    std::cout << "StarNet CLI v" << STARNET_VERSION_STR << " — Zero-Dependency Windows Networking Stack\n"
              << "Usage: starnet [--ipc <endpoint>] [--pin <pin>] <command> [args...]\n\n"
              << "Autonomous Zero-MS-Service Wi-Fi (Direct \\\\.\\Ndisuio 802.11 + WPA2/WPA3-SAE):\n"
              << "  wifi [scan]                        Scan nearby Wi-Fi (band, channel, Wi-Fi 6E/7, auth)\n"
              << "  wifi connect <ssid> [pass] [--auth <open|wpa2|wpa3>] [--hidden] [--direct]\n"
              << "                                     Connect via StarNet Direct 802.11 / WlanAPI\n"
              << "  wifi connect-eap <ssid> <user> <pass> [--ttls|--peap] [--ca <thumb>] [--wpa3]\n"
              << "                                     Connect to 802.1X Enterprise Wi-Fi (eduroam/RADIUS)\n"
              << "  wifi test-hardware                 Run 7-tier Wi-Fi adapter & driver self-test matrix\n"
              << "  wifi mode [auto|direct|wlanapi]    Get or switch Wi-Fi engine mode\n"
              << "  wifi takeover [--keep-wlansvc]     Switch to pure Direct 802.11 & optionally stop WlanSvc\n"
              << "  wifi channels                      Analyze 2.4/5/6 GHz congestion & cleanest channels\n"
              << "  wifi autoroam <on|off>             Toggle autonomous Direct 802.11 auto-connect/roaming\n"
              << "  wifi pcap <start <file>|stop>      Capture raw L2 EAPOL/DHCP frames to Wireshark .pcap\n"
              << "  wifi mac <random|restore|MAC>      Randomize or restore Wi-Fi adapter MAC address\n"
              << "  wifi disconnect                    Disconnect active Wi-Fi session\n"
              << "  wifi profiles [--keys]             List saved Wi-Fi profiles (optionally show keys)\n"
              << "  wifi forget <ssid>                 Delete a saved Wi-Fi profile\n"
              << "  wifi qr [ssid]                     Render scannable Wi-Fi QR code in terminal\n"
              << "  wifi diag                          Diagnose Win11 Code 10/43/45, WlanSvc & Direct NDIS\n"
              << "  wifi rescue [--soft]               Auto-revive disappeared/crashed Win11 Wi-Fi adapter\n"
              << "  wifi harden <on|off>               Disable/restore Win11 Wi-Fi power-off (PnPCapabilities)\n"
              << "  hotspot start <ssid> <pass>        Start Mobile Hotspot (Win10/11 WinRT + Win7 HostedNet)\n"
              << "  hotspot stop                       Stop Mobile Hotspot\n\n"
              << "1:1 Windows Networking Stack Parity, Explorer Integration & Repair:\n"
              << "  adapters                           Verify all detected network & Wi-Fi adapters\n"
              << "  shell <install|uninstall|open>     Register/open Windows Explorer StarNet Network namespace\n"
              << "  mount <unc_or_url> <drive_letter>  Map peer SMB2/WebDAV share to drive letter (e.g. Z:)\n"
              << "  unmount <drive_letter>             Disconnect mapped network drive\n"
              << "  ipconfig                           Show all adapters (IPv4/IPv6, MAC, GW, 64-bit RX/TX)\n"
              << "  ping <host_or_ip> [count]          Native ICMP Echo ping\n"
              << "  traceroute <host_or_ip> [max_hops] Native ICMP TTL traceroute\n"
              << "  arp                                Show live ARP neighbor table\n"
              << "  route                              Show live IPv4 routing table\n"
              << "  netstat [-p]                       Active TCP/UDP sockets (-p includes PID & Process)\n"
              << "  nslookup <name>                    Resolve hostname via StarNet DNS / OS resolver\n"
              << "  flushdns                           Flush StarNet DNS cache & Windows resolver cache\n"
              << "  captive                            Detect Wi-Fi captive portal login URL\n"
              << "  adapter <enable|disable> <name>    Enable/disable network adapter via native PnP\n"
              << "  adapter renew [if_index]           Renew DHCP lease natively\n"
              << "  adapter dns <name> <ip1,ip2|auto>  Set adapter DNS servers or restore DHCP Auto\n"
              << "  net-reset                          Full native stack reset (DNS/ARP/DHCP/WlanSvc)\n"
              << "  wol <peer_name | mac_addr>         Send Wake-on-LAN magic packet\n"
              << "  speedtest <ip> [mb]                Run direct LAN download/upload throughput test\n"
              << "  doctor [--export <bundle.txt>]     Inspect or export sanitized support diagnostic bundle\n"
              << "  update [--check]                   Check GitHub Releases for newer StarNet versions\n\n"
              << "Transactional DLL Rename/Replace, Per-App QoS/Firewall & Uninstall Rollback:\n"
              << "  swap status                        List active DLL replacements & verify SHA-256\n"
              << "  swap verify [--repair]             Detect Windows Update overwrites & optionally re-apply\n"
              << "  swap apply <dll> [--proxy <file>] [--rename-to <name>] [--dir <dir>|--wow64|--both]\n"
              << "  swap restore <dll | --all>         Reverse replacement(s) & restore exact original(s)\n"
              << "  swap app-bind <app_dir> [--bind-ip <ip>] [--lan-only] [--proxy <ip:port>] [--max-kbps <N>] [--block-all]\n"
              << "  swap app-unbind <app_dir>          Remove per-app split-tunnel policy\n\n"
              << "Encrypted DNS, Ad-Blocker, Security Guard, Encrypted Mesh, KVM, Backup & Web UI:\n"
              << "  dns <map <fqdn> <ip>|unmap <fqdn>|list>            Custom local A/AAAA DNS records\n"
              << "  dnscrypt <status|on [sdns://...|https://...]|off>  Zero-dep DNSCrypt v2 / DoH\n"
              << "  adblock <status|on|off|add|del|allow|deny|load <file>|log>\n"
              << "  security <status|alerts|clear>                     Rogue AP / Evil-Twin & ARP Spoof Guard\n"
              << "  mesh <status|keygen|start|nat|add|socks5|tunnel|punch|relay>\n"
              << "  kvm <status|start [port]|move <ip> <dx> <dy>|key <ip> <vk>>\n"
              << "  backup <file.snbak> <passphrase>   Export encrypted StarNet vault & config bundle\n"
              << "  restore <file.snbak> <passphrase>  Restore encrypted StarNet backup bundle\n"
              << "  lan [scan]                         Detect ALL devices on LAN (StarNet, LocalSend, Phones, mDNS, ARP)\n"
              << "  drop <file> [--to <device>]        Instant AirDrop/QR share to any LAN device (or direct push)\n"
              << "  drop <list|clear>                  List or clear active Instant Drop download links\n"
              << "  status | peers | leases | dns | shares | devices | reconcile\n"
              << "  pin <set <pin> | clear>            Set/clear LAN Pairing PIN for write/clipboard protection\n"
              << "  share-add <name> <path> [ro|rw]    Export a folder live over WebDAV & SMB2\n"
              << "  portforward <list | add <tcp|udp> <lp> <ip> <tp> | del <id>>\n"
              << "  clipboard <get | set <text...> | history>\n"
              << "  remote-devices <ip> [port] | print <ip> <device_id> <file>\n"
              << "  download <ip> <url_path> <out>     Streaming multi-GB download from peer\n"
              << "  upload <ip> <url_path> <in>        Streaming multi-GB upload to peer\n";
}

int run_ipconfig() {
    auto hal = starnet::create_platform_net_hal();
    auto ifaces = hal->list_interfaces();
    std::cout << "StarNet IP Configuration (v" << STARNET_VERSION_STR << ")\n\n";
    for (const auto& i : ifaces) {
        std::cout << "Adapter [" << i.if_index << "] " << i.friendly_name
                  << (i.oper_up ? " (UP)" : " (DOWN)") << "\n"
                  << "  Description : " << i.description << "\n"
                  << "  MAC Address : " << starnet::format_mac(i.mac) << "\n"
                  << "  DHCP Enabled: " << (i.dhcp_enabled ? "Yes" : "No") << "\n"
                  << "  IPv4 Address: " << starnet::format_ipv4(i.ipv4_addr)
                  << " / " << starnet::format_ipv4(i.ipv4_mask) << "\n";
        if (!i.ipv6_addr.empty()) {
            std::cout << "  IPv6 Address: " << i.ipv6_addr << "\n";
        }
        std::cout << "  Gateway     : " << (i.has_default_gateway ? starnet::format_ipv4(i.ipv4_gateway) : "-") << "\n"
                  << "  MTU / Metric: " << i.mtu << " / " << i.metric << "\n"
                  << "  Traffic     : RX " << i.rx_bytes << " B (" << i.rx_packets << " pkts), TX "
                  << i.tx_bytes << " B (" << i.tx_packets << " pkts)\n\n";
    }
    return 0;
}

bool resolve_host_ipv4(const std::string& host, uint32_t& ip) {
    if (starnet::parse_ipv4(host, ip)) return true;
    starnet_shim_init(STARNET_DNS_PORT);
    return starnet_shim_resolve_ipv4(host.c_str(), &ip) == STARNET_OK;
}

int run_ping(const std::string& host, int count) {
    uint32_t ip = 0;
    if (!resolve_host_ipv4(host, ip)) {
        std::cerr << "Could not resolve host: " << host << "\n";
        return 1;
    }
    auto hal = starnet::create_platform_net_hal();
    std::cout << "Pinging " << host << " [" << starnet::format_ipv4(ip) << "] with 32 bytes of data:\n";
    int ok_count = 0;
    for (int i = 0; i < count; ++i) {
        auto r = hal->ping_ipv4(ip, 1500);
        if (r.success) {
            ++ok_count;
            std::cout << "Reply from " << starnet::format_ipv4(r.reply_ip)
                      << ": bytes=32 time=" << r.rtt_ms << "ms TTL=" << static_cast<int>(r.ttl) << "\n";
        } else {
            std::cout << "Ping failed: " << r.error << "\n";
        }
    }
    std::cout << "\nPackets: Sent = " << count << ", Received = " << ok_count
              << ", Lost = " << (count - ok_count) << "\n";
    return ok_count > 0 ? 0 : 1;
}

int run_traceroute(const std::string& host, int max_hops) {
    uint32_t ip = 0;
    if (!resolve_host_ipv4(host, ip)) {
        std::cerr << "Could not resolve host: " << host << "\n";
        return 1;
    }
    auto hal = starnet::create_platform_net_hal();
    std::cout << "Tracing route to " << host << " [" << starnet::format_ipv4(ip)
              << "] over a maximum of " << max_hops << " hops:\n";
    auto hops = hal->traceroute_ipv4(ip, max_hops, 1200);
    for (const auto& h : hops) {
        std::cout << "  " << std::setw(2) << h.ttl << "  ";
        if (h.ip != 0) {
            std::cout << std::setw(5) << h.rtt_ms << " ms  " << starnet::format_ipv4(h.ip)
                      << (h.reached ? "  [Reached]" : "") << "\n";
        } else {
            std::cout << "    *     Request timed out.\n";
        }
    }
    return 0;
}

int run_arp() {
    auto hal = starnet::create_platform_net_hal();
    auto rows = hal->list_arp_table();
    std::cout << "Interface  Internet Address      Physical Address    Type\n";
    for (const auto& r : rows) {
        std::cout << std::left << std::setw(11) << r.if_index
                  << std::setw(22) << starnet::format_ipv4(r.ipv4)
                  << std::setw(20) << starnet::format_mac(r.mac)
                  << r.type << "\n";
    }
    return 0;
}

int run_route() {
    auto hal = starnet::create_platform_net_hal();
    auto rows = hal->list_routes();
    std::cout << "Network Destination   Netmask               Gateway               IfIdx  Metric\n";
    for (const auto& r : rows) {
        std::cout << std::left << std::setw(22) << starnet::format_ipv4(r.dest)
                  << std::setw(22) << starnet::format_ipv4(r.mask)
                  << std::setw(22) << starnet::format_ipv4(r.next_hop)
                  << std::setw(7) << r.if_index
                  << r.metric << "\n";
    }
    return 0;
}

int run_netstat(bool show_procs) {
    auto hal = starnet::create_platform_net_hal();
    auto rows = hal->list_connections();
    if (show_procs) {
        std::cout << "Proto  Local Address           Foreign Address         State        PID     Process\n";
    } else {
        std::cout << "Proto  Local Address           Foreign Address         State\n";
    }
    for (const auto& r : rows) {
        std::string loc = starnet::format_ipv4(r.local_ip) + ":" + std::to_string(r.local_port);
        std::string rem = (r.protocol == "UDP") ? "*:*"
                          : (starnet::format_ipv4(r.remote_ip) + ":" + std::to_string(r.remote_port));
        std::cout << std::left << std::setw(7) << r.protocol
                  << std::setw(24) << loc
                  << std::setw(24) << rem;
        if (show_procs) {
            std::cout << std::setw(13) << r.state
                      << std::setw(8) << r.pid
                      << (r.process_name.empty() ? "-" : r.process_name) << "\n";
        } else {
            std::cout << r.state << "\n";
        }
    }
    return 0;
}

int run_doctor(const std::string& export_path = "") {
    auto hal = starnet::create_platform_net_hal();
    auto cfg = starnet::Config::load_default();
    auto ifaces = hal->list_interfaces();
    auto topo = starnet::NatIcsEngine::plan_topology(ifaces, cfg);

    std::ostringstream oss;
    oss << "StarNet Diagnostics & Support Bundle (v" << STARNET_VERSION_STR << ")\n";
    oss << "  Elevated (Admin/Root): " << (hal->is_elevated() ? "YES" : "NO (run elevated for full ICS/DHCP/DNS)") << "\n";
    oss << "  Detected Adapters:     " << ifaces.size() << "\n";
    for (const auto& i : ifaces) {
        oss << "    [" << i.if_index << "] " << i.friendly_name
            << "  up=" << (i.oper_up ? "yes" : "no")
            << "  ip=" << starnet::format_ipv4(i.ipv4_addr)
            << (i.ipv6_addr.empty() ? "" : ("  ip6=" + i.ipv6_addr))
            << "  gw=" << (i.has_default_gateway ? starnet::format_ipv4(i.ipv4_gateway) : "-")
            << "  mac=" << starnet::format_mac(i.mac)
            << "  metric=" << i.metric << "\n";
    }
    oss << "  Planned WAN Upstream:  "
        << (topo.wan ? (topo.wan->friendly_name + " (" + starnet::format_ipv4(topo.wan->ipv4_addr) + ")") : "none")
        << "\n";
    oss << "  Planned Shared LANs:   " << topo.lan_shared.size() << "\n";
    for (const auto& l : topo.lan_shared) {
        oss << "    - " << l.friendly_name << " -> " << starnet::format_ipv4(topo.gateway_ip)
            << "/" << static_cast<int>(topo.prefix_len) << "\n";
    }
    auto wdiags = hal->diagnose_wifi();
    if (!wdiags.empty()) {
        oss << "  Wi-Fi Hardware Health:\n";
        for (const auto& d : wdiags) {
            oss << "    - " << d.description << ": " << d.diagnosis
                << " (Hardened=" << (d.pnp_power_hardened ? "yes" : "no") << ")\n";
        }
    }
    auto hw = hal->test_wifi_hardware();
    oss << "  Wi-Fi Hardware Probe Matrix:\n";
    for (const auto& r : hw) {
        oss << "    [" << (r.passed ? "PASS" : "FAIL") << "] " << r.layer << " — " << r.detail << "\n";
    }
    if (!export_path.empty()) {
        auto routes = hal->list_routes();
        auto arps = hal->list_arp_table();
        oss << "  Routes (" << routes.size() << "):\n";
        for (size_t k = 0; k < std::min<size_t>(routes.size(), 32); ++k) {
            oss << "    " << starnet::format_ipv4(routes[k].dest) << "/" << starnet::format_ipv4(routes[k].mask)
                << " via " << starnet::format_ipv4(routes[k].next_hop) << " if=" << routes[k].if_index << "\n";
        }
        oss << "  ARP Neighbors (" << arps.size() << "):\n";
        for (size_t k = 0; k < std::min<size_t>(arps.size(), 32); ++k) {
            oss << "    " << starnet::format_ipv4(arps[k].ipv4) << " -> " << starnet::format_mac(arps[k].mac) << "\n";
        }
        std::ofstream of(export_path, std::ios::trunc);
        if (!of.good()) {
            std::cerr << "Failed to write support bundle to " << export_path << "\n";
            return 1;
        }
        of << oss.str();
        std::cout << "OK: Exported sanitized StarNet support bundle (" << oss.str().size()
                  << " bytes) to " << export_path << "\n";
        return 0;
    }
    std::cout << oss.str();
    return 0;
}

int run_wifi(int argc, char* argv[], int arg_idx, const std::string& endpoint) {
    std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "scan";
    auto hal = starnet::create_platform_net_hal();

    if (sub == "scan") {
        // Prefer StarNetService IPC (bypasses Win11 24H2 Location privacy lockout!)
        std::vector<starnet::WifiNetwork> nets;
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-scan-raw active")) {
            std::istringstream iss(*resp);
            std::string line;
            while (std::getline(iss, line)) {
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty()) continue;
                std::vector<std::string> p;
                std::stringstream ss(line);
                std::string tok;
                while (std::getline(ss, tok, '|')) p.push_back(tok);
                if (p.size() >= 10) {
                    starnet::WifiNetwork w;
                    w.ssid = starnet::ipc_hex_decode(p[0]);
                    w.signal_quality = static_cast<uint32_t>(std::stoul(p[1]));
                    w.auth = p[2];
                    w.cipher = p[3];
                    w.secured = (p[4] == "1");
                    w.connected = (p[5] == "1");
                    w.has_profile = (p[6] == "1");
                    w.band = p[7];
                    w.channel = static_cast<uint32_t>(std::stoul(p[8]));
                    w.bssid = p[9];
                    nets.push_back(std::move(w));
                }
            }
        }
        if (nets.empty()) {
            hal->trigger_wifi_scan();
            nets = hal->scan_wifi();
        }
        if (nets.empty()) {
            std::cout << "No Wi-Fi networks found.\n"
                      << "Tip: If Windows 11 made Wi-Fi disappear, run 'starnet wifi diag' or 'starnet wifi rescue'.\n";
            return 0;
        }
        std::cout << "SSID                             Sig   Band    Ch   Auth       Status\n";
        for (const auto& n : nets) {
            std::string st = n.connected ? "Connected" : (n.has_profile ? "Saved" : "-");
            std::cout << std::left << std::setw(33) << n.ssid
                      << std::setw(6) << (std::to_string(n.signal_quality) + "%")
                      << std::setw(8) << (n.band.empty() ? "-" : n.band)
                      << std::setw(5) << (n.channel ? std::to_string(n.channel) : "-")
                      << std::setw(11) << n.auth
                      << st << "\n";
        }
        return 0;
    }

    if (sub == "connect") {
        if (arg_idx + 2 >= argc) {
            std::cerr << "Usage: starnet wifi connect <ssid> [passphrase] [--auth <open|wpa2|wpa3>] [--hidden]\n";
            return 1;
        }
        std::string ssid = argv[arg_idx + 2];
        std::string pass;
        std::string auth;
        bool hidden = false;
        bool direct_only = false;
        for (int i = arg_idx + 3; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--hidden") hidden = true;
            else if (a == "--direct") direct_only = true;
            else if (a == "--auth" && i + 1 < argc) auth = argv[++i];
            else if (pass.empty()) pass = a;
        }
        if (direct_only) {
            starnet::IpcClient::send_command(endpoint, "wifi-mode direct");
            hal->set_wifi_engine_mode(starnet::WifiEngineMode::DirectOnly);
        }
        std::ostringstream ipc_cmd;
        ipc_cmd << "wifi-connect-hex " << starnet::ipc_hex_encode(ssid) << " "
                << (pass.empty() ? "-" : starnet::ipc_hex_encode(pass)) << " "
                << (auth.empty() ? "-" : auth) << " " << (hidden ? 1 : 0);
        if (auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str())) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        auto r = hal->connect_wifi(ssid, pass, auth, hidden);
        std::cout << (r.ok ? "OK: " : "ERR: ") << r.message << "\n";
        return r.ok ? 0 : 1;
    }

    if (sub == "mode") {
        std::string m = (arg_idx + 2 < argc) ? argv[arg_idx + 2] : "";
        if (auto resp = starnet::IpcClient::send_command(endpoint, m.empty() ? "wifi-mode" : ("wifi-mode " + m))) {
            std::cout << *resp;
            return 0;
        }
        if (m == "direct") hal->set_wifi_engine_mode(starnet::WifiEngineMode::DirectOnly);
        else if (m == "wlanapi") hal->set_wifi_engine_mode(starnet::WifiEngineMode::WlanApiFirst);
        else if (m == "auto") hal->set_wifi_engine_mode(starnet::WifiEngineMode::Auto);
        std::cout << "Wi-Fi Engine Mode: " << starnet::wifi_engine_mode_name(hal->wifi_engine_mode())
                  << " (Direct 802.11 NDISUIO: " << (hal->is_direct_wifi_available() ? "READY" : "UNAVAILABLE") << ")\n";
        return 0;
    }

    if (sub == "takeover") {
        bool keep_ms = (arg_idx + 2 < argc && std::string(argv[arg_idx + 2]) == "--keep-wlansvc");
        if (auto resp = starnet::IpcClient::send_command(endpoint, keep_ms ? "wifi-takeover keep" : "wifi-takeover stop")) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        bool ok = hal->takeover_wifi_direct(!keep_ms);
        std::cout << (ok ? "OK: StarNet Direct 802.11 takeover active (Zero MS WlanSvc dependency)\n"
                         : "ERR: Direct 802.11 takeover failed (run as Administrator)\n");
        return ok ? 0 : 1;
    }

    if (sub == "channels") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-channels")) {
            std::cout << *resp;
            return 0;
        }
        auto rep = starnet::wifi::analyze_channel_congestion(hal->scan_wifi());
        std::cout << "Recommended Cleanest Channels: 2.4GHz=Ch" << rep.best_24ghz_channel
                  << "  5GHz=Ch" << rep.best_5ghz_channel
                  << "  6GHz=Ch" << rep.best_6ghz_channel << "\n";
        for (const auto& c : rep.channels) {
            if (c.ap_count == 0 && !c.recommended) continue;
            std::cout << "  " << c.band << " Ch" << c.channel << "  APs=" << c.ap_count
                      << "  congestion=" << c.score << "/100" << (c.recommended ? "  [BEST]" : "") << "\n";
        }
        return 0;
    }

    if (sub == "autoroam") {
        std::string opt = (arg_idx + 2 < argc) ? argv[arg_idx + 2] : "status";
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-autoroam " + opt)) {
            std::cout << *resp;
            return 0;
        }
        if (opt == "on" || opt == "1") hal->set_wifi_auto_roam(true);
        else if (opt == "off" || opt == "0") hal->set_wifi_auto_roam(false);
        std::cout << "Wi-Fi Auto-Roam: " << (hal->is_wifi_auto_roam() ? "ON\n" : "OFF\n");
        return 0;
    }

    if (sub == "pcap") {
        std::string act = (arg_idx + 2 < argc) ? argv[arg_idx + 2] : "status";
        std::string path = (arg_idx + 3 < argc) ? argv[arg_idx + 3] : "";
        std::string ipc = "wifi-pcap " + act + (path.empty() ? "" : (" " + path));
        if (auto resp = starnet::IpcClient::send_command(endpoint, ipc)) {
            std::cout << *resp;
            return 0;
        }
        std::cout << "PCAP capture requires running starnetd daemon.\n";
        return 1;
    }

    if (sub == "mac") {
        std::string val = (arg_idx + 2 < argc) ? argv[arg_idx + 2] : "";
        if (val.empty()) {
            std::cerr << "Usage: starnet wifi mac <random|restore|AABBCCDDEEFF>\n";
            return 1;
        }
        if (val == "restore") {
            bool ok = hal->set_adapter_mac_override("", "");
            std::cout << (ok ? "Restored original hardware MAC (re-enable adapter to apply).\n" : "Failed to restore MAC (requires Admin).\n");
            return ok ? 0 : 1;
        }
        if (val == "random") {
            uint8_t m[6]{};
            starnet::wifi::fill_secure_random(m, 6);
            m[0] = static_cast<uint8_t>((m[0] & 0xFEu) | 0x02u); // Locally administered unicast
            char buf[16];
            std::snprintf(buf, sizeof(buf), "%02X%02X%02X%02X%02X%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
            val = buf;
        }
        bool ok = hal->set_adapter_mac_override("", val);
        std::cout << (ok ? ("Set Wi-Fi MAC override to " + val + " (cycle adapter to activate).\n")
                         : "Failed to set MAC override (requires Admin).\n");
        return ok ? 0 : 1;
    }

    if (sub == "disconnect") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-disconnect")) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        bool ok = hal->disconnect_wifi();
        std::cout << (ok ? "Disconnected from Wi-Fi.\n" : "Failed to disconnect Wi-Fi.\n");
        return ok ? 0 : 1;
    }

    if (sub == "profiles") {
        bool keys = (arg_idx + 2 < argc && std::string(argv[arg_idx + 2]) == "--keys");
        if (auto resp = starnet::IpcClient::send_command(endpoint, keys ? "wifi-profiles keys" : "wifi-profiles")) {
            std::cout << *resp;
            return 0;
        }
        auto profs = hal->list_wifi_profiles(keys);
        if (profs.empty()) {
            std::cout << "No saved Wi-Fi profiles found.\n";
            return 0;
        }
        for (const auto& p : profs) {
            std::cout << p.name << "  auth=" << (p.auth.empty() ? "-" : p.auth)
                      << "  auto=" << (p.auto_connect ? "yes" : "no");
            if (keys && !p.key.empty()) std::cout << "  key=" << p.key;
            std::cout << "\n";
        }
        return 0;
    }

    if (sub == "forget") {
        if (arg_idx + 2 >= argc) {
            std::cerr << "Usage: starnet wifi forget <ssid>\n";
            return 1;
        }
        std::string ssid = argv[arg_idx + 2];
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-forget-hex " + starnet::ipc_hex_encode(ssid))) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        bool ok = hal->forget_wifi_profile(ssid);
        std::cout << (ok ? "Profile forgotten.\n" : "Failed to delete profile.\n");
        return ok ? 0 : 1;
    }

    if (sub == "diag") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-diag")) {
            std::cout << *resp;
            return 0;
        }
        auto diags = hal->diagnose_wifi();
        if (diags.empty()) {
            std::cout << "No Wi-Fi hardware detected.\n";
            return 0;
        }
        std::cout << "Wi-Fi Engine Mode : " << starnet::wifi_engine_mode_name(hal->wifi_engine_mode())
                  << " (Direct 802.11 NDISUIO: " << (hal->is_direct_wifi_available() ? "READY" : "UNAVAILABLE") << ")\n";
        for (const auto& d : diags) {
            std::cout << "Adapter: " << d.description << "\n"
                      << "  Direct 802.11   : " << (d.ndis_direct_available ? "READY (Zero MS Services)" : "NO (need Admin)") << "\n"
                      << "  WlanSvc Running : " << (d.wlansvc_running ? "YES" : "NO") << "\n"
                      << "  In WlanApi      : " << (d.present_in_wlanapi ? "YES" : "NO") << "\n"
                      << "  PnP Problem Code: " << d.pnp_problem_code << "\n"
                      << "  Radio HW / SW   : " << (d.radio_hw_on ? "ON" : "OFF") << " / " << (d.radio_sw_on ? "ON" : "OFF") << "\n"
                      << "  Win11 Hardened  : " << (d.pnp_power_hardened ? "YES" : "NO") << "\n"
                      << "  Diagnosis       : " << d.diagnosis << "\n";
        }
        return 0;
    }

    if (sub == "rescue") {
        bool soft = (arg_idx + 2 < argc && std::string(argv[arg_idx + 2]) == "--soft");
        if (auto resp = starnet::IpcClient::send_command(endpoint, soft ? "wifi-rescue soft" : "wifi-rescue deep")) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        auto rep = hal->rescue_wifi(!soft);
        std::cout << (rep.ok ? "OK: " : "ERR: ") << rep.summary << "\n";
        for (const auto& s : rep.steps) std::cout << "  - " << s << "\n";
        return rep.ok ? 0 : 1;
    }

    if (sub == "harden") {
        std::string mode = (arg_idx + 2 < argc) ? argv[arg_idx + 2] : "on";
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-harden " + mode)) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        bool enable = (mode != "off" && mode != "0" && mode != "false");
        bool ok = hal->harden_wifi_power_management(enable);
        std::cout << (ok ? "Wi-Fi power management updated.\n" : "Failed (run as Administrator).\n");
        return ok ? 0 : 1;
    }

    if (sub == "qr") {
        std::string ssid = (arg_idx + 2 < argc) ? argv[arg_idx + 2] : "";
        std::string payload;
        if (auto resp = starnet::IpcClient::send_command(
                endpoint, "wifi-qr-hex " + (ssid.empty() ? "-" : starnet::ipc_hex_encode(ssid)))) {
            if (resp->rfind("OK ", 0) == 0) {
                payload = resp->substr(3);
                while (!payload.empty() && (payload.back() == '\n' || payload.back() == '\r')) payload.pop_back();
            }
        }
        if (payload.empty()) {
            if (ssid.empty()) {
                for (const auto& w : hal->scan_wifi()) {
                    if (w.connected) { ssid = w.ssid; break; }
                }
            }
            if (ssid.empty()) {
                std::cerr << "Specify an SSID or connect to Wi-Fi first.\n";
                return 1;
            }
            std::string key, auth = "OPEN";
            for (const auto& p : hal->list_wifi_profiles(true)) {
                if (p.name == ssid || p.ssid == ssid) { key = p.key; auth = p.auth; break; }
            }
            payload = starnet::QrCode::format_wifi_payload(ssid, key, auth, false);
        }
        auto qr = starnet::QrCode::encode_text(payload);
        if (qr.empty()) {
            std::cerr << "Failed to generate QR code.\n";
            return 1;
        }
        std::cout << "Wi-Fi QR Payload: " << payload << "\n\n"
                  << starnet::QrCode::render_unicode_terminal(qr, 2);
        return 0;
    }

    if (sub == "test-hardware" || sub == "hw-test") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wifi-test-hardware")) {
            std::cout << *resp;
            return 0;
        }
        auto rows = hal->test_wifi_hardware();
        int passed = 0;
        for (const auto& r : rows) {
            if (r.passed) ++passed;
            std::cout << "[" << (r.passed ? "PASS" : "FAIL") << "] " << r.layer << " — " << r.detail << "\n";
        }
        std::cout << "Summary: " << passed << "/" << rows.size() << " layer(s) ready.\n";
        return 0;
    }

    if (sub == "connect-eap") {
        if (arg_idx + 4 >= argc) {
            std::cerr << "Usage: starnet wifi connect-eap <ssid> <username> <password> [--peap|--ttls] [--ca <thumb>] [--wpa3] [--hidden]\n";
            return 1;
        }
        starnet::WifiEnterpriseSpec spec{};
        spec.ssid = argv[arg_idx + 2];
        spec.username = argv[arg_idx + 3];
        spec.password = argv[arg_idx + 4];
        for (int i = arg_idx + 5; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--ttls") spec.eap_method = "TTLS";
            else if (a == "--peap") spec.eap_method = "PEAP";
            else if (a == "--wpa3") spec.auth = "WPA3";
            else if (a == "--hidden") spec.hidden = true;
            else if (a == "--ca" && i + 1 < argc) spec.ca_thumbprint = argv[++i];
        }
        std::string ipc = "wifi-connect-eap-hex " + starnet::ipc_hex_encode(spec.ssid) + " " +
                          starnet::ipc_hex_encode(spec.username) + " " +
                          starnet::ipc_hex_encode(spec.password) + " " +
                          spec.eap_method + " " +
                          (spec.ca_thumbprint.empty() ? "-" : spec.ca_thumbprint) + " " +
                          spec.auth + " " + (spec.hidden ? "1" : "0");
        if (auto resp = starnet::IpcClient::send_command(endpoint, ipc)) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        auto r = hal->connect_wifi_enterprise(spec);
        std::cout << (r.ok ? "OK: " : "ERR: ") << r.message << "\n";
        return r.ok ? 0 : 1;
    }

    std::cerr << "Unknown wifi subcommand '" << sub << "'. Run 'starnet --help'.\n";
    return 1;
}

int run_swap(int argc, char* argv[], int arg_idx, const char* argv0) {
    if (arg_idx + 1 >= argc) {
        std::cerr << "Usage:\n"
                  << "  starnet swap status [--state-dir <dir>]\n"
                  << "  starnet swap verify [--repair] [--state-dir <dir>]\n"
                  << "  starnet swap apply <dll_or_path> [--proxy <path>] [--rename-to <name>] [--dir <dir>|--wow64|--both] [--state-dir <dir>]\n"
                  << "  starnet swap restore <dll_or_path | --all> [--state-dir <dir>]\n";
        return 1;
    }

    std::string sub = argv[arg_idx + 1];
    std::string state_dir;
    std::string target_arg;
    std::string proxy_arg;
    std::string rename_to;
    std::string override_dir;
    bool restore_all_flag = false;
    bool repair_flag = false;
    bool both_flag = false;

    for (int i = arg_idx + 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--state-dir" && i + 1 < argc) {
            state_dir = argv[++i];
        } else if (a == "--proxy" && i + 1 < argc) {
            proxy_arg = argv[++i];
        } else if (a == "--rename-to" && i + 1 < argc) {
            rename_to = argv[++i];
        } else if (a == "--dir" && i + 1 < argc) {
            override_dir = argv[++i];
        } else if (a == "--wow64") {
#ifdef _WIN32
            const char* wr = std::getenv("SystemRoot");
            override_dir = (wr && wr[0]) ? (std::string(wr) + R"(\SysWOW64)") : R"(C:\Windows\SysWOW64)";
#else
            override_dir = "/tmp";
#endif
        } else if (a == "--both") {
            both_flag = true;
        } else if (a == "--repair") {
            repair_flag = true;
        } else if (a == "--all") {
            restore_all_flag = true;
        } else if (target_arg.empty() && !a.empty() && a[0] != '-') {
            target_arg = a;
        }
    }

    starnet::DllSwapManager mgr(state_dir);

    if (sub == "status" || sub == "list") {
        auto swaps = mgr.list_swaps();
        if (swaps.empty()) {
            std::cout << "No active StarNet DLL replacements tracked.\n";
            return 0;
        }
        std::cout << "Active StarNet DLL Replacements (" << swaps.size() << "):\n";
        for (const auto& r : swaps) {
            auto cur_hash = starnet::DllSwapManager::sha256_file(r.target_path);
            std::string state = "MISSING";
            if (cur_hash.has_value()) {
                if (*cur_hash == r.proxy_sha256) state = "ACTIVE_PROXY";
                else if (*cur_hash == r.original_sha256) state = "ORIGINAL";
                else state = "MODIFIED";
            }
            std::cout << "  Target       : " << r.target_path << " [" << state << "]\n"
                      << "    Renamed To : " << r.renamed_orig_path << "\n"
                      << "    Backup Copy: " << r.backup_copy_path << "\n"
                      << "    Orig SHA256: " << r.original_sha256 << "\n"
                      << "    ProxySHA256: " << r.proxy_sha256 << "\n";
        }
        return 0;
    }

    if (sub == "verify") {
        auto results = mgr.verify_and_repair(repair_flag);
        if (results.empty()) {
            std::cout << "[StarNet Swap] No tracked replacements to verify.\n";
            return 0;
        }
        int fails = 0;
        for (const auto& r : results) {
            std::cout << "[StarNet Swap] " << r.message << "\n";
            if (!r.ok) ++fails;
        }
        return fails == 0 ? 0 : 1;
    }

    if (sub == "apply") {
        if (target_arg.empty()) {
            std::cerr << "Error: specify a DLL name or path (e.g., wlanapi.dll, dnsapi.dll, or full path).\n";
            return 1;
        }
        auto do_one = [&](const std::string& dir) -> int {
            std::string resolved_target = starnet::DllSwapManager::resolve_target_path(target_arg, dir);
            std::string p_src = proxy_arg.empty() ? default_proxy_for_dll(executable_dir(argv0), resolved_target) : proxy_arg;
            if (p_src.empty()) {
                std::cerr << "Error: no built-in proxy for '" << target_arg
                          << "'. Provide --proxy <path_to_replacement_dll>.\n";
                return 1;
            }
            auto res = mgr.apply_swap(resolved_target, p_src, rename_to);
            if (!res.ok) {
                std::cerr << "[StarNet Swap] FAILED: " << res.message << "\n";
                return 1;
            }
            std::cout << "[StarNet Swap] OK: " << res.message << "\n"
                      << "  Target       : " << res.record.target_path << "\n"
                      << "  Renamed Orig : " << res.record.renamed_orig_path << "\n"
                      << "  Backup Copy  : " << res.record.backup_copy_path << "\n"
                      << "  Orig SHA-256 : " << res.record.original_sha256 << "\n"
                      << "  Reverse with : starnet swap restore \"" << res.record.target_path << "\"\n";
            return 0;
        };

        int rc = do_one(override_dir);
        if (both_flag) {
#ifdef _WIN32
            const char* wr = std::getenv("SystemRoot");
            std::string wow = (wr && wr[0]) ? (std::string(wr) + R"(\SysWOW64)") : R"(C:\Windows\SysWOW64)";
            int rc2 = do_one(wow);
            if (rc == 0) rc = rc2;
#endif
        }
        return rc;
    }

    if (sub == "restore") {
        if (restore_all_flag) {
            auto results = mgr.restore_all();
            if (results.empty()) {
                std::cout << "[StarNet Swap] No replaced DLLs to restore.\n";
                return 0;
            }
            int failures = 0;
            for (const auto& r : results) {
                if (r.ok) {
                    std::cout << "[StarNet Swap] RESTORED: " << r.message << "\n";
                } else {
                    std::cerr << "[StarNet Swap] FAILED:   " << r.message << "\n";
                    ++failures;
                }
            }
            return failures == 0 ? 0 : 1;
        }
        if (target_arg.empty()) {
            std::cerr << "Usage: starnet swap restore <dll_or_path | --all>\n";
            return 1;
        }
        std::string lookup = override_dir.empty()
                                 ? target_arg
                                 : starnet::DllSwapManager::resolve_target_path(target_arg, override_dir);
        auto res = mgr.restore_one(lookup);
        if (!res.ok) {
            std::cerr << "[StarNet Swap] FAILED: " << res.message << "\n";
            return 1;
        }
        std::cout << "[StarNet Swap] RESTORED: " << res.message << "\n";
        return 0;
    }

    if (sub == "app-bind") {
        std::string bind_ip, socks5;
        bool lan_only = false;
        bool block_all = false;
        uint32_t max_kbps = 0;
        for (int i = arg_idx + 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--bind-ip" && i + 1 < argc) bind_ip = argv[++i];
            else if (a == "--lan-only") lan_only = true;
            else if (a == "--block-all") block_all = true;
            else if (a == "--max-kbps" && i + 1 < argc) { try { max_kbps = static_cast<uint32_t>(std::stoul(argv[++i])); } catch (...) {} }
            else if (a == "--proxy" && i + 1 < argc) socks5 = argv[++i];
        }
        if (target_arg.empty()) {
            std::cerr << "Usage: starnet swap app-bind <app_dir_or_exe> [--bind-ip <ip>] [--lan-only] [--proxy <ip:port>] [--max-kbps <N>] [--block-all]\n";
            return 1;
        }
        std::string ws2_proxy = default_proxy_for_dll(executable_dir(argv0), "ws2_32.dll");
        auto res = mgr.apply_app_bind(target_arg, ws2_proxy, bind_ip, lan_only, socks5, max_kbps, block_all);
        std::cout << (res.ok ? "[StarNet AppBind] OK: " : "[StarNet AppBind] FAILED: ") << res.message << "\n";
        return res.ok ? 0 : 1;
    }

    if (sub == "app-unbind") {
        if (target_arg.empty()) {
            std::cerr << "Usage: starnet swap app-unbind <app_dir_or_exe>\n";
            return 1;
        }
        auto res = mgr.remove_app_bind(target_arg);
        std::cout << (res.ok ? "[StarNet AppBind] OK: " : "[StarNet AppBind] FAILED: ") << res.message << "\n";
        return res.ok ? 0 : 1;
    }

    std::cerr << "Unknown swap action '" << sub << "'. Expected: status, verify, apply, restore, app-bind, or app-unbind.\n";
    return 1;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    }

    auto def_cfg = starnet::Config::load_default();
    std::string endpoint = def_cfg.ipc_endpoint;
    std::string pin = def_cfg.pairing_pin;
    int arg_idx = 1;

    while (arg_idx < argc) {
        std::string a = argv[arg_idx];
        if (a == "--ipc" && arg_idx + 2 < argc) {
            endpoint = argv[arg_idx + 1];
            arg_idx += 2;
        } else if (a == "--pin" && arg_idx + 2 < argc) {
            pin = argv[arg_idx + 1];
            arg_idx += 2;
        } else {
            break;
        }
    }
    if (arg_idx >= argc) {
        print_help();
        return 0;
    }

    std::string cmd = argv[arg_idx];
    if (cmd == "--help" || cmd == "-h" || cmd == "help") {
        print_help();
        return 0;
    }

    starnet::SocketRuntime::init();

    if (cmd == "ipconfig") return run_ipconfig();
    if (cmd == "arp")      return run_arp();
    if (cmd == "route")    return run_route();
    if (cmd == "netstat") {
        bool show_procs = (arg_idx + 1 < argc && (std::string(argv[arg_idx + 1]) == "-p" ||
                                                  std::string(argv[arg_idx + 1]) == "-o" ||
                                                  std::string(argv[arg_idx + 1]) == "-b"));
        return run_netstat(show_procs);
    }
    if (cmd == "doctor") {
        std::string exp;
        if (arg_idx + 2 < argc && std::string(argv[arg_idx + 1]) == "--export") exp = argv[arg_idx + 2];
        return run_doctor(exp);
    }
    if (cmd == "dns") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "list";
        std::ostringstream ipc_cmd;
        ipc_cmd << "dns-" << sub;
        for (int i = arg_idx + 2; i < argc; ++i) ipc_cmd << " " << argv[i];
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str());
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }
    if (cmd == "security") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "status";
        auto resp = starnet::IpcClient::send_command(endpoint, "security-" + sub);
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }
    if (cmd == "update") {
        std::cout << "StarNet Updater (current: v" << STARNET_VERSION_STR << ")\n";
        std::string body;
#ifdef _WIN32
        HMODULE wh = LoadLibraryW(L"winhttp.dll");
        if (wh) {
            typedef void* (WINAPI *OpenFn)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
            typedef void* (WINAPI *ConnectFn)(void*, LPCWSTR, WORD, DWORD);
            typedef void* (WINAPI *OpenReqFn)(void*, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
            typedef BOOL  (WINAPI *SendReqFn)(void*, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
            typedef BOOL  (WINAPI *RecvRespFn)(void*, LPVOID);
            typedef BOOL  (WINAPI *ReadDataFn)(void*, LPVOID, DWORD, LPDWORD);
            typedef BOOL  (WINAPI *CloseFn)(void*);
            OpenFn fn_open = nullptr; ConnectFn fn_conn = nullptr; OpenReqFn fn_oreq = nullptr;
            SendReqFn fn_send = nullptr; RecvRespFn fn_recv = nullptr; ReadDataFn fn_read = nullptr; CloseFn fn_close = nullptr;
            auto b = [&](const char* n, auto& fn) { FARPROC p = GetProcAddress(wh, n); if (p) std::memcpy(&fn, &p, sizeof(fn)); return p != nullptr; };
            if (b("WinHttpOpen", fn_open) && b("WinHttpConnect", fn_conn) && b("WinHttpOpenRequest", fn_oreq) &&
                b("WinHttpSendRequest", fn_send) && b("WinHttpReceiveResponse", fn_recv) &&
                b("WinHttpReadData", fn_read) && b("WinHttpCloseHandle", fn_close)) {
                void* hs = fn_open(L"StarNet-Updater", 0, nullptr, nullptr, 0);
                void* hc = hs ? fn_conn(hs, L"api.github.com", 443, 0) : nullptr;
                void* hr = hc ? fn_oreq(hc, L"GET", L"/repos/testednation/StarNet/releases/latest", nullptr, nullptr, nullptr, 0x00800000u) : nullptr;
                if (hr && fn_send(hr, L"Accept: application/vnd.github+json\r\n", static_cast<DWORD>(-1L), nullptr, 0, 0, 0) && fn_recv(hr, nullptr)) {
                    char chunk[4096];
                    DWORD rd = 0;
                    while (fn_read(hr, chunk, sizeof(chunk), &rd) && rd > 0 && body.size() < 65536) {
                        body.append(chunk, rd);
                    }
                }
                if (hr) fn_close(hr);
                if (hc) fn_close(hc);
                if (hs) fn_close(hs);
            }
            FreeLibrary(wh);
        }
#endif
        if (body.empty()) {
            std::cout << "  Release Feed: https://github.com/testednation/StarNet/releases/latest\n"
                      << "  Status:       Offline check / no WinHTTP TLS response. Download the latest Unified installer & verify SHA256SUMS.txt.\n";
            return 0;
        }
        auto tpos = body.find("\"tag_name\"");
        std::string latest;
        if (tpos != std::string::npos) {
            auto q1 = body.find('"', body.find(':', tpos) + 1);
            auto q2 = (q1 != std::string::npos) ? body.find('"', q1 + 1) : std::string::npos;
            if (q1 != std::string::npos && q2 != std::string::npos) latest = body.substr(q1 + 1, q2 - q1 - 1);
        }
        if (latest.empty()) {
            std::cout << "  Status: Could not parse latest release tag.\n";
            return 1;
        }
        int cmp = starnet::compare_semver(STARNET_VERSION_STR, latest);
        std::cout << "  Latest:       " << latest << "\n"
                  << "  Status:       " << (cmp < 0 ? "UPDATE AVAILABLE" : "Up to date") << "\n"
                  << "  Download URL: https://github.com/testednation/StarNet/releases/tag/" << latest << "\n";
        return 0;
    }
    if (cmd == "swap")     return run_swap(argc, argv, arg_idx, argv[0]);
    if (cmd == "wifi")     return run_wifi(argc, argv, arg_idx, endpoint);

    if (cmd == "mount") {
        if (arg_idx + 2 >= argc) {
            std::cerr << "Usage: starnet mount <unc_or_webdav_url> <drive_letter>\n";
            return 1;
        }
        std::string err;
        bool ok = starnet::map_network_drive(argv[arg_idx + 1], argv[arg_idx + 2], &err);
        std::cout << (ok ? ("Mounted " + std::string(argv[arg_idx + 1]) + " as " + argv[arg_idx + 2] + "\n")
                         : ("Mount failed: " + err + "\n"));
        return ok ? 0 : 1;
    }

    if (cmd == "unmount") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet unmount <drive_letter>\n";
            return 1;
        }
        bool ok = starnet::unmap_network_drive(argv[arg_idx + 1]);
        std::cout << (ok ? "Disconnected network drive.\n" : "Failed to disconnect drive.\n");
        return ok ? 0 : 1;
    }

    if (cmd == "shell") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "open";
#ifdef _WIN32
        std::string dll = executable_dir(argv[0]) + "\\starnet_shell_ext.dll";
        auto to_w = [](const std::string& s) {
            int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
            std::wstring w(n > 1 ? static_cast<size_t>(n - 1) : 0, L'\0');
            if (n > 1) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
            return w;
        };
        if (sub == "install") {
            std::wstring args = L"/s \"" + to_w(dll) + L"\"";
            ShellExecuteW(nullptr, L"open", L"regsvr32.exe", args.c_str(), nullptr, SW_HIDE);
            std::cout << "Registered StarNet Windows Explorer Shell Namespace Extension (" << dll << ").\n";
            return 0;
        }
        if (sub == "uninstall") {
            std::wstring args = L"/u /s \"" + to_w(dll) + L"\"";
            ShellExecuteW(nullptr, L"open", L"regsvr32.exe", args.c_str(), nullptr, SW_HIDE);
            std::cout << "Unregistered StarNet Windows Explorer Shell Namespace Extension.\n";
            return 0;
        }
        ShellExecuteW(nullptr, L"open", L"explorer.exe", L"shell:::{7E4A91B2-5C3D-4F88-9A12-3D6E8F0B4C51}", nullptr, SW_SHOWNORMAL);
        return 0;
#else
        std::cout << "Windows Explorer Shell Namespace Extension ('starnet_shell_ext.dll') is Windows-only (requested: " << sub << ").\n";
        return 0;
#endif
    }

    if (cmd == "adblock") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "status";
        std::ostringstream ipc_cmd;
        ipc_cmd << "adblock-" << sub;
        for (int i = arg_idx + 2; i < argc; ++i) ipc_cmd << " " << argv[i];
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str());
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "mesh") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "status";
        if (sub == "keygen") {
            auto priv = starnet::MeshOverlay::generate_private_key();
            auto pub = starnet::MeshOverlay::x25519_public_from_private(priv);
            std::cout << "X25519 Private Key: " << starnet::MeshOverlay::key_to_hex(priv) << "\n"
                      << "X25519 Public  Key: " << starnet::MeshOverlay::key_to_hex(pub) << "\n";
            return 0;
        }
        std::ostringstream ipc_cmd;
        ipc_cmd << "mesh-" << sub;
        for (int i = arg_idx + 2; i < argc; ++i) ipc_cmd << " " << argv[i];
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str());
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "kvm") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "status";
        if (sub == "move" && arg_idx + 4 < argc) {
            starnet::KvmEvent ev{starnet::KvmEventType::MouseMove, std::atoi(argv[arg_idx + 3]), std::atoi(argv[arg_idx + 4]), 0};
            bool ok = starnet::KvmEngine::send_event(argv[arg_idx + 2], 47894, ev);
            std::cout << (ok ? "Sent KVM mouse move.\n" : "Failed to send KVM event.\n");
            return ok ? 0 : 1;
        }
        if (sub == "key" && arg_idx + 3 < argc) {
            int vk = std::atoi(argv[arg_idx + 3]);
            bool ok = starnet::KvmEngine::send_event(argv[arg_idx + 2], 47894, {starnet::KvmEventType::KeyEvent, vk, 0, 1}) &&
                      starnet::KvmEngine::send_event(argv[arg_idx + 2], 47894, {starnet::KvmEventType::KeyEvent, vk, 0, 0});
            std::cout << (ok ? "Sent KVM key tap.\n" : "Failed to send KVM key.\n");
            return ok ? 0 : 1;
        }
        std::ostringstream ipc_cmd;
        ipc_cmd << "kvm-" << sub;
        for (int i = arg_idx + 2; i < argc; ++i) ipc_cmd << " " << argv[i];
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str());
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "ping") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet ping <host_or_ip> [count]\n";
            return 1;
        }
        int cnt = (arg_idx + 2 < argc) ? std::max(1, std::atoi(argv[arg_idx + 2])) : 4;
        return run_ping(argv[arg_idx + 1], cnt);
    }

    if (cmd == "traceroute" || cmd == "tracert") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet traceroute <host_or_ip> [max_hops]\n";
            return 1;
        }
        int hops = (arg_idx + 2 < argc) ? std::clamp(std::atoi(argv[arg_idx + 2]), 1, 64) : 20;
        return run_traceroute(argv[arg_idx + 1], hops);
    }

    if (cmd == "nslookup") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet nslookup <hostname>\n";
            return 1;
        }
        uint32_t ip = 0;
        if (resolve_host_ipv4(argv[arg_idx + 1], ip)) {
            std::cout << "Name:    " << argv[arg_idx + 1] << "\n"
                      << "Address: " << starnet::format_ipv4(ip) << "\n";
            return 0;
        }
        std::cerr << "Non-existent domain: " << argv[arg_idx + 1] << "\n";
        return 1;
    }

    if (cmd == "flushdns") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "flushdns")) {
            std::cout << *resp;
            return 0;
        }
        auto hal = starnet::create_platform_net_hal();
        bool ok = hal->flush_dns_cache();
        std::cout << (ok ? "Flushed Windows DNS resolver cache.\n" : "Flush DNS cache skipped/unsupported.\n");
        return ok ? 0 : 1;
    }

    if (cmd == "captive") {
        auto hal = starnet::create_platform_net_hal();
        auto url = hal->check_captive_portal();
        if (url.has_value()) {
            std::cout << "Captive portal detected: " << *url << "\n";
            return 0;
        }
        std::cout << "No captive portal detected (clean internet connectivity).\n";
        return 0;
    }

    if (cmd == "net-reset") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "net-reset")) {
            std::cout << *resp;
            return 0;
        }
        auto hal = starnet::create_platform_net_hal();
        std::cout << hal->network_nuclear_reset();
        return 0;
    }

    if (cmd == "adapter") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet adapter <enable <name> | disable <name> | renew [if_index] | dns <name> <ip1,ip2|auto>>\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        auto hal = starnet::create_platform_net_hal();
        if ((sub == "enable" || sub == "disable") && arg_idx + 2 < argc) {
            std::string name = argv[arg_idx + 2];
            if (auto resp = starnet::IpcClient::send_command(endpoint, "adapter-" + sub + " " + name)) {
                std::cout << *resp;
                return resp->rfind("OK", 0) == 0 ? 0 : 1;
            }
            bool ok = hal->set_adapter_enabled(name, sub == "enable");
            std::cout << (ok ? "OK\n" : "Failed (run as Administrator).\n");
            return ok ? 0 : 1;
        }
        if (sub == "renew") {
            uint32_t idx = (arg_idx + 2 < argc) ? static_cast<uint32_t>(std::stoul(argv[arg_idx + 2])) : 0;
            if (auto resp = starnet::IpcClient::send_command(endpoint, "dhcp-renew " + std::to_string(idx))) {
                std::cout << *resp;
                return resp->rfind("OK", 0) == 0 ? 0 : 1;
            }
            bool ok = hal->renew_dhcp(idx, false);
            std::cout << (ok ? "DHCP renewed.\n" : "DHCP renew failed.\n");
            return ok ? 0 : 1;
        }
        if (sub == "dns" && arg_idx + 3 < argc) {
            std::string adapter = argv[arg_idx + 2];
            std::string csv = argv[arg_idx + 3];
            if (auto resp = starnet::IpcClient::send_command(endpoint, "dns-set " + adapter + " " + csv)) {
                std::cout << *resp;
                return resp->rfind("OK", 0) == 0 ? 0 : 1;
            }
            std::vector<uint32_t> ips;
            if (csv != "auto" && csv != "dhcp") {
                std::stringstream ss(csv);
                std::string tok;
                while (std::getline(ss, tok, ',')) {
                    uint32_t ip = 0;
                    if (starnet::parse_ipv4(tok, ip)) ips.push_back(ip);
                }
            }
            bool ok = hal->configure_dns_servers(adapter, ips);
            std::cout << (ok ? "DNS servers updated.\n" : "Failed (run as Administrator).\n");
            return ok ? 0 : 1;
        }
        std::cerr << "Invalid adapter arguments.\n";
        return 1;
    }

    if (cmd == "wol") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet wol <peer_name | mac_address>\n";
            return 1;
        }
        std::string target = argv[arg_idx + 1];
        if (auto resp = starnet::IpcClient::send_command(endpoint, "wol " + target)) {
            std::cout << *resp;
            return resp->rfind("OK", 0) == 0 ? 0 : 1;
        }
        starnet_mac_t mac{};
        if (!starnet::parse_mac(target, mac)) {
            std::cerr << "Invalid MAC address (or daemon not running for peer lookup): " << target << "\n";
            return 1;
        }
        auto hal = starnet::create_platform_net_hal();
        bool ok = hal->send_wake_on_lan(mac);
        std::cout << (ok ? ("Sent Wake-on-LAN magic packet to " + target + "\n") : "Failed to send WoL packet.\n");
        return ok ? 0 : 1;
    }

    if (cmd == "speedtest") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet speedtest <peer_ip> [megabytes]\n";
            return 1;
        }
        std::string host = argv[arg_idx + 1];
        uint32_t mb = (arg_idx + 2 < argc) ? static_cast<uint32_t>(std::stoul(argv[arg_idx + 2])) : 16;
        std::cout << "Running StarNet LAN speedtest (" << mb << " MB) against " << host << "...\n";
        auto res = starnet::FileShareClient::run_speedtest(host, STARNET_FILESHARE_PORT, mb, pin);
        if (!res.ok) {
            std::cerr << "Speedtest failed: " << res.error << "\n";
            return 1;
        }
        std::cout << std::fixed << std::setprecision(1)
                  << "  Download : " << res.download_mbps << " Mbps\n"
                  << "  Upload   : " << res.upload_mbps << " Mbps\n";
        return 0;
    }

    if (cmd == "pin") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet pin <set <pin> | clear>\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        std::string ipc_cmd;
        if (sub == "clear") ipc_cmd = "pin-clear";
        else if (sub == "set" && arg_idx + 2 < argc) ipc_cmd = "pin-set " + std::string(argv[arg_idx + 2]);
        else { std::cerr << "Usage: starnet pin <set <pin> | clear>\n"; return 1; }
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd);
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "hotspot") {
        auto hal = starnet::create_platform_net_hal();
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet hotspot <start <ssid> <passphrase> | stop>\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        if (sub == "stop") {
            if (auto resp = starnet::IpcClient::send_command(endpoint, "hotspot-stop")) {
                std::cout << *resp;
                return resp->rfind("OK", 0) == 0 ? 0 : 1;
            }
            bool ok = hal->set_wifi_hotspot(false, "", "");
            std::cout << (ok ? "Hotspot stopped.\n" : "Failed to stop hotspot.\n");
            return ok ? 0 : 1;
        }
        if (sub == "start" && arg_idx + 3 < argc) {
            std::string ssid = argv[arg_idx + 2];
            std::string pass = argv[arg_idx + 3];
            if (auto resp = starnet::IpcClient::send_command(
                    endpoint, "hotspot-start-hex " + starnet::ipc_hex_encode(ssid) + " " + starnet::ipc_hex_encode(pass))) {
                std::cout << *resp;
                return resp->rfind("OK", 0) == 0 ? 0 : 1;
            }
            bool ok = hal->set_wifi_hotspot(true, ssid, pass);
            std::cout << (ok ? "Hotspot started.\n" : "Failed to start hotspot (check Wi-Fi driver / Admin).\n");
            return ok ? 0 : 1;
        }
        std::cerr << "Usage: starnet hotspot <start <ssid> <passphrase> | stop>\n";
        return 1;
    }

    if (cmd == "portforward") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet portforward <list | add <tcp|udp> <lport> <tip> <tport> | del <id>>\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        std::ostringstream ipc_cmd;
        if (sub == "list") ipc_cmd << "portfwd-list";
        else if (sub == "add" && arg_idx + 5 < argc) {
            ipc_cmd << "portfwd-add " << argv[arg_idx + 2] << " " << argv[arg_idx + 3] << " "
                    << argv[arg_idx + 4] << " " << argv[arg_idx + 5];
        } else if (sub == "del" && arg_idx + 2 < argc) {
            ipc_cmd << "portfwd-del " << argv[arg_idx + 2];
        } else {
            std::cerr << "Invalid portforward arguments.\n";
            return 1;
        }
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str());
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "clipboard") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet clipboard <get | set <text...> | history>\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        std::ostringstream ipc_cmd;
        if (sub == "get") {
            ipc_cmd << "clipboard-get";
        } else if (sub == "history") {
            ipc_cmd << "clipboard-history";
        } else if (sub == "set") {
            ipc_cmd << "clipboard-set";
            for (int i = arg_idx + 2; i < argc; ++i) ipc_cmd << " " << argv[i];
        } else {
            std::cerr << "Usage: starnet clipboard <get | set <text...> | history>\n";
            return 1;
        }
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd.str());
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "remote-devices") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet remote-devices <ip> [port]\n";
            return 1;
        }
        std::string host = argv[arg_idx + 1];
        uint16_t port = (arg_idx + 2 < argc) ? static_cast<uint16_t>(std::stoul(argv[arg_idx + 2]))
                                             : STARNET_PERIPHERAL_PORT;
        auto devs = starnet::PeripheralClient::list_remote_devices(host, port);
        if (devs.empty()) {
            std::cout << "No remote devices reported by " << host << ":" << port << "\n";
            return 0;
        }
        for (const auto& d : devs) {
            std::cout << d.id << "  name=\"" << d.name << "\"";
            if (!d.vendor_id.empty()) std::cout << "  vid:pid=" << d.vendor_id << ":" << d.product_id;
            std::cout << "\n";
        }
        return 0;
    }

    if (cmd == "print") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet print <ip> <device_id> <file>\n";
            return 1;
        }
        std::ifstream f(argv[arg_idx + 3], std::ios::binary);
        if (!f.is_open()) {
            std::cerr << "Cannot open file: " << argv[arg_idx + 3] << "\n";
            return 1;
        }
        std::ostringstream ss;
        ss << f.rdbuf();
        bool ok = starnet::PeripheralClient::send_print_job(argv[arg_idx + 1], STARNET_PERIPHERAL_PORT,
                                                            argv[arg_idx + 2], ss.str());
        std::cout << (ok ? "Print job submitted.\n" : "Print job failed.\n");
        return ok ? 0 : 1;
    }

    if (cmd == "download") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet download <ip> <url_path> <out_file>\n";
            return 1;
        }
        int status = 0;
        uint64_t bytes = 0;
        bool ok = starnet::FileShareClient::http_get_to_file(
            argv[arg_idx + 1], STARNET_FILESHARE_PORT, argv[arg_idx + 2], argv[arg_idx + 3], status, &bytes, pin);
        if (!ok) {
            std::cerr << "Download failed (HTTP " << status << ")\n";
            return 1;
        }
        std::cout << "Downloaded " << bytes << " bytes to " << argv[arg_idx + 3] << "\n";
        return 0;
    }

    if (cmd == "upload") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet upload <ip> <url_path> <in_file>\n";
            return 1;
        }
        int status = 0;
        bool ok = starnet::FileShareClient::http_put_file(
            argv[arg_idx + 1], STARNET_FILESHARE_PORT, argv[arg_idx + 2], argv[arg_idx + 3], status, nullptr, pin);
        std::cout << (ok ? "Upload complete.\n" : ("Upload failed (HTTP " + std::to_string(status) + ")\n"));
        return ok ? 0 : 1;
    }

    if (cmd == "adapters") {
        if (auto resp = starnet::IpcClient::send_command(endpoint, "adapters")) {
            std::cout << *resp;
            return 0;
        }
        auto hal = starnet::create_platform_net_hal();
        auto ifaces = hal->list_interfaces();
        if (ifaces.empty()) {
            std::cout << "No network adapters detected.\n";
            return 0;
        }
        for (const auto& iface : ifaces) {
            const char* kstr = "ETH";
            if (iface.kind == STARNET_ADAPTER_WIFI) kstr = "WIFI";
            else if (iface.kind == STARNET_ADAPTER_LOOPBACK) kstr = "LO";
            else if (iface.kind == STARNET_ADAPTER_VIRTUAL) kstr = "VIRT";
            else if (iface.kind == STARNET_ADAPTER_USB_RNDIS) kstr = "USB";
            std::cout << "[" << iface.if_index << "] " << iface.friendly_name
                      << " (" << kstr << ", " << (iface.oper_up ? "UP" : "DOWN") << ")"
                      << "  ip=" << starnet::format_ipv4(iface.ipv4_addr)
                      << "  gw=" << (iface.ipv4_gateway ? starnet::format_ipv4(iface.ipv4_gateway) : "-")
                      << "  mac=" << starnet::format_mac(iface.mac)
                      << "  mtu=" << iface.mtu << "\n";
        }
        return 0;
    }

    if (cmd == "dnscrypt") {
        std::string sub = (arg_idx + 1 < argc) ? argv[arg_idx + 1] : "status";
        std::string ipc_cmd = "dnscrypt-status";
        if (sub == "on") {
            ipc_cmd = "dnscrypt-on" + ((arg_idx + 2 < argc) ? (std::string(" ") + argv[arg_idx + 2]) : "");
        } else if (sub == "off") {
            ipc_cmd = "dnscrypt-off";
        }
        auto resp = starnet::IpcClient::send_command(endpoint, ipc_cmd);
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::cout << *resp;
        return 0;
    }

    if (cmd == "backup") {
        if (arg_idx + 2 >= argc) {
            std::cerr << "Usage: starnet backup <out_file.snbak> <passphrase>\n";
            return 1;
        }
        std::string out_file = argv[arg_idx + 1];
        std::string pass = argv[arg_idx + 2];
        std::map<std::string, std::string> blobs;
        auto load_blob = [&](const std::string& key, const std::string& fpath) {
            std::ifstream in(fpath, std::ios::binary);
            if (in.good()) {
                blobs[key] = std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            }
        };
        load_blob("wifi_vault", starnet::wifi::WifiProfileVault::default_vault_path());
        blobs["meta"] = "starnet_version=" + std::string(STARNET_VERSION_STR) + "\nnode=" + def_cfg.node_name + "\n";
        std::vector<uint8_t> packed;
        if (!starnet::wifi::pack_encrypted_backup(blobs, pass, packed)) {
            std::cerr << "Failed to encrypt backup bundle.\n";
            return 1;
        }
        std::ofstream of(out_file, std::ios::binary | std::ios::trunc);
        if (!of.good()) {
            std::cerr << "Cannot write backup file: " << out_file << "\n";
            return 1;
        }
        of.write(reinterpret_cast<const char*>(packed.data()), static_cast<std::streamsize>(packed.size()));
        std::cout << "OK: Wrote encrypted StarNet backup (" << packed.size() << " bytes, "
                  << blobs.size() << " item(s)) to " << out_file << "\n";
        return 0;
    }

    if (cmd == "restore") {
        if (arg_idx + 2 >= argc) {
            std::cerr << "Usage: starnet restore <in_file.snbak> <passphrase>\n";
            return 1;
        }
        std::string in_file = argv[arg_idx + 1];
        std::string pass = argv[arg_idx + 2];
        std::ifstream inf(in_file, std::ios::binary);
        if (!inf.good()) {
            std::cerr << "Cannot open backup file: " << in_file << "\n";
            return 1;
        }
        std::vector<uint8_t> raw((std::istreambuf_iterator<char>(inf)), std::istreambuf_iterator<char>());
        std::map<std::string, std::string> blobs;
        if (!starnet::wifi::unpack_encrypted_backup(raw.data(), raw.size(), pass, blobs)) {
            std::cerr << "ERR: Backup authentication failed (wrong passphrase or corrupted file).\n";
            return 1;
        }
        if (auto it = blobs.find("wifi_vault"); it != blobs.end()) {
            std::ofstream vf(starnet::wifi::WifiProfileVault::default_vault_path(), std::ios::binary | std::ios::trunc);
            if (vf.good()) vf.write(it->second.data(), static_cast<std::streamsize>(it->second.size()));
        }
        std::cout << "OK: Restored " << blobs.size() << " authenticated item(s) from " << in_file << "\n";
        return 0;
    }

    if (cmd == "lan") {
        auto resp = starnet::IpcClient::send_command(endpoint, "lan-devices");
        if (resp.has_value()) {
            std::cout << *resp;
            return 0;
        }
        // Offline fallback: read ARP table directly from platform HAL
        auto hal = starnet::create_platform_net_hal();
        auto arp = hal->list_arp_table();
        std::cout << "StarNet LAN Devices (offline ARP scan: " << arp.size() << " neighbor(s))\n";
        for (const auto& e : arp) {
            std::string mac = starnet::format_mac(e.mac);
            std::string vendor = starnet::DiscoveryEngine::lookup_mac_vendor(mac);
            std::string dtype = starnet::DiscoveryEngine::classify_device_type("", vendor);
            std::cout << "  " << std::left << std::setw(16) << starnet::format_ipv4(e.ipv4)
                      << "  mac=" << mac
                      << "  type=" << dtype
                      << (vendor.empty() ? "" : ("  vendor=" + vendor)) << "\n";
        }
        return 0;
    }

    if (cmd == "drop") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet drop <local_file> [--to <device_id_or_name>]\n"
                      << "       starnet drop list | clear\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        if (sub == "list") {
            auto resp = starnet::IpcClient::send_command(endpoint, "drop-list");
            if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
            std::cout << *resp;
            return 0;
        }
        if (sub == "clear") {
            auto resp = starnet::IpcClient::send_command(endpoint, "drop-clear");
            if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
            std::cout << *resp;
            return 0;
        }
        std::string file_path = sub;
        std::string target = "*";
        for (int i = arg_idx + 2; i < argc; ++i) {
            if (std::string(argv[i]) == "--to" && i + 1 < argc) {
                target = argv[++i];
            }
        }
        // Check if target matches a direct StarNet or LocalSend device first
        if (target != "*") {
            auto raw_devs = starnet::IpcClient::send_command(endpoint, "lan-devices-raw");
            if (raw_devs.has_value()) {
                std::istringstream ls(*raw_devs);
                std::string line;
                std::string tlow = to_lower_copy(target);
                while (std::getline(ls, line)) {
                    if (line.empty()) continue;
                    std::vector<std::string> cols;
                    std::stringstream ss(line);
                    std::string col;
                    while (std::getline(ss, col, '|')) cols.push_back(col);
                    if (cols.size() < 9) continue;
                    if (to_lower_copy(cols[0]) == tlow || to_lower_copy(cols[1]) == tlow || cols[2] == target) {
                        std::string proto = cols[6];
                        uint16_t dport = static_cast<uint16_t>(std::atoi(cols[7].c_str()));
                        if (proto == "starnet" && dport > 0) {
                            auto slash = file_path.find_last_of("\\/");
                            std::string base = (slash == std::string::npos) ? file_path : file_path.substr(slash + 1);
                            int st = 0;
                            if (starnet::FileShareClient::http_put_file(cols[2], dport, "/Public/" + base,
                                                                        file_path, st, nullptr, pin)) {
                                std::cout << "OK: Directly streamed '" << base << "' -> StarNet PC "
                                          << cols[1] << " (" << cols[2] << ")\n";
                                return 0;
                            }
                        } else if (proto == "localsend" && dport > 0 && cols[8] == "1") {
                            int st = 0;
                            if (starnet::FileShareClient::localsend_send_file(cols[2], dport, file_path,
                                                                              def_cfg.node_name, st)) {
                                std::cout << "OK: Directly streamed via LocalSend v2 -> "
                                          << cols[1] << " (" << cols[2] << ":" << dport << ")\n";
                                return 0;
                            }
                        } else if (proto == "web-drop") {
                            target = cols[0]; // Exact "web:<cid>" target!
                        }
                        break;
                    }
                }
            }
        }
        // Create Instant Drop offer (works for live Web-Drop browsers AND any phone/device via QR!)
        auto resp = starnet::IpcClient::send_command(
            endpoint, "drop-offer-hex " + target + " " + starnet::ipc_hex_encode(file_path));
        if (!resp.has_value()) { std::cerr << "Cannot connect to starnetd.\n"; return 1; }
        std::string r = *resp;
        while (!r.empty() && (r.back() == '\r' || r.back() == '\n')) r.pop_back();
        if (r.rfind("OK|", 0) != 0) {
            std::cerr << r << "\n";
            return 1;
        }
        std::vector<std::string> parts;
        std::stringstream ss(r);
        std::string item;
        while (std::getline(ss, item, '|')) parts.push_back(item);
        if (parts.size() >= 5) {
            std::cout << "Instant Drop Ready!\n"
                      << "  File   : " << parts[4] << "\n"
                      << "  Target : " << (target == "*" ? "Any LAN Device" : target) << "\n"
                      << "  URL    : " << parts[2] << "\n"
                      << "  QR SVG : " << parts[3] << "\n\n";
            auto qr = starnet::QrCode::encode_text(parts[2]);
            if (!qr.empty()) {
                std::cout << starnet::QrCode::render_unicode_terminal(qr, 2);
            }
        } else {
            std::cout << r << "\n";
        }
        return 0;
    }

    std::ostringstream full_cmd;
    for (int i = arg_idx; i < argc; ++i) {
        if (i > arg_idx) full_cmd << " ";
        full_cmd << argv[i];
    }

    auto resp = starnet::IpcClient::send_command(endpoint, full_cmd.str());
    if (!resp.has_value()) {
        std::cerr << "Cannot connect to StarNet daemon at " << endpoint
                  << ". Start it with 'starnetd --console' or install the Windows service.\n";
        return 1;
    }
    std::cout << *resp;
    return 0;
}
