#include "starnet/config.hpp"
#include "starnet/dll_swap_manager.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/netstack_shim.h"
#include "starnet/peripheral_engine.hpp"
#include "starnet/socket_util.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>

#ifdef _WIN32
#include <windows.h>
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
    if (base == "wlanapi.dll") return exe_dir + kSep + "starnet_wlanapi_proxy.dll";
    if (base == "dnsapi.dll")  return exe_dir + kSep + "starnet_dnsapi_proxy.dll";
    if (base == "ws2_32.dll")  return exe_dir + kSep + "starnet_ws2_shim.dll";
    return "";
}

void print_help() {
    std::cout << "StarNet CLI v" << STARNET_VERSION_STR << " — Zero-Dependency Windows Networking Stack\n"
              << "Usage: starnet [--ipc <endpoint>] <command> [args...]\n\n"
              << "1:1 Windows Networking Stack Parity Commands (no external tools):\n"
              << "  ipconfig                           Show all adapters (IPv4/IPv6, MAC, gateway, MTU, RX/TX)\n"
              << "  ping <host_or_ip> [count]          Native ICMP Echo ping (no ping.exe)\n"
              << "  arp                                Show live ARP neighbor table\n"
              << "  route                              Show live IPv4 routing table\n"
              << "  netstat                            Show active TCP/UDP connections and listening ports\n"
              << "  nslookup <name>                    Resolve hostname via StarNet DNS / OS resolver\n"
              << "  wifi                               Scan nearby Wi-Fi networks (native wlanapi.dll)\n"
              << "  hotspot start <ssid> <pass>        Start Wi-Fi Hosted Network hotspot\n"
              << "  hotspot stop                       Stop Wi-Fi Hosted Network hotspot\n"
              << "  doctor                             Inspect elevation & planned auto-ICS topology\n\n"
              << "Transactional DLL Rename/Replace & Uninstall Rollback:\n"
              << "  swap status                        List active DLL replacements & verify SHA-256\n"
              << "  swap apply <dll> [--proxy <file>] [--rename-to <name>] [--dir <dir>|--wow64]\n"
              << "                                     Rename original (e.g. wlanapi.dll -> wlanapi.starnet_orig.dll)\n"
              << "                                     and install StarNet drop-in proxy with verified backup\n"
              << "  swap restore <dll | --all>         Reverse replacement(s) & restore exact original file(s)\n\n"
              << "Daemon Control & Automatic Device Sharing Commands:\n"
              << "  status                             Show live ICS, DHCP, DNS, SMB2, proxy, peers & devices\n"
              << "  peers                              List automatically discovered LAN peers\n"
              << "  leases                             List active DHCP client leases\n"
              << "  dns                                List local *.starnet / *.local DNS records\n"
              << "  shares                             List local exported shares (HTTP/WebDAV + SMB2)\n"
              << "  share-add <name> <path> [ro|rw]    Export a folder live over WebDAV & SMB2\n"
              << "  portforward list                   List active TCP/UDP port-forwarding rules\n"
              << "  portforward add <tcp|udp> <lp> <ip> <tp>\n"
              << "  portforward del <rule_id>          Remove a port-forwarding rule\n"
              << "  clipboard get                      Read shared LAN clipboard\n"
              << "  clipboard set <text...>            Update shared LAN clipboard\n"
              << "  devices                            List local shared printers, COM ports, and USB devices\n"
              << "  remote-devices <ip> [port]         Query peripherals exported by a remote peer\n"
              << "  print <ip> <device_id> <file>      Send a file to a remote peer's shared printer\n"
              << "  download <ip> <url_path> <out>     Download a file from a remote peer's share\n"
              << "  upload <ip> <url_path> <in>        Upload a file to a remote peer's share\n"
              << "  reconcile                          Re-scan hot-plugged adapters & peripherals\n";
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

int run_ping(const std::string& host, int count) {
    uint32_t ip = 0;
    if (!starnet::parse_ipv4(host, ip)) {
        starnet_shim_init(STARNET_DNS_PORT);
        if (starnet_shim_resolve_ipv4(host.c_str(), &ip) != STARNET_OK) {
            std::cerr << "Could not resolve host: " << host << "\n";
            return 1;
        }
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

int run_netstat() {
    auto hal = starnet::create_platform_net_hal();
    auto rows = hal->list_connections();
    std::cout << "Proto  Local Address           Foreign Address         State\n";
    for (const auto& r : rows) {
        std::string loc = starnet::format_ipv4(r.local_ip) + ":" + std::to_string(r.local_port);
        std::string rem = (r.protocol == "UDP") ? "*:*"
                          : (starnet::format_ipv4(r.remote_ip) + ":" + std::to_string(r.remote_port));
        std::cout << std::left << std::setw(7) << r.protocol
                  << std::setw(24) << loc
                  << std::setw(24) << rem
                  << r.state << "\n";
    }
    return 0;
}

int run_doctor() {
    auto hal = starnet::create_platform_net_hal();
    auto cfg = starnet::Config::load_default();
    auto ifaces = hal->list_interfaces();
    auto topo = starnet::NatIcsEngine::plan_topology(ifaces, cfg);

    std::cout << "StarNet Diagnostics (v" << STARNET_VERSION_STR << ")\n";
    std::cout << "  Elevated (Admin/Root): " << (hal->is_elevated() ? "YES" : "NO (run elevated for full ICS/DHCP/DNS)") << "\n";
    std::cout << "  Detected Adapters:     " << ifaces.size() << "\n";
    for (const auto& i : ifaces) {
        std::cout << "    [" << i.if_index << "] " << i.friendly_name
                  << "  up=" << (i.oper_up ? "yes" : "no")
                  << "  ip=" << starnet::format_ipv4(i.ipv4_addr)
                  << (i.ipv6_addr.empty() ? "" : ("  ip6=" + i.ipv6_addr))
                  << "  gw=" << (i.has_default_gateway ? starnet::format_ipv4(i.ipv4_gateway) : "-")
                  << "  mac=" << starnet::format_mac(i.mac)
                  << "  metric=" << i.metric << "\n";
    }
    std::cout << "  Planned WAN Upstream:  "
              << (topo.wan ? (topo.wan->friendly_name + " (" + starnet::format_ipv4(topo.wan->ipv4_addr) + ")") : "none")
              << "\n";
    std::cout << "  Planned Shared LANs:   " << topo.lan_shared.size() << "\n";
    for (const auto& l : topo.lan_shared) {
        std::cout << "    - " << l.friendly_name << " -> " << starnet::format_ipv4(topo.gateway_ip)
                  << "/" << static_cast<int>(topo.prefix_len) << "\n";
    }
    return 0;
}

int run_swap(int argc, char* argv[], int arg_idx, const char* argv0) {
    if (arg_idx + 1 >= argc) {
        std::cerr << "Usage:\n"
                  << "  starnet swap status [--state-dir <dir>]\n"
                  << "  starnet swap apply <dll_or_path> [--proxy <path>] [--rename-to <name>] [--dir <dir>|--wow64] [--state-dir <dir>]\n"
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

    if (sub == "apply") {
        if (target_arg.empty()) {
            std::cerr << "Error: specify a DLL name or path (e.g., wlanapi.dll, dnsapi.dll, or full path).\n";
            return 1;
        }
        std::string resolved_target = starnet::DllSwapManager::resolve_target_path(target_arg, override_dir);
        if (proxy_arg.empty()) {
            proxy_arg = default_proxy_for_dll(executable_dir(argv0), resolved_target);
        }
        if (proxy_arg.empty()) {
            std::cerr << "Error: no built-in proxy for '" << target_arg
                      << "'. Provide --proxy <path_to_replacement_dll>.\n";
            return 1;
        }
        auto res = mgr.apply_swap(resolved_target, proxy_arg, rename_to);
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

    std::cerr << "Unknown swap action '" << sub << "'. Expected: status, apply, or restore.\n";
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
    int arg_idx = 1;

    if (std::string(argv[arg_idx]) == "--ipc" && arg_idx + 2 < argc) {
        endpoint = argv[arg_idx + 1];
        arg_idx += 2;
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
    if (cmd == "netstat")  return run_netstat();
    if (cmd == "doctor")   return run_doctor();
    if (cmd == "swap")     return run_swap(argc, argv, arg_idx, argv[0]);

    if (cmd == "ping") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet ping <host_or_ip> [count]\n";
            return 1;
        }
        int cnt = (arg_idx + 2 < argc) ? std::max(1, std::atoi(argv[arg_idx + 2])) : 4;
        return run_ping(argv[arg_idx + 1], cnt);
    }

    if (cmd == "nslookup") {
        if (arg_idx + 1 >= argc) {
            std::cerr << "Usage: starnet nslookup <hostname>\n";
            return 1;
        }
        starnet_shim_init(STARNET_DNS_PORT);
        uint32_t ip = 0;
        if (starnet_shim_resolve_ipv4(argv[arg_idx + 1], &ip) == STARNET_OK) {
            std::cout << "Name:    " << argv[arg_idx + 1] << "\n"
                      << "Address: " << starnet::format_ipv4(ip) << "\n";
            return 0;
        }
        std::cerr << "Non-existent domain: " << argv[arg_idx + 1] << "\n";
        return 1;
    }

    if (cmd == "wifi") {
        auto hal = starnet::create_platform_net_hal();
        auto nets = hal->scan_wifi();
        if (nets.empty()) {
            std::cout << "No Wi-Fi networks found (or no WLAN adapter present).\n";
            return 0;
        }
        std::cout << "SSID                             Signal  Auth       Status\n";
        for (const auto& n : nets) {
            std::cout << std::left << std::setw(33) << n.ssid
                      << std::setw(8) << (std::to_string(n.signal_quality) + "%")
                      << std::setw(11) << n.auth
                      << (n.connected ? "Connected" : "-") << "\n";
        }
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
            bool ok = hal->set_wifi_hotspot(false, "", "");
            std::cout << (ok ? "Hotspot stopped.\n" : "Failed to stop hotspot.\n");
            return ok ? 0 : 1;
        }
        if (sub == "start" && arg_idx + 3 < argc) {
            bool ok = hal->set_wifi_hotspot(true, argv[arg_idx + 2], argv[arg_idx + 3]);
            std::cout << (ok ? "Hotspot started.\n" : "Failed to start hotspot (check WLAN Hosted Network support / Admin).\n");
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
            std::cerr << "Usage: starnet clipboard <get | set <text...>>\n";
            return 1;
        }
        std::string sub = argv[arg_idx + 1];
        std::ostringstream ipc_cmd;
        if (sub == "get") {
            ipc_cmd << "clipboard-get";
        } else if (sub == "set") {
            ipc_cmd << "clipboard-set";
            for (int i = arg_idx + 2; i < argc; ++i) ipc_cmd << " " << argv[i];
        } else {
            std::cerr << "Usage: starnet clipboard <get | set <text...>>\n";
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
        auto body = starnet::FileShareClient::http_get(argv[arg_idx + 1], STARNET_FILESHARE_PORT,
                                                       argv[arg_idx + 2], status);
        if (!body.has_value() || status != 200) {
            std::cerr << "Download failed (HTTP " << status << ")\n";
            return 1;
        }
        std::ofstream out(argv[arg_idx + 3], std::ios::binary | std::ios::trunc);
        out.write(body->data(), static_cast<std::streamsize>(body->size()));
        std::cout << "Downloaded " << body->size() << " bytes to " << argv[arg_idx + 3] << "\n";
        return 0;
    }

    if (cmd == "upload") {
        if (arg_idx + 3 >= argc) {
            std::cerr << "Usage: starnet upload <ip> <url_path> <in_file>\n";
            return 1;
        }
        std::ifstream in(argv[arg_idx + 3], std::ios::binary);
        if (!in.is_open()) {
            std::cerr << "Cannot open file: " << argv[arg_idx + 3] << "\n";
            return 1;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        int status = 0;
        bool ok = starnet::FileShareClient::http_put(argv[arg_idx + 1], STARNET_FILESHARE_PORT,
                                                     argv[arg_idx + 2], ss.str(), status);
        std::cout << (ok ? "Upload complete.\n" : ("Upload failed (HTTP " + std::to_string(status) + ")\n"));
        return ok ? 0 : 1;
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
