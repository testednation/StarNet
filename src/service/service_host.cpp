#include "starnet/service_host.hpp"
#include "starnet/log.hpp"
#include "starnet/socket_util.hpp"

#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace starnet {

ServiceHost::ServiceHost(std::unique_ptr<INetHal> hal)
    : hal_(hal ? std::move(hal) : create_platform_net_hal()),
      ics_(std::make_unique<NatIcsEngine>(*hal_, dhcp_, dns_)) {}

ServiceHost::~ServiceHost() {
    stop();
}

void ServiceHost::sync_discovery_advertisement() {
    auto topo = ics_->current_topology();
    uint32_t adv_ip = topo.gateway_ip;
    if (topo.wan.has_value() && topo.wan->ipv4_addr != 0) {
        adv_ip = topo.wan->ipv4_addr;
    }

    uint32_t caps = STARNET_CAP_NONE;
    if (topo.nat_active) caps |= STARNET_CAP_ICS_GATEWAY;
    if (dns_.is_running()) caps |= STARNET_CAP_DNS_SERVER;
    if (dhcp_.is_running()) caps |= STARNET_CAP_DHCP_SERVER;
    if (file_share_.is_running()) caps |= STARNET_CAP_FILE_SHARE;

    auto devs = peripherals_.list_devices();
    for (const auto& d : devs) {
        if (d.kind == STARNET_DEV_PRINTER) caps |= STARNET_CAP_PRINTER;
        if (d.kind == STARNET_DEV_SERIAL) caps |= STARNET_CAP_SERIAL;
        if (d.kind == STARNET_DEV_USB) caps |= STARNET_CAP_USB_EXPORT;
    }

    discovery_.update_advertisement(adv_ip, caps, file_share_.share_names(),
                                    peripherals_.device_summaries());
}

bool ServiceHost::start(const Config& cfg) {
    if (running_.load()) return true;
    cfg_ = cfg;
    SocketRuntime::init();

    if (!cfg_.log_file.empty()) {
        Logger::instance().set_log_file(cfg_.log_file);
    }

    log_info("StarNet", "Starting StarNet v" + std::string(STARNET_VERSION_STR) +
             " on node '" + cfg_.node_name + "' (elevated=" +
             std::string(hal_->is_elevated() ? "yes" : "no") + ")");

    // 1. Start Automatic ICS / NAT / DHCP / DNS
    ics_->start(cfg_);

    // 2. Start Zero-Config File & Folder Sharing (HTTP/WebDAV + native SMB2)
    if (cfg_.enable_file_sharing) {
        file_share_.start(cfg_.file_share_port, cfg_.shares);
    }
    if (cfg_.enable_smb2) {
        smb2_.start(cfg_.smb2_port, file_share_.list_shares());
    }

    // 3. Start Built-In Gateway Proxy (HTTP CONNECT / SOCKS5)
    if (cfg_.enable_gateway_proxy) {
        port_forwarder_.start_gateway_proxy(cfg_.gateway_proxy_port);
    }

    // 4. Start Automatic Peripheral Sharing (Printers, Serial/COM, USB)
    if (cfg_.enable_peripheral_sharing) {
        PeripheralConfig pcfg;
        pcfg.mux_port = cfg_.peripheral_port;
        pcfg.raw_print_port = cfg_.raw_print_port;
        pcfg.share_printers = cfg_.auto_share_printers;
        pcfg.share_serial = cfg_.auto_share_serial;
        pcfg.share_usb = cfg_.auto_share_usb;
        peripherals_.start(pcfg);
    }

    // 5. Start Zero-Config Discovery (UDP Beacon + mDNS) and wire peers -> DNS
    if (cfg_.enable_discovery) {
        DiscoveryConfig dcfg;
        dcfg.node_name = cfg_.node_name;
        dcfg.domain = cfg_.domain;
        dcfg.discovery_port = cfg_.discovery_port;
        dcfg.mdns_port = cfg_.mdns_port;
        dcfg.file_share_port = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        dcfg.peripheral_port = peripherals_.bound_mux_port() ? peripherals_.bound_mux_port() : cfg_.peripheral_port;
        dcfg.raw_print_port = peripherals_.bound_raw_print_port() ? peripherals_.bound_raw_print_port() : cfg_.raw_print_port;
        dcfg.announce_interval_ms = cfg_.discovery_interval_ms;
        dcfg.peer_timeout_ms = cfg_.peer_timeout_ms;
        discovery_.configure(dcfg);
        discovery_.set_peer_callback([this](const PeerInfo& peer) {
            if (peer.ipv4 != 0 && !peer.node_name.empty()) {
                dns_.set_local_record(peer.node_name, peer.ipv4);
            }
        });
        sync_discovery_advertisement();
        discovery_.start();
    }

    // 6. Start 1:1 Windows LAN Protocol Responders (NBNS 137, LLMNR 5355, WS-Discovery 3702, SSDP 1900)
    if (cfg_.enable_win_protocols) {
        auto topo = ics_->current_topology();
        uint32_t adv_ip = (topo.wan && topo.wan->ipv4_addr != 0) ? topo.wan->ipv4_addr : topo.gateway_ip;
        WindowsNetProtoConfig wcfg;
        wcfg.hostname = cfg_.node_name;
        wcfg.workgroup = cfg_.workgroup;
        wcfg.advertise_ipv4 = adv_ip;
        wcfg.http_port = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        wcfg.nbns_port = cfg_.nbns_port;
        wcfg.llmnr_port = cfg_.llmnr_port;
        wcfg.wsd_port = cfg_.wsd_port;
        wcfg.ssdp_port = cfg_.ssdp_port;
        win_protocols_.configure(wcfg, [this](const std::string& name) {
            return dns_.resolve_local(name);
        });
        win_protocols_.start();
    }

    // 7. Start Local IPC Control Server
    if (!cfg_.ipc_endpoint.empty()) {
        ipc_.start(cfg_.ipc_endpoint, [this](const std::string& cmd) {
            return handle_control_command(cmd);
        });
    }

    running_.store(true);
    log_info("StarNet", "All StarNet networking & automatic sharing subsystems initialized.");
    return true;
}

void ServiceHost::stop() {
    if (!running_.exchange(false)) return;
    log_info("StarNet", "Shutting down StarNet subsystems...");
    ipc_.stop();
    win_protocols_.stop();
    discovery_.stop();
    peripherals_.stop();
    port_forwarder_.stop_all();
    smb2_.stop();
    file_share_.stop();
    ics_->stop();
    SocketRuntime::shutdown();
}

std::string ServiceHost::format_status_report() const {
    auto topo = ics_->current_topology();
    auto peers = discovery_.list_peers();
    auto leases = dhcp_.list_leases();
    auto shares = file_share_.list_shares();
    auto devs = peripherals_.list_devices();
    auto fwds = port_forwarder_.list_rules();

    std::ostringstream oss;
    oss << "StarNet v" << STARNET_VERSION_STR << " Status\n"
        << "  Node:        " << cfg_.node_name << "." << cfg_.domain << " (" << cfg_.workgroup << ")\n"
        << "  Elevated:    " << (hal_->is_elevated() ? "yes" : "no") << "\n"
        << "  WAN Adapter: " << (topo.wan ? (topo.wan->friendly_name + " (" + format_ipv4(topo.wan->ipv4_addr) + ")") : "none") << "\n"
        << "  Shared LANs: " << topo.lan_shared.size() << "\n";
    for (const auto& l : topo.lan_shared) {
        oss << "    - " << l.friendly_name << " (ifIndex=" << l.if_index << ", gw=" << format_ipv4(topo.gateway_ip) << ")\n";
    }
    oss << "  NAT/ICS:     " << (topo.nat_active ? "active" : "standby") << "\n"
        << "  DHCP Server: " << (dhcp_.is_running() ? ("listening UDP:" + std::to_string(dhcp_.bound_port())) : "stopped")
        << " (" << leases.size() << " active lease(s))\n"
        << "  DNS Proxy:   " << (dns_.is_running() ? ("listening UDP:" + std::to_string(dns_.bound_port())) : "stopped") << "\n"
        << "  WinNetProto: " << (win_protocols_.is_running() ? "active (NBNS/LLMNR/WSD/SSDP)" : "stopped") << "\n"
        << "  Discovery:   " << (discovery_.is_running() ? ("listening UDP:" + std::to_string(discovery_.bound_port())) : "stopped")
        << " (" << peers.size() << " peer(s))\n"
        << "  File Share:  " << (file_share_.is_running() ? ("listening TCP:" + std::to_string(file_share_.bound_port())) : "stopped")
        << " (" << shares.size() << " share(s))\n"
        << "  SMB2 Server: " << (smb2_.is_running() ? ("listening TCP:" + std::to_string(smb2_.bound_port())) : "stopped") << "\n"
        << "  Proxy/Fwd:   " << (port_forwarder_.is_proxy_running() ? ("proxy TCP:" + std::to_string(port_forwarder_.proxy_bound_port())) : "proxy stopped")
        << " (" << fwds.size() << " forward rule(s))\n"
        << "  Peripherals: " << (peripherals_.is_running() ? ("listening TCP:" + std::to_string(peripherals_.bound_mux_port())) : "stopped")
        << " (" << devs.size() << " device(s), raw-print TCP:" << peripherals_.bound_raw_print_port() << ")\n";
    return oss.str();
}

std::string ServiceHost::handle_control_command(const std::string& cmd) {
    std::istringstream iss(cmd);
    std::string verb;
    iss >> verb;

    if (verb == "status") {
        return format_status_report();
    }
    if (verb == "peers-raw") {
        auto peers = discovery_.list_peers();
        std::ostringstream oss;
        for (const auto& p : peers) {
            oss << p.node_name << "|" << p.domain << "|" << format_ipv4(p.ipv4) << "|"
                << p.file_share_port << "|" << p.peripheral_port << "|"
                << p.shares.size() << "|" << p.devices.size() << "\n";
        }
        return oss.str();
    }
    if (verb == "peers") {
        auto peers = discovery_.list_peers();
        std::ostringstream oss;
        if (peers.empty()) return "No peers discovered yet.\n";
        for (const auto& p : peers) {
            oss << p.node_name << "." << p.domain << "  ip=" << format_ipv4(p.ipv4)
                << "  fs=" << p.file_share_port << "  periph=" << p.peripheral_port
                << "  shares=" << p.shares.size() << "  devices=" << p.devices.size() << "\n";
        }
        return oss.str();
    }
    if (verb == "leases") {
        auto leases = dhcp_.list_leases();
        if (leases.empty()) return "No active DHCP leases.\n";
        std::ostringstream oss;
        for (const auto& l : leases) {
            oss << format_ipv4(l.ipv4) << "  mac=" << l.mac_str
                << "  host=" << (l.hostname.empty() ? "-" : l.hostname) << "\n";
        }
        return oss.str();
    }
    if (verb == "shares") {
        auto shares = file_share_.list_shares();
        if (shares.empty()) return "No exported shares.\n";
        std::ostringstream oss;
        for (const auto& s : shares) {
            oss << s.name << " -> " << s.path << (s.read_only ? " [ro]" : " [rw]") << "\n";
        }
        return oss.str();
    }
    if (verb == "share-add") {
        std::string name, path, mode;
        iss >> name >> path >> mode;
        if (name.empty() || path.empty()) return "ERR usage: share-add <name> <path> [ro|rw]\n";
        ShareFolderConfig s{name, path, (mode == "ro")};
        if (file_share_.add_share(s)) {
            smb2_.add_share(s);
            sync_discovery_advertisement();
            return "OK added share '" + name + "'\n";
        }
        return "ERR failed to add share\n";
    }
    if (verb == "portfwd-list") {
        auto rules = port_forwarder_.list_rules();
        if (rules.empty()) return "No active port-forwarding rules.\n";
        std::ostringstream oss;
        for (const auto& r : rules) {
            oss << r.id << "  bytes=" << r.bytes_forwarded << "\n";
        }
        return oss.str();
    }
    if (verb == "portfwd-add") {
        std::string proto, tip;
        uint16_t lp = 0, tp = 0;
        if (!(iss >> proto >> lp >> tip >> tp)) {
            return "ERR usage: portfwd-add <tcp|udp> <listen_port> <target_ip> <target_port>\n";
        }
        uint16_t bound = 0;
        if (port_forwarder_.add_rule(proto, lp, tip, tp, &bound)) {
            return "OK forwarding " + proto + ":" + std::to_string(bound) + " -> " + tip + ":" + std::to_string(tp) + "\n";
        }
        return "ERR failed to bind port forward rule\n";
    }
    if (verb == "portfwd-del") {
        std::string id;
        iss >> id;
        return port_forwarder_.remove_rule(id) ? "OK removed rule\n" : "ERR rule not found\n";
    }
    if (verb == "clipboard-get") {
        return file_share_.get_clipboard() + "\n";
    }
    if (verb == "clipboard-set") {
        std::string rest;
        std::getline(iss, rest);
        if (!rest.empty() && rest.front() == ' ') rest.erase(rest.begin());
        file_share_.set_clipboard(rest);
        return "OK clipboard updated (" + std::to_string(rest.size()) + " bytes)\n";
    }
    if (verb == "devices") {
        auto devs = peripherals_.list_devices();
        if (devs.empty()) return "No local shared peripherals found.\n";
        std::ostringstream oss;
        for (const auto& d : devs) {
            oss << d.id << "  name=\"" << d.name << "\"";
            if (!d.vendor_id.empty()) oss << "  vid:pid=" << d.vendor_id << ":" << d.product_id;
            oss << "  online=" << (d.online ? "yes" : "no") << "\n";
        }
        return oss.str();
    }
    if (verb == "dns") {
        auto recs = dns_.list_local_records();
        std::ostringstream oss;
        for (const auto& [name, ip] : recs) {
            oss << name << " -> " << format_ipv4(ip) << "\n";
        }
        return oss.str().empty() ? "No local DNS records.\n" : oss.str();
    }
    if (verb == "reconcile") {
        auto topo = ics_->reconcile();
        uint32_t adv_ip = (topo.wan && topo.wan->ipv4_addr != 0) ? topo.wan->ipv4_addr : topo.gateway_ip;
        win_protocols_.update_ip(adv_ip);
        peripherals_.refresh_devices();
        sync_discovery_advertisement();
        return "OK topology and peripherals reconciled.\n";
    }
    return "ERR unknown command: " + verb + "\n";
}

#ifdef _WIN32
namespace {
constexpr const wchar_t* kServiceName = L"StarNetService";
constexpr const wchar_t* kServiceDisplay = L"StarNet Automatic Networking & Device Sharing Stack";

SERVICE_STATUS_HANDLE g_svc_status_handle = nullptr;
HANDLE g_svc_stop_event = nullptr;
Config g_svc_config;

std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

void report_svc_status(DWORD state, DWORD win32_exit = NO_ERROR, DWORD wait_hint = 0) {
    if (!g_svc_status_handle) return;
    SERVICE_STATUS st{};
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    st.dwCurrentState = state;
    st.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    st.dwWin32ExitCode = win32_exit;
    st.dwWaitHint = wait_hint;
    SetServiceStatus(g_svc_status_handle, &st);
}

void WINAPI svc_ctrl_handler(DWORD ctrl) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        report_svc_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_svc_stop_event) SetEvent(g_svc_stop_event);
    }
}

void WINAPI svc_main(DWORD /*argc*/, LPWSTR* /*argv*/) {
    g_svc_status_handle = RegisterServiceCtrlHandlerW(kServiceName, svc_ctrl_handler);
    if (!g_svc_status_handle) return;

    report_svc_status(SERVICE_START_PENDING, NO_ERROR, 5000);
    g_svc_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    ServiceHost host;
    host.start(g_svc_config);
    report_svc_status(SERVICE_RUNNING);

    if (g_svc_stop_event) {
        WaitForSingleObject(g_svc_stop_event, INFINITE);
        CloseHandle(g_svc_stop_event);
        g_svc_stop_event = nullptr;
    }

    host.stop();
    report_svc_status(SERVICE_STOPPED);
}
} // namespace

bool ServiceHost::install_windows_service(const std::string& exe_path, const std::string& config_path) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;

    std::wstring bin_path = L"\"" + to_wide(exe_path) + L"\"";
    if (!config_path.empty()) {
        bin_path += L" --config \"" + to_wide(config_path) + L"\"";
    }

    SC_HANDLE svc = CreateServiceW(
        scm, kServiceName, kServiceDisplay, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        bin_path.c_str(), nullptr, nullptr, L"Tcpip\0Dhcp\0", nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG);
        if (svc) {
            ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                 bin_path.c_str(), nullptr, nullptr, L"Tcpip\0Dhcp\0", nullptr, nullptr,
                                 kServiceDisplay);
        }
    }
    bool ok = (svc != nullptr);
    if (svc) {
        SERVICE_DESCRIPTIONW desc{};
        wchar_t text[] = L"Drop-in Windows networking, automatic ICS/NAT/DHCP/DNS, zero-config file and peripheral sharing stack.";
        desc.lpDescription = text;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

bool ServiceHost::uninstall_windows_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st{};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    BOOL ok = DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool ServiceHost::start_windows_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    BOOL ok = StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool ServiceHost::stop_windows_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st{};
    BOOL ok = ControlService(svc, SERVICE_CONTROL_STOP, &st);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

int ServiceHost::run_as_windows_service(const Config& cfg) {
    g_svc_config = cfg;
    wchar_t name_buf[64];
    wcsncpy(name_buf, kServiceName, 63);
    name_buf[63] = L'\0';
    SERVICE_TABLE_ENTRYW table[] = {
        {name_buf, svc_main},
        {nullptr, nullptr}
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
#endif

} // namespace starnet
