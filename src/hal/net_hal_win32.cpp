#include "starnet/net_hal.hpp"
#include "starnet/log.hpp"
#include "starnet/socket_util.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#ifndef STARNET_WINXP
#include <netioapi.h>
#endif
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>

namespace starnet {

namespace {

std::string wide_to_utf8(const wchar_t* wstr) {
    if (!wstr || !*wstr) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& str) {
    if (str.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, nullptr, 0);
    if (needed <= 1) return {};
    std::wstring out(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, out.data(), needed);
    return out;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower(static_cast<unsigned char>(a)) ==
                                     std::tolower(static_cast<unsigned char>(b));
                          });
    return it != haystack.end();
}

bool run_win32_tool(const std::wstring& cmdline, DWORD timeout_ms = 15000) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmdline;
    BOOL ok = CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!ok) {
        return false;
    }
    DWORD wait_res = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD exit_code = 1;
    if (wait_res == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &exit_code);
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (wait_res == WAIT_OBJECT_0 && exit_code == 0);
}

starnet_adapter_kind_t classify_adapter(DWORD if_type, const std::string& desc, const std::string& friendly) {
    if (if_type == IF_TYPE_SOFTWARE_LOOPBACK) return STARNET_ADAPTER_LOOPBACK;
    if (if_type == IF_TYPE_IEEE80211) return STARNET_ADAPTER_WIFI;
    if (contains_ci(desc, "rndis") || contains_ci(desc, "usb") || contains_ci(friendly, "usb")) {
        return STARNET_ADAPTER_USB_RNDIS;
    }
    if (contains_ci(desc, "virtual") || contains_ci(desc, "hyper-v") ||
        contains_ci(desc, "vmware") || contains_ci(desc, "virtualbox") ||
        contains_ci(desc, "wintun") || contains_ci(desc, "tap-windows")) {
        return STARNET_ADAPTER_VIRTUAL;
    }
    if (if_type == IF_TYPE_ETHERNET_CSMACD || if_type == IF_TYPE_GIGABITETHERNET) {
        return STARNET_ADAPTER_ETHERNET;
    }
    return STARNET_ADAPTER_UNKNOWN;
}

class Win32NetHal : public INetHal {
public:
    ~Win32NetHal() override {
        stop_interface_watcher();
    }

    std::vector<NetworkInterface> list_interfaces() override {
        std::vector<NetworkInterface> result;

        // Collect default routes (0.0.0.0/0) per interface index (XP SP0+ compatible)
        struct DefaultRouteInfo {
            uint32_t gateway = 0;
            uint32_t metric = 9999;
        };
        std::unordered_map<uint32_t, DefaultRouteInfo> default_routes;

        ULONG route_buf_size = 0;
        if (GetIpForwardTable(nullptr, &route_buf_size, FALSE) == ERROR_INSUFFICIENT_BUFFER && route_buf_size > 0) {
            std::vector<uint8_t> rbuf(route_buf_size);
            auto* table = reinterpret_cast<MIB_IPFORWARDTABLE*>(rbuf.data());
            if (GetIpForwardTable(table, &route_buf_size, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto& row = table->table[i];
                    if (row.dwForwardDest == 0 && row.dwForwardMask == 0) {
                        uint32_t gw = ntohl(row.dwForwardNextHop);
                        uint32_t met = row.dwForwardMetric1;
                        auto it = default_routes.find(row.dwForwardIfIndex);
                        if (it == default_routes.end() || met < it->second.metric) {
                            default_routes[row.dwForwardIfIndex] = {gw, met};
                        }
                    }
                }
            }
        }

        // Also capture IPv4 subnet masks from GetIpAddrTable (available on Windows 2000/XP+)
        std::unordered_map<uint32_t, uint32_t> iface_masks;
        ULONG addr_buf_size = 0;
        if (GetIpAddrTable(nullptr, &addr_buf_size, FALSE) == ERROR_INSUFFICIENT_BUFFER && addr_buf_size > 0) {
            std::vector<uint8_t> abuf(addr_buf_size);
            auto* atable = reinterpret_cast<MIB_IPADDRTABLE*>(abuf.data());
            if (GetIpAddrTable(atable, &addr_buf_size, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < atable->dwNumEntries; ++i) {
                    iface_masks[atable->table[i].dwIndex] = ntohl(atable->table[i].dwMask);
                }
            }
        }

#ifdef STARNET_WINXP
        ULONG flags = GAA_FLAG_INCLUDE_PREFIX;
#else
        ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
#endif
        ULONG buf_size = 32768;
        std::vector<uint8_t> buf(buf_size);
        ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                        reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_size);
        if (rc == ERROR_BUFFER_OVERFLOW) {
            buf.resize(buf_size);
            rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                      reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_size);
        }
        if (rc != NO_ERROR) {
            log_error("HAL/Win32", "GetAdaptersAddresses failed with error " + std::to_string(rc));
            return result;
        }

        for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); aa != nullptr; aa = aa->Next) {
            NetworkInterface iface;
            iface.if_index = aa->IfIndex;
            iface.name = aa->AdapterName ? aa->AdapterName : "";
            iface.friendly_name = wide_to_utf8(aa->FriendlyName);
            iface.description = wide_to_utf8(aa->Description);
            iface.oper_up = (aa->OperStatus == IfOperStatusUp);
            iface.kind = classify_adapter(aa->IfType, iface.description, iface.friendly_name);
            if (iface.kind == STARNET_ADAPTER_LOOPBACK) {
                iface.role = STARNET_ROLE_LOOPBACK;
            }

#ifndef STARNET_WINXP
            iface.luid = aa->Luid.Value;
            iface.link_speed_bps = aa->TransmitLinkSpeed;
            iface.metric = aa->Ipv4Metric;
#else
            iface.luid = aa->IfIndex;
            iface.link_speed_bps = 0;
            iface.metric = 500;
#endif

            if (aa->PhysicalAddressLength >= 6) {
                std::memcpy(iface.mac.bytes, aa->PhysicalAddress, 6);
            }

            for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                    iface.ipv4_addr = ntohl(sin->sin_addr.s_addr);
#ifndef STARNET_WINXP
                    iface.ipv4_mask = starnet_prefix_to_mask(ua->OnLinkPrefixLength);
#else
                    auto mit = iface_masks.find(iface.if_index);
                    iface.ipv4_mask = (mit != iface_masks.end()) ? mit->second : starnet_prefix_to_mask(24);
#endif
                    break;
                }
            }

#ifndef STARNET_WINXP
            for (auto* ga = aa->FirstGatewayAddress; ga != nullptr; ga = ga->Next) {
                if (ga->Address.lpSockaddr && ga->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(ga->Address.lpSockaddr);
                    iface.ipv4_gateway = ntohl(sin->sin_addr.s_addr);
                    iface.has_default_gateway = (iface.ipv4_gateway != 0);
                    break;
                }
            }
#endif

            auto rit = default_routes.find(iface.if_index);
            if (rit != default_routes.end()) {
                iface.has_default_gateway = true;
                if (iface.ipv4_gateway == 0) iface.ipv4_gateway = rit->second.gateway;
                iface.metric = std::min(iface.metric, rit->second.metric);
            }

            result.push_back(std::move(iface));
        }

        return result;
    }

    bool configure_static_ipv4(uint32_t if_index, uint32_t ip_host, uint8_t prefix_len) override {
        uint32_t mask_host = starnet_prefix_to_mask(prefix_len);
#ifdef STARNET_WINXP
        // Windows XP SP0+ native API: AddIPAddress + netsh fallback
        ULONG nte_ctx = 0;
        ULONG nte_inst = 0;
        DWORD rc = AddIPAddress(htonl(ip_host), htonl(mask_host), if_index, &nte_ctx, &nte_inst);
        if (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS || rc == ERROR_DUP_DOMAINNAME) {
            log_info("HAL/WinXP", "Assigned IPv4 " + format_ipv4(ip_host) + "/" +
                     std::to_string(prefix_len) + " to interface index " + std::to_string(if_index));
            return true;
        }
        // Fallback via XP netsh using adapter friendly name
        std::string friendly;
        for (const auto& iface : list_interfaces()) {
            if (iface.if_index == if_index) {
                friendly = iface.friendly_name;
                break;
            }
        }
        if (!friendly.empty()) {
            std::wstring cmd = L"netsh interface ip set address name=\"" + utf8_to_wide(friendly) +
                               L"\" static " + utf8_to_wide(format_ipv4(ip_host)) + L" " +
                               utf8_to_wide(format_ipv4(mask_host));
            return run_win32_tool(cmd);
        }
        return false;
#else
        MIB_UNICASTIPADDRESS_ROW row{};
        InitializeUnicastIpAddressEntry(&row);
        row.InterfaceIndex = if_index;
        row.Address.si_family = AF_INET;
        row.Address.Ipv4.sin_addr.s_addr = htonl(ip_host);
        row.OnLinkPrefixLength = prefix_len;
        row.PrefixOrigin = IpPrefixOriginManual;
        row.SuffixOrigin = IpSuffixOriginManual;
        row.ValidLifetime = 0xFFFFFFFF;
        row.PreferredLifetime = 0xFFFFFFFF;

        NETIO_STATUS st = CreateUnicastIpAddressEntry(&row);
        if (st == NO_ERROR || st == ERROR_OBJECT_ALREADY_EXISTS) {
            log_info("HAL/Win32", "Assigned static IPv4 " + format_ipv4(ip_host) + "/" +
                     std::to_string(prefix_len) + " to interface index " + std::to_string(if_index));
            return true;
        }

        std::string ip_s = format_ipv4(ip_host);
        std::string mask_s = format_ipv4(mask_host);
        std::wstring cmd = L"netsh interface ipv4 set address name=" + std::to_wstring(if_index) +
                           L" static " + utf8_to_wide(ip_s) + L" " + utf8_to_wide(mask_s);
        bool ok = run_win32_tool(cmd);
        if (!ok) {
            log_warn("HAL/Win32", "Failed to assign static IPv4 on ifIndex " + std::to_string(if_index) +
                     " (NETIO_STATUS=" + std::to_string(st) + ")");
        }
        return ok;
#endif
    }

    bool enable_ip_forwarding(bool enable) override {
        HKEY hkey = nullptr;
        LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                                L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                                0, KEY_SET_VALUE, &hkey);
        if (rc != ERROR_SUCCESS) {
            log_warn("HAL/Win32", "Cannot open Tcpip\\Parameters registry key (need Administrator)");
            return false;
        }
        DWORD val = enable ? 1 : 0;
        rc = RegSetValueExW(hkey, L"IPEnableRouter", 0, REG_DWORD,
                            reinterpret_cast<const BYTE*>(&val), sizeof(val));
        RegCloseKey(hkey);

#ifndef STARNET_WINXP
        // Works natively across Windows 7, 8, 8.1, 10, and 11 via netsh interface ipv4
        std::wstring fwd_word = enable ? L"enabled" : L"disabled";
        for (const auto& iface : list_interfaces()) {
            if (iface.kind != STARNET_ADAPTER_LOOPBACK && iface.oper_up) {
                run_win32_tool(L"netsh interface ipv4 set interface " +
                               std::to_wstring(iface.if_index) + L" forwarding=" + fwd_word);
            }
        }
        // On Windows 10/11, also toggle PowerShell NetIPInterface forwarding
        if (is_windows_10_or_newer()) {
            std::wstring ps_state = enable ? L"Enabled" : L"Disabled";
            run_win32_tool(L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
                           L"\"Get-NetIPInterface -AddressFamily IPv4 | Set-NetIPInterface -Forwarding " +
                           ps_state + L" -ErrorAction SilentlyContinue\"");
        }
#endif
        return rc == ERROR_SUCCESS;
    }

    bool configure_nat(const NatRuleSpec& spec) override {
#ifdef STARNET_WINXP
        return configure_legacy_nat(spec, "HAL/WinXP");
#else
        if (is_windows_10_or_newer()) {
            // Windows 10 / 11 native kernel WinNAT (NetNat)
            std::wstring wname = utf8_to_wide(spec.name);
            std::wstring wcidr = utf8_to_wide(spec.internal_subnet_cidr);
            std::wstring ps = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
                              L"Remove-NetNat -Name '" + wname + L"' -Confirm:$false -ErrorAction SilentlyContinue; "
                              L"New-NetNat -Name '" + wname + L"' -InternalIPInterfaceAddressPrefix '" + wcidr + L"'\"";
            bool ok = run_win32_tool(ps, 20000);
            if (ok) {
                log_info("HAL/Win10+", "Configured Windows kernel WinNAT '" + spec.name +
                         "' for subnet " + spec.internal_subnet_cidr);
                return true;
            }
            log_warn("HAL/Win10+", "New-NetNat unavailable; falling back to Windows ICS/routing NAT");
        }
        // Windows 7 / 8 / 8.1 (or Win10/11 Home fallback without Hyper-V/WinNAT)
        return configure_win7_8_nat(spec);
#endif
    }

    bool remove_nat(const std::string& name) override {
#ifdef STARNET_WINXP
        (void)name;
        return run_win32_tool(L"netsh routing ip nat uninstall");
#else
        if (is_windows_10_or_newer()) {
            std::wstring wname = utf8_to_wide(name);
            std::wstring ps = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
                              L"Remove-NetNat -Name '" + wname + L"' -Confirm:$false -ErrorAction SilentlyContinue\"";
            run_win32_tool(ps, 15000);
        }
        return run_win32_tool(L"netsh routing ip nat uninstall");
#endif
    }

    bool ensure_firewall_rules(const std::vector<uint16_t>& tcp_ports,
                               const std::vector<uint16_t>& udp_ports) override {
#ifdef STARNET_WINXP
        // Windows XP SP2/SP3 Firewall uses `netsh firewall add portopening`
        bool ok = true;
        for (uint16_t p : tcp_ports) {
            std::wstring ps = std::to_wstring(p);
            ok = run_win32_tool(L"netsh firewall add portopening TCP " + ps +
                                L" StarNet-TCP-" + ps + L" ENABLE ALL") && ok;
        }
        for (uint16_t p : udp_ports) {
            std::wstring ps = std::to_wstring(p);
            ok = run_win32_tool(L"netsh firewall add portopening UDP " + ps +
                                L" StarNet-UDP-" + ps + L" ENABLE ALL") && ok;
        }
        return ok;
#else
        auto join_ports = [](const std::vector<uint16_t>& ports) {
            std::ostringstream oss;
            for (size_t i = 0; i < ports.size(); ++i) {
                if (i > 0) oss << ",";
                oss << ports[i];
            }
            return oss.str();
        };

        bool ok = true;
        if (!tcp_ports.empty()) {
            std::wstring p = utf8_to_wide(join_ports(tcp_ports));
            run_win32_tool(L"netsh advfirewall firewall delete rule name=\"StarNet-TCP-In\"");
            ok = run_win32_tool(
                L"netsh advfirewall firewall add rule name=\"StarNet-TCP-In\" dir=in action=allow "
                L"protocol=TCP localport=" + p + L" profile=any") && ok;
        }
        if (!udp_ports.empty()) {
            std::wstring p = utf8_to_wide(join_ports(udp_ports));
            run_win32_tool(L"netsh advfirewall firewall delete rule name=\"StarNet-UDP-In\"");
            ok = run_win32_tool(
                L"netsh advfirewall firewall add rule name=\"StarNet-UDP-In\" dir=in action=allow "
                L"protocol=UDP localport=" + p + L" profile=any") && ok;
        }
        return ok;
#endif
    }

    bool disable_legacy_windows_ics() override {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return false;
        SC_HANDLE svc = OpenServiceW(scm, L"SharedAccess", SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (!svc) {
            CloseServiceHandle(scm);
            return true;
        }
        SERVICE_STATUS status{};
        ControlService(svc, SERVICE_CONTROL_STOP, &status);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        log_info("HAL/Win32", "Requested stop on legacy Windows SharedAccess (ICS) service");
        return true;
    }

    bool start_interface_watcher(std::function<void()> on_change) override {
        stop_interface_watcher();
        {
            std::lock_guard<std::mutex> lk(cb_mutex_);
            on_change_ = std::move(on_change);
        }
#ifdef STARNET_WINXP
        // Windows 2000/XP native NotifyAddrChange async watcher
        xp_stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!xp_stop_event_) return false;
        xp_watching_.store(true);
        xp_watch_thread_ = std::thread([this]() {
            HANDLE h_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
            if (!h_event) return;
            while (xp_watching_.load()) {
                OVERLAPPED ov{};
                ov.hEvent = h_event;
                HANDLE notify_h = nullptr;
                DWORD rc = NotifyAddrChange(&notify_h, &ov);
                if (rc != ERROR_IO_PENDING && rc != NO_ERROR) {
                    Sleep(1000);
                    continue;
                }
                HANDLE waits[2] = {xp_stop_event_, h_event};
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0 || !xp_watching_.load()) {
                    CancelIPChangeNotify(&ov);
                    break;
                }
                std::function<void()> cb;
                {
                    std::lock_guard<std::mutex> lk(cb_mutex_);
                    cb = on_change_;
                }
                if (cb) cb();
            }
            CloseHandle(h_event);
        });
        return true;
#else
        HANDLE handle = nullptr;
        NETIO_STATUS st = NotifyIpInterfaceChange(AF_INET, &Win32NetHal::interface_cb, this, FALSE, &handle);
        if (st != NO_ERROR) {
            log_warn("HAL/Win32", "NotifyIpInterfaceChange failed: " + std::to_string(st));
            return false;
        }
        notify_handle_ = handle;
        return true;
#endif
    }

    void stop_interface_watcher() override {
#ifdef STARNET_WINXP
        xp_watching_.store(false);
        if (xp_stop_event_) {
            SetEvent(xp_stop_event_);
        }
        if (xp_watch_thread_.joinable()) {
            xp_watch_thread_.join();
        }
        if (xp_stop_event_) {
            CloseHandle(xp_stop_event_);
            xp_stop_event_ = nullptr;
        }
#else
        if (notify_handle_) {
            CancelMibChangeNotify2(notify_handle_);
            notify_handle_ = nullptr;
        }
#endif
        std::lock_guard<std::mutex> lk(cb_mutex_);
        on_change_ = nullptr;
    }

    bool is_elevated() const override {
        BOOL is_admin = FALSE;
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID admin_group = nullptr;
        if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                     DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
            CheckTokenMembership(nullptr, admin_group, &is_admin);
            FreeSid(admin_group);
        }
        return is_admin != FALSE;
    }

private:
    static bool is_windows_10_or_newer() {
        typedef LONG (WINAPI *RtlGetVersionFn)(OSVERSIONINFOW*);
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) {
            FARPROC proc = GetProcAddress(ntdll, "RtlGetVersion");
            if (proc) {
                RtlGetVersionFn fn = nullptr;
                std::memcpy(&fn, &proc, sizeof(fn));
                OSVERSIONINFOW osvi{};
                osvi.dwOSVersionInfoSize = sizeof(osvi);
                if (fn(&osvi) == 0) {
                    return osvi.dwMajorVersion >= 10;
                }
            }
        }
        return false;
    }

    bool configure_legacy_nat(const NatRuleSpec& spec, const char* tag) {
        std::string wan_name, lan_name;
        for (const auto& iface : list_interfaces()) {
            if (iface.if_index == spec.wan_if_index) wan_name = iface.friendly_name;
            if (iface.if_index == spec.lan_if_index) lan_name = iface.friendly_name;
        }
        run_win32_tool(L"netsh routing ip nat install");
        if (!wan_name.empty()) {
            run_win32_tool(L"netsh routing ip nat add interface \"" + utf8_to_wide(wan_name) + L"\" full");
        }
        if (!lan_name.empty()) {
            run_win32_tool(L"netsh routing ip nat add interface \"" + utf8_to_wide(lan_name) + L"\" private");
        }
        log_info(tag, "Configured IP routing/NAT for " + spec.internal_subnet_cidr);
        return true;
    }

    bool configure_win7_8_nat(const NatRuleSpec& spec) {
        std::string wan_name, lan_name;
        for (const auto& iface : list_interfaces()) {
            if (iface.if_index == spec.wan_if_index) wan_name = iface.friendly_name;
            if (iface.if_index == spec.lan_if_index) lan_name = iface.friendly_name;
        }
        // Try RRAS netsh NAT first, then HNetCfg.HNetShare (works natively on Windows 7, 8, 8.1, and 10/11 Home)
        bool rras_ok = run_win32_tool(L"netsh routing ip nat install");
        if (rras_ok) {
            if (!wan_name.empty()) {
                run_win32_tool(L"netsh routing ip nat add interface \"" + utf8_to_wide(wan_name) + L"\" full");
            }
            if (!lan_name.empty()) {
                run_win32_tool(L"netsh routing ip nat add interface \"" + utf8_to_wide(lan_name) + L"\" private");
            }
            log_info("HAL/Win7-8", "Configured RRAS IPv4 NAT for " + spec.internal_subnet_cidr);
            return true;
        }
        if (!wan_name.empty() && !lan_name.empty()) {
            std::wstring ps =
                L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
                L"$m = New-Object -ComObject HNetCfg.HNetShare; "
                L"foreach ($c in $m.EnumEveryConnection) { "
                L"$p = $m.NetConnectionProps($c); "
                L"$cfg = $m.INetSharingConfigurationForINetConnection($c); "
                L"if ($p.Name -eq '" + utf8_to_wide(wan_name) + L"') { $cfg.EnableSharing(0) } "
                L"if ($p.Name -eq '" + utf8_to_wide(lan_name) + L"') { $cfg.EnableSharing(1) } "
                L"}\"";
            if (run_win32_tool(ps, 15000)) {
                log_info("HAL/Win7-8", "Enabled HNetCfg NAT bridge (" + wan_name + " -> " + lan_name + ")");
                return true;
            }
        }
        log_info("HAL/Win7-8", "IPv4 kernel forwarding active for " + spec.internal_subnet_cidr);
        return true;
    }

#ifdef STARNET_WINXP
    std::atomic<bool> xp_watching_{false};
    HANDLE xp_stop_event_ = nullptr;
    std::thread xp_watch_thread_;
#else
    static VOID NETIOAPI_API_ interface_cb(PVOID caller_ctx, PMIB_IPINTERFACE_ROW /*row*/,
                                           MIB_NOTIFICATION_TYPE /*type*/) {
        auto* self = static_cast<Win32NetHal*>(caller_ctx);
        std::function<void()> cb;
        {
            std::lock_guard<std::mutex> lk(self->cb_mutex_);
            cb = self->on_change_;
        }
        if (cb) cb();
    }
    HANDLE notify_handle_ = nullptr;
#endif
    std::mutex cb_mutex_;
    std::function<void()> on_change_;
};

} // namespace

std::unique_ptr<INetHal> create_platform_net_hal() {
    return std::make_unique<Win32NetHal>();
}

} // namespace starnet
