#include "starnet/net_hal.hpp"
#include "starnet/log.hpp"
#include "starnet/socket_util.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <mutex>
#include <sstream>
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

        // Collect default routes (0.0.0.0/0) per interface index to pick exact WAN metrics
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

        ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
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
            iface.luid = aa->Luid.Value;
            iface.name = aa->AdapterName ? aa->AdapterName : "";
            iface.friendly_name = wide_to_utf8(aa->FriendlyName);
            iface.description = wide_to_utf8(aa->Description);
            iface.oper_up = (aa->OperStatus == IfOperStatusUp);
            iface.link_speed_bps = aa->TransmitLinkSpeed;
            iface.metric = aa->Ipv4Metric;
            iface.kind = classify_adapter(aa->IfType, iface.description, iface.friendly_name);
            if (iface.kind == STARNET_ADAPTER_LOOPBACK) {
                iface.role = STARNET_ROLE_LOOPBACK;
            }

            if (aa->PhysicalAddressLength >= 6) {
                std::memcpy(iface.mac.bytes, aa->PhysicalAddress, 6);
            }

            for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                    iface.ipv4_addr = ntohl(sin->sin_addr.s_addr);
                    iface.ipv4_mask = starnet_prefix_to_mask(ua->OnLinkPrefixLength);
                    break;
                }
            }

            for (auto* ga = aa->FirstGatewayAddress; ga != nullptr; ga = ga->Next) {
                if (ga->Address.lpSockaddr && ga->Address.lpSockaddr->sa_family == AF_INET) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(ga->Address.lpSockaddr);
                    iface.ipv4_gateway = ntohl(sin->sin_addr.s_addr);
                    iface.has_default_gateway = (iface.ipv4_gateway != 0);
                    break;
                }
            }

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

        // Fallback via netsh if CreateUnicastIpAddressEntry returned a conflict
        std::string ip_s = format_ipv4(ip_host);
        std::string mask_s = format_ipv4(starnet_prefix_to_mask(prefix_len));
        std::wstring cmd = L"netsh interface ipv4 set address name=" + std::to_wstring(if_index) +
                           L" static " + utf8_to_wide(ip_s) + L" " + utf8_to_wide(mask_s);
        bool ok = run_win32_tool(cmd);
        if (!ok) {
            log_warn("HAL/Win32", "Failed to assign static IPv4 on ifIndex " + std::to_string(if_index) +
                     " (NETIO_STATUS=" + std::to_string(st) + ")");
        }
        return ok;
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

        // Also toggle forwarding live on active interfaces via PowerShell Set-NetIPInterface
        std::wstring fwd_state = enable ? L"Enabled" : L"Disabled";
        run_win32_tool(L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "
                       L"\"Get-NetIPInterface -AddressFamily IPv4 | Set-NetIPInterface -Forwarding " +
                       fwd_state + L" -ErrorAction SilentlyContinue\"");

        return rc == ERROR_SUCCESS;
    }

    bool configure_nat(const NatRuleSpec& spec) override {
        // Uses Windows 10/11 native kernel WinNAT (NetNat) — reliable replacement for broken legacy SharedAccess ICS
        std::wstring wname = utf8_to_wide(spec.name);
        std::wstring wcidr = utf8_to_wide(spec.internal_subnet_cidr);
        std::wstring ps = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
                          L"Remove-NetNat -Name '" + wname + L"' -Confirm:$false -ErrorAction SilentlyContinue; "
                          L"New-NetNat -Name '" + wname + L"' -InternalIPInterfaceAddressPrefix '" + wcidr + L"'\"";
        bool ok = run_win32_tool(ps, 20000);
        if (ok) {
            log_info("HAL/Win32", "Configured Windows kernel WinNAT '" + spec.name +
                     "' for subnet " + spec.internal_subnet_cidr);
        } else {
            log_warn("HAL/Win32", "New-NetNat failed (ensure Administrator privileges & WinNAT available); "
                     "StarNet user-space services remain active.");
        }
        return ok;
    }

    bool remove_nat(const std::string& name) override {
        std::wstring wname = utf8_to_wide(name);
        std::wstring ps = L"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
                          L"Remove-NetNat -Name '" + wname + L"' -Confirm:$false -ErrorAction SilentlyContinue\"";
        return run_win32_tool(ps, 15000);
    }

    bool ensure_firewall_rules(const std::vector<uint16_t>& tcp_ports,
                               const std::vector<uint16_t>& udp_ports) override {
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
    }

    bool disable_legacy_windows_ics() override {
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) return false;
        SC_HANDLE svc = OpenServiceW(scm, L"SharedAccess", SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (!svc) {
            CloseServiceHandle(scm);
            return true; // Service not present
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
        on_change_ = std::move(on_change);
        HANDLE handle = nullptr;
        NETIO_STATUS st = NotifyIpInterfaceChange(AF_INET, &Win32NetHal::interface_cb, this, FALSE, &handle);
        if (st != NO_ERROR) {
            log_warn("HAL/Win32", "NotifyIpInterfaceChange failed: " + std::to_string(st));
            return false;
        }
        notify_handle_ = handle;
        return true;
    }

    void stop_interface_watcher() override {
        if (notify_handle_) {
            CancelMibChangeNotify2(notify_handle_);
            notify_handle_ = nullptr;
        }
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
    std::mutex cb_mutex_;
    std::function<void()> on_change_;
};

} // namespace

std::unique_ptr<INetHal> create_platform_net_hal() {
    return std::make_unique<Win32NetHal>();
}

} // namespace starnet
