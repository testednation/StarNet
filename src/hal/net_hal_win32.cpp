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
#include <ole2.h>
#include <oleauto.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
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

// Pure-C XP-safe IPv6 formatter (avoids Vista-only inet_ntop)
std::string format_ipv6_bytes(const uint8_t b[16]) {
    uint16_t w[8];
    for (int i = 0; i < 8; ++i) {
        w[i] = static_cast<uint16_t>((static_cast<uint16_t>(b[i * 2]) << 8) | b[i * 2 + 1]);
    }
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8; ) {
        if (w[i] != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && w[j] == 0) ++j;
        if (j - i > best_len && j - i >= 2) {
            best_start = i;
            best_len = j - i;
        }
        i = j;
    }
    std::ostringstream oss;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            oss << "::";
            i += best_len - 1;
            continue;
        }
        if (i > 0 && !(best_start >= 0 && i == best_start + best_len)) {
            oss << ":";
        }
        char hex[8];
        std::snprintf(hex, sizeof(hex), "%x", w[i]);
        oss << hex;
    }
    return oss.str();
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower(static_cast<unsigned char>(a)) ==
                                     std::tolower(static_cast<unsigned char>(b));
                          });
    return it != haystack.end();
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

const char* tcp_state_name(DWORD st) {
    switch (st) {
        case MIB_TCP_STATE_CLOSED:     return "CLOSED";
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:    return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default:                       return "UNKNOWN";
    }
}

// ============================================================================
// Zero-dependency COM IDispatch helpers (replaces netsh & powershell shell-outs)
// ============================================================================

struct ScopedCom {
    HRESULT hr = E_FAIL;
    ScopedCom() { hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED); }
    ~ScopedCom() {
        if (hr == S_OK || hr == S_FALSE) CoUninitialize();
    }
};

HRESULT disp_invoke(IDispatch* disp, WORD flags, const wchar_t* name,
                    VARIANT* args, UINT arg_count, VARIANT* result = nullptr) {
    if (!disp || !name) return E_POINTER;
    LPOLESTR member = const_cast<LPOLESTR>(name);
    DISPID dispid = 0;
    HRESULT hr = disp->GetIDsOfNames(IID_NULL, &member, 1, LOCALE_USER_DEFAULT, &dispid);
    if (FAILED(hr)) return hr;

    DISPPARAMS dp{};
    dp.rgvarg = args;
    dp.cArgs = arg_count;
    DISPID put_id = DISPID_PROPERTYPUT;
    if (flags & DISPATCH_PROPERTYPUT) {
        dp.rgdispidNamedArgs = &put_id;
        dp.cNamedArgs = 1;
    }
    return disp->Invoke(dispid, IID_NULL, LOCALE_USER_DEFAULT, flags, &dp, result, nullptr, nullptr);
}

HRESULT disp_put_bstr(IDispatch* disp, const wchar_t* prop, const std::wstring& val) {
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BSTR;
    v.bstrVal = SysAllocString(val.c_str());
    HRESULT hr = disp_invoke(disp, DISPATCH_PROPERTYPUT, prop, &v, 1);
    VariantClear(&v);
    return hr;
}

HRESULT disp_put_i4(IDispatch* disp, const wchar_t* prop, LONG val) {
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = val;
    HRESULT hr = disp_invoke(disp, DISPATCH_PROPERTYPUT, prop, &v, 1);
    return hr;
}

HRESULT disp_put_bool(IDispatch* disp, const wchar_t* prop, bool val) {
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_BOOL;
    v.boolVal = val ? VARIANT_TRUE : VARIANT_FALSE;
    return disp_invoke(disp, DISPATCH_PROPERTYPUT, prop, &v, 1);
}

IDispatch* com_create_progid(const wchar_t* progid) {
    CLSID clsid{};
    if (FAILED(CLSIDFromProgID(progid, &clsid))) return nullptr;
    IDispatch* disp = nullptr;
    if (FAILED(CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
                                IID_IDispatch, reinterpret_cast<void**>(&disp)))) {
        return nullptr;
    }
    return disp;
}

bool com_add_fw_policy2_rule(const std::wstring& rule_name, LONG proto, const std::wstring& ports_csv) {
    IDispatch* policy = com_create_progid(L"HNetCfg.FwPolicy2");
    if (!policy) return false;

    VARIANT rules_var;
    VariantInit(&rules_var);
    HRESULT hr = disp_invoke(policy, DISPATCH_PROPERTYGET, L"Rules", nullptr, 0, &rules_var);
    if (FAILED(hr) || rules_var.vt != VT_DISPATCH || !rules_var.pdispVal) {
        policy->Release();
        return false;
    }
    IDispatch* rules = rules_var.pdispVal;

    // Remove existing rule with same name (ignore failure if absent)
    {
        VARIANT vname;
        VariantInit(&vname);
        vname.vt = VT_BSTR;
        vname.bstrVal = SysAllocString(rule_name.c_str());
        disp_invoke(rules, DISPATCH_METHOD, L"Remove", &vname, 1);
        VariantClear(&vname);
    }

    IDispatch* rule = com_create_progid(L"HNetCfg.FWRule");
    bool ok = false;
    if (rule) {
        disp_put_bstr(rule, L"Name", rule_name);
        disp_put_bstr(rule, L"Description", L"StarNet automatic networking and device sharing");
        disp_put_i4(rule, L"Protocol", proto);     // 6=TCP, 17=UDP
        disp_put_bstr(rule, L"LocalPorts", ports_csv);
        disp_put_i4(rule, L"Direction", 1);        // NET_FW_RULE_DIR_IN
        disp_put_i4(rule, L"Action", 1);           // NET_FW_ACTION_ALLOW
        disp_put_i4(rule, L"Profiles", 0x7FFFFFFF);// NET_FW_PROFILE2_ALL
        disp_put_bool(rule, L"Enabled", true);

        VARIANT vrule;
        VariantInit(&vrule);
        vrule.vt = VT_DISPATCH;
        vrule.pdispVal = rule;
        hr = disp_invoke(rules, DISPATCH_METHOD, L"Add", &vrule, 1);
        ok = SUCCEEDED(hr);
        rule->Release();
    }

    VariantClear(&rules_var);
    policy->Release();
    return ok;
}

bool com_add_xp_fw_port(const std::wstring& rule_name, LONG proto, LONG port) {
    IDispatch* mgr = com_create_progid(L"HNetCfg.FwMgr");
    if (!mgr) return false;
    bool ok = false;

    VARIANT lp_var, prof_var, ports_var;
    VariantInit(&lp_var);
    VariantInit(&prof_var);
    VariantInit(&ports_var);

    if (SUCCEEDED(disp_invoke(mgr, DISPATCH_PROPERTYGET, L"LocalPolicy", nullptr, 0, &lp_var)) &&
        lp_var.vt == VT_DISPATCH && lp_var.pdispVal &&
        SUCCEEDED(disp_invoke(lp_var.pdispVal, DISPATCH_PROPERTYGET, L"CurrentProfile", nullptr, 0, &prof_var)) &&
        prof_var.vt == VT_DISPATCH && prof_var.pdispVal &&
        SUCCEEDED(disp_invoke(prof_var.pdispVal, DISPATCH_PROPERTYGET, L"GloballyOpenPorts", nullptr, 0, &ports_var)) &&
        ports_var.vt == VT_DISPATCH && ports_var.pdispVal) {
        IDispatch* op = com_create_progid(L"HNetCfg.FWOpenPort");
        if (op) {
            disp_put_bstr(op, L"Name", rule_name);
            disp_put_i4(op, L"Protocol", proto);
            disp_put_i4(op, L"Port", port);
            disp_put_i4(op, L"Scope", 0); // NET_FW_SCOPE_ALL
            disp_put_bool(op, L"Enabled", true);
            VARIANT vop;
            VariantInit(&vop);
            vop.vt = VT_DISPATCH;
            vop.pdispVal = op;
            ok = SUCCEEDED(disp_invoke(ports_var.pdispVal, DISPATCH_METHOD, L"Add", &vop, 1));
            op->Release();
        }
    }

    VariantClear(&ports_var);
    VariantClear(&prof_var);
    VariantClear(&lp_var);
    mgr->Release();
    return ok;
}

bool com_configure_netsharing(const std::wstring& wan_friendly, const std::wstring& lan_friendly, bool enable) {
    IDispatch* mgr = com_create_progid(L"HNetCfg.HNetShare");
    if (!mgr) return false;

    VARIANT coll_var;
    VariantInit(&coll_var);
    HRESULT hr = disp_invoke(mgr, DISPATCH_PROPERTYGET, L"EnumEveryConnection", nullptr, 0, &coll_var);
    if (FAILED(hr) || coll_var.vt != VT_DISPATCH || !coll_var.pdispVal) {
        mgr->Release();
        return false;
    }

    VARIANT enum_var;
    VariantInit(&enum_var);
    DISPPARAMS empty_dp{};
    hr = coll_var.pdispVal->Invoke(DISPID_NEWENUM, IID_NULL, LOCALE_USER_DEFAULT,
                                   DISPATCH_PROPERTYGET | DISPATCH_METHOD, &empty_dp, &enum_var, nullptr, nullptr);
    bool any_configured = false;
    if (SUCCEEDED(hr) && (enum_var.vt == VT_UNKNOWN || enum_var.vt == VT_DISPATCH) && enum_var.punkVal) {
        IEnumVARIANT* ev = nullptr;
        if (SUCCEEDED(enum_var.punkVal->QueryInterface(IID_IEnumVARIANT, reinterpret_cast<void**>(&ev))) && ev) {
            VARIANT item;
            VariantInit(&item);
            ULONG fetched = 0;
            while (ev->Next(1, &item, &fetched) == S_OK && fetched == 1) {
                VARIANT props_var;
                VariantInit(&props_var);
                if (SUCCEEDED(disp_invoke(mgr, DISPATCH_METHOD | DISPATCH_PROPERTYGET,
                                          L"NetConnectionProps", &item, 1, &props_var)) &&
                    props_var.vt == VT_DISPATCH && props_var.pdispVal) {
                    VARIANT name_var;
                    VariantInit(&name_var);
                    if (SUCCEEDED(disp_invoke(props_var.pdispVal, DISPATCH_PROPERTYGET,
                                              L"Name", nullptr, 0, &name_var)) &&
                        name_var.vt == VT_BSTR && name_var.bstrVal) {
                        std::wstring cname(name_var.bstrVal);
                        bool is_wan = (!wan_friendly.empty() && cname == wan_friendly);
                        bool is_lan = (!lan_friendly.empty() && cname == lan_friendly);
                        if (is_wan || is_lan) {
                            VARIANT cfg_var;
                            VariantInit(&cfg_var);
                            if (SUCCEEDED(disp_invoke(mgr, DISPATCH_METHOD | DISPATCH_PROPERTYGET,
                                                      L"INetSharingConfigurationForINetConnection",
                                                      &item, 1, &cfg_var)) &&
                                cfg_var.vt == VT_DISPATCH && cfg_var.pdispVal) {
                                if (enable) {
                                    VARIANT mode;
                                    VariantInit(&mode);
                                    mode.vt = VT_I4;
                                    mode.lVal = is_wan ? 0 : 1; // 0=PUBLIC (WAN), 1=PRIVATE (LAN)
                                    if (SUCCEEDED(disp_invoke(cfg_var.pdispVal, DISPATCH_METHOD,
                                                              L"EnableSharing", &mode, 1))) {
                                        any_configured = true;
                                    }
                                } else {
                                    if (SUCCEEDED(disp_invoke(cfg_var.pdispVal, DISPATCH_METHOD,
                                                              L"DisableSharing", nullptr, 0))) {
                                        any_configured = true;
                                    }
                                }
                            }
                            VariantClear(&cfg_var);
                        }
                    }
                    VariantClear(&name_var);
                }
                VariantClear(&props_var);
                VariantClear(&item);
            }
            ev->Release();
        }
    }

    VariantClear(&enum_var);
    VariantClear(&coll_var);
    mgr->Release();
    return any_configured;
}

// ============================================================================
// Dynamic Native ICMP Echo (iphlpapi.dll / icmp.dll — zero ping.exe)
// ============================================================================

struct IcmpEchoReply32 {
    ULONG Address;
    ULONG Status;
    ULONG RoundTripTime;
    USHORT DataSize;
    USHORT Reserved;
    PVOID Data;
    struct {
        UCHAR Ttl;
        UCHAR Tos;
        UCHAR Flags;
        UCHAR OptionsSize;
        PUCHAR OptionsData;
    } Options;
};

// ============================================================================
// Dynamic Native WLAN API structs (wlanapi.dll — zero hard DLL link dependency)
// ============================================================================

struct StarWlanInterfaceInfo {
    GUID InterfaceGuid;
    WCHAR strInterfaceDescription[256];
    DWORD isState;
};

struct StarWlanInterfaceInfoList {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    StarWlanInterfaceInfo InterfaceInfo[1];
};

struct StarDot11Ssid {
    ULONG uSSIDLength;
    UCHAR ucSSID[32];
};

struct StarWlanAvailableNetwork {
    WCHAR strProfileName[256];
    StarDot11Ssid dot11Ssid;
    DWORD dot11BssType;
    ULONG uNumberOfBssids;
    BOOL bNetworkConnectable;
    DWORD wlanNotConnectableReason;
    ULONG uNumberOfPhyTypes;
    DWORD dot11PhyTypes[8];
    BOOL bMorePhyTypes;
    ULONG wlanSignalQuality;
    BOOL bSecurityEnabled;
    DWORD dot11DefaultAuthAlgorithm;
    DWORD dot11DefaultCipherAlgorithm;
    DWORD dwFlags;
    DWORD dwReserved;
};

struct StarWlanAvailableNetworkList {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    StarWlanAvailableNetwork Network[1];
};

struct StarWlanHostedNetSettings {
    StarDot11Ssid hostedNetworkSSID;
    DWORD dwMaxNumberOfPeers;
};

const char* dot11_auth_name(DWORD a) {
    switch (a) {
        case 1: return "OPEN";
        case 2: return "SHARED";
        case 3: return "WPA";
        case 4: return "WPA-PSK";
        case 6: return "WPA2";
        case 7: return "WPA2-PSK";
        case 9: return "WPA3-SAE";
        default: return "SECURED";
    }
}

class Win32NetHal : public INetHal {
public:
    ~Win32NetHal() override {
        stop_interface_watcher();
    }

    std::vector<NetworkInterface> list_interfaces() override {
        std::vector<NetworkInterface> result;

        // 1. Default routes (0.0.0.0/0) per interface index
        struct DefaultRouteInfo {
            uint32_t gateway = 0;
            uint32_t metric = 9999;
        };
        std::unordered_map<uint32_t, DefaultRouteInfo> default_routes;
        for (const auto& r : list_routes()) {
            if (r.dest == 0 && r.mask == 0) {
                auto it = default_routes.find(r.if_index);
                if (it == default_routes.end() || r.metric < it->second.metric) {
                    default_routes[r.if_index] = {r.next_hop, r.metric};
                }
            }
        }

        // 2. IPv4 subnet masks from GetIpAddrTable (XP–11)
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

        // 3. Interface RX/TX throughput & packet counters from GetIfTable (XP–11)
        struct IfStats {
            uint64_t rx_bytes = 0, tx_bytes = 0, rx_pkts = 0, tx_pkts = 0, speed = 0;
            uint32_t mtu = 1500;
        };
        std::unordered_map<uint32_t, IfStats> if_stats;
        ULONG ift_size = 0;
        if (GetIfTable(nullptr, &ift_size, FALSE) == ERROR_INSUFFICIENT_BUFFER && ift_size > 0) {
            std::vector<uint8_t> ibuf(ift_size);
            auto* table = reinterpret_cast<MIB_IFTABLE*>(ibuf.data());
            if (GetIfTable(table, &ift_size, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                    const auto& row = table->table[i];
                    if_stats[row.dwIndex] = {
                        row.dwInOctets, row.dwOutOctets,
                        static_cast<uint64_t>(row.dwInUcastPkts) + row.dwInNUcastPkts,
                        static_cast<uint64_t>(row.dwOutUcastPkts) + row.dwOutNUcastPkts,
                        row.dwSpeed,
                        row.dwMtu
                    };
                }
            }
        }

        // 4. Enumerate adapters with AF_UNSPEC (IPv4 + IPv6 dual-stack!)
#ifdef STARNET_WINXP
        ULONG flags = GAA_FLAG_INCLUDE_PREFIX;
#else
        ULONG flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
#endif
        ULONG buf_size = 65536;
        std::vector<uint8_t> buf(buf_size);
        ULONG rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                        reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &buf_size);
        if (rc == ERROR_BUFFER_OVERFLOW) {
            buf.resize(buf_size);
            rc = GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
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
            iface.dhcp_enabled = (aa->Flags & IP_ADAPTER_DHCP_ENABLED) != 0;
            iface.mtu = aa->Mtu ? aa->Mtu : 1500;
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
            iface.metric = 500;
#endif

            auto sit = if_stats.find(iface.if_index);
            if (sit != if_stats.end()) {
                iface.rx_bytes = sit->second.rx_bytes;
                iface.tx_bytes = sit->second.tx_bytes;
                iface.rx_packets = sit->second.rx_pkts;
                iface.tx_packets = sit->second.tx_pkts;
                if (iface.link_speed_bps == 0) iface.link_speed_bps = sit->second.speed;
            }

            if (aa->PhysicalAddressLength >= 6) {
                std::memcpy(iface.mac.bytes, aa->PhysicalAddress, 6);
            }

            for (auto* ua = aa->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
                if (!ua->Address.lpSockaddr) continue;
                if (ua->Address.lpSockaddr->sa_family == AF_INET && iface.ipv4_addr == 0) {
                    auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
                    iface.ipv4_addr = ntohl(sin->sin_addr.s_addr);
#ifndef STARNET_WINXP
                    iface.ipv4_mask = starnet_prefix_to_mask(ua->OnLinkPrefixLength);
#else
                    auto mit = iface_masks.find(iface.if_index);
                    iface.ipv4_mask = (mit != iface_masks.end()) ? mit->second : starnet_prefix_to_mask(24);
#endif
                } else if (ua->Address.lpSockaddr->sa_family == AF_INET6 && iface.ipv6_addr.empty()) {
                    auto* sin6 = reinterpret_cast<sockaddr_in6*>(ua->Address.lpSockaddr);
                    iface.ipv6_addr = format_ipv6_bytes(reinterpret_cast<const uint8_t*>(&sin6->sin6_addr));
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
        ULONG nte_ctx = 0;
        ULONG nte_inst = 0;
        DWORD rc = AddIPAddress(htonl(ip_host), htonl(mask_host), if_index, &nte_ctx, &nte_inst);
        if (rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS || rc == ERROR_DUP_DOMAINNAME) {
            log_info("HAL/WinXP", "Assigned IPv4 " + format_ipv4(ip_host) + "/" +
                     std::to_string(prefix_len) + " to interface index " + std::to_string(if_index));
            return true;
        }
        log_warn("HAL/WinXP", "AddIPAddress failed on ifIndex " + std::to_string(if_index) +
                 " (error=" + std::to_string(rc) + ")");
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
        // Fallback to AddIPAddress (pure Win32 API, zero netsh)
        ULONG nte_ctx = 0, nte_inst = 0;
        DWORD rc = AddIPAddress(htonl(ip_host), htonl(mask_host), if_index, &nte_ctx, &nte_inst);
        return rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS;
#endif
    }

    bool configure_dns_servers(const std::string& adapter_name,
                               const std::vector<uint32_t>& dns_ips) override {
        if (adapter_name.empty()) return false;
        std::ostringstream csv;
        for (size_t i = 0; i < dns_ips.size(); ++i) {
            if (i > 0) csv << ",";
            csv << format_ipv4(dns_ips[i]);
        }
        std::wstring key_path = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" +
                                utf8_to_wide(adapter_name);
        HKEY hkey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path.c_str(), 0, KEY_SET_VALUE, &hkey) != ERROR_SUCCESS) {
            return false;
        }
        std::wstring wval = utf8_to_wide(csv.str());
        LONG rc = RegSetValueExW(hkey, L"NameServer", 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(wval.c_str()),
                                 static_cast<DWORD>((wval.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hkey);
        return rc == ERROR_SUCCESS;
    }

    uint32_t allocate_apipa_address(uint32_t /*if_index*/, const starnet_mac_t& mac) override {
        // RFC 3927 Link-Local 169.254.1.0 - 169.254.254.255 with native SendARP collision check
        uint32_t seed = (static_cast<uint32_t>(mac.bytes[4]) << 8) | mac.bytes[5];
        for (uint32_t attempt = 0; attempt < 8; ++attempt) {
            uint32_t v = (seed + attempt * 257u) & 0xFFFFu;
            uint8_t o3 = static_cast<uint8_t>(1 + ((v >> 8) % 254));
            uint8_t o4 = static_cast<uint8_t>(1 + (v & 0xFFu) % 254);
            uint32_t cand = starnet_ipv4_make(169, 254, o3, o4);
            if (!arp_resolve(cand, 0).has_value()) {
                return cand;
            }
        }
        return starnet_ipv4_make(169, 254, 47, 89);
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
        // Pure Win32 SetIpInterfaceEntry (zero netsh/powershell, works natively on Win7 through Win11!)
        for (const auto& iface : list_interfaces()) {
            if (iface.kind == STARNET_ADAPTER_LOOPBACK || !iface.oper_up) continue;
            MIB_IPINTERFACE_ROW row{};
            InitializeIpInterfaceEntry(&row);
            row.Family = AF_INET;
            row.InterfaceIndex = iface.if_index;
            if (GetIpInterfaceEntry(&row) == NO_ERROR) {
                row.ForwardingEnabled = enable ? TRUE : FALSE;
                row.SitePrefixLength = 0; // Required by SetIpInterfaceEntry for IPv4
                SetIpInterfaceEntry(&row);
            }
        }
#endif
        return rc == ERROR_SUCCESS;
    }

    bool configure_nat(const NatRuleSpec& spec) override {
        // Pure native COM INetSharingManager (HNetCfg.HNetShare) — zero powershell/netsh!
        // Works across Windows XP SP3, Windows 7, 8, 8.1, 10, and 11.
        std::wstring wan_name, lan_name;
        for (const auto& iface : list_interfaces()) {
            if (iface.if_index == spec.wan_if_index) wan_name = utf8_to_wide(iface.friendly_name);
            if (iface.if_index == spec.lan_if_index) lan_name = utf8_to_wide(iface.friendly_name);
        }
        last_wan_name_ = wan_name;
        last_lan_name_ = lan_name;

        ScopedCom com;
        bool ok = com_configure_netsharing(wan_name, lan_name, true);
        if (ok) {
            log_info("HAL/Win32", "Configured native COM IPv4 NAT/ICS for " + spec.internal_subnet_cidr);
        } else {
            log_info("HAL/Win32", "Native IPv4 forwarding + StarNet user-space proxy active for " +
                     spec.internal_subnet_cidr);
        }
        return true;
    }

    bool remove_nat(const std::string& /*name*/) override {
        if (last_wan_name_.empty() && last_lan_name_.empty()) return true;
        ScopedCom com;
        return com_configure_netsharing(last_wan_name_, last_lan_name_, false);
    }

    bool ensure_firewall_rules(const std::vector<uint16_t>& tcp_ports,
                               const std::vector<uint16_t>& udp_ports) override {
        // Pure native COM Windows Firewall API (INetFwPolicy2 on Win7-11, INetFwMgr on WinXP) — ZERO netsh!
        ScopedCom com;
        auto join_ports = [](const std::vector<uint16_t>& ports) {
            std::ostringstream oss;
            for (size_t i = 0; i < ports.size(); ++i) {
                if (i > 0) oss << ",";
                oss << ports[i];
            }
            return utf8_to_wide(oss.str());
        };

        bool ok_tcp = tcp_ports.empty() || com_add_fw_policy2_rule(L"StarNet-TCP-In", 6, join_ports(tcp_ports));
        bool ok_udp = udp_ports.empty() || com_add_fw_policy2_rule(L"StarNet-UDP-In", 17, join_ports(udp_ports));
        if (ok_tcp && ok_udp) {
            log_info("HAL/Win32", "Configured Windows Firewall rules natively via COM INetFwPolicy2");
            return true;
        }

        // Windows XP SP2/SP3 fallback via COM HNetCfg.FwMgr (zero netsh!)
        bool xp_ok = true;
        for (uint16_t p : tcp_ports) {
            xp_ok = com_add_xp_fw_port(L"StarNet-TCP-" + std::to_wstring(p), 6, p) && xp_ok;
        }
        for (uint16_t p : udp_ports) {
            xp_ok = com_add_xp_fw_port(L"StarNet-UDP-" + std::to_wstring(p), 17, p) && xp_ok;
        }
        if (xp_ok) {
            log_info("HAL/WinXP", "Configured Windows XP Firewall ports natively via COM HNetCfg.FwMgr");
        }
        return xp_ok;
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
        log_info("HAL/Win32", "Stopped legacy Windows SharedAccess service via SCM");
        return true;
    }

    std::vector<RouteRow> list_routes() override {
        std::vector<RouteRow> out;
        ULONG sz = 0;
        if (GetIpForwardTable(nullptr, &sz, FALSE) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::vector<uint8_t> buf(sz);
            auto* tbl = reinterpret_cast<MIB_IPFORWARDTABLE*>(buf.data());
            if (GetIpForwardTable(tbl, &sz, FALSE) == NO_ERROR) {
                out.reserve(tbl->dwNumEntries);
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& row = tbl->table[i];
                    out.push_back({
                        ntohl(row.dwForwardDest),
                        ntohl(row.dwForwardMask),
                        ntohl(row.dwForwardNextHop),
                        row.dwForwardIfIndex,
                        row.dwForwardMetric1
                    });
                }
            }
        }
        return out;
    }

    bool add_route(const RouteRow& route) override {
        MIB_IPFORWARDROW row{};
        row.dwForwardDest = htonl(route.dest);
        row.dwForwardMask = htonl(route.mask);
        row.dwForwardNextHop = htonl(route.next_hop);
        row.dwForwardIfIndex = route.if_index;
        row.dwForwardType = (route.next_hop == 0) ? 3 : 4; // direct vs indirect
        row.dwForwardProto = 3; // MIB_IPPROTO_NETMGMT
        row.dwForwardMetric1 = route.metric ? route.metric : 10;
        DWORD rc = CreateIpForwardEntry(&row);
        return rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS;
    }

    bool delete_route(const RouteRow& route) override {
        MIB_IPFORWARDROW row{};
        row.dwForwardDest = htonl(route.dest);
        row.dwForwardMask = htonl(route.mask);
        row.dwForwardNextHop = htonl(route.next_hop);
        row.dwForwardIfIndex = route.if_index;
        row.dwForwardProto = 3;
        return DeleteIpForwardEntry(&row) == NO_ERROR;
    }

    std::vector<ArpEntry> list_arp_table() override {
        std::vector<ArpEntry> out;
        ULONG sz = 0;
        if (GetIpNetTable(nullptr, &sz, FALSE) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
            std::vector<uint8_t> buf(sz);
            auto* tbl = reinterpret_cast<MIB_IPNETTABLE*>(buf.data());
            if (GetIpNetTable(tbl, &sz, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& row = tbl->table[i];
                    if (row.dwPhysAddrLen < 6) continue;
                    ArpEntry e;
                    e.ipv4 = ntohl(row.dwAddr);
                    std::memcpy(e.mac.bytes, row.bPhysAddr, 6);
                    e.if_index = row.dwIndex;
                    e.type = (row.dwType == MIB_IPNET_TYPE_STATIC) ? "static"
                             : (row.dwType == MIB_IPNET_TYPE_DYNAMIC ? "dynamic" : "other");
                    out.push_back(e);
                }
            }
        }
        return out;
    }

    std::optional<starnet_mac_t> arp_resolve(uint32_t target_ip, uint32_t src_ip) override {
        ULONG mac_buf[2] = {0, 0};
        ULONG mac_len = 6;
        DWORD rc = SendARP(htonl(target_ip), htonl(src_ip), mac_buf, &mac_len);
        if (rc == NO_ERROR && mac_len == 6) {
            starnet_mac_t mac{};
            std::memcpy(mac.bytes, mac_buf, 6);
            return mac;
        }
        return std::nullopt;
    }

    std::vector<SocketConnRow> list_connections() override {
        std::vector<SocketConnRow> out;

        // TCP connections (GetTcpTable works on Win98/XP/7/8/10/11)
        ULONG tsz = 0;
        if (GetTcpTable(nullptr, &tsz, FALSE) == ERROR_INSUFFICIENT_BUFFER && tsz > 0) {
            std::vector<uint8_t> buf(tsz);
            auto* tbl = reinterpret_cast<MIB_TCPTABLE*>(buf.data());
            if (GetTcpTable(tbl, &tsz, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    out.push_back({
                        "TCP",
                        ntohl(r.dwLocalAddr), ntohs(static_cast<uint16_t>(r.dwLocalPort)),
                        ntohl(r.dwRemoteAddr), ntohs(static_cast<uint16_t>(r.dwRemotePort)),
                        tcp_state_name(r.dwState), 0
                    });
                }
            }
        }

        // UDP endpoints
        ULONG usz = 0;
        if (GetUdpTable(nullptr, &usz, FALSE) == ERROR_INSUFFICIENT_BUFFER && usz > 0) {
            std::vector<uint8_t> buf(usz);
            auto* tbl = reinterpret_cast<MIB_UDPTABLE*>(buf.data());
            if (GetUdpTable(tbl, &usz, FALSE) == NO_ERROR) {
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    out.push_back({
                        "UDP",
                        ntohl(r.dwLocalAddr), ntohs(static_cast<uint16_t>(r.dwLocalPort)),
                        0, 0, "BOUND", 0
                    });
                }
            }
        }
        return out;
    }

    PingResult ping_ipv4(uint32_t target_ip, uint32_t timeout_ms) override {
        typedef HANDLE (WINAPI *IcmpCreateFileFn)(void);
        typedef BOOL (WINAPI *IcmpCloseHandleFn)(HANDLE);
        typedef DWORD (WINAPI *IcmpSendEchoFn)(HANDLE, ULONG, LPVOID, WORD, LPVOID, LPVOID, DWORD, DWORD);

        HMODULE mod = LoadLibraryW(L"iphlpapi.dll");
        auto load_sym = [](HMODULE m, const char* name) -> FARPROC {
            return m ? GetProcAddress(m, name) : nullptr;
        };
        FARPROC p_create = load_sym(mod, "IcmpCreateFile");
        FARPROC p_close = load_sym(mod, "IcmpCloseHandle");
        FARPROC p_send = load_sym(mod, "IcmpSendEcho");
        if (!p_create || !p_close || !p_send) {
            if (mod) FreeLibrary(mod);
            mod = LoadLibraryW(L"icmp.dll");
            p_create = load_sym(mod, "IcmpCreateFile");
            p_close = load_sym(mod, "IcmpCloseHandle");
            p_send = load_sym(mod, "IcmpSendEcho");
        }
        if (!p_create || !p_close || !p_send) {
            if (mod) FreeLibrary(mod);
            return {false, 0, 0, 0, "ICMP DLL unavailable"};
        }

        IcmpCreateFileFn fn_create = nullptr;
        IcmpCloseHandleFn fn_close = nullptr;
        IcmpSendEchoFn fn_send = nullptr;
        std::memcpy(&fn_create, &p_create, sizeof(fn_create));
        std::memcpy(&fn_close, &p_close, sizeof(fn_close));
        std::memcpy(&fn_send, &p_send, sizeof(fn_send));

        HANDLE h = fn_create();
        if (h == INVALID_HANDLE_VALUE) {
            FreeLibrary(mod);
            return {false, 0, 0, 0, "IcmpCreateFile failed"};
        }

        char send_data[32] = "StarNet-ICMP-Echo-Payload-00001";
        uint8_t reply_buf[sizeof(IcmpEchoReply32) + 64]{};
        DWORD count = fn_send(h, htonl(target_ip), send_data, sizeof(send_data),
                              nullptr, reply_buf, sizeof(reply_buf), timeout_ms);
        fn_close(h);
        FreeLibrary(mod);

        if (count == 0) {
            return {false, 0, 0, 0, "Request timed out"};
        }
        auto* rep = reinterpret_cast<IcmpEchoReply32*>(reply_buf);
        if (rep->Status != 0) {
            return {false, ntohl(rep->Address), rep->RoundTripTime, rep->Options.Ttl,
                    "ICMP status " + std::to_string(rep->Status)};
        }
        return {true, ntohl(rep->Address), rep->RoundTripTime, rep->Options.Ttl, ""};
    }

    std::vector<WifiNetwork> scan_wifi() override {
        std::vector<WifiNetwork> out;
        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) return out;

        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
        typedef DWORD (WINAPI *WlanGetAvailFn)(HANDLE, const GUID*, DWORD, PVOID, StarWlanAvailableNetworkList**);
        typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanEnumInterfacesFn fn_enum = nullptr;
        WlanGetAvailFn fn_avail = nullptr;
        WlanFreeMemoryFn fn_free = nullptr;

        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
            bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanGetAvailableNetworkList", fn_avail) &&
            bind_fn("WlanFreeMemory", fn_free)) {
            DWORD neg_ver = 0;
            HANDLE hclient = nullptr;
            if (fn_open(2, nullptr, &neg_ver, &hclient) == ERROR_SUCCESS ||
                fn_open(1, nullptr, &neg_ver, &hclient) == ERROR_SUCCESS) {
                StarWlanInterfaceInfoList* if_list = nullptr;
                if (fn_enum(hclient, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                    for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                        StarWlanAvailableNetworkList* net_list = nullptr;
                        if (fn_avail(hclient, &if_list->InterfaceInfo[i].InterfaceGuid, 0, nullptr, &net_list) == ERROR_SUCCESS &&
                            net_list) {
                            for (DWORD j = 0; j < net_list->dwNumberOfItems; ++j) {
                                const auto& n = net_list->Network[j];
                                if (n.dot11Ssid.uSSIDLength == 0) continue;
                                WifiNetwork w;
                                w.ssid.assign(reinterpret_cast<const char*>(n.dot11Ssid.ucSSID),
                                              std::min<ULONG>(n.dot11Ssid.uSSIDLength, 32));
                                w.signal_quality = n.wlanSignalQuality;
                                w.secured = (n.bSecurityEnabled != FALSE);
                                w.connected = (n.dwFlags & 0x1u) != 0;
                                w.auth = dot11_auth_name(n.dot11DefaultAuthAlgorithm);
                                out.push_back(std::move(w));
                            }
                            fn_free(net_list);
                        }
                    }
                    fn_free(if_list);
                }
                fn_close(hclient, nullptr);
            }
        }

        FreeLibrary(wlan);
        return out;
    }

    bool set_wifi_hotspot(bool enable, const std::string& ssid, const std::string& passphrase) override {
        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) return false;

        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanSetPropFn)(HANDLE, DWORD, DWORD, PVOID, PDWORD, PVOID);
        typedef DWORD (WINAPI *WlanSetKeyFn)(HANDLE, DWORD, PUCHAR, BOOL, BOOL, PDWORD, PVOID);
        typedef DWORD (WINAPI *WlanStartStopFn)(HANDLE, PDWORD, PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanSetPropFn fn_set_prop = nullptr;
        WlanSetKeyFn fn_set_key = nullptr;
        WlanStartStopFn fn_start = nullptr;
        WlanStartStopFn fn_stop = nullptr;

        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        bool ok = false;
        if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
            bind_fn("WlanHostedNetworkSetProperty", fn_set_prop) &&
            bind_fn("WlanHostedNetworkSetSecondaryKey", fn_set_key) &&
            bind_fn("WlanHostedNetworkStartUsing", fn_start) &&
            bind_fn("WlanHostedNetworkStopUsing", fn_stop)) {
            DWORD neg_ver = 0;
            HANDLE hclient = nullptr;
            if (fn_open(2, nullptr, &neg_ver, &hclient) == ERROR_SUCCESS) {
                DWORD fail_reason = 0;
                if (enable) {
                    BOOL allow = TRUE;
                    fn_set_prop(hclient, 3 /*enable*/, sizeof(allow), &allow, &fail_reason, nullptr);
                    if (!ssid.empty()) {
                        StarWlanHostedNetSettings cfg{};
                        cfg.hostedNetworkSSID.uSSIDLength = static_cast<ULONG>(std::min<size_t>(ssid.size(), 32));
                        std::memcpy(cfg.hostedNetworkSSID.ucSSID, ssid.data(), cfg.hostedNetworkSSID.uSSIDLength);
                        cfg.dwMaxNumberOfPeers = 16;
                        fn_set_prop(hclient, 0 /*connection_settings*/, sizeof(cfg), &cfg, &fail_reason, nullptr);
                    }
                    if (passphrase.size() >= 8) {
                        std::vector<UCHAR> key(passphrase.begin(), passphrase.end());
                        key.push_back(0);
                        fn_set_key(hclient, static_cast<DWORD>(key.size()), key.data(), TRUE, TRUE, &fail_reason, nullptr);
                    }
                    ok = (fn_start(hclient, &fail_reason, nullptr) == ERROR_SUCCESS);
                } else {
                    ok = (fn_stop(hclient, &fail_reason, nullptr) == ERROR_SUCCESS);
                }
                fn_close(hclient, nullptr);
            }
        }
        FreeLibrary(wlan);
        return ok;
    }

    bool start_interface_watcher(std::function<void()> on_change) override {
        stop_interface_watcher();
        {
            std::lock_guard<std::mutex> lk(cb_mutex_);
            on_change_ = std::move(on_change);
        }
#ifdef STARNET_WINXP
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
        if (xp_stop_event_) SetEvent(xp_stop_event_);
        if (xp_watch_thread_.joinable()) xp_watch_thread_.join();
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
    std::wstring last_wan_name_;
    std::wstring last_lan_name_;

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
