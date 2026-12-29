#include "starnet/net_hal.hpp"
#include "starnet/log.hpp"
#include "starnet/ndis_direct_wifi.hpp"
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
#include <setupapi.h>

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

std::string guid_to_string(const GUID& g) {
    char buf[64];
    std::snprintf(buf, sizeof(buf),
                  "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
                  static_cast<unsigned long>(g.Data1), g.Data2, g.Data3,
                  g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
                  g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return std::string(buf);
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
    if (needle.empty()) return true;
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower(static_cast<unsigned char>(a)) ==
                                     std::tolower(static_cast<unsigned char>(b));
                          });
    return it != haystack.end();
}

bool looks_like_physical_wifi_desc(const std::string& desc) {
    if (desc.empty()) return false;
    if (contains_ci(desc, "wan miniport") || contains_ci(desc, "virtual") ||
        contains_ci(desc, "wi-fi direct") || contains_ci(desc, "bluetooth") ||
        contains_ci(desc, "hyper-v") || contains_ci(desc, "vmware") ||
        contains_ci(desc, "loopback") || contains_ci(desc, "tap-windows")) {
        return false;
    }
    return contains_ci(desc, "wi-fi") || contains_ci(desc, "wifi") ||
           contains_ci(desc, "wireless") || contains_ci(desc, "802.11") ||
           contains_ci(desc, "wlan") || contains_ci(desc, "ax200") ||
           contains_ci(desc, "ax201") || contains_ci(desc, "ax210") ||
           contains_ci(desc, "ax211") || contains_ci(desc, "be200") ||
           contains_ci(desc, "mt7921") || contains_ci(desc, "mt7922") ||
           contains_ci(desc, "rtl88") || contains_ci(desc, "rtl818") ||
           contains_ci(desc, "centrino") || contains_ci(desc, "killer") ||
           contains_ci(desc, "qualcomm fastconnect") || contains_ci(desc, "atheros");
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

std::string lookup_process_name(DWORD pid) {
    if (pid == 0) return "Idle";
    if (pid == 4) return "System";

    // Dynamically load QueryFullProcessImageNameW (Vista+) or fallback to psapi.dll (XP)
    typedef BOOL (WINAPI *QueryFullNameFn)(HANDLE, DWORD, LPWSTR, PDWORD);
    static QueryFullNameFn s_qfn = nullptr;
    static bool s_checked_qfn = false;
    if (!s_checked_qfn) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) {
            FARPROC p = GetProcAddress(k32, "QueryFullProcessImageNameW");
            if (p) std::memcpy(&s_qfn, &p, sizeof(s_qfn));
        }
        s_checked_qfn = true;
    }

    HANDLE hp = OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, FALSE, pid);
    if (!hp) hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hp) return "";

    wchar_t path[MAX_PATH]{};
    DWORD sz = MAX_PATH;
    bool ok = false;
    if (s_qfn) {
        ok = (s_qfn(hp, 0, path, &sz) != FALSE);
    } else {
        HMODULE psapi = LoadLibraryW(L"psapi.dll");
        if (psapi) {
            typedef DWORD (WINAPI *GetModBaseFn)(HANDLE, HMODULE, LPWSTR, DWORD);
            GetModBaseFn fn = nullptr;
            FARPROC p = GetProcAddress(psapi, "GetModuleBaseNameW");
            if (p) {
                std::memcpy(&fn, &p, sizeof(fn));
                ok = (fn(hp, nullptr, path, MAX_PATH) > 0);
            }
            FreeLibrary(psapi);
        }
    }
    CloseHandle(hp);
    if (!ok || path[0] == L'\0') return "";
    std::string full = wide_to_utf8(path);
    auto slash = full.find_last_of("\\/");
    return (slash == std::string::npos) ? full : full.substr(slash + 1);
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
        disp_put_i4(rule, L"Protocol", proto);
        disp_put_bstr(rule, L"LocalPorts", ports_csv);
        disp_put_i4(rule, L"Direction", 1);
        disp_put_i4(rule, L"Action", 1);
        disp_put_i4(rule, L"Profiles", 0x7FFFFFFF);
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
            disp_put_i4(op, L"Scope", 0);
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
                                    mode.lVal = is_wan ? 0 : 1;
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
// Pure-C++ Win10/11 WinRT Mobile Hotspot via dynamically loaded combase.dll
// (Zero WinRT SDK dependency, 100% XP/Win7 safe via GetProcAddress)
// ============================================================================

struct SnHString__ { int unused; };
using SnHString = SnHString__*;

struct SnIInspectable : IUnknown {
    virtual HRESULT STDMETHODCALLTYPE GetIids(ULONG*, IID**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetRuntimeClassName(SnHString*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTrustLevel(int*) = 0;
};

struct SnIAsyncInfo : SnIInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Id(UINT32*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Status(int* status) = 0; // 0=Started,1=Completed,2=Canceled,3=Error
    virtual HRESULT STDMETHODCALLTYPE get_ErrorCode(HRESULT* hr) = 0;
    virtual HRESULT STDMETHODCALLTYPE Cancel() = 0;
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;
};

struct SnINetworkInformationStatics : SnIInspectable {
    virtual HRESULT STDMETHODCALLTYPE GetConnectionProfiles(void**) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetInternetConnectionProfile(SnIInspectable** out_profile) = 0;
};

struct SnITetheringAccessPointConfig : SnIInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_Ssid(SnHString*) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_Ssid(SnHString) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Passphrase(SnHString*) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_Passphrase(SnHString) = 0;
};

struct SnITetheringManagerStatics : SnIInspectable {
    virtual HRESULT STDMETHODCALLTYPE GetTetheringCapability(SnHString, int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateFromNetworkAccountId(SnHString, SnIInspectable**) = 0;
};

struct SnITetheringManagerStatics2 : SnIInspectable {
    virtual HRESULT STDMETHODCALLTYPE GetTetheringCapabilityFromConnectionProfile(SnIInspectable*, int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateFromConnectionProfile(SnIInspectable* profile, SnIInspectable** out_mgr) = 0;
};

struct SnITetheringManager : SnIInspectable {
    virtual HRESULT STDMETHODCALLTYPE get_ClientCount(UINT32*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_MaxClientCount(UINT32*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetTetheringClients(void**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_TetheringOperationalState(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE GetCurrentAccessPointConfiguration(SnITetheringAccessPointConfig** cfg) = 0;
    virtual HRESULT STDMETHODCALLTYPE ConfigureAccessPointAsync(SnITetheringAccessPointConfig* cfg, SnIInspectable** op) = 0;
    virtual HRESULT STDMETHODCALLTYPE StartTetheringAsync(SnIInspectable** op) = 0;
    virtual HRESULT STDMETHODCALLTYPE StopTetheringAsync(SnIInspectable** op) = 0;
};

bool wait_winrt_async(SnIInspectable* async_obj, DWORD max_ms = 6000) {
    if (!async_obj) return false;
    static const IID kIAsyncInfo = {0x00000036, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
    SnIAsyncInfo* info = nullptr;
    if (FAILED(async_obj->QueryInterface(kIAsyncInfo, reinterpret_cast<void**>(&info))) || !info) {
        return false;
    }
    DWORD waited = 0;
    int status = 0;
    while (waited < max_ms) {
        if (FAILED(info->get_Status(&status))) break;
        if (status != 0) break;
        Sleep(100);
        waited += 100;
    }
    info->Release();
    return status == 1; // AsyncStatus::Completed
}

bool try_win10_winrt_hotspot(bool enable, const std::string& ssid, const std::string& passphrase) {
    HMODULE combase = LoadLibraryW(L"combase.dll");
    if (!combase) return false;

    typedef HRESULT (WINAPI *RoInitializeFn)(int);
    typedef VOID    (WINAPI *RoUninitializeFn)(void);
    typedef HRESULT (WINAPI *RoGetActivationFactoryFn)(SnHString, REFIID, void**);
    typedef HRESULT (WINAPI *WinCreateStrFn)(LPCWSTR, UINT32, SnHString*);
    typedef HRESULT (WINAPI *WinDeleteStrFn)(SnHString);

    RoInitializeFn fn_ro_init = nullptr;
    RoUninitializeFn fn_ro_uninit = nullptr;
    RoGetActivationFactoryFn fn_ro_fact = nullptr;
    WinCreateStrFn fn_hstr_new = nullptr;
    WinDeleteStrFn fn_hstr_del = nullptr;

    auto bind = [&](const char* name, auto& fn) {
        FARPROC p = GetProcAddress(combase, name);
        if (p) std::memcpy(&fn, &p, sizeof(fn));
        return p != nullptr;
    };

    bool ok = false;
    if (bind("RoInitialize", fn_ro_init) && bind("RoUninitialize", fn_ro_uninit) &&
        bind("RoGetActivationFactory", fn_ro_fact) && bind("WindowsCreateString", fn_hstr_new) &&
        bind("WindowsDeleteString", fn_hstr_del)) {
        HRESULT hr_init = fn_ro_init(1 /*RO_INIT_MULTITHREADED*/);
        bool did_init = (hr_init == S_OK || hr_init == S_FALSE);

        auto make_hstr = [&](const std::wstring& s) -> SnHString {
            SnHString h = nullptr;
            fn_hstr_new(s.c_str(), static_cast<UINT32>(s.size()), &h);
            return h;
        };

        // IIDs for Windows.Networking.Connectivity.INetworkInformationStatics &
        // Windows.Networking.NetworkOperators.INetworkOperatorTetheringManagerStatics2
        static const IID kINetInfoStatics =
            {0x5074F851, 0x950D, 0x4165, {0x9C, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1E, 0xEA}};
        static const IID kITetherStatics2 =
            {0xE0248292, 0xF787, 0x496A, {0x9D, 0x52, 0x26, 0x98, 0xDF, 0x56, 0x8F, 0xB8}};
        static const IID kITetherMgr =
            {0xD45A8DA0, 0x0E86, 0x4D98, {0x8B, 0xA4, 0xDD, 0x70, 0xD4, 0xB7, 0x64, 0xD3}};

        SnHString cls_net = make_hstr(L"Windows.Networking.Connectivity.NetworkInformation");
        SnINetworkInformationStatics* net_statics = nullptr;
        if (cls_net && SUCCEEDED(fn_ro_fact(cls_net, kINetInfoStatics, reinterpret_cast<void**>(&net_statics))) && net_statics) {
            SnIInspectable* profile = nullptr;
            if (SUCCEEDED(net_statics->GetInternetConnectionProfile(&profile)) && profile) {
                SnHString cls_tether = make_hstr(L"Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager");
                SnITetheringManagerStatics2* tether_statics = nullptr;
                if (cls_tether && SUCCEEDED(fn_ro_fact(cls_tether, kITetherStatics2, reinterpret_cast<void**>(&tether_statics))) && tether_statics) {
                    SnIInspectable* mgr_raw = nullptr;
                    if (SUCCEEDED(tether_statics->CreateFromConnectionProfile(profile, &mgr_raw)) && mgr_raw) {
                        SnITetheringManager* mgr = nullptr;
                        if (SUCCEEDED(mgr_raw->QueryInterface(kITetherMgr, reinterpret_cast<void**>(&mgr))) && mgr) {
                            if (enable && (!ssid.empty() || passphrase.size() >= 8)) {
                                SnITetheringAccessPointConfig* ap_cfg = nullptr;
                                if (SUCCEEDED(mgr->GetCurrentAccessPointConfiguration(&ap_cfg)) && ap_cfg) {
                                    if (!ssid.empty()) {
                                        SnHString hs = make_hstr(utf8_to_wide(ssid));
                                        if (hs) { ap_cfg->put_Ssid(hs); fn_hstr_del(hs); }
                                    }
                                    if (passphrase.size() >= 8) {
                                        SnHString hp = make_hstr(utf8_to_wide(passphrase));
                                        if (hp) { ap_cfg->put_Passphrase(hp); fn_hstr_del(hp); }
                                    }
                                    SnIInspectable* cfg_op = nullptr;
                                    if (SUCCEEDED(mgr->ConfigureAccessPointAsync(ap_cfg, &cfg_op)) && cfg_op) {
                                        wait_winrt_async(cfg_op, 4000);
                                        cfg_op->Release();
                                    }
                                    ap_cfg->Release();
                                }
                            }
                            SnIInspectable* op = nullptr;
                            HRESULT hr_op = enable ? mgr->StartTetheringAsync(&op) : mgr->StopTetheringAsync(&op);
                            if (SUCCEEDED(hr_op) && op) {
                                ok = wait_winrt_async(op, 6000);
                                op->Release();
                            }
                            mgr->Release();
                        }
                        mgr_raw->Release();
                    }
                    tether_statics->Release();
                }
                if (cls_tether) fn_hstr_del(cls_tether);
                profile->Release();
            }
            net_statics->Release();
        }
        if (cls_net) fn_hstr_del(cls_net);
        if (did_init) fn_ro_uninit();
    }
    FreeLibrary(combase);
    return ok;
}

// ============================================================================
// Dynamic Native ICMP Echo (iphlpapi.dll / icmp.dll — zero ping.exe)
// ============================================================================

struct StarIpOptionInfo {
    UCHAR Ttl;
    UCHAR Tos;
    UCHAR Flags;
    UCHAR OptionsSize;
    PUCHAR OptionsData;
};

struct IcmpEchoReplyNative {
    ULONG Address;
    ULONG Status;
    ULONG RoundTripTime;
    USHORT DataSize;
    USHORT Reserved;
    PVOID Data;
    StarIpOptionInfo Options;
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

struct StarWlanRateSet {
    ULONG uRateSetLength;
    USHORT usRateSet[126];
};

struct StarWlanBssEntry {
    StarDot11Ssid dot11Ssid;
    ULONG uPhyId;
    UCHAR dot11Bssid[6];
    DWORD dot11BssType;
    DWORD dot11BssPhyType;
    LONG lRssi;
    ULONG uLinkQuality;
    BOOLEAN bInRegDomain;
    USHORT usBeaconPeriod;
    ULONGLONG ullTimestamp;
    ULONGLONG ullHostTimestamp;
    USHORT usCapabilityInformation;
    ULONG ulChCenterFrequency;
    StarWlanRateSet wlanRateSet;
    ULONG ulIeOffset;
    ULONG ulIeSize;
};

struct StarWlanBssList {
    DWORD dwTotalSize;
    DWORD dwNumberOfItems;
    StarWlanBssEntry wlanBssEntries[1];
};

struct StarWlanConnectionParams {
    DWORD wlanConnectionMode; // 0=profile
    LPCWSTR strProfile;
    StarDot11Ssid* pDot11Ssid;
    PVOID pDesiredBssidList;
    DWORD dot11BssType;       // 1=infrastructure, 3=any
    DWORD dwFlags;            // 1=hidden
};

struct StarWlanProfileInfo {
    WCHAR strProfileName[256];
    DWORD dwFlags;
};

struct StarWlanProfileInfoList {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
    StarWlanProfileInfo ProfileInfo[1];
};

struct StarWlanPhyRadioState {
    DWORD dwPhyIndex;
    DWORD dot11SoftwareRadioState; // 1=on, 2=off
    DWORD dot11HardwareRadioState; // 1=on, 2=off
};

struct StarWlanRadioState {
    DWORD dwNumberOfPhys;
    StarWlanPhyRadioState PhyRadioState[64];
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
        case 8: return "WPA3";
        case 9: return "WPA3-SAE";
        case 10: return "OWE";
        default: return "SECURED";
    }
}

const char* dot11_cipher_name(DWORD c) {
    switch (c) {
        case 0: return "NONE";
        case 1: return "WEP40";
        case 2: return "TKIP";
        case 4: return "AES";
        case 5: return "WEP104";
        case 8: return "GCMP";
        case 9: return "GCMP-256";
        default: return "AUTO";
    }
}

void freq_khz_to_band_channel(ULONG freq_khz, std::string& band, uint32_t& channel) {
    uint32_t mhz = (freq_khz > 100000u) ? (freq_khz / 1000u) : freq_khz;
    if (mhz >= 2412 && mhz <= 2484) {
        band = "2.4GHz";
        channel = (mhz == 2484) ? 14 : ((mhz - 2407) / 5);
    } else if (mhz >= 5160 && mhz <= 5885) {
        band = "5GHz";
        channel = (mhz - 5000) / 5;
    } else if (mhz == 5935) {
        band = "6GHz";
        channel = 2;
    } else if (mhz >= 5955 && mhz <= 7115) {
        band = "6GHz";
        channel = (mhz - 5950) / 5;
    } else {
        band.clear();
        channel = 0;
    }
}

std::string extract_xml_tag(const std::string& xml, const std::string& tag) {
    std::string open = "<" + tag + ">";
    std::string close = "</" + tag + ">";
    auto p1 = xml.find(open);
    if (p1 == std::string::npos) return {};
    p1 += open.size();
    auto p2 = xml.find(close, p1);
    if (p2 == std::string::npos) return {};
    return xml.substr(p1, p2 - p1);
}

constexpr GUID kGuidDevClassNet = {0x4d36e972u, 0xe325u, 0x11ceu, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};

// ============================================================================
// Dynamic CfgMgr32 helpers (zero Vista+ static imports, works XP - Win11)
// ============================================================================

struct CfgMgrApi {
    HMODULE mod = nullptr;
    typedef DWORD (WINAPI *GetDevNodeStatusFn)(PULONG, PULONG, DWORD, ULONG);
    typedef DWORD (WINAPI *DisableDevNodeFn)(DWORD, ULONG);
    typedef DWORD (WINAPI *EnableDevNodeFn)(DWORD, ULONG);
    typedef DWORD (WINAPI *GetParentFn)(PDWORD, DWORD, ULONG);
    typedef DWORD (WINAPI *ReenumerateFn)(DWORD, ULONG);
    typedef DWORD (WINAPI *GetDeviceIdFn)(DWORD, PWSTR, ULONG, ULONG);

    GetDevNodeStatusFn get_status = nullptr;
    DisableDevNodeFn disable_node = nullptr;
    EnableDevNodeFn enable_node = nullptr;
    GetParentFn get_parent = nullptr;
    ReenumerateFn reenumerate = nullptr;
    GetDeviceIdFn get_device_id = nullptr;

    CfgMgrApi() {
        mod = LoadLibraryW(L"cfgmgr32.dll");
        if (!mod) mod = LoadLibraryW(L"setupapi.dll");
        if (!mod) return;
        auto bind = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(mod, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
        };
        bind("CM_Get_DevNode_Status", get_status);
        bind("CM_Disable_DevNode", disable_node);
        bind("CM_Enable_DevNode", enable_node);
        bind("CM_Get_Parent", get_parent);
        bind("CM_Reenumerate_DevNode", reenumerate);
        bind("CM_Get_Device_IDW", get_device_id);
    }
    ~CfgMgrApi() {
        if (mod) FreeLibrary(mod);
    }
    bool valid() const { return get_status && disable_node && enable_node; }
};

bool ensure_windows_service_running(const wchar_t* svc_name, bool force_restart, bool configure_recovery) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    DWORD access = SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_CHANGE_CONFIG;
    SC_HANDLE svc = OpenServiceW(scm, svc_name, access);
    if (!svc) {
        svc = OpenServiceW(scm, svc_name, SERVICE_QUERY_STATUS | SERVICE_START);
    }
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }

    if (configure_recovery) {
        SC_ACTION actions[3]{};
        actions[0] = {SC_ACTION_RESTART, 2000};
        actions[1] = {SC_ACTION_RESTART, 5000};
        actions[2] = {SC_ACTION_RESTART, 10000};
        SERVICE_FAILURE_ACTIONSW fa{};
        fa.dwResetPeriod = 86400;
        fa.cActions = 3;
        fa.lpsaActions = actions;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    }

    SERVICE_STATUS st{};
    bool ok = false;
    if (QueryServiceStatus(svc, &st)) {
        if (force_restart && st.dwCurrentState == SERVICE_RUNNING) {
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int i = 0; i < 20; ++i) {
                Sleep(150);
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
        if (st.dwCurrentState != SERVICE_RUNNING) {
            if (StartServiceW(svc, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
                for (int i = 0; i < 25; ++i) {
                    Sleep(150);
                    if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) {
                        ok = true;
                        break;
                    }
                }
            }
        } else {
            ok = true;
        }
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool is_windows_service_running(const wchar_t* svc_name) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, svc_name, SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st{};
    bool running = (QueryServiceStatus(svc, &st) != FALSE) && (st.dwCurrentState == SERVICE_RUNNING);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return running;
}

bool check_wifi_pnp_power_hardened() {
    HKEY cls = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
                      0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &cls) != ERROR_SUCCESS) {
        return false;
    }
    bool any_wifi = false;
    bool all_hardened = true;
    for (DWORD idx = 0; ; ++idx) {
        wchar_t subname[64]{};
        DWORD sublen = 64;
        if (RegEnumKeyExW(cls, idx, subname, &sublen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        HKEY sub = nullptr;
        if (RegOpenKeyExW(cls, subname, 0, KEY_QUERY_VALUE, &sub) != ERROR_SUCCESS) continue;
        wchar_t desc[256]{};
        DWORD dsz = sizeof(desc);
        DWORD dtype = 0;
        if (RegQueryValueExW(sub, L"DriverDesc", nullptr, &dtype, reinterpret_cast<BYTE*>(desc), &dsz) == ERROR_SUCCESS &&
            dtype == REG_SZ) {
            if (looks_like_physical_wifi_desc(wide_to_utf8(desc))) {
                any_wifi = true;
                DWORD pnp_cap = 0, psz = sizeof(pnp_cap), ptype = 0;
                if (RegQueryValueExW(sub, L"PnPCapabilities", nullptr, &ptype,
                                     reinterpret_cast<BYTE*>(&pnp_cap), &psz) != ERROR_SUCCESS ||
                    (pnp_cap & 0x18u) != 0x18u) {
                    all_hardened = false;
                }
            }
        }
        RegCloseKey(sub);
    }
    RegCloseKey(cls);
    return any_wifi && all_hardened;
}

// ============================================================================
// Win32NetHal implementation
// ============================================================================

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

        // 3. Interface RX/TX throughput & packet counters:
        //    Use 64-bit GetIfTable2 dynamically on Vista–Win11 (eliminates 4 GiB wraparound!),
        //    falling back to 32-bit GetIfTable on Windows XP.
        struct IfStats {
            uint64_t rx_bytes = 0, tx_bytes = 0, rx_pkts = 0, tx_pkts = 0, speed = 0;
            uint32_t mtu = 1500;
        };
        std::unordered_map<uint32_t, IfStats> if_stats;
        bool got_64bit_stats = false;
#ifndef STARNET_WINXP
        {
            typedef NETIO_STATUS (WINAPI *GetIfTable2Fn)(PMIB_IF_TABLE2*);
            typedef VOID         (WINAPI *FreeMibTableFn)(PVOID);
            HMODULE iphlp = GetModuleHandleW(L"iphlpapi.dll");
            if (iphlp) {
                GetIfTable2Fn fn_get2 = nullptr;
                FreeMibTableFn fn_free = nullptr;
                FARPROC p1 = GetProcAddress(iphlp, "GetIfTable2");
                FARPROC p2 = GetProcAddress(iphlp, "FreeMibTable");
                if (p1 && p2) {
                    std::memcpy(&fn_get2, &p1, sizeof(fn_get2));
                    std::memcpy(&fn_free, &p2, sizeof(fn_free));
                    PMIB_IF_TABLE2 tbl2 = nullptr;
                    if (fn_get2(&tbl2) == NO_ERROR && tbl2) {
                        for (ULONG i = 0; i < tbl2->NumEntries; ++i) {
                            const auto& row = tbl2->Table[i];
                            if_stats[row.InterfaceIndex] = {
                                row.InOctets, row.OutOctets,
                                row.InUcastPkts + row.InNUcastPkts,
                                row.OutUcastPkts + row.OutNUcastPkts,
                                row.TransmitLinkSpeed,
                                row.Mtu
                            };
                        }
                        fn_free(tbl2);
                        got_64bit_stats = true;
                    }
                }
            }
        }
#endif
        if (!got_64bit_stats) {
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
        ULONG nte_ctx = 0, nte_inst = 0;
        DWORD rc = AddIPAddress(htonl(ip_host), htonl(mask_host), if_index, &nte_ctx, &nte_inst);
        return rc == NO_ERROR || rc == ERROR_OBJECT_ALREADY_EXISTS;
#endif
    }

    bool configure_dns_servers(const std::string& adapter_name,
                               const std::vector<uint32_t>& dns_ips) override {
        if (adapter_name.empty()) return false;
        // Allow passing friendly name or adapter GUID
        std::string guid = adapter_name;
        if (guid.front() != '{') {
            for (const auto& iface : list_interfaces()) {
                if (contains_ci(iface.friendly_name, adapter_name) || contains_ci(iface.name, adapter_name)) {
                    guid = iface.name;
                    break;
                }
            }
        }
        std::ostringstream csv;
        for (size_t i = 0; i < dns_ips.size(); ++i) {
            if (i > 0) csv << ",";
            csv << format_ipv4(dns_ips[i]);
        }
        std::wstring key_path = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" +
                                utf8_to_wide(guid);
        HKEY hkey = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_path.c_str(), 0, KEY_SET_VALUE, &hkey) != ERROR_SUCCESS) {
            return false;
        }
        std::wstring wval = utf8_to_wide(csv.str());
        LONG rc = RegSetValueExW(hkey, L"NameServer", 0, REG_SZ,
                                 reinterpret_cast<const BYTE*>(wval.c_str()),
                                 static_cast<DWORD>((wval.size() + 1) * sizeof(wchar_t)));
        RegCloseKey(hkey);
        flush_dns_cache();
        return rc == ERROR_SUCCESS;
    }

    uint32_t allocate_apipa_address(uint32_t /*if_index*/, const starnet_mac_t& mac) override {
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
        for (const auto& iface : list_interfaces()) {
            if (iface.kind == STARNET_ADAPTER_LOOPBACK || !iface.oper_up) continue;
            MIB_IPINTERFACE_ROW row{};
            InitializeIpInterfaceEntry(&row);
            row.Family = AF_INET;
            row.InterfaceIndex = iface.if_index;
            if (GetIpInterfaceEntry(&row) == NO_ERROR) {
                row.ForwardingEnabled = enable ? TRUE : FALSE;
                row.SitePrefixLength = 0;
                SetIpInterfaceEntry(&row);
            }
        }
#endif
        return rc == ERROR_SUCCESS;
    }

    bool configure_nat(const NatRuleSpec& spec) override {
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
        row.dwForwardType = (route.next_hop == 0) ? 3 : 4;
        row.dwForwardProto = 3;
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
        std::unordered_map<DWORD, std::string> pid_cache;
        auto get_proc = [&](DWORD pid) -> std::string {
            auto it = pid_cache.find(pid);
            if (it != pid_cache.end()) return it->second;
            std::string name = lookup_process_name(pid);
            pid_cache[pid] = name;
            return name;
        };

        // Dynamically load GetExtendedTcpTable / GetExtendedUdpTable (WinXP SP2 through Win11)
        typedef DWORD (WINAPI *GetExtTcpFn)(PVOID, PDWORD, BOOL, ULONG, DWORD, ULONG);
        typedef DWORD (WINAPI *GetExtUdpFn)(PVOID, PDWORD, BOOL, ULONG, DWORD, ULONG);
        HMODULE iphlp = GetModuleHandleW(L"iphlpapi.dll");
        GetExtTcpFn fn_ext_tcp = nullptr;
        GetExtUdpFn fn_ext_udp = nullptr;
        if (iphlp) {
            FARPROC pt = GetProcAddress(iphlp, "GetExtendedTcpTable");
            FARPROC pu = GetProcAddress(iphlp, "GetExtendedUdpTable");
            if (pt) std::memcpy(&fn_ext_tcp, &pt, sizeof(fn_ext_tcp));
            if (pu) std::memcpy(&fn_ext_udp, &pu, sizeof(fn_ext_udp));
        }

        bool got_tcp = false;
        if (fn_ext_tcp) {
            struct TcpRowOwnerPid {
                DWORD dwState;
                DWORD dwLocalAddr;
                DWORD dwLocalPort;
                DWORD dwRemoteAddr;
                DWORD dwRemotePort;
                DWORD dwOwningPid;
            };
            struct TcpTableOwnerPid {
                DWORD dwNumEntries;
                TcpRowOwnerPid table[1];
            };
            DWORD sz = 0;
            if (fn_ext_tcp(nullptr, &sz, FALSE, AF_INET, 5 /*TCP_TABLE_OWNER_PID_ALL*/, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                std::vector<uint8_t> buf(sz);
                if (fn_ext_tcp(buf.data(), &sz, FALSE, AF_INET, 5, 0) == NO_ERROR) {
                    auto* tbl = reinterpret_cast<TcpTableOwnerPid*>(buf.data());
                    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                        const auto& r = tbl->table[i];
                        out.push_back({
                            "TCP",
                            ntohl(r.dwLocalAddr), ntohs(static_cast<uint16_t>(r.dwLocalPort)),
                            ntohl(r.dwRemoteAddr), ntohs(static_cast<uint16_t>(r.dwRemotePort)),
                            tcp_state_name(r.dwState), r.dwOwningPid, get_proc(r.dwOwningPid)
                        });
                    }
                    got_tcp = true;
                }
            }
        }
        if (!got_tcp) {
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
                            tcp_state_name(r.dwState), 0, ""
                        });
                    }
                }
            }
        }

        bool got_udp = false;
        if (fn_ext_udp) {
            struct UdpRowOwnerPid {
                DWORD dwLocalAddr;
                DWORD dwLocalPort;
                DWORD dwOwningPid;
            };
            struct UdpTableOwnerPid {
                DWORD dwNumEntries;
                UdpRowOwnerPid table[1];
            };
            DWORD sz = 0;
            if (fn_ext_udp(nullptr, &sz, FALSE, AF_INET, 1 /*UDP_TABLE_OWNER_PID*/, 0) == ERROR_INSUFFICIENT_BUFFER && sz > 0) {
                std::vector<uint8_t> buf(sz);
                if (fn_ext_udp(buf.data(), &sz, FALSE, AF_INET, 1, 0) == NO_ERROR) {
                    auto* tbl = reinterpret_cast<UdpTableOwnerPid*>(buf.data());
                    for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                        const auto& r = tbl->table[i];
                        out.push_back({
                            "UDP",
                            ntohl(r.dwLocalAddr), ntohs(static_cast<uint16_t>(r.dwLocalPort)),
                            0, 0, "BOUND", r.dwOwningPid, get_proc(r.dwOwningPid)
                        });
                    }
                    got_udp = true;
                }
            }
        }
        if (!got_udp) {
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
                            0, 0, "BOUND", 0, ""
                        });
                    }
                }
            }
        }
        return out;
    }

    PingResult ping_ipv4_ttl(uint32_t target_ip, uint8_t ttl, uint32_t timeout_ms) override {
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

        StarIpOptionInfo opt{};
        opt.Ttl = ttl ? ttl : 128;
        char send_data[32] = "StarNet-ICMP-Echo-Payload-00001";
        uint8_t reply_buf[sizeof(IcmpEchoReplyNative) + 96]{};
        DWORD count = fn_send(h, htonl(target_ip), send_data, sizeof(send_data),
                              (ttl > 0) ? &opt : nullptr, reply_buf, sizeof(reply_buf), timeout_ms);
        fn_close(h);
        FreeLibrary(mod);

        if (count == 0) {
            return {false, 0, 0, 0, "Request timed out"};
        }
        auto* rep = reinterpret_cast<IcmpEchoReplyNative*>(reply_buf);
        if (rep->Status == 0) {
            return {true, ntohl(rep->Address), rep->RoundTripTime, rep->Options.Ttl, ""};
        }
        if (rep->Status == 11013 /*IP_TTL_EXPIRED_TRANSIT*/) {
            return {false, ntohl(rep->Address), rep->RoundTripTime, rep->Options.Ttl, "TTL expired"};
        }
        return {false, ntohl(rep->Address), rep->RoundTripTime, rep->Options.Ttl,
                "ICMP status " + std::to_string(rep->Status)};
    }

    PingResult ping_ipv4(uint32_t target_ip, uint32_t timeout_ms) override {
        return ping_ipv4_ttl(target_ip, 0, timeout_ms);
    }

    std::vector<TracerouteHop> traceroute_ipv4(uint32_t target_ip, int max_hops, uint32_t timeout_ms) override {
        std::vector<TracerouteHop> hops;
        max_hops = std::clamp(max_hops, 1, 64);
        for (int ttl = 1; ttl <= max_hops; ++ttl) {
            auto r = ping_ipv4_ttl(target_ip, static_cast<uint8_t>(ttl), timeout_ms);
            TracerouteHop hop;
            hop.ttl = ttl;
            hop.ip = r.reply_ip;
            hop.rtt_ms = r.rtt_ms;
            hop.reached = r.success;
            hops.push_back(hop);
            if (r.success || (r.reply_ip != 0 && r.reply_ip == target_ip)) break;
        }
        return hops;
    }

    // ========================================================================
    // Bulletproof Unbreakable Wi-Fi Suite:
    //   1. StarNet Direct 802.11 (\\.\Ndisuio OID_DOT11_* + 802.11i 4-Way
    //      Handshake + Built-in RFC 2131 DHCPv4 + Encrypted Profile Vault)
    //      — ZERO Microsoft WlanSvc / Location / Quick Settings / Dhcp deps!
    //   2. Native wlanapi.dll fallback/merge when WlanSvc is healthy.
    //   3. SetupAPI / CfgMgr32 PnP Code 10/22/43/45 Rescue & Power Hardening.
    // ========================================================================

    void set_wifi_auto_roam(bool enable) override {
        auto_roam_.store(enable);
        direct_wifi_.set_auto_roam(enable, this);
    }
    bool start_wifi_pcap(const std::string& path) override {
        return direct_wifi_.start_pcap_capture(path);
    }
    void stop_wifi_pcap() override {
        direct_wifi_.stop_pcap_capture();
    }
    bool is_wifi_pcap_active() const override {
        return direct_wifi_.is_pcap_active();
    }
    uint64_t wifi_pcap_packet_count() const override {
        return direct_wifi_.pcap_packet_count();
    }
    bool set_adapter_mac_override(const std::string& adapter_name, const std::string& mac_hex_or_empty) override {
        // Set or clear NetworkAddress registry value under Class\{4d36e972...} for matching adapter
        std::string target_guid = adapter_name;
        if (target_guid.empty() || target_guid.front() != '{') {
            for (const auto& iface : list_interfaces()) {
                if (adapter_name.empty() ? (iface.kind == STARNET_ADAPTER_WIFI)
                                         : (contains_ci(iface.friendly_name, adapter_name) || contains_ci(iface.name, adapter_name))) {
                    target_guid = iface.name;
                    break;
                }
            }
        }
        if (target_guid.empty()) return false;
        std::string clean_mac;
        for (char c : mac_hex_or_empty) {
            if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
                clean_mac.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
            }
        }
        if (!mac_hex_or_empty.empty() && clean_mac.size() != 12) return false;

        HKEY cls = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
                          0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &cls) != ERROR_SUCCESS) {
            return false;
        }
        bool updated = false;
        for (DWORD idx = 0; ; ++idx) {
            wchar_t subname[64]{};
            DWORD sublen = 64;
            if (RegEnumKeyExW(cls, idx, subname, &sublen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY sub = nullptr;
            if (RegOpenKeyExW(cls, subname, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &sub) != ERROR_SUCCESS) continue;
            wchar_t cfg_id[128]{};
            DWORD csz = sizeof(cfg_id), ctype = 0;
            if (RegQueryValueExW(sub, L"NetCfgInstanceId", nullptr, &ctype,
                                 reinterpret_cast<BYTE*>(cfg_id), &csz) == ERROR_SUCCESS &&
                ctype == REG_SZ && contains_ci(wide_to_utf8(cfg_id), target_guid)) {
                if (clean_mac.empty()) {
                    RegDeleteValueW(sub, L"NetworkAddress");
                    updated = true;
                } else {
                    std::wstring wmac = utf8_to_wide(clean_mac);
                    updated = (RegSetValueExW(sub, L"NetworkAddress", 0, REG_SZ,
                                              reinterpret_cast<const BYTE*>(wmac.c_str()),
                                              static_cast<DWORD>((wmac.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS);
                }
                RegCloseKey(sub);
                break;
            }
            RegCloseKey(sub);
        }
        RegCloseKey(cls);
        return updated;
    }

    bool update_wifi_profile_prefs(const std::string& ssid, bool auto_connect,
                                   bool randomize_mac, bool metered,
                                   const std::string& custom_dns) override {
        if (ssid.empty()) return false;
        auto existing = direct_wifi_.vault().get_profile(ssid);
        wifi::VaultWifiProfile vp = existing.value_or(wifi::VaultWifiProfile{});
        vp.ssid = ssid;
        if (vp.auth.empty()) vp.auth = "WPA2-PSK";
        if (vp.cipher.empty()) vp.cipher = "AES";
        vp.auto_connect = auto_connect;
        vp.randomize_mac = randomize_mac;
        vp.metered = metered;
        vp.custom_dns = custom_dns;
        return direct_wifi_.vault().save_profile(vp);
    }

    bool is_direct_wifi_available() override {
        return direct_wifi_.is_available();
    }

    bool takeover_wifi_direct(bool stop_wlansvc) override {
        wifi_mode_.store(static_cast<int>(WifiEngineMode::DirectOnly));
        if (stop_wlansvc) {
            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (scm) {
                SC_HANDLE svc = OpenServiceW(scm, L"WlanSvc", SERVICE_STOP | SERVICE_QUERY_STATUS);
                if (svc) {
                    SERVICE_STATUS ss{};
                    ControlService(svc, SERVICE_CONTROL_STOP, &ss);
                    for (int i = 0; i < 15; ++i) {
                        Sleep(150);
                        if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_STOPPED) break;
                    }
                    CloseServiceHandle(svc);
                }
                CloseServiceHandle(scm);
            }
        }
        direct_wifi_.force_radio_on_all();
        return direct_wifi_.is_available();
    }

    bool trigger_wifi_scan() override {
        WifiEngineMode mode = wifi_engine_mode();
        bool ok = direct_wifi_.trigger_scan();
        if (mode == WifiEngineMode::DirectOnly) return ok;

        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) return ok;

        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
        typedef DWORD (WINAPI *WlanScanFn)(HANDLE, const GUID*, const void*, const void*, PVOID);
        typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanEnumInterfacesFn fn_enum = nullptr;
        WlanScanFn fn_scan = nullptr;
        WlanFreeMemoryFn fn_free = nullptr;

        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
            bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanScan", fn_scan) &&
            bind_fn("WlanFreeMemory", fn_free)) {
            DWORD neg = 0;
            HANDLE hc = nullptr;
            if (fn_open(2, nullptr, &neg, &hc) == ERROR_SUCCESS ||
                fn_open(1, nullptr, &neg, &hc) == ERROR_SUCCESS) {
                StarWlanInterfaceInfoList* if_list = nullptr;
                if (fn_enum(hc, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                    for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                        if (fn_scan(hc, &if_list->InterfaceInfo[i].InterfaceGuid, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                            ok = true;
                        }
                    }
                    fn_free(if_list);
                }
                fn_close(hc, nullptr);
            }
        }
        FreeLibrary(wlan);
        return ok;
    }

    std::vector<WifiNetwork> scan_wifi() override {
        WifiEngineMode mode = wifi_engine_mode();
        std::unordered_map<std::string, WifiNetwork> dedup;

        // 1. Direct NDIS 802.11 hardware scan (Zero WlanSvc / Zero Win11 24H2 Location Privacy lockout!)
        auto direct_nets = direct_wifi_.scan_networks(false);
        for (auto& dn : direct_nets) {
            dedup[dn.ssid] = std::move(dn);
        }

        // 2. Merge with wlanapi.dll unless in strict DirectOnly (Zero MS Services) mode
        bool wlan_access_denied = false;
        if (mode != WifiEngineMode::DirectOnly) {
            HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
            if (wlan) {
                typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
                typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
                typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
                typedef DWORD (WINAPI *WlanGetAvailFn)(HANDLE, const GUID*, DWORD, PVOID, StarWlanAvailableNetworkList**);
                typedef DWORD (WINAPI *WlanGetBssFn)(HANDLE, const GUID*, const StarDot11Ssid*, DWORD, BOOL, PVOID, StarWlanBssList**);
                typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

                WlanOpenHandleFn fn_open = nullptr;
                WlanCloseHandleFn fn_close = nullptr;
                WlanEnumInterfacesFn fn_enum = nullptr;
                WlanGetAvailFn fn_avail = nullptr;
                WlanGetBssFn fn_bss = nullptr;
                WlanFreeMemoryFn fn_free = nullptr;

                auto bind_fn = [&](const char* name, auto& fn) {
                    FARPROC p = GetProcAddress(wlan, name);
                    if (p) std::memcpy(&fn, &p, sizeof(fn));
                    return p != nullptr;
                };

                if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
                    bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanGetAvailableNetworkList", fn_avail) &&
                    bind_fn("WlanFreeMemory", fn_free)) {
                    bind_fn("WlanGetNetworkBssList", fn_bss);
                    DWORD neg_ver = 0;
                    HANDLE hclient = nullptr;
                    if (fn_open(2, nullptr, &neg_ver, &hclient) == ERROR_SUCCESS ||
                        fn_open(1, nullptr, &neg_ver, &hclient) == ERROR_SUCCESS) {
                        StarWlanInterfaceInfoList* if_list = nullptr;
                        if (fn_enum(hclient, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                            for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                                const GUID& guid = if_list->InterfaceInfo[i].InterfaceGuid;

                                struct BssExtra {
                                    std::string band;
                                    uint32_t channel = 0;
                                    std::string bssid;
                                    ULONG qual = 0;
                                    int32_t rssi = 0;
                                    std::string auth;
                                    std::string cipher;
                                    std::string wifi_gen;
                                    uint16_t width_mhz = 20;
                                    bool secured = false;
                                };
                                std::unordered_map<std::string, BssExtra> bss_map;
                                if (fn_bss) {
                                    StarWlanBssList* bss_list = nullptr;
                                    if (fn_bss(hclient, &guid, nullptr, 3 /*any*/, FALSE, nullptr, &bss_list) == ERROR_SUCCESS && bss_list) {
                                        for (DWORD b = 0; b < bss_list->dwNumberOfItems; ++b) {
                                            const auto& e = bss_list->wlanBssEntries[b];
                                            if (e.dot11Ssid.uSSIDLength == 0) continue;
                                            std::string s(reinterpret_cast<const char*>(e.dot11Ssid.ucSSID),
                                                          std::min<ULONG>(e.dot11Ssid.uSSIDLength, 32));
                                            ULONG q = (e.uLinkQuality > 0 && e.uLinkQuality <= 100)
                                                          ? e.uLinkQuality
                                                          : wifi::rssi_to_signal_quality(e.lRssi);
                                            auto it = bss_map.find(s);
                                            if (it == bss_map.end() || q > it->second.qual) {
                                                BssExtra ex;
                                                freq_khz_to_band_channel(e.ulChCenterFrequency, ex.band, ex.channel);
                                                char mbuf[24];
                                                std::snprintf(mbuf, sizeof(mbuf), "%02x:%02x:%02x:%02x:%02x:%02x",
                                                              e.dot11Bssid[0], e.dot11Bssid[1], e.dot11Bssid[2],
                                                              e.dot11Bssid[3], e.dot11Bssid[4], e.dot11Bssid[5]);
                                                ex.bssid = mbuf;
                                                ex.qual = q;
                                                ex.rssi = e.lRssi;
                                                ex.secured = ((e.usCapabilityInformation & 0x0010u) != 0);
                                                if (e.ulIeSize > 0 && e.ulIeOffset >= sizeof(StarWlanBssEntry)) {
                                                    const uint8_t* ie_ptr = reinterpret_cast<const uint8_t*>(&e) + e.ulIeOffset;
                                                    auto parsed = wifi::parse_beacon_ies(ie_ptr, e.ulIeSize);
                                                    ex.auth = parsed.auth_string();
                                                    ex.cipher = parsed.cipher_string();
                                                    ex.wifi_gen = parsed.wifi_generation(ex.band);
                                                    ex.width_mhz = parsed.channel_width_mhz;
                                                    if (ex.auth != "OPEN") ex.secured = true;
                                                }
                                                if (ex.auth.empty()) ex.auth = ex.secured ? "WPA2-PSK" : "OPEN";
                                                if (ex.cipher.empty()) ex.cipher = ex.secured ? "AES" : "NONE";
                                                bss_map[s] = std::move(ex);
                                            }
                                        }
                                        fn_free(bss_list);
                                    }
                                }

                                StarWlanAvailableNetworkList* net_list = nullptr;
                                DWORD arc = fn_avail(hclient, &guid, 0x3u, nullptr, &net_list);
                                // Retry with dwFlags = 0 for Windows XP SP3 wlanapi v1 compatibility!
                                if (arc != ERROR_SUCCESS) {
                                    arc = fn_avail(hclient, &guid, 0u, nullptr, &net_list);
                                }
                                if (arc == ERROR_ACCESS_DENIED) {
                                    wlan_access_denied = true;
                                }
                                if (arc == ERROR_SUCCESS && net_list) {
                                    for (DWORD j = 0; j < net_list->dwNumberOfItems; ++j) {
                                        const auto& n = net_list->Network[j];
                                        if (n.dot11Ssid.uSSIDLength == 0) continue;
                                        WifiNetwork w;
                                        w.ssid.assign(reinterpret_cast<const char*>(n.dot11Ssid.ucSSID),
                                                      std::min<ULONG>(n.dot11Ssid.uSSIDLength, 32));
                                        w.signal_quality = n.wlanSignalQuality;
                                        w.secured = (n.bSecurityEnabled != FALSE);
                                        w.connected = (n.dwFlags & 0x1u) != 0;
                                        w.has_profile = (n.dwFlags & 0x2u) != 0 || n.strProfileName[0] != L'\0';
                                        w.profile_name = wide_to_utf8(n.strProfileName);
                                        w.auth = dot11_auth_name(n.dot11DefaultAuthAlgorithm);
                                        w.cipher = dot11_cipher_name(n.dot11DefaultCipherAlgorithm);
                                        w.connectable = (n.bNetworkConnectable != FALSE);
                                        auto bit = bss_map.find(w.ssid);
                                        if (bit != bss_map.end()) {
                                            w.band = bit->second.band;
                                            w.channel = bit->second.channel;
                                            w.bssid = bit->second.bssid;
                                            w.rssi_dbm = bit->second.rssi;
                                            w.wifi_gen = bit->second.wifi_gen;
                                            w.channel_width_mhz = bit->second.width_mhz;
                                        }

                                        auto dit = dedup.find(w.ssid);
                                        if (dit == dedup.end()) {
                                            dedup[w.ssid] = std::move(w);
                                        } else {
                                            if (w.connected) dit->second.connected = true;
                                            if (w.has_profile) {
                                                dit->second.has_profile = true;
                                                if (!w.profile_name.empty()) dit->second.profile_name = w.profile_name;
                                            }
                                            if (w.signal_quality > dit->second.signal_quality) {
                                                dit->second.signal_quality = w.signal_quality;
                                                if (w.rssi_dbm != 0) dit->second.rssi_dbm = w.rssi_dbm;
                                                if (!w.band.empty()) dit->second.band = w.band;
                                                if (w.channel) dit->second.channel = w.channel;
                                                if (!w.bssid.empty()) dit->second.bssid = w.bssid;
                                                if (!w.wifi_gen.empty()) dit->second.wifi_gen = w.wifi_gen;
                                                if (w.channel_width_mhz > dit->second.channel_width_mhz) {
                                                    dit->second.channel_width_mhz = w.channel_width_mhz;
                                                }
                                            }
                                        }
                                    }
                                    fn_free(net_list);
                                }

                                // ALWAYS merge any BSS entries that WlanGetAvailableNetworkList missed or was denied!
                                for (const auto& [bssid_key, bex] : bss_map) {
                                    if (dedup.find(bssid_key) == dedup.end()) {
                                        WifiNetwork w;
                                        w.ssid = bssid_key;
                                        w.signal_quality = bex.qual;
                                        w.rssi_dbm = bex.rssi;
                                        w.secured = bex.secured;
                                        w.auth = bex.auth;
                                        w.cipher = bex.cipher;
                                        w.band = bex.band;
                                        w.channel = bex.channel;
                                        w.bssid = bex.bssid;
                                        w.wifi_gen = bex.wifi_gen;
                                        w.channel_width_mhz = bex.width_mhz;
                                        w.connectable = true;
                                        dedup[bssid_key] = std::move(w);
                                    }
                                }
                            }
                            fn_free(if_list);
                        }
                        fn_close(hclient, nullptr);
                    }
                }
                FreeLibrary(wlan);
            }
        }

        // If WlanAPI was blocked by Win11 24H2 Location Privacy and no networks were cached yet,
        // trigger an active Direct NDIS 802.11 scan immediately!
        if (dedup.empty() && wlan_access_denied) {
            for (auto& dn : direct_wifi_.scan_networks(true)) {
                dedup[dn.ssid] = std::move(dn);
            }
        }

        // Tag any networks saved in StarNet's own encrypted Profile Vault
        for (const auto& vp : direct_wifi_.vault().list_profiles()) {
            auto it = dedup.find(vp.ssid);
            if (it != dedup.end()) {
                it->second.has_profile = true;
                if (it->second.profile_name.empty()) it->second.profile_name = vp.ssid;
                it->second.auto_connect = vp.auto_connect;
                it->second.metered = vp.metered;
                it->second.randomize_mac = vp.randomize_mac;
            }
        }

        std::vector<WifiNetwork> out;
        out.reserve(dedup.size());
        for (auto& [k, v] : dedup) out.push_back(std::move(v));
        std::sort(out.begin(), out.end(), [](const WifiNetwork& a, const WifiNetwork& b) {
            if (a.connected != b.connected) return a.connected > b.connected;
            if (a.signal_quality != b.signal_quality) return a.signal_quality > b.signal_quality;
            return a.ssid < b.ssid;
        });
        return out;
    }

    WifiConnectResult connect_wifi(const std::string& ssid,
                                   const std::string& passphrase,
                                   const std::string& auth_hint,
                                   bool hidden) override {
        WifiConnectResult res;
        if (ssid.empty() || ssid.size() > 32) {
            res.message = "Invalid SSID (must be 1..32 bytes)";
            return res;
        }

        WifiEngineMode mode = wifi_engine_mode();

        // 1. DirectOnly mode (Zero Microsoft Services!) — pure NDIS 802.11 + 802.11i + StarNet DHCP
        if (mode == WifiEngineMode::DirectOnly) {
            return direct_wifi_.connect(ssid, passphrase, auth_hint, hidden, this);
        }

        // 2. Auto mode: if Microsoft WlanSvc is stopped/disabled/missing, immediately use Direct 802.11!
        if (mode == WifiEngineMode::Auto && !is_windows_service_running(L"WlanSvc")) {
            auto dres = direct_wifi_.connect(ssid, passphrase, auth_hint, hidden, this);
            if (dres.ok) return dres;
        }

        // 3. Try native wlanapi.dll when WlanSvc is available, with automatic fallback to Direct 802.11 on ANY failure!
        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) {
            return direct_wifi_.connect(ssid, passphrase, auth_hint, hidden, this);
        }

        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
        typedef DWORD (WINAPI *WlanSetProfileFn)(HANDLE, const GUID*, DWORD, LPCWSTR, LPCWSTR, BOOL, PVOID, PDWORD);
        typedef DWORD (WINAPI *WlanConnectFn)(HANDLE, const GUID*, const StarWlanConnectionParams*, PVOID);
        typedef DWORD (WINAPI *WlanGetProfileListFn)(HANDLE, const GUID*, PVOID, StarWlanProfileInfoList**);
        typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanEnumInterfacesFn fn_enum = nullptr;
        WlanSetProfileFn fn_set_prof = nullptr;
        WlanConnectFn fn_connect = nullptr;
        WlanGetProfileListFn fn_prof_list = nullptr;
        WlanFreeMemoryFn fn_free = nullptr;

        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        auto fallback_direct = [&](const std::string& wlan_err) -> WifiConnectResult {
            auto dres = direct_wifi_.connect(ssid, passphrase, auth_hint, hidden, this);
            if (dres.ok) return dres;
            WifiConnectResult combined;
            combined.ok = false;
            combined.error_code = res.error_code ? res.error_code : dres.error_code;
            combined.message = wlan_err + " | Direct 802.11 fallback: " + dres.message;
            return combined;
        };

        if (!bind_fn("WlanOpenHandle", fn_open) || !bind_fn("WlanCloseHandle", fn_close) ||
            !bind_fn("WlanEnumInterfaces", fn_enum) || !bind_fn("WlanSetProfile", fn_set_prof) ||
            !bind_fn("WlanConnect", fn_connect) || !bind_fn("WlanFreeMemory", fn_free)) {
            FreeLibrary(wlan);
            return fallback_direct("Native WLAN API exports unavailable");
        }
        bind_fn("WlanGetProfileList", fn_prof_list);

        DWORD neg = 0;
        HANDLE hc = nullptr;
        DWORD rc = fn_open(2, nullptr, &neg, &hc);
        if (rc != ERROR_SUCCESS) rc = fn_open(1, nullptr, &neg, &hc);
        if (rc != ERROR_SUCCESS) {
            FreeLibrary(wlan);
            res.error_code = rc;
            return fallback_direct("WlanOpenHandle failed (err=" + std::to_string(rc) + ")");
        }

        StarWlanInterfaceInfoList* if_list = nullptr;
        rc = fn_enum(hc, nullptr, &if_list);
        if (rc != ERROR_SUCCESS || !if_list || if_list->dwNumberOfItems == 0) {
            if (if_list) fn_free(if_list);
            fn_close(hc, nullptr);
            FreeLibrary(wlan);
            res.error_code = rc;
            return fallback_direct("No Wi-Fi adapter in WlanSvc");
        }

        const GUID& guid = if_list->InterfaceInfo[0].InterfaceGuid;
        std::wstring wprofile = utf8_to_wide(ssid);

        std::string eff_pass = passphrase;
        std::string eff_auth = auth_hint;
        if (eff_pass.empty()) {
            if (auto vp = direct_wifi_.vault().get_profile(ssid)) {
                eff_pass = vp->passphrase;
                if (eff_auth.empty()) eff_auth = vp->auth;
            }
        }

        bool has_saved = false;
        if (eff_pass.empty() && fn_prof_list) {
            StarWlanProfileInfoList* plist = nullptr;
            if (fn_prof_list(hc, &guid, nullptr, &plist) == ERROR_SUCCESS && plist) {
                for (DWORD i = 0; i < plist->dwNumberOfItems; ++i) {
                    if (lstrcmpiW(plist->ProfileInfo[i].strProfileName, wprofile.c_str()) == 0) {
                        has_saved = true;
                        wprofile = plist->ProfileInfo[i].strProfileName;
                        break;
                    }
                }
                fn_free(plist);
            }
        }

        if (!has_saved || !eff_pass.empty() || hidden) {
            if (eff_auth.empty() && !eff_pass.empty()) {
                for (const auto& wn : scan_wifi()) {
                    if (wn.ssid == ssid) {
                        eff_auth = wn.auth;
                        break;
                    }
                }
            }
            std::string xml = build_wlan_profile_xml(ssid, eff_pass, eff_auth, hidden);
            std::wstring wxml = utf8_to_wide(xml);
            DWORD reason = 0;
            rc = fn_set_prof(hc, &guid, 0, wxml.c_str(), nullptr, TRUE, nullptr, &reason);
            if (rc != ERROR_SUCCESS && eff_auth.find("WPA3") != std::string::npos) {
                xml = build_wlan_profile_xml(ssid, eff_pass, "WPA2-PSK", hidden);
                wxml = utf8_to_wide(xml);
                rc = fn_set_prof(hc, &guid, 0, wxml.c_str(), nullptr, TRUE, nullptr, &reason);
            }
            if (rc != ERROR_SUCCESS) {
                fn_free(if_list);
                fn_close(hc, nullptr);
                FreeLibrary(wlan);
                res.error_code = rc;
                return fallback_direct("WlanSetProfile failed (err=" + std::to_string(rc) + ")");
            }
        }

        StarDot11Ssid dssid{};
        dssid.uSSIDLength = static_cast<ULONG>(std::min<size_t>(ssid.size(), 32));
        std::memcpy(dssid.ucSSID, ssid.data(), dssid.uSSIDLength);

        StarWlanConnectionParams cp{};
        cp.wlanConnectionMode = 0;
        cp.strProfile = wprofile.c_str();
        cp.pDot11Ssid = &dssid;
        cp.pDesiredBssidList = nullptr;
        cp.dot11BssType = 1;
        cp.dwFlags = hidden ? 0x1u : 0u;

        rc = fn_connect(hc, &guid, &cp, nullptr);
        fn_free(if_list);
        fn_close(hc, nullptr);
        FreeLibrary(wlan);

        if (rc != ERROR_SUCCESS) {
            res.error_code = rc;
            return fallback_direct("WlanConnect failed (err=" + std::to_string(rc) + ")");
        }

        // Mirror credentials into StarNet's independent Profile Vault so Direct 802.11 works if WlanSvc dies later
        if (!eff_pass.empty() || eff_auth == "OPEN") {
            wifi::VaultWifiProfile vp;
            vp.ssid = ssid;
            vp.passphrase = eff_pass;
            vp.auth = eff_auth.empty() ? (eff_pass.empty() ? "OPEN" : "WPA2-PSK") : eff_auth;
            vp.cipher = eff_pass.empty() ? "NONE" : "AES";
            vp.hidden = hidden;
            vp.auto_connect = true;
            direct_wifi_.vault().save_profile(vp);
        }

        res.error_code = ERROR_SUCCESS;
        res.ok = true;
        res.message = "Connecting to '" + ssid + "' via StarNet Native WLAN (bypassing Win11 Quick Settings)";
        return res;
    }

    WifiConnectResult connect_wifi_enterprise(const WifiEnterpriseSpec& spec) override {
        WifiConnectResult res;
        if (spec.ssid.empty() || spec.ssid.size() > 32 || spec.username.empty()) {
            res.message = "Invalid 802.1X Enterprise spec (SSID and username required)";
            return res;
        }
        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) {
            res.message = "wlanapi.dll not available for 802.1X Enterprise authentication";
            return res;
        }
        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
        typedef DWORD (WINAPI *WlanSetProfileFn)(HANDLE, const GUID*, DWORD, LPCWSTR, LPCWSTR, BOOL, PVOID, PDWORD);
        typedef DWORD (WINAPI *WlanSetProfileEapXmlUserDataFn)(HANDLE, const GUID*, LPCWSTR, DWORD, LPCWSTR, PVOID);
        typedef DWORD (WINAPI *WlanConnectFn)(HANDLE, const GUID*, const StarWlanConnectionParams*, PVOID);
        typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanEnumInterfacesFn fn_enum = nullptr;
        WlanSetProfileFn fn_set_prof = nullptr;
        WlanSetProfileEapXmlUserDataFn fn_set_eap = nullptr;
        WlanConnectFn fn_connect = nullptr;
        WlanFreeMemoryFn fn_free = nullptr;
        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        if (!bind_fn("WlanOpenHandle", fn_open) || !bind_fn("WlanCloseHandle", fn_close) ||
            !bind_fn("WlanEnumInterfaces", fn_enum) || !bind_fn("WlanSetProfile", fn_set_prof) ||
            !bind_fn("WlanConnect", fn_connect) || !bind_fn("WlanFreeMemory", fn_free)) {
            FreeLibrary(wlan);
            res.message = "Required WLAN API exports unavailable";
            return res;
        }
        bind_fn("WlanSetProfileEapXmlUserData", fn_set_eap);

        DWORD neg = 0;
        HANDLE hc = nullptr;
        DWORD rc = fn_open(2, nullptr, &neg, &hc);
        if (rc != ERROR_SUCCESS) rc = fn_open(1, nullptr, &neg, &hc);
        if (rc != ERROR_SUCCESS) {
            FreeLibrary(wlan);
            res.error_code = rc;
            res.message = "WlanOpenHandle failed (err=" + std::to_string(rc) + ")";
            return res;
        }
        StarWlanInterfaceInfoList* if_list = nullptr;
        rc = fn_enum(hc, nullptr, &if_list);
        if (rc != ERROR_SUCCESS || !if_list || if_list->dwNumberOfItems == 0) {
            if (if_list) fn_free(if_list);
            fn_close(hc, nullptr);
            FreeLibrary(wlan);
            res.error_code = rc;
            res.message = "No Wi-Fi adapter found in WlanSvc for 802.1X Enterprise";
            return res;
        }

        const GUID& guid = if_list->InterfaceInfo[0].InterfaceGuid;
        std::wstring wprofile = utf8_to_wide(spec.ssid);
        std::string xml = build_wlan_enterprise_profile_xml(spec);
        std::wstring wxml = utf8_to_wide(xml);
        DWORD reason = 0;
        rc = fn_set_prof(hc, &guid, 0, wxml.c_str(), nullptr, TRUE, nullptr, &reason);
        if (rc != ERROR_SUCCESS) {
            fn_free(if_list);
            fn_close(hc, nullptr);
            FreeLibrary(wlan);
            res.error_code = rc;
            res.message = "WlanSetProfile (802.1X) failed (err=" + std::to_string(rc) + ", reason=" + std::to_string(reason) + ")";
            return res;
        }

        if (fn_set_eap && !spec.password.empty()) {
            std::string user_xml = build_wlan_eap_user_credentials_xml(spec);
            std::wstring wuser_xml = utf8_to_wide(user_xml);
            fn_set_eap(hc, &guid, wprofile.c_str(), 0x1u /* WLAN_SET_EAPHOST_DATA_ALL_USERS */, wuser_xml.c_str(), nullptr);
        }

        StarDot11Ssid dssid{};
        dssid.uSSIDLength = static_cast<ULONG>(std::min<size_t>(spec.ssid.size(), 32));
        std::memcpy(dssid.ucSSID, spec.ssid.data(), dssid.uSSIDLength);
        StarWlanConnectionParams cp{};
        cp.wlanConnectionMode = 0;
        cp.strProfile = wprofile.c_str();
        cp.pDot11Ssid = &dssid;
        cp.dot11BssType = 1;
        cp.dwFlags = spec.hidden ? 0x1u : 0u;
        rc = fn_connect(hc, &guid, &cp, nullptr);

        fn_free(if_list);
        fn_close(hc, nullptr);
        FreeLibrary(wlan);

        res.error_code = rc;
        res.ok = (rc == ERROR_SUCCESS);
        res.message = res.ok
            ? ("Connecting to 802.1X Enterprise '" + spec.ssid + "' (" + spec.eap_method + ", user=" + spec.username + ")")
            : ("WlanConnect (802.1X) failed (err=" + std::to_string(rc) + ")");
        return res;
    }

    std::vector<WifiHardwareProbeRow> test_wifi_hardware() override {
        std::vector<WifiHardwareProbeRow> rows;
        // Tier 1: GetAdaptersAddresses(IF_TYPE_IEEE80211)
        auto ifaces = list_interfaces();
        int wifi_nic_count = 0;
        std::string wifi_names;
        for (const auto& i : ifaces) {
            if (i.kind == STARNET_ADAPTER_WIFI) {
                ++wifi_nic_count;
                if (!wifi_names.empty()) wifi_names += ", ";
                wifi_names += i.friendly_name.empty() ? i.description : i.friendly_name;
            }
        }
        rows.push_back({"1. GetAdaptersAddresses (IF_TYPE_IEEE80211)", wifi_nic_count > 0,
                        wifi_nic_count > 0 ? (std::to_string(wifi_nic_count) + " adapter(s): " + wifi_names)
                                           : "No IEEE 802.11 adapter reported by IP Helper"});

        // Tier 2: SetupAPI / CfgMgr32 PnP Hardware Inventory
        auto diags = diagnose_wifi();
        int healthy_pnp = 0;
        for (const auto& d : diags) { if (d.pnp_problem_code == 0) ++healthy_pnp; }
        rows.push_back({"2. SetupAPI / CfgMgr32 PnP", !diags.empty(),
                        diags.empty() ? "No wireless PnP device in Device Manager"
                                      : (std::to_string(diags.size()) + " device(s), " + std::to_string(healthy_pnp) + " healthy")});

        // Tier 3: \\.\Ndisuio Direct L2 Driver Handle
        bool ndisuio_avail = direct_wifi_.is_available();
        rows.push_back({"3. Direct NDISUIO (\\\\.\\Ndisuio)", ndisuio_avail,
                        ndisuio_avail ? "Ndisuio driver accessible (zero WlanSvc dependency ready)"
                                      : "Ndisuio unavailable (requires Administrator or Ndisuio service running)"});

        // Tier 4: Direct 802.11 Adapter Bind + OID_DOT11_ENUM_BSS_LIST
        auto direct_ads = direct_wifi_.list_wifi_adapters();
        auto direct_nets = ndisuio_avail ? direct_wifi_.scan_networks(false) : std::vector<WifiNetwork>{};
        rows.push_back({"4. Direct 802.11 OID_DOT11_ENUM_BSS_LIST", !direct_ads.empty(),
                        std::to_string(direct_ads.size()) + " bound adapter(s), " +
                        std::to_string(direct_nets.size()) + " BSS beacon(s) decoded"});

        // Tier 5: Native wlanapi.dll (v2/v1) + WlanSvc
        bool wlan_svc_up = is_windows_service_running(L"WlanSvc");
        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        rows.push_back({"5. Windows wlanapi.dll + WlanSvc", wlan != nullptr,
                        std::string(wlan ? "wlanapi.dll loaded" : "wlanapi.dll missing") +
                        ", WlanSvc=" + (wlan_svc_up ? "RUNNING" : "STOPPED")});
        if (wlan) FreeLibrary(wlan);

        // Tier 6: Combined Scan (WlanAPI + BssList + Direct NDIS Merge)
        auto combined = scan_wifi();
        rows.push_back({"6. Merged Wi-Fi Scan + Beacon IE Parser", !combined.empty(),
                        std::to_string(combined.size()) + " network(s) detected"});

        // Tier 7: Standalone Encrypted Vault & PMKID Cache
        auto vprofs = direct_wifi_.vault().list_profiles();
        rows.push_back({"7. StarNet Vault + PMKID Cache", true,
                        std::to_string(vprofs.size()) + " vaulted profile(s), " +
                        std::to_string(direct_wifi_.pmkid_cache().size()) + " cached PMKID(s)"});
        return rows;
    }

    bool disconnect_wifi(const std::string& iface_guid) override {
        bool ok = direct_wifi_.disconnect(iface_guid);
        if (wifi_engine_mode() == WifiEngineMode::DirectOnly) return ok;

        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) return ok;
        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
        typedef DWORD (WINAPI *WlanDisconnectFn)(HANDLE, const GUID*, PVOID);
        typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanEnumInterfacesFn fn_enum = nullptr;
        WlanDisconnectFn fn_disc = nullptr;
        WlanFreeMemoryFn fn_free = nullptr;
        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
            bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanDisconnect", fn_disc) &&
            bind_fn("WlanFreeMemory", fn_free)) {
            DWORD neg = 0;
            HANDLE hc = nullptr;
            if (fn_open(2, nullptr, &neg, &hc) == ERROR_SUCCESS ||
                fn_open(1, nullptr, &neg, &hc) == ERROR_SUCCESS) {
                StarWlanInterfaceInfoList* if_list = nullptr;
                if (fn_enum(hc, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                    for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                        std::string gs = guid_to_string(if_list->InterfaceInfo[i].InterfaceGuid);
                        if (!iface_guid.empty() && !contains_ci(gs, iface_guid)) continue;
                        if (fn_disc(hc, &if_list->InterfaceInfo[i].InterfaceGuid, nullptr) == ERROR_SUCCESS) {
                            ok = true;
                        }
                    }
                    fn_free(if_list);
                }
                fn_close(hc, nullptr);
            }
        }
        FreeLibrary(wlan);
        return ok;
    }

    std::vector<WifiProfileInfo> list_wifi_profiles(bool include_keys) override {
        std::unordered_map<std::string, WifiProfileInfo> dedup;

        // 1. Always load StarNet's own encrypted Profile Vault (works with zero WlanSvc!)
        for (const auto& vp : direct_wifi_.vault().list_profiles()) {
            WifiProfileInfo pi;
            pi.name = vp.ssid;
            pi.ssid = vp.ssid;
            pi.auth = vp.auth;
            pi.auto_connect = vp.auto_connect;
            if (include_keys) pi.key = vp.passphrase;
            dedup[pi.ssid] = std::move(pi);
        }

        // 2. Merge WlanSvc profiles unless strict DirectOnly
        if (wifi_engine_mode() != WifiEngineMode::DirectOnly) {
            HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
            if (wlan) {
                typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
                typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
                typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
                typedef DWORD (WINAPI *WlanGetProfileListFn)(HANDLE, const GUID*, PVOID, StarWlanProfileInfoList**);
                typedef DWORD (WINAPI *WlanGetProfileFn)(HANDLE, const GUID*, LPCWSTR, PVOID, LPWSTR*, PDWORD, PDWORD);
                typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

                WlanOpenHandleFn fn_open = nullptr;
                WlanCloseHandleFn fn_close = nullptr;
                WlanEnumInterfacesFn fn_enum = nullptr;
                WlanGetProfileListFn fn_plist = nullptr;
                WlanGetProfileFn fn_getp = nullptr;
                WlanFreeMemoryFn fn_free = nullptr;
                auto bind_fn = [&](const char* name, auto& fn) {
                    FARPROC p = GetProcAddress(wlan, name);
                    if (p) std::memcpy(&fn, &p, sizeof(fn));
                    return p != nullptr;
                };

                if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
                    bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanGetProfileList", fn_plist) &&
                    bind_fn("WlanGetProfile", fn_getp) && bind_fn("WlanFreeMemory", fn_free)) {
                    DWORD neg = 0;
                    HANDLE hc = nullptr;
                    if (fn_open(2, nullptr, &neg, &hc) == ERROR_SUCCESS ||
                        fn_open(1, nullptr, &neg, &hc) == ERROR_SUCCESS) {
                        StarWlanInterfaceInfoList* if_list = nullptr;
                        if (fn_enum(hc, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                            for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                                const GUID& guid = if_list->InterfaceInfo[i].InterfaceGuid;
                                StarWlanProfileInfoList* plist = nullptr;
                                if (fn_plist(hc, &guid, nullptr, &plist) == ERROR_SUCCESS && plist) {
                                    for (DWORD j = 0; j < plist->dwNumberOfItems; ++j) {
                                        WifiProfileInfo pi;
                                        pi.name = wide_to_utf8(plist->ProfileInfo[j].strProfileName);
                                        pi.ssid = pi.name;
                                        DWORD flags = include_keys ? 4u : 0u;
                                        DWORD access = 0;
                                        LPWSTR xml_w = nullptr;
                                        if (fn_getp(hc, &guid, plist->ProfileInfo[j].strProfileName, nullptr,
                                                    &xml_w, &flags, &access) == ERROR_SUCCESS && xml_w) {
                                            std::string xml = wide_to_utf8(xml_w);
                                            fn_free(xml_w);
                                            std::string auth = extract_xml_tag(xml, "authentication");
                                            std::string mode = extract_xml_tag(xml, "connectionMode");
                                            if (!auth.empty()) pi.auth = auth;
                                            if (!mode.empty()) pi.auto_connect = (mode == "auto");
                                            if (include_keys) pi.key = extract_xml_tag(xml, "keyMaterial");
                                        }
                                        if (dedup.find(pi.ssid) == dedup.end() || (!pi.key.empty() && dedup[pi.ssid].key.empty())) {
                                            dedup[pi.ssid] = std::move(pi);
                                        }
                                    }
                                    fn_free(plist);
                                }
                            }
                            fn_free(if_list);
                        }
                        fn_close(hc, nullptr);
                    }
                }
                FreeLibrary(wlan);
            }
        }

        std::vector<WifiProfileInfo> out;
        out.reserve(dedup.size());
        for (auto& [k, v] : dedup) out.push_back(std::move(v));
        return out;
    }

    bool forget_wifi_profile(const std::string& profile_name) override {
        if (profile_name.empty()) return false;
        bool ok = direct_wifi_.vault().delete_profile(profile_name);
        if (wifi_engine_mode() == WifiEngineMode::DirectOnly) return ok;

        HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
        if (!wlan) return ok;
        typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
        typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
        typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
        typedef DWORD (WINAPI *WlanDeleteProfileFn)(HANDLE, const GUID*, LPCWSTR, PVOID);
        typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

        WlanOpenHandleFn fn_open = nullptr;
        WlanCloseHandleFn fn_close = nullptr;
        WlanEnumInterfacesFn fn_enum = nullptr;
        WlanDeleteProfileFn fn_del = nullptr;
        WlanFreeMemoryFn fn_free = nullptr;
        auto bind_fn = [&](const char* name, auto& fn) {
            FARPROC p = GetProcAddress(wlan, name);
            if (p) std::memcpy(&fn, &p, sizeof(fn));
            return p != nullptr;
        };

        if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
            bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanDeleteProfile", fn_del) &&
            bind_fn("WlanFreeMemory", fn_free)) {
            DWORD neg = 0;
            HANDLE hc = nullptr;
            if (fn_open(2, nullptr, &neg, &hc) == ERROR_SUCCESS ||
                fn_open(1, nullptr, &neg, &hc) == ERROR_SUCCESS) {
                StarWlanInterfaceInfoList* if_list = nullptr;
                if (fn_enum(hc, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                    std::wstring wp = utf8_to_wide(profile_name);
                    for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                        if (fn_del(hc, &if_list->InterfaceInfo[i].InterfaceGuid, wp.c_str(), nullptr) == ERROR_SUCCESS) {
                            ok = true;
                        }
                    }
                    fn_free(if_list);
                }
                fn_close(hc, nullptr);
            }
        }
        FreeLibrary(wlan);
        return ok;
    }

    std::vector<WifiAdapterDiag> diagnose_wifi() override {
        std::vector<WifiAdapterDiag> out;
        bool svc_running = is_windows_service_running(L"WlanSvc");
        bool hardened = check_wifi_pnp_power_hardened();
        auto ndis_adapters = direct_wifi_.list_wifi_adapters();
        bool ndis_ready = !ndis_adapters.empty() || direct_wifi_.is_available();
        WifiEngineMode mode = wifi_engine_mode();

        // 1. Query wlanapi.dll unless strict DirectOnly
        struct WlanActiveInfo {
            std::string desc;
            std::string guid;
            bool hw_on = true;
            bool sw_on = true;
            bool loc_denied = false;
        };
        std::vector<WlanActiveInfo> active_wlans;
        bool global_loc_denied = false;

        if (mode != WifiEngineMode::DirectOnly) {
            HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
            if (wlan) {
                typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
                typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
                typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
                typedef DWORD (WINAPI *WlanQueryIfFn)(HANDLE, const GUID*, DWORD, PVOID, PDWORD, PVOID*, PDWORD);
                typedef DWORD (WINAPI *WlanGetAvailFn)(HANDLE, const GUID*, DWORD, PVOID, StarWlanAvailableNetworkList**);
                typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

                WlanOpenHandleFn fn_open = nullptr;
                WlanCloseHandleFn fn_close = nullptr;
                WlanEnumInterfacesFn fn_enum = nullptr;
                WlanQueryIfFn fn_qif = nullptr;
                WlanGetAvailFn fn_avail = nullptr;
                WlanFreeMemoryFn fn_free = nullptr;
                auto bind_fn = [&](const char* name, auto& fn) {
                    FARPROC p = GetProcAddress(wlan, name);
                    if (p) std::memcpy(&fn, &p, sizeof(fn));
                    return p != nullptr;
                };
                if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
                    bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanFreeMemory", fn_free)) {
                    bind_fn("WlanQueryInterface", fn_qif);
                    bind_fn("WlanGetAvailableNetworkList", fn_avail);
                    DWORD neg = 0;
                    HANDLE hc = nullptr;
                    if (fn_open(2, nullptr, &neg, &hc) == ERROR_SUCCESS ||
                        fn_open(1, nullptr, &neg, &hc) == ERROR_SUCCESS) {
                        StarWlanInterfaceInfoList* if_list = nullptr;
                        if (fn_enum(hc, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                            for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                                WlanActiveInfo ai;
                                ai.desc = wide_to_utf8(if_list->InterfaceInfo[i].strInterfaceDescription);
                                ai.guid = guid_to_string(if_list->InterfaceInfo[i].InterfaceGuid);
                                if (fn_qif) {
                                    DWORD dsz = 0;
                                    PVOID rdata = nullptr;
                                    if (fn_qif(hc, &if_list->InterfaceInfo[i].InterfaceGuid,
                                               7 /*wlan_intf_opcode_radio_state*/, nullptr, &dsz, &rdata, nullptr) == ERROR_SUCCESS &&
                                        rdata) {
                                        auto* rs = reinterpret_cast<StarWlanRadioState*>(rdata);
                                        for (DWORD p = 0; p < rs->dwNumberOfPhys && p < 64; ++p) {
                                            if (rs->PhyRadioState[p].dot11HardwareRadioState == 2) ai.hw_on = false;
                                            if (rs->PhyRadioState[p].dot11SoftwareRadioState == 2) ai.sw_on = false;
                                        }
                                        fn_free(rdata);
                                    }
                                }
                                if (fn_avail) {
                                    StarWlanAvailableNetworkList* nl = nullptr;
                                    DWORD arc = fn_avail(hc, &if_list->InterfaceInfo[i].InterfaceGuid, 0, nullptr, &nl);
                                    if (arc == ERROR_ACCESS_DENIED) {
                                        ai.loc_denied = true;
                                        global_loc_denied = true;
                                    }
                                    if (nl) fn_free(nl);
                                }
                                active_wlans.push_back(std::move(ai));
                            }
                            fn_free(if_list);
                        }
                        fn_close(hc, nullptr);
                    }
                }
                FreeLibrary(wlan);
            }
        }

        // 2. Enumerate ALL Wi-Fi PnP devices (including Code 10 / 22 / 43 / 45 vanished adapters!)
        CfgMgrApi cm;
        HDEVINFO hdev = SetupDiGetClassDevsW(&kGuidDevClassNet, nullptr, nullptr, 0);
        if (hdev != INVALID_HANDLE_VALUE) {
            SP_DEVINFO_DATA did{};
            did.cbSize = sizeof(did);
            for (DWORD i = 0; SetupDiEnumDeviceInfo(hdev, i, &did); ++i) {
                wchar_t desc_w[256]{};
                if (!SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_FRIENDLYNAME, nullptr,
                                                       reinterpret_cast<PBYTE>(desc_w), sizeof(desc_w), nullptr)) {
                    SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_DEVICEDESC, nullptr,
                                                      reinterpret_cast<PBYTE>(desc_w), sizeof(desc_w), nullptr);
                }
                std::string desc = wide_to_utf8(desc_w);
                if (!looks_like_physical_wifi_desc(desc)) continue;

                WifiAdapterDiag d;
                d.description = desc;
                d.wlansvc_running = svc_running;
                d.ndis_direct_available = ndis_ready;
                d.pnp_power_hardened = hardened;
                d.location_access_denied = global_loc_denied;

                if (cm.get_device_id) {
                    wchar_t id_w[256]{};
                    if (cm.get_device_id(did.DevInst, id_w, 256, 0) == 0) {
                        d.device_instance_id = wide_to_utf8(id_w);
                    }
                }
                if (cm.get_status) {
                    ULONG st = 0, prob = 0;
                    DWORD crc = cm.get_status(&st, &prob, did.DevInst, 0);
                    if (crc == 0) {
                        if (st & 0x00000400u) d.pnp_problem_code = prob;
                    } else {
                        d.pnp_problem_code = 45;
                    }
                }

                for (const auto& na : ndis_adapters) {
                    if (contains_ci(na.description, desc) || contains_ci(desc, na.description)) {
                        d.if_guid = na.guid;
                        d.radio_hw_on = na.hw_radio_on;
                        d.radio_sw_on = na.sw_radio_on;
                        d.ndis_direct_available = true;
                        break;
                    }
                }
                for (const auto& aw : active_wlans) {
                    if (contains_ci(aw.desc, desc) || contains_ci(desc, aw.desc)) {
                        d.present_in_wlanapi = true;
                        d.if_guid = aw.guid;
                        d.radio_hw_on = aw.hw_on;
                        d.radio_sw_on = aw.sw_on;
                        d.location_access_denied = aw.loc_denied;
                        break;
                    }
                }

                if (d.pnp_problem_code == 10 || d.pnp_problem_code == 43) {
                    d.diagnosis = "Win11 driver crash (Code " + std::to_string(d.pnp_problem_code) + ") — click Revive Wi-Fi";
                } else if (d.pnp_problem_code == 22) {
                    d.diagnosis = "Wi-Fi adapter is disabled in Device Manager (Code 22) — click Revive Wi-Fi";
                } else if (d.pnp_problem_code == 45) {
                    d.diagnosis = "Wi-Fi adapter vanished from bus (Code 45 / S0ix bug) — click Revive Wi-Fi";
                } else if (d.pnp_problem_code != 0) {
                    d.diagnosis = "PnP problem Code " + std::to_string(d.pnp_problem_code) + " — click Revive Wi-Fi";
                } else if (!d.radio_hw_on) {
                    d.diagnosis = "Hardware Wi-Fi kill switch / Airplane mode is OFF";
                } else if (!d.radio_sw_on) {
                    d.diagnosis = "Software Wi-Fi radio is stuck OFF — click Revive Wi-Fi";
                } else if (d.ndis_direct_available && (mode == WifiEngineMode::DirectOnly || !svc_running || !d.present_in_wlanapi)) {
                    d.diagnosis = "Healthy";
                } else if (!svc_running) {
                    d.diagnosis = "WlanSvc stopped — elevate or click Revive to engage Direct 802.11";
                } else if (!d.present_in_wlanapi) {
                    d.diagnosis = "Adapter invisible to WlanSvc — click Revive Wi-Fi";
                } else if (d.location_access_denied && !d.ndis_direct_available) {
                    d.diagnosis = "Win11 24H2+ Location Privacy blocked unelevated scan — run Elevated for Direct 802.11";
                } else {
                    d.diagnosis = "Healthy";
                }
                out.push_back(std::move(d));
            }
            SetupDiDestroyDeviceInfoList(hdev);
        }

        // Include Direct NDIS Wi-Fi adapters not matched by SetupAPI heuristic
        for (const auto& na : ndis_adapters) {
            bool matched = false;
            for (const auto& d : out) {
                if (!d.if_guid.empty() && d.if_guid == na.guid) { matched = true; break; }
            }
            if (!matched) {
                WifiAdapterDiag d;
                d.description = na.description.empty() ? ("NDIS 802.11 Adapter " + na.guid) : na.description;
                d.if_guid = na.guid;
                d.ndis_direct_available = true;
                d.wlansvc_running = svc_running;
                d.radio_hw_on = na.hw_radio_on;
                d.radio_sw_on = na.sw_radio_on;
                d.pnp_power_hardened = hardened;
                d.diagnosis = (!na.hw_radio_on) ? "Hardware Wi-Fi kill switch is OFF"
                            : (!na.sw_radio_on ? "Software Wi-Fi radio is OFF — click Revive Wi-Fi" : "Healthy");
                out.push_back(std::move(d));
            }
        }

        for (const auto& aw : active_wlans) {
            bool matched = false;
            for (const auto& d : out) {
                if (d.if_guid == aw.guid) { matched = true; break; }
            }
            if (!matched) {
                WifiAdapterDiag d;
                d.description = aw.desc;
                d.if_guid = aw.guid;
                d.present_in_wlanapi = true;
                d.ndis_direct_available = ndis_ready;
                d.wlansvc_running = svc_running;
                d.radio_hw_on = aw.hw_on;
                d.radio_sw_on = aw.sw_on;
                d.pnp_power_hardened = hardened;
                d.location_access_denied = aw.loc_denied;
                d.diagnosis = (!aw.sw_on) ? "Software Wi-Fi radio stuck OFF"
                            : ((aw.loc_denied && !ndis_ready) ? "Win11 24H2+ Location Privacy lockout (run Elevated for Direct 802.11)" : "Healthy");
                out.push_back(std::move(d));
            }
        }

        // 4. Guarantee any IF_TYPE_IEEE80211 Wi-Fi adapter seen by IP Helper is included
        for (const auto& iface : list_interfaces()) {
            if (iface.kind != STARNET_ADAPTER_WIFI) continue;
            bool matched = false;
            for (const auto& d : out) {
                if ((!d.if_guid.empty() && contains_ci(d.if_guid, iface.name)) ||
                    contains_ci(d.description, iface.description)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                WifiAdapterDiag d;
                d.description = iface.description.empty() ? iface.friendly_name : iface.description;
                d.if_guid = iface.name;
                d.ndis_direct_available = ndis_ready;
                d.wlansvc_running = svc_running;
                d.pnp_power_hardened = hardened;
                d.diagnosis = iface.oper_up ? "Healthy" : "Wi-Fi adapter detected via IP Helper (disconnected)";
                out.push_back(std::move(d));
            }
        }
        return out;
    }

    WifiRescueReport rescue_wifi(bool deep_pnp_reset) override {
        WifiRescueReport rep;
        WifiEngineMode mode = wifi_engine_mode();
        log_info("WiFiRescue", "Starting Bulletproof Wi-Fi rescue sequence (deep=" +
                 std::string(deep_pnp_reset ? "yes" : "no") + ", mode=" + wifi_engine_mode_name(mode) + ")");

        // Step 1: Ensure kernel Ndisuio bridge is up; only touch WlanSvc if not in strict DirectOnly mode
        ensure_windows_service_running(L"Ndisuio", false, false);
        if (mode != WifiEngineMode::DirectOnly) {
            ensure_windows_service_running(L"NativeWifiP", false, false);
            ensure_windows_service_running(L"Wcmsvc", false, false);
            ensure_windows_service_running(L"netprofm", false, false);
            bool was_running = is_windows_service_running(L"WlanSvc");
            bool wlan_up = ensure_windows_service_running(L"WlanSvc", deep_pnp_reset || !was_running, true);
            if (wlan_up) {
                rep.wlansvc_restarted = true;
                rep.steps.push_back("WlanSvc (WLAN AutoConfig) verified running with crash auto-restart");
            } else {
                rep.steps.push_back("WlanSvc unavailable — continuing with StarNet Direct 802.11 kernel driver engine");
            }
        } else {
            rep.steps.push_back("Direct 802.11 mode: bypassed Microsoft WlanSvc completely");
        }

        // Step 2: Check PnP Wi-Fi devices and revive disabled / Code 10 / Code 43 / vanished adapters
        CfgMgrApi cm;
        if (cm.valid()) {
            HDEVINFO hdev = SetupDiGetClassDevsW(&kGuidDevClassNet, nullptr, nullptr, 0);
            if (hdev != INVALID_HANDLE_VALUE) {
                SP_DEVINFO_DATA did{};
                did.cbSize = sizeof(did);
                for (DWORD i = 0; SetupDiEnumDeviceInfo(hdev, i, &did); ++i) {
                    wchar_t desc_w[256]{};
                    if (!SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_FRIENDLYNAME, nullptr,
                                                           reinterpret_cast<PBYTE>(desc_w), sizeof(desc_w), nullptr)) {
                        SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_DEVICEDESC, nullptr,
                                                          reinterpret_cast<PBYTE>(desc_w), sizeof(desc_w), nullptr);
                    }
                    std::string desc = wide_to_utf8(desc_w);
                    if (!looks_like_physical_wifi_desc(desc)) continue;

                    ULONG st = 0, prob = 0;
                    DWORD crc = cm.get_status(&st, &prob, did.DevInst, 0);
                    bool needs_bounce = deep_pnp_reset || (crc != 0) || ((st & 0x400u) != 0);
                    if (needs_bounce) {
                        if (crc != 0 && cm.get_parent && cm.reenumerate) {
                            DWORD parent = 0;
                            if (cm.get_parent(&parent, did.DevInst, 0) == 0) {
                                cm.reenumerate(parent, 0);
                                rep.reenumerated = true;
                                rep.steps.push_back("Re-enumerated parent PCIe/USB bus for vanished adapter: " + desc);
                            }
                        } else {
                            cm.disable_node(did.DevInst, 0);
                            Sleep(650);
                            cm.enable_node(did.DevInst, 0);
                            rep.pnp_reset_performed = true;
                            rep.steps.push_back("Reset PnP Wi-Fi adapter (cleared Code " +
                                                std::to_string(prob) + "): " + desc);
                            if (cm.get_parent && cm.reenumerate) {
                                DWORD parent = 0;
                                if (cm.get_parent(&parent, did.DevInst, 0) == 0) {
                                    cm.reenumerate(parent, 0);
                                    rep.reenumerated = true;
                                }
                            }
                        }
                    }
                }
                SetupDiDestroyDeviceInfoList(hdev);
            }
        }

        if (rep.pnp_reset_performed || rep.reenumerated) {
            Sleep(1200);
        }

        // Step 3: Force software radio ON directly via kernel OID_DOT11_NIC_POWER_STATE (Zero WlanSvc!)
        if (direct_wifi_.force_radio_on_all()) {
            rep.radio_enabled = true;
            rep.steps.push_back("Forced Wi-Fi radio ON directly via kernel OID_DOT11_NIC_POWER_STATE");
        }
        auto ndis_ads = direct_wifi_.list_wifi_adapters();
        rep.adapters_found = static_cast<int>(ndis_ads.size());
        direct_wifi_.trigger_scan();

        // Step 4: Also wake radio via wlanapi unless strict DirectOnly
        if (mode != WifiEngineMode::DirectOnly) {
            HMODULE wlan = LoadLibraryW(L"wlanapi.dll");
            if (wlan) {
                typedef DWORD (WINAPI *WlanOpenHandleFn)(DWORD, PVOID, PDWORD, PHANDLE);
                typedef DWORD (WINAPI *WlanCloseHandleFn)(HANDLE, PVOID);
                typedef DWORD (WINAPI *WlanEnumInterfacesFn)(HANDLE, PVOID, StarWlanInterfaceInfoList**);
                typedef DWORD (WINAPI *WlanQueryIfFn)(HANDLE, const GUID*, DWORD, PVOID, PDWORD, PVOID*, PDWORD);
                typedef DWORD (WINAPI *WlanSetIfFn)(HANDLE, const GUID*, DWORD, DWORD, const void*, PVOID);
                typedef DWORD (WINAPI *WlanScanFn)(HANDLE, const GUID*, const void*, const void*, PVOID);
                typedef VOID  (WINAPI *WlanFreeMemoryFn)(PVOID);

                WlanOpenHandleFn fn_open = nullptr;
                WlanCloseHandleFn fn_close = nullptr;
                WlanEnumInterfacesFn fn_enum = nullptr;
                WlanQueryIfFn fn_qif = nullptr;
                WlanSetIfFn fn_sif = nullptr;
                WlanScanFn fn_scan = nullptr;
                WlanFreeMemoryFn fn_free = nullptr;
                auto bind_fn = [&](const char* name, auto& fn) {
                    FARPROC p = GetProcAddress(wlan, name);
                    if (p) std::memcpy(&fn, &p, sizeof(fn));
                    return p != nullptr;
                };
                if (bind_fn("WlanOpenHandle", fn_open) && bind_fn("WlanCloseHandle", fn_close) &&
                    bind_fn("WlanEnumInterfaces", fn_enum) && bind_fn("WlanFreeMemory", fn_free)) {
                    bind_fn("WlanQueryInterface", fn_qif);
                    bind_fn("WlanSetInterface", fn_sif);
                    bind_fn("WlanScan", fn_scan);
                    DWORD neg = 0;
                    HANDLE hc = nullptr;
                    if (fn_open(2, nullptr, &neg, &hc) == ERROR_SUCCESS ||
                        fn_open(1, nullptr, &neg, &hc) == ERROR_SUCCESS) {
                        StarWlanInterfaceInfoList* if_list = nullptr;
                        if (fn_enum(hc, nullptr, &if_list) == ERROR_SUCCESS && if_list) {
                            rep.adapters_found = std::max(rep.adapters_found, static_cast<int>(if_list->dwNumberOfItems));
                            for (DWORD i = 0; i < if_list->dwNumberOfItems; ++i) {
                                const GUID& guid = if_list->InterfaceInfo[i].InterfaceGuid;
                                if (fn_qif && fn_sif) {
                                    DWORD dsz = 0;
                                    PVOID rdata = nullptr;
                                    if (fn_qif(hc, &guid, 7, nullptr, &dsz, &rdata, nullptr) == ERROR_SUCCESS && rdata) {
                                        auto* rs = reinterpret_cast<StarWlanRadioState*>(rdata);
                                        for (DWORD p = 0; p < rs->dwNumberOfPhys && p < 64; ++p) {
                                            if (rs->PhyRadioState[p].dot11SoftwareRadioState != 1) {
                                                StarWlanPhyRadioState on_st{};
                                                on_st.dwPhyIndex = rs->PhyRadioState[p].dwPhyIndex;
                                                on_st.dot11SoftwareRadioState = 1;
                                                on_st.dot11HardwareRadioState = rs->PhyRadioState[p].dot11HardwareRadioState;
                                                if (fn_sif(hc, &guid, 7, sizeof(on_st), &on_st, nullptr) == ERROR_SUCCESS) {
                                                    rep.radio_enabled = true;
                                                }
                                            }
                                        }
                                        fn_free(rdata);
                                    }
                                }
                                if (fn_scan) fn_scan(hc, &guid, nullptr, nullptr, nullptr);
                            }
                            fn_free(if_list);
                        }
                        fn_close(hc, nullptr);
                    }
                }
                FreeLibrary(wlan);
            }
        }

        rep.ok = (rep.adapters_found > 0);
        if (rep.ok) {
            rep.summary = "Wi-Fi revived (" + std::to_string(rep.adapters_found) + " active adapter(s) ready" +
                          (!ndis_ads.empty() ? ", Direct 802.11 READY" : "") + ")";
        } else {
            rep.summary = "Rescue completed but 0 WLAN adapters reported (check hardware switch or run as Administrator)";
        }
        log_info("WiFiRescue", rep.summary);
        return rep;
    }

    bool harden_wifi_power_management(bool enable) override {
        HKEY cls = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}",
                          0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &cls) != ERROR_SUCCESS) {
            return false;
        }
        int modified = 0;
        for (DWORD idx = 0; ; ++idx) {
            wchar_t subname[64]{};
            DWORD sublen = 64;
            if (RegEnumKeyExW(cls, idx, subname, &sublen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY sub = nullptr;
            if (RegOpenKeyExW(cls, subname, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &sub) != ERROR_SUCCESS) continue;
            wchar_t desc[256]{};
            DWORD dsz = sizeof(desc), dtype = 0;
            if (RegQueryValueExW(sub, L"DriverDesc", nullptr, &dtype,
                                 reinterpret_cast<BYTE*>(desc), &dsz) == ERROR_SUCCESS && dtype == REG_SZ) {
                if (looks_like_physical_wifi_desc(wide_to_utf8(desc))) {
                    if (enable) {
                        DWORD cur = 0, csz = sizeof(cur), ctype = 0;
                        if (RegQueryValueExW(sub, L"StarNetOrigPnPCapabilities", nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) {
                            if (RegQueryValueExW(sub, L"PnPCapabilities", nullptr, &ctype,
                                                 reinterpret_cast<BYTE*>(&cur), &csz) == ERROR_SUCCESS) {
                                RegSetValueExW(sub, L"StarNetOrigPnPCapabilities", 0, REG_DWORD,
                                               reinterpret_cast<const BYTE*>(&cur), sizeof(cur));
                            }
                        }
                        // Bit 0x18 (24) = "Do NOT allow the computer to turn off this device to save power"
                        DWORD hardened = (cur | 0x18u);
                        if (RegSetValueExW(sub, L"PnPCapabilities", 0, REG_DWORD,
                                           reinterpret_cast<const BYTE*>(&hardened), sizeof(hardened)) == ERROR_SUCCESS) {
                            ++modified;
                        }
                        DWORD zero = 0;
                        RegSetValueExW(sub, L"SelectiveSuspendEnabled", 0, REG_DWORD,
                                       reinterpret_cast<const BYTE*>(&zero), sizeof(zero));
                        RegSetValueExW(sub, L"AllowIdleIrpInD3", 0, REG_DWORD,
                                       reinterpret_cast<const BYTE*>(&zero), sizeof(zero));
                    } else {
                        DWORD orig = 0, osz = sizeof(orig), otype = 0;
                        if (RegQueryValueExW(sub, L"StarNetOrigPnPCapabilities", nullptr, &otype,
                                             reinterpret_cast<BYTE*>(&orig), &osz) == ERROR_SUCCESS) {
                            RegSetValueExW(sub, L"PnPCapabilities", 0, REG_DWORD,
                                           reinterpret_cast<const BYTE*>(&orig), sizeof(orig));
                            RegDeleteValueW(sub, L"StarNetOrigPnPCapabilities");
                        } else {
                            DWORD def = 0;
                            RegSetValueExW(sub, L"PnPCapabilities", 0, REG_DWORD,
                                           reinterpret_cast<const BYTE*>(&def), sizeof(def));
                        }
                        ++modified;
                    }
                }
            }
            RegCloseKey(sub);
        }
        RegCloseKey(cls);

        if (enable) {
            ensure_windows_service_running(L"WlanSvc", false, true);
        }
        return modified > 0;
    }

    bool set_wifi_hotspot(bool enable, const std::string& ssid, const std::string& passphrase) override {
        // 1. Try modern Windows 10/11 Mobile Hotspot (WinRT NetworkOperatorTetheringManager)
        //    Works on Wi-Fi 6/6E/7 WDI drivers where legacy WlanHostedNetwork was deprecated!
        if (try_win10_winrt_hotspot(enable, ssid, passphrase)) {
            log_info("HAL/Win32", std::string("Win10/11 Mobile Hotspot ") + (enable ? "started" : "stopped") +
                     " natively via WinRT NetworkOperatorTetheringManager");
            return true;
        }

        // 2. Fallback to Native Wi-Fi Hosted Network (Win7 / Win8 / Win8.1 / legacy NDIS drivers)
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
                    fn_set_prop(hclient, 3, sizeof(allow), &allow, &fail_reason, nullptr);
                    if (!ssid.empty()) {
                        StarWlanHostedNetSettings cfg{};
                        cfg.hostedNetworkSSID.uSSIDLength = static_cast<ULONG>(std::min<size_t>(ssid.size(), 32));
                        std::memcpy(cfg.hostedNetworkSSID.ucSSID, ssid.data(), cfg.hostedNetworkSSID.uSSIDLength);
                        cfg.dwMaxNumberOfPeers = 16;
                        fn_set_prop(hclient, 0, sizeof(cfg), &cfg, &fail_reason, nullptr);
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

    // ========================================================================
    // Per-Adapter Controls, DHCP Renew, Metric Control, Flush & Nuclear Reset
    // ========================================================================

    bool set_adapter_enabled(const std::string& name_or_desc, bool enable) override {
        if (name_or_desc.empty()) return false;
        // Resolve friendly name -> description if needed
        std::string target_desc = name_or_desc;
        for (const auto& iface : list_interfaces()) {
            if (contains_ci(iface.friendly_name, name_or_desc) || contains_ci(iface.name, name_or_desc)) {
                if (!iface.description.empty()) target_desc = iface.description;
                break;
            }
        }

        CfgMgrApi cm;
        if (!cm.valid()) return false;
        HDEVINFO hdev = SetupDiGetClassDevsW(&kGuidDevClassNet, nullptr, nullptr, DIGCF_PRESENT);
        if (hdev == INVALID_HANDLE_VALUE) return false;
        bool ok = false;
        SP_DEVINFO_DATA did{};
        did.cbSize = sizeof(did);
        for (DWORD i = 0; SetupDiEnumDeviceInfo(hdev, i, &did); ++i) {
            wchar_t desc_w[256]{};
            if (!SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_FRIENDLYNAME, nullptr,
                                                   reinterpret_cast<PBYTE>(desc_w), sizeof(desc_w), nullptr)) {
                SetupDiGetDeviceRegistryPropertyW(hdev, &did, SPDRP_DEVICEDESC, nullptr,
                                                  reinterpret_cast<PBYTE>(desc_w), sizeof(desc_w), nullptr);
            }
            std::string d = wide_to_utf8(desc_w);
            if (contains_ci(d, target_desc) || contains_ci(d, name_or_desc)) {
                DWORD rc = enable ? cm.enable_node(did.DevInst, 0) : cm.disable_node(did.DevInst, 0);
                if (rc == 0) ok = true;
            }
        }
        SetupDiDestroyDeviceInfoList(hdev);
        return ok;
    }

    bool renew_dhcp(uint32_t if_index, bool release_first) override {
        ULONG sz = 0;
        if (GetInterfaceInfo(nullptr, &sz) != ERROR_INSUFFICIENT_BUFFER || sz == 0) return false;
        std::vector<uint8_t> buf(sz);
        auto* info = reinterpret_cast<PIP_INTERFACE_INFO>(buf.data());
        if (GetInterfaceInfo(info, &sz) != NO_ERROR) return false;
        bool any = false;
        for (LONG i = 0; i < info->NumAdapters; ++i) {
            if (if_index != 0 && info->Adapter[i].Index != if_index) continue;
            if (release_first) IpReleaseAddress(&info->Adapter[i]);
            if (IpRenewAddress(&info->Adapter[i]) == NO_ERROR) any = true;
        }
        return any;
    }

    bool set_interface_metric(uint32_t if_index, uint32_t metric) override {
#ifndef STARNET_WINXP
        MIB_IPINTERFACE_ROW row{};
        InitializeIpInterfaceEntry(&row);
        row.Family = AF_INET;
        row.InterfaceIndex = if_index;
        if (GetIpInterfaceEntry(&row) != NO_ERROR) return false;
        row.UseAutomaticMetric = (metric == 0) ? TRUE : FALSE;
        if (metric > 0) row.Metric = metric;
        row.SitePrefixLength = 0;
        return SetIpInterfaceEntry(&row) == NO_ERROR;
#else
        (void)if_index; (void)metric;
        return false;
#endif
    }

    bool flush_dns_cache() override {
        HMODULE dns = LoadLibraryW(L"dnsapi.dll");
        if (!dns) return false;
        typedef BOOL (WINAPI *FlushFn)(void);
        FlushFn fn = nullptr;
        FARPROC p = GetProcAddress(dns, "DnsFlushResolverCache");
        bool ok = false;
        if (p) {
            std::memcpy(&fn, &p, sizeof(fn));
            ok = (fn() != FALSE);
        }
        FreeLibrary(dns);
        return ok;
    }

    bool flush_arp_cache(uint32_t if_index) override {
        if (if_index != 0) {
            return FlushIpNetTable(if_index) == NO_ERROR;
        }
        bool any = false;
        for (const auto& iface : list_interfaces()) {
            if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
            if (FlushIpNetTable(iface.if_index) == NO_ERROR) any = true;
        }
        return any;
    }

    std::string network_nuclear_reset() override {
        std::ostringstream oss;
        bool dns_ok = flush_dns_cache();
        bool arp_ok = flush_arp_cache(0);
        bool dhcp_ok = renew_dhcp(0, false);
        ensure_windows_service_running(L"Dnscache", false, false);
        auto wrep = rescue_wifi(false);
        oss << "StarNet Native Network Reset Complete:\n"
            << "  DNS Cache Flush : " << (dns_ok ? "OK" : "skipped/denied") << "\n"
            << "  ARP Table Flush : " << (arp_ok ? "OK" : "skipped/denied") << "\n"
            << "  DHCP Renew      : " << (dhcp_ok ? "OK" : "no DHCP adapters renewed") << "\n"
            << "  Wi-Fi Rescue    : " << wrep.summary << "\n";
        return oss.str();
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
    wifi::NdisDirectWifiEngine direct_wifi_;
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
