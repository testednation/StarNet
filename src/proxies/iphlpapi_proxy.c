/*
 * StarNet Drop-In iphlpapi.dll Proxy (Zero External Dependencies, WinXP SP3 - Win11)
 *
 * When installed as iphlpapi.dll (with original renamed to iphlpapi.starnet_orig.dll
 * or a custom name tracked in StarNet's swap_manifest.ini), this DLL transparently
 * forwards all IP Helper / ICMP APIs to the renamed original with self-recursion protection.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#define SN_EXPORT
#else
#define SN_EXPORT __declspec(dllexport)
#endif

static HMODULE g_self_module = NULL;
static HMODULE g_orig_module = NULL;
static LONG g_init_done = 0;
static CRITICAL_SECTION g_lock;

static int paths_equal_ci(const wchar_t* a, const wchar_t* b) {
    if (!a || !b) return 0;
    return lstrcmpiW(a, b) == 0;
}

static void wide_copy(wchar_t* dst, size_t dst_cap, const wchar_t* src) {
    if (!dst || dst_cap == 0) return;
    size_t i = 0;
    if (src) {
        while (src[i] != L'\0' && i + 1 < dst_cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = L'\0';
}

static void wide_cat(wchar_t* dst, size_t dst_cap, const wchar_t* src) {
    if (!dst || !src || dst_cap == 0) return;
    size_t len = 0;
    while (len < dst_cap && dst[len] != L'\0') ++len;
    size_t i = 0;
    while (src[i] != L'\0' && len + i + 1 < dst_cap) { dst[len + i] = src[i]; ++i; }
    if (len < dst_cap) dst[len + i] = L'\0';
}

static int lookup_manifest_renamed_orig(const wchar_t* self_path, wchar_t* out_path, size_t out_cap) {
    wchar_t manifest[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", manifest, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 40) n = GetEnvironmentVariableW(L"ALLUSERSPROFILE", manifest, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 40) return 0;
    wide_cat(manifest, MAX_PATH, L"\\StarNet\\swaps\\swap_manifest.ini");

    HANDLE h = CreateFileW(manifest, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;

    char buf[8192];
    DWORD read_bytes = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &read_bytes, NULL);
    CloseHandle(h);
    if (!ok || read_bytes == 0) return 0;
    buf[read_bytes] = '\0';

    char* line = buf;
    while (line && *line) {
        char* next = strchr(line, '\n');
        if (next) *next++ = '\0';
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = '\0';
        if (line[0] != '#' && line[0] != '\0') {
            char* bar1 = strchr(line, '|');
            if (bar1) {
                *bar1 = '\0';
                char* field2 = bar1 + 1;
                char* bar2 = strchr(field2, '|');
                if (bar2) *bar2 = '\0';
                wchar_t target_w[MAX_PATH], renamed_w[MAX_PATH];
                if (MultiByteToWideChar(CP_UTF8, 0, line, -1, target_w, MAX_PATH) > 0 &&
                    MultiByteToWideChar(CP_UTF8, 0, field2, -1, renamed_w, MAX_PATH) > 0 &&
                    paths_equal_ci(target_w, self_path)) {
                    wide_copy(out_path, out_cap, renamed_w);
                    return 1;
                }
            }
        }
        line = next;
    }
    return 0;
}

static HMODULE get_orig_iphlpapi(void) {
    if (g_init_done) return g_orig_module;
    EnterCriticalSection(&g_lock);
    if (!g_init_done) {
        wchar_t self_path[MAX_PATH];
        self_path[0] = L'\0';
        if (g_self_module) GetModuleFileNameW(g_self_module, self_path, MAX_PATH);

        wchar_t cand[MAX_PATH];
        DWORD env_len = GetEnvironmentVariableW(L"STARNET_IPHLPAPI_ORIG", cand, MAX_PATH);
        if (env_len > 0 && env_len < MAX_PATH && !paths_equal_ci(cand, self_path)) {
            g_orig_module = LoadLibraryW(cand);
        }
        if (!g_orig_module && self_path[0] != L'\0') {
            if (lookup_manifest_renamed_orig(self_path, cand, MAX_PATH) && !paths_equal_ci(cand, self_path)) {
                g_orig_module = LoadLibraryW(cand);
            }
        }
        if (!g_orig_module && self_path[0] != L'\0') {
            wide_copy(cand, MAX_PATH, self_path);
            wchar_t* slash = wcsrchr(cand, L'\\');
            if (slash) {
                *(slash + 1) = L'\0';
                wide_cat(cand, MAX_PATH, L"iphlpapi.starnet_orig.dll");
                if (!paths_equal_ci(cand, self_path)) g_orig_module = LoadLibraryW(cand);
            }
        }
        if (!g_orig_module) {
            UINT sys_len = GetSystemDirectoryW(cand, MAX_PATH);
            if (sys_len > 0 && sys_len < MAX_PATH - 16) {
                wide_cat(cand, MAX_PATH, L"\\iphlpapi.dll");
                if (!paths_equal_ci(cand, self_path)) g_orig_module = LoadLibraryW(cand);
            }
        }
        g_init_done = 1;
    }
    LeaveCriticalSection(&g_lock);
    return g_orig_module;
}

static FARPROC resolve_orig(const char* proc_name) {
    HMODULE m = get_orig_iphlpapi();
    return m ? GetProcAddress(m, proc_name) : NULL;
}

#define FORWARD_RET(RetType, DefaultRet, Name, ProtoArgs, CallArgs)      \
    SN_EXPORT RetType WINAPI Name ProtoArgs {                            \
        typedef RetType (WINAPI *FnType) ProtoArgs;                      \
        FARPROC fp = resolve_orig(#Name);                                \
        if (fp) {                                                        \
            FnType fn = NULL;                                            \
            memcpy(&fn, &fp, sizeof(fn));                                \
            return fn CallArgs;                                          \
        }                                                                \
        return DefaultRet;                                               \
    }

SN_EXPORT DWORD WINAPI StarNetIpHlpProxyVersion(void) {
    return 0x00010400u; /* 1.4.0 */
}

/* Adapter, Interface, Route, ARP, TCP/UDP, ICMP, and Notification forwarders */
FORWARD_RET(ULONG, ERROR_NOT_SUPPORTED, GetAdaptersAddresses,
            (ULONG a, ULONG b, PVOID c, PVOID d, PULONG e), (a, b, c, d, e))
FORWARD_RET(ULONG, ERROR_NOT_SUPPORTED, GetAdaptersInfo,
            (PVOID a, PULONG b), (a, b))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetPerAdapterInfo,
            (ULONG a, PVOID b, PULONG c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetNetworkParams,
            (PVOID a, PULONG b), (a, b))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIfTable,
            (PVOID a, PULONG b, BOOL c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIfEntry,
            (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetNumberOfInterfaces,
            (PDWORD a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetInterfaceInfo,
            (PVOID a, PULONG b), (a, b))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIpAddrTable,
            (PVOID a, PULONG b, BOOL c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIpForwardTable,
            (PVOID a, PULONG b, BOOL c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, CreateIpForwardEntry,
            (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, SetIpForwardEntry,
            (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, DeleteIpForwardEntry,
            (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetBestInterface,
            (DWORD a, PDWORD b), (a, b))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetBestInterfaceEx,
            (PVOID a, PDWORD b), (a, b))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetBestRoute,
            (DWORD a, DWORD b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIpNetTable,
            (PVOID a, PULONG b, BOOL c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, CreateIpNetEntry,
            (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, DeleteIpNetEntry,
            (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, FlushIpNetTable,
            (DWORD a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, SendARP,
            (DWORD a, DWORD b, PVOID c, PULONG d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetTcpTable,
            (PVOID a, PDWORD b, BOOL c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetUdpTable,
            (PVOID a, PDWORD b, BOOL c), (a, b, c))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetExtendedTcpTable,
            (PVOID a, PDWORD b, BOOL c, ULONG d, DWORD e, ULONG f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetExtendedUdpTable,
            (PVOID a, PDWORD b, BOOL c, ULONG d, DWORD e, ULONG f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIpStatistics, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetTcpStatistics, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetUdpStatistics, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIcmpStatistics, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, AddIPAddress,
            (DWORD a, DWORD b, DWORD c, PULONG d, PULONG e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, DeleteIPAddress, (ULONG a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, IpReleaseAddress, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, IpRenewAddress, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, NotifyAddrChange, (PHANDLE a, LPOVERLAPPED b), (a, b))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, NotifyRouteChange, (PHANDLE a, LPOVERLAPPED b), (a, b))
FORWARD_RET(BOOL, FALSE, CancelIPChangeNotify, (LPOVERLAPPED a), (a))
FORWARD_RET(HANDLE, INVALID_HANDLE_VALUE, IcmpCreateFile, (void), ())
FORWARD_RET(BOOL, FALSE, IcmpCloseHandle, (HANDLE a), (a))
FORWARD_RET(DWORD, 0, IcmpSendEcho,
            (HANDLE a, DWORD b, LPVOID c, WORD d, PVOID e, LPVOID f, DWORD g, DWORD h),
            (a, b, c, d, e, f, g, h))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, NotifyIpInterfaceChange,
            (USHORT a, PVOID b, PVOID c, BOOLEAN d, PHANDLE e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, CancelMibChangeNotify2, (HANDLE a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, CreateUnicastIpAddressEntry, (const void* a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, SetIpInterfaceEntry, (PVOID a), (a))
FORWARD_RET(DWORD, ERROR_NOT_SUPPORTED, GetIfTable2, (PVOID* a), (a))

SN_EXPORT VOID WINAPI InitializeUnicastIpAddressEntry(PVOID a) {
    typedef VOID (WINAPI *FnType)(PVOID);
    FARPROC fp = resolve_orig("InitializeUnicastIpAddressEntry");
    if (fp) { FnType fn = NULL; memcpy(&fn, &fp, sizeof(fn)); fn(a); }
}

SN_EXPORT VOID WINAPI FreeMibTable(PVOID a) {
    typedef VOID (WINAPI *FnType)(PVOID);
    FARPROC fp = resolve_orig("FreeMibTable");
    if (fp) { FnType fn = NULL; memcpy(&fn, &fp, sizeof(fn)); fn(a); }
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self_module = hinst;
        InitializeCriticalSection(&g_lock);
        DisableThreadLibraryCalls(hinst);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_orig_module) {
            FreeLibrary(g_orig_module);
            g_orig_module = NULL;
        }
        DeleteCriticalSection(&g_lock);
    }
    return TRUE;
}
