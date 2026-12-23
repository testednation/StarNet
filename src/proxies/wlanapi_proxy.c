/*
 * StarNet Drop-In wlanapi.dll Proxy (Zero External Dependencies, WinXP SP3 - Win11)
 *
 * When installed as wlanapi.dll (with original renamed to wlanapi.starnet_orig.dll
 * or a custom name tracked in StarNet's swap_manifest.ini), this DLL transparently
 * forwards all Native Wi-Fi API calls to the renamed original while providing a safe
 * fallback if the host OS lacks a WLAN subsystem.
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

#define STARNET_SYNTHETIC_WLAN_HANDLE ((HANDLE)(uintptr_t)0x53544E57u)

typedef struct _SN_WLAN_INTERFACE_INFO_LIST_EMPTY {
    DWORD dwNumberOfItems;
    DWORD dwIndex;
} SN_WLAN_INTERFACE_INFO_LIST_EMPTY;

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
        while (src[i] != L'\0' && i + 1 < dst_cap) {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = L'\0';
}

static void wide_cat(wchar_t* dst, size_t dst_cap, const wchar_t* src) {
    if (!dst || !src || dst_cap == 0) return;
    size_t len = 0;
    while (len < dst_cap && dst[len] != L'\0') ++len;
    size_t i = 0;
    while (src[i] != L'\0' && len + i + 1 < dst_cap) {
        dst[len + i] = src[i];
        ++i;
    }
    if (len < dst_cap) dst[len + i] = L'\0';
}

/* Look up custom renamed original path in %ProgramData%\StarNet\swaps\swap_manifest.ini */
static int lookup_manifest_renamed_orig(const wchar_t* self_path, wchar_t* out_path, size_t out_cap) {
    wchar_t manifest[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", manifest, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 40) {
        n = GetEnvironmentVariableW(L"ALLUSERSPROFILE", manifest, MAX_PATH);
    }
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

                wchar_t target_w[MAX_PATH];
                wchar_t renamed_w[MAX_PATH];
                if (MultiByteToWideChar(CP_UTF8, 0, line, -1, target_w, MAX_PATH) > 0 &&
                    MultiByteToWideChar(CP_UTF8, 0, field2, -1, renamed_w, MAX_PATH) > 0) {
                    if (paths_equal_ci(target_w, self_path)) {
                        wide_copy(out_path, out_cap, renamed_w);
                        return 1;
                    }
                }
            }
        }
        line = next;
    }
    return 0;
}

static HMODULE get_orig_wlanapi(void) {
    if (g_init_done) return g_orig_module;
    EnterCriticalSection(&g_lock);
    if (!g_init_done) {
        wchar_t self_path[MAX_PATH];
        self_path[0] = L'\0';
        if (g_self_module) {
            GetModuleFileNameW(g_self_module, self_path, MAX_PATH);
        }

        /* 1. Optional environment override */
        wchar_t cand[MAX_PATH];
        DWORD env_len = GetEnvironmentVariableW(L"STARNET_WLANAPI_ORIG", cand, MAX_PATH);
        if (env_len > 0 && env_len < MAX_PATH && !paths_equal_ci(cand, self_path)) {
            g_orig_module = LoadLibraryW(cand);
        }

        /* 2. Custom renamed path from StarNet swap_manifest.ini */
        if (!g_orig_module && self_path[0] != L'\0') {
            if (lookup_manifest_renamed_orig(self_path, cand, MAX_PATH) &&
                !paths_equal_ci(cand, self_path)) {
                g_orig_module = LoadLibraryW(cand);
            }
        }

        /* 3. Default sibling wlanapi.starnet_orig.dll next to this DLL */
        if (!g_orig_module && self_path[0] != L'\0') {
            wide_copy(cand, MAX_PATH, self_path);
            wchar_t* slash = wcsrchr(cand, L'\\');
            if (slash) {
                *(slash + 1) = L'\0';
                wide_cat(cand, MAX_PATH, L"wlanapi.starnet_orig.dll");
                if (!paths_equal_ci(cand, self_path)) {
                    g_orig_module = LoadLibraryW(cand);
                }
            }
        }

        /* 4. App-local fallback to System32\wlanapi.dll (guarded against self-recursion) */
        if (!g_orig_module) {
            UINT sys_len = GetSystemDirectoryW(cand, MAX_PATH);
            if (sys_len > 0 && sys_len < MAX_PATH - 16) {
                wide_cat(cand, MAX_PATH, L"\\wlanapi.dll");
                if (!paths_equal_ci(cand, self_path)) {
                    g_orig_module = LoadLibraryW(cand);
                }
            }
        }

        g_init_done = 1;
    }
    LeaveCriticalSection(&g_lock);
    return g_orig_module;
}

static FARPROC resolve_orig(const char* proc_name) {
    HMODULE m = get_orig_wlanapi();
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

SN_EXPORT DWORD WINAPI StarNetWlanProxyVersion(void) {
    return 0x00010300u; /* 1.3.0 */
}

SN_EXPORT DWORD WINAPI WlanOpenHandle(DWORD dwClientVersion, PVOID pReserved,
                                      PDWORD pdwNegotiatedVersion, PHANDLE phClientHandle) {
    typedef DWORD (WINAPI *FnType)(DWORD, PVOID, PDWORD, PHANDLE);
    FARPROC fp = resolve_orig("WlanOpenHandle");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(dwClientVersion, pReserved, pdwNegotiatedVersion, phClientHandle);
    }
    if (!pdwNegotiatedVersion || !phClientHandle) return ERROR_INVALID_PARAMETER;
    *pdwNegotiatedVersion = (dwClientVersion >= 2) ? 2u : 1u;
    *phClientHandle = STARNET_SYNTHETIC_WLAN_HANDLE;
    return ERROR_SUCCESS;
}

SN_EXPORT DWORD WINAPI WlanCloseHandle(HANDLE hClientHandle, PVOID pReserved) {
    if (hClientHandle == STARNET_SYNTHETIC_WLAN_HANDLE) return ERROR_SUCCESS;
    typedef DWORD (WINAPI *FnType)(HANDLE, PVOID);
    FARPROC fp = resolve_orig("WlanCloseHandle");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(hClientHandle, pReserved);
    }
    return ERROR_SUCCESS;
}

SN_EXPORT PVOID WINAPI WlanAllocateMemory(DWORD dwMemorySize) {
    typedef PVOID (WINAPI *FnType)(DWORD);
    FARPROC fp = resolve_orig("WlanAllocateMemory");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(dwMemorySize);
    }
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwMemorySize);
}

SN_EXPORT VOID WINAPI WlanFreeMemory(PVOID pMemory) {
    if (!pMemory) return;
    typedef VOID (WINAPI *FnType)(PVOID);
    FARPROC fp = resolve_orig("WlanFreeMemory");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        fn(pMemory);
        return;
    }
    HeapFree(GetProcessHeap(), 0, pMemory);
}

SN_EXPORT DWORD WINAPI WlanEnumInterfaces(HANDLE hClientHandle, PVOID pReserved, PVOID* ppInterfaceList) {
    if (hClientHandle == STARNET_SYNTHETIC_WLAN_HANDLE) {
        if (!ppInterfaceList) return ERROR_INVALID_PARAMETER;
        SN_WLAN_INTERFACE_INFO_LIST_EMPTY* list =
            (SN_WLAN_INTERFACE_INFO_LIST_EMPTY*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                          sizeof(SN_WLAN_INTERFACE_INFO_LIST_EMPTY));
        if (!list) return ERROR_NOT_ENOUGH_MEMORY;
        *ppInterfaceList = list;
        return ERROR_SUCCESS;
    }
    typedef DWORD (WINAPI *FnType)(HANDLE, PVOID, PVOID*);
    FARPROC fp = resolve_orig("WlanEnumInterfaces");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(hClientHandle, pReserved, ppInterfaceList);
    }
    return ERROR_SERVICE_NOT_ACTIVE;
}

/* Standard Native Wi-Fi API transparent forwarders */
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetAvailableNetworkList,
            (HANDLE a, const GUID* b, DWORD c, PVOID d, PVOID* e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetAvailableNetworkList2,
            (HANDLE a, const GUID* b, DWORD c, PVOID d, PVOID* e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetNetworkBssList,
            (HANDLE a, const GUID* b, const void* c, DWORD d, BOOL e, PVOID f, PVOID* g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanScan,
            (HANDLE a, const GUID* b, const void* c, const void* d, PVOID e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanConnect,
            (HANDLE a, const GUID* b, const void* c, PVOID d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanDisconnect,
            (HANDLE a, const GUID* b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanQueryInterface,
            (HANDLE a, const GUID* b, DWORD c, PVOID d, PDWORD e, PVOID* f, PDWORD g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetInterface,
            (HANDLE a, const GUID* b, DWORD c, DWORD d, const void* e, PVOID f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanRegisterNotification,
            (HANDLE a, DWORD b, BOOL c, PVOID d, PVOID e, PVOID f, PDWORD g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanRegisterVirtualStationNotification,
            (HANDLE a, BOOL b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetProfile,
            (HANDLE a, const GUID* b, LPCWSTR c, PVOID d, LPWSTR* e, PDWORD f, PDWORD g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetProfileList,
            (HANDLE a, const GUID* b, PVOID c, PVOID* d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetProfile,
            (HANDLE a, const GUID* b, DWORD c, LPCWSTR d, LPCWSTR e, BOOL f, PVOID g, PDWORD h),
            (a, b, c, d, e, f, g, h))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanDeleteProfile,
            (HANDLE a, const GUID* b, LPCWSTR c, PVOID d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetProfileList,
            (HANDLE a, const GUID* b, DWORD c, LPCWSTR* d, PVOID e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetProfilePosition,
            (HANDLE a, const GUID* b, LPCWSTR c, DWORD d, PVOID e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanRenameProfile,
            (HANDLE a, const GUID* b, LPCWSTR c, LPCWSTR d, PVOID e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSaveTemporaryProfile,
            (HANDLE a, const GUID* b, LPCWSTR c, LPCWSTR d, DWORD e, BOOL f, PVOID g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanReasonCodeToString,
            (DWORD a, DWORD b, PWCHAR c, PVOID d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetInterfaceCapability,
            (HANDLE a, const GUID* b, PVOID c, PVOID* d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanQueryAutoConfigParameter,
            (HANDLE a, DWORD b, PVOID c, PDWORD d, PVOID* e, PDWORD f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetAutoConfigParameter,
            (HANDLE a, DWORD b, DWORD c, const void* d, PVOID e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetSecuritySettings,
            (HANDLE a, DWORD b, PDWORD c, LPWSTR* d, PDWORD e), (a, b, c, d, e))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetSecuritySettings,
            (HANDLE a, DWORD b, LPCWSTR c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanGetFilterList,
            (HANDLE a, DWORD b, PVOID c, PVOID* d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanSetFilterList,
            (HANDLE a, DWORD b, const void* c, PVOID d), (a, b, c, d))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanExtractPsdIEDataList,
            (HANDLE a, DWORD b, const BYTE* c, LPCWSTR d, PVOID e, PVOID* f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanIhvControl,
            (HANDLE a, const GUID* b, DWORD c, DWORD d, PVOID e, DWORD f, PVOID g, PDWORD h),
            (a, b, c, d, e, f, g, h))

/* Wi-Fi Hosted Network / SoftAP API forwarders */
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkInitSettings,
            (HANDLE a, PDWORD b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkSetProperty,
            (HANDLE a, DWORD b, DWORD c, PVOID d, PDWORD e, PVOID f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkQueryProperty,
            (HANDLE a, DWORD b, PDWORD c, PVOID* d, PDWORD e, PVOID f), (a, b, c, d, e, f))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkSetSecondaryKey,
            (HANDLE a, DWORD b, PUCHAR c, BOOL d, BOOL e, PDWORD f, PVOID g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkQuerySecondaryKey,
            (HANDLE a, PDWORD b, PUCHAR* c, PBOOL d, PBOOL e, PDWORD f, PVOID g), (a, b, c, d, e, f, g))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkStartUsing,
            (HANDLE a, PDWORD b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkStopUsing,
            (HANDLE a, PDWORD b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkForceStart,
            (HANDLE a, PDWORD b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkForceStop,
            (HANDLE a, PDWORD b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkQueryStatus,
            (HANDLE a, PVOID* b, PVOID c), (a, b, c))
FORWARD_RET(DWORD, ERROR_SERVICE_NOT_ACTIVE, WlanHostedNetworkRefreshSecuritySettings,
            (HANDLE a, PDWORD b, PVOID c), (a, b, c))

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
