/*
 * StarNet Drop-In dnsapi.dll Proxy (Zero External Dependencies, WinXP SP3 - Win11)
 *
 * When installed as dnsapi.dll (with original renamed to dnsapi.starnet_orig.dll
 * or a custom name tracked in StarNet's swap_manifest.ini), this DLL transparently
 * forwards all Windows DNS API calls to the renamed original while directly resolving
 * *.starnet and *.local names against StarNet's local DNS forwarder (127.0.0.1:53).
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _MSC_VER
#define SN_EXPORT
#else
#define SN_EXPORT __declspec(dllexport)
#endif

#define SN_DNS_TYPE_A     0x0001u
#define SN_DNS_TYPE_ANY   0x00FFu
#define SN_DNS_CHARSET_UNICODE 1u
#define SN_DNS_CHARSET_UTF8    2u
#define SN_DNS_CHARSET_ANSI    3u

/* Exact binary layout matching Windows DNS_RECORDA / DNS_RECORDW for Type A */
typedef struct _SN_DNS_RECORD {
    struct _SN_DNS_RECORD* pNext;
    void* pName;
    WORD  wType;
    WORD  wDataLength;
    DWORD Flags;
    DWORD dwTtl;
    DWORD dwReserved;
    DWORD IpAddress;
} SN_DNS_RECORD;

typedef struct _SN_ALLOC_NODE {
    void* ptr;
    struct _SN_ALLOC_NODE* next;
} SN_ALLOC_NODE;

static HMODULE g_self_module = NULL;
static HMODULE g_orig_module = NULL;
static LONG g_init_done = 0;
static LONG g_wsa_ready = 0;
static CRITICAL_SECTION g_lock;
static SN_ALLOC_NODE* g_owned_records = NULL;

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

static int ascii_ends_with_ci(const char* str, const char* suffix) {
    if (!str || !suffix) return 0;
    size_t slen = strlen(str);
    while (slen > 0 && str[slen - 1] == '.') --slen;
    size_t suflen = strlen(suffix);
    if (slen < suflen) return 0;
    for (size_t i = 0; i < suflen; ++i) {
        char a = str[slen - suflen + i];
        char b = suffix[i];
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int is_starnet_domain(const char* name) {
    return ascii_ends_with_ci(name, ".starnet") || ascii_ends_with_ci(name, ".local");
}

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

static HMODULE get_orig_dnsapi(void) {
    if (g_init_done) return g_orig_module;
    EnterCriticalSection(&g_lock);
    if (!g_init_done) {
        wchar_t self_path[MAX_PATH];
        self_path[0] = L'\0';
        if (g_self_module) {
            GetModuleFileNameW(g_self_module, self_path, MAX_PATH);
        }

        wchar_t cand[MAX_PATH];
        DWORD env_len = GetEnvironmentVariableW(L"STARNET_DNSAPI_ORIG", cand, MAX_PATH);
        if (env_len > 0 && env_len < MAX_PATH && !paths_equal_ci(cand, self_path)) {
            g_orig_module = LoadLibraryW(cand);
        }

        if (!g_orig_module && self_path[0] != L'\0') {
            if (lookup_manifest_renamed_orig(self_path, cand, MAX_PATH) &&
                !paths_equal_ci(cand, self_path)) {
                g_orig_module = LoadLibraryW(cand);
            }
        }

        if (!g_orig_module && self_path[0] != L'\0') {
            wide_copy(cand, MAX_PATH, self_path);
            wchar_t* slash = wcsrchr(cand, L'\\');
            if (slash) {
                *(slash + 1) = L'\0';
                wide_cat(cand, MAX_PATH, L"dnsapi.starnet_orig.dll");
                if (!paths_equal_ci(cand, self_path)) {
                    g_orig_module = LoadLibraryW(cand);
                }
            }
        }

        if (!g_orig_module) {
            UINT sys_len = GetSystemDirectoryW(cand, MAX_PATH);
            if (sys_len > 0 && sys_len < MAX_PATH - 16) {
                wide_cat(cand, MAX_PATH, L"\\dnsapi.dll");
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
    HMODULE m = get_orig_dnsapi();
    return m ? GetProcAddress(m, proc_name) : NULL;
}

static void track_owned_record(void* ptr) {
    SN_ALLOC_NODE* node = (SN_ALLOC_NODE*)HeapAlloc(GetProcessHeap(), 0, sizeof(SN_ALLOC_NODE));
    if (!node) return;
    node->ptr = ptr;
    EnterCriticalSection(&g_lock);
    node->next = g_owned_records;
    g_owned_records = node;
    LeaveCriticalSection(&g_lock);
}

static int untrack_and_free_owned(void* ptr) {
    if (!ptr) return 0;
    int found = 0;
    EnterCriticalSection(&g_lock);
    SN_ALLOC_NODE** cur = &g_owned_records;
    while (*cur) {
        if ((*cur)->ptr == ptr) {
            SN_ALLOC_NODE* del = *cur;
            *cur = del->next;
            HeapFree(GetProcessHeap(), 0, del);
            found = 1;
            break;
        }
        cur = &(*cur)->next;
    }
    LeaveCriticalSection(&g_lock);
    if (found) {
        HeapFree(GetProcessHeap(), 0, ptr);
    }
    return found;
}

/* Query StarNet local DNS forwarder (127.0.0.1:53) for an IPv4 A record (XP-safe Winsock2) */
static int query_starnet_dns_ipv4(const char* hostname, DWORD* out_ip_net_order) {
    if (!hostname || !out_ip_net_order) return 0;

    if (!g_wsa_ready) {
        WSADATA wd;
        if (WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
            InterlockedExchange(&g_wsa_ready, 1);
        }
    }

    uint8_t req[512];
    memset(req, 0, sizeof(req));
    req[0] = 0x53; req[1] = 0x4E; /* TXID 'SN' */
    req[2] = 0x01; req[3] = 0x00; /* RD = 1 */
    req[5] = 0x01;                /* QDCOUNT = 1 */

    size_t pos = 12;
    const char* p = hostname;
    while (*p && pos < sizeof(req) - 10) {
        const char* dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0) {
            if (!dot) break;
            p = dot + 1;
            continue;
        }
        if (len > 63 || pos + 1 + len >= sizeof(req) - 6) return 0;
        req[pos++] = (uint8_t)len;
        memcpy(req + pos, p, len);
        pos += len;
        if (!dot) break;
        p = dot + 1;
    }
    req[pos++] = 0; /* Root label */
    req[pos++] = 0; req[pos++] = 1; /* QTYPE = A */
    req[pos++] = 0; req[pos++] = 1; /* QCLASS = IN */

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 0;

    DWORD tv_ms = 300;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv_ms, sizeof(tv_ms));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv_ms, sizeof(tv_ms));

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    dst.sin_addr.s_addr = inet_addr("127.0.0.1");

    int sent = sendto(s, (const char*)req, (int)pos, 0, (const struct sockaddr*)&dst, sizeof(dst));
    if (sent <= 0) {
        closesocket(s);
        return 0;
    }

    uint8_t resp[512];
    int n = recvfrom(s, (char*)resp, sizeof(resp), 0, NULL, NULL);
    closesocket(s);
    if (n < 12) return 0;

    uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
    if (ancount == 0 || (resp[3] & 0x0F) != 0) return 0;

    /* Skip question section */
    size_t idx = 12;
    while (idx < (size_t)n && resp[idx] != 0) {
        if ((resp[idx] & 0xC0) == 0xC0) { idx += 2; break; }
        idx += (size_t)resp[idx] + 1;
    }
    if (idx < (size_t)n && resp[idx] == 0) ++idx;
    idx += 4; /* QTYPE + QCLASS */

    for (uint16_t a = 0; a < ancount && idx + 12 <= (size_t)n; ++a) {
        if ((resp[idx] & 0xC0) == 0xC0) {
            idx += 2;
        } else {
            while (idx < (size_t)n && resp[idx] != 0) idx += (size_t)resp[idx] + 1;
            if (idx < (size_t)n) ++idx;
        }
        if (idx + 10 > (size_t)n) break;
        uint16_t rtype = (uint16_t)((resp[idx] << 8) | resp[idx + 1]);
        uint16_t rdlen = (uint16_t)((resp[idx + 8] << 8) | resp[idx + 9]);
        idx += 10;
        if (rtype == 1 && rdlen == 4 && idx + 4 <= (size_t)n) {
            DWORD ip_net = 0;
            memcpy(&ip_net, resp + idx, 4);
            *out_ip_net_order = ip_net;
            return 1;
        }
        idx += rdlen;
    }
    return 0;
}

static SN_DNS_RECORD* alloc_a_record_ansi(const char* name, DWORD ip_net, DWORD charset) {
    size_t nlen = strlen(name) + 1;
    SN_DNS_RECORD* rec = (SN_DNS_RECORD*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                   sizeof(SN_DNS_RECORD) + nlen);
    if (!rec) return NULL;
    char* name_buf = (char*)(rec + 1);
    memcpy(name_buf, name, nlen);
    rec->pNext = NULL;
    rec->pName = name_buf;
    rec->wType = SN_DNS_TYPE_A;
    rec->wDataLength = 4;
    rec->Flags = 1u | (charset << 3);
    rec->dwTtl = 60;
    rec->IpAddress = ip_net;
    track_owned_record(rec);
    return rec;
}

static SN_DNS_RECORD* alloc_a_record_wide(const wchar_t* name, DWORD ip_net) {
    size_t nchars = wcslen(name) + 1;
    SN_DNS_RECORD* rec = (SN_DNS_RECORD*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                                   sizeof(SN_DNS_RECORD) + nchars * sizeof(wchar_t));
    if (!rec) return NULL;
    wchar_t* name_buf = (wchar_t*)(rec + 1);
    memcpy(name_buf, name, nchars * sizeof(wchar_t));
    rec->pNext = NULL;
    rec->pName = name_buf;
    rec->wType = SN_DNS_TYPE_A;
    rec->wDataLength = 4;
    rec->Flags = 1u | (SN_DNS_CHARSET_UNICODE << 3);
    rec->dwTtl = 60;
    rec->IpAddress = ip_net;
    track_owned_record(rec);
    return rec;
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

SN_EXPORT DWORD WINAPI StarNetDnsProxyVersion(void) {
    return 0x00010300u; /* 1.3.0 */
}

SN_EXPORT LONG WINAPI DnsQuery_A(PCSTR pszName, WORD wType, DWORD Options,
                                 PVOID pExtra, PVOID* ppQueryResults, PVOID* pReserved) {
    if (pszName && ppQueryResults && (wType == SN_DNS_TYPE_A || wType == SN_DNS_TYPE_ANY) &&
        is_starnet_domain(pszName)) {
        DWORD ip_net = 0;
        if (query_starnet_dns_ipv4(pszName, &ip_net)) {
            SN_DNS_RECORD* rec = alloc_a_record_ansi(pszName, ip_net, SN_DNS_CHARSET_ANSI);
            if (rec) {
                *ppQueryResults = rec;
                return ERROR_SUCCESS;
            }
        }
    }
    typedef LONG (WINAPI *FnType)(PCSTR, WORD, DWORD, PVOID, PVOID*, PVOID*);
    FARPROC fp = resolve_orig("DnsQuery_A");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }
    return ERROR_SERVICE_NOT_ACTIVE;
}

SN_EXPORT LONG WINAPI DnsQuery_UTF8(PCSTR pszName, WORD wType, DWORD Options,
                                    PVOID pExtra, PVOID* ppQueryResults, PVOID* pReserved) {
    if (pszName && ppQueryResults && (wType == SN_DNS_TYPE_A || wType == SN_DNS_TYPE_ANY) &&
        is_starnet_domain(pszName)) {
        DWORD ip_net = 0;
        if (query_starnet_dns_ipv4(pszName, &ip_net)) {
            SN_DNS_RECORD* rec = alloc_a_record_ansi(pszName, ip_net, SN_DNS_CHARSET_UTF8);
            if (rec) {
                *ppQueryResults = rec;
                return ERROR_SUCCESS;
            }
        }
    }
    typedef LONG (WINAPI *FnType)(PCSTR, WORD, DWORD, PVOID, PVOID*, PVOID*);
    FARPROC fp = resolve_orig("DnsQuery_UTF8");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }
    return ERROR_SERVICE_NOT_ACTIVE;
}

SN_EXPORT LONG WINAPI DnsQuery_W(PCWSTR pszName, WORD wType, DWORD Options,
                                 PVOID pExtra, PVOID* ppQueryResults, PVOID* pReserved) {
    if (pszName && ppQueryResults && (wType == SN_DNS_TYPE_A || wType == SN_DNS_TYPE_ANY)) {
        char utf8[256];
        if (WideCharToMultiByte(CP_UTF8, 0, pszName, -1, utf8, sizeof(utf8), NULL, NULL) > 0 &&
            is_starnet_domain(utf8)) {
            DWORD ip_net = 0;
            if (query_starnet_dns_ipv4(utf8, &ip_net)) {
                SN_DNS_RECORD* rec = alloc_a_record_wide(pszName, ip_net);
                if (rec) {
                    *ppQueryResults = rec;
                    return ERROR_SUCCESS;
                }
            }
        }
    }
    typedef LONG (WINAPI *FnType)(PCWSTR, WORD, DWORD, PVOID, PVOID*, PVOID*);
    FARPROC fp = resolve_orig("DnsQuery_W");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        return fn(pszName, wType, Options, pExtra, ppQueryResults, pReserved);
    }
    return ERROR_SERVICE_NOT_ACTIVE;
}

SN_EXPORT VOID WINAPI DnsRecordListFree(PVOID pRecordList, DWORD FreeType) {
    if (!pRecordList) return;
    if (untrack_and_free_owned(pRecordList)) return;
    typedef VOID (WINAPI *FnType)(PVOID, DWORD);
    FARPROC fp = resolve_orig("DnsRecordListFree");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        fn(pRecordList, FreeType);
    }
}

SN_EXPORT VOID WINAPI DnsFree(PVOID pData, DWORD FreeType) {
    if (!pData) return;
    if (untrack_and_free_owned(pData)) return;
    typedef VOID (WINAPI *FnType)(PVOID, DWORD);
    FARPROC fp = resolve_orig("DnsFree");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        fn(pData, FreeType);
    }
}

/* Standard Windows dnsapi.dll transparent forwarders */
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsQueryEx,
            (PVOID a, PVOID b, PVOID c), (a, b, c))
FORWARD_RET(BOOL, FALSE, DnsFlushResolverCache, (void), ())
FORWARD_RET(BOOL, FALSE, DnsFlushResolverCacheEntry_A, (PCSTR a), (a))
FORWARD_RET(BOOL, FALSE, DnsFlushResolverCacheEntry_W, (PCWSTR a), (a))
FORWARD_RET(BOOL, FALSE, DnsFlushResolverCacheEntry_UTF8, (PCSTR a), (a))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsValidateName_A, (PCSTR a, DWORD b), (a, b))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsValidateName_W, (PCWSTR a, DWORD b), (a, b))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsValidateName_UTF8, (PCSTR a, DWORD b), (a, b))
FORWARD_RET(BOOL, FALSE, DnsNameCompare_A, (PCSTR a, PCSTR b), (a, b))
FORWARD_RET(BOOL, FALSE, DnsNameCompare_W, (PCWSTR a, PCWSTR b), (a, b))
FORWARD_RET(BOOL, FALSE, DnsRecordCompare, (PVOID a, PVOID b), (a, b))
FORWARD_RET(BOOL, FALSE, DnsRecordSetCompare, (PVOID a, PVOID b, PVOID* c, PVOID* d), (a, b, c, d))
FORWARD_RET(PVOID, NULL, DnsRecordCopyEx, (PVOID a, DWORD b, DWORD c), (a, b, c))
FORWARD_RET(PVOID, NULL, DnsRecordSetCopyEx, (PVOID a, DWORD b, DWORD c), (a, b, c))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsQueryConfig,
            (DWORD a, DWORD b, PCWSTR c, PVOID d, PVOID e, PDWORD f), (a, b, c, d, e, f))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsAcquireContextHandle_A,
            (DWORD a, PVOID b, PHANDLE c), (a, b, c))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsAcquireContextHandle_W,
            (DWORD a, PVOID b, PHANDLE c), (a, b, c))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsModifyRecordsInSet_A,
            (PVOID a, PVOID b, DWORD c, HANDLE d, PVOID e, PVOID f), (a, b, c, d, e, f))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsModifyRecordsInSet_W,
            (PVOID a, PVOID b, DWORD c, HANDLE d, PVOID e, PVOID f), (a, b, c, d, e, f))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsModifyRecordsInSet_UTF8,
            (PVOID a, PVOID b, DWORD c, HANDLE d, PVOID e, PVOID f), (a, b, c, d, e, f))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsReplaceRecordSetA,
            (PVOID a, DWORD b, HANDLE c, PVOID d, PVOID e), (a, b, c, d, e))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsReplaceRecordSetW,
            (PVOID a, DWORD b, HANDLE c, PVOID d, PVOID e), (a, b, c, d, e))
FORWARD_RET(LONG, ERROR_SERVICE_NOT_ACTIVE, DnsReplaceRecordSetUTF8,
            (PVOID a, DWORD b, HANDLE c, PVOID d, PVOID e), (a, b, c, d, e))
FORWARD_RET(BOOL, FALSE, DnsGetCacheDataTable, (PVOID* a), (a))

SN_EXPORT VOID WINAPI DnsReleaseContextHandle(HANDLE hContext) {
    typedef VOID (WINAPI *FnType)(HANDLE);
    FARPROC fp = resolve_orig("DnsReleaseContextHandle");
    if (fp) {
        FnType fn = NULL;
        memcpy(&fn, &fp, sizeof(fn));
        fn(hContext);
    }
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
