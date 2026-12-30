/*
 * StarNet Drop-In ws2_32.dll Proxy (Zero External Dependencies, WinXP SP3 - Win11)
 *
 * Supports both system-wide replacement (ws2_32.starnet_orig.dll) and per-app
 * side-by-side policy enforcement via starnet_app_policy.ini or environment variables:
 *   - bind_ip=<ipv4>     / STARNET_BIND_IP   : force outbound sockets onto a chosen NIC
 *   - lan_only=1         / STARNET_LAN_ONLY  : block outbound WAN connections (LAN/loopback only)
 *   - socks5_proxy=ip:p  / STARNET_PROXY_ADDR: transparently tunnel TCP connect() via SOCKS5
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

typedef UINT_PTR SN_SOCKET;
#define SN_INVALID_SOCKET ((SN_SOCKET)(~0))
#define SN_SOCKET_ERROR (-1)
#define SN_AF_INET 2
#define SN_WSAEACCES 10013
#define SN_WSANOTINITIALISED 10093

typedef struct _SN_SOCKADDR {
    unsigned short sa_family;
    char sa_data[14];
} SN_SOCKADDR;

typedef struct _SN_SOCKADDR_IN {
    short sin_family;
    unsigned short sin_port;
    unsigned long sin_addr;
    char sin_zero[8];
} SN_SOCKADDR_IN;

static HMODULE g_self_module = NULL;
static HMODULE g_orig_module = NULL;
static LONG g_init_done = 0;
static CRITICAL_SECTION g_lock;

/* Per-app network policy loaded from starnet_app_policy.ini or env vars */
static DWORD g_policy_bind_ip_net = 0; /* 0 = disabled */
static int   g_policy_lan_only = 0;
static int   g_policy_block_all = 0;
static DWORD g_policy_max_kbps = 0;    /* 0 = unlimited */
static DWORD g_policy_proxy_ip_net = 0;
static unsigned short g_policy_proxy_port_net = 0;

/* Live per-process RX/TX counters & token bucket (XP-safe GetTickCount) */
static volatile LONG g_tx_kb = 0;
static volatile LONG g_rx_kb = 0;
static DWORD g_tb_last_tick = 0;
static LONG  g_tb_bytes = 0;

static void throttle_bytes_if_needed(int bytes, int is_tx) {
    if (bytes <= 0) return;
    if (is_tx) InterlockedExchangeAdd(&g_tx_kb, (bytes + 1023) / 1024);
    else       InterlockedExchangeAdd(&g_rx_kb, (bytes + 1023) / 1024);
    if (g_policy_max_kbps == 0) return;

    DWORD sleep_ms = 0;
    EnterCriticalSection(&g_lock);
    DWORD now = GetTickCount();
    if (g_tb_last_tick == 0) g_tb_last_tick = now;
    DWORD elapsed = now - g_tb_last_tick;
    if (elapsed >= 1000u) {
        g_tb_last_tick = now;
        g_tb_bytes = 0;
    }
    g_tb_bytes += bytes;
    DWORD limit_bps = g_policy_max_kbps * 1024u;
    if ((DWORD)g_tb_bytes > limit_bps) {
        DWORD over = (DWORD)g_tb_bytes - limit_bps;
        sleep_ms = (over * 1000u) / (limit_bps ? limit_bps : 1u);
        if (sleep_ms < 10u) sleep_ms = 10u;
        if (sleep_ms > 500u) sleep_ms = 500u;
    }
    LeaveCriticalSection(&g_lock);
    if (sleep_ms > 0) Sleep(sleep_ms);
}

static unsigned short sn_htons(unsigned short v) {
    return (unsigned short)((v >> 8) | (v << 8));
}

static DWORD parse_ipv4_net(const char* s) {
    if (!s || !*s) return 0;
    unsigned int parts[4] = {0, 0, 0, 0};
    int idx = 0;
    const char* p = s;
    while (*p && idx < 4) {
        if (*p < '0' || *p > '9') return 0;
        unsigned int val = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10u + (unsigned int)(*p - '0');
            if (val > 255u) return 0;
            ++p;
        }
        parts[idx++] = val;
        if (*p == '.') { ++p; }
        else if (*p != '\0' && *p != ':' && *p != '\r' && *p != '\n' && *p != ' ') return 0;
    }
    if (idx != 4) return 0;
    return (DWORD)(parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24));
}

static int is_lan_or_loopback_net(DWORD ip_net) {
    unsigned int a = ip_net & 0xFFu;
    unsigned int b = (ip_net >> 8) & 0xFFu;
    if (a == 127u || a == 10u || a == 0u) return 1;
    if (a == 192u && b == 168u) return 1;
    if (a == 172u && b >= 16u && b <= 31u) return 1;
    if (a == 169u && b == 254u) return 1;
    if (a >= 224u) return 1; /* multicast/broadcast */
    return 0;
}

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

static void apply_proxy_spec(const char* spec) {
    if (!spec || !*spec) return;
    const char* colon = strchr(spec, ':');
    if (!colon) return;
    DWORD ip = parse_ipv4_net(spec);
    int port = atoi(colon + 1);
    if (ip != 0 && port > 0 && port <= 65535) {
        g_policy_proxy_ip_net = ip;
        g_policy_proxy_port_net = sn_htons((unsigned short)port);
    }
}

static void load_app_policy(const wchar_t* self_path) {
    char env_buf[128];
    if (GetEnvironmentVariableA("STARNET_BIND_IP", env_buf, sizeof(env_buf)) > 0) {
        g_policy_bind_ip_net = parse_ipv4_net(env_buf);
    }
    if (GetEnvironmentVariableA("STARNET_LAN_ONLY", env_buf, sizeof(env_buf)) > 0) {
        g_policy_lan_only = (env_buf[0] == '1' || env_buf[0] == 't' || env_buf[0] == 'T');
    }
    if (GetEnvironmentVariableA("STARNET_BLOCK_ALL", env_buf, sizeof(env_buf)) > 0) {
        g_policy_block_all = (env_buf[0] == '1' || env_buf[0] == 't' || env_buf[0] == 'T');
    }
    if (GetEnvironmentVariableA("STARNET_MAX_KBPS", env_buf, sizeof(env_buf)) > 0) {
        int kb = atoi(env_buf);
        if (kb > 0) g_policy_max_kbps = (DWORD)kb;
    }
    if (GetEnvironmentVariableA("STARNET_PROXY_ADDR", env_buf, sizeof(env_buf)) > 0) {
        apply_proxy_spec(env_buf);
    }

    if (!self_path || self_path[0] == L'\0') return;
    wchar_t ini[MAX_PATH];
    wide_copy(ini, MAX_PATH, self_path);
    wchar_t* slash = wcsrchr(ini, L'\\');
    if (!slash) return;
    *(slash + 1) = L'\0';
    wide_cat(ini, MAX_PATH, L"starnet_app_policy.ini");

    HANDLE h = CreateFileW(ini, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;

    char buf[2048];
    DWORD n = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &n, NULL);
    CloseHandle(h);
    if (!ok || n == 0) return;
    buf[n] = '\0';

    char* line = buf;
    while (line && *line) {
        char* next = strchr(line, '\n');
        if (next) *next++ = '\0';
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == ' ')) line[--len] = '\0';
        if (strncmp(line, "bind_ip=", 8) == 0) {
            DWORD ip = parse_ipv4_net(line + 8);
            if (ip != 0) g_policy_bind_ip_net = ip;
        } else if (strncmp(line, "lan_only=", 9) == 0) {
            g_policy_lan_only = (line[9] == '1' || line[9] == 't' || line[9] == 'T');
        } else if (strncmp(line, "block_all=", 10) == 0) {
            g_policy_block_all = (line[10] == '1' || line[10] == 't' || line[10] == 'T');
        } else if (strncmp(line, "max_kbps=", 9) == 0) {
            int kb = atoi(line + 9);
            if (kb > 0) g_policy_max_kbps = (DWORD)kb;
        } else if (strncmp(line, "socks5_proxy=", 13) == 0) {
            apply_proxy_spec(line + 13);
        }
        line = next;
    }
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

static HMODULE get_orig_ws2(void) {
    if (g_init_done) return g_orig_module;
    EnterCriticalSection(&g_lock);
    if (!g_init_done) {
        wchar_t self_path[MAX_PATH];
        self_path[0] = L'\0';
        if (g_self_module) GetModuleFileNameW(g_self_module, self_path, MAX_PATH);
        load_app_policy(self_path);

        wchar_t cand[MAX_PATH];
        DWORD env_len = GetEnvironmentVariableW(L"STARNET_WS2_ORIG", cand, MAX_PATH);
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
                wide_cat(cand, MAX_PATH, L"ws2_32.starnet_orig.dll");
                if (!paths_equal_ci(cand, self_path)) g_orig_module = LoadLibraryW(cand);
            }
        }
        if (!g_orig_module) {
            UINT sys_len = GetSystemDirectoryW(cand, MAX_PATH);
            if (sys_len > 0 && sys_len < MAX_PATH - 16) {
                wide_cat(cand, MAX_PATH, L"\\ws2_32.dll");
                if (!paths_equal_ci(cand, self_path)) g_orig_module = LoadLibraryW(cand);
            }
        }
        g_init_done = 1;
    }
    LeaveCriticalSection(&g_lock);
    return g_orig_module;
}

static FARPROC resolve_orig(const char* proc_name) {
    HMODULE m = get_orig_ws2();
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

SN_EXPORT DWORD WINAPI StarNetWs2ProxyVersion(void) {
    return 0x00010900u; /* 1.9.0 */
}

SN_EXPORT void WINAPI StarNetWs2GetStats(DWORD* out_rx_kb, DWORD* out_tx_kb) {
    if (out_rx_kb) *out_rx_kb = (DWORD)g_rx_kb;
    if (out_tx_kb) *out_tx_kb = (DWORD)g_tx_kb;
}

/* Policy-aware connect(): supports block-all firewall, LAN-only sandboxing, per-app NIC bind, and SOCKS5 redirect */
SN_EXPORT int WINAPI connect(SN_SOCKET s, const SN_SOCKADDR* name, int namelen) {
    typedef int (WINAPI *ConnectFn)(SN_SOCKET, const SN_SOCKADDR*, int);
    typedef int (WINAPI *BindFn)(SN_SOCKET, const SN_SOCKADDR*, int);
    typedef int (WINAPI *SendFn)(SN_SOCKET, const char*, int, int);
    typedef int (WINAPI *RecvFn)(SN_SOCKET, char*, int, int);
    typedef void (WINAPI *SetErrFn)(int);

    FARPROC fp_conn = resolve_orig("connect");
    if (!fp_conn) return SN_SOCKET_ERROR;
    ConnectFn orig_connect = NULL;
    memcpy(&orig_connect, &fp_conn, sizeof(orig_connect));

    if (name && namelen >= (int)sizeof(SN_SOCKADDR_IN) && name->sa_family == SN_AF_INET) {
        const SN_SOCKADDR_IN* dst = (const SN_SOCKADDR_IN*)name;

        /* 0. Per-app firewall kill-switch (block_all=1) */
        if (g_policy_block_all && (dst->sin_addr & 0xFFu) != 127u) {
            FARPROC fp_err = resolve_orig("WSASetLastError");
            if (fp_err) { SetErrFn set_err = NULL; memcpy(&set_err, &fp_err, sizeof(set_err)); set_err(SN_WSAEACCES); }
            return SN_SOCKET_ERROR;
        }

        /* 1. LAN-only policy guard */
        if (g_policy_lan_only && !is_lan_or_loopback_net(dst->sin_addr)) {
            FARPROC fp_err = resolve_orig("WSASetLastError");
            if (fp_err) { SetErrFn set_err = NULL; memcpy(&set_err, &fp_err, sizeof(set_err)); set_err(SN_WSAEACCES); }
            return SN_SOCKET_ERROR;
        }

        /* 2. Per-app source NIC binding */
        if (g_policy_bind_ip_net != 0 && (dst->sin_addr & 0xFFu) != 127u) {
            FARPROC fp_bind = resolve_orig("bind");
            if (fp_bind) {
                BindFn orig_bind = NULL;
                memcpy(&orig_bind, &fp_bind, sizeof(orig_bind));
                SN_SOCKADDR_IN loc;
                memset(&loc, 0, sizeof(loc));
                loc.sin_family = SN_AF_INET;
                loc.sin_addr = g_policy_bind_ip_net;
                orig_bind(s, (const SN_SOCKADDR*)&loc, (int)sizeof(loc));
            }
        }

        /* 3. Transparent SOCKS5 gateway redirect for non-loopback targets */
        if (g_policy_proxy_ip_net != 0 && (dst->sin_addr & 0xFFu) != 127u) {
            SN_SOCKADDR_IN paddr;
            memset(&paddr, 0, sizeof(paddr));
            paddr.sin_family = SN_AF_INET;
            paddr.sin_addr = g_policy_proxy_ip_net;
            paddr.sin_port = g_policy_proxy_port_net;
            if (orig_connect(s, (const SN_SOCKADDR*)&paddr, (int)sizeof(paddr)) == 0) {
                FARPROC fp_s = resolve_orig("send");
                FARPROC fp_r = resolve_orig("recv");
                if (fp_s && fp_r) {
                    SendFn orig_send = NULL; RecvFn orig_recv = NULL;
                    memcpy(&orig_send, &fp_s, sizeof(orig_send));
                    memcpy(&orig_recv, &fp_r, sizeof(orig_recv));
                    unsigned char greet[3] = {0x05, 0x01, 0x00};
                    unsigned char gresp[2] = {0, 0};
                    if (orig_send(s, (const char*)greet, 3, 0) == 3 &&
                        orig_recv(s, (char*)gresp, 2, 0) == 2 && gresp[0] == 0x05 && gresp[1] == 0x00) {
                        unsigned char req[10];
                        req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x01;
                        memcpy(req + 4, &dst->sin_addr, 4);
                        memcpy(req + 8, &dst->sin_port, 2);
                        unsigned char rep[10];
                        if (orig_send(s, (const char*)req, 10, 0) == 10 &&
                            orig_recv(s, (char*)rep, 10, 0) >= 2 && rep[1] == 0x00) {
                            return 0;
                        }
                    }
                }
            }
            return SN_SOCKET_ERROR;
        }
    }

    return orig_connect(s, name, namelen);
}

/* Rate-limited & telemetry-tracked send() / recv() */
SN_EXPORT int WINAPI send(SN_SOCKET s, const char* buf, int len, int flags) {
    typedef int (WINAPI *FnType)(SN_SOCKET, const char*, int, int);
    FARPROC fp = resolve_orig("send");
    if (!fp) return SN_SOCKET_ERROR;
    FnType fn = NULL;
    memcpy(&fn, &fp, sizeof(fn));
    int r = fn(s, buf, len, flags);
    if (r > 0) throttle_bytes_if_needed(r, 1);
    return r;
}

SN_EXPORT int WINAPI recv(SN_SOCKET s, char* buf, int len, int flags) {
    typedef int (WINAPI *FnType)(SN_SOCKET, char*, int, int);
    FARPROC fp = resolve_orig("recv");
    if (!fp) return SN_SOCKET_ERROR;
    FnType fn = NULL;
    memcpy(&fn, &fp, sizeof(fn));
    int r = fn(s, buf, len, flags);
    if (r > 0) throttle_bytes_if_needed(r, 0);
    return r;
}

/* Standard Winsock2 API transparent forwarders */
FORWARD_RET(int, SN_WSANOTINITIALISED, WSAStartup, (WORD a, PVOID b), (a, b))
FORWARD_RET(int, SN_SOCKET_ERROR, WSACleanup, (void), ())
FORWARD_RET(int, SN_WSANOTINITIALISED, WSAGetLastError, (void), ())
FORWARD_RET(SN_SOCKET, SN_INVALID_SOCKET, socket, (int a, int b, int c), (a, b, c))
FORWARD_RET(SN_SOCKET, SN_INVALID_SOCKET, WSASocketA, (int a, int b, int c, PVOID d, DWORD e, DWORD f), (a, b, c, d, e, f))
FORWARD_RET(SN_SOCKET, SN_INVALID_SOCKET, WSASocketW, (int a, int b, int c, PVOID d, DWORD e, DWORD f), (a, b, c, d, e, f))
FORWARD_RET(int, SN_SOCKET_ERROR, closesocket, (SN_SOCKET a), (a))
FORWARD_RET(int, SN_SOCKET_ERROR, bind, (SN_SOCKET a, const SN_SOCKADDR* b, int c), (a, b, c))
FORWARD_RET(int, SN_SOCKET_ERROR, listen, (SN_SOCKET a, int b), (a, b))
FORWARD_RET(SN_SOCKET, SN_INVALID_SOCKET, accept, (SN_SOCKET a, SN_SOCKADDR* b, int* c), (a, b, c))
FORWARD_RET(SN_SOCKET, SN_INVALID_SOCKET, WSAAccept, (SN_SOCKET a, SN_SOCKADDR* b, int* c, PVOID d, DWORD_PTR e), (a, b, c, d, e))
FORWARD_RET(int, SN_SOCKET_ERROR, WSAConnect, (SN_SOCKET a, const SN_SOCKADDR* b, int c, PVOID d, PVOID e, PVOID f, PVOID g), (a, b, c, d, e, f, g))
FORWARD_RET(int, SN_SOCKET_ERROR, sendto, (SN_SOCKET a, const char* b, int c, int d, const SN_SOCKADDR* e, int f), (a, b, c, d, e, f))
FORWARD_RET(int, SN_SOCKET_ERROR, WSASend, (SN_SOCKET a, PVOID b, DWORD c, LPDWORD d, DWORD e, LPOVERLAPPED f, PVOID g), (a, b, c, d, e, f, g))
FORWARD_RET(int, SN_SOCKET_ERROR, WSASendTo, (SN_SOCKET a, PVOID b, DWORD c, LPDWORD d, DWORD e, const SN_SOCKADDR* f, int g, LPOVERLAPPED h, PVOID i), (a, b, c, d, e, f, g, h, i))
FORWARD_RET(int, SN_SOCKET_ERROR, recvfrom, (SN_SOCKET a, char* b, int c, int d, SN_SOCKADDR* e, int* f), (a, b, c, d, e, f))
FORWARD_RET(int, SN_SOCKET_ERROR, WSARecv, (SN_SOCKET a, PVOID b, DWORD c, LPDWORD d, LPDWORD e, LPOVERLAPPED f, PVOID g), (a, b, c, d, e, f, g))
FORWARD_RET(int, SN_SOCKET_ERROR, WSARecvFrom, (SN_SOCKET a, PVOID b, DWORD c, LPDWORD d, LPDWORD e, SN_SOCKADDR* f, int* g, LPOVERLAPPED h, PVOID i), (a, b, c, d, e, f, g, h, i))
FORWARD_RET(int, SN_SOCKET_ERROR, select, (int a, PVOID b, PVOID c, PVOID d, const void* e), (a, b, c, d, e))
FORWARD_RET(int, SN_SOCKET_ERROR, ioctlsocket, (SN_SOCKET a, long b, unsigned long* c), (a, b, c))
FORWARD_RET(int, SN_SOCKET_ERROR, setsockopt, (SN_SOCKET a, int b, int c, const char* d, int e), (a, b, c, d, e))
FORWARD_RET(int, SN_SOCKET_ERROR, getsockopt, (SN_SOCKET a, int b, int c, char* d, int* e), (a, b, c, d, e))
FORWARD_RET(int, SN_SOCKET_ERROR, getsockname, (SN_SOCKET a, SN_SOCKADDR* b, int* c), (a, b, c))
FORWARD_RET(int, SN_SOCKET_ERROR, getpeername, (SN_SOCKET a, SN_SOCKADDR* b, int* c), (a, b, c))
FORWARD_RET(int, SN_SOCKET_ERROR, shutdown, (SN_SOCKET a, int b), (a, b))
FORWARD_RET(int, SN_SOCKET_ERROR, getaddrinfo, (PCSTR a, PCSTR b, const void* c, PVOID* d), (a, b, c, d))
FORWARD_RET(int, SN_SOCKET_ERROR, GetAddrInfoW, (PCWSTR a, PCWSTR b, const void* c, PVOID* d), (a, b, c, d))
FORWARD_RET(int, SN_SOCKET_ERROR, getnameinfo, (const SN_SOCKADDR* a, int b, char* c, DWORD d, char* e, DWORD f, int g), (a, b, c, d, e, f, g))
FORWARD_RET(int, SN_SOCKET_ERROR, GetNameInfoW, (const SN_SOCKADDR* a, int b, PWCHAR c, DWORD d, PWCHAR e, DWORD f, int g), (a, b, c, d, e, f, g))
FORWARD_RET(PVOID, NULL, gethostbyname, (const char* a), (a))
FORWARD_RET(PVOID, NULL, gethostbyaddr, (const char* a, int b, int c), (a, b, c))
FORWARD_RET(int, SN_SOCKET_ERROR, gethostname, (char* a, int b), (a, b))
FORWARD_RET(unsigned short, 0, htons, (unsigned short a), (a))
FORWARD_RET(unsigned long, 0, htonl, (unsigned long a), (a))
FORWARD_RET(unsigned short, 0, ntohs, (unsigned short a), (a))
FORWARD_RET(unsigned long, 0, ntohl, (unsigned long a), (a))
FORWARD_RET(unsigned long, 0xFFFFFFFFul, inet_addr, (const char* a), (a))
FORWARD_RET(char*, NULL, inet_ntoa, (DWORD a), (a))
FORWARD_RET(int, SN_SOCKET_ERROR, WSAEventSelect, (SN_SOCKET a, HANDLE b, long c), (a, b, c))
FORWARD_RET(HANDLE, NULL, WSACreateEvent, (void), ())
FORWARD_RET(BOOL, FALSE, WSACloseEvent, (HANDLE a), (a))
FORWARD_RET(DWORD, 0xFFFFFFFFu, WSAWaitForMultipleEvents, (DWORD a, const HANDLE* b, BOOL c, DWORD d, BOOL e), (a, b, c, d, e))
FORWARD_RET(int, SN_SOCKET_ERROR, WSAEnumNetworkEvents, (SN_SOCKET a, HANDLE b, PVOID c), (a, b, c))
FORWARD_RET(int, SN_SOCKET_ERROR, WSAIoctl, (SN_SOCKET a, DWORD b, LPVOID c, DWORD d, LPVOID e, DWORD f, LPDWORD g, LPOVERLAPPED h, PVOID i), (a, b, c, d, e, f, g, h, i))
FORWARD_RET(int, SN_SOCKET_ERROR, WSAPoll, (PVOID a, ULONG b, int c), (a, b, c))
FORWARD_RET(int, 0, __WSAFDIsSet, (SN_SOCKET a, PVOID b), (a, b))

SN_EXPORT VOID WINAPI WSASetLastError(int a) {
    typedef VOID (WINAPI *FnType)(int);
    FARPROC fp = resolve_orig("WSASetLastError");
    if (fp) { FnType fn = NULL; memcpy(&fn, &fp, sizeof(fn)); fn(a); }
}

SN_EXPORT VOID WINAPI freeaddrinfo(PVOID a) {
    typedef VOID (WINAPI *FnType)(PVOID);
    FARPROC fp = resolve_orig("freeaddrinfo");
    if (fp) { FnType fn = NULL; memcpy(&fn, &fp, sizeof(fn)); fn(a); }
}

SN_EXPORT VOID WINAPI FreeAddrInfoW(PVOID a) {
    typedef VOID (WINAPI *FnType)(PVOID);
    FARPROC fp = resolve_orig("FreeAddrInfoW");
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
