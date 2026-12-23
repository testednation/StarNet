#include "starnet/netstack_shim.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <unistd.h>
#endif

#define STARNET_SHIM_MAX_HOSTS 256

typedef struct starnet_host_entry {
    char name[128];
    uint32_t ipv4_host;
    bool used;
} starnet_host_entry;

static starnet_host_entry g_hosts[STARNET_SHIM_MAX_HOSTS];
static uint16_t g_dns_port = STARNET_DNS_PORT;
static bool g_initialized = false;

#ifdef _WIN32
static CRITICAL_SECTION g_lock;
static bool g_lock_init = false;
static void shim_lock(void) {
    if (!g_lock_init) {
        InitializeCriticalSection(&g_lock);
        g_lock_init = true;
    }
    EnterCriticalSection(&g_lock);
}
static void shim_unlock(void) { LeaveCriticalSection(&g_lock); }
#else
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static void shim_lock(void) { pthread_mutex_lock(&g_lock); }
static void shim_unlock(void) { pthread_mutex_unlock(&g_lock); }
#endif

static void normalize_lower(const char* in, char* out, size_t out_sz) {
    size_t i = 0;
    if (!in || out_sz == 0) {
        if (out_sz > 0) out[0] = '\0';
        return;
    }
    while (in[i] != '\0' && i + 1 < out_sz) {
        out[i] = (char)tolower((unsigned char)in[i]);
        i++;
    }
    while (i > 0 && out[i - 1] == '.') {
        i--;
    }
    out[i] = '\0';
}

static bool query_local_starnet_dns(const char* hostname, uint16_t port, uint32_t* out_ip) {
    if (!hostname || !out_ip || port == 0) return false;

    uint8_t q[512];
    memset(q, 0, sizeof(q));
    q[0] = 0x53; /* 'S' */
    q[1] = 0x4E; /* 'N' */
    q[2] = 0x01; /* RD=1 */
    q[5] = 0x01; /* QDCOUNT=1 */

    size_t pos = 12;
    const char* p = hostname;
    while (*p != '\0') {
        const char* dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || pos + 1 + len + 5 >= sizeof(q)) return false;
        q[pos++] = (uint8_t)len;
        memcpy(q + pos, p, len);
        pos += len;
        if (!dot) break;
        p = dot + 1;
    }
    q[pos++] = 0x00;
    q[pos++] = 0x00; q[pos++] = 0x01; /* TYPE A */
    q[pos++] = 0x00; q[pos++] = 0x01; /* CLASS IN */

#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return false;
    DWORD tv = 350;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
#else
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return false;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 350000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (sendto(s, (const char*)q, (int)pos, 0, (struct sockaddr*)&dst, sizeof(dst)) <= 0) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        return false;
    }

    uint8_t r[512];
    struct sockaddr_in from;
#ifdef _WIN32
    int fromlen = sizeof(from);
    int n = recvfrom(s, (char*)r, sizeof(r), 0, (struct sockaddr*)&from, &fromlen);
    closesocket(s);
#else
    socklen_t fromlen = sizeof(from);
    ssize_t n = recvfrom(s, r, sizeof(r), 0, (struct sockaddr*)&from, &fromlen);
    close(s);
#endif
    if (n < (int)(pos + 16)) return false;
    if (r[0] != 0x53 || r[1] != 0x4E) return false;
    uint16_t ancount = (uint16_t)(((uint16_t)r[6] << 8) | r[7]);
    if (ancount == 0) return false;

    /* Answer starts right after echoed question at offset pos */
    size_t a = pos;
    if ((r[a] & 0xC0u) == 0xC0u) {
        a += 2;
    } else {
        while (a < (size_t)n && r[a] != 0) a += (size_t)r[a] + 1;
        a++;
    }
    if (a + 14 > (size_t)n) return false;
    uint16_t atype = (uint16_t)(((uint16_t)r[a] << 8) | r[a + 1]);
    uint16_t rdlen = (uint16_t)(((uint16_t)r[a + 8] << 8) | r[a + 9]);
    if (atype != 1 || rdlen != 4) return false;

    *out_ip = ((uint32_t)r[a + 10] << 24) |
              ((uint32_t)r[a + 11] << 16) |
              ((uint32_t)r[a + 12] << 8) |
              (uint32_t)r[a + 13];
    return true;
}

STARNET_API int starnet_shim_init(uint16_t local_dns_port) {
    shim_lock();
    if (!g_initialized) {
#ifdef _WIN32
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            shim_unlock();
            return STARNET_ERR_SOCKET;
        }
#endif
        memset(g_hosts, 0, sizeof(g_hosts));
        g_initialized = true;
    }
    g_dns_port = (local_dns_port != 0) ? local_dns_port : STARNET_DNS_PORT;
    shim_unlock();
    return STARNET_OK;
}

STARNET_API void starnet_shim_shutdown(void) {
    shim_lock();
    if (g_initialized) {
        memset(g_hosts, 0, sizeof(g_hosts));
        g_initialized = false;
#ifdef _WIN32
        WSACleanup();
#endif
    }
    shim_unlock();
}

STARNET_API int starnet_shim_register_host(const char* hostname, uint32_t ipv4_host_order) {
    if (!hostname || hostname[0] == '\0') return STARNET_ERR_INVALID_ARG;
    char norm[128];
    normalize_lower(hostname, norm, sizeof(norm));

    shim_lock();
    int free_idx = -1;
    for (int i = 0; i < STARNET_SHIM_MAX_HOSTS; ++i) {
        if (g_hosts[i].used && strcmp(g_hosts[i].name, norm) == 0) {
            g_hosts[i].ipv4_host = ipv4_host_order;
            shim_unlock();
            return STARNET_OK;
        }
        if (!g_hosts[i].used && free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx < 0) {
        shim_unlock();
        return STARNET_ERR_NO_MEMORY;
    }
    g_hosts[free_idx].used = true;
    snprintf(g_hosts[free_idx].name, sizeof(g_hosts[free_idx].name), "%s", norm);
    g_hosts[free_idx].ipv4_host = ipv4_host_order;
    shim_unlock();
    return STARNET_OK;
}

STARNET_API void starnet_shim_clear_hosts(void) {
    shim_lock();
    memset(g_hosts, 0, sizeof(g_hosts));
    shim_unlock();
}

STARNET_API int starnet_shim_resolve_ipv4(const char* hostname, uint32_t* out_ipv4_host_order) {
    if (!hostname || !out_ipv4_host_order) return STARNET_ERR_INVALID_ARG;

    /* Direct IPv4 literal check (XP-safe, no inet_pton) */
    uint32_t lit_ip = 0;
    if (starnet_ipv4_parse_c(hostname, &lit_ip)) {
        *out_ipv4_host_order = lit_ip;
        return STARNET_OK;
    }

    char norm[128];
    normalize_lower(hostname, norm, sizeof(norm));

    /* 1. Check in-process StarNet table */
    uint16_t dns_port = STARNET_DNS_PORT;
    shim_lock();
    dns_port = g_dns_port;
    for (int i = 0; i < STARNET_SHIM_MAX_HOSTS; ++i) {
        if (g_hosts[i].used && strcmp(g_hosts[i].name, norm) == 0) {
            *out_ipv4_host_order = g_hosts[i].ipv4_host;
            shim_unlock();
            return STARNET_OK;
        }
    }
    shim_unlock();

    /* 2. Query local StarNet DNS daemon */
    uint32_t dns_ip = 0;
    if (query_local_starnet_dns(norm, dns_port, &dns_ip)) {
        *out_ipv4_host_order = dns_ip;
        return STARNET_OK;
    }

    /* 3. Fallback to OS resolver */
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    struct addrinfo* res = NULL;
    if (getaddrinfo(hostname, NULL, &hints, &res) == 0 && res != NULL) {
        struct sockaddr_in* sin = (struct sockaddr_in*)res->ai_addr;
        *out_ipv4_host_order = ntohl(sin->sin_addr.s_addr);
        freeaddrinfo(res);
        return STARNET_OK;
    }

    return STARNET_ERR_NOT_FOUND;
}

STARNET_API int starnet_getaddrinfo(const char* node, const char* service,
                                    const struct addrinfo* hints,
                                    struct addrinfo** res) {
    if (!res) return EAI_FAIL;
    *res = NULL;

    if (node && node[0] != '\0') {
        uint32_t ip_host = 0;
        if (starnet_shim_resolve_ipv4(node, &ip_host) == STARNET_OK) {
            char ip_buf[16];
            starnet_ipv4_format_c(ip_host, ip_buf);
            return getaddrinfo(ip_buf, service, hints, res);
        }
    }
    return getaddrinfo(node, service, hints, res);
}

STARNET_API void starnet_freeaddrinfo(struct addrinfo* res) {
    if (res) {
        freeaddrinfo(res);
    }
}

STARNET_API int starnet_getnameinfo(const struct sockaddr* sa, int salen,
                                    char* host, size_t hostlen,
                                    char* serv, size_t servlen, int flags) {
    if (!sa) return EAI_FAIL;
    if (sa->sa_family == AF_INET && host && hostlen > 0 && !(flags & NI_NUMERICHOST)) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)sa;
        uint32_t ip_host = ntohl(sin->sin_addr.s_addr);
        shim_lock();
        for (int i = 0; i < STARNET_SHIM_MAX_HOSTS; ++i) {
            if (g_hosts[i].used && g_hosts[i].ipv4_host == ip_host) {
                snprintf(host, hostlen, "%s", g_hosts[i].name);
                shim_unlock();
                if (serv && servlen > 0) {
                    snprintf(serv, servlen, "%u", (unsigned)ntohs(sin->sin_port));
                }
                return 0;
            }
        }
        shim_unlock();
    }
#ifdef _WIN32
    return getnameinfo(sa, salen, host, (DWORD)hostlen, serv, (DWORD)servlen, flags);
#else
    return getnameinfo(sa, (socklen_t)salen, host, (socklen_t)hostlen, serv, (socklen_t)servlen, flags);
#endif
}

#ifdef _WIN32
STARNET_API SOCKET starnet_connect_host(const char* hostname, uint16_t port) {
#else
STARNET_API int starnet_connect_host(const char* hostname, uint16_t port) {
#endif
    uint32_t ip_host = 0;
    if (starnet_shim_resolve_ipv4(hostname, &ip_host) != STARNET_OK) {
#ifdef _WIN32
        return INVALID_SOCKET;
#else
        return -1;
#endif
    }
#ifdef _WIN32
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
#else
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) return -1;
#endif
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = htonl(ip_host);
    if (connect(s, (struct sockaddr*)&dst, sizeof(dst)) != 0) {
#ifdef _WIN32
        closesocket(s);
        return INVALID_SOCKET;
#else
        close(s);
        return -1;
#endif
    }
    return s;
}
