#ifndef STARNET_NETSTACK_SHIM_H
#define STARNET_NETSTACK_SHIM_H

#include "starnet/types.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef STARNET_SHIM_EXPORTS
#define STARNET_API __declspec(dllexport)
#else
#define STARNET_API __declspec(dllimport)
#endif
#else
#include <netdb.h>
#include <sys/socket.h>
#define STARNET_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * StarNet C Drop-In Networking Shim API (starnet_ws2_shim.dll / libstarnet_ws2_shim.so)
 *
 * Provides transparent drop-in wrappers around Winsock2 / POSIX name resolution and
 * socket connection so existing C/C++ Windows apps automatically resolve *.starnet
 * and *.local peers through the local StarNet stack before falling back to OS DNS.
 */

STARNET_API int starnet_shim_init(uint16_t local_dns_port);
STARNET_API void starnet_shim_shutdown(void);

/* Register an in-process override mapping (e.g., synced from discovery or tests) */
STARNET_API int starnet_shim_register_host(const char* hostname, uint32_t ipv4_host_order);
STARNET_API void starnet_shim_clear_hosts(void);

/* Resolve a hostname via in-process cache -> local StarNet DNS -> OS getaddrinfo */
STARNET_API int starnet_shim_resolve_ipv4(const char* hostname, uint32_t* out_ipv4_host_order);

/* Drop-in getaddrinfo / getnameinfo / connect replacements honoring StarNet peer resolution first */
STARNET_API int starnet_getaddrinfo(const char* node, const char* service,
                                    const struct addrinfo* hints,
                                    struct addrinfo** res);

STARNET_API void starnet_freeaddrinfo(struct addrinfo* res);

STARNET_API int starnet_getnameinfo(const struct sockaddr* sa, int salen,
                                    char* host, size_t hostlen,
                                    char* serv, size_t servlen, int flags);

/* Resolve host via StarNet stack and return a connected TCP socket (or -1 / INVALID_SOCKET) */
#ifdef _WIN32
STARNET_API SOCKET starnet_connect_host(const char* hostname, uint16_t port);
#else
STARNET_API int starnet_connect_host(const char* hostname, uint16_t port);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STARNET_NETSTACK_SHIM_H */
