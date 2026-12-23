#ifndef STARNET_TYPES_H
#define STARNET_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STARNET_VERSION_STR "1.0.0"
#define STARNET_DEFAULT_DOMAIN "starnet"
#define STARNET_DISCOVERY_PORT 47890
#define STARNET_FILESHARE_PORT 47891
#define STARNET_PERIPHERAL_PORT 47892
#define STARNET_MDNS_PORT 5353
#define STARNET_DHCP_SERVER_PORT 67
#define STARNET_DHCP_CLIENT_PORT 68
#define STARNET_DNS_PORT 53
#define STARNET_RAW_PRINT_PORT 9100

typedef enum starnet_status_t {
    STARNET_OK = 0,
    STARNET_ERR_INVALID_ARG = -1,
    STARNET_ERR_NO_MEMORY = -2,
    STARNET_ERR_IO = -3,
    STARNET_ERR_SOCKET = -4,
    STARNET_ERR_ACCESS_DENIED = -5,
    STARNET_ERR_NOT_FOUND = -6,
    STARNET_ERR_ALREADY_EXISTS = -7,
    STARNET_ERR_TIMEOUT = -8,
    STARNET_ERR_UNSUPPORTED = -9,
    STARNET_ERR_INTERNAL = -10
} starnet_status_t;

typedef enum starnet_iface_role_t {
    STARNET_ROLE_UNASSIGNED = 0,
    STARNET_ROLE_WAN_UPSTREAM = 1,
    STARNET_ROLE_LAN_SHARED = 2,
    STARNET_ROLE_BRIDGE_MEMBER = 3,
    STARNET_ROLE_LOOPBACK = 4
} starnet_iface_role_t;

typedef enum starnet_adapter_kind_t {
    STARNET_ADAPTER_UNKNOWN = 0,
    STARNET_ADAPTER_ETHERNET = 1,
    STARNET_ADAPTER_WIFI = 2,
    STARNET_ADAPTER_USB_RNDIS = 3,
    STARNET_ADAPTER_VIRTUAL = 4,
    STARNET_ADAPTER_LOOPBACK = 5
} starnet_adapter_kind_t;

typedef enum starnet_peripheral_kind_t {
    STARNET_DEV_UNKNOWN = 0,
    STARNET_DEV_PRINTER = 1,
    STARNET_DEV_SERIAL = 2,
    STARNET_DEV_USB = 3,
    STARNET_DEV_STORAGE = 4
} starnet_peripheral_kind_t;

typedef enum starnet_cap_flags_t {
    STARNET_CAP_NONE        = 0,
    STARNET_CAP_ICS_GATEWAY = (1u << 0),
    STARNET_CAP_DNS_SERVER  = (1u << 1),
    STARNET_CAP_DHCP_SERVER = (1u << 2),
    STARNET_CAP_FILE_SHARE  = (1u << 3),
    STARNET_CAP_PRINTER     = (1u << 4),
    STARNET_CAP_SERIAL      = (1u << 5),
    STARNET_CAP_USB_EXPORT  = (1u << 6)
} starnet_cap_flags_t;

/* Host-order IPv4 address helpers */
static inline uint32_t starnet_ipv4_make(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

static inline uint32_t starnet_prefix_to_mask(uint8_t prefix_len) {
    if (prefix_len == 0) return 0u;
    if (prefix_len >= 32) return 0xFFFFFFFFu;
    return 0xFFFFFFFFu << (32u - prefix_len);
}

static inline uint8_t starnet_mask_to_prefix(uint32_t mask) {
    uint8_t bits = 0;
    while (mask & 0x80000000u) {
        bits++;
        mask <<= 1;
    }
    return bits;
}

typedef struct starnet_mac_t {
    uint8_t bytes[6];
} starnet_mac_t;

#ifdef __cplusplus
}
#endif

#endif /* STARNET_TYPES_H */
