#ifndef KIRA_ROUTE_H
#define KIRA_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_ROUTE_OK            0
#define KIRA_ROUTE_ERR_INVALID  -1
#define KIRA_ROUTE_ERR_IO       -2
#define KIRA_ROUTE_ERR_SYNTAX   -3
#define KIRA_ROUTE_ERR_OVERFLOW -4
#define KIRA_ROUTE_ERR_NOT_FOUND -5

/* Fixed capacity limits (100% static/stack-friendly, zero heap required) */
#define KIRA_ROUTE_IFACE_MAX    32
#define KIRA_ROUTE_MAX_ENTRIES  256
#define KIRA_ROUTE_ERRMSG_MAX   160

/* Default Linux kernel procfs routing table path */
#define KIRA_ROUTE_DEFAULT_PATH "/proc/net/route"

/* Linux IPv4 route flags (matches kernel RTF_* bit values, self-contained) */
#define KIRA_ROUTE_FLAG_UP        0x0001U
#define KIRA_ROUTE_FLAG_GATEWAY   0x0002U
#define KIRA_ROUTE_FLAG_HOST      0x0004U
#define KIRA_ROUTE_FLAG_REINSTATE 0x0008U
#define KIRA_ROUTE_FLAG_DYNAMIC   0x0010U
#define KIRA_ROUTE_FLAG_MODIFIED  0x0020U
#define KIRA_ROUTE_FLAG_MTU       0x0040U
#define KIRA_ROUTE_FLAG_WINDOW    0x0080U
#define KIRA_ROUTE_FLAG_IRTT      0x0100U
#define KIRA_ROUTE_FLAG_REJECT    0x0200U

/*
 * Canonical IPv4 representation used across this module:
 * Host-order uint32_t where a.b.c.d == ((a << 24) | (b << 16) | (c << 8) | d).
 * Example: 192.168.1.0 -> 0xC0A80100U.
 */

typedef struct {
    char     iface[KIRA_ROUTE_IFACE_MAX];
    uint32_t destination; /* Canonical IPv4 network address */
    uint32_t gateway;     /* Canonical IPv4 gateway address (0 if direct) */
    uint32_t mask;        /* Canonical IPv4 contiguous subnet mask */
    uint32_t flags;       /* KIRA_ROUTE_FLAG_* bitmask */
    uint32_t refcnt;
    uint32_t use;
    uint32_t metric;      /* Lower metric = higher priority */
    uint32_t mtu;
    uint32_t window;
    uint32_t irtt;
    uint8_t  prefix_len;  /* CIDR prefix length 0..32 derived from mask */
    bool     is_up;       /* (flags & KIRA_ROUTE_FLAG_UP) != 0 */
    bool     is_default;  /* destination == 0 && mask == 0 */
    bool     has_gateway; /* (flags & KIRA_ROUTE_FLAG_GATEWAY) != 0 && gateway != 0 */
} kira_route_entry_t;

typedef struct {
    kira_route_entry_t entries[KIRA_ROUTE_MAX_ENTRIES];
    size_t             count;
    char               error_msg[KIRA_ROUTE_ERRMSG_MAX];
} kira_route_table_t;

typedef struct {
    kira_route_entry_t route;       /* Winning routing table entry */
    size_t             entry_index; /* Index within kira_route_table_t.entries */
    uint32_t           target_ipv4; /* Queried target IPv4 address */
    uint32_t           next_hop;    /* Gateway IP if routed, else target_ipv4 */
    bool               is_direct;   /* True if on-link / no gateway */
} kira_route_match_t;

/* Table lifecycle & loading */
void kira_route_table_init(kira_route_table_t *table);

/*
 * Load and parse a Linux /proc/net/route-formatted file.
 * If path is NULL, defaults to KIRA_ROUTE_DEFAULT_PATH ("/proc/net/route").
 */
int kira_route_load_file(const char *path, kira_route_table_t *table);

/* Parse an in-memory /proc/net/route buffer (does not require null-termination). */
int kira_route_parse_buffer(const char *text, size_t len, kira_route_table_t *table);

/* Append a validated route entry programmatically (recomputes derived fields). */
int kira_route_add_entry(kira_route_table_t *table, const kira_route_entry_t *entry);

/* Little-endian hex & CIDR helpers */
uint32_t kira_route_le_u32_to_ipv4(uint32_t le_val);
uint32_t kira_route_ipv4_to_le_u32(uint32_t ipv4);
int      kira_route_decode_le_hex(const char *hex_str, uint32_t *out_ipv4);
int      kira_route_mask_to_prefix_len(uint32_t mask, uint8_t *out_prefix_len);
uint32_t kira_route_prefix_len_to_mask(uint8_t prefix_len);

/* IPv4 & flag formatting/parsing */
int kira_route_parse_ipv4(const char *str, uint32_t *out_ipv4);
int kira_route_format_ipv4(uint32_t ipv4, char *buf, size_t buf_size);
int kira_route_format_flags(uint32_t flags, char *buf, size_t buf_size);

/* Default route / gateway discovery */
int kira_route_find_default_gateway(const kira_route_table_t *table,
                                    kira_route_entry_t *out_entry);
int kira_route_find_default_route(const kira_route_table_t *table,
                                  kira_route_entry_t *out_entry);

/* Longest-prefix-match lookup (active UP routes; tie-breaks by lowest metric) */
int kira_route_match(const kira_route_table_t *table,
                     uint32_t target_ipv4,
                     kira_route_match_t *out_match);
int kira_route_match_str(const kira_route_table_t *table,
                         const char *target_ip_str,
                         kira_route_match_t *out_match);

/* Human-readable error description */
const char *kira_route_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ROUTE_H */
