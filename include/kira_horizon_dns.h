#ifndef KIRA_HORIZON_DNS_H
#define KIRA_HORIZON_DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — N45 Kira-HorizonDNS (Team 3 RFC-W27-T3)
 * Pure C11 split-horizon DNS policy, anti-rebinding guard, bailiwick
 * validator, and zero-heap epoch-tagged resolution cache.
 */

#define KIRA_HORIZON_MAGIC       0x4B48444EU /* "KHDN" */
#define KIRA_HORIZON_VERSION     1U
#define KIRA_HORIZON_MAX_ROUTES  16U
#define KIRA_HORIZON_CACHE_SLOTS 256U
#define KIRA_HORIZON_MAX_TTL_SEC 300U

typedef struct {
    char suffix[48];
    uint32_t upstream_ipv4;
    uint16_t port;
    uint16_t flags;
} kira_horizon_route_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t horizon_epoch;
    uint32_t route_count;
    uint32_t flags;
    uint32_t default_upstream_ipv4;
    uint32_t reserved[9];
} kira_horizon_hdr_t;

_Static_assert(sizeof(kira_horizon_hdr_t) == 64U, "kira_horizon_hdr_t must be 64B");

typedef struct {
    kira_horizon_hdr_t hdr;
    kira_horizon_route_t routes[KIRA_HORIZON_MAX_ROUTES];
} kira_horizon_table_t;

typedef struct {
    char qname[128];
    uint32_t ipv4_be;
    uint64_t expires_ns;
    uint64_t epoch;
    uint8_t valid;
    uint8_t pad[7];
} kira_horizon_cache_slot_t;

typedef struct {
    kira_horizon_cache_slot_t slots[KIRA_HORIZON_CACHE_SLOTS];
    uint32_t count;
} kira_horizon_cache_t;

typedef struct {
    uint32_t dst_ipv4_be;
    uint16_t dst_port;
    uint64_t lease_expires_ns;
    uint64_t horizon_epoch;
    bool allow_raw_ip;
} kira_egress_lease_t;

/*
 * Returns true if ipv4_host_order belongs to a non-public / DNS-rebinding
 * sensitive range: RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16),
 * loopback (127.0.0.0/8), link-local (169.254.0.0/16), CGNAT (100.64.0.0/10),
 * or unspecified/this-network (0.0.0.0/8).
 */
bool kira_horizon_is_rebinding_ip(uint32_t ipv4_host_order);

/*
 * Safe IPv4 CIDR match in host byte order. Handles prefix_len == 0 and
 * prefix_len <= 32 without undefined-behavior shifts; returns false if
 * prefix_len > 32.
 */
bool kira_horizon_cidr_match(uint32_t ipv4_host_order,
                             uint32_t net_host_order,
                             uint8_t prefix_len);

/*
 * Returns 0 if qname equals or is a strict subdomain of zone_suffix
 * (ASCII case-insensitive), else -EACCES.
 */
int kira_horizon_validate_bailiwick(const char *qname, const char *zone_suffix);

/*
 * Validates qname, enforces DNS rebinding protection against answer_ipv4_host
 * (unless allow_private_suffix is true and qname matches an explicit route
 * suffix in tbl), clamps TTL to <= 300s, caches in the 256-slot zero-heap
 * cache tagged with tbl->hdr.horizon_epoch, and populates out_lease.
 */
int kira_horizon_resolve(const kira_horizon_table_t *tbl,
                         kira_horizon_cache_t *cache,
                         const char *qname,
                         uint32_t answer_ipv4_host,
                         uint32_t ttl_sec,
                         uint64_t now_ns,
                         bool allow_private_suffix,
                         kira_egress_lease_t *out_lease);

/*
 * Runs built-in self-tests for Kira-HorizonDNS. Returns 0 on success.
 */
int kira_horizon_selftest(void);

#endif /* KIRA_HORIZON_DNS_H */
