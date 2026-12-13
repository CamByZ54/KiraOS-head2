#ifndef KIRA_BGP_RPKI_H
#define KIRA_BGP_RPKI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v3.2.0 Networking Security:
 * RFC 6811 IPv4/IPv6 CIDR Prefix Matcher & RPKI ROA Route-Origin Validator.
 *
 * All public symbols are prefixed with kira_rpki_ / KIRA_RPKI_ to avoid
 * collisions with kira_route, kira_wireguard, and kira_nftables.
 */

/* Return codes */
#define KIRA_RPKI_OK             0
#define KIRA_RPKI_ERR_INVALID   -1
#define KIRA_RPKI_ERR_FULL      -2
#define KIRA_RPKI_ERR_NOT_FOUND -3
#define KIRA_RPKI_ERR_SYNTAX    -4

/* Capacity limits (zero-heap, deterministic memory footprint) */
#define KIRA_RPKI_MAX_ROAS      1024U
#define KIRA_RPKI_IPV4_BITS     32U
#define KIRA_RPKI_IPV6_BITS     128U

/* Address families */
typedef enum {
    KIRA_RPKI_AF_NONE = 0,
    KIRA_RPKI_AF_IPV4 = 4,
    KIRA_RPKI_AF_IPV6 = 6
} kira_rpki_af_t;

/* RFC 6811 Section 2 Route Origin Validation states */
typedef enum {
    KIRA_RPKI_NOT_FOUND = 0,
    KIRA_RPKI_VALID     = 1,
    KIRA_RPKI_INVALID   = 2
} kira_rpki_state_t;

/* Detailed diagnostic reason for validation outcome */
typedef enum {
    KIRA_RPKI_REASON_NONE            = 0,
    KIRA_RPKI_REASON_NOT_COVERED     = 1,
    KIRA_RPKI_REASON_MATCHED         = 2,
    KIRA_RPKI_REASON_ASN_MISMATCH    = 3,
    KIRA_RPKI_REASON_MAXLEN_EXCEEDED = 4,
    KIRA_RPKI_REASON_AS0_BLOCKED     = 5,
    KIRA_RPKI_REASON_INVALID_INPUT   = 6
} kira_rpki_reason_t;

/* Unified IPv4/IPv6 CIDR prefix (network byte order in prefix[0..3] or [0..15]) */
typedef struct {
    kira_rpki_af_t family;
    uint8_t        prefix[16];
    uint8_t        prefix_len;
} kira_rpki_prefix_t;

/* Validated ROA Payload (VRP) entry */
typedef struct {
    kira_rpki_af_t family;
    uint8_t        prefix[16];
    uint8_t        prefix_len;
    uint8_t        max_len;
    uint32_t       origin_asn;
} kira_rpki_roa_t;

/* Announced BGP route to validate */
typedef struct {
    kira_rpki_af_t family;
    uint8_t        prefix[16];
    uint8_t        prefix_len;
    uint32_t       origin_asn;
} kira_rpki_route_t;

/* Fixed-capacity RPKI ROA table */
typedef struct {
    kira_rpki_roa_t entries[KIRA_RPKI_MAX_ROAS];
    size_t          count;
} kira_rpki_roa_table_t;

/* Extended validation result with diagnostic metadata */
typedef struct {
    kira_rpki_state_t  state;
    kira_rpki_reason_t reason;
    size_t             covering_roas;
    int32_t            matched_index; /* >= 0 if VALID, -1 otherwise */
} kira_rpki_result_t;

/* Batch validation summary */
typedef struct {
    size_t total;
    size_t valid;
    size_t invalid;
    size_t not_found;
} kira_rpki_batch_stats_t;

/*
 * Prefix helpers
 */

/* Returns max prefix bit length for family (32 for IPv4, 128 for IPv6, 0 otherwise). */
uint8_t kira_rpki_af_max_bits(kira_rpki_af_t family);

/* Masks off host bits beyond prefix_len and zeroes unused bytes for IPv4. */
int kira_rpki_prefix_canonicalize(kira_rpki_prefix_t *pfx);

/*
 * Unified IPv4 (32-bit) and IPv6 (128-bit) CIDR prefix containment helper.
 * Returns true iff `super` covers `sub`:
 *   - super->family == sub->family (valid IPv4 or IPv6)
 *   - super->prefix_len <= sub->prefix_len <= max_bits(family)
 *   - first super->prefix_len MSB bits of super->prefix and sub->prefix match.
 */
bool kira_rpki_prefix_covers(const kira_rpki_prefix_t *super,
                             const kira_rpki_prefix_t *sub);

/* Pure C11 IPv4/IPv6/CIDR parsers (no POSIX arpa/inet.h dependency). */
int kira_rpki_parse_ipv4(const char *str, uint8_t out[16]);
int kira_rpki_parse_ipv6(const char *str, uint8_t out[16]);
int kira_rpki_parse_cidr(const char *cidr, kira_rpki_prefix_t *out);

/*
 * ROA Table management
 */
void   kira_rpki_table_init(kira_rpki_roa_table_t *table);
void   kira_rpki_table_clear(kira_rpki_roa_table_t *table);
size_t kira_rpki_table_count(const kira_rpki_roa_table_t *table);

/*
 * Adds a ROA entry to the table (canonicalizing prefix bits and deduplicating
 * exact duplicates). Returns KIRA_RPKI_OK on success.
 */
int kira_rpki_table_add(kira_rpki_roa_table_t *table,
                        const kira_rpki_roa_t *roa);

/* Convenience helper to parse CIDR and insert a ROA entry. */
int kira_rpki_table_add_cidr(kira_rpki_roa_table_t *table,
                             const char *cidr,
                             uint8_t max_len,
                             uint32_t origin_asn);

/* Removes a matching ROA entry (for RPKI-RTR withdraw handling). */
int kira_rpki_table_remove(kira_rpki_roa_table_t *table,
                           const kira_rpki_roa_t *roa);

/*
 * RFC 6811 Section 2 Route Origin Validation
 */

/*
 * Validates `route` against `table` per RFC 6811 Section 2:
 *   - No covering ROA -> KIRA_RPKI_NOT_FOUND
 *   - Any covering ROA with roa.origin_asn != 0 &&
 *     roa.origin_asn == route.origin_asn &&
 *     route.prefix_len <= roa.max_len -> KIRA_RPKI_VALID
 *   - Otherwise (>=1 covering ROA, none matching) -> KIRA_RPKI_INVALID
 */
kira_rpki_state_t kira_rpki_validate(const kira_rpki_roa_table_t *table,
                                     const kira_rpki_route_t *route);

/* Extended validation returning state, covering count, matched index, and reason. */
int kira_rpki_validate_ex(const kira_rpki_roa_table_t *table,
                          const kira_rpki_route_t *route,
                          kira_rpki_result_t *out);

/* Convenience helper to validate a CIDR string + origin ASN directly. */
kira_rpki_state_t kira_rpki_validate_cidr(const kira_rpki_roa_table_t *table,
                                          const char *cidr,
                                          uint32_t origin_asn);

/* Batch-validates an array of routes and populates optional states[] and stats. */
int kira_rpki_validate_batch(const kira_rpki_roa_table_t *table,
                             const kira_rpki_route_t *routes,
                             size_t route_count,
                             kira_rpki_state_t *states_out,
                             kira_rpki_batch_stats_t *stats_out);

/* Human-readable string helpers */
const char *kira_rpki_state_str(kira_rpki_state_t state);
const char *kira_rpki_reason_str(kira_rpki_reason_t reason);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BGP_RPKI_H */
