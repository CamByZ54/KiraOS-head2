#include "kira_horizon_dns.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_NS_PER_SEC 1000000000ULL
#define KIRA_QNAME_MAX_LEN 127U
#define KIRA_LABEL_MAX_LEN 63U

/*
 * Contract: kira_ascii_tolower
 *   requires:   true.
 *   ensures:    returns ASCII lowercase of c if 'A'..'Z', else c unchanged.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static char kira_ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

/*
 * Contract: kira_is_label_char
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static bool kira_is_label_char(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '-' ||
           c == '_';
}

/*
 * Contract: kira_to_be32
 *   requires:   true.
 *   ensures:    returns big-endian 32-bit byte representation of host_val.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static uint32_t kira_to_be32(uint32_t host_val) {
    uint8_t bytes[4];
    uint32_t out = 0U;
    bytes[0] = (uint8_t)((host_val >> 24) & 0xFFU);
    bytes[1] = (uint8_t)((host_val >> 16) & 0xFFU);
    bytes[2] = (uint8_t)((host_val >> 8) & 0xFFU);
    bytes[3] = (uint8_t)(host_val & 0xFFU);
    memcpy(&out, bytes, sizeof(out));
    return out;
}

/*
 * Validates and normalizes a DNS name into lowercase without a trailing dot.
 * Rejects NULL, empty, leading/double dots, overlong labels (>63), overlong
 * names (>127), leading/trailing hyphens in labels, and invalid characters.
 * Returns normalized length (>0) on success, or 0 on invalid input.
 */
/*
 * Contract: kira_normalize_dns_name
 *   requires:   src != NULL, dst != NULL, dst_cap >= 2.
 *   ensures:    validates and lowercases src (stripping single trailing '.') into dst;
 *               returns normalized length in [1, min(dst_cap-1, KIRA_QNAME_MAX_LEN)], or 0 on invalid input.
 *   terminates: always (bounded by strlen(src)).
 *   effects:    writes dst[0..len] on success.
 */
static size_t kira_normalize_dns_name(const char *src, char *dst, size_t dst_cap) {
    size_t raw_len;
    size_t len;
    size_t label_len = 0U;
    char prev = '\0';

    if (src == NULL || dst == NULL || dst_cap < 2U) {
        return 0U;
    }

    raw_len = strlen(src);
    if (raw_len == 0U) {
        return 0U;
    }

    len = raw_len;
    if (src[len - 1U] == '.') {
        len--;
        if (len == 0U) {
            return 0U;
        }
    }

    if (len >= dst_cap || len > KIRA_QNAME_MAX_LEN) {
        return 0U;
    }

    for (size_t i = 0U; i < len; i++) {
        char c = src[i];
        if (c == '.') {
            if (label_len == 0U || prev == '-') {
                return 0U;
            }
            dst[i] = '.';
            label_len = 0U;
        } else {
            if (!kira_is_label_char(c)) {
                return 0U;
            }
            if (label_len == 0U && c == '-') {
                return 0U;
            }
            label_len++;
            if (label_len > KIRA_LABEL_MAX_LEN) {
                return 0U;
            }
            dst[i] = kira_ascii_tolower(c);
        }
        prev = c;
    }

    if (label_len == 0U || prev == '-') {
        return 0U;
    }

    dst[len] = '\0';
    return len;
}

/*
 * Contract: kira_horizon_cidr_match
 *   requires:   true.
 *   ensures:    returns false if prefix_len > 32, true if prefix_len == 0,
 *               else true iff ipv4_host_order and net_host_order match in top prefix_len bits.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
bool kira_horizon_cidr_match(uint32_t ipv4_host_order,
                             uint32_t net_host_order,
                             uint8_t prefix_len) {
    uint32_t mask;

    if (prefix_len > 32U) {
        return false;
    }
    if (prefix_len == 0U) {
        return true;
    }
    if (prefix_len == 32U) {
        mask = 0xFFFFFFFFU;
    } else {
        mask = (~0U) << (32U - (uint32_t)prefix_len);
    }

    return (ipv4_host_order & mask) == (net_host_order & mask);
}

/*
 * Contract: kira_horizon_is_rebinding_ip
 *   requires:   true.
 *   ensures:    returns true iff ipv4_host_order falls in RFC1918, loopback,
 *               link-local, CGNAT (RFC6598), or 0.0.0.0/8.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
bool kira_horizon_is_rebinding_ip(uint32_t ipv4_host_order) {
    /* RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 */
    if (kira_horizon_cidr_match(ipv4_host_order, 0x0A000000U, 8U) ||
        kira_horizon_cidr_match(ipv4_host_order, 0xAC100000U, 12U) ||
        kira_horizon_cidr_match(ipv4_host_order, 0xC0A80000U, 16U)) {
        return true;
    }
    /* Loopback: 127.0.0.0/8 */
    if (kira_horizon_cidr_match(ipv4_host_order, 0x7F000000U, 8U)) {
        return true;
    }
    /* Link-local: 169.254.0.0/16 */
    if (kira_horizon_cidr_match(ipv4_host_order, 0xA9FE0000U, 16U)) {
        return true;
    }
    /* CGNAT (RFC 6598): 100.64.0.0/10 */
    if (kira_horizon_cidr_match(ipv4_host_order, 0x64400000U, 10U)) {
        return true;
    }
    /* Unspecified / "this network": 0.0.0.0/8 */
    if (kira_horizon_cidr_match(ipv4_host_order, 0x00000000U, 8U)) {
        return true;
    }
    return false;
}

/*
 * Contract: kira_horizon_validate_bailiwick
 *   requires:   qname != NULL && zone_suffix != NULL.
 *   ensures:    returns 0 iff normalized qname equals or is a strict subdomain of zone_suffix;
 *               returns -EACCES otherwise.
 *   terminates: always (bounded by qname and zone_suffix lengths).
 *   effects:    none (pure).
 */
static int kira_bailiwick_match_norm(const char *norm_q, size_t q_len, const char *zone_suffix) {
    char norm_z[128];
    const char *z_in = zone_suffix;
    size_t z_len;

    if (zone_suffix == NULL || q_len == 0U) {
        return -EACCES;
    }

    if (z_in[0] == '.') {
        z_in++;
    }

    z_len = kira_normalize_dns_name(z_in, norm_z, sizeof(norm_z));
    if (z_len == 0U) {
        return -EACCES;
    }

    if (q_len == z_len) {
        return (memcmp(norm_q, norm_z, q_len) == 0) ? 0 : -EACCES;
    }

    if (q_len > z_len) {
        size_t offset = q_len - z_len;
        if (norm_q[offset - 1U] == '.' &&
            memcmp(norm_q + offset, norm_z, z_len) == 0) {
            return 0;
        }
    }

    return -EACCES;
}

/*
 * Contract: kira_horizon_validate_bailiwick
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_horizon_validate_bailiwick(const char *qname, const char *zone_suffix) {
    char norm_q[128];
    size_t q_len;

    if (qname == NULL || zone_suffix == NULL) {
        return -EACCES;
    }

    q_len = kira_normalize_dns_name(qname, norm_q, sizeof(norm_q));
    if (q_len == 0U) {
        return -EACCES;
    }

    return kira_bailiwick_match_norm(norm_q, q_len, zone_suffix);
}

/*
 * Contract: kira_find_matching_route
 *   requires:   tbl != NULL, norm_qname != NULL, q_len > 0.
 *   ensures:    returns longest-suffix matching route in tbl->routes[0..count-1], or NULL if none.
 *   terminates: always (bounded by KIRA_HORIZON_MAX_ROUTES).
 *   effects:    none (pure read-only).
 */
static const kira_horizon_route_t *kira_find_matching_route(
    const kira_horizon_table_t *tbl,
    const char *norm_qname,
    size_t q_len) {
    const kira_horizon_route_t *best = NULL;
    size_t best_len = 0U;
    uint32_t count = tbl->hdr.route_count;

    if (count > KIRA_HORIZON_MAX_ROUTES) {
        count = KIRA_HORIZON_MAX_ROUTES;
    }

    for (uint32_t i = 0U; i < count; i++) {
        const kira_horizon_route_t *r = &tbl->routes[i];
        char suffix_buf[49];
        const char *snul = (const char *)memchr(r->suffix, '\0', sizeof(r->suffix));
        size_t slen = (snul != NULL) ? (size_t)(snul - r->suffix) : sizeof(r->suffix);

        if (slen == 0U) {
            continue;
        }
        memcpy(suffix_buf, r->suffix, slen);
        suffix_buf[slen] = '\0';

        if (kira_bailiwick_match_norm(norm_qname, q_len, suffix_buf) == 0) {
            if (best == NULL || slen > best_len) {
                best = r;
                best_len = slen;
            }
        }
    }

    return best;
}

/*
 * Contract: kira_horizon_resolve
 *   requires:   tbl != NULL, cache != NULL, qname != NULL, out_lease != NULL,
 *               tbl->hdr.route_count <= KIRA_HORIZON_MAX_ROUTES.
 *   ensures:    enforces DNS rebinding block (-EACCES) unless allow_private_suffix && matched_route;
 *               clamps TTL to KIRA_HORIZON_MAX_TTL_SEC with saturating expiry; updates cache and *out_lease on 0.
 *   terminates: always (bounded by KIRA_HORIZON_MAX_ROUTES and KIRA_HORIZON_CACHE_SLOTS).
 *   effects:    mutates *cache and *out_lease.
 */
int kira_horizon_resolve(const kira_horizon_table_t *tbl,
                         kira_horizon_cache_t *cache,
                         const char *qname,
                         uint32_t answer_ipv4_host,
                         uint32_t ttl_sec,
                         uint64_t now_ns,
                         bool allow_private_suffix,
                         kira_egress_lease_t *out_lease) {
    char norm_q[128];
    size_t q_len;
    const kira_horizon_route_t *matched_route;
    uint16_t dst_port;
    uint32_t clamped_ttl;
    uint64_t ttl_ns;
    uint64_t expires_ns;
    uint32_t ipv4_be;
    uint32_t target_idx = KIRA_HORIZON_CACHE_SLOTS;
    uint32_t free_idx = KIRA_HORIZON_CACHE_SLOTS;
    uint32_t stale_idx = KIRA_HORIZON_CACHE_SLOTS;
    uint32_t oldest_idx = 0U;
    uint64_t oldest_exp = UINT64_MAX;

    if (tbl == NULL || cache == NULL || qname == NULL || out_lease == NULL) {
        return -EINVAL;
    }
    if (tbl->hdr.magic != KIRA_HORIZON_MAGIC ||
        tbl->hdr.version != KIRA_HORIZON_VERSION ||
        tbl->hdr.route_count > KIRA_HORIZON_MAX_ROUTES ||
        cache->count > KIRA_HORIZON_CACHE_SLOTS) {
        return -EINVAL;
    }

    q_len = kira_normalize_dns_name(qname, norm_q, sizeof(norm_q));
    if (q_len == 0U) {
        return -EINVAL;
    }

    matched_route = kira_find_matching_route(tbl, norm_q, q_len);
    dst_port = (matched_route != NULL) ? matched_route->port : 0U;

    /* Block DNS rebinding unless private suffix is explicitly allowed & matched */
    if (kira_horizon_is_rebinding_ip(answer_ipv4_host)) {
        if (!allow_private_suffix || matched_route == NULL) {
            return -EACCES;
        }
    }

    /* Fast-path empty cache without scanning 256 slots */
    if (cache->count == 0U) {
        target_idx = 0U;
    } else {
    /* Scan 256-slot cache for an active hit or candidate replacement slot */
    for (uint32_t i = 0U; i < KIRA_HORIZON_CACHE_SLOTS; i++) {
        const kira_horizon_cache_slot_t *s = &cache->slots[i];

        if (s->valid != 0U) {
            if (s->qname[0] == norm_q[0] &&
                s->qname[q_len] == '\0' &&
                memcmp(s->qname, norm_q, q_len) == 0) {
                if (s->epoch == tbl->hdr.horizon_epoch && s->expires_ns > now_ns) {
                    uint32_t cached_host =
                        ((s->ipv4_be & 0x000000FFU) << 24) |
                        ((s->ipv4_be & 0x0000FF00U) << 8) |
                        ((s->ipv4_be & 0x00FF0000U) >> 8) |
                        ((s->ipv4_be & 0xFF000000U) >> 24);
                    if (kira_horizon_is_rebinding_ip(cached_host) &&
                        (!allow_private_suffix || matched_route == NULL)) {
                        return -EACCES;
                    }
                    out_lease->dst_ipv4_be = s->ipv4_be;
                    out_lease->dst_port = dst_port;
                    out_lease->lease_expires_ns = s->expires_ns;
                    out_lease->horizon_epoch = s->epoch;
                    out_lease->allow_raw_ip = false;
                    return 0;
                }
                /* Same qname, but expired or invalidated by epoch: reuse slot */
                target_idx = i;
            } else {
                if (stale_idx == KIRA_HORIZON_CACHE_SLOTS &&
                    (s->epoch != tbl->hdr.horizon_epoch || s->expires_ns <= now_ns)) {
                    stale_idx = i;
                }
                if (s->expires_ns < oldest_exp) {
                    oldest_exp = s->expires_ns;
                    oldest_idx = i;
                }
            }
        } else if (free_idx == KIRA_HORIZON_CACHE_SLOTS) {
            free_idx = i;
        }
    }
    }

    if (target_idx == KIRA_HORIZON_CACHE_SLOTS) {
        if (free_idx != KIRA_HORIZON_CACHE_SLOTS) {
            target_idx = free_idx;
        } else if (stale_idx != KIRA_HORIZON_CACHE_SLOTS) {
            target_idx = stale_idx;
        } else {
            target_idx = oldest_idx;
        }
    }

    clamped_ttl = (ttl_sec > KIRA_HORIZON_MAX_TTL_SEC) ? KIRA_HORIZON_MAX_TTL_SEC : ttl_sec;
    ttl_ns = (uint64_t)clamped_ttl * KIRA_NS_PER_SEC;
    expires_ns = (now_ns > (UINT64_MAX - ttl_ns)) ? UINT64_MAX : (now_ns + ttl_ns);
    ipv4_be = kira_to_be32(answer_ipv4_host);

    if (cache->slots[target_idx].valid == 0U && cache->count < KIRA_HORIZON_CACHE_SLOTS) {
        cache->count++;
    }

    kira_horizon_cache_slot_t *dst = &cache->slots[target_idx];
    memcpy(dst->qname, norm_q, q_len + 1U);
    dst->ipv4_be = ipv4_be;
    dst->expires_ns = expires_ns;
    dst->epoch = tbl->hdr.horizon_epoch;
    dst->valid = 1U;

    out_lease->dst_ipv4_be = ipv4_be;
    out_lease->dst_port = dst_port;
    out_lease->lease_expires_ns = expires_ns;
    out_lease->horizon_epoch = tbl->hdr.horizon_epoch;
    out_lease->allow_raw_ip = false;

    return 0;
}

/*
 * Contract: kira_horizon_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff CIDR, rebinding, bailiwick, cache hit, and epoch invalidation checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    none outside local stack frame.
 */
int kira_horizon_selftest(void) {
    kira_horizon_table_t *tbl = NULL;
    kira_horizon_cache_t *cache = NULL;
    kira_egress_lease_t lease;
    int rc;
    int ret = 0;

    if (sizeof(kira_horizon_hdr_t) != 64U) {
        return -1;
    }

    /* CIDR matching checks */
    if (!kira_horizon_cidr_match(0x08080808U, 0x00000000U, 0U) ||
        !kira_horizon_cidr_match(0x0A123456U, 0x0A000000U, 8U) ||
        !kira_horizon_cidr_match(0xC0A8012AU, 0xC0A80100U, 24U) ||
        !kira_horizon_cidr_match(0x01010101U, 0x01010101U, 32U) ||
        kira_horizon_cidr_match(0x01010102U, 0x01010101U, 32U) ||
        kira_horizon_cidr_match(0x01010101U, 0x01010101U, 33U)) {
        return -2;
    }

    /* Rebinding checks */
    if (!kira_horizon_is_rebinding_ip(0x0A000001U) ||
        !kira_horizon_is_rebinding_ip(0xAC100001U) ||
        !kira_horizon_is_rebinding_ip(0xC0A80101U) ||
        !kira_horizon_is_rebinding_ip(0x7F000001U) ||
        !kira_horizon_is_rebinding_ip(0xA9FEA9FEU) ||
        !kira_horizon_is_rebinding_ip(0x64400001U) ||
        !kira_horizon_is_rebinding_ip(0x00000000U) ||
        kira_horizon_is_rebinding_ip(0x08080808U)) {
        return -3;
    }

    /* Bailiwick checks */
    if (kira_horizon_validate_bailiwick("corp.internal", "corp.internal") != 0 ||
        kira_horizon_validate_bailiwick("api.corp.internal", "corp.internal") != 0 ||
        kira_horizon_validate_bailiwick("evilcorp.internal", "corp.internal") != -EACCES) {
        return -4;
    }

    tbl = (kira_horizon_table_t *)calloc(1U, sizeof(*tbl));
    cache = (kira_horizon_cache_t *)calloc(1U, sizeof(*cache));
    if (tbl == NULL || cache == NULL) {
        ret = -ENOMEM;
        goto out;
    }

    /* Resolve, TTL clamp, rebinding block, cache hit, and epoch invalidation */
    tbl->hdr.magic = KIRA_HORIZON_MAGIC;
    tbl->hdr.version = KIRA_HORIZON_VERSION;
    tbl->hdr.horizon_epoch = 1ULL;
    tbl->hdr.route_count = 1U;
    memcpy(tbl->routes[0].suffix, "corp.internal", sizeof("corp.internal"));
    tbl->routes[0].upstream_ipv4 = 0x0A000035U;
    tbl->routes[0].port = 53U;

    /* Invalid qname -> -EINVAL */
    if (kira_horizon_resolve(tbl, cache, "", 0x08080808U, 60U, 1000ULL, false, &lease) != -EINVAL) {
        ret = -5;
        goto out;
    }

    /* Rebinding on public domain -> -EACCES */
    if (kira_horizon_resolve(tbl, cache, "example.com", 0x7F000001U, 60U, 1000ULL, false, &lease) != -EACCES) {
        ret = -6;
        goto out;
    }

    /* Allowed private suffix -> 0 */
    rc = kira_horizon_resolve(tbl, cache, "db.corp.internal", 0x0A010203U, 999U, 1000ULL, true, &lease);
    if (rc != 0 ||
        lease.lease_expires_ns != 1000ULL + (300ULL * KIRA_NS_PER_SEC) ||
        lease.horizon_epoch != 1ULL ||
        lease.dst_port != 53U) {
        ret = -7;
        goto out;
    }

    /* Cache hit keeps cached IP despite different answer_ipv4_host */
    rc = kira_horizon_resolve(tbl, cache, "db.corp.internal", 0x0A090909U, 10U, 2000ULL, true, &lease);
    if (rc != 0 || lease.dst_ipv4_be != kira_to_be32(0x0A010203U)) {
        ret = -8;
        goto out;
    }

    /* Epoch bump invalidates cache */
    tbl->hdr.horizon_epoch = 2ULL;
    rc = kira_horizon_resolve(tbl, cache, "db.corp.internal", 0x0A090909U, 10U, 3000ULL, true, &lease);
    if (rc != 0 ||
        lease.dst_ipv4_be != kira_to_be32(0x0A090909U) ||
        lease.horizon_epoch != 2ULL) {
        ret = -9;
        goto out;
    }

out:
    free(cache);
    free(tbl);
    return ret;
}
