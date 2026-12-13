#include "kira_bgp_rpki.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

static bool kira_rpki_af_valid(kira_rpki_af_t family) {
    return (family == KIRA_RPKI_AF_IPV4 || family == KIRA_RPKI_AF_IPV6);
}

static size_t kira_rpki_af_bytes(kira_rpki_af_t family) {
    if (family == KIRA_RPKI_AF_IPV4) {
        return 4U;
    }
    if (family == KIRA_RPKI_AF_IPV6) {
        return 16U;
    }
    return 0U;
}

static void kira_rpki_mask_bytes(uint8_t prefix[16],
                                 kira_rpki_af_t family,
                                 uint8_t prefix_len) {
    size_t total_bytes = kira_rpki_af_bytes(family);
    size_t full_bytes  = (size_t)prefix_len / 8U;
    unsigned int rem   = (unsigned int)(prefix_len % 8U);

    if (full_bytes < total_bytes) {
        if (rem > 0U) {
            uint8_t mask = (uint8_t)(0xFFU << (8U - rem));
            prefix[full_bytes] &= mask;
            full_bytes++;
        }
        if (full_bytes < total_bytes) {
            memset(&prefix[full_bytes], 0, total_bytes - full_bytes);
        }
    }

    if (total_bytes < 16U) {
        memset(&prefix[total_bytes], 0, 16U - total_bytes);
    }
}

static int kira_rpki_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static bool kira_rpki_roa_equal(const kira_rpki_roa_t *a,
                                const kira_rpki_roa_t *b) {
    return (a->family == b->family &&
            a->prefix_len == b->prefix_len &&
            a->max_len == b->max_len &&
            a->origin_asn == b->origin_asn &&
            memcmp(a->prefix, b->prefix, 16U) == 0);
}

/* -------------------------------------------------------------------------
 * Prefix helpers
 * ------------------------------------------------------------------------- */

uint8_t kira_rpki_af_max_bits(kira_rpki_af_t family) {
    if (family == KIRA_RPKI_AF_IPV4) {
        return (uint8_t)KIRA_RPKI_IPV4_BITS;
    }
    if (family == KIRA_RPKI_AF_IPV6) {
        return (uint8_t)KIRA_RPKI_IPV6_BITS;
    }
    return 0U;
}

int kira_rpki_prefix_canonicalize(kira_rpki_prefix_t *pfx) {
    if (pfx == NULL || !kira_rpki_af_valid(pfx->family)) {
        return KIRA_RPKI_ERR_INVALID;
    }
    if (pfx->prefix_len > kira_rpki_af_max_bits(pfx->family)) {
        return KIRA_RPKI_ERR_INVALID;
    }
    kira_rpki_mask_bytes(pfx->prefix, pfx->family, pfx->prefix_len);
    return KIRA_RPKI_OK;
}

bool kira_rpki_prefix_covers(const kira_rpki_prefix_t *super,
                             const kira_rpki_prefix_t *sub) {
    if (super == NULL || sub == NULL) {
        return false;
    }
    if (!kira_rpki_af_valid(super->family) || super->family != sub->family) {
        return false;
    }

    uint8_t max_bits = kira_rpki_af_max_bits(super->family);
    if (super->prefix_len > max_bits || sub->prefix_len > max_bits) {
        return false;
    }
    if (super->prefix_len > sub->prefix_len) {
        return false;
    }

    if (super->prefix_len == 0U) {
        return true;
    }

    size_t full_bytes = (size_t)super->prefix_len / 8U;
    unsigned int rem  = (unsigned int)(super->prefix_len % 8U);

    if (full_bytes > 0U &&
        memcmp(super->prefix, sub->prefix, full_bytes) != 0) {
        return false;
    }

    if (rem > 0U) {
        uint8_t mask = (uint8_t)(0xFFU << (8U - rem));
        if ((super->prefix[full_bytes] & mask) !=
            (sub->prefix[full_bytes] & mask)) {
            return false;
        }
    }

    return true;
}

/* -------------------------------------------------------------------------
 * Pure C11 IPv4 / IPv6 / CIDR Parsers
 * ------------------------------------------------------------------------- */

int kira_rpki_parse_ipv4(const char *str, uint8_t out[16]) {
    if (str == NULL || out == NULL || str[0] == '\0') {
        return KIRA_RPKI_ERR_SYNTAX;
    }

    uint8_t octets[4] = {0, 0, 0, 0};
    const char *p = str;

    for (int i = 0; i < 4; i++) {
        if (*p < '0' || *p > '9') {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        /* Reject leading zeros like "01" (allow single "0") */
        if (*p == '0' && p[1] >= '0' && p[1] <= '9') {
            return KIRA_RPKI_ERR_SYNTAX;
        }

        unsigned int val = 0U;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (unsigned int)(*p - '0');
            if (val > 255U) {
                return KIRA_RPKI_ERR_SYNTAX;
            }
            p++;
            digits++;
            if (digits > 3) {
                return KIRA_RPKI_ERR_SYNTAX;
            }
        }
        octets[i] = (uint8_t)val;

        if (i < 3) {
            if (*p != '.') {
                return KIRA_RPKI_ERR_SYNTAX;
            }
            p++;
        }
    }

    if (*p != '\0') {
        return KIRA_RPKI_ERR_SYNTAX;
    }

    memset(out, 0, 16U);
    memcpy(out, octets, 4U);
    return KIRA_RPKI_OK;
}

int kira_rpki_parse_ipv6(const char *str, uint8_t out[16]) {
    if (str == NULL || out == NULL || str[0] == '\0') {
        return KIRA_RPKI_ERR_SYNTAX;
    }

    uint16_t head[8];
    uint16_t tail[8];
    size_t head_len = 0U;
    size_t tail_len = 0U;
    bool seen_dcolon = false;

    const char *p = str;

    /* Handle leading "::" */
    if (p[0] == ':') {
        if (p[1] != ':') {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        seen_dcolon = true;
        p += 2;
        if (*p == '\0') {
            memset(out, 0, 16U);
            return KIRA_RPKI_OK;
        }
    }

    while (*p != '\0') {
        /* Check if remaining token is an embedded IPv4 address (contains '.') */
        const char *scan = p;
        bool has_dot = false;
        while (*scan != '\0' && *scan != ':') {
            if (*scan == '.') {
                has_dot = true;
                break;
            }
            scan++;
        }

        if (has_dot) {
            uint8_t v4[16];
            if (kira_rpki_parse_ipv4(p, v4) != KIRA_RPKI_OK) {
                return KIRA_RPKI_ERR_SYNTAX;
            }
            uint16_t hi = (uint16_t)(((uint16_t)v4[0] << 8U) | v4[1]);
            uint16_t lo = (uint16_t)(((uint16_t)v4[2] << 8U) | v4[3]);

            if (!seen_dcolon) {
                if (head_len + 2U > 8U) {
                    return KIRA_RPKI_ERR_SYNTAX;
                }
                head[head_len++] = hi;
                head[head_len++] = lo;
            } else {
                if (head_len + tail_len + 2U > 7U) {
                    return KIRA_RPKI_ERR_SYNTAX;
                }
                tail[tail_len++] = hi;
                tail[tail_len++] = lo;
            }
            /* Embedded IPv4 must be at end of address */
            break;
        }

        /* Parse 1..4 hex digits */
        unsigned int group = 0U;
        int digits = 0;
        while (*p != '\0' && *p != ':') {
            int hv = kira_rpki_hex_val(*p);
            if (hv < 0 || digits >= 4) {
                return KIRA_RPKI_ERR_SYNTAX;
            }
            group = (group << 4U) | (unsigned int)hv;
            digits++;
            p++;
        }
        if (digits == 0) {
            return KIRA_RPKI_ERR_SYNTAX;
        }

        if (!seen_dcolon) {
            if (head_len >= 8U) {
                return KIRA_RPKI_ERR_SYNTAX;
            }
            head[head_len++] = (uint16_t)group;
        } else {
            if (head_len + tail_len >= 7U) {
                return KIRA_RPKI_ERR_SYNTAX;
            }
            tail[tail_len++] = (uint16_t)group;
        }

        if (*p == '\0') {
            break;
        }

        /* Must be ':' */
        p++;
        if (*p == '\0') {
            /* Single trailing ':' is invalid */
            return KIRA_RPKI_ERR_SYNTAX;
        }
        if (*p == ':') {
            if (seen_dcolon) {
                /* Only one "::" allowed */
                return KIRA_RPKI_ERR_SYNTAX;
            }
            seen_dcolon = true;
            p++;
            if (*p == ':') {
                /* ":::" is invalid */
                return KIRA_RPKI_ERR_SYNTAX;
            }
        }
    }

    uint16_t groups[8];
    memset(groups, 0, sizeof(groups));

    if (!seen_dcolon) {
        if (head_len != 8U) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        memcpy(groups, head, sizeof(groups));
    } else {
        if (head_len + tail_len > 7U) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        for (size_t i = 0U; i < head_len; i++) {
            groups[i] = head[i];
        }
        size_t tail_start = 8U - tail_len;
        for (size_t i = 0U; i < tail_len; i++) {
            groups[tail_start + i] = tail[i];
        }
    }

    for (size_t i = 0U; i < 8U; i++) {
        out[i * 2U]      = (uint8_t)(groups[i] >> 8U);
        out[i * 2U + 1U] = (uint8_t)(groups[i] & 0xFFU);
    }

    return KIRA_RPKI_OK;
}

int kira_rpki_parse_cidr(const char *cidr, kira_rpki_prefix_t *out) {
    if (cidr == NULL || out == NULL) {
        return KIRA_RPKI_ERR_INVALID;
    }

    const char *slash = strchr(cidr, '/');
    if (slash == NULL || slash == cidr || slash[1] == '\0') {
        return KIRA_RPKI_ERR_SYNTAX;
    }

    size_t addr_len = (size_t)(slash - cidr);
    if (addr_len >= 64U) {
        return KIRA_RPKI_ERR_SYNTAX;
    }

    char addr_buf[64];
    memcpy(addr_buf, cidr, addr_len);
    addr_buf[addr_len] = '\0';

    /* Parse prefix length */
    const char *lp = slash + 1;
    if (*lp < '0' || *lp > '9') {
        return KIRA_RPKI_ERR_SYNTAX;
    }
    if (*lp == '0' && lp[1] != '\0') {
        return KIRA_RPKI_ERR_SYNTAX;
    }

    unsigned int plen = 0U;
    while (*lp != '\0') {
        if (*lp < '0' || *lp > '9') {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        plen = plen * 10U + (unsigned int)(*lp - '0');
        if (plen > 128U) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        lp++;
    }

    kira_rpki_prefix_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    if (strchr(addr_buf, ':') != NULL) {
        if (plen > KIRA_RPKI_IPV6_BITS) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        if (kira_rpki_parse_ipv6(addr_buf, tmp.prefix) != KIRA_RPKI_OK) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        tmp.family = KIRA_RPKI_AF_IPV6;
    } else {
        if (plen > KIRA_RPKI_IPV4_BITS) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        if (kira_rpki_parse_ipv4(addr_buf, tmp.prefix) != KIRA_RPKI_OK) {
            return KIRA_RPKI_ERR_SYNTAX;
        }
        tmp.family = KIRA_RPKI_AF_IPV4;
    }

    tmp.prefix_len = (uint8_t)plen;
    kira_rpki_mask_bytes(tmp.prefix, tmp.family, tmp.prefix_len);
    *out = tmp;
    return KIRA_RPKI_OK;
}

/* -------------------------------------------------------------------------
 * ROA Table management
 * ------------------------------------------------------------------------- */

void kira_rpki_table_init(kira_rpki_roa_table_t *table) {
    if (table == NULL) {
        return;
    }
    memset(table, 0, sizeof(*table));
}

void kira_rpki_table_clear(kira_rpki_roa_table_t *table) {
    if (table == NULL) {
        return;
    }
    table->count = 0U;
}

size_t kira_rpki_table_count(const kira_rpki_roa_table_t *table) {
    if (table == NULL) {
        return 0U;
    }
    return table->count;
}

int kira_rpki_table_add(kira_rpki_roa_table_t *table,
                        const kira_rpki_roa_t *roa) {
    if (table == NULL || roa == NULL) {
        return KIRA_RPKI_ERR_INVALID;
    }
    if (!kira_rpki_af_valid(roa->family)) {
        return KIRA_RPKI_ERR_INVALID;
    }

    uint8_t max_bits = kira_rpki_af_max_bits(roa->family);
    if (roa->prefix_len > max_bits ||
        roa->max_len > max_bits ||
        roa->max_len < roa->prefix_len) {
        return KIRA_RPKI_ERR_INVALID;
    }

    kira_rpki_roa_t norm = *roa;
    kira_rpki_mask_bytes(norm.prefix, norm.family, norm.prefix_len);

    /* Deduplicate exact VRP entries */
    for (size_t i = 0U; i < table->count; i++) {
        if (kira_rpki_roa_equal(&table->entries[i], &norm)) {
            return KIRA_RPKI_OK;
        }
    }

    if (table->count >= KIRA_RPKI_MAX_ROAS) {
        return KIRA_RPKI_ERR_FULL;
    }

    table->entries[table->count++] = norm;
    return KIRA_RPKI_OK;
}

int kira_rpki_table_add_cidr(kira_rpki_roa_table_t *table,
                             const char *cidr,
                             uint8_t max_len,
                             uint32_t origin_asn) {
    if (table == NULL || cidr == NULL) {
        return KIRA_RPKI_ERR_INVALID;
    }

    kira_rpki_prefix_t pfx;
    int rc = kira_rpki_parse_cidr(cidr, &pfx);
    if (rc != KIRA_RPKI_OK) {
        return rc;
    }

    kira_rpki_roa_t roa;
    memset(&roa, 0, sizeof(roa));
    roa.family     = pfx.family;
    memcpy(roa.prefix, pfx.prefix, 16U);
    roa.prefix_len = pfx.prefix_len;
    roa.max_len    = max_len;
    roa.origin_asn = origin_asn;

    return kira_rpki_table_add(table, &roa);
}

int kira_rpki_table_remove(kira_rpki_roa_table_t *table,
                           const kira_rpki_roa_t *roa) {
    if (table == NULL || roa == NULL || !kira_rpki_af_valid(roa->family)) {
        return KIRA_RPKI_ERR_INVALID;
    }

    uint8_t max_bits = kira_rpki_af_max_bits(roa->family);
    if (roa->prefix_len > max_bits ||
        roa->max_len > max_bits ||
        roa->max_len < roa->prefix_len) {
        return KIRA_RPKI_ERR_INVALID;
    }

    kira_rpki_roa_t norm = *roa;
    kira_rpki_mask_bytes(norm.prefix, norm.family, norm.prefix_len);

    for (size_t i = 0U; i < table->count; i++) {
        if (kira_rpki_roa_equal(&table->entries[i], &norm)) {
            /* Swap with last entry for O(1) removal */
            table->count--;
            if (i < table->count) {
                table->entries[i] = table->entries[table->count];
            }
            memset(&table->entries[table->count], 0, sizeof(kira_rpki_roa_t));
            return KIRA_RPKI_OK;
        }
    }

    return KIRA_RPKI_ERR_NOT_FOUND;
}

/* -------------------------------------------------------------------------
 * RFC 6811 Section 2 Route Origin Validation
 * ------------------------------------------------------------------------- */

int kira_rpki_validate_ex(const kira_rpki_roa_table_t *table,
                          const kira_rpki_route_t *route,
                          kira_rpki_result_t *out) {
    if (out == NULL) {
        return KIRA_RPKI_ERR_INVALID;
    }

    out->state         = KIRA_RPKI_NOT_FOUND;
    out->reason        = KIRA_RPKI_REASON_INVALID_INPUT;
    out->covering_roas = 0U;
    out->matched_index = -1;

    if (table == NULL || route == NULL) {
        return KIRA_RPKI_ERR_INVALID;
    }
    if (!kira_rpki_af_valid(route->family)) {
        return KIRA_RPKI_ERR_INVALID;
    }

    uint8_t max_bits = kira_rpki_af_max_bits(route->family);
    if (route->prefix_len > max_bits) {
        return KIRA_RPKI_ERR_INVALID;
    }

    kira_rpki_prefix_t route_pfx;
    route_pfx.family     = route->family;
    memcpy(route_pfx.prefix, route->prefix, 16U);
    route_pfx.prefix_len = route->prefix_len;

    bool has_asn_mismatch    = false;
    bool has_maxlen_exceeded = false;
    bool has_as0_covering    = false;

    for (size_t i = 0U; i < table->count; i++) {
        const kira_rpki_roa_t *roa = &table->entries[i];

        kira_rpki_prefix_t roa_pfx;
        roa_pfx.family     = roa->family;
        memcpy(roa_pfx.prefix, roa->prefix, 16U);
        roa_pfx.prefix_len = roa->prefix_len;

        if (!kira_rpki_prefix_covers(&roa_pfx, &route_pfx)) {
            continue;
        }

        out->covering_roas++;

        /*
         * RFC 6811 Section 2 + RFC 6483/7607 AS0 semantics:
         * A covering ROA matches iff:
         *   roa.origin_asn != 0 &&
         *   roa.origin_asn == route.origin_asn &&
         *   route.prefix_len <= roa.max_len
         */
        if (roa->origin_asn != 0U &&
            roa->origin_asn == route->origin_asn &&
            route->prefix_len <= roa->max_len) {
            if (out->state != KIRA_RPKI_VALID) {
                out->state         = KIRA_RPKI_VALID;
                out->reason        = KIRA_RPKI_REASON_MATCHED;
                out->matched_index = (int32_t)i;
            }
        } else {
            if (roa->origin_asn == 0U) {
                has_as0_covering = true;
            } else if (roa->origin_asn == route->origin_asn &&
                       route->prefix_len > roa->max_len) {
                has_maxlen_exceeded = true;
            } else {
                has_asn_mismatch = true;
            }
        }
    }

    if (out->state == KIRA_RPKI_VALID) {
        return KIRA_RPKI_OK;
    }

    if (out->covering_roas == 0U) {
        out->state  = KIRA_RPKI_NOT_FOUND;
        out->reason = KIRA_RPKI_REASON_NOT_COVERED;
        return KIRA_RPKI_OK;
    }

    out->state = KIRA_RPKI_INVALID;
    if (has_maxlen_exceeded) {
        out->reason = KIRA_RPKI_REASON_MAXLEN_EXCEEDED;
    } else if (has_asn_mismatch) {
        out->reason = KIRA_RPKI_REASON_ASN_MISMATCH;
    } else if (has_as0_covering) {
        out->reason = KIRA_RPKI_REASON_AS0_BLOCKED;
    } else {
        out->reason = KIRA_RPKI_REASON_ASN_MISMATCH;
    }

    return KIRA_RPKI_OK;
}

kira_rpki_state_t kira_rpki_validate(const kira_rpki_roa_table_t *table,
                                     const kira_rpki_route_t *route) {
    kira_rpki_result_t res;
    if (kira_rpki_validate_ex(table, route, &res) != KIRA_RPKI_OK) {
        return KIRA_RPKI_NOT_FOUND;
    }
    return res.state;
}

kira_rpki_state_t kira_rpki_validate_cidr(const kira_rpki_roa_table_t *table,
                                          const char *cidr,
                                          uint32_t origin_asn) {
    if (table == NULL || cidr == NULL) {
        return KIRA_RPKI_NOT_FOUND;
    }

    kira_rpki_prefix_t pfx;
    if (kira_rpki_parse_cidr(cidr, &pfx) != KIRA_RPKI_OK) {
        return KIRA_RPKI_NOT_FOUND;
    }

    kira_rpki_route_t route;
    route.family     = pfx.family;
    memcpy(route.prefix, pfx.prefix, 16U);
    route.prefix_len = pfx.prefix_len;
    route.origin_asn = origin_asn;

    return kira_rpki_validate(table, &route);
}

int kira_rpki_validate_batch(const kira_rpki_roa_table_t *table,
                             const kira_rpki_route_t *routes,
                             size_t route_count,
                             kira_rpki_state_t *states_out,
                             kira_rpki_batch_stats_t *stats_out) {
    if (table == NULL || (routes == NULL && route_count > 0U)) {
        return KIRA_RPKI_ERR_INVALID;
    }

    kira_rpki_batch_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    stats.total = route_count;

    for (size_t i = 0U; i < route_count; i++) {
        kira_rpki_state_t st = kira_rpki_validate(table, &routes[i]);
        if (states_out != NULL) {
            states_out[i] = st;
        }
        if (st == KIRA_RPKI_VALID) {
            stats.valid++;
        } else if (st == KIRA_RPKI_INVALID) {
            stats.invalid++;
        } else {
            stats.not_found++;
        }
    }

    if (stats_out != NULL) {
        *stats_out = stats;
    }

    return KIRA_RPKI_OK;
}

const char *kira_rpki_state_str(kira_rpki_state_t state) {
    switch (state) {
        case KIRA_RPKI_VALID:     return "VALID";
        case KIRA_RPKI_INVALID:   return "INVALID";
        case KIRA_RPKI_NOT_FOUND: return "NOT_FOUND";
        default:                  return "UNKNOWN";
    }
}

const char *kira_rpki_reason_str(kira_rpki_reason_t reason) {
    switch (reason) {
        case KIRA_RPKI_REASON_NONE:            return "NONE";
        case KIRA_RPKI_REASON_NOT_COVERED:     return "NOT_COVERED";
        case KIRA_RPKI_REASON_MATCHED:         return "MATCHED";
        case KIRA_RPKI_REASON_ASN_MISMATCH:    return "ASN_MISMATCH";
        case KIRA_RPKI_REASON_MAXLEN_EXCEEDED: return "MAXLEN_EXCEEDED";
        case KIRA_RPKI_REASON_AS0_BLOCKED:     return "AS0_BLOCKED";
        case KIRA_RPKI_REASON_INVALID_INPUT:   return "INVALID_INPUT";
        default:                               return "UNKNOWN";
    }
}
