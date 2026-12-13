#include "kira_bgp_rpki.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__,       \
                    #cond);                                                  \
            return 1;                                                        \
        }                                                                    \
        g_checks++;                                                          \
    } while (0)

static int test_parsers_and_canonicalization(void) {
    kira_rpki_prefix_t p;

    /* IPv4 CIDR parsing and host-bit canonicalization */
    CHECK(kira_rpki_parse_cidr("192.0.2.129/24", &p) == KIRA_RPKI_OK);
    CHECK(p.family == KIRA_RPKI_AF_IPV4);
    CHECK(p.prefix_len == 24U);
    CHECK(p.prefix[0] == 192U && p.prefix[1] == 0U &&
          p.prefix[2] == 2U && p.prefix[3] == 0U);
    for (size_t i = 4U; i < 16U; i++) {
        CHECK(p.prefix[i] == 0U);
    }

    /* Non-byte-aligned IPv4 canonicalization (/21) */
    CHECK(kira_rpki_parse_cidr("198.51.111.255/21", &p) == KIRA_RPKI_OK);
    CHECK(p.prefix[0] == 198U && p.prefix[1] == 51U &&
          p.prefix[2] == 104U && p.prefix[3] == 0U);

    /* IPv6 CIDR parsing with :: compression */
    CHECK(kira_rpki_parse_cidr("2001:db8:abcd:1234::1/48", &p) == KIRA_RPKI_OK);
    CHECK(p.family == KIRA_RPKI_AF_IPV6);
    CHECK(p.prefix_len == 48U);
    CHECK(p.prefix[0] == 0x20U && p.prefix[1] == 0x01U &&
          p.prefix[2] == 0x0dU && p.prefix[3] == 0xb8U &&
          p.prefix[4] == 0xabU && p.prefix[5] == 0xcdU);
    for (size_t i = 6U; i < 16U; i++) {
        CHECK(p.prefix[i] == 0U);
    }

    /* IPv6 default route and embedded IPv4 */
    CHECK(kira_rpki_parse_cidr("::/0", &p) == KIRA_RPKI_OK);
    CHECK(p.family == KIRA_RPKI_AF_IPV6 && p.prefix_len == 0U);

    CHECK(kira_rpki_parse_cidr("::ffff:192.0.2.1/128", &p) == KIRA_RPKI_OK);
    CHECK(p.prefix[10] == 0xFFU && p.prefix[11] == 0xFFU &&
          p.prefix[12] == 192U && p.prefix[13] == 0U &&
          p.prefix[14] == 2U && p.prefix[15] == 1U);

    /* Malformed inputs rejected */
    CHECK(kira_rpki_parse_cidr("256.0.0.1/24", &p) == KIRA_RPKI_ERR_SYNTAX);
    CHECK(kira_rpki_parse_cidr("192.0.2.1/33", &p) == KIRA_RPKI_ERR_SYNTAX);
    CHECK(kira_rpki_parse_cidr("192.0.2.01/24", &p) == KIRA_RPKI_ERR_SYNTAX);
    CHECK(kira_rpki_parse_cidr("2001:db8::1::2/64", &p) == KIRA_RPKI_ERR_SYNTAX);
    CHECK(kira_rpki_parse_cidr("2001:db8::/129", &p) == KIRA_RPKI_ERR_SYNTAX);
    CHECK(kira_rpki_parse_cidr("192.0.2.0", &p) == KIRA_RPKI_ERR_SYNTAX);

    return 0;
}

static int test_prefix_covers(void) {
    kira_rpki_prefix_t a, b;

    /* IPv4 exact, supernet, subnet, disjoint, non-byte-aligned */
    CHECK(kira_rpki_parse_cidr("192.0.2.0/24", &a) == KIRA_RPKI_OK);
    CHECK(kira_rpki_parse_cidr("192.0.2.128/25", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == true);
    CHECK(kira_rpki_prefix_covers(&b, &a) == false);
    CHECK(kira_rpki_prefix_covers(&a, &a) == true);

    /* /23 covers both 198.51.100.0/24 and 198.51.101.0/24, not 198.51.102.0/24 */
    CHECK(kira_rpki_parse_cidr("198.51.100.0/23", &a) == KIRA_RPKI_OK);
    CHECK(kira_rpki_parse_cidr("198.51.101.0/24", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == true);
    CHECK(kira_rpki_parse_cidr("198.51.102.0/24", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == false);

    /* /25 bit boundary */
    CHECK(kira_rpki_parse_cidr("203.0.113.128/25", &a) == KIRA_RPKI_OK);
    CHECK(kira_rpki_parse_cidr("203.0.113.192/26", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == true);
    CHECK(kira_rpki_parse_cidr("203.0.113.64/26", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == false);

    /* Default route 0.0.0.0/0 covers any IPv4, NOT IPv6 */
    CHECK(kira_rpki_parse_cidr("0.0.0.0/0", &a) == KIRA_RPKI_OK);
    CHECK(kira_rpki_parse_cidr("10.0.0.1/32", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == true);
    CHECK(kira_rpki_parse_cidr("2001:db8::/32", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == false);

    /* IPv6 non-byte-aligned bit boundary (/35 and /57) */
    CHECK(kira_rpki_parse_cidr("2001:db8:2000::/35", &a) == KIRA_RPKI_OK);
    CHECK(kira_rpki_parse_cidr("2001:db8:3fff::/48", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == true);
    CHECK(kira_rpki_parse_cidr("2001:db8:4000::/48", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == false);

    /* IPv6 /127 and /128 */
    CHECK(kira_rpki_parse_cidr("2001:db8::fe/127", &a) == KIRA_RPKI_OK);
    CHECK(kira_rpki_parse_cidr("2001:db8::ff/128", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == true);
    CHECK(kira_rpki_parse_cidr("2001:db8::fd/128", &b) == KIRA_RPKI_OK);
    CHECK(kira_rpki_prefix_covers(&a, &b) == false);

    return 0;
}

static int test_rfc6811_ipv4_and_ipv6_validation(void) {
    kira_rpki_roa_table_t tbl;
    kira_rpki_table_init(&tbl);

    /* Populate realistic IPv4 & IPv6 ROAs */
    CHECK(kira_rpki_table_add_cidr(&tbl, "192.0.2.0/24", 24U, 64500U) == KIRA_RPKI_OK);
    CHECK(kira_rpki_table_add_cidr(&tbl, "198.51.100.0/22", 24U, 64501U) == KIRA_RPKI_OK);
    /* Overlapping ROA for multi-origin (MOAS) scenario */
    CHECK(kira_rpki_table_add_cidr(&tbl, "198.51.100.0/24", 24U, 64502U) == KIRA_RPKI_OK);
    /* AS0 ROA (RFC 6483 / RFC 7607): explicitly disallows origin announcements */
    CHECK(kira_rpki_table_add_cidr(&tbl, "203.0.113.0/24", 24U, 0U) == KIRA_RPKI_OK);
    /* IPv6 ROAs including 32-bit ASN */
    CHECK(kira_rpki_table_add_cidr(&tbl, "2001:db8::/32", 48U, 4200000001U) == KIRA_RPKI_OK);
    CHECK(kira_rpki_table_add_cidr(&tbl, "2001:db8:dead::/48", 48U, 0U) == KIRA_RPKI_OK);

    /* Duplicate insertion is idempotent */
    CHECK(kira_rpki_table_count(&tbl) == 6U);
    CHECK(kira_rpki_table_add_cidr(&tbl, "192.0.2.0/24", 24U, 64500U) == KIRA_RPKI_OK);
    CHECK(kira_rpki_table_count(&tbl) == 6U);

    /* Invalid ROA (max_len < prefix_len) rejected */
    CHECK(kira_rpki_table_add_cidr(&tbl, "10.0.0.0/24", 20U, 64500U) == KIRA_RPKI_ERR_INVALID);

    /* 1. NOT_FOUND: uncovered IPv4 and IPv6 prefixes */
    CHECK(kira_rpki_validate_cidr(&tbl, "10.0.0.0/8", 64500U) == KIRA_RPKI_NOT_FOUND);
    CHECK(kira_rpki_validate_cidr(&tbl, "192.0.2.0/23", 64500U) == KIRA_RPKI_NOT_FOUND); /* less specific than ROA */
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db9::/32", 4200000001U) == KIRA_RPKI_NOT_FOUND);

    /* 2. VALID: exact match & more-specific within max_len */
    CHECK(kira_rpki_validate_cidr(&tbl, "192.0.2.0/24", 64500U) == KIRA_RPKI_VALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "198.51.100.0/22", 64501U) == KIRA_RPKI_VALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "198.51.101.0/24", 64501U) == KIRA_RPKI_VALID);
    /* MOAS: 198.51.100.0/24 is covered by AS64501 (/22) AND AS64502 (/24) -> both VALID */
    CHECK(kira_rpki_validate_cidr(&tbl, "198.51.100.0/24", 64501U) == KIRA_RPKI_VALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "198.51.100.0/24", 64502U) == KIRA_RPKI_VALID);
    /* IPv6 VALID within max_len /48 */
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db8::/32", 4200000001U) == KIRA_RPKI_VALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db8:1234::/48", 4200000001U) == KIRA_RPKI_VALID);

    /* 3. INVALID: wrong ASN */
    CHECK(kira_rpki_validate_cidr(&tbl, "192.0.2.0/24", 64599U) == KIRA_RPKI_INVALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "198.51.100.0/24", 64599U) == KIRA_RPKI_INVALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db8:1234::/48", 64500U) == KIRA_RPKI_INVALID);

    /* 4. INVALID: prefix_len > max_len (sub-prefix hijack / leak) */
    CHECK(kira_rpki_validate_cidr(&tbl, "192.0.2.0/25", 64500U) == KIRA_RPKI_INVALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "198.51.100.0/25", 64501U) == KIRA_RPKI_INVALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db8:1234::/49", 4200000001U) == KIRA_RPKI_INVALID);

    /* 5. INVALID: AS0 ROA (even if route claims origin_asn == 0!) */
    CHECK(kira_rpki_validate_cidr(&tbl, "203.0.113.0/24", 64500U) == KIRA_RPKI_INVALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "203.0.113.0/24", 0U) == KIRA_RPKI_INVALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "203.0.113.128/25", 64500U) == KIRA_RPKI_INVALID);

    /* 6. RFC 6811 ANY-match rule: 2001:db8:dead::/48 is covered by AS0 (/48)
     *    AND by AS4200000001 (/32 max_len 48).
     *    - For AS4200000001: one covering ROA matches -> VALID!
     *    - For AS64500: neither matches -> INVALID! */
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db8:dead::/48", 4200000001U) == KIRA_RPKI_VALID);
    CHECK(kira_rpki_validate_cidr(&tbl, "2001:db8:dead::/48", 64500U) == KIRA_RPKI_INVALID);

    return 0;
}

static int test_extended_diagnostics_withdraw_and_batch(void) {
    kira_rpki_roa_table_t tbl;
    kira_rpki_table_init(&tbl);

    CHECK(kira_rpki_table_add_cidr(&tbl, "192.0.2.0/24", 24U, 64500U) == KIRA_RPKI_OK);
    CHECK(kira_rpki_table_add_cidr(&tbl, "203.0.113.0/24", 24U, 0U) == KIRA_RPKI_OK);

    kira_rpki_prefix_t pfx;
    kira_rpki_route_t route;
    kira_rpki_result_t res;

    /* Check MAXLEN_EXCEEDED reason */
    CHECK(kira_rpki_parse_cidr("192.0.2.128/25", &pfx) == KIRA_RPKI_OK);
    route.family     = pfx.family;
    memcpy(route.prefix, pfx.prefix, 16U);
    route.prefix_len = pfx.prefix_len;
    route.origin_asn = 64500U;
    CHECK(kira_rpki_validate_ex(&tbl, &route, &res) == KIRA_RPKI_OK);
    CHECK(res.state == KIRA_RPKI_INVALID);
    CHECK(res.reason == KIRA_RPKI_REASON_MAXLEN_EXCEEDED);
    CHECK(res.covering_roas == 1U);
    CHECK(res.matched_index == -1);

    /* Check AS0_BLOCKED reason */
    CHECK(kira_rpki_parse_cidr("203.0.113.0/24", &pfx) == KIRA_RPKI_OK);
    route.family     = pfx.family;
    memcpy(route.prefix, pfx.prefix, 16U);
    route.prefix_len = pfx.prefix_len;
    route.origin_asn = 64510U;
    CHECK(kira_rpki_validate_ex(&tbl, &route, &res) == KIRA_RPKI_OK);
    CHECK(res.state == KIRA_RPKI_INVALID);
    CHECK(res.reason == KIRA_RPKI_REASON_AS0_BLOCKED);

    /* Batch validation */
    kira_rpki_route_t batch[3];
    memset(batch, 0, sizeof(batch));

    CHECK(kira_rpki_parse_cidr("192.0.2.0/24", &pfx) == KIRA_RPKI_OK);
    batch[0].family = pfx.family;
    memcpy(batch[0].prefix, pfx.prefix, 16U);
    batch[0].prefix_len = pfx.prefix_len;
    batch[0].origin_asn = 64500U; /* VALID */

    batch[1] = batch[0];
    batch[1].origin_asn = 64599U; /* INVALID */

    CHECK(kira_rpki_parse_cidr("198.18.0.0/15", &pfx) == KIRA_RPKI_OK);
    batch[2].family = pfx.family;
    memcpy(batch[2].prefix, pfx.prefix, 16U);
    batch[2].prefix_len = pfx.prefix_len;
    batch[2].origin_asn = 64500U; /* NOT_FOUND */

    kira_rpki_state_t states[3];
    kira_rpki_batch_stats_t stats;
    CHECK(kira_rpki_validate_batch(&tbl, batch, 3U, states, &stats) == KIRA_RPKI_OK);
    CHECK(states[0] == KIRA_RPKI_VALID);
    CHECK(states[1] == KIRA_RPKI_INVALID);
    CHECK(states[2] == KIRA_RPKI_NOT_FOUND);
    CHECK(stats.total == 3U && stats.valid == 1U &&
          stats.invalid == 1U && stats.not_found == 1U);

    /* Withdraw ROA and verify route transitions to NOT_FOUND */
    kira_rpki_roa_t withdraw;
    CHECK(kira_rpki_parse_cidr("192.0.2.0/24", &pfx) == KIRA_RPKI_OK);
    withdraw.family     = pfx.family;
    memcpy(withdraw.prefix, pfx.prefix, 16U);
    withdraw.prefix_len = pfx.prefix_len;
    withdraw.max_len    = 24U;
    withdraw.origin_asn = 64500U;

    CHECK(kira_rpki_table_remove(&tbl, &withdraw) == KIRA_RPKI_OK);
    CHECK(kira_rpki_table_count(&tbl) == 1U);
    CHECK(kira_rpki_validate(&tbl, &batch[0]) == KIRA_RPKI_NOT_FOUND);
    CHECK(kira_rpki_table_remove(&tbl, &withdraw) == KIRA_RPKI_ERR_NOT_FOUND);

    /* String helpers */
    CHECK(strcmp(kira_rpki_state_str(KIRA_RPKI_VALID), "VALID") == 0);
    CHECK(strcmp(kira_rpki_state_str(KIRA_RPKI_INVALID), "INVALID") == 0);
    CHECK(strcmp(kira_rpki_state_str(KIRA_RPKI_NOT_FOUND), "NOT_FOUND") == 0);
    CHECK(strcmp(kira_rpki_reason_str(KIRA_RPKI_REASON_AS0_BLOCKED), "AS0_BLOCKED") == 0);

    return 0;
}

int main(void) {
    if (test_parsers_and_canonicalization() != 0) {
        return 1;
    }
    if (test_prefix_covers() != 0) {
        return 1;
    }
    if (test_rfc6811_ipv4_and_ipv6_validation() != 0) {
        return 1;
    }
    if (test_extended_diagnostics_withdraw_and_batch() != 0) {
        return 1;
    }

    printf("PASS: test_bgp_rpki (%d checks: IPv4/IPv6 CIDR cover, RFC 6811 VALID/INVALID/NOT_FOUND, AS0, max_len, MOAS, withdraw, batch)\n",
           g_checks);
    return 0;
}
