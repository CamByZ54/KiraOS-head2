#include "kira_horizon_dns.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define KIRA_TEST_NS_PER_SEC 1000000000ULL

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        g_tests_run++;                                                        \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            g_tests_failed++;                                                 \
        }                                                                     \
    } while (0)

static uint32_t host_to_be32(uint32_t v) {
    uint8_t b[4];
    uint32_t out = 0U;
    b[0] = (uint8_t)((v >> 24) & 0xFFU);
    b[1] = (uint8_t)((v >> 16) & 0xFFU);
    b[2] = (uint8_t)((v >> 8) & 0xFFU);
    b[3] = (uint8_t)(v & 0xFFU);
    memcpy(&out, b, sizeof(out));
    return out;
}

static void test_header_size(void) {
    _Static_assert(sizeof(kira_horizon_hdr_t) == 64U, "kira_horizon_hdr_t must be 64B");
    CHECK(sizeof(kira_horizon_hdr_t) == 64U, "kira_horizon_hdr_t is exactly 64 bytes");
    CHECK(KIRA_HORIZON_MAX_ROUTES == 16U, "KIRA_HORIZON_MAX_ROUTES is 16U");
    CHECK(KIRA_HORIZON_CACHE_SLOTS == 256U, "KIRA_HORIZON_CACHE_SLOTS is 256U");
}

static void test_cidr_matching(void) {
    /* /0 matches everything */
    CHECK(kira_horizon_cidr_match(0x00000000U, 0x00000000U, 0U), "/0 matches 0.0.0.0");
    CHECK(kira_horizon_cidr_match(0xFFFFFFFFU, 0x0A000000U, 0U), "/0 matches 255.255.255.255");
    CHECK(kira_horizon_cidr_match(0x08080808U, 0xC0A80100U, 0U), "/0 matches 8.8.8.8");

    /* /8 */
    CHECK(kira_horizon_cidr_match(0x0A000001U, 0x0A000000U, 8U), "10.0.0.1 in 10.0.0.0/8");
    CHECK(kira_horizon_cidr_match(0x0AFFFFFFU, 0x0A000000U, 8U), "10.255.255.255 in 10.0.0.0/8");
    CHECK(!kira_horizon_cidr_match(0x0B000000U, 0x0A000000U, 8U), "11.0.0.0 not in 10.0.0.0/8");

    /* /24 */
    CHECK(kira_horizon_cidr_match(0xC0A80101U, 0xC0A80100U, 24U), "192.168.1.1 in 192.168.1.0/24");
    CHECK(kira_horizon_cidr_match(0xC0A801FEU, 0xC0A80100U, 24U), "192.168.1.254 in 192.168.1.0/24");
    CHECK(!kira_horizon_cidr_match(0xC0A80201U, 0xC0A80100U, 24U), "192.168.2.1 not in 192.168.1.0/24");

    /* /32 */
    CHECK(kira_horizon_cidr_match(0x5DB8D822U, 0x5DB8D822U, 32U), "exact /32 match");
    CHECK(!kira_horizon_cidr_match(0x5DB8D823U, 0x5DB8D822U, 32U), "non-matching /32");

    /* Out-of-range prefix */
    CHECK(!kira_horizon_cidr_match(0x08080808U, 0x08080808U, 33U), "/33 rejected");
    CHECK(!kira_horizon_cidr_match(0x08080808U, 0x08080808U, 255U), "/255 rejected");
}

static void test_rebinding_detection(void) {
    /* RFC 1918 */
    CHECK(kira_horizon_is_rebinding_ip(0x0A000001U), "10.0.0.1 is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0xAC100001U), "172.16.0.1 is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0xAC1FFFFEU), "172.31.255.254 is rebinding");
    CHECK(!kira_horizon_is_rebinding_ip(0xAC0FFFFFU), "172.15.255.255 is public");
    CHECK(!kira_horizon_is_rebinding_ip(0xAC200000U), "172.32.0.0 is public");
    CHECK(kira_horizon_is_rebinding_ip(0xC0A80001U), "192.168.0.1 is rebinding");

    /* Loopback, link-local, CGNAT, 0.0.0.0/8 */
    CHECK(kira_horizon_is_rebinding_ip(0x7F000001U), "127.0.0.1 is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0x7FFFFFFEU), "127.255.255.254 is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0xA9FEA9FEU), "169.254.169.254 is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0x64400001U), "100.64.0.1 (CGNAT) is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0x647FFFFEU), "100.127.255.254 (CGNAT) is rebinding");
    CHECK(!kira_horizon_is_rebinding_ip(0x643FFFFFU), "100.63.255.255 is public");
    CHECK(!kira_horizon_is_rebinding_ip(0x64800000U), "100.128.0.0 is public");
    CHECK(kira_horizon_is_rebinding_ip(0x00000000U), "0.0.0.0 is rebinding");
    CHECK(kira_horizon_is_rebinding_ip(0x00FFFFFFU), "0.255.255.255 is rebinding");

    /* Public IPs */
    CHECK(!kira_horizon_is_rebinding_ip(0x08080808U), "8.8.8.8 is public");
    CHECK(!kira_horizon_is_rebinding_ip(0x01010101U), "1.1.1.1 is public");
    CHECK(!kira_horizon_is_rebinding_ip(0x5DB8D822U), "93.184.216.34 is public");
}

static void test_bailiwick_validation(void) {
    CHECK(kira_horizon_validate_bailiwick("corp.internal", "corp.internal") == 0,
          "exact zone match allowed");
    CHECK(kira_horizon_validate_bailiwick("api.corp.internal", "corp.internal") == 0,
          "strict subdomain allowed");
    CHECK(kira_horizon_validate_bailiwick("a.b.c.corp.internal", "corp.internal") == 0,
          "nested subdomain allowed");
    CHECK(kira_horizon_validate_bailiwick("API.CORP.INTERNAL.", "corp.internal") == 0,
          "case-insensitive and trailing dot allowed");
    CHECK(kira_horizon_validate_bailiwick("evilcorp.internal", "corp.internal") == -EACCES,
          "suffix spoofing rejected with -EACCES");
    CHECK(kira_horizon_validate_bailiwick("internal", "corp.internal") == -EACCES,
          "parent zone rejected with -EACCES");
    CHECK(kira_horizon_validate_bailiwick("other.com", "corp.internal") == -EACCES,
          "unrelated domain rejected with -EACCES");
    CHECK(kira_horizon_validate_bailiwick(NULL, "corp.internal") == -EACCES,
          "NULL qname rejected with -EACCES");
    CHECK(kira_horizon_validate_bailiwick("corp.internal", "") == -EACCES,
          "empty suffix rejected with -EACCES");
}

static void test_resolve_rebinding_and_cache(void) {
    kira_horizon_table_t tbl;
    kira_horizon_cache_t cache;
    kira_egress_lease_t lease;
    int rc;

    memset(&tbl, 0, sizeof(tbl));
    memset(&cache, 0, sizeof(cache));
    tbl.hdr.magic = KIRA_HORIZON_MAGIC;
    tbl.hdr.version = KIRA_HORIZON_VERSION;
    tbl.hdr.horizon_epoch = 42ULL;
    tbl.hdr.route_count = 1U;
    tbl.hdr.default_upstream_ipv4 = 0x01010101U;
    memcpy(tbl.routes[0].suffix, "corp.internal", sizeof("corp.internal"));
    tbl.routes[0].upstream_ipv4 = 0x0A000035U;
    tbl.routes[0].port = 5353U;

    /* Invalid / malformed qnames -> -EINVAL */
    CHECK(kira_horizon_resolve(&tbl, &cache, NULL, 0x08080808U, 60U, 1000ULL, false, &lease) == -EINVAL,
          "NULL qname -> -EINVAL");
    CHECK(kira_horizon_resolve(&tbl, &cache, "", 0x08080808U, 60U, 1000ULL, false, &lease) == -EINVAL,
          "empty qname -> -EINVAL");
    CHECK(kira_horizon_resolve(&tbl, &cache, "bad..example.com", 0x08080808U, 60U, 1000ULL, false, &lease) == -EINVAL,
          "double-dot qname -> -EINVAL");
    CHECK(kira_horizon_resolve(&tbl, &cache, "-bad.example.com", 0x08080808U, 60U, 1000ULL, false, &lease) == -EINVAL,
          "leading-hyphen label -> -EINVAL");
    CHECK(kira_horizon_resolve(&tbl, &cache, "bad host.com", 0x08080808U, 60U, 1000ULL, false, &lease) == -EINVAL,
          "whitespace in qname -> -EINVAL");

    /* Rebinding rejections -> -EACCES */
    CHECK(kira_horizon_resolve(&tbl, &cache, "evil.example.com", 0x0A000005U, 60U, 1000ULL, false, &lease) == -EACCES,
          "RFC 1918 10.0.0.5 rejected on public domain");
    CHECK(kira_horizon_resolve(&tbl, &cache, "evil.example.com", 0x7F000001U, 60U, 1000ULL, false, &lease) == -EACCES,
          "loopback 127.0.0.1 rejected on public domain");
    CHECK(kira_horizon_resolve(&tbl, &cache, "evil.example.com", 0xA9FEA9FEU, 60U, 1000ULL, false, &lease) == -EACCES,
          "link-local 169.254.169.254 rejected on public domain");
    CHECK(kira_horizon_resolve(&tbl, &cache, "evil.example.com", 0xC0A80101U, 60U, 1000ULL, true, &lease) == -EACCES,
          "private IP rejected even with allow_private_suffix=true when no route matches");
    CHECK(kira_horizon_resolve(&tbl, &cache, "svc.corp.internal", 0x0A010203U, 60U, 1000ULL, false, &lease) == -EACCES,
          "private IP rejected when allow_private_suffix=false");

    /* Private suffix allowed when route matches and allow_private_suffix=true */
    rc = kira_horizon_resolve(&tbl, &cache, "svc.corp.internal", 0x0A010203U, 3600U, 5000ULL, true, &lease);
    CHECK(rc == 0, "matching private suffix resolves cleanly");
    CHECK(lease.dst_ipv4_be == host_to_be32(0x0A010203U), "lease IPv4 in network byte order");
    CHECK(lease.dst_port == 5353U, "lease inherits matched route port");
    CHECK(lease.lease_expires_ns == 5000ULL + (300ULL * KIRA_TEST_NS_PER_SEC), "TTL clamped to 300s");
    CHECK(lease.horizon_epoch == 42ULL, "lease tagged with horizon_epoch 42");
    CHECK(!lease.allow_raw_ip, "allow_raw_ip defaults to false");
    CHECK(cache.count == 1U, "cache count incremented to 1");

    /* Cache hit on same epoch */
    rc = kira_horizon_resolve(&tbl, &cache, "SVC.CORP.INTERNAL", 0x0A090909U, 30U, 6000ULL, true, &lease);
    CHECK(rc == 0, "cache hit returns 0");
    CHECK(lease.dst_ipv4_be == host_to_be32(0x0A010203U), "cache hit returns cached IP");
    CHECK(lease.lease_expires_ns == 5000ULL + (300ULL * KIRA_TEST_NS_PER_SEC), "cache hit preserves expiry");
    CHECK(cache.count == 1U, "cache hit does not duplicate slot");

    /* Epoch invalidation */
    tbl.hdr.horizon_epoch = 43ULL;
    rc = kira_horizon_resolve(&tbl, &cache, "svc.corp.internal", 0x0A090909U, 30U, 7000ULL, true, &lease);
    CHECK(rc == 0, "epoch-invalidated resolution succeeds");
    CHECK(lease.dst_ipv4_be == host_to_be32(0x0A090909U), "epoch bump refreshes IP");
    CHECK(lease.lease_expires_ns == 7000ULL + (30ULL * KIRA_TEST_NS_PER_SEC), "new TTL applied after epoch bump");
    CHECK(lease.horizon_epoch == 43ULL, "lease updated to epoch 43");
    CHECK(cache.count == 1U, "stale slot reused in place");

    /* Public domain resolution + expiry */
    rc = kira_horizon_resolve(&tbl, &cache, "example.com", 0x5DB8D822U, 10U, 10000ULL, false, &lease);
    CHECK(rc == 0, "public domain resolves");
    CHECK(cache.count == 2U, "cache count is 2");
    rc = kira_horizon_resolve(&tbl, &cache, "example.com", 0x08080808U, 20U,
                              10000ULL + (10ULL * KIRA_TEST_NS_PER_SEC), false, &lease);
    CHECK(rc == 0, "expired cache entry refreshed");
    CHECK(lease.dst_ipv4_be == host_to_be32(0x08080808U), "expired entry updated with new IP");
    CHECK(cache.count == 2U, "expired slot reused in place");
}

static void test_selftest(void) {
    CHECK(kira_horizon_selftest() == 0, "kira_horizon_selftest() == 0");
}

int main(void) {
    test_header_size();
    test_cidr_matching();
    test_rebinding_detection();
    test_bailiwick_validation();
    test_resolve_rebinding_and_cache();
    test_selftest();

    if (g_tests_failed != 0) {
        fprintf(stderr, "HorizonDNS tests FAILED: %d/%d failed\n", g_tests_failed, g_tests_run);
        return 1;
    }

    printf("HorizonDNS tests PASSED: %d/%d assertions\n", g_tests_run, g_tests_run);
    return 0;
}
