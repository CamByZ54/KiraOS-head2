/*
 * Unit tests for Kira-NetGuard 3-zone capability flow-admission engine.
 */

#include "kira_net_iso.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/common/kira_net_iso.c"
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define IPV4_HOST(a, b, c, d) \
    (((uint32_t)(a) << 24U) | ((uint32_t)(b) << 16U) | ((uint32_t)(c) << 8U) | (uint32_t)(d))

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_EQ(actual, expected, msg)                                                      \
    do {                                                                                     \
        long long _a = (long long)(actual);                                                  \
        long long _e = (long long)(expected);                                                \
        if (_a == _e) {                                                                      \
            ++g_pass;                                                                        \
        } else {                                                                             \
            ++g_fail;                                                                        \
            fprintf(stderr, "FAIL: %s (got %lld, expected %lld)\n", (msg), _a, _e);          \
        }                                                                                    \
    } while (0)

static kira_netguard_token_t make_valid_token(uint64_t app_cap_id,
                                              uint32_t zone_mask,
                                              uint32_t cap_flags) {
    kira_netguard_token_t tok;
    memset(&tok, 0, sizeof(tok));
    tok.app_cap_id = app_cap_id;
    for (size_t i = 0U; i < sizeof(tok.binary_sha256); ++i) {
        tok.binary_sha256[i] = (uint8_t)(0xA0U + (i & 0x1FU));
    }
    tok.zone_mask = zone_mask;
    tok.cap_flags = cap_flags;
    return tok;
}

static void test_ipv4_classification(void) {
    /* Loopback 127.0.0.0/8 */
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(127, 0, 0, 1)),
             KIRA_NET_ZONE_LOOPBACK_EXPLICIT, "127.0.0.1 -> loopback");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(127, 255, 255, 254)),
             KIRA_NET_ZONE_LOOPBACK_EXPLICIT, "127.255.255.254 -> loopback");

    /* LAN / RFC1918 / link-local / 0.0.0.0/8 */
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(10, 0, 0, 1)),
             KIRA_NET_ZONE_LAN, "10.0.0.1 -> LAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(172, 16, 0, 1)),
             KIRA_NET_ZONE_LAN, "172.16.0.1 -> LAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(172, 31, 255, 254)),
             KIRA_NET_ZONE_LAN, "172.31.255.254 -> LAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(192, 168, 1, 1)),
             KIRA_NET_ZONE_LAN, "192.168.1.1 -> LAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(169, 254, 169, 254)),
             KIRA_NET_ZONE_LAN, "169.254.169.254 -> LAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(0, 0, 0, 0)),
             KIRA_NET_ZONE_LAN, "0.0.0.0 -> LAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(0, 10, 20, 30)),
             KIRA_NET_ZONE_LAN, "0.10.20.30 -> LAN");

    /* Public WAN boundary checks */
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(172, 15, 255, 255)),
             KIRA_NET_ZONE_WAN, "172.15.255.255 -> WAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(172, 32, 0, 1)),
             KIRA_NET_ZONE_WAN, "172.32.0.1 -> WAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(93, 184, 216, 34)),
             KIRA_NET_ZONE_WAN, "93.184.216.34 -> WAN");
    CHECK_EQ(kira_netguard_classify_ipv4(IPV4_HOST(1, 1, 1, 1)),
             KIRA_NET_ZONE_WAN, "1.1.1.1 -> WAN");
}

static void test_wine_android_default_deny_lan_loopback(void) {
    /* Default Wine/Android compatibility profile: WAN only, no LAN/loopback/DoH/QUIC */
    kira_netguard_token_t compat_tok = make_valid_token(0x1001ULL, KIRA_NET_ZONE_WAN, 0U);

    /* Public HTTPS over TCP is permitted */
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_TCP),
             0, "compat app WAN TCP/443 allowed");

    /* Default-deny LAN and cloud metadata/link-local */
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(192, 168, 1, 1), 80U, KIRA_NET_PROTO_TCP),
             -EPERM, "compat app denied 192.168.1.1");
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(10, 0, 0, 2), 445U, KIRA_NET_PROTO_TCP),
             -EPERM, "compat app denied 10.0.0.2");
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(172, 20, 10, 1), 8080U, KIRA_NET_PROTO_TCP),
             -EPERM, "compat app denied 172.20.10.1");
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(169, 254, 169, 254), 80U, KIRA_NET_PROTO_TCP),
             -EPERM, "compat app denied link-local metadata");
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(0, 0, 0, 0), 80U, KIRA_NET_PROTO_TCP),
             -EPERM, "compat app denied 0.0.0.0");

    /* Default-deny loopback */
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(127, 0, 0, 1), 631U, KIRA_NET_PROTO_TCP),
             -EPERM, "compat app denied loopback CUPS");
    CHECK_EQ(kira_netguard_check_flow(&compat_tok, IPV4_HOST(127, 0, 0, 53), 53U, KIRA_NET_PROTO_UDP),
             -EPERM, "compat app denied loopback resolver");

    /* Explicit LAN capability permits RFC1918 */
    kira_netguard_token_t lan_tok =
        make_valid_token(0x1002ULL, KIRA_NET_ZONE_WAN | KIRA_NET_ZONE_LAN, 0U);
    CHECK_EQ(kira_netguard_check_flow(&lan_tok, IPV4_HOST(192, 168, 1, 50), 8080U, KIRA_NET_PROTO_TCP),
             0, "LAN-authorized app allowed 192.168.1.50");
}

static void test_pinned_loopback_port_allow(void) {
    kira_netguard_token_t tok =
        make_valid_token(0x2001ULL, KIRA_NET_ZONE_LOOPBACK_EXPLICIT, 0U);
    tok.allowed_loopback_ports[0] = 8080U;
    tok.allowed_loopback_ports[1] = 5173U;
    tok.allowed_loopback_count = 2U;

    /* Pinned ports permitted */
    CHECK_EQ(kira_netguard_check_flow(&tok, IPV4_HOST(127, 0, 0, 1), 8080U, KIRA_NET_PROTO_TCP),
             0, "pinned loopback port 8080 allowed");
    CHECK_EQ(kira_netguard_check_flow(&tok, IPV4_HOST(127, 0, 1, 1), 5173U, KIRA_NET_PROTO_TCP),
             0, "pinned loopback port 5173 allowed");

    /* Unpinned ports and port 0 denied */
    CHECK_EQ(kira_netguard_check_flow(&tok, IPV4_HOST(127, 0, 0, 1), 6379U, KIRA_NET_PROTO_TCP),
             -EPERM, "unpinned loopback port 6379 denied");
    CHECK_EQ(kira_netguard_check_flow(&tok, IPV4_HOST(127, 0, 0, 1), 0U, KIRA_NET_PROTO_TCP),
             -EPERM, "loopback port 0 denied even with zeroed slots");

    /* Zone flag absent denies even if port is listed */
    tok.zone_mask = KIRA_NET_ZONE_WAN;
    CHECK_EQ(kira_netguard_check_flow(&tok, IPV4_HOST(127, 0, 0, 1), 8080U, KIRA_NET_PROTO_TCP),
             -EPERM, "loopback denied without KIRA_NET_ZONE_LOOPBACK_EXPLICIT");

    /* Malformed allowed_loopback_count > 4 fails closed */
    tok.zone_mask = KIRA_NET_ZONE_LOOPBACK_EXPLICIT;
    tok.allowed_loopback_count = 5U;
    CHECK_EQ(kira_netguard_check_flow(&tok, IPV4_HOST(127, 0, 0, 1), 8080U, KIRA_NET_PROTO_TCP),
             -EPERM, "loopback count > 4 fails closed");
}

static void test_doh_and_quic_bypass_rejection(void) {
    kira_netguard_token_t base_wan = make_valid_token(0x3001ULL, KIRA_NET_ZONE_WAN, 0U);

    /* Direct UDP/443 QUIC rejected without KIRA_NET_CAP_QUIC */
    CHECK_EQ(kira_netguard_check_flow(&base_wan, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_UDP),
             -EPERM, "UDP/443 QUIC denied without KIRA_NET_CAP_QUIC");

    /* Non-443 UDP to public WAN permitted (e.g. game traffic) */
    CHECK_EQ(kira_netguard_check_flow(&base_wan, IPV4_HOST(93, 184, 216, 34), 27015U, KIRA_NET_PROTO_UDP),
             0, "UDP/27015 public WAN allowed");

    /* Known DoH/DoT resolvers rejected on 443 and 853 without KIRA_NET_CAP_DIRECT_DOH */
    const uint32_t doh_resolvers[5] = {
        IPV4_HOST(1, 1, 1, 1),
        IPV4_HOST(1, 0, 0, 1),
        IPV4_HOST(8, 8, 8, 8),
        IPV4_HOST(8, 8, 4, 4),
        IPV4_HOST(9, 9, 9, 9),
    };
    for (size_t i = 0U; i < 5U; ++i) {
        CHECK_EQ(kira_netguard_check_flow(&base_wan, doh_resolvers[i], 443U, KIRA_NET_PROTO_TCP),
                 -EPERM, "known DoH resolver TCP/443 denied");
        CHECK_EQ(kira_netguard_check_flow(&base_wan, doh_resolvers[i], 853U, KIRA_NET_PROTO_TCP),
                 -EPERM, "known DoH resolver TCP/853 denied");
    }

    /* Granting KIRA_NET_CAP_QUIC allows public QUIC but still blocks DoH over HTTP/3 */
    kira_netguard_token_t quic_tok =
        make_valid_token(0x3002ULL, KIRA_NET_ZONE_WAN, KIRA_NET_CAP_QUIC);
    CHECK_EQ(kira_netguard_check_flow(&quic_tok, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_UDP),
             0, "UDP/443 QUIC allowed with KIRA_NET_CAP_QUIC");
    CHECK_EQ(kira_netguard_check_flow(&quic_tok, IPV4_HOST(1, 1, 1, 1), 443U, KIRA_NET_PROTO_UDP),
             -EPERM, "DoH over QUIC still denied without KIRA_NET_CAP_DIRECT_DOH");

    /* Granting KIRA_NET_CAP_DIRECT_DOH allows TCP DoH/DoT to known resolvers */
    kira_netguard_token_t doh_tok =
        make_valid_token(0x3003ULL, KIRA_NET_ZONE_WAN, KIRA_NET_CAP_DIRECT_DOH);
    CHECK_EQ(kira_netguard_check_flow(&doh_tok, IPV4_HOST(1, 1, 1, 1), 443U, KIRA_NET_PROTO_TCP),
             0, "TCP/443 DoH allowed with KIRA_NET_CAP_DIRECT_DOH");
    CHECK_EQ(kira_netguard_check_flow(&doh_tok, IPV4_HOST(9, 9, 9, 9), 853U, KIRA_NET_PROTO_TCP),
             0, "TCP/853 DoT allowed with KIRA_NET_CAP_DIRECT_DOH");
}

static void test_zero_token_fail_closed(void) {
    /* NULL token */
    CHECK_EQ(kira_netguard_check_flow(NULL, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_TCP),
             -EPERM, "NULL token fails closed");

    /* All-zero token */
    kira_netguard_token_t zero_tok;
    memset(&zero_tok, 0, sizeof(zero_tok));
    CHECK_EQ(kira_netguard_check_flow(&zero_tok, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_TCP),
             -EPERM, "all-zero token fails closed");

    /* Zero app_cap_id with valid digest and full permissions */
    kira_netguard_token_t no_id =
        make_valid_token(0U, KIRA_NET_ZONE_WAN | KIRA_NET_ZONE_LAN, KIRA_NET_CAP_QUIC | KIRA_NET_CAP_DIRECT_DOH);
    CHECK_EQ(kira_netguard_check_flow(&no_id, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_TCP),
             -EPERM, "zero app_cap_id fails closed");

    /* Valid app_cap_id with all-zero binary_sha256 */
    kira_netguard_token_t zero_hash =
        make_valid_token(0x4001ULL, KIRA_NET_ZONE_WAN | KIRA_NET_ZONE_LAN, KIRA_NET_CAP_QUIC | KIRA_NET_CAP_DIRECT_DOH);
    memset(zero_hash.binary_sha256, 0, sizeof(zero_hash.binary_sha256));
    CHECK_EQ(kira_netguard_check_flow(&zero_hash, IPV4_HOST(93, 184, 216, 34), 443U, KIRA_NET_PROTO_TCP),
             -EPERM, "all-zero binary_sha256 fails closed");

    /* Existing kira_net_iso_selftest still passes */
    CHECK_EQ(kira_net_iso_selftest(), 0, "existing kira_net_iso_selftest passes");
}

int main(void) {
    test_ipv4_classification();
    test_wine_android_default_deny_lan_loopback();
    test_pinned_loopback_port_allow();
    test_doh_and_quic_bypass_rejection();
    test_zero_token_fail_closed();

    printf("test_netguard: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
