#include "kira_route.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a); \
    long long _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U32(a, b) do { \
    unsigned long _va = (unsigned long)(a); \
    unsigned long _vb = (unsigned long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (0x%08lX) != %s (0x%08lX)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    const char *_sa = (a); \
    const char *_sb = (b); \
    if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) { \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n", \
                __FILE__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
        g_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_failed; \
    fn(); \
    if (g_failed == _before) { \
        g_passed++; \
    } \
} while (0)

static const char *SAMPLE_PROC_ROUTE =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
    "eth0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t1500\t0\t0\n"
    "eth0\t0000000A\t00000000\t0001\t0\t0\t50\t000000FF\t0\t0\t0\n"
    "wg0\t00000A0A\t00000000\t0001\t0\t0\t200\t0000FFFF\t1420\t0\t0\n"
    "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
    "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"
    "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
    "eth0\t08080808\t01000A0A\t0007\t0\t0\t10\tFFFFFFFF\t0\t0\t0\n"
    "eth1\t0002A8C0\t0101A8C0\t0002\t0\t0\t1\t00FFFFFF\t0\t0\t0\n";

static void test_le_hex_decode_and_roundtrip(void) {
    uint32_t ip = 0U;
    char buf[32];

    /* 192.168.1.0 -> 0001A8C0 */
    ASSERT_EQ_INT(kira_route_decode_le_hex("0001A8C0", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0xC0A80100U);
    ASSERT_EQ_INT(kira_route_format_ipv4(ip, buf, sizeof(buf)), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(buf, "192.168.1.0");
    ASSERT_EQ_U32(kira_route_ipv4_to_le_u32(ip), 0x0001A8C0U);

    /* 192.168.1.254 -> FE01A8C0 */
    ASSERT_EQ_INT(kira_route_decode_le_hex("fe01a8c0", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0xC0A801FEU);
    ASSERT_EQ_INT(kira_route_format_ipv4(ip, buf, sizeof(buf)), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(buf, "192.168.1.254");

    /* 255.255.240.0 -> 00F0FFFF */
    ASSERT_EQ_INT(kira_route_decode_le_hex("00F0FFFF", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0xFFFFF000U);

    /* 0.0.0.0 -> 00000000 */
    ASSERT_EQ_INT(kira_route_decode_le_hex("00000000", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0x00000000U);

    /* Invalid hex inputs */
    ASSERT_EQ_INT(kira_route_decode_le_hex("0001A8C", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_decode_le_hex("0001A8C00", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_decode_le_hex("0001G8C0", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_decode_le_hex(NULL, &ip), KIRA_ROUTE_ERR_INVALID);
}

static void test_mask_and_prefix_len(void) {
    uint8_t plen = 255U;

    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0x00000000U, &plen), KIRA_ROUTE_OK);
    ASSERT_EQ_INT(plen, 0);
    ASSERT_EQ_U32(kira_route_prefix_len_to_mask(0U), 0x00000000U);

    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0xFF000000U, &plen), KIRA_ROUTE_OK);
    ASSERT_EQ_INT(plen, 8);
    ASSERT_EQ_U32(kira_route_prefix_len_to_mask(8U), 0xFF000000U);

    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0xFFFFF000U, &plen), KIRA_ROUTE_OK);
    ASSERT_EQ_INT(plen, 20);
    ASSERT_EQ_U32(kira_route_prefix_len_to_mask(20U), 0xFFFFF000U);

    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0xFFFFFF00U, &plen), KIRA_ROUTE_OK);
    ASSERT_EQ_INT(plen, 24);
    ASSERT_EQ_U32(kira_route_prefix_len_to_mask(24U), 0xFFFFFF00U);

    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0xFFFFFFFFU, &plen), KIRA_ROUTE_OK);
    ASSERT_EQ_INT(plen, 32);
    ASSERT_EQ_U32(kira_route_prefix_len_to_mask(32U), 0xFFFFFFFFU);

    /* Non-contiguous masks must fail */
    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0xFF00FF00U, &plen), KIRA_ROUTE_ERR_INVALID);
    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0x00FFFFFFU, &plen), KIRA_ROUTE_ERR_INVALID);
    ASSERT_EQ_INT(kira_route_mask_to_prefix_len(0x80000001U, &plen), KIRA_ROUTE_ERR_INVALID);
}

static void test_ipv4_parse_and_format(void) {
    uint32_t ip = 0U;
    char buf[32];

    ASSERT_EQ_INT(kira_route_parse_ipv4("10.10.0.1", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0x0A0A0001U);
    ASSERT_EQ_INT(kira_route_format_ipv4(ip, buf, sizeof(buf)), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(buf, "10.10.0.1");

    ASSERT_EQ_INT(kira_route_parse_ipv4("0.0.0.0", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0x00000000U);
    ASSERT_EQ_INT(kira_route_parse_ipv4("255.255.255.255", &ip), KIRA_ROUTE_OK);
    ASSERT_EQ_U32(ip, 0xFFFFFFFFU);

    /* Reject malformed dotted quads */
    ASSERT_EQ_INT(kira_route_parse_ipv4("256.0.0.1", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_parse_ipv4("192.168.01.1", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_parse_ipv4("192.168.1", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_parse_ipv4("192.168.1.1.1", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_parse_ipv4("192.168.1.1 ", &ip), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_route_parse_ipv4("", &ip), KIRA_ROUTE_ERR_INVALID);

    /* Flag formatting */
    ASSERT_EQ_INT(kira_route_format_flags(KIRA_ROUTE_FLAG_UP | KIRA_ROUTE_FLAG_GATEWAY | KIRA_ROUTE_FLAG_HOST,
                                          buf, sizeof(buf)), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(buf, "UGH");
}

static void test_parse_buffer_and_default_gateway(void) {
    kira_route_table_t table;
    int rc = kira_route_parse_buffer(SAMPLE_PROC_ROUTE, strlen(SAMPLE_PROC_ROUTE), &table);
    ASSERT_EQ_INT(rc, KIRA_ROUTE_OK);
    ASSERT_EQ_INT(table.count, 9);

    /* Default gateway should select eth0 (metric 100) over wlan0 (metric 600) */
    kira_route_entry_t gw;
    rc = kira_route_find_default_gateway(&table, &gw);
    ASSERT_EQ_INT(rc, KIRA_ROUTE_OK);
    ASSERT_STR_EQ(gw.iface, "eth0");
    ASSERT_EQ_U32(gw.destination, 0x00000000U);
    ASSERT_EQ_U32(gw.mask, 0x00000000U);
    ASSERT_EQ_U32(gw.gateway, 0xC0A801FEU); /* 192.168.1.254 */
    ASSERT_EQ_U32(gw.metric, 100U);
    ASSERT_EQ_U32(gw.mtu, 1500U);
    ASSERT_EQ_INT(gw.prefix_len, 0);
    ASSERT_TRUE(gw.is_default);
    ASSERT_TRUE(gw.has_gateway);
    ASSERT_TRUE(gw.is_up);
}

static void test_longest_prefix_match_and_metric_tiebreak(void) {
    kira_route_table_t table;
    ASSERT_EQ_INT(kira_route_parse_buffer(SAMPLE_PROC_ROUTE, strlen(SAMPLE_PROC_ROUTE), &table), KIRA_ROUTE_OK);

    kira_route_match_t m;
    char hop[32];

    /* 1. Host route /32 beats default /0 for 8.8.8.8 */
    ASSERT_EQ_INT(kira_route_match_str(&table, "8.8.8.8", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "eth0");
    ASSERT_EQ_INT(m.route.prefix_len, 32);
    ASSERT_EQ_U32(m.next_hop, 0x0A0A0001U); /* 10.10.0.1 */
    ASSERT_TRUE(!m.is_direct);

    /* 2. Overlapping /16 (wg0, metric 200) beats /8 (eth0, metric 50) for 10.10.5.42 */
    ASSERT_EQ_INT(kira_route_match_str(&table, "10.10.5.42", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "wg0");
    ASSERT_EQ_INT(m.route.prefix_len, 16);
    ASSERT_EQ_U32(m.route.metric, 200U);
    ASSERT_TRUE(m.is_direct);
    ASSERT_EQ_U32(m.next_hop, 0x0A0A052AU);

    /* 3. Non-wg0 10.x.x.x falls back to /8 on eth0 */
    ASSERT_EQ_INT(kira_route_match_str(&table, "10.20.30.40", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "eth0");
    ASSERT_EQ_INT(m.route.prefix_len, 8);
    ASSERT_TRUE(m.is_direct);

    /* 4. Equal-prefix /24 tie-break: eth0 (metric 100) beats wlan0 (metric 600) */
    ASSERT_EQ_INT(kira_route_match_str(&table, "192.168.1.55", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "eth0");
    ASSERT_EQ_INT(m.route.prefix_len, 24);
    ASSERT_EQ_U32(m.route.metric, 100U);
    ASSERT_TRUE(m.is_direct);

    /* 5. Inactive route (eth1 192.168.2.0/24 lacks RTF_UP) must be ignored -> default gateway */
    ASSERT_EQ_INT(kira_route_match_str(&table, "192.168.2.99", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "eth0");
    ASSERT_EQ_INT(m.route.prefix_len, 0);
    ASSERT_TRUE(!m.is_direct);
    ASSERT_EQ_INT(kira_route_format_ipv4(m.next_hop, hop, sizeof(hop)), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(hop, "192.168.1.254");

    /* 6. Docker bridge 172.17.0.2 -> docker0 /16 */
    ASSERT_EQ_INT(kira_route_match_str(&table, "172.17.0.2", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "docker0");
    ASSERT_EQ_INT(m.route.prefix_len, 16);

    /* 7. Public internet 1.1.1.1 -> default gateway eth0 (metric 100) */
    ASSERT_EQ_INT(kira_route_match_str(&table, "1.1.1.1", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "eth0");
    ASSERT_EQ_INT(m.route.prefix_len, 0);
    ASSERT_EQ_U32(m.next_hop, 0xC0A801FEU);
}

static void test_configurable_file_loading(void) {
    const char *tmp_path = "/tmp/kira_route_test_fixture.proc";
    FILE *fp = fopen(tmp_path, "wb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_TRUE(fwrite(SAMPLE_PROC_ROUTE, 1U, strlen(SAMPLE_PROC_ROUTE), fp) == strlen(SAMPLE_PROC_ROUTE));
    fclose(fp);

    kira_route_table_t table;
    int rc = kira_route_load_file(tmp_path, &table);
    (void)remove(tmp_path);

    ASSERT_EQ_INT(rc, KIRA_ROUTE_OK);
    ASSERT_EQ_INT(table.count, 9);

    kira_route_entry_t gw;
    ASSERT_EQ_INT(kira_route_find_default_gateway(&table, &gw), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(gw.iface, "eth0");
    ASSERT_EQ_U32(gw.gateway, 0xC0A801FEU);

    /* Missing file must return KIRA_ROUTE_ERR_IO */
    ASSERT_EQ_INT(kira_route_load_file("/tmp/kira_route_does_not_exist_99999", &table), KIRA_ROUTE_ERR_IO);
}

static void test_live_proc_net_route(void) {
    kira_route_table_t table;
    int rc = kira_route_load_file(NULL, &table);
    ASSERT_EQ_INT(rc, KIRA_ROUTE_OK);

    /* On Linux, /proc/net/route parses cleanly; if entries exist, verify invariants */
    for (size_t i = 0; i < table.count; i++) {
        const kira_route_entry_t *e = &table.entries[i];
        ASSERT_TRUE(e->iface[0] != '\0');
        ASSERT_TRUE(e->prefix_len <= 32U);
        ASSERT_EQ_U32(kira_route_prefix_len_to_mask(e->prefix_len), e->mask);
    }

    if (table.count > 0U) {
        kira_route_entry_t def_route;
        int drc = kira_route_find_default_route(&table, &def_route);
        if (drc == KIRA_ROUTE_OK) {
            ASSERT_TRUE(def_route.is_default);
            ASSERT_TRUE(def_route.is_up);
        }
    }
}

static void test_no_default_and_error_handling(void) {
    const char *no_default_fixture =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";

    kira_route_table_t table;
    ASSERT_EQ_INT(kira_route_parse_buffer(no_default_fixture, strlen(no_default_fixture), &table), KIRA_ROUTE_OK);

    kira_route_entry_t gw;
    ASSERT_EQ_INT(kira_route_find_default_gateway(&table, &gw), KIRA_ROUTE_ERR_NOT_FOUND);
    ASSERT_EQ_INT(kira_route_find_default_route(&table, &gw), KIRA_ROUTE_ERR_NOT_FOUND);

    kira_route_match_t m;
    ASSERT_EQ_INT(kira_route_match_str(&table, "192.168.1.42", &m), KIRA_ROUTE_OK);
    ASSERT_EQ_INT(kira_route_match_str(&table, "8.8.4.4", &m), KIRA_ROUTE_ERR_NOT_FOUND);

    /* Malformed column count */
    const char *bad_cols =
        "Iface\tDestination\tGateway\n"
        "eth0\t0001A8C0\t00000000\n";
    ASSERT_EQ_INT(kira_route_parse_buffer(bad_cols, strlen(bad_cols), &table), KIRA_ROUTE_ERR_SYNTAX);
    ASSERT_TRUE(table.error_msg[0] != '\0');

    /* Non-contiguous netmask in procfs text (00FF00FF -> 255.0.255.0) */
    const char *bad_mask =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FF00FF\t0\t0\t0\n";
    ASSERT_EQ_INT(kira_route_parse_buffer(bad_mask, strlen(bad_mask), &table), KIRA_ROUTE_ERR_SYNTAX);

    /* Error strings */
    ASSERT_STR_EQ(kira_route_strerror(KIRA_ROUTE_OK), "ok");
    ASSERT_STR_EQ(kira_route_strerror(KIRA_ROUTE_ERR_NOT_FOUND), "route not found");
}

static void test_programmatic_add_and_tiebreak_order(void) {
    kira_route_table_t table;
    kira_route_table_init(&table);

    kira_route_entry_t e1;
    memset(&e1, 0, sizeof(e1));
    snprintf(e1.iface, sizeof(e1.iface), "enp1s0");
    e1.destination = 0xAC100000U; /* 172.16.0.0 */
    e1.gateway = 0xC0A80101U;     /* 192.168.1.1 */
    e1.mask = 0xFFFF0000U;        /* /16 */
    e1.flags = KIRA_ROUTE_FLAG_UP | KIRA_ROUTE_FLAG_GATEWAY;
    e1.metric = 50U;
    ASSERT_EQ_INT(kira_route_add_entry(&table, &e1), KIRA_ROUTE_OK);

    /* Same prefix and same metric: first entry should win deterministically */
    kira_route_entry_t e2 = e1;
    snprintf(e2.iface, sizeof(e2.iface), "enp2s0");
    e2.gateway = 0xC0A80102U;
    ASSERT_EQ_INT(kira_route_add_entry(&table, &e2), KIRA_ROUTE_OK);

    kira_route_match_t m;
    ASSERT_EQ_INT(kira_route_match_str(&table, "172.16.9.8", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "enp1s0");
    ASSERT_EQ_U32(m.next_hop, 0xC0A80101U);

    /* Add a /20 with higher metric (500): /20 must beat /16 despite higher metric */
    kira_route_entry_t e3 = e1;
    snprintf(e3.iface, sizeof(e3.iface), "tun0");
    e3.destination = 0xAC100000U; /* 172.16.0.0/20 covers 172.16.0.0 - 172.16.15.255 */
    e3.gateway = 0U;
    e3.mask = 0xFFFFF000U;
    e3.flags = KIRA_ROUTE_FLAG_UP;
    e3.metric = 500U;
    ASSERT_EQ_INT(kira_route_add_entry(&table, &e3), KIRA_ROUTE_OK);

    ASSERT_EQ_INT(kira_route_match_str(&table, "172.16.9.8", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "tun0");
    ASSERT_EQ_INT(m.route.prefix_len, 20);
    ASSERT_TRUE(m.is_direct);

    /* 172.16.16.1 is outside /20 -> falls back to enp1s0 /16 */
    ASSERT_EQ_INT(kira_route_match_str(&table, "172.16.16.1", &m), KIRA_ROUTE_OK);
    ASSERT_STR_EQ(m.route.iface, "enp1s0");
    ASSERT_EQ_INT(m.route.prefix_len, 16);
}

int main(void) {
    RUN_TEST(test_le_hex_decode_and_roundtrip);
    RUN_TEST(test_mask_and_prefix_len);
    RUN_TEST(test_ipv4_parse_and_format);
    RUN_TEST(test_parse_buffer_and_default_gateway);
    RUN_TEST(test_longest_prefix_match_and_metric_tiebreak);
    RUN_TEST(test_configurable_file_loading);
    RUN_TEST(test_live_proc_net_route);
    RUN_TEST(test_no_default_and_error_handling);
    RUN_TEST(test_programmatic_add_and_tiebreak_order);

    printf("test_route: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
