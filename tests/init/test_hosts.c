#include "kira_hosts.h"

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

#define ASSERT_FALSE(cond) ASSERT_TRUE(!(cond))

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
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

static void test_parse_addr_ipv4_and_ipv6(void) {
    kira_hosts_addr_t addr;

    /* Valid IPv4 */
    ASSERT_EQ_INT(kira_hosts_parse_addr("127.0.0.1", &addr), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(addr.family, KIRA_HOSTS_AF_IPV4);
    ASSERT_STR_EQ(addr.text, "127.0.0.1");
    ASSERT_TRUE(kira_hosts_addr_is_loopback(&addr));
    ASSERT_FALSE(kira_hosts_addr_is_sinkhole(&addr));

    ASSERT_EQ_INT(kira_hosts_parse_addr("0.0.0.0", &addr), KIRA_HOSTS_OK);
    ASSERT_TRUE(kira_hosts_addr_is_sinkhole(&addr));
    ASSERT_FALSE(kira_hosts_addr_is_loopback(&addr));

    /* Valid IPv6 & RFC 5952 canonicalization */
    ASSERT_EQ_INT(kira_hosts_parse_addr("::1", &addr), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(addr.family, KIRA_HOSTS_AF_IPV6);
    ASSERT_STR_EQ(addr.text, "::1");
    ASSERT_TRUE(kira_hosts_addr_is_loopback(&addr));
    ASSERT_FALSE(kira_hosts_addr_is_sinkhole(&addr));

    ASSERT_EQ_INT(kira_hosts_parse_addr("2001:0DB8:0000:0000:0000:0000:0000:0001", &addr),
                  KIRA_HOSTS_OK);
    ASSERT_STR_EQ(addr.text, "2001:db8::1");

    ASSERT_EQ_INT(kira_hosts_parse_addr("0:0:0:0:0:0:0:0", &addr), KIRA_HOSTS_OK);
    ASSERT_STR_EQ(addr.text, "::");
    ASSERT_TRUE(kira_hosts_addr_is_sinkhole(&addr));

    ASSERT_EQ_INT(kira_hosts_parse_addr("::0", &addr), KIRA_HOSTS_OK);
    ASSERT_STR_EQ(addr.text, "::");
    ASSERT_TRUE(kira_hosts_addr_is_sinkhole(&addr));

    /* IPv6 with embedded IPv4 */
    ASSERT_EQ_INT(kira_hosts_parse_addr("::ffff:192.0.2.128", &addr), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(addr.family, KIRA_HOSTS_AF_IPV6);
    ASSERT_EQ_INT(addr.bytes[12], 192);
    ASSERT_EQ_INT(addr.bytes[13], 0);
    ASSERT_EQ_INT(addr.bytes[14], 2);
    ASSERT_EQ_INT(addr.bytes[15], 128);

    /* IPv6 link-local with zone ID */
    ASSERT_EQ_INT(kira_hosts_parse_addr("fe80::1%eth0", &addr), KIRA_HOSTS_OK);
    ASSERT_STR_EQ(addr.zone, "eth0");
    ASSERT_STR_EQ(addr.text, "fe80::1%eth0");

    /* Invalid addresses */
    ASSERT_EQ_INT(kira_hosts_parse_addr("256.0.0.1", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("01.2.3.4", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("1.2.3", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("127.0.0.1%eth0", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("2001::db8::1", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("12345::1", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("fe80::1%", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_parse_addr("2001:db8:", &addr), KIRA_HOSTS_ERR_BAD_ADDR);
}

static void test_parse_standard_hosts_and_aliases(void) {
    const char *sample =
        "# KiraOS v1.7.0 /etc/hosts\r\n"
        "\r\n"
        "   # Indented comment\n"
        "127.0.0.1\tlocalhost localhost.localdomain kira-box # loopback\n"
        "::1       localhost ip6-localhost ip6-loopback\r\n"
        "10.42.0.10  api.kira.local   API-PRIMARY   gw.kira.local.\n"
        "2001:db8::42 api.kira.local\n"
        "0.0.0.0     ads.tracker.example telemetry.bad.example # adblock\n"
        "::          ipv6-ads.tracker.example\n"
        "0:0:0:0:0:0:0:0 fullzero-ads.example\n";

    kira_hosts_table_t tbl;
    ASSERT_EQ_INT(kira_hosts_parse_string(sample, &tbl), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(tbl.count, 7);
    ASSERT_EQ_INT(tbl.ipv4_count, 3);
    ASSERT_EQ_INT(tbl.ipv6_count, 4);
    ASSERT_EQ_INT(tbl.sinkhole_count, 3);
    ASSERT_EQ_INT(tbl.override_count, 0);

    /* Check aliases on first entry */
    ASSERT_EQ_INT(tbl.entries[0].name_count, 3);
    ASSERT_STR_EQ(tbl.entries[0].names[0], "localhost");
    ASSERT_STR_EQ(tbl.entries[0].names[1], "localhost.localdomain");
    ASSERT_STR_EQ(tbl.entries[0].names[2], "kira-box");
    ASSERT_EQ_INT(tbl.entries[0].line_number, 4);
    ASSERT_TRUE(tbl.entries[0].is_loopback);
    ASSERT_FALSE(tbl.entries[0].is_sinkhole);

    /* Trailing dot was normalized */
    ASSERT_STR_EQ(tbl.entries[2].names[2], "gw.kira.local");
}

static void test_case_insensitive_lookup_and_dual_stack(void) {
    const char *sample =
        "127.0.0.1   localhost kira-host\n"
        "::1         localhost ip6-localhost\n"
        "10.0.0.50   App.Kira.Internal svc-edge\n"
        "2001:db8::50 app.kira.internal\n";

    kira_hosts_table_t tbl;
    ASSERT_EQ_INT(kira_hosts_parse_string(sample, &tbl), KIRA_HOSTS_OK);

    kira_hosts_lookup_result_t res;

    /* Case-insensitive + trailing dot */
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "APP.KIRA.INTERNAL.", KIRA_HOSTS_AF_UNSPEC, &res),
                  KIRA_HOSTS_OK);
    ASSERT_TRUE(res.found);
    ASSERT_FALSE(res.is_sinkholed);
    ASSERT_FALSE(res.is_override);
    ASSERT_STR_EQ(res.addr.text, "10.0.0.50");
    ASSERT_STR_EQ(res.canonical_name, "App.Kira.Internal");
    ASSERT_EQ_INT(res.addr_count, 2);
    ASSERT_STR_EQ(res.all_addrs[0].text, "10.0.0.50");
    ASSERT_STR_EQ(res.all_addrs[1].text, "2001:db8::50");

    /* Alias lookup (case-insensitive) */
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "SVC-EDGE", KIRA_HOSTS_AF_IPV4, &res), KIRA_HOSTS_OK);
    ASSERT_STR_EQ(res.addr.text, "10.0.0.50");
    ASSERT_STR_EQ(res.canonical_name, "App.Kira.Internal");

    /* IPv6-only filter */
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "LOCALHOST", KIRA_HOSTS_AF_IPV6, &res), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(res.addr.family, KIRA_HOSTS_AF_IPV6);
    ASSERT_STR_EQ(res.addr.text, "::1");
    ASSERT_EQ_INT(res.addr_count, 1);

    /* Missing hostname */
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "does-not-exist.local", KIRA_HOSTS_AF_UNSPEC, &res),
                  KIRA_HOSTS_ERR_NOT_FOUND);
    ASSERT_FALSE(res.found);
}

static void test_sinkhole_detection_and_management(void) {
    const char *sample =
        "127.0.0.1 localhost\n"
        "0.0.0.0   doubleclick.net adservice.google.example\n"
        "::        v6tracker.example\n"
        "0000:0000::0000 expanded-sinkhole.example\n"
        "93.184.216.34   example.com\n";

    kira_hosts_table_t tbl;
    ASSERT_EQ_INT(kira_hosts_parse_string(sample, &tbl), KIRA_HOSTS_OK);

    ASSERT_FALSE(kira_hosts_is_sinkholed(&tbl, "localhost"));
    ASSERT_FALSE(kira_hosts_is_sinkholed(&tbl, "example.com"));
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "DOUBLECLICK.NET"));
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "AdService.Google.Example"));
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "v6tracker.example"));
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "EXPANDED-SINKHOLE.EXAMPLE"));
    ASSERT_FALSE(kira_hosts_is_sinkholed(&tbl, "unknown.example"));

    /* Dynamically sinkhole example.com dual-stack (overrides 93.184.216.34) */
    ASSERT_EQ_INT(kira_hosts_add_sinkhole(&tbl, "example.com", KIRA_HOSTS_AF_UNSPEC),
                  KIRA_HOSTS_OK);
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "EXAMPLE.COM"));

    kira_hosts_lookup_result_t res;
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "example.com", KIRA_HOSTS_AF_IPV4, &res), KIRA_HOSTS_OK);
    ASSERT_TRUE(res.is_sinkholed);
    ASSERT_TRUE(res.is_override);
    ASSERT_STR_EQ(res.addr.text, "0.0.0.0");

    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "example.com", KIRA_HOSTS_AF_IPV6, &res), KIRA_HOSTS_OK);
    ASSERT_TRUE(res.is_sinkholed);
    ASSERT_TRUE(res.is_override);
    ASSERT_STR_EQ(res.addr.text, "::");

    /* Remove sinkhole override -> restores base /etc/hosts entry */
    ASSERT_EQ_INT(kira_hosts_remove_override(&tbl, "EXAMPLE.COM", KIRA_HOSTS_AF_UNSPEC),
                  KIRA_HOSTS_OK);
    ASSERT_FALSE(kira_hosts_is_sinkholed(&tbl, "example.com"));
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "example.com", KIRA_HOSTS_AF_IPV4, &res), KIRA_HOSTS_OK);
    ASSERT_FALSE(res.is_override);
    ASSERT_STR_EQ(res.addr.text, "93.184.216.34");
}

static void test_local_overrides_precedence_update_and_clear(void) {
    const char *sample =
        "10.0.0.1  dev.kira.local\n"
        "0.0.0.0   blocked-in-file.example\n";

    kira_hosts_table_t tbl;
    ASSERT_EQ_INT(kira_hosts_parse_string(sample, &tbl), KIRA_HOSTS_OK);

    /* Override dev.kira.local IPv4 */
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "192.168.50.10", "dev.kira.local"), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(tbl.override_count, 1);

    kira_hosts_lookup_result_t res;
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "dev.kira.local", KIRA_HOSTS_AF_IPV4, &res),
                  KIRA_HOSTS_OK);
    ASSERT_TRUE(res.is_override);
    ASSERT_STR_EQ(res.addr.text, "192.168.50.10");

    /* Update same override in place (should not grow override_count) */
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "192.168.50.99", "DEV.KIRA.LOCAL"), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(tbl.override_count, 1);
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "dev.kira.local", KIRA_HOSTS_AF_IPV4, &res),
                  KIRA_HOSTS_OK);
    ASSERT_STR_EQ(res.addr.text, "192.168.50.99");

    /* Unblock a file-sinkholed host via local override */
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "blocked-in-file.example"));
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "203.0.113.7", "blocked-in-file.example"),
                  KIRA_HOSTS_OK);
    ASSERT_FALSE(kira_hosts_is_sinkholed(&tbl, "blocked-in-file.example"));
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "blocked-in-file.example", KIRA_HOSTS_AF_IPV4, &res),
                  KIRA_HOSTS_OK);
    ASSERT_STR_EQ(res.addr.text, "203.0.113.7");

    /* Multi-alias override and partial alias removal */
    const char *aliases[2] = { "staging.kira.local", "stg.kira.local" };
    ASSERT_EQ_INT(kira_hosts_add_override_aliases(&tbl, "10.99.0.5", aliases, 2), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(kira_hosts_remove_override(&tbl, "stg.kira.local", KIRA_HOSTS_AF_UNSPEC),
                  KIRA_HOSTS_OK);
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "stg.kira.local", KIRA_HOSTS_AF_UNSPEC, &res),
                  KIRA_HOSTS_ERR_NOT_FOUND);
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "staging.kira.local", KIRA_HOSTS_AF_UNSPEC, &res),
                  KIRA_HOSTS_OK);
    ASSERT_STR_EQ(res.addr.text, "10.99.0.5");

    /* Clear all overrides preserves base file entries */
    kira_hosts_clear_overrides(&tbl);
    ASSERT_EQ_INT(tbl.override_count, 0);
    ASSERT_EQ_INT(tbl.count, 2);
    ASSERT_TRUE(kira_hosts_is_sinkholed(&tbl, "blocked-in-file.example"));
    ASSERT_EQ_INT(kira_hosts_lookup(&tbl, "dev.kira.local", KIRA_HOSTS_AF_IPV4, &res),
                  KIRA_HOSTS_OK);
    ASSERT_FALSE(res.is_override);
    ASSERT_STR_EQ(res.addr.text, "10.0.0.1");
}

static void test_reverse_lookup_format_and_file_io(void) {
    kira_hosts_table_t tbl;
    ASSERT_EQ_INT(kira_hosts_parse_string(
        "127.0.0.1 localhost\n"
        "2001:0db8::100 kira-node\n", &tbl), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "10.1.2.3", "override.local"), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(kira_hosts_add_sinkhole(&tbl, "ads.local", KIRA_HOSTS_AF_IPV4), KIRA_HOSTS_OK);

    /* Reverse lookup matches canonical IPv6 regardless of input formatting */
    char name[KIRA_HOSTS_NAME_MAX];
    ASSERT_EQ_INT(kira_hosts_reverse_lookup(&tbl, "2001:DB8:0:0:0:0:0:100", name, sizeof(name)),
                  KIRA_HOSTS_OK);
    ASSERT_STR_EQ(name, "kira-node");

    /* Override wins reverse lookup too */
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "127.0.0.1", "custom-loopback"), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(kira_hosts_reverse_lookup(&tbl, "127.0.0.1", name, sizeof(name)),
                  KIRA_HOSTS_OK);
    ASSERT_STR_EQ(name, "custom-loopback");

    /* Format -> write temp file -> parse_file round-trip */
    char formatted[2048];
    size_t out_len = 0;
    ASSERT_EQ_INT(kira_hosts_format(&tbl, formatted, sizeof(formatted), &out_len), KIRA_HOSTS_OK);
    ASSERT_TRUE(out_len > 0);
    ASSERT_TRUE(strstr(formatted, "kira-override") != NULL);
    ASSERT_TRUE(strstr(formatted, "kira-sinkhole") != NULL);

    const char *tmp_path = "/tmp/kira_hosts_test_roundtrip.hosts";
    FILE *fp = fopen(tmp_path, "wb");
    ASSERT_TRUE(fp != NULL);
    ASSERT_EQ_INT(fwrite(formatted, 1, out_len, fp), (long long)out_len);
    fclose(fp);

    kira_hosts_table_t reloaded;
    ASSERT_EQ_INT(kira_hosts_parse_file(tmp_path, &reloaded), KIRA_HOSTS_OK);
    ASSERT_EQ_INT(reloaded.count, tbl.count);
    ASSERT_TRUE(kira_hosts_is_sinkholed(&reloaded, "ads.local"));
    remove(tmp_path);
}

static void test_syntax_and_error_handling(void) {
    kira_hosts_table_t tbl;

    /* Missing hostname */
    ASSERT_EQ_INT(kira_hosts_parse_string("127.0.0.1   # comment only\n", &tbl),
                  KIRA_HOSTS_ERR_SYNTAX);
    ASSERT_EQ_INT(tbl.error_line, 1);

    /* Invalid IP */
    ASSERT_EQ_INT(kira_hosts_parse_string("127.0.0.1 localhost\n999.1.1.1 badhost\n", &tbl),
                  KIRA_HOSTS_ERR_SYNTAX);
    ASSERT_EQ_INT(tbl.error_line, 2);

    /* Invalid hostname (starts with hyphen) */
    ASSERT_EQ_INT(kira_hosts_parse_string("127.0.0.1 -badhost\n", &tbl), KIRA_HOSTS_ERR_SYNTAX);
    ASSERT_EQ_INT(tbl.error_line, 1);

    /* Invalid override args */
    kira_hosts_init(&tbl);
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "not-an-ip", "good.local"),
                  KIRA_HOSTS_ERR_BAD_ADDR);
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "10.0.0.1", "bad..host"),
                  KIRA_HOSTS_ERR_BAD_HOST);
    ASSERT_EQ_INT(kira_hosts_remove_override(&tbl, "missing.local", KIRA_HOSTS_AF_UNSPEC),
                  KIRA_HOSTS_ERR_NOT_FOUND);
    ASSERT_EQ_INT(kira_hosts_parse_file("/nonexistent/kira/hosts/file", &tbl), KIRA_HOSTS_ERR_IO);

    /* Small format buffer */
    ASSERT_EQ_INT(kira_hosts_add_override(&tbl, "10.0.0.1", "smallbuf.local"), KIRA_HOSTS_OK);
    char tiny[8];
    ASSERT_EQ_INT(kira_hosts_format(&tbl, tiny, sizeof(tiny), NULL), KIRA_HOSTS_ERR_BUFFER);

    /* Error string coverage */
    ASSERT_STR_EQ(kira_hosts_strerror(KIRA_HOSTS_OK), "OK");
    ASSERT_TRUE(strlen(kira_hosts_strerror(KIRA_HOSTS_ERR_SYNTAX)) > 0);
}

int main(void) {
    printf("=== KiraOS v1.7.0 /etc/hosts & DNS Sinkhole Engine Tests ===\n");
    RUN_TEST(test_parse_addr_ipv4_and_ipv6);
    RUN_TEST(test_parse_standard_hosts_and_aliases);
    RUN_TEST(test_case_insensitive_lookup_and_dual_stack);
    RUN_TEST(test_sinkhole_detection_and_management);
    RUN_TEST(test_local_overrides_precedence_update_and_clear);
    RUN_TEST(test_reverse_lookup_format_and_file_io);
    RUN_TEST(test_syntax_and_error_handling);

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
