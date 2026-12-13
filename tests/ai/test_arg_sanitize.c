#define _GNU_SOURCE

#include "kira_arg_sanitize.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static void test_blocked_ip_str(void) {
    /* RFC1918 */
    CHECK(kira_arg_is_blocked_ip_str("10.0.0.1") == 1, "RFC1918 10/8 blocked");
    CHECK(kira_arg_is_blocked_ip_str("10.255.255.254") == 1, "RFC1918 10/8 upper blocked");
    CHECK(kira_arg_is_blocked_ip_str("172.16.0.1") == 1, "RFC1918 172.16/12 lower blocked");
    CHECK(kira_arg_is_blocked_ip_str("172.31.255.254") == 1, "RFC1918 172.16/12 upper blocked");
    CHECK(kira_arg_is_blocked_ip_str("172.15.255.254") == 0, "172.15.x public allowed");
    CHECK(kira_arg_is_blocked_ip_str("172.32.0.1") == 0, "172.32.x public allowed");
    CHECK(kira_arg_is_blocked_ip_str("192.168.1.1") == 1, "RFC1918 192.168/16 blocked");

    /* Loopback, link-local, CGNAT, 0/8, multicast */
    CHECK(kira_arg_is_blocked_ip_str("127.0.0.1") == 1, "IPv4 loopback blocked");
    CHECK(kira_arg_is_blocked_ip_str("127.255.255.254") == 1, "IPv4 loopback upper blocked");
    CHECK(kira_arg_is_blocked_ip_str("169.254.169.254") == 1, "cloud metadata link-local blocked");
    CHECK(kira_arg_is_blocked_ip_str("169.254.0.1") == 1, "link-local blocked");
    CHECK(kira_arg_is_blocked_ip_str("100.64.0.1") == 1, "CGNAT 100.64/10 lower blocked");
    CHECK(kira_arg_is_blocked_ip_str("100.127.255.254") == 1, "CGNAT 100.64/10 upper blocked");
    CHECK(kira_arg_is_blocked_ip_str("100.63.255.255") == 0, "100.63.x public allowed");
    CHECK(kira_arg_is_blocked_ip_str("100.128.0.1") == 0, "100.128.x public allowed");
    CHECK(kira_arg_is_blocked_ip_str("0.0.0.0") == 1, "0.0.0.0/8 blocked");
    CHECK(kira_arg_is_blocked_ip_str("0.1.2.3") == 1, "0.1.2.3 blocked");
    CHECK(kira_arg_is_blocked_ip_str("224.0.0.1") == 1, "multicast blocked");
    CHECK(kira_arg_is_blocked_ip_str("255.255.255.255") == 1, "broadcast blocked");

    /* IPv6 loopback, link-local, ULA, unspecified, multicast */
    CHECK(kira_arg_is_blocked_ip_str("::1") == 1, "IPv6 ::1 loopback blocked");
    CHECK(kira_arg_is_blocked_ip_str("::") == 1, "IPv6 :: unspecified blocked");
    CHECK(kira_arg_is_blocked_ip_str("fe80::1") == 1, "IPv6 fe80::1 link-local blocked");
    CHECK(kira_arg_is_blocked_ip_str("febf::dead:beef") == 1, "IPv6 fe80::/10 upper blocked");
    CHECK(kira_arg_is_blocked_ip_str("fc00::1") == 1, "IPv6 ULA fc00::1 blocked");
    CHECK(kira_arg_is_blocked_ip_str("fd12:3456:789a::1") == 1, "IPv6 ULA fd00::/8 blocked");
    CHECK(kira_arg_is_blocked_ip_str("ff02::1") == 1, "IPv6 multicast blocked");

    /* IPv4-mapped IPv6 normalization */
    CHECK(kira_arg_is_blocked_ip_str("::ffff:127.0.0.1") == 1, "IPv4-mapped loopback blocked");
    CHECK(kira_arg_is_blocked_ip_str("::ffff:7f00:1") == 1, "IPv4-mapped hex loopback blocked");
    CHECK(kira_arg_is_blocked_ip_str("::ffff:169.254.169.254") == 1, "IPv4-mapped metadata blocked");
    CHECK(kira_arg_is_blocked_ip_str("::ffff:10.0.0.1") == 1, "IPv4-mapped RFC1918 blocked");
    CHECK(kira_arg_is_blocked_ip_str("::ffff:100.64.0.1") == 1, "IPv4-mapped CGNAT blocked");
    CHECK(kira_arg_is_blocked_ip_str("::ffff:8.8.8.8") == 0, "IPv4-mapped public 8.8.8.8 allowed");

    /* Public IPs allowed */
    CHECK(kira_arg_is_blocked_ip_str("8.8.8.8") == 0, "public IPv4 8.8.8.8 allowed");
    CHECK(kira_arg_is_blocked_ip_str("1.1.1.1") == 0, "public IPv4 1.1.1.1 allowed");
    CHECK(kira_arg_is_blocked_ip_str("2001:4860:4860::8888") == 0, "public IPv6 allowed");

    /* Invalid IP strings fail closed */
    CHECK(kira_arg_is_blocked_ip_str(NULL) == 1, "NULL IP blocked");
    CHECK(kira_arg_is_blocked_ip_str("") == 1, "empty IP blocked");
    CHECK(kira_arg_is_blocked_ip_str("not-an-ip") == 1, "garbage IP blocked");
    CHECK(kira_arg_is_blocked_ip_str("999.1.1.1") == 1, "out-of-range IPv4 blocked");
    CHECK(kira_arg_is_blocked_ip_str("fe80::1%eth0") == 1, "scoped IPv6 blocked");
}

static void test_sink_exec(void) {
    char out[256];

    /* Safe basenames and args */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "kira-ctl", out, sizeof(out)) == 0 &&
          strcmp(out, "kira-ctl") == 0, "exec safe basename kira-ctl");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "status", out, sizeof(out)) == 0 &&
          strcmp(out, "status") == 0, "exec safe arg status");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "--verbose", out, sizeof(out)) == 0 &&
          strcmp(out, "--verbose") == 0, "exec clean long flag allowed");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "-la", out, sizeof(out)) == 0 &&
          strcmp(out, "-la") == 0, "exec clean short flag allowed");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "models/v0.1.0.bin", out, sizeof(out)) == 0,
          "exec safe relative arg allowed");

    /* Shell metacharacter & injection rejections */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "ls;id", out, sizeof(out)) == -1 &&
          out[0] == '\0', "exec reject semicolon");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "cat|sh", out, sizeof(out)) == -1,
          "exec reject pipe");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "true&&id", out, sizeof(out)) == -1,
          "exec reject ampersand");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "$(whoami)", out, sizeof(out)) == -1,
          "exec reject dollar subshell");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "`id`", out, sizeof(out)) == -1,
          "exec reject backticks");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "foo\nbar", out, sizeof(out)) == -1,
          "exec reject newline");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "foo\rbar", out, sizeof(out)) == -1,
          "exec reject carriage return");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "--", out, sizeof(out)) == -1,
          "exec reject bare -- injection");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "--upload-pack=/bin/sh", out, sizeof(out)) == -1,
          "exec reject --key=val injection");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "---evil", out, sizeof(out)) == -1,
          "exec reject malformed --- flag");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "/bin/sh", out, sizeof(out)) == -1,
          "exec reject absolute binary path");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "../bin/sh", out, sizeof(out)) == -1,
          "exec reject traversal in exec");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "", out, sizeof(out)) == -1,
          "exec reject empty");
}

static void test_sink_path(void) {
    char out[256];

    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "docs/report.txt", out, sizeof(out)) == 0 &&
          strcmp(out, "docs/report.txt") == 0, "path safe relative");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "file..v1.log", out, sizeof(out)) == 0 &&
          strcmp(out, "file..v1.log") == 0, "path double dot inside filename allowed");

    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "", out, sizeof(out)) == -1,
          "path reject empty");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "/etc/passwd", out, sizeof(out)) == -1,
          "path reject leading slash");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "..", out, sizeof(out)) == -1,
          "path reject bare ..");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "../secret", out, sizeof(out)) == -1,
          "path reject leading ../");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "a/../../etc/shadow", out, sizeof(out)) == -1,
          "path reject embedded /../");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "a/b/..", out, sizeof(out)) == -1,
          "path reject trailing /..");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "a\\b\\c", out, sizeof(out)) == -1,
          "path reject backslash");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "foo\x01" "bar", out, sizeof(out)) == -1,
          "path reject control char");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_PATH, "foo\nbar", out, sizeof(out)) == -1,
          "path reject newline");
}

static void test_sink_sql(void) {
    char out[256];

    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "alice_42", out, sizeof(out)) == 0 &&
          strcmp(out, "alice_42") == 0, "sql safe identifier");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "SELECT title FROM notes WHERE id = 7", out, sizeof(out)) == 0,
          "sql safe query text");

    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "1; DROP TABLE users", out, sizeof(out)) == -1,
          "sql reject stacked semicolon");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "admin'--", out, sizeof(out)) == -1,
          "sql reject -- comment");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "1 /* bypass */ OR 1=1", out, sizeof(out)) == -1,
          "sql reject /* block comment");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "foo */ bar", out, sizeof(out)) == -1,
          "sql reject */ close comment");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "foo\nbar", out, sizeof(out)) == -1,
          "sql reject newline control char");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "foo\x7f", out, sizeof(out)) == -1,
          "sql reject DEL control char");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_SQL, "", out, sizeof(out)) == -1,
          "sql reject empty");
}

static void test_sink_url(void) {
    char out[256];

    /* Allowed public URLs */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/api/v1?q=1", out, sizeof(out)) == 0 &&
          strcmp(out, "https://example.com/api/v1?q=1") == 0, "url safe https");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://docs.kiraos.org:8080/status", out, sizeof(out)) == 0,
          "url safe http with port");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://1.1.1.1/dns-query", out, sizeof(out)) == 0,
          "url safe public IPv4");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://[2001:4860:4860::8888]/dns-query", out, sizeof(out)) == 0,
          "url safe public IPv6");

    /* Scheme restrictions */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "file:///etc/passwd", out, sizeof(out)) == -1,
          "url reject file://");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "gopher://127.0.0.1:6379/_INFO", out, sizeof(out)) == -1,
          "url reject gopher://");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "ftp://example.com/a", out, sizeof(out)) == -1,
          "url reject ftp://");

    /* Hostname SSRF rejections */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://localhost/admin", out, sizeof(out)) == -1,
          "url reject localhost");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://LOCALHOST./admin", out, sizeof(out)) == -1,
          "url reject LOCALHOST. trailing dot");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://printer.local/status", out, sizeof(out)) == -1,
          "url reject .local");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://metadata.google.internal/computeMetadata/v1/", out, sizeof(out)) == -1,
          "url reject .internal");

    /* IP & IPv4-mapped IPv6 SSRF rejections */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://169.254.169.254/latest/meta-data/", out, sizeof(out)) == -1,
          "url reject 169.254.169.254 metadata");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://100.64.0.1/api", out, sizeof(out)) == -1,
          "url reject CGNAT 100.64.0.1");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://127.0.0.1:8080/", out, sizeof(out)) == -1,
          "url reject 127.0.0.1");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://[::1]/", out, sizeof(out)) == -1,
          "url reject [::1]");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://[::ffff:127.0.0.1]/", out, sizeof(out)) == -1,
          "url reject [::ffff:127.0.0.1] IPv4-mapped SSRF");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://[::ffff:169.254.169.254]:80/", out, sizeof(out)) == -1,
          "url reject [::ffff:169.254.169.254] IPv4-mapped metadata");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://[fe80::1]/", out, sizeof(out)) == -1,
          "url reject [fe80::1] link-local");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://[fc00::1]/", out, sizeof(out)) == -1,
          "url reject [fc00::1] ULA");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://2130706433/", out, sizeof(out)) == -1,
          "url reject decimal integer IP bypass");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "http://0x7f000001/", out, sizeof(out)) == -1,
          "url reject hex IP bypass");

    /* Credentials, control chars, buffer bounds, invalid sink */
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://user:pass@example.com/", out, sizeof(out)) == -1,
          "url reject credentials user:pass@host");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://user@example.com/", out, sizeof(out)) == -1,
          "url reject credentials user@host");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/\r\nX-Injected: 1", out, sizeof(out)) == -1,
          "url reject CRLF control chars");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/", out, 10) == -1 &&
          out[0] == '\0', "url reject insufficient buffer capacity");
    CHECK(kira_arg_sanitize_sink((kira_sink_t)99, "safe", out, sizeof(out)) == -1,
          "reject invalid sink enum");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, NULL, out, sizeof(out)) == -1,
          "reject NULL raw");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "ok", NULL, sizeof(out)) == -1,
          "reject NULL out");
    CHECK(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "ok", out, 0) == -1,
          "reject zero cap");
}

static void test_sink_taint_enforcement(void) {
    static const char *const priv_tools[] = {
        "exec",
        "write_file",
        "pkg_install",
        "sysctl_set",
        "ota_apply",
        "firewall_rule"
    };
    static const char *const ro_tools[] = {
        "read_file",
        "list_dir",
        "status",
        "search",
        "exec_readonly",
        "EXEC",
        ""
    };

    /* Privileged tool classification */
    for (size_t i = 0; i < sizeof(priv_tools) / sizeof(priv_tools[0]); i++) {
        CHECK(kira_arg_sanitize_is_privileged_tool(priv_tools[i]) == 1,
              "privileged tool classified as 1");
    }
    for (size_t i = 0; i < sizeof(ro_tools) / sizeof(ro_tools[0]); i++) {
        CHECK(kira_arg_sanitize_is_privileged_tool(ro_tools[i]) == 0,
              "read-only/non-privileged tool classified as 0");
    }
    CHECK(kira_arg_sanitize_is_privileged_tool(NULL) == 0,
          "NULL tool classified as 0");

    /* Tainted args blocked on all privileged sinks */
    for (size_t i = 0; i < sizeof(priv_tools) / sizeof(priv_tools[0]); i++) {
        CHECK(kira_arg_sanitize_sink_tainted(1ULL << 0, 0, priv_tools[i]) == -1,
              "tainted arg 0 blocked on privileged sink");
        CHECK(kira_arg_sanitize_sink_tainted(1ULL << 5, 5, priv_tools[i]) == -1,
              "tainted arg 5 blocked on privileged sink");
        CHECK(kira_arg_sanitize_sink_tainted(1ULL << 63, 63, priv_tools[i]) == -1,
              "tainted arg 63 blocked on privileged sink");
        CHECK(kira_arg_sanitize_sink_tainted(0ULL, 64, priv_tools[i]) == -1,
              "arg_index == 64 fail-closed blocked on privileged sink");
        CHECK(kira_arg_sanitize_sink_tainted(0ULL, UINT32_MAX, priv_tools[i]) == -1,
              "arg_index == UINT32_MAX fail-closed blocked on privileged sink");
    }

    /* Untainted args allowed on all privileged sinks (even when other args are tainted) */
    for (size_t i = 0; i < sizeof(priv_tools) / sizeof(priv_tools[0]); i++) {
        CHECK(kira_arg_sanitize_sink_tainted(0ULL, 0, priv_tools[i]) == 0,
              "untainted arg 0 allowed on privileged sink");
        CHECK(kira_arg_sanitize_sink_tainted(1ULL << 1, 0, priv_tools[i]) == 0,
              "untainted arg 0 allowed when arg 1 is tainted on privileged sink");
        CHECK(kira_arg_sanitize_sink_tainted(~(1ULL << 63), 63, priv_tools[i]) == 0,
              "untainted arg 63 allowed when bits 0..62 are tainted on privileged sink");
    }

    /* Tainted args allowed on read-only tools and NULL tool_name */
    for (size_t i = 0; i < sizeof(ro_tools) / sizeof(ro_tools[0]); i++) {
        CHECK(kira_arg_sanitize_sink_tainted(UINT64_MAX, 0, ro_tools[i]) == 0,
              "tainted arg 0 allowed on read-only tool");
        CHECK(kira_arg_sanitize_sink_tainted(UINT64_MAX, 63, ro_tools[i]) == 0,
              "tainted arg 63 allowed on read-only tool");
        CHECK(kira_arg_sanitize_sink_tainted(UINT64_MAX, 64, ro_tools[i]) == 0,
              "arg_index >= 64 allowed on read-only tool");
    }
    CHECK(kira_arg_sanitize_sink_tainted(UINT64_MAX, 0, NULL) == 0,
          "tainted arg allowed when tool_name is NULL");
    CHECK(kira_arg_sanitize_sink_tainted(UINT64_MAX, 64, NULL) == 0,
          "arg_index >= 64 allowed when tool_name is NULL");
}

static void test_w29_control_and_traversal(void) {
    /* Accepted safe KiraMCP v2 arguments */
    CHECK(kira_arg_reject_control_and_traversal("status", 64) == 0,
          "w29 accept plain token");
    CHECK(kira_arg_reject_control_and_traversal("docs/report-2026.txt", 64) == 0,
          "w29 accept relative path with single dots");
    CHECK(kira_arg_reject_control_and_traversal("key=val_1:2,3+4@5%6", 64) == 0,
          "w29 accept safe punctuation");
    CHECK(kira_arg_reject_control_and_traversal("hello world", 64) == 0,
          "w29 accept space (0x20)");
    CHECK(kira_arg_reject_control_and_traversal("exact", 5) == 0,
          "w29 accept length == max_len");
    CHECK(kira_arg_reject_control_and_traversal("", 0) == 0,
          "w29 accept empty string when max_len == 0");

    /* NULL and length > max_len */
    CHECK(kira_arg_reject_control_and_traversal(NULL, 64) == -1,
          "w29 reject NULL");
    CHECK(kira_arg_reject_control_and_traversal("toolong", 6) == -1,
          "w29 reject length > max_len");
    CHECK(kira_arg_reject_control_and_traversal("x", 0) == -1,
          "w29 reject non-empty when max_len == 0");

    /* ASCII control characters (< 0x20 and 0x7F) */
    CHECK(kira_arg_reject_control_and_traversal("a\rb", 64) == -1,
          "w29 reject CR");
    CHECK(kira_arg_reject_control_and_traversal("a\nb", 64) == -1,
          "w29 reject LF");
    CHECK(kira_arg_reject_control_and_traversal("\x1b[2J", 64) == -1,
          "w29 reject ESC (0x1b)");
    CHECK(kira_arg_reject_control_and_traversal("a\tb", 64) == -1,
          "w29 reject TAB (0x09)");
    CHECK(kira_arg_reject_control_and_traversal("a\x01" "b", 64) == -1,
          "w29 reject SOH (0x01)");
    CHECK(kira_arg_reject_control_and_traversal("a\x1f" "b", 64) == -1,
          "w29 reject US (0x1f)");
    CHECK(kira_arg_reject_control_and_traversal("a\x7f" "b", 64) == -1,
          "w29 reject DEL (0x7f)");

    /* Traversal ".." */
    CHECK(kira_arg_reject_control_and_traversal("..", 64) == -1,
          "w29 reject bare ..");
    CHECK(kira_arg_reject_control_and_traversal("../etc/passwd", 64) == -1,
          "w29 reject leading ../");
    CHECK(kira_arg_reject_control_and_traversal("a/../b", 64) == -1,
          "w29 reject embedded /../");
    CHECK(kira_arg_reject_control_and_traversal("file..v1", 64) == -1,
          "w29 reject any .. sequence");

    /* Shell metacharacters: `, $, ;, |, &, >, < */
    CHECK(kira_arg_reject_control_and_traversal("`id`", 64) == -1,
          "w29 reject backtick");
    CHECK(kira_arg_reject_control_and_traversal("$HOME", 64) == -1,
          "w29 reject dollar");
    CHECK(kira_arg_reject_control_and_traversal("a;b", 64) == -1,
          "w29 reject semicolon");
    CHECK(kira_arg_reject_control_and_traversal("a|b", 64) == -1,
          "w29 reject pipe");
    CHECK(kira_arg_reject_control_and_traversal("a&b", 64) == -1,
          "w29 reject ampersand");
    CHECK(kira_arg_reject_control_and_traversal("a>b", 64) == -1,
          "w29 reject gt redirect");
    CHECK(kira_arg_reject_control_and_traversal("a<b", 64) == -1,
          "w29 reject lt redirect");

    /* Built-in W29 selftest */
    CHECK(kira_arg_sanitize_w29_selftest() == 0,
          "w29 built-in selftest passes");
}

int main(void) {
    test_blocked_ip_str();
    test_sink_exec();
    test_sink_path();
    test_sink_sql();
    test_sink_url();
    test_sink_taint_enforcement();
    test_w29_control_and_traversal();

    printf("test_arg_sanitize: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
