/*
 * KiraOS v2.0.0 System Network Proxy & NO_PROXY Rule Matcher Test Suite
 */

#include "kira_proxy.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* 1. Proxy endpoint parsing & formatting */
static void test_proxy_endpoint_parsing(void) {
    kira_proxy_endpoint_t ep;
    char formatted[256];

    check_cond("Parse standard http_proxy with port",
               kira_proxy_parse_endpoint("http://proxy.corp.internal:8080", &ep) == KIRA_PROXY_OK &&
               ep.configured && ep.scheme == KIRA_PROXY_SCHEME_HTTP &&
               strcmp(ep.host, "proxy.corp.internal") == 0 && ep.port == 8080U &&
               !ep.has_auth && !ep.is_ipv6);

    check_cond("Parse https_proxy with default port and trailing slash",
               kira_proxy_parse_endpoint("HTTPS://Secure-Proxy.Example.COM/", &ep) == KIRA_PROXY_OK &&
               ep.configured && ep.scheme == KIRA_PROXY_SCHEME_HTTPS &&
               strcmp(ep.host, "secure-proxy.example.com") == 0 && ep.port == 443U);

    check_cond("Parse socks5h proxy with user:pass credentials",
               kira_proxy_parse_endpoint("socks5h://alice:s3cr3t@127.0.0.1:1080", &ep) == KIRA_PROXY_OK &&
               ep.configured && ep.scheme == KIRA_PROXY_SCHEME_SOCKS5H &&
               strcmp(ep.host, "127.0.0.1") == 0 && ep.port == 1080U &&
               ep.has_auth && strcmp(ep.username, "alice") == 0 &&
               strcmp(ep.password, "s3cr3t") == 0);

    check_cond("Format endpoint without auth hides credentials",
               kira_proxy_format_endpoint(&ep, false, formatted, sizeof(formatted)) > 0 &&
               strcmp(formatted, "socks5h://127.0.0.1:1080") == 0);

    check_cond("Format endpoint with auth includes credentials",
               kira_proxy_format_endpoint(&ep, true, formatted, sizeof(formatted)) > 0 &&
               strcmp(formatted, "socks5h://alice:s3cr3t@127.0.0.1:1080") == 0);

    check_cond("Parse IPv6 bracketed proxy endpoint",
               kira_proxy_parse_endpoint("http://[::1]:3128", &ep) == KIRA_PROXY_OK &&
               ep.configured && ep.is_ipv6 && strcmp(ep.host, "::1") == 0 && ep.port == 3128U);

    check_cond("Format IPv6 endpoint preserves brackets",
               kira_proxy_format_endpoint(&ep, false, formatted, sizeof(formatted)) > 0 &&
               strcmp(formatted, "http://[::1]:3128") == 0);

    check_cond("Parse bare host:port shorthand defaults to HTTP",
               kira_proxy_parse_endpoint("  squid.lan:3128  ", &ep) == KIRA_PROXY_OK &&
               ep.configured && ep.scheme == KIRA_PROXY_SCHEME_HTTP &&
               strcmp(ep.host, "squid.lan") == 0 && ep.port == 3128U);

    check_cond("Empty/whitespace proxy string clears configured flag",
               kira_proxy_parse_endpoint("   ", &ep) == KIRA_PROXY_OK && !ep.configured);

    check_cond("Reject unsupported scheme ftp://",
               kira_proxy_parse_endpoint("ftp://proxy.local:21", &ep) == KIRA_PROXY_ERR_SCHEME);

    check_cond("Reject port 0",
               kira_proxy_parse_endpoint("http://proxy.local:0", &ep) == KIRA_PROXY_ERR_PORT);

    check_cond("Reject port > 65535",
               kira_proxy_parse_endpoint("http://proxy.local:70000", &ep) == KIRA_PROXY_ERR_PORT);

    check_cond("Reject empty host",
               kira_proxy_parse_endpoint("http://:8080", &ep) == KIRA_PROXY_ERR_SYNTAX);
}

/* 2. Exact hostnames & IPv6 literals */
static void test_exact_host_matching(void) {
    kira_proxy_config_t cfg;
    kira_proxy_decision_t dec;

    check_cond("Load exact host no_proxy rules",
               kira_proxy_load_values(&cfg,
                                      "http://proxy.lan:8080",
                                      "http://secproxy.lan:8443",
                                      "localhost, api.example.com, 127.0.0.1, [::1]") == KIRA_PROXY_OK);

    check_cond("Exact match 'localhost' (case-insensitive + trailing dot) -> DIRECT",
               kira_proxy_decide(&cfg, KIRA_PROXY_SCHEME_HTTP, "LOCALHOST.", 80U, &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.reason == KIRA_PROXY_REASON_BYPASS_EXACT_HOST &&
               dec.matched_rule_index == 0);

    check_cond("Exact host 'api.example.com' -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://API.Example.com/v1/status", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.matched_rule_index == 1);

    check_cond("Subdomain of exact rule 'sub.api.example.com' -> PROXY",
               kira_proxy_decide_url(&cfg, "https://sub.api.example.com/v1", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY &&
               dec.reason == KIRA_PROXY_REASON_PROXY_HTTPS &&
               strcmp(dec.proxy.host, "secproxy.lan") == 0 &&
               dec.proxy.port == 8443U);

    check_cond("Exact IPv6 '[::1]' -> DIRECT",
               kira_proxy_decide_url(&cfg, "http://[::1]:9000/metrics", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.matched_rule_index == 3);
}

/* 3. Leading-dot & wildcard domain suffix matching */
static void test_domain_suffix_and_wildcards(void) {
    kira_proxy_config_t cfg;
    kira_proxy_decision_t dec;

    check_cond("Load suffix and wildcard no_proxy rules",
               kira_proxy_load_values(&cfg,
                                      "http://proxy.lan:8080",
                                      "http://proxy.lan:8443",
                                      ".local, *.corp.internal") == KIRA_PROXY_OK);

    check_cond("Leading-dot '.local' matches 'printer.local' -> DIRECT",
               kira_proxy_decide_url(&cfg, "http://printer.local/ipp", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.reason == KIRA_PROXY_REASON_BYPASS_DOMAIN_SUFFIX);

    check_cond("Leading-dot '.local' matches multi-level 'a.b.local' -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://a.b.local:8443/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("Leading-dot '.local' matches bare 'local' -> DIRECT",
               kira_proxy_decide(&cfg, KIRA_PROXY_SCHEME_HTTP, "local", 80U, &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("Leading-dot '.local' does NOT match 'notlocal' -> PROXY",
               kira_proxy_decide_url(&cfg, "http://notlocal/index.html", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY &&
               dec.reason == KIRA_PROXY_REASON_PROXY_HTTP);

    check_cond("Wildcard '*.corp.internal' matches 'git.corp.internal' -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://git.corp.internal/kiraos", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.reason == KIRA_PROXY_REASON_BYPASS_WILDCARD_SUBDOMAIN);

    check_cond("Wildcard '*.corp.internal' matches nested 'ci.dev.corp.internal' -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://ci.dev.corp.internal/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("Wildcard '*.corp.internal' does NOT match bare 'corp.internal' -> PROXY",
               kira_proxy_decide_url(&cfg, "https://corp.internal/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    check_cond("Wildcard '*.corp.internal' does NOT match 'evilcorp.internal' -> PROXY",
               kira_proxy_decide_url(&cfg, "https://evilcorp.internal/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);
}

/* 4. IPv4 CIDR block matching */
static void test_ipv4_cidr_matching(void) {
    kira_proxy_config_t cfg;
    kira_proxy_decision_t dec;
    uint32_t addr = 0U;

    check_cond("Strict IPv4 parser accepts 10.20.30.40",
               kira_proxy_parse_ipv4("10.20.30.40", &addr) && addr == 0x0A141E28U);
    check_cond("Strict IPv4 parser rejects octet > 255",
               !kira_proxy_parse_ipv4("10.256.0.1", &addr));
    check_cond("Strict IPv4 parser rejects leading zero '010.0.0.1'",
               !kira_proxy_parse_ipv4("010.0.0.1", &addr));

    check_cond("Load IPv4 CIDR no_proxy rules",
               kira_proxy_load_values(&cfg,
                                      "http://proxy.lan:8080",
                                      "http://proxy.lan:8443",
                                      "10.0.0.0/8, 127.0.0.0/8, 192.168.1.0/24, 172.16.5.9/32") == KIRA_PROXY_OK);

    check_cond("10.254.1.9 matches 10.0.0.0/8 -> DIRECT",
               kira_proxy_decide_url(&cfg, "http://10.254.1.9/api", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.reason == KIRA_PROXY_REASON_BYPASS_IPV4_CIDR &&
               dec.matched_rule_index == 0);

    check_cond("127.0.0.1 matches 127.0.0.0/8 -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://127.0.0.1:8443/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.matched_rule_index == 1);

    check_cond("192.168.1.254 matches 192.168.1.0/24 -> DIRECT",
               kira_proxy_decide_url(&cfg, "http://192.168.1.254/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.matched_rule_index == 2);

    check_cond("192.168.2.1 does NOT match 192.168.1.0/24 -> PROXY",
               kira_proxy_decide_url(&cfg, "http://192.168.2.1/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    check_cond("172.16.5.9 matches /32 exact CIDR -> DIRECT",
               kira_proxy_decide(&cfg, KIRA_PROXY_SCHEME_HTTPS, "172.16.5.9", 443U, &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.matched_rule_index == 3);

    check_cond("172.16.5.10 does NOT match /32 CIDR -> PROXY",
               kira_proxy_decide(&cfg, KIRA_PROXY_SCHEME_HTTPS, "172.16.5.10", 443U, &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    check_cond("Public IP 8.8.8.8 -> PROXY",
               kira_proxy_decide_url(&cfg, "https://8.8.8.8/dns-query", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    /* Reject malformed CIDR rules */
    kira_no_proxy_rule_t bad;
    check_cond("Reject CIDR prefix > 32",
               kira_proxy_parse_no_proxy_rule("10.0.0.0/33", &bad) == KIRA_PROXY_ERR_CIDR);
    check_cond("Reject CIDR with non-IPv4 host",
               kira_proxy_parse_no_proxy_rule("example.com/24", &bad) == KIRA_PROXY_ERR_CIDR);
}

/* 5. Port matching across exact, suffix, wildcard, CIDR, and global '*' rules */
static void test_port_matching(void) {
    kira_proxy_config_t cfg;
    kira_proxy_decision_t dec;

    check_cond("Load port-scoped no_proxy rules",
               kira_proxy_load_values(&cfg,
                                      "http://proxy.lan:8080",
                                      "http://proxy.lan:8443",
                                      "localhost:8080, .local:8443, *.corp.internal:443, 10.0.0.0/8:80") == KIRA_PROXY_OK);

    check_cond("localhost:8080 matches localhost:8080 -> DIRECT",
               kira_proxy_decide_url(&cfg, "http://localhost:8080/health", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("localhost:80 does NOT match localhost:8080 -> PROXY",
               kira_proxy_decide_url(&cfg, "http://localhost/health", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    check_cond("svc.local:8443 matches .local:8443 -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://svc.local:8443/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("svc.local:443 does NOT match .local:8443 -> PROXY",
               kira_proxy_decide_url(&cfg, "https://svc.local/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    check_cond("https://app.corp.internal (implicit 443) matches *.corp.internal:443 -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://app.corp.internal/v2", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("http://app.corp.internal (implicit 80) does NOT match *.corp.internal:443 -> PROXY",
               kira_proxy_decide_url(&cfg, "http://app.corp.internal/v2", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);

    check_cond("http://10.1.2.3 (implicit 80) matches 10.0.0.0/8:80 -> DIRECT",
               kira_proxy_decide_url(&cfg, "http://10.1.2.3/status", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT);

    check_cond("https://10.1.2.3 (implicit 443) does NOT match 10.0.0.0/8:80 -> PROXY",
               kira_proxy_decide_url(&cfg, "https://10.1.2.3/status", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY);
}

/* 6. Global wildcard, scheme isolation, all_proxy fallback, and error handling */
static void test_wildcard_and_fallbacks(void) {
    kira_proxy_config_t cfg;
    kira_proxy_decision_t dec;

    /* Global wildcard '*' bypasses everything */
    check_cond("Load global wildcard '*' in no_proxy",
               kira_proxy_load_values(&cfg,
                                      "http://proxy.lan:8080",
                                      "http://proxy.lan:8443",
                                      "*") == KIRA_PROXY_OK);

    check_cond("Global wildcard '*' forces DIRECT for external HTTPS URL",
               kira_proxy_decide_url(&cfg, "https://packages.kiraos.org/repo", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.reason == KIRA_PROXY_REASON_BYPASS_WILDCARD);

    /* Scheme isolation: only http_proxy set -> HTTPS goes DIRECT unless all_proxy set */
    check_cond("Load HTTP-only proxy config",
               kira_proxy_load_values(&cfg, "http://proxy.lan:8080", NULL, NULL) == KIRA_PROXY_OK);

    check_cond("HTTP target uses http_proxy -> PROXY",
               kira_proxy_decide_url(&cfg, "http://example.com/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY &&
               dec.reason == KIRA_PROXY_REASON_PROXY_HTTP);

    check_cond("HTTPS target with no https_proxy or all_proxy -> DIRECT",
               kira_proxy_decide_url(&cfg, "https://example.com/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_DIRECT &&
               dec.reason == KIRA_PROXY_REASON_NO_PROXY_CONFIGURED);

    /* Set all_proxy fallback */
    check_cond("Set all_proxy socks5 fallback",
               kira_proxy_set_all_proxy(&cfg, "socks5://127.0.0.1:1080") == KIRA_PROXY_OK);

    check_cond("HTTPS target falls back to all_proxy -> PROXY",
               kira_proxy_decide_url(&cfg, "https://example.com/", &dec) == KIRA_PROXY_OK &&
               dec.action == KIRA_PROXY_ACTION_PROXY &&
               dec.reason == KIRA_PROXY_REASON_PROXY_ALL &&
               dec.proxy.scheme == KIRA_PROXY_SCHEME_SOCKS5);

    /* Atomic rollback on invalid no_proxy list */
    check_cond("Set valid no_proxy baseline",
               kira_proxy_set_no_proxy(&cfg, "localhost, .local") == KIRA_PROXY_OK &&
               cfg.no_proxy_count == 2U);

    check_cond("Invalid no_proxy list returns error without clobbering existing rules",
               kira_proxy_set_no_proxy(&cfg, "ok.local, 10.0.0.0/99") == KIRA_PROXY_ERR_CIDR &&
               cfg.no_proxy_count == 2U);

    /* Name helpers */
    check_cond("Action & reason name helpers return expected strings",
               strcmp(kira_proxy_action_name(KIRA_PROXY_ACTION_DIRECT), "DIRECT") == 0 &&
               strcmp(kira_proxy_action_name(KIRA_PROXY_ACTION_PROXY), "PROXY") == 0 &&
               strcmp(kira_proxy_reason_name(KIRA_PROXY_REASON_BYPASS_IPV4_CIDR),
                      "bypass_ipv4_cidr") == 0);
}

int main(void) {
    printf("=== KiraOS v2.0.0 Proxy & NO_PROXY Rule Matcher Test Suite ===\n");
    test_proxy_endpoint_parsing();
    test_exact_host_matching();
    test_domain_suffix_and_wildcards();
    test_ipv4_cidr_matching();
    test_port_matching();
    test_wildcard_and_fallbacks();

    printf("\nSummary: %d/%d tests passed.\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
