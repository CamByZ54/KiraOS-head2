#include "kira_fw.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t must_ip(const char *s) {
    uint32_t ip = 0;
    assert(kira_fw_parse_ipv4(s, &ip) == 0);
    return ip;
}

static kira_fw_cidr_t must_cidr(const char *s) {
    kira_fw_cidr_t c;
    assert(kira_fw_parse_cidr(s, &c) == 0);
    return c;
}

static void test_ipv4_and_cidr_parsing(void) {
    uint32_t ip = 0;
    char buf[32];

    assert(kira_fw_parse_ipv4("192.168.1.42", &ip) == 0);
    assert(ip == 0xC0A8012Au);
    assert(kira_fw_format_ipv4(ip, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "192.168.1.42") == 0);

    assert(kira_fw_parse_ipv4("0.0.0.0", &ip) == 0);
    assert(ip == 0x00000000u);
    assert(kira_fw_parse_ipv4("255.255.255.255", &ip) == 0);
    assert(ip == 0xFFFFFFFFu);

    /* Reject malformed IPv4 addresses. */
    assert(kira_fw_parse_ipv4("", &ip) == -1);
    assert(kira_fw_parse_ipv4("192.168.1", &ip) == -1);
    assert(kira_fw_parse_ipv4("192.168.1.2.3", &ip) == -1);
    assert(kira_fw_parse_ipv4("256.0.0.1", &ip) == -1);
    assert(kira_fw_parse_ipv4("192.168.01.1", &ip) == -1);
    assert(kira_fw_parse_ipv4(" 192.168.1.1", &ip) == -1);
    assert(kira_fw_parse_ipv4("192.168.1.1 ", &ip) == -1);
    assert(kira_fw_parse_ipv4("-1.0.0.1", &ip) == -1);
    assert(kira_fw_parse_ipv4(NULL, &ip) == -1);

    /* CIDR parsing & canonicalization. */
    kira_fw_cidr_t c;
    assert(kira_fw_parse_cidr("192.168.1.0/24", &c) == 0);
    assert(c.prefix_len == 24);
    assert(c.mask == 0xFFFFFF00u);
    assert(c.network == 0xC0A80100u);
    assert(kira_fw_cidr_contains(&c, must_ip("192.168.1.1")));
    assert(kira_fw_cidr_contains(&c, must_ip("192.168.1.254")));
    assert(!kira_fw_cidr_contains(&c, must_ip("192.168.2.1")));

    /* Non-canonical host bits are masked off automatically. */
    assert(kira_fw_parse_cidr("192.168.1.99/24", &c) == 0);
    assert(kira_fw_format_cidr(&c, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "192.168.1.0/24") == 0);

    /* Loopback /8, wildcard /0, and bare /32. */
    assert(kira_fw_parse_cidr("127.0.0.0/8", &c) == 0);
    assert(c.mask == 0xFF000000u);
    assert(kira_fw_cidr_contains(&c, must_ip("127.0.0.1")));
    assert(kira_fw_cidr_contains(&c, must_ip("127.255.255.254")));
    assert(!kira_fw_cidr_contains(&c, must_ip("128.0.0.1")));

    assert(kira_fw_parse_cidr("0.0.0.0/0", &c) == 0);
    assert(c.mask == 0u && c.network == 0u);
    assert(kira_fw_cidr_contains(&c, must_ip("8.8.8.8")));
    assert(kira_fw_cidr_contains(&c, must_ip("0.0.0.0")));

    assert(kira_fw_parse_cidr("10.20.30.40", &c) == 0);
    assert(c.prefix_len == 32 && c.mask == 0xFFFFFFFFu);
    assert(kira_fw_cidr_contains(&c, must_ip("10.20.30.40")));
    assert(!kira_fw_cidr_contains(&c, must_ip("10.20.30.41")));

    /* RFC-W18-T3-A: direct non-canonical kira_fw_cidr_t is canonicalized in contains(). */
    kira_fw_cidr_t noncanon = {
        .network = must_ip("192.168.1.99"),
        .mask = 0u, /* intentionally stale/zero */
        .prefix_len = 24
    };
    assert(kira_fw_cidr_contains(&noncanon, must_ip("192.168.1.1")));
    assert(kira_fw_cidr_contains(&noncanon, must_ip("192.168.1.254")));
    assert(!kira_fw_cidr_contains(&noncanon, must_ip("192.168.2.1")));

    /* Reject malformed CIDRs. */
    assert(kira_fw_parse_cidr("10.0.0.0/33", &c) == -1);
    assert(kira_fw_parse_cidr("10.0.0.0/", &c) == -1);
    assert(kira_fw_parse_cidr("10.0.0.0/08", &c) == -1);
    assert(kira_fw_parse_cidr("10.0.0.0/24a", &c) == -1);
    assert(kira_fw_parse_cidr("10.0.0.0/-1", &c) == -1);

    printf("  [pass] IPv4 & CIDR parsing/formatting/matching\n");
}

static void test_default_deny_sandbox_policy(void) {
    kira_fw_engine_t *eng = (kira_fw_engine_t *)calloc(1, sizeof(*eng));
    assert(eng != NULL);
    assert(kira_fw_engine_init(eng) == 0);
    assert(eng->default_action == KIRA_FW_ACTION_DENY);

    kira_fw_packet_t pkt = {
        .app_id = "org.kiraos.untrusted",
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("1.1.1.1"),
        .remote_port = 443,
        .local_port = 51234,
        .payload_bytes = 512
    };
    kira_fw_verdict_t v;
    assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY);
    assert(v.is_default_policy);
    assert(!v.logged);
    assert(v.matched_rule_id == 0);

    /* Registered app with no rules also defaults to DENY. */
    assert(kira_fw_register_app(eng, "org.kiraos.notes", KIRA_FW_ACTION_DENY) == 0);
    pkt.app_id = "org.kiraos.notes";
    assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY);
    assert(v.is_default_policy);

    kira_fw_stats_t app_st;
    assert(kira_fw_get_app_stats(eng, "org.kiraos.notes", &app_st) == 0);
    assert(app_st.total_evals == 1);
    assert(app_st.denied_packets == 1);
    assert(app_st.default_denied_packets == 1);
    assert(app_st.total_bytes == 512);

    kira_fw_stats_t glob_st;
    assert(kira_fw_get_global_stats(eng, &glob_st) == 0);
    assert(glob_st.total_evals == 2);
    assert(glob_st.default_denied_packets == 2);

    free(eng);
    printf("  [pass] Default-deny sandbox policy\n");
}

typedef struct {
    size_t count;
    uint32_t last_rule_id;
} log_cb_ctx_t;

static void on_fw_log(const kira_fw_log_entry_t *entry, void *user_data) {
    log_cb_ctx_t *ctx = (log_cb_ctx_t *)user_data;
    ctx->count++;
    ctx->last_rule_id = entry->rule_id;
}

static void test_ordered_per_app_rules_and_logging(void) {
    kira_fw_engine_t *eng = (kira_fw_engine_t *)calloc(1, sizeof(*eng));
    assert(eng != NULL);
    assert(kira_fw_engine_init(eng) == 0);

    log_cb_ctx_t cb_ctx = {0, 0};
    kira_fw_set_log_callback(eng, on_fw_log, &cb_ctx);

    const char *browser = "org.kiraos.browser";
    assert(kira_fw_register_app(eng, browser, KIRA_FW_ACTION_DENY) == 0);

    /* Rule 1: LOG all outbound TCP to 192.168.1.0/24 (non-terminating). */
    uint32_t id_log = 0, id_deny_admin = 0, id_allow_https = 0, id_allow_dns = 0;
    kira_fw_rule_spec_t s_log = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = must_cidr("192.168.1.0/24"),
        .port_min = 0,
        .port_max = 0,
        .action = KIRA_FW_ACTION_LOG,
        .enabled = true,
        .comment = "audit-lan-tcp"
    };
    assert(kira_fw_add_rule(eng, browser, &s_log, &id_log) == 0);

    /* Rule 2: DENY outbound TCP to router admin 192.168.1.1:80-443. */
    kira_fw_rule_spec_t s_deny = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = must_cidr("192.168.1.1/32"),
        .port_min = 80,
        .port_max = 443,
        .action = KIRA_FW_ACTION_DENY,
        .enabled = true,
        .comment = "block-router-admin"
    };
    assert(kira_fw_add_rule(eng, browser, &s_deny, &id_deny_admin) == 0);

    /* Rule 3: ALLOW outbound TCP 443 anywhere (0.0.0.0/0). */
    kira_fw_rule_spec_t s_https = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = must_cidr("0.0.0.0/0"),
        .port_min = 443,
        .port_max = 443,
        .action = KIRA_FW_ACTION_ALLOW,
        .enabled = true,
        .comment = "allow-https"
    };
    assert(kira_fw_add_rule(eng, browser, &s_https, &id_allow_https) == 0);

    /* Rule 4: ALLOW outbound UDP 53 to 1.1.1.1/32. */
    kira_fw_rule_spec_t s_dns = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_UDP,
        .cidr = must_cidr("1.1.1.1/32"),
        .port_min = 53,
        .port_max = 53,
        .action = KIRA_FW_ACTION_ALLOW,
        .enabled = true,
        .comment = "allow-cloudflare-dns"
    };
    assert(kira_fw_add_rule(eng, browser, &s_dns, &id_allow_dns) == 0);

    /* Global rule: ALLOW loopback 127.0.0.0/8 IN/OUT ANY proto. */
    uint32_t id_global_lo = 0;
    kira_fw_rule_spec_t s_lo = {
        .direction = KIRA_FW_DIR_ANY,
        .proto = KIRA_FW_PROTO_ANY,
        .cidr = must_cidr("127.0.0.0/8"),
        .port_min = 0,
        .port_max = 0,
        .action = KIRA_FW_ACTION_ALLOW,
        .enabled = true,
        .comment = "allow-loopback"
    };
    assert(kira_fw_add_rule(eng, KIRA_FW_GLOBAL_APP_ID, &s_lo, &id_global_lo) == 0);

    kira_fw_verdict_t v;

    /* Case A: Router admin 192.168.1.1:443 -> LOGGED by rule 1, DENIED by rule 2 (beats rule 3). */
    kira_fw_packet_t p1 = {
        .app_id = browser,
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("192.168.1.1"),
        .remote_port = 443,
        .payload_bytes = 256
    };
    assert(kira_fw_evaluate(eng, &p1, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY);
    assert(v.logged);
    assert(v.log_rule_id == id_log);
    assert(v.matched_rule_id == id_deny_admin);
    assert(!v.is_default_policy);
    assert(cb_ctx.count == 1 && cb_ctx.last_rule_id == id_log);

    /* Case B: LAN host 192.168.1.50:443 -> LOGGED by rule 1, ALLOWED by rule 3. */
    kira_fw_packet_t p2 = {
        .app_id = browser,
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("192.168.1.50"),
        .remote_port = 443,
        .payload_bytes = 1024
    };
    assert(kira_fw_evaluate(eng, &p2, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_ALLOW);
    assert(v.logged);
    assert(v.matched_rule_id == id_allow_https);
    assert(cb_ctx.count == 2);

    /* Case C: Public HTTPS 93.184.216.34:443 -> not logged, ALLOWED by rule 3. */
    kira_fw_packet_t p3 = {
        .app_id = browser,
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("93.184.216.34"),
        .remote_port = 443,
        .payload_bytes = 2048
    };
    assert(kira_fw_evaluate(eng, &p3, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_ALLOW);
    assert(!v.logged);
    assert(v.matched_rule_id == id_allow_https);

    /* Case D: Inbound TCP on 443 -> DENIED by default policy (direction mismatch). */
    kira_fw_packet_t p4 = p3;
    p4.direction = KIRA_FW_DIR_IN;
    assert(kira_fw_evaluate(eng, &p4, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY);
    assert(v.is_default_policy);

    /* Case E: UDP DNS to 1.1.1.1:53 -> ALLOWED; to 8.8.8.8:53 -> DENIED. */
    kira_fw_packet_t p5 = {
        .app_id = browser,
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_UDP,
        .remote_ip = must_ip("1.1.1.1"),
        .remote_port = 53,
        .payload_bytes = 64
    };
    assert(kira_fw_evaluate(eng, &p5, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_ALLOW);
    assert(v.matched_rule_id == id_allow_dns);

    p5.remote_ip = must_ip("8.8.8.8");
    assert(kira_fw_evaluate(eng, &p5, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY);
    assert(v.is_default_policy);

    /* Case F: Loopback 127.0.0.1:8080 -> ALLOWED by global rule. */
    kira_fw_packet_t p6 = {
        .app_id = browser,
        .direction = KIRA_FW_DIR_IN,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("127.0.0.1"),
        .remote_port = 8080,
        .payload_bytes = 128
    };
    assert(kira_fw_evaluate(eng, &p6, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_ALLOW);
    assert(v.matched_global);
    assert(v.matched_rule_id == id_global_lo);

    /* Verify exact hit counters and byte counters. */
    const kira_fw_rule_t *r_log = kira_fw_get_rule(eng, browser, id_log);
    const kira_fw_rule_t *r_deny = kira_fw_get_rule(eng, browser, id_deny_admin);
    const kira_fw_rule_t *r_https = kira_fw_get_rule(eng, browser, id_allow_https);
    const kira_fw_rule_t *r_lo = kira_fw_get_rule(eng, KIRA_FW_GLOBAL_APP_ID, id_global_lo);
    assert(r_log != NULL && r_log->hit_count == 2 && r_log->byte_count == 1280);
    assert(r_deny != NULL && r_deny->hit_count == 1 && r_deny->byte_count == 256);
    assert(r_https != NULL && r_https->hit_count == 2 && r_https->byte_count == 3072);
    assert(r_lo != NULL && r_lo->hit_count == 1 && r_lo->byte_count == 128);

    /* Verify audit log ring entries. */
    assert(kira_fw_log_count(eng) == 2);
    kira_fw_log_entry_t le;
    assert(kira_fw_log_get(eng, 0, &le) == 0);
    assert(le.seq == 1 && le.remote_ip == must_ip("192.168.1.1"));
    assert(kira_fw_log_get(eng, 1, &le) == 0);
    assert(le.seq == 2 && le.remote_ip == must_ip("192.168.1.50"));

    free(eng);
    printf("  [pass] Ordered per-app rules, LOG non-termination, global rules & hit counters\n");
}

static void test_rule_mutation_reorder_and_reset(void) {
    kira_fw_engine_t *eng = (kira_fw_engine_t *)calloc(1, sizeof(*eng));
    assert(eng != NULL);
    assert(kira_fw_engine_init(eng) == 0);

    const char *app = "org.kiraos.updater";
    uint32_t id_allow = 0, id_deny = 0;

    /* Auto-registers app with default-deny. */
    kira_fw_rule_spec_t s_allow = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = must_cidr("10.0.0.0/8"),
        .port_min = 8000,
        .port_max = 8099,
        .action = KIRA_FW_ACTION_ALLOW,
        .enabled = true,
        .comment = "allow-internal"
    };
    assert(kira_fw_add_rule(eng, app, &s_allow, &id_allow) == 0);

    kira_fw_rule_spec_t s_deny = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = must_cidr("10.1.2.3/32"),
        .port_min = 8080,
        .port_max = 8080,
        .action = KIRA_FW_ACTION_DENY,
        .enabled = true,
        .comment = "deny-specific"
    };
    assert(kira_fw_add_rule(eng, app, &s_deny, &id_deny) == 0);

    kira_fw_packet_t pkt = {
        .app_id = app,
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("10.1.2.3"),
        .remote_port = 8080,
        .payload_bytes = 100
    };
    kira_fw_verdict_t v;

    /* Initially ALLOW is at index 0, so it wins. */
    assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_ALLOW && v.matched_rule_id == id_allow);

    /* Move DENY rule to index 0 -> DENY now wins! */
    assert(kira_fw_move_rule(eng, app, id_deny, 0) == 0);
    assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY && v.matched_rule_id == id_deny);

    /* Disable DENY rule -> ALLOW wins again. */
    assert(kira_fw_set_rule_enabled(eng, app, id_deny, false) == 0);
    assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_ALLOW && v.matched_rule_id == id_allow);

    /* Remove ALLOW rule -> falls back to default-deny. */
    assert(kira_fw_remove_rule(eng, app, id_allow) == 0);
    assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
    assert(v.action == KIRA_FW_ACTION_DENY && v.is_default_policy);

    /* Reset counters and verify zeroes. */
    kira_fw_reset_counters(eng);
    kira_fw_stats_t st;
    assert(kira_fw_get_global_stats(eng, &st) == 0);
    assert(st.total_evals == 0 && st.allowed_packets == 0 && st.denied_packets == 0);
    const kira_fw_rule_t *r = kira_fw_get_rule(eng, app, id_deny);
    assert(r != NULL && r->hit_count == 0);

    /* Flush and unregister. */
    assert(kira_fw_flush_app_rules(eng, app) == 0);
    assert(kira_fw_get_rule(eng, app, id_deny) == NULL);
    assert(kira_fw_unregister_app(eng, app) == 0);
    assert(eng->app_count == 0);

    free(eng);
    printf("  [pass] Rule reordering, enable/disable, removal, reset & flush\n");
}

static void test_log_ring_wrap_and_summary(void) {
    kira_fw_engine_t *eng = (kira_fw_engine_t *)calloc(1, sizeof(*eng));
    assert(eng != NULL);
    assert(kira_fw_engine_init(eng) == 0);

    kira_fw_rule_spec_t s_log = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_ANY,
        .cidr = must_cidr("0.0.0.0/0"),
        .port_min = 0,
        .port_max = 0,
        .action = KIRA_FW_ACTION_LOG,
        .enabled = true,
        .comment = "log-all"
    };
    assert(kira_fw_add_rule(eng, "org.kiraos.chat", &s_log, NULL) == 0);

    kira_fw_packet_t pkt = {
        .app_id = "org.kiraos.chat",
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_UDP,
        .remote_ip = must_ip("198.51.100.1"),
        .remote_port = 3478,
        .payload_bytes = 32
    };
    kira_fw_verdict_t v;

    /* Emit more than KIRA_FW_LOG_CAP logs to test ring buffer wrap-around. */
    const size_t total = KIRA_FW_LOG_CAP + 15;
    for (size_t i = 0; i < total; i++) {
        assert(kira_fw_evaluate(eng, &pkt, &v) == 0);
        assert(v.logged && v.action == KIRA_FW_ACTION_DENY);
    }
    assert(kira_fw_log_count(eng) == KIRA_FW_LOG_CAP);

    kira_fw_log_entry_t oldest, newest;
    assert(kira_fw_log_get(eng, 0, &oldest) == 0);
    assert(kira_fw_log_get(eng, KIRA_FW_LOG_CAP - 1, &newest) == 0);
    assert(oldest.seq == 16);
    assert(newest.seq == total);

    char summary[160];
    int n = kira_fw_format_summary(eng, summary, sizeof(summary));
    assert(n > 0);
    assert(strstr(summary, "FW[DENY]") != NULL);
    assert(strstr(summary, "apps=1") != NULL);
    printf("  [pass] Log ring wrap-around & summary: %s\n", summary);

    kira_fw_log_clear(eng);
    assert(kira_fw_log_count(eng) == 0);
    free(eng);
}

static void test_invalid_inputs(void) {
    kira_fw_engine_t *eng = (kira_fw_engine_t *)calloc(1, sizeof(*eng));
    assert(eng != NULL);
    assert(kira_fw_engine_init(NULL) == -1);
    assert(kira_fw_engine_init(eng) == 0);

    /* Default action cannot be LOG. */
    assert(kira_fw_set_default_action(eng, KIRA_FW_ACTION_LOG) == -1);
    assert(kira_fw_register_app(eng, "app.bad", KIRA_FW_ACTION_LOG) == -1);
    assert(kira_fw_register_app(eng, "", KIRA_FW_ACTION_DENY) == -1);
    assert(kira_fw_register_app(eng, "*", KIRA_FW_ACTION_DENY) == -1);

    /* RFC-W18-T3-A: reject ASCII control chars (< 0x20 or 0x7F) in app_id. */
    assert(kira_fw_register_app(eng, "app\nnewline", KIRA_FW_ACTION_DENY) == -1);
    assert(kira_fw_register_app(eng, "app\ttab", KIRA_FW_ACTION_DENY) == -1);
    assert(kira_fw_register_app(eng, "app\rret", KIRA_FW_ACTION_DENY) == -1);
    assert(kira_fw_register_app(eng, "app\x01soh", KIRA_FW_ACTION_DENY) == -1);
    assert(kira_fw_register_app(eng, "app\x1fus", KIRA_FW_ACTION_DENY) == -1);
    assert(kira_fw_register_app(eng, "app\x7f" "del", KIRA_FW_ACTION_DENY) == -1);

    kira_fw_rule_spec_t valid_spec = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = { .network = must_ip("10.20.30.99"), .mask = 0u, .prefix_len = 24 },
        .port_min = 443,
        .port_max = 443,
        .action = KIRA_FW_ACTION_ALLOW,
        .enabled = true
    };
    assert(kira_fw_add_rule(eng, "bad\x07" "bell", &valid_spec, NULL) == -1);
    uint32_t canon_rid = 0;
    assert(kira_fw_add_rule(eng, "app.canon", &valid_spec, &canon_rid) == 0);
    const kira_fw_rule_t *cr = kira_fw_get_rule(eng, "app.canon", canon_rid);
    assert(cr != NULL && cr->cidr.network == must_ip("10.20.30.0") && cr->cidr.mask == 0xFFFFFF00u);

    /* Invalid port range (min > max). */
    kira_fw_rule_spec_t bad_ports = {
        .direction = KIRA_FW_DIR_OUT,
        .proto = KIRA_FW_PROTO_TCP,
        .cidr = must_cidr("0.0.0.0/0"),
        .port_min = 9000,
        .port_max = 8000,
        .action = KIRA_FW_ACTION_ALLOW,
        .enabled = true
    };
    assert(kira_fw_add_rule(eng, "app.good", &bad_ports, NULL) == -1);

    /* Invalid packet direction/proto. */
    kira_fw_packet_t bad_pkt = {
        .app_id = "app.good",
        .direction = KIRA_FW_DIR_ANY,
        .proto = KIRA_FW_PROTO_TCP,
        .remote_ip = must_ip("1.1.1.1"),
        .remote_port = 80
    };
    kira_fw_verdict_t v;
    assert(kira_fw_evaluate(eng, &bad_pkt, &v) == -1);

    bad_pkt.direction = KIRA_FW_DIR_OUT;
    bad_pkt.proto = KIRA_FW_PROTO_ANY;
    assert(kira_fw_evaluate(eng, &bad_pkt, &v) == -1);

    free(eng);
    printf("  [pass] Invalid input & boundary validation\n");
}

int main(void) {
    printf("Running KiraOS v0.7.0 Per-App Firewall & IPv4 CIDR Policy Engine tests...\n");
    test_ipv4_and_cidr_parsing();
    test_default_deny_sandbox_policy();
    test_ordered_per_app_rules_and_logging();
    test_rule_mutation_reorder_and_reset();
    test_log_ring_wrap_and_summary();
    test_invalid_inputs();
    printf("ALL KIRA_FW TESTS PASSED.\n");
    return 0;
}
