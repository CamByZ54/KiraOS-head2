#include "kira_cgroup_io.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks_passed = 0;

#define CGIO_CHECK(cond)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
        g_checks_passed++;                                                   \
    } while (0)

static void test_io_max_parse_and_format(void) {
    kira_cgio_io_max_rule_t rule;
    const char *sample = "259:0 rbps=104857600 wbps=52428800 riops=4000 wiops=max";
    CGIO_CHECK(kira_cgio_parse_io_max_line(sample, &rule) == KIRA_CGIO_OK);
    CGIO_CHECK(rule.dev.major == 259U);
    CGIO_CHECK(rule.dev.minor == 0U);
    CGIO_CHECK(rule.rbps == 104857600ULL);
    CGIO_CHECK(rule.wbps == 52428800ULL);
    CGIO_CHECK(rule.riops == 4000ULL);
    CGIO_CHECK(rule.wiops == KIRA_CGIO_MAX_UNLIMITED);

    char formatted[256];
    int len = kira_cgio_format_io_max_line(&rule, formatted, sizeof(formatted));
    CGIO_CHECK(len > 0);
    CGIO_CHECK(strcmp(formatted, sample) == 0);

    /* Partial keys & arbitrary key ordering: omitted fields default to max */
    kira_cgio_io_max_rule_t partial;
    CGIO_CHECK(kira_cgio_parse_io_max_line("  259:1   wiops=750 rbps=max  \n", &partial) == KIRA_CGIO_OK);
    CGIO_CHECK(partial.dev.major == 259U && partial.dev.minor == 1U);
    CGIO_CHECK(partial.rbps == KIRA_CGIO_MAX_UNLIMITED);
    CGIO_CHECK(partial.wbps == KIRA_CGIO_MAX_UNLIMITED);
    CGIO_CHECK(partial.riops == KIRA_CGIO_MAX_UNLIMITED);
    CGIO_CHECK(partial.wiops == 750ULL);

    /* Multi-line table with comments, blank lines, and duplicate override */
    const char *table_txt =
        "# KiraOS NVMe io.max table\n"
        "\n"
        "259:0 rbps=104857600 wbps=52428800 riops=4000 wiops=max\n"
        "8:0 rbps=50000000 wbps=25000000 riops=1000 wiops=500\n"
        "259:0 rbps=26214400 wbps=10485760 riops=500 wiops=250\n";
    kira_cgio_io_max_table_t tbl;
    CGIO_CHECK(kira_cgio_parse_io_max_table(table_txt, &tbl) == KIRA_CGIO_OK);
    CGIO_CHECK(tbl.count == 2U);
    CGIO_CHECK(tbl.rules[0].dev.major == 259U && tbl.rules[0].rbps == 26214400ULL);
    CGIO_CHECK(tbl.rules[1].dev.major == 8U && tbl.rules[1].wiops == 500ULL);

    char out_tbl[512];
    CGIO_CHECK(kira_cgio_format_io_max_table(&tbl, out_tbl, sizeof(out_tbl)) > 0);
    kira_cgio_io_max_table_t roundtrip;
    CGIO_CHECK(kira_cgio_parse_io_max_table(out_tbl, &roundtrip) == KIRA_CGIO_OK);
    CGIO_CHECK(roundtrip.count == 2U);
    CGIO_CHECK(roundtrip.rules[0].wbps == 10485760ULL);
    CGIO_CHECK(roundtrip.rules[1].riops == 1000ULL);

    /* Error cases */
    CGIO_CHECK(kira_cgio_parse_io_max_line("", &rule) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_parse_io_max_line("259:0", &rule) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_parse_io_max_line("259 rbps=100", &rule) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_parse_io_max_line("259:0 badkey=100", &rule) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_parse_io_max_line("259:0 rbps=-5", &rule) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_format_io_max_line(&rule, formatted, 8U) == KIRA_CGIO_ERR_NOSPC);
}

static void test_io_weight_parse_format_and_clamp(void) {
    CGIO_CHECK(kira_cgio_clamp_weight(-50) == 1U);
    CGIO_CHECK(kira_cgio_clamp_weight(0) == 1U);
    CGIO_CHECK(kira_cgio_clamp_weight(1) == 1U);
    CGIO_CHECK(kira_cgio_clamp_weight(100) == 100U);
    CGIO_CHECK(kira_cgio_clamp_weight(10000) == 10000U);
    CGIO_CHECK(kira_cgio_clamp_weight(999999) == 10000U);

    kira_cgio_io_weight_entry_t e;
    char buf[64];

    CGIO_CHECK(kira_cgio_parse_io_weight_line("default 100", &e) == KIRA_CGIO_OK);
    CGIO_CHECK(e.is_default && e.weight == 100U);
    CGIO_CHECK(kira_cgio_format_io_weight_line(&e, buf, sizeof(buf)) > 0);
    CGIO_CHECK(strcmp(buf, "default 100") == 0);

    CGIO_CHECK(kira_cgio_parse_io_weight_line("259:0 500", &e) == KIRA_CGIO_OK);
    CGIO_CHECK(!e.is_default && e.dev.major == 259U && e.dev.minor == 0U && e.weight == 500U);
    CGIO_CHECK(kira_cgio_format_io_weight_line(&e, buf, sizeof(buf)) > 0);
    CGIO_CHECK(strcmp(buf, "259:0 500") == 0);

    /* Out-of-range clamping on parse */
    CGIO_CHECK(kira_cgio_parse_io_weight_line("default 0", &e) == KIRA_CGIO_OK);
    CGIO_CHECK(e.weight == 1U);
    CGIO_CHECK(kira_cgio_parse_io_weight_line("259:0 50000", &e) == KIRA_CGIO_OK);
    CGIO_CHECK(e.weight == 10000U);
    CGIO_CHECK(kira_cgio_parse_io_weight_line("259:0 -12", &e) == KIRA_CGIO_OK);
    CGIO_CHECK(e.weight == 1U);

    /* Multi-line weight table & resolution */
    const char *wtxt = "default 100\n259:0 500\n259:1 25000\n";
    kira_cgio_io_weight_table_t wtbl;
    CGIO_CHECK(kira_cgio_parse_io_weight_table(wtxt, &wtbl) == KIRA_CGIO_OK);
    CGIO_CHECK(wtbl.has_default && wtbl.default_weight == 100U);
    CGIO_CHECK(wtbl.override_count == 2U);
    CGIO_CHECK(kira_cgio_weight_table_resolve(&wtbl, 259U, 0U) == 500U);
    CGIO_CHECK(kira_cgio_weight_table_resolve(&wtbl, 259U, 1U) == 10000U);
    CGIO_CHECK(kira_cgio_weight_table_resolve(&wtbl, 8U, 0U) == 100U);

    char wout[256];
    CGIO_CHECK(kira_cgio_format_io_weight_table(&wtbl, wout, sizeof(wout)) > 0);
    CGIO_CHECK(strcmp(wout, "default 100\n259:0 500\n259:1 10000\n") == 0);

    /* Malformed weight lines */
    CGIO_CHECK(kira_cgio_parse_io_weight_line("default", &e) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_parse_io_weight_line("default abc", &e) == KIRA_CGIO_ERR_PARSE);
    CGIO_CHECK(kira_cgio_parse_io_weight_line("259:0 100 extra", &e) == KIRA_CGIO_ERR_PARSE);
}

static void test_dual_token_bucket_throttler(void) {
    /* Bandwidth limit: 100 MB/s read, 50 MB/s write; IOPS: 100 read, 50 write; 1000ms burst */
    kira_cgio_io_max_rule_t rule;
    kira_cgio_rule_init_unlimited(&rule, 259U, 0U);
    rule.rbps = 100000000ULL;  /* 100,000,000 B/s */
    rule.wbps = 50000000ULL;   /*  50,000,000 B/s */
    rule.riops = 100ULL;       /* 100 read IOPS   */
    rule.wiops = 50ULL;        /*  50 write IOPS  */

    kira_cgio_bucket_t bucket;
    CGIO_CHECK(kira_cgio_bucket_init(&bucket, &rule, 1000U, 1000U) == KIRA_CGIO_OK);

    /* Consume full 100 MB read burst in 2 x 50 MB ops at t=1000ms -> allowed */
    CGIO_CHECK(kira_cgio_bucket_consume(&bucket, 1000U, 50000000ULL, false) == 0U);
    CGIO_CHECK(kira_cgio_bucket_consume(&bucket, 1000U, 50000000ULL, false) == 0U);

    /* Next 10 MB read at t=1000ms exceeds bandwidth: needs 10MB / 100MB/s = 100 ms */
    uint64_t delay = kira_cgio_bucket_consume(&bucket, 1000U, 10000000ULL, false);
    CGIO_CHECK(delay == 100U);

    /* Retry halfway (t=1050ms): still needs 50 ms */
    delay = kira_cgio_bucket_consume(&bucket, 1050U, 10000000ULL, false);
    CGIO_CHECK(delay == 50U);

    /* Retry at t=1100ms: exact refill -> allowed! */
    CGIO_CHECK(kira_cgio_bucket_consume(&bucket, 1100U, 10000000ULL, false) == 0U);

    /* Independent write channel: exhaust 50 write IOPS with tiny 4KB writes at t=1100ms */
    for (int i = 0; i < 50; i++) {
        CGIO_CHECK(kira_cgio_bucket_consume(&bucket, 1100U, 4096ULL, true) == 0U);
    }
    /* 51st write at t=1100ms hits write IOPS cap (50 IOPS -> 20 ms per op) */
    uint64_t w_delay = kira_cgio_bucket_consume(&bucket, 1100U, 4096ULL, true);
    CGIO_CHECK(w_delay == 20U);

    /* After waiting 20ms (t=1120ms), 1 write IOPS token has refilled -> allowed */
    CGIO_CHECK(kira_cgio_bucket_consume(&bucket, 1120U, 4096ULL, true) == 0U);

    kira_cgio_bucket_stats_t st;
    CGIO_CHECK(kira_cgio_bucket_get_stats(&bucket, &st) == KIRA_CGIO_OK);
    CGIO_CHECK(st.allowed_ops == 54U);
    CGIO_CHECK(st.throttled_ops == 3U);
    CGIO_CHECK(st.allowed_read_bytes == 110000000ULL);
    CGIO_CHECK(st.allowed_write_bytes == 51ULL * 4096ULL);
    CGIO_CHECK(st.max_delay_ms == 100U);

    /* Zero limit returns KIRA_CGIO_DELAY_BLOCKED */
    kira_cgio_io_max_rule_t zero_rule = rule;
    zero_rule.wbps = 0ULL;
    CGIO_CHECK(kira_cgio_bucket_reconfigure(&bucket, &zero_rule, 1000U, 2000U) == KIRA_CGIO_OK);
    CGIO_CHECK(kira_cgio_bucket_consume(&bucket, 2000U, 4096ULL, true) == KIRA_CGIO_DELAY_BLOCKED);
}

static void test_aaa_gaming_policy_engine_and_fs_apply(void) {
    kira_cgio_policy_engine_t engine;
    CGIO_CHECK(kira_cgio_policy_init(&engine, 259U, 0U, KIRA_CGIO_MODE_AAA_GAMING, 5000U) == KIRA_CGIO_OK);
    CGIO_CHECK(strcmp(kira_cgio_mode_name(engine.mode), "aaa_gaming") == 0);
    CGIO_CHECK(strcmp(kira_cgio_class_name(KIRA_CGIO_CLASS_AAA_GAME), "aaa_game") == 0);

    /* AAA game gets unlimited NVMe bandwidth and max weight (10000) */
    char max_str[256];
    char wt_str[256];
    CGIO_CHECK(kira_cgio_policy_render_io_max(&engine, KIRA_CGIO_CLASS_AAA_GAME, max_str, sizeof(max_str)) > 0);
    CGIO_CHECK(strcmp(max_str, "259:0 rbps=max wbps=max riops=max wiops=max") == 0);
    CGIO_CHECK(kira_cgio_policy_render_io_weight(&engine, KIRA_CGIO_CLASS_AAA_GAME, wt_str, sizeof(wt_str)) > 0);
    CGIO_CHECK(strcmp(wt_str, "default 10000\n259:0 10000\n") == 0);

    /* AAA game streaming 512 MiB textures is never throttled */
    CGIO_CHECK(kira_cgio_policy_consume(&engine, KIRA_CGIO_CLASS_AAA_GAME, 5000U, 536870912ULL, false) == 0U);

    /* Background updater trying to write 20 MiB at once during AAA gaming gets throttled
     * (AAA_GAMING background wbps = 10 MiB/s, burst = 10 MiB -> 10 MiB allowed, next 10 MiB delayed 1000ms) */
    CGIO_CHECK(kira_cgio_policy_consume(&engine, KIRA_CGIO_CLASS_BACKGROUND, 5000U, 10485760ULL, true) == 0U);
    uint64_t bg_delay = kira_cgio_policy_consume(&engine, KIRA_CGIO_CLASS_BACKGROUND, 5000U, 10485760ULL, true);
    CGIO_CHECK(bg_delay == 1000U);

    /* Switching back to BALANCED relaxes background write cap to 100 MiB/s */
    CGIO_CHECK(kira_cgio_policy_set_mode(&engine, KIRA_CGIO_MODE_BALANCED, 6000U) == KIRA_CGIO_OK);
    CGIO_CHECK(kira_cgio_policy_consume(&engine, KIRA_CGIO_CLASS_BACKGROUND, 6000U, 52428800ULL, true) == 0U);

    /* Apply to a temporary cgroup directory and verify file round-trip */
    char tmp_dir[128];
    (void)snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/kira_cgio_test_%ld", (long)getpid());
    CGIO_CHECK(mkdir(tmp_dir, 0700) == 0);

    CGIO_CHECK(kira_cgio_policy_set_mode(&engine, KIRA_CGIO_MODE_AAA_GAMING, 7000U) == KIRA_CGIO_OK);
    CGIO_CHECK(kira_cgio_policy_apply_cgroup_dir(&engine, KIRA_CGIO_CLASS_BACKGROUND, tmp_dir) == KIRA_CGIO_OK);

    char max_path[256];
    char wt_path[256];
    (void)snprintf(max_path, sizeof(max_path), "%s/io.max", tmp_dir);
    (void)snprintf(wt_path, sizeof(wt_path), "%s/io.weight", tmp_dir);

    kira_cgio_io_max_table_t disk_max;
    kira_cgio_io_weight_table_t disk_wt;
    CGIO_CHECK(kira_cgio_read_io_max_file(max_path, &disk_max) == KIRA_CGIO_OK);
    CGIO_CHECK(disk_max.count == 1U);
    CGIO_CHECK(disk_max.rules[0].dev.major == 259U && disk_max.rules[0].rbps == 26214400ULL);
    CGIO_CHECK(disk_max.rules[0].wbps == 10485760ULL && disk_max.rules[0].wiops == 250ULL);

    CGIO_CHECK(kira_cgio_read_io_weight_file(wt_path, &disk_wt) == KIRA_CGIO_OK);
    CGIO_CHECK(kira_cgio_weight_table_resolve(&disk_wt, 259U, 0U) == 10U);

    (void)unlink(max_path);
    (void)unlink(wt_path);
    (void)rmdir(tmp_dir);
}

int main(void) {
    test_io_max_parse_and_format();
    test_io_weight_parse_format_and_clamp();
    test_dual_token_bucket_throttler();
    test_aaa_gaming_policy_engine_and_fs_apply();

    printf("PASS: test_cgroup_io (%d checks passed)\n", g_checks_passed);
    return 0;
}
