#define _POSIX_C_SOURCE 200809L

#include "kira_doctor.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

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

static bool write_dummy_file(const char *path, const char *content, mode_t mode) {
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return false;
    }
    if (content != NULL) {
        fputs(content, fp);
    }
    fclose(fp);
    return (chmod(path, mode) == 0);
}

static void test_live_full_run_and_formats(void) {
    kira_doctor_config_t cfg;
    kira_doctor_config_init(&cfg);

    kira_doctor_report_t report;
    ASSERT_EQ_INT(kira_doctor_run(&cfg, &report), KIRA_DOC_OK);
    ASSERT_STR_EQ(report.version, KIRA_DOCTOR_VERSION);
    ASSERT_TRUE(report.hostname[0] != '\0');
    ASSERT_TRUE(report.timestamp_epoch > 0);
    ASSERT_TRUE(strlen(report.timestamp_utc) == 20);
    /* Expect proc_mount, ram_available, fs_root, fs_workdir, core_binaries */
    ASSERT_EQ_INT(report.check_count, 5);
    ASSERT_EQ_INT(report.healthy_count + report.degraded_count + report.critical_count,
                  report.check_count);

    char text_buf[4096];
    size_t text_len = 0;
    ASSERT_EQ_INT(kira_doctor_format_text(&report, text_buf, sizeof(text_buf), &text_len),
                  KIRA_DOC_OK);
    ASSERT_TRUE(text_len > 0);
    ASSERT_TRUE(strstr(text_buf, "KiraOS Doctor v1.2.0") != NULL);
    ASSERT_TRUE(strstr(text_buf, "Overall Status:") != NULL);
    ASSERT_TRUE(strstr(text_buf, "proc_mount") != NULL);
    ASSERT_TRUE(strstr(text_buf, "ram_available") != NULL);
    ASSERT_TRUE(strstr(text_buf, "fs_root") != NULL);
    ASSERT_TRUE(strstr(text_buf, "fs_workdir") != NULL);
    ASSERT_TRUE(strstr(text_buf, "core_binaries") != NULL);

    char json_buf[8192];
    size_t json_len = 0;
    ASSERT_EQ_INT(kira_doctor_format_json(&report, json_buf, sizeof(json_buf), &json_len),
                  KIRA_DOC_OK);
    ASSERT_TRUE(json_len > 0);
    ASSERT_TRUE(json_buf[0] == '{');
    ASSERT_TRUE(json_buf[json_len - 1] == '}');
    ASSERT_TRUE(strstr(json_buf, "\"tool\":\"kira-doctor\"") != NULL);
    ASSERT_TRUE(strstr(json_buf, "\"overall_status\":\"") != NULL);
    ASSERT_TRUE(strstr(json_buf, "\"checks\":[") != NULL);
    ASSERT_TRUE(strstr(json_buf, "\"id\":\"proc_mount\"") != NULL);
    ASSERT_TRUE(strstr(json_buf, "\"id\":\"ram_available\"") != NULL);
    ASSERT_TRUE(strstr(json_buf, "\"id\":\"core_binaries\"") != NULL);
}

static void test_proc_mount_states(void) {
    kira_doctor_config_t cfg;
    kira_doctor_config_init(&cfg);
    kira_doctor_check_t chk;

    /* Live /proc should be healthy on Linux */
    ASSERT_EQ_INT(kira_doctor_check_proc(&cfg, &chk), KIRA_DOC_OK);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_HEALTHY);
    ASSERT_STR_EQ(chk.id, "proc_mount");

    /* Missing proc path should be CRITICAL */
    snprintf(cfg.proc_path, sizeof(cfg.proc_path), "/tmp/kira_doc_nonexistent_proc_%ld",
             (long)getpid());
    ASSERT_EQ_INT(kira_doctor_check_proc(&cfg, &chk), KIRA_DOC_OK);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_CRITICAL);

    /* Partial mock proc (only stat, missing mounts) should be DEGRADED */
    char mock_dir[128];
    char mock_stat[160];
    snprintf(mock_dir, sizeof(mock_dir), "/tmp/kira_doc_mock_proc_%ld", (long)getpid());
    snprintf(mock_stat, sizeof(mock_stat), "%s/stat", mock_dir);
    ASSERT_EQ_INT(mkdir(mock_dir, 0755), 0);
    ASSERT_TRUE(write_dummy_file(mock_stat, "cpu 0 0 0\n", 0644));

    snprintf(cfg.proc_path, sizeof(cfg.proc_path), "%s", mock_dir);
    ASSERT_EQ_INT(kira_doctor_check_proc(&cfg, &chk), KIRA_DOC_OK);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_DEGRADED);

    unlink(mock_stat);
    rmdir(mock_dir);
}

static void test_ram_thresholds(void) {
    kira_doctor_config_t cfg;
    kira_doctor_config_init(&cfg);
    kira_doctor_check_t chk;

    /* Very low thresholds -> HEALTHY */
    cfg.ram_degraded_mb = 1ULL;
    cfg.ram_critical_mb = 0ULL;
    ASSERT_EQ_INT(kira_doctor_check_ram(&cfg, &chk), KIRA_DOC_OK);
    ASSERT_TRUE(chk.has_metric);
    ASSERT_TRUE(chk.metric_total > 0);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_HEALTHY);

    /* Impossible degraded threshold -> DEGRADED */
    cfg.ram_degraded_mb = 1000000000ULL;
    cfg.ram_critical_mb = 1ULL;
    ASSERT_EQ_INT(kira_doctor_check_ram(&cfg, &chk), KIRA_DOC_OK);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_DEGRADED);

    /* Impossible critical threshold -> CRITICAL */
    cfg.ram_degraded_mb = 2000000000ULL;
    cfg.ram_critical_mb = 1000000000ULL;
    ASSERT_EQ_INT(kira_doctor_check_ram(&cfg, &chk), KIRA_DOC_OK);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_CRITICAL);
}

static void test_filesystem_thresholds_and_invalid_path(void) {
    kira_doctor_config_t cfg;
    kira_doctor_config_init(&cfg);
    kira_doctor_check_t chk;

    /* Healthy with permissive thresholds */
    cfg.fs_degraded_mb = 1ULL;
    cfg.fs_critical_mb = 0ULL;
    cfg.fs_degraded_pct = 0.0;
    cfg.fs_critical_pct = 0.0;
    ASSERT_EQ_INT(kira_doctor_check_filesystem("/", &cfg, &chk), KIRA_DOC_OK);
    ASSERT_STR_EQ(chk.id, "fs_root");
    ASSERT_EQ_INT(chk.status, KIRA_DOC_HEALTHY);
    ASSERT_TRUE(chk.has_metric);
    ASSERT_TRUE(chk.metric_total > 0);

    /* Degraded with high MB threshold */
    cfg.fs_degraded_mb = 100000000000ULL;
    cfg.fs_critical_mb = 1ULL;
    ASSERT_EQ_INT(kira_doctor_check_filesystem(".", &cfg, &chk), KIRA_DOC_OK);
    ASSERT_STR_EQ(chk.id, "fs_workdir");
    ASSERT_EQ_INT(chk.status, KIRA_DOC_DEGRADED);

    /* Critical with nonexistent path */
    ASSERT_EQ_INT(kira_doctor_check_filesystem("/nonexistent_kira_mount_xyz", &cfg, &chk),
                  KIRA_DOC_OK);
    ASSERT_EQ_INT(chk.status, KIRA_DOC_CRITICAL);
}

static void test_core_binaries_and_self_repair(void) {
    char base_dir[128];
    char bin_path[160];
    char rt_dir[160];
    /* Use exec-capable local build scratch dir instead of noexec /tmp */
    snprintf(base_dir, sizeof(base_dir), "build/kira_doc_repair_%ld", (long)getpid());
    snprintf(bin_path, sizeof(bin_path), "%s/kira_helper", base_dir);
    snprintf(rt_dir, sizeof(rt_dir), "%s/runtime", base_dir);

    ASSERT_EQ_INT(mkdir(base_dir, 0755), 0);
    /* Create non-executable required binary */
    ASSERT_TRUE(write_dummy_file(bin_path, "#!/bin/sh\necho ok\n", 0644));

    kira_doctor_config_t cfg;
    kira_doctor_config_init(&cfg);
    cfg.ram_degraded_mb = 1ULL;
    cfg.ram_critical_mb = 0ULL;
    cfg.fs_degraded_mb = 1ULL;
    cfg.fs_critical_mb = 0ULL;
    cfg.fs_degraded_pct = 0.0;
    cfg.fs_critical_pct = 0.0;
    cfg.core_binary_count = 0;
    ASSERT_EQ_INT(kira_doctor_config_add_binary(&cfg, "/bin/sh", true), KIRA_DOC_OK);
    ASSERT_EQ_INT(kira_doctor_config_add_binary(&cfg, bin_path, true), KIRA_DOC_OK);
    snprintf(cfg.runtime_dir, sizeof(cfg.runtime_dir), "%s", rt_dir);

    kira_doctor_report_t report;
    ASSERT_EQ_INT(kira_doctor_run(&cfg, &report), KIRA_DOC_OK);
    /* Missing runtime dir (DEGRADED) + non-exec required binary (CRITICAL) => CRITICAL */
    ASSERT_EQ_INT(report.overall_status, KIRA_DOC_CRITICAL);
    ASSERT_EQ_INT(report.repairable_count, 2);

    /* Dry-run should report 2 planned actions without mutating */
    ASSERT_EQ_INT(kira_doctor_self_repair(&cfg, &report, true), 2);
    ASSERT_EQ_INT(report.overall_status, KIRA_DOC_CRITICAL);
    ASSERT_EQ_INT(report.repaired_count, 0);

    /* Real self-repair should chmod +x the binary and mkdir the runtime dir */
    ASSERT_EQ_INT(kira_doctor_self_repair(&cfg, &report, false), 2);
    ASSERT_EQ_INT(report.overall_status, KIRA_DOC_HEALTHY);
    ASSERT_EQ_INT(report.repaired_count, 2);
    ASSERT_EQ_INT(access(bin_path, X_OK), 0);
    ASSERT_EQ_INT(access(rt_dir, R_OK | W_OK | X_OK), 0);

    /* Missing optional binary -> DEGRADED */
    ASSERT_EQ_INT(kira_doctor_config_add_binary(&cfg, "/tmp/no_such_opt_bin_kira", false),
                  KIRA_DOC_OK);
    kira_doctor_check_t bchk;
    ASSERT_EQ_INT(kira_doctor_check_binaries(&cfg, &bchk), KIRA_DOC_OK);
    ASSERT_EQ_INT(bchk.status, KIRA_DOC_DEGRADED);

    unlink(bin_path);
    rmdir(rt_dir);
    rmdir(base_dir);
}

static void test_json_escaping_and_buffer_overflow(void) {
    kira_doctor_report_t report;
    memset(&report, 0, sizeof(report));
    snprintf(report.version, sizeof(report.version), "%s", KIRA_DOCTOR_VERSION);
    snprintf(report.hostname, sizeof(report.hostname), "kira\"host\\01");
    snprintf(report.timestamp_utc, sizeof(report.timestamp_utc), "2026-12-06T12:00:00Z");
    report.timestamp_epoch = 1796558400;

    kira_doctor_check_t chk;
    memset(&chk, 0, sizeof(chk));
    snprintf(chk.id, sizeof(chk.id), "custom_check");
    snprintf(chk.name, sizeof(chk.name), "Check \"Quoted\"\nLine2");
    chk.category = KIRA_DOC_CAT_RUNTIME;
    chk.status = KIRA_DOC_DEGRADED;
    snprintf(chk.message, sizeof(chk.message), "Bad path C:\\kira\\tmp\t\"err\"");
    snprintf(chk.remediation, sizeof(chk.remediation), "Fix it");
    ASSERT_EQ_INT(kira_doctor_add_check(&report, &chk), KIRA_DOC_OK);
    ASSERT_EQ_INT(report.overall_status, KIRA_DOC_DEGRADED);

    char json[2048];
    size_t len = 0;
    ASSERT_EQ_INT(kira_doctor_format_json(&report, json, sizeof(json), &len), KIRA_DOC_OK);
    ASSERT_TRUE(strstr(json, "kira\\\"host\\\\01") != NULL);
    ASSERT_TRUE(strstr(json, "Check \\\"Quoted\\\"\\nLine2") != NULL);
    ASSERT_TRUE(strstr(json, "C:\\\\kira\\\\tmp\\t\\\"err\\\"") != NULL);

    /* Small buffer overflow checks */
    char tiny[16];
    ASSERT_EQ_INT(kira_doctor_format_json(&report, tiny, sizeof(tiny), NULL), KIRA_DOC_ERR_OVERFLOW);
    ASSERT_EQ_INT(kira_doctor_format_text(&report, tiny, sizeof(tiny), NULL), KIRA_DOC_ERR_OVERFLOW);
    ASSERT_EQ_INT(kira_doctor_format_json(NULL, json, sizeof(json), NULL), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_format_text(NULL, json, sizeof(json), NULL), KIRA_DOC_ERR_INVALID);
}

static void test_heal_scope_validation(void) {
    /* Valid /etc scope paths */
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc"), KIRA_DOC_OK);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/"), KIRA_DOC_OK);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/fstab"), KIRA_DOC_OK);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/kira/manifest.conf"), KIRA_DOC_OK);

    /* Reject NULL, empty, bulk roots, and lookalike prefixes */
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope(NULL), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope(""), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/var"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/var/log"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/home"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/home/kira"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc2"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etcetera/conf"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("etc/fstab"), KIRA_DOC_ERR_INVALID);

    /* Reject traversal and control characters */
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/.."), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/../var"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/kira/../../home"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/foo\nbar"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/foo\r"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/foo\tbar"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/\x01" "ctrl"), KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_validate_heal_scope("/etc/\x7f" "del"), KIRA_DOC_ERR_INVALID);
}

static void test_plan_quarantine_etc(void) {
    kira_heal_state_t st;
    memset(&st, 0, sizeof(st));
    st.epoch = 42ULL;
    st.etc_sha256[0] = 0xABU;
    st.gpt_tries[0] = 3U;
    st.gpt_tries[1] = 2U;
    st.active_slot = 0U;

    char dest[128];

    /* Nominal planning for slot 0 */
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  1796558400ULL, &st,
                                                  dest, sizeof(dest)),
                  KIRA_DOC_OK);
    ASSERT_STR_EQ(dest, "/var/quarantine/gen-1796558400-e42");

    /* Nominal planning for slot 1 with subpaths and trailing slash */
    st.active_slot = 1U;
    st.epoch = 7ULL;
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc/kira/net.conf",
                                                  "/var/quarantine/etc/",
                                                  100ULL, &st,
                                                  dest, sizeof(dest)),
                  KIRA_DOC_OK);
    ASSERT_STR_EQ(dest, "/var/quarantine/etc/gen-100-e7");

    /* Max uint64 values */
    st.epoch = 18446744073709551615ULL;
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  18446744073709551615ULL, &st,
                                                  dest, sizeof(dest)),
                  KIRA_DOC_OK);
    ASSERT_STR_EQ(dest, "/var/quarantine/gen-18446744073709551615-e18446744073709551615");

    /* Invalid etc_path */
    st.epoch = 5ULL;
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/var/lib", "/var/quarantine",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    ASSERT_STR_EQ(dest, "");
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc/../home", "/var/quarantine",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);

    /* Invalid qroot */
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", NULL,
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/tmp/quarantine",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine2",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine/../etc",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine/bad\n",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);

    /* Invalid state / slot */
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  10ULL, NULL, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    st.active_slot = 2U;
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  10ULL, &st, dest, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);

    /* Invalid output buffer */
    st.active_slot = 0U;
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  10ULL, &st, NULL, sizeof(dest)),
                  KIRA_DOC_ERR_INVALID);
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  10ULL, &st, dest, 0),
                  KIRA_DOC_ERR_INVALID);

    /* Exact buffer boundary: "/var/quarantine/gen-10-e5" has length 25 */
    char exact[26];
    char small[25];
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  10ULL, &st, small, sizeof(small)),
                  KIRA_DOC_ERR_OVERFLOW);
    ASSERT_STR_EQ(small, "");
    ASSERT_EQ_INT(kira_doctor_plan_quarantine_etc("/etc", "/var/quarantine",
                                                  10ULL, &st, exact, sizeof(exact)),
                  KIRA_DOC_OK);
    ASSERT_STR_EQ(exact, "/var/quarantine/gen-10-e5");
}

int main(void) {
    RUN_TEST(test_live_full_run_and_formats);
    RUN_TEST(test_proc_mount_states);
    RUN_TEST(test_ram_thresholds);
    RUN_TEST(test_filesystem_thresholds_and_invalid_path);
    RUN_TEST(test_core_binaries_and_self_repair);
    RUN_TEST(test_json_escaping_and_buffer_overflow);
    RUN_TEST(test_heal_scope_validation);
    RUN_TEST(test_plan_quarantine_etc);

    printf("kira-doctor tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
