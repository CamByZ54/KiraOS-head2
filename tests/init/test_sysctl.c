#define _POSIX_C_SOURCE 200809L

#include "kira_sysctl.h"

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

#define ASSERT_EQ_U32(a, b) do { \
    unsigned long _va = (unsigned long)(a); \
    unsigned long _vb = (unsigned long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lu) != %s (%lu)\n", \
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

/* Helper: recursively create directories for a mock /proc/sys path */
static int mkdir_p(const char *dir) {
    char tmp[KIRA_SYSCTL_PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", dir);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return -1;
    }
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int write_mock_sysctl(const char *root, const char *key, const char *val) {
    char path[KIRA_SYSCTL_PATH_MAX];
    if (kira_sysctl_key_to_path(root, key, path, sizeof(path)) != KIRA_SYSCTL_OK) {
        return -1;
    }
    char *slash = strrchr(path, '/');
    if (slash != NULL) {
        *slash = '\0';
        if (mkdir_p(path) != 0) {
            return -1;
        }
    }
    return kira_sysctl_write_param(root, key, val);
}

static void cleanup_mock_tree(const char *root) {
    const char *files[] = {
        "kernel/kptr_restrict",
        "kernel/dmesg_restrict",
        "kernel/randomize_va_space",
        "kernel/yama/ptrace_scope",
        "kernel/unprivileged_bpf_disabled",
        "net/ipv4/tcp_syncookies",
        "net/ipv4/conf/all/rp_filter",
        "net/ipv4/conf/all/accept_redirects",
        "net/ipv4/icmp_echo_ignore_broadcasts",
        "fs/protected_hardlinks",
        "fs/protected_symlinks",
        "fs/suid_dumpable",
        "kernel/hostname"
    };
    char p[KIRA_SYSCTL_PATH_MAX];
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        (void)snprintf(p, sizeof(p), "%s/%s", root, files[i]);
        (void)unlink(p);
    }
    const char *dirs[] = {
        "kernel/yama",
        "kernel",
        "net/ipv4/conf/all",
        "net/ipv4/conf",
        "net/ipv4",
        "net",
        "fs",
        ""
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        if (dirs[i][0] == '\0') {
            (void)rmdir(root);
        } else {
            (void)snprintf(p, sizeof(p), "%s/%s", root, dirs[i]);
            (void)rmdir(p);
        }
    }
}

/* --- Tests --- */

static void test_key_validation_and_traversal_safety(void) {
    ASSERT_TRUE(kira_sysctl_key_is_valid("kernel.kptr_restrict"));
    ASSERT_TRUE(kira_sysctl_key_is_valid("net.ipv4.conf.all.rp_filter"));
    ASSERT_TRUE(kira_sysctl_key_is_valid("kernel/dmesg_restrict"));
    ASSERT_TRUE(kira_sysctl_key_is_valid("net.ipv4.tcp_syncookies"));
    ASSERT_TRUE(kira_sysctl_key_is_valid("vm.swappiness"));

    /* Unsafe / malformed keys must be rejected */
    ASSERT_TRUE(!kira_sysctl_key_is_valid(NULL));
    ASSERT_TRUE(!kira_sysctl_key_is_valid(""));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("single"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid(".kernel.kptr_restrict"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel.kptr_restrict."));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("/kernel/kptr_restrict"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel..kptr_restrict"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel/../etc/passwd"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("../../etc/shadow"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel.foo//bar"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel\\kptr_restrict"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel.kptr restrict"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel.-bad"));
    ASSERT_TRUE(!kira_sysctl_key_is_valid("kernel.foo;rm"));

    char path[KIRA_SYSCTL_PATH_MAX];
    ASSERT_EQ_INT(kira_sysctl_key_to_path(NULL, "../etc/passwd", path, sizeof(path)),
                  KIRA_SYSCTL_ERR_UNSAFE);
    ASSERT_EQ_INT(kira_sysctl_key_to_path("/proc/../etc", "kernel.kptr_restrict", path, sizeof(path)),
                  KIRA_SYSCTL_ERR_UNSAFE);
}

static void test_key_to_path_and_reverse_mapping(void) {
    char path[KIRA_SYSCTL_PATH_MAX];
    char key[KIRA_SYSCTL_KEY_MAX];

    ASSERT_EQ_INT(kira_sysctl_key_to_path(NULL, "kernel.kptr_restrict", path, sizeof(path)),
                  KIRA_SYSCTL_OK);
    ASSERT_STR_EQ(path, "/proc/sys/kernel/kptr_restrict");

    ASSERT_EQ_INT(kira_sysctl_path_to_key(NULL, path, key, sizeof(key)),
                  KIRA_SYSCTL_OK);
    ASSERT_STR_EQ(key, "kernel.kptr_restrict");

    /* Slash-separated input key maps identically */
    ASSERT_EQ_INT(kira_sysctl_key_to_path("/tmp/mock_proc/", "net/ipv4/tcp_syncookies",
                                          path, sizeof(path)),
                  KIRA_SYSCTL_OK);
    ASSERT_STR_EQ(path, "/tmp/mock_proc/net/ipv4/tcp_syncookies");

    ASSERT_EQ_INT(kira_sysctl_path_to_key("/tmp/mock_proc", path, key, sizeof(key)),
                  KIRA_SYSCTL_OK);
    ASSERT_STR_EQ(key, "net.ipv4.tcp_syncookies");

    /* Buffer overflow protection */
    char tiny[12];
    ASSERT_EQ_INT(kira_sysctl_key_to_path(NULL, "kernel.kptr_restrict", tiny, sizeof(tiny)),
                  KIRA_SYSCTL_ERR_OVERFLOW);
}

static void test_parse_sysctl_conf_and_lookup(void) {
    const char *conf =
        "# KiraOS v1.4.0 hardened sysctl.conf\n"
        "; Semicolon comment line\n"
        "\n"
        "kernel.kptr_restrict = 1\n"
        "kernel.kptr_restrict = 2   # override with stricter value\n"
        "  kernel/dmesg_restrict=1 ; inline semicolon comment\n"
        "-net.ipv4.tcp_syncookies = 1\n"
        "kernel.randomize_va_space = \"2\"\n"
        "kernel.hostname = 'kira-workstation' # quoted string\n";

    kira_sysctl_table_t tbl;
    ASSERT_EQ_INT(kira_sysctl_parse_string(conf, &tbl), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)tbl.count, 6);

    /* Last-wins lookup for overridden key */
    const kira_sysctl_entry_t *e = kira_sysctl_table_get(&tbl, "kernel.kptr_restrict");
    ASSERT_TRUE(e != NULL);
    ASSERT_STR_EQ(e->value, "2");
    ASSERT_EQ_U32(e->line_number, 5U);
    ASSERT_TRUE(!e->ignore_errors);

    /* Normalized slash key lookup */
    e = kira_sysctl_table_get(&tbl, "kernel/dmesg_restrict");
    ASSERT_TRUE(e != NULL);
    ASSERT_STR_EQ(e->key, "kernel.dmesg_restrict");
    ASSERT_STR_EQ(e->value, "1");

    /* Ignore-errors '-' prefix preserved */
    e = kira_sysctl_table_get(&tbl, "net.ipv4.tcp_syncookies");
    ASSERT_TRUE(e != NULL);
    ASSERT_TRUE(e->ignore_errors);
    ASSERT_STR_EQ(e->value, "1");

    /* Quoted values unquoted cleanly */
    e = kira_sysctl_table_get(&tbl, "kernel.randomize_va_space");
    ASSERT_TRUE(e != NULL);
    ASSERT_STR_EQ(e->value, "2");

    e = kira_sysctl_table_get(&tbl, "kernel.hostname");
    ASSERT_TRUE(e != NULL);
    ASSERT_STR_EQ(e->value, "kira-workstation");

    /* Round-trip formatting */
    char formatted[2048];
    ASSERT_EQ_INT(kira_sysctl_format_conf(&tbl, formatted, sizeof(formatted)), KIRA_SYSCTL_OK);
    ASSERT_TRUE(strstr(formatted, "-net.ipv4.tcp_syncookies = 1\n") != NULL);

    kira_sysctl_table_t roundtrip;
    ASSERT_EQ_INT(kira_sysctl_parse_string(formatted, &roundtrip), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)roundtrip.count, (int)tbl.count);
}

static void test_parse_syntax_errors(void) {
    kira_sysctl_table_t tbl;

    /* Missing '=' on line 2 */
    ASSERT_EQ_INT(kira_sysctl_parse_string("kernel.dmesg_restrict = 1\ninvalid_line_no_eq\n", &tbl),
                  KIRA_SYSCTL_ERR_SYNTAX);
    ASSERT_EQ_U32(tbl.error_line, 2U);

    /* Path traversal key on line 3 */
    ASSERT_EQ_INT(kira_sysctl_parse_string("# ok\n\nkernel/../etc/passwd = 1\n", &tbl),
                  KIRA_SYSCTL_ERR_SYNTAX);
    ASSERT_EQ_U32(tbl.error_line, 3U);

    /* Unterminated quote */
    ASSERT_EQ_INT(kira_sysctl_parse_string("kernel.hostname = \"unterminated\n", &tbl),
                  KIRA_SYSCTL_ERR_SYNTAX);
    ASSERT_EQ_U32(tbl.error_line, 1U);
}

static void test_mock_procfs_hardened_baseline_100_percent(void) {
    char mock_root[128];
    (void)snprintf(mock_root, sizeof(mock_root), "/tmp/kira_sysctl_pass_%ld", (long)getpid());
    cleanup_mock_tree(mock_root);

    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.kptr_restrict", "2"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.dmesg_restrict", "1"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.randomize_va_space", "2"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.tcp_syncookies", "1"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.yama.ptrace_scope", "2"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.unprivileged_bpf_disabled", "1"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "fs.protected_hardlinks", "1"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "fs.protected_symlinks", "1"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "fs.suid_dumpable", "0"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.conf.all.rp_filter", "1"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.conf.all.accept_redirects", "0"), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.icmp_echo_ignore_broadcasts", "1"), KIRA_SYSCTL_OK);

    /* Verify read_param trims trailing newline */
    char val[64];
    ASSERT_EQ_INT(kira_sysctl_read_param(mock_root, "kernel.kptr_restrict", val, sizeof(val)),
                  KIRA_SYSCTL_OK);
    ASSERT_STR_EQ(val, "2");

    kira_sysctl_baseline_t baseline;
    kira_sysctl_baseline_init_default(&baseline);
    ASSERT_EQ_INT((int)baseline.count, 12);

    kira_sysctl_report_t report;
    ASSERT_EQ_INT(kira_sysctl_audit_procfs(mock_root, &baseline, &report), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)report.passed_count, 12);
    ASSERT_EQ_INT((int)report.failed_count, 0);
    ASSERT_EQ_INT((int)report.missing_count, 0);
    ASSERT_EQ_INT((int)report.critical_failures, 0);
    ASSERT_EQ_U32(report.earned_weight, 100U);
    ASSERT_EQ_U32(report.total_weight, 100U);
    ASSERT_EQ_U32(report.score_pct, 100U);
    ASSERT_EQ_INT(report.grade, KIRA_SYSCTL_GRADE_A);

    char rem[2048];
    ASSERT_EQ_INT(kira_sysctl_generate_remediation_conf(&report, rem, sizeof(rem)), KIRA_SYSCTL_OK);
    ASSERT_TRUE(strstr(rem, "No changes required") != NULL);

    cleanup_mock_tree(mock_root);
}

static void test_mock_procfs_degraded_and_remediation(void) {
    char mock_root[128];
    (void)snprintf(mock_root, sizeof(mock_root), "/tmp/kira_sysctl_fail_%ld", (long)getpid());
    cleanup_mock_tree(mock_root);

    /* Weak values for critical/high controls */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.kptr_restrict", "0"), KIRA_SYSCTL_OK);       /* FAIL (15, CRIT) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.dmesg_restrict", "0"), KIRA_SYSCTL_OK);      /* FAIL (10, HIGH) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.randomize_va_space", "2"), KIRA_SYSCTL_OK);  /* PASS (15) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.tcp_syncookies", "notanint"), KIRA_SYSCTL_OK); /* PARSE_ERR (10, HIGH) */
    /* Leave kernel.yama.ptrace_scope missing (10, HIGH) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "kernel.unprivileged_bpf_disabled", "1"), KIRA_SYSCTL_OK); /* PASS (8) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "fs.protected_hardlinks", "1"), KIRA_SYSCTL_OK);     /* PASS (6) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "fs.protected_symlinks", "1"), KIRA_SYSCTL_OK);      /* PASS (6) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "fs.suid_dumpable", "0"), KIRA_SYSCTL_OK);           /* PASS (6) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.conf.all.rp_filter", "1"), KIRA_SYSCTL_OK);/* PASS (5) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.conf.all.accept_redirects", "0"), KIRA_SYSCTL_OK); /* PASS (5) */
    ASSERT_EQ_INT(write_mock_sysctl(mock_root, "net.ipv4.icmp_echo_ignore_broadcasts", "1"), KIRA_SYSCTL_OK); /* PASS (4) */

    kira_sysctl_baseline_t baseline;
    kira_sysctl_baseline_init_default(&baseline);

    kira_sysctl_report_t report;
    ASSERT_EQ_INT(kira_sysctl_audit_procfs(mock_root, &baseline, &report), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)report.passed_count, 8);
    ASSERT_EQ_INT((int)report.failed_count, 2);
    ASSERT_EQ_INT((int)report.missing_count, 1);
    ASSERT_EQ_INT((int)report.parse_err_count, 1);
    ASSERT_EQ_INT((int)report.critical_failures, 1);
    ASSERT_EQ_INT((int)report.high_failures, 3);
    ASSERT_EQ_U32(report.earned_weight, 55U);
    ASSERT_EQ_U32(report.total_weight, 100U);
    ASSERT_EQ_U32(report.score_pct, 55U);
    ASSERT_EQ_INT(report.grade, KIRA_SYSCTL_GRADE_D);

    /* Generate remediation sysctl.conf and verify it parses cleanly and fixes every failed item */
    char rem[4096];
    ASSERT_EQ_INT(kira_sysctl_generate_remediation_conf(&report, rem, sizeof(rem)), KIRA_SYSCTL_OK);
    ASSERT_TRUE(strstr(rem, "kernel.kptr_restrict = 2") != NULL);
    ASSERT_TRUE(strstr(rem, "kernel.dmesg_restrict = 1") != NULL);
    ASSERT_TRUE(strstr(rem, "net.ipv4.tcp_syncookies = 1") != NULL);
    ASSERT_TRUE(strstr(rem, "kernel.yama.ptrace_scope = 1") != NULL);

    kira_sysctl_table_t rem_tbl;
    ASSERT_EQ_INT(kira_sysctl_parse_string(rem, &rem_tbl), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)rem_tbl.count, 4);

    /* Apply remediation to mock procfs and re-audit -> should now score 100/100 Grade A */
    for (size_t i = 0; i < rem_tbl.count; i++) {
        ASSERT_EQ_INT(write_mock_sysctl(mock_root, rem_tbl.entries[i].key, rem_tbl.entries[i].value),
                      KIRA_SYSCTL_OK);
    }

    kira_sysctl_report_t after;
    ASSERT_EQ_INT(kira_sysctl_audit_procfs(mock_root, &baseline, &after), KIRA_SYSCTL_OK);
    ASSERT_EQ_U32(after.score_pct, 100U);
    ASSERT_EQ_INT(after.grade, KIRA_SYSCTL_GRADE_A);

    /* Format report check */
    char text_rep[4096];
    ASSERT_EQ_INT(kira_sysctl_format_report(&report, text_rep, sizeof(text_rep)), KIRA_SYSCTL_OK);
    ASSERT_TRUE(strstr(text_rep, "Score 55/100 (Grade D)") != NULL);
    ASSERT_TRUE(strstr(text_rep, "kernel.kptr_restrict") != NULL);

    cleanup_mock_tree(mock_root);
}

static void test_audit_table_and_custom_rules_and_critical_cap(void) {
    /* Custom baseline with all 4 operator types */
    kira_sysctl_baseline_t custom;
    memset(&custom, 0, sizeof(custom));

    ASSERT_EQ_INT(kira_sysctl_baseline_add_rule(
                      &custom, "kernel.kptr_restrict", KIRA_SYSCTL_OP_GE_INT, 2, "2",
                      KIRA_SYSCTL_SEV_CRITICAL, 5, "Hide kernel pointers"),
                  KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(kira_sysctl_baseline_add_rule(
                      &custom, "vm.swappiness", KIRA_SYSCTL_OP_LE_INT, 10, "10",
                      KIRA_SYSCTL_SEV_LOW, 45, "Keep swappiness low"),
                  KIRA_SYSCTL_OK);
    ASSERT_EQ_INT(kira_sysctl_baseline_add_rule(
                      &custom, "kernel.hostname", KIRA_SYSCTL_OP_EQ_STR, 0, "kiraos-sec",
                      KIRA_SYSCTL_SEV_LOW, 50, "Hardened hostname"),
                  KIRA_SYSCTL_OK);

    /* Fail ONLY the 5-point CRITICAL rule -> score is 95%, but grade must cap at C */
    const char *conf =
        "kernel.kptr_restrict = 1\n"
        "vm.swappiness = 5\n"
        "kernel.hostname = kiraos-sec\n";

    kira_sysctl_table_t tbl;
    ASSERT_EQ_INT(kira_sysctl_parse_string(conf, &tbl), KIRA_SYSCTL_OK);

    kira_sysctl_report_t report;
    ASSERT_EQ_INT(kira_sysctl_audit_table(&tbl, &custom, &report), KIRA_SYSCTL_OK);
    ASSERT_EQ_U32(report.score_pct, 95U);
    ASSERT_EQ_INT((int)report.critical_failures, 1);
    ASSERT_EQ_INT(report.grade, KIRA_SYSCTL_GRADE_C);
}

static void test_parse_file_and_live_procfs_smoke(void) {
    char conf_path[128];
    (void)snprintf(conf_path, sizeof(conf_path), "/tmp/kira_sysctl_test_%ld.conf", (long)getpid());

    FILE *fp = fopen(conf_path, "w");
    ASSERT_TRUE(fp != NULL);
    fprintf(fp, "# File test\nkernel.kptr_restrict = 2\nkernel.dmesg_restrict = 1\n");
    fclose(fp);

    kira_sysctl_table_t tbl;
    ASSERT_EQ_INT(kira_sysctl_parse_file(conf_path, &tbl), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)tbl.count, 2);
    ASSERT_STR_EQ(kira_sysctl_table_get(&tbl, "kernel.kptr_restrict")->value, "2");
    (void)unlink(conf_path);

    /* Missing file returns IO error */
    ASSERT_EQ_INT(kira_sysctl_parse_file("/tmp/nonexistent_kira_sysctl_xyz.conf", &tbl),
                  KIRA_SYSCTL_ERR_IO);

    /* Smoke test auditing live /proc/sys */
    kira_sysctl_baseline_t baseline;
    kira_sysctl_baseline_init_default(&baseline);
    kira_sysctl_report_t live_report;
    ASSERT_EQ_INT(kira_sysctl_audit_procfs(NULL, &baseline, &live_report), KIRA_SYSCTL_OK);
    ASSERT_EQ_INT((int)live_report.count, 12);
    ASSERT_TRUE(live_report.score_pct <= 100U);
    ASSERT_STR_EQ(kira_sysctl_status_name(KIRA_SYSCTL_STATUS_PASS), "PASS");
    ASSERT_STR_EQ(kira_sysctl_severity_name(KIRA_SYSCTL_SEV_CRITICAL), "CRITICAL");
    ASSERT_STR_EQ(kira_sysctl_grade_name(KIRA_SYSCTL_GRADE_A), "A");
    ASSERT_STR_EQ(kira_sysctl_op_name(KIRA_SYSCTL_OP_GE_INT), ">=");
}

int main(void) {
    printf("=== KiraOS v1.4.0 Kernel Hardening & Sysctl Baseline Auditor Tests ===\n");
    RUN_TEST(test_key_validation_and_traversal_safety);
    RUN_TEST(test_key_to_path_and_reverse_mapping);
    RUN_TEST(test_parse_sysctl_conf_and_lookup);
    RUN_TEST(test_parse_syntax_errors);
    RUN_TEST(test_mock_procfs_hardened_baseline_100_percent);
    RUN_TEST(test_mock_procfs_degraded_and_remediation);
    RUN_TEST(test_audit_table_and_custom_rules_and_critical_cap);
    RUN_TEST(test_parse_file_and_live_procfs_smoke);

    printf("Summary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
