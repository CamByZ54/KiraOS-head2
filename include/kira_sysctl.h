#ifndef KIRA_SYSCTL_H
#define KIRA_SYSCTL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_SYSCTL_OK             0
#define KIRA_SYSCTL_ERR_INVALID   -1
#define KIRA_SYSCTL_ERR_IO        -2
#define KIRA_SYSCTL_ERR_SYNTAX    -3
#define KIRA_SYSCTL_ERR_OVERFLOW  -4
#define KIRA_SYSCTL_ERR_NOT_FOUND -5
#define KIRA_SYSCTL_ERR_UNSAFE    -6

/* Fixed capacity limits (stack-friendly, zero heap allocation required) */
#define KIRA_SYSCTL_KEY_MAX        128
#define KIRA_SYSCTL_VAL_MAX        256
#define KIRA_SYSCTL_PATH_MAX       512
#define KIRA_SYSCTL_DESC_MAX       160
#define KIRA_SYSCTL_ERRMSG_MAX     160
#define KIRA_SYSCTL_MAX_ENTRIES    128
#define KIRA_SYSCTL_MAX_RULES      64

#define KIRA_SYSCTL_DEFAULT_PROC_ROOT "/proc/sys"
#define KIRA_SYSCTL_DEFAULT_CONF_PATH "/etc/sysctl.conf"

/* Comparison operator for baseline security rules */
typedef enum {
    KIRA_SYSCTL_OP_EQ_INT = 0, /* Actual integer value == expected_int */
    KIRA_SYSCTL_OP_GE_INT = 1, /* Actual integer value >= expected_int */
    KIRA_SYSCTL_OP_LE_INT = 2, /* Actual integer value <= expected_int */
    KIRA_SYSCTL_OP_EQ_STR = 3  /* Actual string value equals expected_str */
} kira_sysctl_op_t;

/* Rule severity levels */
typedef enum {
    KIRA_SYSCTL_SEV_LOW      = 1,
    KIRA_SYSCTL_SEV_MEDIUM   = 2,
    KIRA_SYSCTL_SEV_HIGH     = 3,
    KIRA_SYSCTL_SEV_CRITICAL = 4
} kira_sysctl_severity_t;

/* Per-rule audit outcome */
typedef enum {
    KIRA_SYSCTL_STATUS_PASS      = 0,
    KIRA_SYSCTL_STATUS_FAIL      = 1,
    KIRA_SYSCTL_STATUS_MISSING   = 2,
    KIRA_SYSCTL_STATUS_PARSE_ERR = 3
} kira_sysctl_status_t;

/* Overall security posture grade */
typedef enum {
    KIRA_SYSCTL_GRADE_F = 0,
    KIRA_SYSCTL_GRADE_D = 1,
    KIRA_SYSCTL_GRADE_C = 2,
    KIRA_SYSCTL_GRADE_B = 3,
    KIRA_SYSCTL_GRADE_A = 4
} kira_sysctl_grade_t;

/* Single parsed sysctl.conf entry */
typedef struct {
    char     key[KIRA_SYSCTL_KEY_MAX];
    char     value[KIRA_SYSCTL_VAL_MAX];
    uint32_t line_number;
    bool     ignore_errors; /* Leading '-' prefix in sysctl.conf(5) */
} kira_sysctl_entry_t;

/* Collection of parsed sysctl.conf entries */
typedef struct {
    kira_sysctl_entry_t entries[KIRA_SYSCTL_MAX_ENTRIES];
    size_t              count;
    uint32_t            error_line;
    char                error_msg[KIRA_SYSCTL_ERRMSG_MAX];
} kira_sysctl_table_t;

/* Single kernel hardening baseline rule */
typedef struct {
    char                   key[KIRA_SYSCTL_KEY_MAX];
    kira_sysctl_op_t       op;
    int64_t                expected_int;
    char                   expected_str[KIRA_SYSCTL_VAL_MAX];
    kira_sysctl_severity_t severity;
    uint32_t               weight;
    char                   description[KIRA_SYSCTL_DESC_MAX];
} kira_sysctl_rule_t;

/* Set of hardening baseline rules */
typedef struct {
    kira_sysctl_rule_t rules[KIRA_SYSCTL_MAX_RULES];
    size_t             count;
} kira_sysctl_baseline_t;

/* Audit finding for a single baseline rule */
typedef struct {
    kira_sysctl_rule_t   rule;
    kira_sysctl_status_t status;
    char                 actual_value[KIRA_SYSCTL_VAL_MAX];
    char                 resolved_path[KIRA_SYSCTL_PATH_MAX];
    uint32_t             earned_weight;
} kira_sysctl_finding_t;

/* Aggregate security posture audit report */
typedef struct {
    kira_sysctl_finding_t findings[KIRA_SYSCTL_MAX_RULES];
    size_t                count;
    size_t                passed_count;
    size_t                failed_count;
    size_t                missing_count;
    size_t                parse_err_count;
    size_t                critical_failures;
    size_t                high_failures;
    uint32_t              earned_weight;
    uint32_t              total_weight;
    uint32_t              score_pct; /* 0..100 */
    kira_sysctl_grade_t   grade;
} kira_sysctl_report_t;

/* --- Key validation & /proc/sys path mapping --- */

/* Validates a sysctl key (rejects traversal, empty segments, unsafe chars). */
bool kira_sysctl_key_is_valid(const char *key);

/* Normalizes a sysctl key (converts '/' separators to '.' into canonical form). */
int kira_sysctl_normalize_key(const char *key, char *out, size_t out_cap);

/* Safely maps a sysctl key (e.g. "kernel.kptr_restrict") to "<root>/kernel/kptr_restrict".
 * If proc_sys_root is NULL, defaults to KIRA_SYSCTL_DEFAULT_PROC_ROOT ("/proc/sys"). */
int kira_sysctl_key_to_path(const char *proc_sys_root,
                            const char *key,
                            char *path_out,
                            size_t path_cap);

/* Reverse-maps a "<root>/a/b/c" path back to canonical dotted key "a.b.c". */
int kira_sysctl_path_to_key(const char *proc_sys_root,
                            const char *path,
                            char *key_out,
                            size_t key_cap);

/* --- sysctl.conf parsing & lookup --- */

/* Parses sysctl.conf key=value text into table. */
int kira_sysctl_parse_string(const char *text, kira_sysctl_table_t *table);

/* Parses a sysctl.conf file from disk into table. */
int kira_sysctl_parse_file(const char *filepath, kira_sysctl_table_t *table);

/* Looks up the effective (last-wins) entry for key in table. Returns NULL if absent. */
const kira_sysctl_entry_t *kira_sysctl_table_get(const kira_sysctl_table_t *table,
                                                 const char *key);

/* Formats a parsed table back into canonical sysctl.conf text. */
int kira_sysctl_format_conf(const kira_sysctl_table_t *table,
                            char *out,
                            size_t out_cap);

/* --- Live / mock /proc/sys parameter I/O --- */

/* Reads and trims a sysctl value from live or mock /proc/sys. */
int kira_sysctl_read_param(const char *proc_sys_root,
                           const char *key,
                           char *val_out,
                           size_t val_cap);

/* Writes a sysctl value safely to a live or mock /proc/sys path. */
int kira_sysctl_write_param(const char *proc_sys_root,
                            const char *key,
                            const char *value);

/* --- Hardening baseline & security posture auditing --- */

/* Populates baseline with KiraOS v1.4.0's hardened kernel security baseline. */
void kira_sysctl_baseline_init_default(kira_sysctl_baseline_t *baseline);

/* Appends a custom rule to baseline (validates key and capacity). */
int kira_sysctl_baseline_add_rule(kira_sysctl_baseline_t *baseline,
                                  const char *key,
                                  kira_sysctl_op_t op,
                                  int64_t expected_int,
                                  const char *expected_str,
                                  kira_sysctl_severity_t severity,
                                  uint32_t weight,
                                  const char *description);

/* Audits live or mock /proc/sys directory against baseline and computes posture score. */
int kira_sysctl_audit_procfs(const char *proc_sys_root,
                             const kira_sysctl_baseline_t *baseline,
                             kira_sysctl_report_t *report);

/* Audits a parsed sysctl.conf table against baseline and computes posture score. */
int kira_sysctl_audit_table(const kira_sysctl_table_t *table,
                            const kira_sysctl_baseline_t *baseline,
                            kira_sysctl_report_t *report);

/* Generates a remediation sysctl.conf snippet for all non-passing findings. */
int kira_sysctl_generate_remediation_conf(const kira_sysctl_report_t *report,
                                          char *out,
                                          size_t out_cap);

/* Formats a human-readable audit summary report. */
int kira_sysctl_format_report(const kira_sysctl_report_t *report,
                              char *out,
                              size_t out_cap);

/* --- Label helpers --- */

const char *kira_sysctl_status_name(kira_sysctl_status_t status);
const char *kira_sysctl_severity_name(kira_sysctl_severity_t severity);
const char *kira_sysctl_grade_name(kira_sysctl_grade_t grade);
const char *kira_sysctl_op_name(kira_sysctl_op_t op);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SYSCTL_H */
