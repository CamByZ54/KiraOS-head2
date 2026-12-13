#ifndef KIRA_DOCTOR_H
#define KIRA_DOCTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DOCTOR_VERSION        "1.2.0"

#define KIRA_DOC_OK                 0
#define KIRA_DOC_ERR_INVALID       -1
#define KIRA_DOC_ERR_IO            -2
#define KIRA_DOC_ERR_OVERFLOW      -3
#define KIRA_DOC_ERR_LIMIT         -4

#define KIRA_DOC_MAX_CHECKS        32
#define KIRA_DOC_MAX_BINARIES      16
#define KIRA_DOC_MAX_FS_PATHS       8
#define KIRA_DOC_ID_MAX            64
#define KIRA_DOC_NAME_MAX          96
#define KIRA_DOC_MSG_MAX          256
#define KIRA_DOC_REM_MAX          256
#define KIRA_DOC_UNIT_MAX          32
#define KIRA_DOC_PATH_MAX         256
#define KIRA_DOC_HOST_MAX          64
#define KIRA_DOC_TS_MAX            32

#define KIRA_DOC_DEFAULT_PROC_PATH       "/proc"
#define KIRA_DOC_DEFAULT_RAM_DEGRADED_MB 256ULL
#define KIRA_DOC_DEFAULT_RAM_CRITICAL_MB 64ULL
#define KIRA_DOC_DEFAULT_FS_DEGRADED_MB  512ULL
#define KIRA_DOC_DEFAULT_FS_CRITICAL_MB  128ULL
#define KIRA_DOC_DEFAULT_FS_DEGRADED_PCT 10.0
#define KIRA_DOC_DEFAULT_FS_CRITICAL_PCT 3.0

typedef enum {
    KIRA_DOC_HEALTHY  = 0,
    KIRA_DOC_DEGRADED = 1,
    KIRA_DOC_CRITICAL = 2
} kira_doctor_status_t;

typedef enum {
    KIRA_DOC_CAT_KERNEL   = 0,
    KIRA_DOC_CAT_MEMORY   = 1,
    KIRA_DOC_CAT_STORAGE  = 2,
    KIRA_DOC_CAT_BINARIES = 3,
    KIRA_DOC_CAT_RUNTIME  = 4
} kira_doctor_category_t;

typedef struct {
    char     proc_path[KIRA_DOC_PATH_MAX];
    uint64_t ram_degraded_mb;
    uint64_t ram_critical_mb;
    uint64_t fs_degraded_mb;
    uint64_t fs_critical_mb;
    double   fs_degraded_pct;
    double   fs_critical_pct;
    char     fs_paths[KIRA_DOC_MAX_FS_PATHS][KIRA_DOC_PATH_MAX];
    size_t   fs_path_count;
    char     core_binaries[KIRA_DOC_MAX_BINARIES][KIRA_DOC_PATH_MAX];
    bool     binary_required[KIRA_DOC_MAX_BINARIES];
    size_t   core_binary_count;
    char     runtime_dir[KIRA_DOC_PATH_MAX];
} kira_doctor_config_t;

typedef struct {
    char                   id[KIRA_DOC_ID_MAX];
    char                   name[KIRA_DOC_NAME_MAX];
    kira_doctor_category_t category;
    kira_doctor_status_t   status;
    uint64_t               metric_value;
    uint64_t               metric_total;
    uint64_t               metric_threshold;
    double                 metric_pct;
    bool                   has_metric;
    char                   unit[KIRA_DOC_UNIT_MAX];
    char                   target_path[KIRA_DOC_PATH_MAX];
    char                   message[KIRA_DOC_MSG_MAX];
    char                   remediation[KIRA_DOC_REM_MAX];
    bool                   repairable;
    bool                   repaired;
    uint64_t               duration_us;
} kira_doctor_check_t;

typedef struct {
    char                 version[32];
    char                 hostname[KIRA_DOC_HOST_MAX];
    char                 timestamp_utc[KIRA_DOC_TS_MAX];
    int64_t              timestamp_epoch;
    kira_doctor_status_t overall_status;
    size_t               check_count;
    size_t               healthy_count;
    size_t               degraded_count;
    size_t               critical_count;
    size_t               repairable_count;
    size_t               repaired_count;
    uint64_t             total_duration_us;
    kira_doctor_check_t  checks[KIRA_DOC_MAX_CHECKS];
} kira_doctor_report_t;

/* Configuration helpers */
void kira_doctor_config_init(kira_doctor_config_t *cfg);
int  kira_doctor_config_add_fs_path(kira_doctor_config_t *cfg, const char *path);
int  kira_doctor_config_add_binary(kira_doctor_config_t *cfg, const char *path, bool required);

/* Enum string conversions */
const char *kira_doctor_status_str(kira_doctor_status_t status);
const char *kira_doctor_category_str(kira_doctor_category_t cat);

/* Individual live OS health checks */
int kira_doctor_check_proc(const kira_doctor_config_t *cfg, kira_doctor_check_t *out);
int kira_doctor_check_ram(const kira_doctor_config_t *cfg, kira_doctor_check_t *out);
int kira_doctor_check_filesystem(const char *path, const kira_doctor_config_t *cfg,
                                 kira_doctor_check_t *out);
int kira_doctor_check_binaries(const kira_doctor_config_t *cfg, kira_doctor_check_t *out);
int kira_doctor_check_runtime_dir(const char *path, kira_doctor_check_t *out);

/* Full diagnostics runner, summary, and self-repair */
int  kira_doctor_run(const kira_doctor_config_t *cfg, kira_doctor_report_t *report);
int  kira_doctor_add_check(kira_doctor_report_t *report, const kira_doctor_check_t *check);
void kira_doctor_recompute_summary(kira_doctor_report_t *report);
int  kira_doctor_self_repair(const kira_doctor_config_t *cfg, kira_doctor_report_t *report,
                             bool dry_run);

/* Report formatters (human-readable text & RFC 8259 JSON) */
int kira_doctor_format_text(const kira_doctor_report_t *report, char *buf, size_t buf_size,
                            size_t *out_len);
int kira_doctor_format_json(const kira_doctor_report_t *report, char *buf, size_t buf_size,
                            size_t *out_len);

/* RFC-W23-T1 N24 KiraAutoHeal: /etc manifest quarantine planner */
typedef struct {
    uint64_t epoch;
    uint8_t  etc_sha256[32];
    uint8_t  gpt_tries[2];
    uint8_t  active_slot;
} kira_heal_state_t;

int kira_doctor_validate_heal_scope(const char *overlay_path);
int kira_doctor_plan_quarantine_etc(const char *etc_path, const char *qroot,
                                    uint64_t ts_sec, const kira_heal_state_t *st,
                                    char *out_dest, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DOCTOR_H */
