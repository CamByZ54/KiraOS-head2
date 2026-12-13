#ifndef KIRA_CGROUPV2_H
#define KIRA_CGROUPV2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default Linux kernel PSI and cgroup v2 sysfs paths */
#define KIRA_CG2_PROC_PSI_CPU    "/proc/pressure/cpu"
#define KIRA_CG2_PROC_PSI_MEMORY "/proc/pressure/memory"
#define KIRA_CG2_PROC_PSI_IO     "/proc/pressure/io"
#define KIRA_CG2_SYSFS_ROOT      "/sys/fs/cgroup"

/* Error codes returned by kira_cg2_* functions (0 = success) */
#define KIRA_CG2_OK              0
#define KIRA_CG2_ERR_INVALID    -1
#define KIRA_CG2_ERR_PARSE      -2
#define KIRA_CG2_ERR_IO         -3
#define KIRA_CG2_ERR_UNAVAIL    -4

/* Bitmask flags indicating which memory.stat keys were extracted */
#define KIRA_CG2_MEMSTAT_ANON       (1U << 0)
#define KIRA_CG2_MEMSTAT_FILE       (1U << 1)
#define KIRA_CG2_MEMSTAT_KERNEL     (1U << 2)
#define KIRA_CG2_MEMSTAT_SLAB       (1U << 3)
#define KIRA_CG2_MEMSTAT_PGFAULT    (1U << 4)
#define KIRA_CG2_MEMSTAT_PGMAJFAULT (1U << 5)
#define KIRA_CG2_MEMSTAT_ALL        (KIRA_CG2_MEMSTAT_ANON | KIRA_CG2_MEMSTAT_FILE | \
                                     KIRA_CG2_MEMSTAT_KERNEL | KIRA_CG2_MEMSTAT_SLAB | \
                                     KIRA_CG2_MEMSTAT_PGFAULT | KIRA_CG2_MEMSTAT_PGMAJFAULT)

/* Single PSI pressure line ("some" or "full") */
typedef struct {
    bool     present;
    double   avg10;    /* Percentage of time stalled over 10s window [0.0, 100.0] */
    double   avg60;    /* Percentage of time stalled over 60s window [0.0, 100.0] */
    double   avg300;   /* Percentage of time stalled over 300s window [0.0, 100.0] */
    uint64_t total_us; /* Cumulative stall time in microseconds */
} kira_cg2_psi_line_t;

/* Parsed Linux Pressure Stall Information (/proc/pressure/{cpu,memory,io}) */
typedef struct {
    kira_cg2_psi_line_t some;
    kira_cg2_psi_line_t full;
} kira_cg2_psi_t;

/* Parsed cgroup v2 cpu.max quota ("max 100000" or "50000 100000") */
typedef struct {
    bool     unlimited;   /* true when quota is "max" */
    uint64_t quota_us;    /* 0 when unlimited, otherwise quota in microseconds */
    uint64_t period_us;   /* scheduling period in microseconds (> 0) */
    double   cpu_percent; /* effective CPU % (e.g. 50.0 for 50000/100000, -1.0 if unlimited) */
} kira_cg2_cpu_quota_t;

/* Parsed cgroup v2 memory.stat metrics */
typedef struct {
    uint64_t anon;
    uint64_t file;
    uint64_t kernel;
    uint64_t slab;
    uint64_t pgfault;
    uint64_t pgmajfault;
    uint32_t fields_found; /* Bitmask of KIRA_CG2_MEMSTAT_* */
} kira_cg2_mem_stat_t;

/* Health classification produced by the PSI policy engine */
typedef enum {
    KIRA_CG2_HEALTH_NOMINAL           = 0,
    KIRA_CG2_HEALTH_ELEVATED          = 1,
    KIRA_CG2_HEALTH_CRITICAL_THROTTLE = 2,
    KIRA_CG2_HEALTH_OOM_IMMINENT      = 3
} kira_cg2_health_t;

/* Threshold configuration for PSI pressure classification */
typedef struct {
    double elevated_some_avg10;
    double elevated_some_avg60;
    double elevated_full_avg10;
    double critical_some_avg10;
    double critical_some_avg60;
    double critical_full_avg10;
    double critical_full_avg60;
    double oom_full_avg10;
    double oom_full_avg60;
    double oom_some_avg10;
} kira_cg2_policy_t;

/* Actionable policy decision returned by kira_cg2_eval_pressure() */
typedef struct {
    kira_cg2_health_t health;
    bool              should_throttle;
    bool              should_reclaim;
    bool              should_kill_lowest_prio;
    double            recommended_cpu_scale; /* 1.0 nominal -> 0.15 oom imminent */
    char              reason[128];
} kira_cg2_decision_t;

/* Focus-driven jetsam priority bands (RFC-W20-T1-B) */
typedef enum {
    KIRA_CG2_FOCUS_FOCAL      = 0,
    KIRA_CG2_FOCUS_VISIBLE    = 1,
    KIRA_CG2_FOCUS_BACKGROUND = 2,
    KIRA_CG2_FOCUS_SUSPENDED  = 3
} kira_cg2_focus_band_t;

/* Per-app cgroup v2 jetsam candidate descriptor */
typedef struct {
    char                  relpath[128];
    kira_cg2_focus_band_t band;
    uint64_t              rss_bytes;
    uint64_t              mem_high_bytes;
    int32_t               oom_score_adj;
} kira_cg2_jetsam_entry_t;

/* Deterministic PSI avg10 pressure tier (Wave 12 N16 KiraMemBudget Part 2) */
typedef enum {
    KIRA_PSI_OK       = 0,
    KIRA_PSI_THROTTLE = 1,
    KIRA_PSI_CRITICAL = 2
} kira_psi_tier_t;

/* Deterministic cgroup v2 slice memory budget descriptor */
typedef struct {
    uint64_t mem_min_bytes;
    uint64_t mem_high_bytes;
    uint64_t mem_max_bytes;
    uint8_t  swap_max_zero;
} kira_cg2_mem_budget_t;

/* Validate a relative cgroup v2 path (e.g. "kira.slice/app-1").
 * Rejects NULL, empty, leading/trailing '/', empty segments ("//"), "." or ".."
 * path components, '\\', whitespace, and control/non-ASCII chars (< 0x20 || >= 0x7F). */
int kira_cg2_validate_relpath(const char *relpath);

/* Safely join a cgroup v2 root (defaults to KIRA_CG2_SYSFS_ROOT if NULL/empty)
 * with a validated relative cgroup path into out_buf[out_cap]. */
int kira_cg2_build_path(const char *root, const char *relpath,
                        char *out_buf, size_t out_cap);

/* Parse Linux PSI text ("some avg10=... avg60=... avg300=... total=..." and optional "full ..."). */
int kira_cg2_parse_psi(const char *psi_text, kira_cg2_psi_t *out);

/* Parse cgroup v2 cpu.max text ("max 100000" or "50000 100000") and compute effective CPU %. */
int kira_cg2_parse_cpu_max(const char *text, kira_cg2_cpu_quota_t *out);

/* Parse cgroup v2 memory.stat key-value text, extracting anon/file/kernel/slab/pgfault/pgmajfault. */
int kira_cg2_parse_mem_stat(const char *text, kira_cg2_mem_stat_t *out);

/* Populate policy with KiraOS v2.2.0 default PSI thresholds. */
void kira_cg2_default_policy(kira_cg2_policy_t *policy);

/* Classify system/container health from PSI avg10/avg60 thresholds.
 * If policy is NULL, default thresholds are used. decision may be NULL. */
kira_cg2_health_t kira_cg2_eval_pressure(const kira_cg2_psi_t *psi,
                                         const kira_cg2_policy_t *policy,
                                         kira_cg2_decision_t *decision);

/* Read-only live probe of a Linux PSI proc/cgroup file (defaults to /proc/pressure/memory if path is NULL). */
int kira_cg2_probe_live_psi(const char *path, kira_cg2_psi_t *out);

/* Read-only live probe of /proc/pressure/memory combined with policy evaluation. */
int kira_cg2_probe_live_memory_pressure(const kira_cg2_policy_t *policy,
                                        kira_cg2_psi_t *psi_out,
                                        kira_cg2_decision_t *decision_out);

/* Return canonical string name ("NOMINAL", "ELEVATED", "CRITICAL_THROTTLE", "OOM_IMMINENT"). */
const char *kira_cg2_health_name(kira_cg2_health_t health);

/* Compute memory.high limit and oom_score_adj for a focus band under a PSI health state.
 * Maps FOCAL (-200) -> SUSPENDED (+800) and tightens memory.high under elevated/critical PSI. */
int kira_cg2_jetsam_compute_tier(kira_cg2_focus_band_t band,
                                 kira_cg2_health_t health,
                                 uint64_t total_ram,
                                 uint64_t *out_mem_high,
                                 int32_t *out_oom_adj);

/* Select the highest-priority jetsam victim from apps[0..n-1] under the given PSI health state.
 * Validates every entry's relpath and band, never selects FOCAL, and picks the highest focus band
 * (SUSPENDED > BACKGROUND > VISIBLE), breaking ties by largest rss_bytes. */
int kira_cg2_jetsam_select_victim(const kira_cg2_jetsam_entry_t *apps,
                                  size_t n,
                                  kira_cg2_health_t health,
                                  size_t *out_idx);

/* Validate a cgroup v2 slice memory budget against total_ram_bytes.
 * Enforces b != NULL, mem_min_bytes <= mem_high_bytes <= mem_max_bytes,
 * mem_max_bytes > 0, and mem_max_bytes <= total_ram_bytes. */
int kira_cg2_validate_mem_budget(const kira_cg2_mem_budget_t *b,
                                 uint64_t total_ram_bytes);

/* Classify PSI avg10 pressure into a deterministic tier:
 * KIRA_PSI_CRITICAL if full_avg10 >= 10.0 || some_avg10 >= 40.0 (or NaN/Inf/negative),
 * KIRA_PSI_THROTTLE if some_avg10 >= 15.0, else KIRA_PSI_OK. */
kira_psi_tier_t kira_cg2_classify_psi_avg10(double some_avg10,
                                            double full_avg10);

/* ============================================================================
 * Wave 47 N206 Kira-iOS-BackgroundTask (in-place cgroups v2 leaf FSM)
 * ============================================================================ */

#define KIRA_W47_BG_SLICE_ROOT       "/sys/fs/cgroup/kira-bg.slice"
#define KIRA_W47_BG_APP_ID_MAX       64U
#define KIRA_W47_BG_GRACE_DEFAULT_MS 3000ULL

/* Millidegree-C thresholds for 4-tier thermal ladder */
#define KIRA_W47_THERM_MIN_VALID_MC  (-40000)
#define KIRA_W47_THERM_FAIR_MC       60000
#define KIRA_W47_THERM_SERIOUS_MC    75000
#define KIRA_W47_THERM_CRITICAL_MC   85000

/* 4-tier deterministic thermal classification */
typedef enum {
    KIRA_THERM_NOMINAL  = 0,
    KIRA_THERM_FAIR     = 1,
    KIRA_THERM_SERIOUS  = 2,
    KIRA_THERM_CRITICAL = 3
} kira_w47_thermal_tier_t;

/* Race-free background task lifecycle states (explicit FREEZE_PENDING) */
typedef enum {
    KIRA_BG_RUNNING        = 0,
    KIRA_BG_FREEZE_PENDING = 1,
    KIRA_BG_FROZEN         = 2,
    KIRA_BG_THAWED         = 3
} kira_w47_bg_state_t;

/* Stack-owned background task descriptor (0 B .bss, zero heap) */
typedef struct {
    char                    app_id[KIRA_W47_BG_APP_ID_MAX];
    kira_w47_bg_state_t     state;
    kira_w47_thermal_tier_t last_tier;
    uint64_t                freeze_req_ms;
    uint64_t                grace_window_ms;
    uint64_t                last_step_ms;
    uint32_t                checkpoint_seq;
    uint32_t                cpu_max_pct;
    bool                    freeze_requested;
    bool                    checkpoint_done;
    bool                    cgroup_frozen;
} kira_w47_bg_task_t;

/* Deterministic millidegree-C classifier into the 4-tier thermal ladder.
 * Out-of-range negative sensor readings (< -40000 mC) fail closed to SERIOUS. */
kira_w47_thermal_tier_t kira_w47_classify_thermal_mc(int32_t temp_mc);

/* Build sanitized cgroup v2 leaf path "/sys/fs/cgroup/kira-bg.slice/<app_id>".
 * Rejects NULL, empty, "/", "\\", ".", "..", whitespace/control chars, and truncation. */
int kira_w47_bg_slice_path(const char *app_id, char *out, size_t out_sz);

/* Advance background task FSM: enforces grace-window checkpointing before
 * FREEZE_PENDING -> FROZEN and immediate freeze on KIRA_THERM_CRITICAL. */
int kira_w47_bg_fsm_step(kira_w47_bg_task_t *task, int32_t temp_mc, uint64_t now_ms);

/* Self-test exercising all transitions, invalid inputs, traversal rejection, and bounds. */
int kira_w47_bg_task_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CGROUPV2_H */
