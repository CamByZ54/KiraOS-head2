#ifndef KIRA_TASK_COALITION_H
#define KIRA_TASK_COALITION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N154 Kira-TaskCoalition:
 * Clean-room cross-OS resource coalition engine unifying Darwin Task Coalitions
 * (resource/energy ledgers + jetsam bands), Windows Job Objects (nested limits,
 * no-breakaway, atomic kill-on-close), and Linux cgroup v2 (memory.min/high/max,
 * pids.max, PSI pressure throttling, deterministic OOM victim selection).
 *
 * Design invariant: 0 B static .bss; all state is caller-owned in
 * kira_coalition_mgr_t.
 */

#define KIRA_COAL_MAX_COALITIONS 16U
#define KIRA_COAL_MAX_TASKS      64U
#define KIRA_COAL_MAX_DEPTH      4U
#define KIRA_COAL_NAME_MAX       48U

#define KIRA_COAL_MIN_RAM_BYTES   (64ULL * 1024ULL * 1024ULL)
#define KIRA_COAL_LAPTOP_2G_BYTES (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define KIRA_COAL_LAPTOP_4G_BYTES (4ULL * 1024ULL * 1024ULL * 1024ULL)

#define KIRA_COAL_PSI_BP_MAX   10000U
#define KIRA_COAL_OOM_ADJ_MIN  (-1000)
#define KIRA_COAL_OOM_ADJ_MAX  (1000)

/* Return codes (0 = success, negative = error) */
#define KIRA_COAL_OK             0
#define KIRA_COAL_ERR_INVALID   (-1)
#define KIRA_COAL_ERR_NOT_FOUND (-2)
#define KIRA_COAL_ERR_FULL      (-3)
#define KIRA_COAL_ERR_EXISTS    (-4)
#define KIRA_COAL_ERR_BUDGET    (-5)
#define KIRA_COAL_ERR_PID_LIMIT (-6)
#define KIRA_COAL_ERR_MEM_LIMIT (-7)
#define KIRA_COAL_ERR_DEPTH     (-8)
#define KIRA_COAL_ERR_PERM      (-9)
#define KIRA_COAL_ERR_BUSY      (-10)

/* Coalition behavior flags */
#define KIRA_COAL_FLAG_NONE             0U
#define KIRA_COAL_FLAG_KILL_ON_CLOSE    (1U << 0)
#define KIRA_COAL_FLAG_JETSAM_PROTECTED (1U << 1)
#define KIRA_COAL_FLAG_BREAKAWAY_FORBID (1U << 2)
#define KIRA_COAL_FLAG_VALID_MASK       (KIRA_COAL_FLAG_KILL_ON_CLOSE | \
                                         KIRA_COAL_FLAG_JETSAM_PROTECTED | \
                                         KIRA_COAL_FLAG_BREAKAWAY_FORBID)

typedef enum {
    KIRA_COAL_ROLE_SYSTEM  = 0,
    KIRA_COAL_ROLE_UI_APP  = 1,
    KIRA_COAL_ROLE_DAEMON  = 2,
    KIRA_COAL_ROLE_SANDBOX = 3
} kira_coal_role_t;

typedef enum {
    KIRA_COAL_BAND_CRITICAL   = 0,
    KIRA_COAL_BAND_VISIBLE    = 1,
    KIRA_COAL_BAND_BACKGROUND = 2,
    KIRA_COAL_BAND_SUSPENDED  = 3
} kira_coal_band_t;

typedef enum {
    KIRA_COAL_PSI_NOMINAL   = 0,
    KIRA_COAL_PSI_ELEVATED  = 1,
    KIRA_COAL_PSI_THROTTLED = 2,
    KIRA_COAL_PSI_CRITICAL  = 3
} kira_coal_psi_state_t;

typedef enum {
    KIRA_COAL_WM_BELOW_MIN    = 0,
    KIRA_COAL_WM_NOMINAL      = 1,
    KIRA_COAL_WM_HIGH_BREACH  = 2,
    KIRA_COAL_WM_MAX_EXCEEDED = 3
} kira_coal_watermark_t;

typedef enum {
    KIRA_COAL_KILL_NONE     = 0,
    KIRA_COAL_KILL_OOM      = 1,
    KIRA_COAL_KILL_ON_CLOSE = 2
} kira_coal_kill_reason_t;

typedef struct {
    uint64_t mem_min_bytes;
    uint64_t mem_high_bytes;
    uint64_t mem_max_bytes;
    uint32_t pid_max;
} kira_coal_budget_t;

typedef struct {
    kira_coal_psi_state_t state;
    uint32_t              cpu_throttle_pct;
    bool                  should_throttle;
    bool                  should_reclaim;
    bool                  should_oom_kill;
} kira_coal_psi_decision_t;

typedef struct {
    uint32_t         pid;
    uint32_t         coalition_id;
    kira_coal_band_t band;
    int32_t          oom_score_adj;
    uint64_t         rss_bytes;
    uint64_t         attach_seq;
} kira_coal_victim_t;

typedef struct {
    uint32_t killed_tasks;
    uint32_t closed_coalitions;
    uint64_t reclaimed_bytes;
    uint32_t killed_pids[KIRA_COAL_MAX_TASKS];
} kira_coal_close_report_t;

typedef struct {
    uint32_t              id;
    uint32_t              parent_id;
    uint32_t              depth;
    uint32_t              flags;
    kira_coal_role_t      role;
    kira_coal_psi_state_t psi_state;
    kira_coal_watermark_t watermark;
    uint32_t              cpu_throttle_pct;
    uint32_t              direct_pids;
    uint32_t              tree_pids;
    uint32_t              pid_max;
    uint32_t              kill_events;
    uint32_t              oom_events;
    uint64_t              mem_min_bytes;
    uint64_t              mem_high_bytes;
    uint64_t              mem_max_bytes;
    uint64_t              mem_current_bytes;
    uint64_t              mem_tree_bytes;
    uint64_t              mem_peak_bytes;
    uint64_t              cpu_time_us;
    uint64_t              io_read_bytes;
    uint64_t              io_write_bytes;
    uint64_t              energy_uj;
    char                  name[KIRA_COAL_NAME_MAX];
} kira_coal_stats_t;

typedef struct {
    uint32_t              id;
    uint32_t              parent_id;
    uint32_t              depth;
    uint32_t              flags;
    kira_coal_role_t      role;
    kira_coal_psi_state_t psi_state;
    uint32_t              psi_some_avg10_bp;
    uint32_t              psi_full_avg10_bp;
    uint32_t              cpu_throttle_pct;
    uint32_t              pid_max;
    uint32_t              direct_pids;
    uint32_t              tree_pids;
    uint32_t              kill_events;
    uint32_t              oom_events;
    uint64_t              mem_min_bytes;
    uint64_t              mem_high_bytes;
    uint64_t              mem_max_bytes;
    uint64_t              mem_current_bytes;
    uint64_t              mem_tree_bytes;
    uint64_t              mem_peak_bytes;
    uint64_t              cpu_time_us;
    uint64_t              io_read_bytes;
    uint64_t              io_write_bytes;
    uint64_t              energy_uj;
    char                  name[KIRA_COAL_NAME_MAX];
    bool                  in_use;
    bool                  closed;
} kira_coalition_t;

typedef struct {
    uint32_t                pid;
    uint32_t                coalition_id;
    kira_coal_band_t        band;
    int32_t                 oom_score_adj;
    uint64_t                rss_bytes;
    uint64_t                cpu_time_us;
    uint64_t                io_read_bytes;
    uint64_t                io_write_bytes;
    uint64_t                attach_seq;
    kira_coal_kill_reason_t kill_reason;
    bool                    active;
    bool                    killed;
} kira_coal_task_t;

typedef struct {
    uint64_t         total_ram_bytes;
    uint32_t         cpu_cores;
    uint32_t         next_coalition_id;
    uint64_t         next_attach_seq;
    uint32_t         active_coalitions;
    uint32_t         active_tasks;
    uint32_t         total_kills;
    uint32_t         total_oom_kills;
    kira_coalition_t coalitions[KIRA_COAL_MAX_COALITIONS];
    kira_coal_task_t tasks[KIRA_COAL_MAX_TASKS];
} kira_coalition_mgr_t;

/* Initialize caller-owned coalition manager for a target hardware profile. */
int kira_coal_mgr_init(kira_coalition_mgr_t *mgr,
                       uint64_t total_ram_bytes,
                       uint32_t cpu_cores);

/* Compute deterministic memory watermarks and PID caps for 2-4 GiB laptops. */
int kira_coal_compute_laptop_watermarks(uint64_t total_ram_bytes,
                                        kira_coal_role_t role,
                                        kira_coal_budget_t *out_budget);

/* Create a root (parent_id == 0) or child coalition enforcing hierarchical caps. */
int kira_coal_create(kira_coalition_mgr_t *mgr,
                     uint32_t parent_id,
                     const char *name,
                     kira_coal_role_t role,
                     const kira_coal_budget_t *budget,
                     uint32_t flags,
                     uint32_t *out_id);

/* Update a coalition's budget while preserving parent/child cap invariants. */
int kira_coal_update_budget(kira_coalition_mgr_t *mgr,
                            uint32_t coalition_id,
                            const kira_coal_budget_t *new_budget);

/* Attach a PID to a coalition, enforcing hierarchical PID and memory caps. */
int kira_coal_attach_task(kira_coalition_mgr_t *mgr,
                          uint32_t coalition_id,
                          uint32_t pid,
                          kira_coal_band_t band,
                          int32_t oom_score_adj,
                          uint64_t initial_rss_bytes);

/* Detach a PID unless the coalition forbids breakaway. */
int kira_coal_detach_task(kira_coalition_mgr_t *mgr, uint32_t pid);

/* Charge RSS, CPU, I/O, and energy usage up the coalition hierarchy. */
int kira_coal_charge_resources(kira_coalition_mgr_t *mgr,
                               uint32_t pid,
                               uint64_t new_rss_bytes,
                               uint64_t delta_cpu_us,
                               uint64_t delta_io_read,
                               uint64_t delta_io_write,
                               uint64_t delta_energy_uj,
                               kira_coal_watermark_t *out_watermark);

/* Evaluate PSI pressure (basis points 0..10000) and update throttle state. */
int kira_coal_update_psi(kira_coalition_mgr_t *mgr,
                         uint32_t coalition_id,
                         uint32_t some_avg10_bp,
                         uint32_t full_avg10_bp,
                         kira_coal_psi_decision_t *out_decision);

/* Deterministically rank and select the OOM victim inside a coalition/subtree. */
int kira_coal_select_oom_victim(const kira_coalition_mgr_t *mgr,
                                uint32_t coalition_id,
                                bool include_descendants,
                                kira_coal_victim_t *out_victim);

/* Select and reap the deterministic OOM victim, reclaiming RSS and PID quota. */
int kira_coal_reap_oom_victim(kira_coalition_mgr_t *mgr,
                              uint32_t coalition_id,
                              bool include_descendants,
                              kira_coal_victim_t *out_victim);

/* Close a coalition; if KILL_ON_CLOSE is set, atomically kill the entire subtree. */
int kira_coal_close(kira_coalition_mgr_t *mgr,
                    uint32_t coalition_id,
                    kira_coal_close_report_t *out_report);

/* Snapshot live accounting and policy state for a coalition. */
int kira_coal_get_stats(const kira_coalition_mgr_t *mgr,
                        uint32_t coalition_id,
                        kira_coal_stats_t *out_stats);

/* Human-readable names for PSI state and memory watermarks. */
const char *kira_coal_psi_state_name(kira_coal_psi_state_t state);
const char *kira_coal_watermark_name(kira_coal_watermark_t wm);

/* Built-in deterministic self-test returning 0 on pass. */
int kira_task_coalition_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TASK_COALITION_H */
