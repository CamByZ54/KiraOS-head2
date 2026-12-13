#ifndef KIRA_PROC_SANDBOX_H
#define KIRA_PROC_SANDBOX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS Nested Process & Job Sandbox Engine
 *
 * Clean-room ISO C11 design combining:
 *   - Nested job sandboxes (max depth 8) with monotonic root-to-leaf quota
 *     admission and exact reverse rollback on breach
 *   - Generation-tagged process tokens eliminating PID-reuse races
 *   - Lock-free 64-bit rundown protection (bit-63 teardown latch)
 *   - Coalition Jetsam role-ordered victim selection
 *   - Exactly-once atomic latches for accounting fold and memory alerts
 *   - Handle-drop KILL_ON_CLOSE recursive termination
 *   - Embedded post-exit diagnostic records preserved until supervisor reap
 *
 * Memory invariant: 0 B static .bss; all state is caller-owned in
 * kira_psb_arena_t with zero heap allocations.
 */

#define KIRA_PSB_MAX_DEPTH      8U
#define KIRA_PSB_MAX_SANDBOXES  64U
#define KIRA_PSB_MAX_PROCS      128U
#define KIRA_PSB_NAME_MAX       32U
#define KIRA_PSB_NO_PARENT      UINT32_MAX

/* Return codes (0 = success, negative = error) */
typedef enum {
    KIRA_PSB_OK              =   0,
    KIRA_PSB_ERR_INVAL       =  -1,
    KIRA_PSB_ERR_NOT_FOUND   =  -2,
    KIRA_PSB_ERR_FULL        =  -3,
    KIRA_PSB_ERR_DEPTH       =  -4,
    KIRA_PSB_ERR_PROC_LIMIT  =  -5,
    KIRA_PSB_ERR_MEM_LIMIT   =  -6,
    KIRA_PSB_ERR_OVERFLOW    =  -7,
    KIRA_PSB_ERR_STALE       =  -8,
    KIRA_PSB_ERR_TERMINATING =  -9,
    KIRA_PSB_ERR_BUSY        = -10,
    KIRA_PSB_ERR_CLOSING     = -11,
    KIRA_PSB_ERR_UNDERFLOW   = -12,
    KIRA_PSB_ERR_STATE       = -13
} kira_psb_err_t;

/* Sandbox behavior flags */
#define KIRA_PSB_FLAG_NONE              0U
#define KIRA_PSB_FLAG_KILL_ON_CLOSE     (1U << 0)
#define KIRA_PSB_FLAG_BREAKAWAY_FORBID  (1U << 1)
#define KIRA_PSB_FLAG_VALID_MASK        (KIRA_PSB_FLAG_KILL_ON_CLOSE | \
                                         KIRA_PSB_FLAG_BREAKAWAY_FORBID)

/* Atomic process lifecycle flags */
#define KIRA_PSB_PROC_NONE              0U
#define KIRA_PSB_PROC_TERMINATING       (1U << 0)
#define KIRA_PSB_PROC_EXITING           (1U << 1)
#define KIRA_PSB_PROC_REAPED            (1U << 2)
#define KIRA_PSB_PROC_FROZEN            (1U << 3)
#define KIRA_PSB_PROC_ACCT_FOLDED       (1U << 4)
#define KIRA_PSB_PROC_MEM_ALERT_SENT    (1U << 5)

/* Lock-free 64-bit rundown protection constants (bit 63 = teardown latch) */
#define KIRA_PSB_RUNDOWN_ACTIVE_BIT     (UINT64_C(1) << 63)
#define KIRA_PSB_RUNDOWN_COUNT_MASK     (~KIRA_PSB_RUNDOWN_ACTIVE_BIT)

typedef struct kira_psb_rundown_ref {
    _Atomic uint64_t state;
} kira_psb_rundown_ref_t;

#ifndef KIRA_RUNDOWN_H
typedef kira_psb_rundown_ref_t kira_rundown_ref_t;
#endif

_Static_assert(sizeof(kira_psb_rundown_ref_t) == sizeof(uint64_t),
               "kira_psb_rundown_ref_t must be strictly 64-bit");

/*
 * Coalition Jetsam role ordering:
 * Higher numeric value = evicted earlier under memory pressure.
 * Eviction order: BACKGROUND -> EXTENSION -> XPC_SERVICE -> LEADER.
 */
typedef enum {
    KIRA_PSB_ROLE_LEADER      = 0,
    KIRA_PSB_ROLE_XPC_SERVICE = 1,
    KIRA_PSB_ROLE_EXTENSION   = 2,
    KIRA_PSB_ROLE_BACKGROUND  = 3
} kira_psb_role_t;

/* Exit / termination reason captured in kira_exit_record_t */
typedef enum {
    KIRA_PSB_EXIT_NONE          = 0,
    KIRA_PSB_EXIT_NORMAL        = 1,
    KIRA_PSB_EXIT_SIGNAL        = 2,
    KIRA_PSB_EXIT_KILL_ON_CLOSE = 3,
    KIRA_PSB_EXIT_JETSAM        = 4
} kira_psb_exit_reason_t;

/* Generation-tagged process identity token (eliminates PID-reuse races) */
typedef struct {
    uint32_t pid;
    uint32_t generation;
} kira_proc_token_t;

/* Embedded immutable post-exit metadata (preserved until supervisor reap) */
typedef struct {
    bool                   valid;
    int32_t                exit_code;
    uint32_t               term_signal;
    kira_psb_exit_reason_t reason;
    uint32_t               sandbox_id;
    uint64_t               exit_timestamp_ns;
    uint64_t               final_cpu_ns;
    uint64_t               final_io_read_bytes;
    uint64_t               final_io_write_bytes;
    uint64_t               peak_mem_bytes;
} kira_exit_record_t;

/* Resource quota configuration for a sandbox (0 = unlimited) */
typedef struct {
    uint32_t max_procs;
    uint64_t mem_soft_bytes;
    uint64_t mem_hard_bytes;
} kira_psb_quota_t;

/* Nested sandbox / job node */
typedef struct {
    bool     in_use;
    bool     closing;
    uint32_t id;
    uint32_t parent_id;
    uint32_t depth;
    uint32_t flags;
    uint32_t open_handles;
    uint32_t child_sandboxes;
    char     name[KIRA_PSB_NAME_MAX];

    /* Quotas (0 = unlimited) */
    uint32_t max_procs;
    uint64_t mem_soft_bytes;
    uint64_t mem_hard_bytes;

    /* Live usage counters */
    uint32_t active_procs;
    uint64_t total_procs_spawned;
    uint64_t mem_current_bytes;
    uint64_t mem_peak_bytes;

    /* Exactly-once folded accounting & alert counters */
    uint64_t folded_cpu_ns;
    uint64_t folded_io_read_bytes;
    uint64_t folded_io_write_bytes;
    uint64_t folded_exits;
    uint64_t mem_alert_count;
} kira_sandbox_t;

/* Process node managed inside a sandbox */
typedef struct {
    bool                   in_use;
    uint32_t               pid;
    uint32_t               generation;
    uint32_t               sandbox_id;
    kira_psb_role_t        role;
    kira_psb_rundown_ref_t rundown;
    _Atomic uint32_t       flags;
    uint32_t               active_threads;
    uint32_t               last_signal;

    /* Live resource accounting */
    uint64_t               mem_bytes;
    uint64_t               peak_mem_bytes;
    uint64_t               cpu_ns;
    uint64_t               io_read_bytes;
    uint64_t               io_write_bytes;
    bool                   quota_released;

    /* Embedded immutable exit record */
    kira_exit_record_t     exit_record;
} kira_proc_node_t;

/* Caller-owned arena holding all sandboxes and process nodes (0 B static .bss) */
typedef struct {
    uint32_t         sandbox_count;
    uint32_t         proc_count;
    kira_sandbox_t   sandboxes[KIRA_PSB_MAX_SANDBOXES];
    kira_proc_node_t procs[KIRA_PSB_MAX_PROCS];
} kira_psb_arena_t;

/* Jetsam eviction candidate descriptor */
typedef struct {
    kira_proc_token_t token;
    uint32_t          sandbox_id;
    kira_psb_role_t   role;
    bool              frozen;
    uint64_t          mem_bytes;
} kira_psb_jetsam_victim_t;

/* --- Lock-free 64-bit rundown protection API --- */

void           kira_psb_rundown_init(kira_psb_rundown_ref_t *ref);
bool           kira_psb_rundown_acquire(kira_psb_rundown_ref_t *ref);
kira_psb_err_t kira_psb_rundown_release(kira_psb_rundown_ref_t *ref);
uint64_t       kira_psb_rundown_begin(kira_psb_rundown_ref_t *ref);
bool           kira_psb_rundown_is_active(const kira_psb_rundown_ref_t *ref);
bool           kira_psb_rundown_is_drained(const kira_psb_rundown_ref_t *ref);
uint64_t       kira_psb_rundown_active_count(const kira_psb_rundown_ref_t *ref);

/* --- Arena & sandbox hierarchy API --- */

kira_psb_err_t kira_psb_arena_init(kira_psb_arena_t *arena);

kira_psb_err_t kira_psb_sandbox_create(kira_psb_arena_t *arena,
                                       uint32_t parent_id,
                                       const char *name,
                                       uint32_t flags,
                                       const kira_psb_quota_t *quota,
                                       uint32_t *out_sandbox_id);

kira_psb_err_t kira_psb_sandbox_open_handle(kira_psb_arena_t *arena,
                                            uint32_t sandbox_id);

kira_psb_err_t kira_psb_sandbox_close_handle(kira_psb_arena_t *arena,
                                             uint32_t sandbox_id,
                                             uint64_t timestamp_ns,
                                             uint32_t *out_killed_count);

kira_psb_err_t kira_psb_sandbox_destroy(kira_psb_arena_t *arena,
                                        uint32_t sandbox_id);

const kira_sandbox_t *kira_psb_sandbox_get(const kira_psb_arena_t *arena,
                                           uint32_t sandbox_id);

/* --- Process lifecycle, rundown, quota, accounting & Jetsam API --- */

kira_psb_err_t kira_psb_proc_create(kira_psb_arena_t *arena,
                                    uint32_t sandbox_id,
                                    kira_psb_role_t role,
                                    uint64_t initial_mem_bytes,
                                    kira_proc_token_t *out_token);

kira_psb_err_t kira_psb_proc_spawn_thread(kira_psb_arena_t *arena,
                                          kira_proc_token_t token);

kira_psb_err_t kira_psb_proc_exit_thread(kira_psb_arena_t *arena,
                                         kira_proc_token_t token,
                                         int32_t exit_code,
                                         uint64_t timestamp_ns);

kira_psb_err_t kira_psb_proc_charge_mem(kira_psb_arena_t *arena,
                                        kira_proc_token_t token,
                                        uint64_t delta_bytes,
                                        bool *out_alert_triggered);

kira_psb_err_t kira_psb_proc_record_usage(kira_psb_arena_t *arena,
                                          kira_proc_token_t token,
                                          uint64_t cpu_delta_ns,
                                          uint64_t io_read_delta,
                                          uint64_t io_write_delta);

kira_psb_err_t kira_psb_proc_signal(kira_psb_arena_t *arena,
                                    kira_proc_token_t token,
                                    uint32_t sig,
                                    uint64_t timestamp_ns);

kira_psb_err_t kira_psb_proc_freeze(kira_psb_arena_t *arena,
                                    kira_proc_token_t token);

kira_psb_err_t kira_psb_proc_thaw(kira_psb_arena_t *arena,
                                  kira_proc_token_t token);

kira_psb_err_t kira_psb_proc_terminate(kira_psb_arena_t *arena,
                                       kira_proc_token_t token,
                                       int32_t exit_code,
                                       uint32_t term_signal,
                                       kira_psb_exit_reason_t reason,
                                       uint64_t timestamp_ns);

kira_psb_err_t kira_psb_proc_fold_accounting(kira_psb_arena_t *arena,
                                             kira_proc_token_t token,
                                             bool *out_folded_now);

kira_psb_err_t kira_psb_proc_acquire_rundown(kira_psb_arena_t *arena,
                                             kira_proc_token_t token);

kira_psb_err_t kira_psb_proc_release_rundown(kira_psb_arena_t *arena,
                                             kira_proc_token_t token);

kira_psb_err_t kira_psb_proc_reap(kira_psb_arena_t *arena,
                                  kira_proc_token_t token,
                                  kira_exit_record_t *out_record);

const kira_proc_node_t *kira_psb_proc_inspect(const kira_psb_arena_t *arena,
                                              kira_proc_token_t token);

/* Coalition Jetsam victim selection across a sandbox subtree */
kira_psb_err_t kira_psb_select_jetsam_victim(const kira_psb_arena_t *arena,
                                             uint32_t root_sandbox_id,
                                             kira_psb_jetsam_victim_t *out_victim);

/* Built-in deterministic self-test (returns 0 on PASS, 0 B static .bss) */
int kira_proc_sandbox_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROC_SANDBOX_H */
