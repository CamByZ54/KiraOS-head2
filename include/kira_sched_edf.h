#ifndef KIRA_SCHED_EDF_H
#define KIRA_SCHED_EDF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v3.1.0 - Real-Time EDF (SCHED_DEADLINE) Admission Control &
 * Compositor/Audio Frame-Deadline Scheduler
 *
 * Implements a zero-allocation, deterministic discrete-time Earliest Deadline
 * First (EDF) scheduler with Constant Bandwidth Server (CBS) runtime
 * throttling, period-boundary replenishment, strict Liu-Layland bandwidth
 * admission control (default 950000/1000000 = 95%, matching Linux
 * sched_rt_runtime_us / sched_rt_period_us), and deadline-miss / minimum-slack
 * telemetry for real-time compositor, audio, and input workloads.
 */

#define KIRA_EDF_MAX_TASKS              32U
#define KIRA_EDF_NAME_MAX               32U
#define KIRA_EDF_INVALID_ID             0U

/* Default Linux-compatible RT bandwidth cap: 950,000 us / 1,000,000 us (95%). */
#define KIRA_EDF_DEFAULT_RT_RUNTIME_US  950000ULL
#define KIRA_EDF_DEFAULT_RT_PERIOD_US   1000000ULL
#define KIRA_EDF_UTIL_SCALE             1000000ULL

/*
 * RFC-W23-T1 Y1: Mainline Linux EEVDF Slice, SCHED_DEADLINE 10% Cap &
 * Cgroup v2 Weight Policy (clean-room C11, no BPF sched_ext daemon).
 */
#define KIRA_EEVDF_DEFAULT_SLICE_NS         2000000ULL
#define KIRA_EEVDF_MIN_SLICE_NS             500000ULL
#define KIRA_EEVDF_MAX_SLICE_NS             10000000ULL
#define KIRA_EEVDF_MIN_NICE                 (-20)
#define KIRA_EEVDF_MAX_NICE                 19
#define KIRA_SCHED_DEADLINE_MIN_PERIOD_NS   1000000ULL
#define KIRA_SCHED_DEADLINE_CAP_DIVISOR     10ULL

#define KIRA_CGROUP_WEIGHT_GAME             400U
#define KIRA_CGROUP_WEIGHT_COMPOSITOR       300U
#define KIRA_CGROUP_WEIGHT_DEFAULT          100U
#define KIRA_CGROUP_WEIGHT_BG               50U

typedef enum kira_edf_status {
    KIRA_EDF_OK = 0,
    KIRA_EDF_ERR_INVALID_ARG = -1,
    KIRA_EDF_ERR_INVALID_PARAMS = -2,
    KIRA_EDF_ERR_BANDWIDTH_EXCEEDED = -3,
    KIRA_EDF_ERR_TABLE_FULL = -4,
    KIRA_EDF_ERR_NOT_FOUND = -5
} kira_edf_status_t;

typedef enum kira_edf_task_state {
    KIRA_EDF_STATE_FREE = 0,
    KIRA_EDF_STATE_READY = 1,
    KIRA_EDF_STATE_RUNNING = 2,
    KIRA_EDF_STATE_THROTTLED = 3,
    KIRA_EDF_STATE_COMPLETED = 4
} kira_edf_task_state_t;

typedef enum kira_edf_domain {
    KIRA_EDF_DOMAIN_GENERIC = 0,
    KIRA_EDF_DOMAIN_COMPOSITOR = 1,
    KIRA_EDF_DOMAIN_AUDIO = 2,
    KIRA_EDF_DOMAIN_INPUT = 3
} kira_edf_domain_t;

typedef struct kira_edf_task_params {
    const char *name;
    kira_edf_domain_t domain;
    uint64_t runtime_us;    /* CBS runtime budget Q_i (> 0, <= deadline_us) */
    uint64_t deadline_us;   /* Relative deadline D_i (<= period_us) */
    uint64_t period_us;     /* Period T_i (> 0) */
} kira_edf_task_params_t;

typedef struct kira_edf_task {
    uint32_t id;
    char name[KIRA_EDF_NAME_MAX];
    kira_edf_domain_t domain;

    /* SCHED_DEADLINE parameters (microseconds). */
    uint64_t runtime_us;
    uint64_t deadline_us;
    uint64_t period_us;
    uint64_t util_ppm;      /* Conservative ceil(runtime_us * 1e6 / period_us) */

    /* Dynamic job state. */
    uint64_t remaining_runtime_us;
    uint64_t abs_deadline_us;
    uint64_t last_release_us;
    uint64_t next_release_us;
    kira_edf_task_state_t state;
    bool deadline_missed_this_job;

    /* Per-task real-time telemetry. */
    uint64_t jobs_released;
    uint64_t jobs_completed;
    uint64_t throttle_events;
    uint64_t deadline_misses;
    uint64_t total_exec_us;
    int64_t last_slack_us;
    int64_t min_slack_us;   /* INT64_MAX until first completion or miss */
} kira_edf_task_t;

typedef struct kira_edf_stats {
    uint64_t now_us;
    uint32_t active_tasks;
    uint64_t total_util_ppm;
    uint64_t bw_cap_ppm;
    uint64_t total_dispatches;
    uint64_t total_preemptions;
    uint64_t total_idle_us;
    uint64_t total_busy_us;
    uint64_t total_throttle_events;
    uint64_t total_deadline_misses;
    int64_t min_slack_us;   /* INT64_MAX until first completion or miss */
} kira_edf_stats_t;

typedef struct kira_edf_scheduler {
    uint64_t now_us;
    uint64_t bw_runtime_us;
    uint64_t bw_period_us;
    uint64_t bw_cap_ppm;
    uint64_t total_util_ppm;
    uint32_t active_count;
    uint32_t next_task_id;
    uint32_t current_task_id;

    uint64_t total_dispatches;
    uint64_t total_preemptions;
    uint64_t total_idle_us;
    uint64_t total_busy_us;
    uint64_t total_throttle_events;
    uint64_t total_deadline_misses;
    int64_t min_slack_us;

    kira_edf_task_t tasks[KIRA_EDF_MAX_TASKS];
} kira_edf_scheduler_t;

/* Initialize an EDF scheduler at start_us with default 95% RT bandwidth cap. */
void kira_edf_init(kira_edf_scheduler_t *sched, uint64_t start_us);

/*
 * Configure the Liu-Layland bandwidth cap as rt_runtime_us / rt_period_us.
 * Rejects invalid ratios (rt_period_us == 0 or rt_runtime_us > rt_period_us)
 * or caps lower than the currently admitted utilization.
 */
kira_edf_status_t kira_edf_set_bandwidth_cap(kira_edf_scheduler_t *sched,
                                             uint64_t rt_runtime_us,
                                             uint64_t rt_period_us);

/*
 * Strict Liu-Layland admission control.
 * Rejects tasks if:
 *   - runtime_us == 0, deadline_us == 0, or period_us == 0
 *   - runtime_us > deadline_us or deadline_us > period_us
 *   - task table (32 entries) is full
 *   - sum(runtime_i / period_i) would exceed the configured bandwidth cap
 */
kira_edf_status_t kira_edf_admit_task(kira_edf_scheduler_t *sched,
                                      const kira_edf_task_params_t *params,
                                      uint32_t *out_task_id);

/* Remove an admitted task and reclaim its reserved bandwidth. */
kira_edf_status_t kira_edf_remove_task(kira_edf_scheduler_t *sched,
                                       uint32_t task_id);

/*
 * Select the ready job with the earliest absolute deadline.
 * Returns the selected task ID, or KIRA_EDF_INVALID_ID if all tasks are
 * throttled, completed, or the table is empty.
 */
uint32_t kira_edf_pick_next(kira_edf_scheduler_t *sched);

/*
 * Advance the discrete-time EDF scheduler by delta_us microseconds.
 * Handles event-exact preemption, CBS runtime throttling when budget hits 0,
 * period-boundary replenishment, deadline miss detection, and minimum slack
 * time tracking.
 */
kira_edf_status_t kira_edf_advance_us(kira_edf_scheduler_t *sched,
                                      uint64_t delta_us);

/*
 * Mark a task's current job voluntarily completed before exhausting its WCET
 * runtime budget (e.g., compositor frame submitted early). Updates slack and
 * parks the task until its next period boundary.
 */
kira_edf_status_t kira_edf_complete_job(kira_edf_scheduler_t *sched,
                                        uint32_t task_id);

/* Inspect a task by ID (returns NULL if not found). */
const kira_edf_task_t *kira_edf_get_task(const kira_edf_scheduler_t *sched,
                                         uint32_t task_id);

/* Populate a snapshot of global scheduler statistics. */
void kira_edf_get_stats(const kira_edf_scheduler_t *sched,
                        kira_edf_stats_t *out_stats);

/* Return current total admitted utilization in parts per million (ppm). */
uint64_t kira_edf_total_utilization_ppm(const kira_edf_scheduler_t *sched);

/* Helper: compute frame period in microseconds for a display refresh rate. */
uint64_t kira_edf_frame_period_us(uint32_t refresh_hz);

/* Helper: compute audio period in microseconds for sample_rate & frame count. */
uint64_t kira_edf_audio_period_us(uint32_t sample_rate_hz,
                                  uint32_t frames_per_period);

/* Human-readable string for a kira_edf_status_t error code. */
const char *kira_edf_status_str(kira_edf_status_t status);

/*
 * Validate mainline Linux EEVDF request slice and nice value.
 * Requires slice_ns in [500000, 10000000] ns and nice_val in [-20, 19].
 * Returns 0 on valid input, -1 otherwise.
 */
int kira_sched_validate_eevdf_slice(uint64_t slice_ns, int nice_val);

/*
 * Validate SCHED_DEADLINE <=10% CPU bandwidth cap for compositor/PipeWire.
 * Enforces runtime_ns > 0, period_ns >= 1000000 ns, and
 * runtime_ns <= period_ns / 10.
 * Returns 0 on valid input, -1 otherwise.
 */
int kira_sched_validate_deadline_cap(uint64_t runtime_ns, uint64_t period_ns);

/*
 * Return cgroup v2 cpu.weight for a KiraOS systemd slice:
 *   "game.slice"       -> 400
 *   "compositor.slice" -> 300
 *   "default.slice"    -> 100
 *   "bg.slice"         -> 50
 *   unknown / NULL     -> 0
 */
uint32_t kira_sched_cgroup_weight_for_slice(const char *slice_name);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SCHED_EDF_H */
