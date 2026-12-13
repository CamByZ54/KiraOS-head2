#ifndef KIRA_CLOCK_SCHED_H
#define KIRA_CLOCK_SCHED_H

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Tickless Coalesced Clock & Seqlock Timebase
 *
 * Clean-room ISO C11 implementation providing:
 *  - 64-byte acquire/release seqlock shared time page (MONOTONIC + CONTINUOUS)
 *    with 128-bit fixed-point cycle-to-nanosecond scaling and TSC skew clamp
 *  - Caller-owned per-CPU binary min-heap ordered by latest_ns (zero static BSS)
 *  - Optional secondary earliest_ns lane for O(log N) background coalescing
 *  - [earliest_ns, latest_ns] interval coalescing with bounded stack batching
 *  - Deferred hardware deadline reprogramming via kira_clock_commit_hw()
 *  - O(1) periodic overrun catch-up with zero retry spin
 *  - Stack-safe callback snapshotting prior to dispatch
 *  - Multi-CPU suspend RTC wake alarm scan
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_TIMER_BATCH_MAX       16U
#define KIRA_TIMER_IDX_NONE        UINT32_MAX
#define KIRA_SEQLOCK_MAX_RETRIES   1024U

/* Time shared page status flags */
#define KIRA_TIME_FLAG_VALID       (1U << 0)
#define KIRA_TIME_FLAG_INVARIANT   (1U << 1)
#define KIRA_TIME_FLAG_SUSPENDED   (1U << 2)

/* Timer behavior flags */
#define KIRA_TIMER_FLAG_NONE       0U
#define KIRA_TIMER_FLAG_STRICT     (1U << 0) /* Force leeway_ns = 0 */
#define KIRA_TIMER_FLAG_WAKE_RTC   (1U << 1) /* Eligible to wake system from suspend */
#define KIRA_TIMER_FLAG_DEFERRED   (1U << 2) /* Deferrable background timer */
#define KIRA_TIMER_FLAG_PERIODIC   (1U << 3) /* Periodic timer (period_ns > 0) */

typedef enum {
    KIRA_CLOCK_OK              =  0,
    KIRA_CLOCK_ERR_INVALID     = -1,
    KIRA_CLOCK_ERR_FULL        = -2,
    KIRA_CLOCK_ERR_NOT_ARMED   = -3,
    KIRA_CLOCK_ERR_CONTENDED   = -4,
    KIRA_CLOCK_ERR_HW_FAIL     = -5,
    KIRA_CLOCK_ERR_RANGE       = -6
} kira_clock_err_t;

typedef enum {
    KIRA_CLOCK_MONOTONIC  = 0,
    KIRA_CLOCK_CONTINUOUS = 1
} kira_clock_domain_t;

typedef enum {
    KIRA_TIMER_STATE_IDLE      = 0,
    KIRA_TIMER_STATE_ARMED     = 1,
    KIRA_TIMER_STATE_CANCELLED = 2
} kira_timer_state_t;

/*
 * 64-byte cacheline-aligned seqlock timebase page.
 * Writers increment `seq` to odd before mutating fields and to even with
 * release semantics after publishing. Readers verify even/matching `seq`
 * with acquire semantics.
 */
typedef struct kira_time_shared_page {
    alignas(64) _Atomic uint32_t seq;
    uint32_t                     shift;
    uint64_t                     base_cycles;
    uint64_t                     base_mono_ns;
    uint64_t                     sleep_offset_ns;
    uint64_t                     mult;
    uint64_t                     max_delta_cycles;
    uint64_t                     last_mono_ns;
    uint32_t                     flags;
    uint32_t                     generation;
} kira_time_shared_page_t;

_Static_assert(sizeof(kira_time_shared_page_t) == 64,
               "kira_time_shared_page_t must be exactly 64 bytes");
_Static_assert(alignof(kira_time_shared_page_t) == 64,
               "kira_time_shared_page_t must be 64-byte aligned");

typedef struct kira_time_sample {
    uint64_t mono_ns;
    uint64_t continuous_ns;
    uint32_t generation;
    uint32_t flags;
    bool     skew_clamped;
} kira_time_sample_t;

typedef void (*kira_timer_cb_t)(void *ctx, uint64_t now_ns, uint64_t overruns);

typedef struct kira_timer {
    uint64_t        earliest_ns;
    uint64_t        latest_ns;
    uint64_t        leeway_ns;
    uint64_t        period_ns;
    kira_timer_cb_t callback;
    void           *ctx;
    uint32_t        flags;
    uint32_t        clock_domain;
    uint32_t        cpu_id;
    uint32_t        heap_idx;
    uint32_t        bg_idx;
    uint32_t        state;
    uint64_t        gen;
} kira_timer_t;

/* Caller-supplied hardware timer programming callbacks */
typedef struct kira_clock_hw_ops {
    int (*program_deadline)(void *hw_ctx, uint32_t cpu_id, uint64_t deadline_ns);
    int (*disarm)(void *hw_ctx, uint32_t cpu_id);
    void *hw_ctx;
} kira_clock_hw_ops_t;

/* Caller-owned per-CPU tickless timer queue */
typedef struct kira_timer_cpu_queue {
    kira_timer_t       **heap;           /* Primary min-heap keyed by latest_ns */
    uint32_t             capacity;
    uint32_t             count;
    uint32_t             cpu_id;

    kira_timer_t       **bg_heap;        /* Optional secondary min-heap keyed by earliest_ns */
    uint32_t             bg_capacity;
    uint32_t             bg_count;

    uint64_t             hw_programmed_ns;
    uint64_t             hw_desired_ns;
    bool                 hw_dirty;
    kira_clock_hw_ops_t  hw_ops;

    uint64_t             stat_hw_programs;
    uint64_t             stat_hw_disarms;
    uint64_t             stat_hw_elided;
    uint64_t             stat_timers_fired;
    uint64_t             stat_timers_coalesced;
    uint64_t             stat_periodic_overruns;
} kira_timer_cpu_queue_t;

/* Result of scanning per-CPU queues for the next suspend RTC wake alarm */
typedef struct kira_rtc_wake_plan {
    bool     has_wake;
    uint64_t wake_earliest_ns;
    uint64_t wake_latest_ns;
    uint64_t remaining_latest_ns;
    uint32_t owner_cpu;
    uint32_t clock_domain;
    uint32_t rtc_timer_count;
} kira_rtc_wake_plan_t;

/* --- Seqlock Timebase API --- */

/* Compute fixed-point (mult, shift) converting cycles at freq_hz to nanoseconds. */
int kira_time_calc_scale(uint64_t freq_hz, uint64_t *out_mult, uint32_t *out_shift);

/* Initialize a 64-byte shared time page. */
int kira_time_page_init(kira_time_shared_page_t *page,
                        uint64_t base_cycles,
                        uint64_t base_mono_ns,
                        uint64_t mult,
                        uint32_t shift,
                        uint64_t max_delta_cycles,
                        uint32_t flags);

/* Atomically publish a new timebase calibration anchor using seqlock protocol. */
int kira_time_page_update(kira_time_shared_page_t *page,
                          uint64_t base_cycles,
                          uint64_t base_mono_ns,
                          uint64_t sleep_offset_ns,
                          uint64_t mult,
                          uint32_t shift,
                          uint64_t max_delta_cycles,
                          uint32_t flags);

/* Advance continuous-clock sleep offset and re-anchor raw counter on resume. */
int kira_time_page_resume_from_suspend(kira_time_shared_page_t *page,
                                       uint64_t new_base_cycles,
                                       uint64_t suspend_duration_ns);

/* Lockless seqlock read returning both MONOTONIC and CONTINUOUS nanoseconds. */
int kira_time_read(const kira_time_shared_page_t *page,
                   uint64_t raw_cycles,
                   kira_time_sample_t *out_sample);

/* Convenience wrappers returning single-domain nanoseconds (0 on invalid input). */
uint64_t kira_time_read_monotonic_ns(const kira_time_shared_page_t *page,
                                     uint64_t raw_cycles);
uint64_t kira_time_read_continuous_ns(const kira_time_shared_page_t *page,
                                      uint64_t raw_cycles);

/* --- Per-CPU Tickless Coalesced Timer Queue API --- */

/* Initialize a caller-owned per-CPU queue with caller-owned pointer backing array. */
int kira_timer_cpu_queue_init(kira_timer_cpu_queue_t *q,
                              uint32_t cpu_id,
                              kira_timer_t **heap_slots,
                              uint32_t capacity,
                              const kira_clock_hw_ops_t *hw_ops);

/* Optionally attach a caller-owned secondary earliest_ns min-heap for coalescing. */
int kira_timer_cpu_queue_attach_bg_lane(kira_timer_cpu_queue_t *q,
                                        kira_timer_t **bg_slots,
                                        uint32_t bg_capacity);

/* Initialize a caller-owned timer descriptor before arming. */
int kira_timer_init(kira_timer_t *timer,
                    kira_clock_domain_t domain,
                    uint32_t flags,
                    kira_timer_cb_t callback,
                    void *ctx);

/*
 * Arm or safely re-arm a timer on `q` with coalescing window
 * [earliest_ns, earliest_ns + leeway_ns]. For KIRA_TIMER_FLAG_STRICT,
 * leeway_ns is forced to 0. For KIRA_TIMER_FLAG_PERIODIC, period_ns must be > 0.
 * Marks hardware deadline dirty without immediate hardware write.
 */
int kira_timer_arm(kira_timer_cpu_queue_t *q,
                   kira_timer_t *timer,
                   uint64_t earliest_ns,
                   uint64_t leeway_ns,
                   uint64_t period_ns);

/* Cancel an armed timer. Safe and idempotent if already idle or cancelled. */
int kira_timer_cancel(kira_timer_cpu_queue_t *q, kira_timer_t *timer);

/* O(1) peek of next required hardware wake deadline (UINT64_MAX if queue empty). */
uint64_t kira_timer_next_deadline_ns(const kira_timer_cpu_queue_t *q);

/*
 * Expire all due timers (latest_ns <= now_ns) and coalesce eligible overlapping
 * timers (earliest_ns <= now_ns) in bounded batches of KIRA_TIMER_BATCH_MAX.
 * Periodic timers advance in O(1) division with zero retry spin.
 * Snapshots callback state onto stack before dispatching so callbacks may
 * safely free, cancel, or re-arm timers.
 * Returns number of timers fired (>= 0) or negative kira_clock_err_t.
 */
int kira_clock_expire(kira_timer_cpu_queue_t *q, uint64_t now_ns);

/*
 * Deferred hardware deadline commit at IRQ/scheduler exit.
 * Programs or disarms hardware only when desired deadline differs from
 * currently programmed hardware deadline.
 */
int kira_clock_commit_hw(kira_timer_cpu_queue_t *q);

/*
 * Scan per-CPU queues for the earliest KIRA_TIMER_FLAG_WAKE_RTC timer to
 * program the platform RTC wake alarm prior to system suspend.
 */
int kira_clock_scan_suspend_wake(const kira_timer_cpu_queue_t *queues,
                                 uint32_t cpu_count,
                                 uint64_t now_mono_ns,
                                 uint64_t now_cont_ns,
                                 kira_rtc_wake_plan_t *out_plan);

/* Built-in deterministic self-test (returns 0 on PASS, 0 B static BSS). */
int kira_clock_sched_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CLOCK_SCHED_H */
