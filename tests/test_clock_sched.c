#include "kira_clock_sched.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                             \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            return 1;                                                           \
        }                                                                       \
    } while (0)

typedef struct mock_hw {
    uint64_t deadline_ns;
    uint32_t program_calls;
    uint32_t disarm_calls;
    uint32_t last_cpu;
} mock_hw_t;

static int mock_hw_program(void *ctx, uint32_t cpu_id, uint64_t deadline_ns) {
    mock_hw_t *hw = (mock_hw_t *)ctx;
    hw->deadline_ns = deadline_ns;
    hw->last_cpu    = cpu_id;
    hw->program_calls++;
    return 0;
}

static int mock_hw_disarm(void *ctx, uint32_t cpu_id) {
    mock_hw_t *hw = (mock_hw_t *)ctx;
    hw->deadline_ns = UINT64_MAX;
    hw->last_cpu    = cpu_id;
    hw->disarm_calls++;
    return 0;
}

typedef struct cb_record {
    uint32_t id;
    uint32_t count;
    uint64_t last_now_ns;
    uint64_t last_overruns;
} cb_record_t;

static void simple_cb(void *ctx, uint64_t now_ns, uint64_t overruns) {
    cb_record_t *r = (cb_record_t *)ctx;
    r->count++;
    r->last_now_ns   = now_ns;
    r->last_overruns = overruns;
}

typedef struct poison_ctx {
    kira_timer_t *timer;
    uint32_t      fired;
} poison_ctx_t;

static void poison_timer_cb(void *ctx, uint64_t now_ns, uint64_t overruns) {
    poison_ctx_t *p = (poison_ctx_t *)ctx;
    (void)now_ns;
    (void)overruns;
    /* Simulate freeing or unwinding a stack-allocated one-shot timer. */
    memset(p->timer, 0xA5, sizeof(*p->timer));
    p->fired++;
}

typedef struct rearm_ctx {
    kira_timer_cpu_queue_t *q;
    kira_timer_t           *timer;
    uint32_t                fires;
    uint64_t                next_earliest;
} rearm_ctx_t;

static void self_rearm_cb(void *ctx, uint64_t now_ns, uint64_t overruns) {
    rearm_ctx_t *r = (rearm_ctx_t *)ctx;
    (void)now_ns;
    (void)overruns;
    r->fires++;
    if (r->fires == 1U) {
        (void)kira_timer_arm(r->q, r->timer, r->next_earliest, 0ULL, 0ULL);
    }
}

typedef struct self_cancel_ctx {
    kira_timer_cpu_queue_t *q;
    kira_timer_t           *timer;
    uint32_t                fires;
    int                     cancel_rc;
} self_cancel_ctx_t;

static void self_cancel_periodic_cb(void *ctx, uint64_t now_ns, uint64_t overruns) {
    self_cancel_ctx_t *c = (self_cancel_ctx_t *)ctx;
    (void)now_ns;
    (void)overruns;
    c->fires++;
    c->cancel_rc = kira_timer_cancel(c->q, c->timer);
}

static int test_seqlock_timebase_and_skew(void) {
    /* 2.5 GHz invariant TSC: 2.5 cycles per ns */
    uint64_t mult = 0ULL;
    uint32_t shift = 0U;
    CHECK(kira_time_calc_scale(2500000000ULL, &mult, &shift) == KIRA_CLOCK_OK);

    kira_time_shared_page_t page;
    CHECK(kira_time_page_init(&page, 1000000ULL, 5000000ULL, mult, shift,
                              5000000000ULL, KIRA_TIME_FLAG_INVARIANT) == KIRA_CLOCK_OK);

    /* Forward read: +2,500,000 cycles at 2.5 GHz = +1,000,000 ns (1 ms) */
    kira_time_sample_t s;
    CHECK(kira_time_read(&page, 3500000ULL, &s) == KIRA_CLOCK_OK);
    CHECK(!s.skew_clamped);
    CHECK(s.mono_ns >= 5999999ULL && s.mono_ns <= 6000001ULL);
    CHECK(s.continuous_ns == s.mono_ns);

    /* Backward TSC skew: raw_cycles < base_cycles must clamp to base_mono_ns */
    CHECK(kira_time_read(&page, 999000ULL, &s) == KIRA_CLOCK_OK);
    CHECK(s.skew_clamped);
    CHECK(s.mono_ns == 5000000ULL);
    CHECK(s.continuous_ns == 5000000ULL);

    /* Forward spike beyond max_delta_cycles (5e9 cycles = 2s) must clamp */
    CHECK(kira_time_read(&page, 1000000ULL + 50000000000ULL, &s) == KIRA_CLOCK_OK);
    CHECK(s.skew_clamped);
    CHECK(s.mono_ns >= 2004999990ULL && s.mono_ns <= 2005000010ULL);

    /* Suspend/resume: continuous advances by 30s, monotonic does not */
    CHECK(kira_time_page_resume_from_suspend(&page, 2000000ULL, 30000000000ULL) == KIRA_CLOCK_OK);
    CHECK(kira_time_read(&page, 2000000ULL + 2500000ULL, &s) == KIRA_CLOCK_OK);
    CHECK(!s.skew_clamped);
    CHECK(s.mono_ns >= 5999999ULL && s.mono_ns <= 6000001ULL);
    CHECK(s.continuous_ns == s.mono_ns + 30000000000ULL);
    CHECK(kira_time_read_monotonic_ns(&page, 2000000ULL + 2500000ULL) == s.mono_ns);
    CHECK(kira_time_read_continuous_ns(&page, 2000000ULL + 2500000ULL) == s.continuous_ns);

    /* Odd seqlock writer-in-progress must fail closed with CONTENDED */
    atomic_store_explicit(&page.seq, 5U, memory_order_release);
    CHECK(kira_time_read(&page, 2000000ULL, &s) == KIRA_CLOCK_ERR_CONTENDED);

    return 0;
}

static int test_coalesced_leeway_firing(bool attach_bg_lane) {
    kira_timer_t *slots[32];
    kira_timer_t *bg_slots[32];
    mock_hw_t hw = { UINT64_MAX, 0U, 0U, 0U };
    kira_clock_hw_ops_t ops = { mock_hw_program, mock_hw_disarm, &hw };
    kira_timer_cpu_queue_t q;

    CHECK(kira_timer_cpu_queue_init(&q, 1U, slots, 32U, &ops) == KIRA_CLOCK_OK);
    if (attach_bg_lane) {
        CHECK(kira_timer_cpu_queue_attach_bg_lane(&q, bg_slots, 32U) == KIRA_CLOCK_OK);
    }

    /* 1 strict timer at 1000, 20 overlapping leeway timers [800..990, 2000..5000], 2 future timers */
    kira_timer_t timers[23];
    cb_record_t recs[23];
    memset(recs, 0, sizeof(recs));

    CHECK(kira_timer_init(&timers[0], KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_STRICT,
                          simple_cb, &recs[0]) == KIRA_CLOCK_OK);
    /* STRICT must ignore the 5000ns leeway and set latest_ns == earliest_ns == 1000 */
    CHECK(kira_timer_arm(&q, &timers[0], 1000ULL, 5000ULL, 0ULL) == KIRA_CLOCK_OK);
    CHECK(timers[0].latest_ns == 1000ULL);

    for (uint32_t i = 1U; i <= 20U; ++i) {
        uint32_t fl = (i % 2U == 0U) ? KIRA_TIMER_FLAG_DEFERRED : KIRA_TIMER_FLAG_NONE;
        CHECK(kira_timer_init(&timers[i], KIRA_CLOCK_MONOTONIC, fl,
                              simple_cb, &recs[i]) == KIRA_CLOCK_OK);
        CHECK(kira_timer_arm(&q, &timers[i], 800ULL + (i * 5ULL), 2000ULL + (i * 100ULL), 0ULL) ==
              KIRA_CLOCK_OK);
    }

    /* Two future timers that must NOT fire at now=1000 */
    CHECK(kira_timer_init(&timers[21], KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_NONE,
                          simple_cb, &recs[21]) == KIRA_CLOCK_OK);
    CHECK(kira_timer_arm(&q, &timers[21], 1001ULL, 500ULL, 0ULL) == KIRA_CLOCK_OK);

    CHECK(kira_timer_init(&timers[22], KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_DEFERRED,
                          simple_cb, &recs[22]) == KIRA_CLOCK_OK);
    CHECK(kira_timer_arm(&q, &timers[22], 1500ULL, 1000ULL, 0ULL) == KIRA_CLOCK_OK);

    /* Next wake deadline is 1000 (minimum latest_ns across all 23 timers) */
    CHECK(kira_timer_next_deadline_ns(&q) == 1000ULL);
    CHECK(kira_clock_commit_hw(&q) == KIRA_CLOCK_OK);
    CHECK(hw.program_calls == 1U);
    CHECK(hw.deadline_ns == 1000ULL);

    /* Fire at now=1000: strict + all 20 overlapping timers coalesce across >16 batch boundary */
    int fired = kira_clock_expire(&q, 1000ULL);
    CHECK(fired == 21);
    CHECK(recs[0].count == 1U);
    for (uint32_t i = 1U; i <= 20U; ++i) {
        CHECK(recs[i].count == 1U);
        CHECK(recs[i].last_now_ns == 1000ULL);
    }
    CHECK(recs[21].count == 0U);
    CHECK(recs[22].count == 0U);
    CHECK(q.stat_timers_coalesced == 20ULL);
    CHECK(q.count == 2U);
    CHECK(kira_timer_next_deadline_ns(&q) == 1501ULL);

    return 0;
}

static int test_deferred_hw_commit_reduction(void) {
    kira_timer_t *slots[64];
    mock_hw_t hw = { UINT64_MAX, 0U, 0U, 0U };
    kira_clock_hw_ops_t ops = { mock_hw_program, mock_hw_disarm, &hw };
    kira_timer_cpu_queue_t q;

    CHECK(kira_timer_cpu_queue_init(&q, 2U, slots, 64U, &ops) == KIRA_CLOCK_OK);

    kira_timer_t timers[30];
    cb_record_t recs[30];
    memset(recs, 0, sizeof(recs));

    /* Arm 30 timers in descending order: naive eager reprogramming would write HW 30 times */
    for (uint32_t i = 0U; i < 30U; ++i) {
        CHECK(kira_timer_init(&timers[i], KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_NONE,
                              simple_cb, &recs[i]) == KIRA_CLOCK_OK);
        uint64_t dl = 100000ULL - ((uint64_t)i * 1000ULL);
        CHECK(kira_timer_arm(&q, &timers[i], dl, 0ULL, 0ULL) == KIRA_CLOCK_OK);
    }
    /* Zero hardware writes before commit */
    CHECK(hw.program_calls == 0U);

    /* Single commit at IRQ exit programs hardware exactly once with min latest_ns = 71000 */
    CHECK(kira_clock_commit_hw(&q) == KIRA_CLOCK_OK);
    CHECK(hw.program_calls == 1U);
    CHECK(hw.deadline_ns == 71000ULL);

    /* Cancelling non-head timers + committing must elide hardware programming completely */
    for (uint32_t i = 0U; i < 10U; ++i) {
        CHECK(kira_timer_cancel(&q, &timers[i]) == KIRA_CLOCK_OK);
    }
    CHECK(kira_clock_commit_hw(&q) == KIRA_CLOCK_OK);
    CHECK(hw.program_calls == 1U);
    CHECK(q.stat_hw_elided >= 1ULL);

    /* Cancel all remaining timers and commit -> exactly 1 disarm */
    for (uint32_t i = 10U; i < 30U; ++i) {
        CHECK(kira_timer_cancel(&q, &timers[i]) == KIRA_CLOCK_OK);
    }
    CHECK(kira_clock_commit_hw(&q) == KIRA_CLOCK_OK);
    CHECK(hw.disarm_calls == 1U);
    CHECK(hw.deadline_ns == UINT64_MAX);
    CHECK(q.count == 0U);

    return 0;
}

static int test_periodic_o1_overrun_catchup(void) {
    kira_timer_t *slots[8];
    kira_timer_cpu_queue_t q;
    CHECK(kira_timer_cpu_queue_init(&q, 0U, slots, 8U, NULL) == KIRA_CLOCK_OK);

    kira_timer_t t;
    cb_record_t rec = { 0U, 0U, 0ULL, 0ULL };
    CHECK(kira_timer_init(&t, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_PERIODIC,
                          simple_cb, &rec) == KIRA_CLOCK_OK);

    /* Period = 100 ns, starting at 1000 ns, leeway = 25 ns */
    CHECK(kira_timer_arm(&q, &t, 1000ULL, 25ULL, 100ULL) == KIRA_CLOCK_OK);

    /* Simulate massive 10-second VM pause: now = 10,000,001,050 ns -> 100,000,000 overruns! */
    uint64_t jump_now = 10000001050ULL;
    CHECK(kira_clock_expire(&q, jump_now) == 1);
    CHECK(rec.count == 1U);
    CHECK(rec.last_now_ns == jump_now);
    CHECK(rec.last_overruns == 100000000ULL);
    CHECK(q.stat_periodic_overruns == 100000000ULL);
    CHECK(t.state == (uint32_t)KIRA_TIMER_STATE_ARMED);
    CHECK(t.earliest_ns == 10000001100ULL);
    CHECK(t.latest_ns == 10000001125ULL);
    CHECK(q.count == 1U);

    /* Next normal firing on time at 10000001100 -> 0 overruns */
    CHECK(kira_clock_expire(&q, 10000001100ULL) == 1);
    CHECK(rec.count == 2U);
    CHECK(rec.last_overruns == 0ULL);
    CHECK(t.earliest_ns == 10000001200ULL);

    return 0;
}

static int test_cancel_rearm_and_snapshot_safety(void) {
    kira_timer_t *slots[16];
    kira_timer_cpu_queue_t q;
    CHECK(kira_timer_cpu_queue_init(&q, 0U, slots, 16U, NULL) == KIRA_CLOCK_OK);

    /* 1. Stack-safe snapshot: callback destroys its own timer memory */
    kira_timer_t t_poison;
    poison_ctx_t pctx = { &t_poison, 0U };
    CHECK(kira_timer_init(&t_poison, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_NONE,
                          poison_timer_cb, &pctx) == KIRA_CLOCK_OK);
    CHECK(kira_timer_arm(&q, &t_poison, 500ULL, 0ULL, 0ULL) == KIRA_CLOCK_OK);
    CHECK(kira_clock_expire(&q, 500ULL) == 1);
    CHECK(pctx.fired == 1U);
    CHECK(q.count == 0U);

    /* 2. Self-rearm inside one-shot callback */
    kira_timer_t t_rearm;
    rearm_ctx_t rctx = { &q, &t_rearm, 0U, 2000ULL };
    CHECK(kira_timer_init(&t_rearm, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_NONE,
                          self_rearm_cb, &rctx) == KIRA_CLOCK_OK);
    CHECK(kira_timer_arm(&q, &t_rearm, 1000ULL, 0ULL, 0ULL) == KIRA_CLOCK_OK);
    /* Re-arming an already-armed timer updates deadline in place without duplicating */
    CHECK(kira_timer_arm(&q, &t_rearm, 1200ULL, 0ULL, 0ULL) == KIRA_CLOCK_OK);
    CHECK(q.count == 1U);
    CHECK(kira_timer_next_deadline_ns(&q) == 1200ULL);

    CHECK(kira_clock_expire(&q, 1200ULL) == 1);
    CHECK(rctx.fires == 1U);
    CHECK(q.count == 1U);
    CHECK(kira_timer_next_deadline_ns(&q) == 2000ULL);

    CHECK(kira_clock_expire(&q, 2000ULL) == 1);
    CHECK(rctx.fires == 2U);
    CHECK(q.count == 0U);

    /* 3. Periodic timer cancelling itself during callback + double-cancel idempotence */
    kira_timer_t t_p;
    self_cancel_ctx_t cctx = { &q, &t_p, 0U, -99 };
    CHECK(kira_timer_init(&t_p, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_PERIODIC,
                          self_cancel_periodic_cb, &cctx) == KIRA_CLOCK_OK);
    CHECK(kira_timer_arm(&q, &t_p, 3000ULL, 0ULL, 500ULL) == KIRA_CLOCK_OK);
    CHECK(kira_clock_expire(&q, 3000ULL) == 1);
    CHECK(cctx.fires == 1U);
    CHECK(cctx.cancel_rc == KIRA_CLOCK_OK);
    CHECK(q.count == 0U);
    CHECK(kira_timer_cancel(&q, &t_p) == KIRA_CLOCK_ERR_NOT_ARMED);
    CHECK(kira_clock_expire(&q, 5000ULL) == 0);

    return 0;
}

static int test_suspend_rtc_wake_scan(void) {
    kira_timer_t *slots0[8];
    kira_timer_t *slots1[8];
    kira_timer_cpu_queue_t queues[2];

    CHECK(kira_timer_cpu_queue_init(&queues[0], 0U, slots0, 8U, NULL) == KIRA_CLOCK_OK);
    CHECK(kira_timer_cpu_queue_init(&queues[1], 1U, slots1, 8U, NULL) == KIRA_CLOCK_OK);

    cb_record_t dummy = { 0U, 0U, 0ULL, 0ULL };
    kira_timer_t t_non_rtc, t_rtc_cpu0, t_rtc_cpu1;

    CHECK(kira_timer_init(&t_non_rtc, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_NONE,
                          simple_cb, &dummy) == KIRA_CLOCK_OK);
    CHECK(kira_timer_init(&t_rtc_cpu0, KIRA_CLOCK_MONOTONIC, KIRA_TIMER_FLAG_WAKE_RTC,
                          simple_cb, &dummy) == KIRA_CLOCK_OK);
    CHECK(kira_timer_init(&t_rtc_cpu1, KIRA_CLOCK_CONTINUOUS, KIRA_TIMER_FLAG_WAKE_RTC,
                          simple_cb, &dummy) == KIRA_CLOCK_OK);

    /* Non-RTC timer is sooner, but must be ignored by RTC wake scan */
    CHECK(kira_timer_arm(&queues[0], &t_non_rtc, 2000ULL, 0ULL, 0ULL) == KIRA_CLOCK_OK);
    /* CPU 0 RTC timer: mono now=1000, latest=11000 -> remaining 10000 */
    CHECK(kira_timer_arm(&queues[0], &t_rtc_cpu0, 10000ULL, 1000ULL, 0ULL) == KIRA_CLOCK_OK);
    /* CPU 1 RTC timer: cont now=50000, latest=56000 -> remaining 6000 (earliest!) */
    CHECK(kira_timer_arm(&queues[1], &t_rtc_cpu1, 55000ULL, 1000ULL, 0ULL) == KIRA_CLOCK_OK);

    kira_rtc_wake_plan_t plan;
    CHECK(kira_clock_scan_suspend_wake(queues, 2U, 1000ULL, 50000ULL, &plan) == KIRA_CLOCK_OK);
    CHECK(plan.has_wake);
    CHECK(plan.owner_cpu == 1U);
    CHECK(plan.clock_domain == (uint32_t)KIRA_CLOCK_CONTINUOUS);
    CHECK(plan.wake_earliest_ns == 55000ULL);
    CHECK(plan.wake_latest_ns == 56000ULL);
    CHECK(plan.remaining_latest_ns == 6000ULL);
    CHECK(plan.rtc_timer_count == 2U);

    /* Cancel both RTC timers -> has_wake must become false */
    CHECK(kira_timer_cancel(&queues[0], &t_rtc_cpu0) == KIRA_CLOCK_OK);
    CHECK(kira_timer_cancel(&queues[1], &t_rtc_cpu1) == KIRA_CLOCK_OK);
    CHECK(kira_clock_scan_suspend_wake(queues, 2U, 1000ULL, 50000ULL, &plan) == KIRA_CLOCK_OK);
    CHECK(!plan.has_wake);
    CHECK(plan.rtc_timer_count == 0U);

    return 0;
}

int main(void) {
    CHECK(kira_clock_sched_selftest() == 0);
    printf("[PASS] kira_clock_sched_selftest\n");

    CHECK(test_seqlock_timebase_and_skew() == 0);
    printf("[PASS] test_seqlock_timebase_and_skew\n");

    CHECK(test_coalesced_leeway_firing(true) == 0);
    printf("[PASS] test_coalesced_leeway_firing (with bg_lane)\n");

    CHECK(test_coalesced_leeway_firing(false) == 0);
    printf("[PASS] test_coalesced_leeway_firing (primary heap scan)\n");

    CHECK(test_deferred_hw_commit_reduction() == 0);
    printf("[PASS] test_deferred_hw_commit_reduction\n");

    CHECK(test_periodic_o1_overrun_catchup() == 0);
    printf("[PASS] test_periodic_o1_overrun_catchup\n");

    CHECK(test_cancel_rearm_and_snapshot_safety() == 0);
    printf("[PASS] test_cancel_rearm_and_snapshot_safety\n");

    CHECK(test_suspend_rtc_wake_scan() == 0);
    printf("[PASS] test_suspend_rtc_wake_scan\n");

    printf("ALL 8/8 CLOCK SCHED TESTS PASSED\n");
    return 0;
}
