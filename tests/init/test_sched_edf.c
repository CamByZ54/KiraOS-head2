#include "kira_sched_edf.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

static void test_admission_control(void) {
    kira_edf_scheduler_t sched;
    kira_edf_init(&sched, 0ULL);

    /* Verify default Linux-compatible 95% RT bandwidth cap. */
    kira_edf_stats_t st;
    kira_edf_get_stats(&sched, &st);
    assert(st.bw_cap_ppm == 950000ULL);
    assert(st.total_util_ppm == 0ULL);
    assert(st.min_slack_us == INT64_MAX);

    /* Reject invalid parameters: zero runtime, runtime > deadline, deadline > period. */
    kira_edf_task_params_t bad_zero = {"zero", KIRA_EDF_DOMAIN_GENERIC, 0ULL, 1000ULL, 1000ULL};
    assert(kira_edf_admit_task(&sched, &bad_zero, NULL) == KIRA_EDF_ERR_INVALID_PARAMS);

    kira_edf_task_params_t bad_rt = {"rt>dl", KIRA_EDF_DOMAIN_GENERIC, 5000ULL, 4000ULL, 10000ULL};
    assert(kira_edf_admit_task(&sched, &bad_rt, NULL) == KIRA_EDF_ERR_INVALID_PARAMS);

    kira_edf_task_params_t bad_dl = {"dl>per", KIRA_EDF_DOMAIN_GENERIC, 2000ULL, 12000ULL, 10000ULL};
    assert(kira_edf_admit_task(&sched, &bad_dl, NULL) == KIRA_EDF_ERR_INVALID_PARAMS);

    /* Admit 50% + 45% = 95% exact -> must succeed. */
    uint32_t id1 = 0, id2 = 0, id3 = 0;
    kira_edf_task_params_t t1 = {"task-50pct", KIRA_EDF_DOMAIN_COMPOSITOR, 5000ULL, 10000ULL, 10000ULL};
    kira_edf_task_params_t t2 = {"task-45pct", KIRA_EDF_DOMAIN_AUDIO, 4500ULL, 10000ULL, 10000ULL};
    kira_edf_task_params_t t3 = {"task-1pct", KIRA_EDF_DOMAIN_INPUT, 100ULL, 10000ULL, 10000ULL};

    assert(kira_edf_admit_task(&sched, &t1, &id1) == KIRA_EDF_OK);
    assert(kira_edf_admit_task(&sched, &t2, &id2) == KIRA_EDF_OK);
    assert(kira_edf_total_utilization_ppm(&sched) == 950000ULL);

    /* Any additional utilization must be rejected by strict Liu-Layland admission control. */
    assert(kira_edf_admit_task(&sched, &t3, &id3) == KIRA_EDF_ERR_BANDWIDTH_EXCEEDED);
    assert(id3 == 0U);

    /* Cannot lower bandwidth cap below already-admitted utilization. */
    assert(kira_edf_set_bandwidth_cap(&sched, 900000ULL, 1000000ULL) == KIRA_EDF_ERR_BANDWIDTH_EXCEEDED);

    /* Removing task 2 reclaims 45% bandwidth, allowing task 3 to be admitted. */
    assert(kira_edf_remove_task(&sched, id2) == KIRA_EDF_OK);
    assert(kira_edf_total_utilization_ppm(&sched) == 500000ULL);
    assert(kira_edf_admit_task(&sched, &t3, &id3) == KIRA_EDF_OK);
    assert(kira_edf_total_utilization_ppm(&sched) == 510000ULL);
    assert(kira_edf_remove_task(&sched, 9999U) == KIRA_EDF_ERR_NOT_FOUND);
}

static void test_max_32_tasks_table(void) {
    kira_edf_scheduler_t sched;
    kira_edf_init(&sched, 0ULL);

    /* Admit 32 light tasks (each 2% = 20,000 ppm -> total 64% <= 95%). */
    for (uint32_t i = 0; i < KIRA_EDF_MAX_TASKS; ++i) {
        kira_edf_task_params_t p = {"worker", KIRA_EDF_DOMAIN_GENERIC, 200ULL, 10000ULL, 10000ULL};
        uint32_t tid = 0;
        assert(kira_edf_admit_task(&sched, &p, &tid) == KIRA_EDF_OK);
        assert(tid != KIRA_EDF_INVALID_ID);
    }

    /* 33rd task must fail with TABLE_FULL. */
    kira_edf_task_params_t extra = {"overflow", KIRA_EDF_DOMAIN_GENERIC, 100ULL, 10000ULL, 10000ULL};
    assert(kira_edf_admit_task(&sched, &extra, NULL) == KIRA_EDF_ERR_TABLE_FULL);
}

static void test_throttling_and_replenishment(void) {
    kira_edf_scheduler_t sched;
    kira_edf_init(&sched, 1000ULL);

    uint32_t tid = 0;
    kira_edf_task_params_t p = {"compositor-60hz", KIRA_EDF_DOMAIN_COMPOSITOR, 4000ULL, 8000ULL, 10000ULL};
    assert(kira_edf_admit_task(&sched, &p, &tid) == KIRA_EDF_OK);

    assert(kira_edf_pick_next(&sched) == tid);

    /* Advance 2500 us: still running with 1500 us remaining. */
    assert(kira_edf_advance_us(&sched, 2500ULL) == KIRA_EDF_OK);
    const kira_edf_task_t *t = kira_edf_get_task(&sched, tid);
    assert(t != NULL);
    assert(t->remaining_runtime_us == 1500ULL);
    assert(t->state == KIRA_EDF_STATE_RUNNING);

    /* Advance 1500 us: budget hits 0 -> CBS throttled at t=5000, slack = 9000 - 5000 = 4000 us. */
    assert(kira_edf_advance_us(&sched, 1500ULL) == KIRA_EDF_OK);
    assert(t->remaining_runtime_us == 0ULL);
    assert(t->state == KIRA_EDF_STATE_THROTTLED);
    assert(t->throttle_events == 1ULL);
    assert(t->jobs_completed == 1ULL);
    assert(t->min_slack_us == 4000LL);
    assert(kira_edf_pick_next(&sched) == KIRA_EDF_INVALID_ID);

    /* Advance 5999 us (t=10999): still throttled, CPU idle. */
    assert(kira_edf_advance_us(&sched, 5999ULL) == KIRA_EDF_OK);
    assert(t->state == KIRA_EDF_STATE_THROTTLED);
    assert(kira_edf_pick_next(&sched) == KIRA_EDF_INVALID_ID);

    /* Advance 1 us (t=11000 == next_release_us): replenished for period 2! */
    assert(kira_edf_advance_us(&sched, 1ULL) == KIRA_EDF_OK);
    assert(t->state == KIRA_EDF_STATE_READY);
    assert(t->remaining_runtime_us == 4000ULL);
    assert(t->abs_deadline_us == 19000ULL);
    assert(t->next_release_us == 21000ULL);
    assert(t->jobs_released == 2ULL);
    assert(kira_edf_pick_next(&sched) == tid);
}

static void test_compositor_audio_input_edf_preemption(void) {
    kira_edf_scheduler_t sched;
    kira_edf_init(&sched, 0ULL);

    uint64_t comp_period = kira_edf_frame_period_us(60U);          /* 16,667 us */
    uint64_t audio_period = kira_edf_audio_period_us(48000U, 128U); /* 2,667 us */
    uint64_t input_period = kira_edf_frame_period_us(120U);         /* 8,333 us */

    assert(comp_period == 16667ULL);
    assert(audio_period == 2667ULL);
    assert(input_period == 8333ULL);

    uint32_t comp_id = 0, audio_id = 0, input_id = 0;
    kira_edf_task_params_t comp = {"wayland-comp", KIRA_EDF_DOMAIN_COMPOSITOR, 4500ULL, comp_period, comp_period};
    kira_edf_task_params_t audio = {"pipewire-48k", KIRA_EDF_DOMAIN_AUDIO, 700ULL, audio_period, audio_period};
    kira_edf_task_params_t input = {"libinput-120hz", KIRA_EDF_DOMAIN_INPUT, 900ULL, input_period, input_period};

    assert(kira_edf_admit_task(&sched, &comp, &comp_id) == KIRA_EDF_OK);
    assert(kira_edf_admit_task(&sched, &audio, &audio_id) == KIRA_EDF_OK);
    assert(kira_edf_admit_task(&sched, &input, &input_id) == KIRA_EDF_OK);

    /* Earliest deadline at t=0 must be audio (2667 < 8333 < 16667). */
    assert(kira_edf_pick_next(&sched) == audio_id);

    /* Simulate 1 full second (1,000,000 us) in mixed-granularity steps. */
    for (int i = 0; i < 100; ++i) {
        assert(kira_edf_advance_us(&sched, 10000ULL) == KIRA_EDF_OK);
    }

    kira_edf_stats_t st;
    kira_edf_get_stats(&sched, &st);
    assert(st.now_us == 1000000ULL);
    assert(st.total_deadline_misses == 0ULL);
    assert(st.min_slack_us > 0LL);
    assert(st.total_preemptions > 0ULL);
    assert(st.total_busy_us + st.total_idle_us == 1000000ULL);

    const kira_edf_task_t *ta = kira_edf_get_task(&sched, audio_id);
    const kira_edf_task_t *tc = kira_edf_get_task(&sched, comp_id);
    const kira_edf_task_t *ti = kira_edf_get_task(&sched, input_id);
    assert(ta->deadline_misses == 0ULL && ta->jobs_completed >= 374ULL);
    assert(tc->deadline_misses == 0ULL && tc->jobs_completed >= 59ULL);
    assert(ti->deadline_misses == 0ULL && ti->jobs_completed >= 119ULL);
}

static void test_early_completion_and_deadline_miss_tracking(void) {
    kira_edf_scheduler_t sched;
    kira_edf_init(&sched, 0ULL);

    /*
     * Two constrained-deadline tasks: each has U = 3000/10000 = 30% (sum = 60% <= 95%),
     * so Liu-Layland admits both, but density 3000/4000 + 3000/4000 = 1.5 > 1.0 causes
     * the second task to miss its 4000 us deadline by 2000 us.
     */
    uint32_t id_a = 0, id_b = 0;
    kira_edf_task_params_t a = {"tight-a", KIRA_EDF_DOMAIN_GENERIC, 3000ULL, 4000ULL, 10000ULL};
    kira_edf_task_params_t b = {"tight-b", KIRA_EDF_DOMAIN_GENERIC, 3000ULL, 4000ULL, 10000ULL};

    assert(kira_edf_admit_task(&sched, &a, &id_a) == KIRA_EDF_OK);
    assert(kira_edf_admit_task(&sched, &b, &id_b) == KIRA_EDF_OK);

    assert(kira_edf_advance_us(&sched, 6500ULL) == KIRA_EDF_OK);

    const kira_edf_task_t *ta = kira_edf_get_task(&sched, id_a);
    const kira_edf_task_t *tb = kira_edf_get_task(&sched, id_b);
    kira_edf_stats_t st;
    kira_edf_get_stats(&sched, &st);

    assert(ta->deadline_misses == 0ULL);
    assert(ta->min_slack_us == 1000LL);
    assert(tb->deadline_misses == 1ULL);
    assert(tb->min_slack_us == -2000LL);
    assert(st.total_deadline_misses == 1ULL);
    assert(st.min_slack_us == -2000LL);

    /* Advance to next period (t=10000) and verify early voluntary completion saves slack. */
    assert(kira_edf_advance_us(&sched, 3500ULL) == KIRA_EDF_OK);
    assert(kira_edf_pick_next(&sched) == id_a);
    assert(kira_edf_advance_us(&sched, 1000ULL) == KIRA_EDF_OK);
    assert(kira_edf_complete_job(&sched, id_a) == KIRA_EDF_OK);
    assert(ta->state == KIRA_EDF_STATE_COMPLETED);
    assert(ta->last_slack_us == 3000LL);

    /* Now task B has 3000 us left before t=14000 and finishes exactly on time (slack = 0)! */
    assert(kira_edf_advance_us(&sched, 3000ULL) == KIRA_EDF_OK);
    assert(tb->deadline_misses == 1ULL); /* No new miss on job 2 */
    assert(tb->last_slack_us == 0LL);
    assert(strcmp(kira_edf_status_str(KIRA_EDF_OK), "OK") == 0);
}

static void test_eevdf_slice_validation(void) {
    assert(KIRA_EEVDF_DEFAULT_SLICE_NS == 2000000ULL);

    /* Valid boundary and nominal values. */
    assert(kira_sched_validate_eevdf_slice(KIRA_EEVDF_DEFAULT_SLICE_NS, 0) == 0);
    assert(kira_sched_validate_eevdf_slice(500000ULL, -20) == 0);
    assert(kira_sched_validate_eevdf_slice(10000000ULL, 19) == 0);
    assert(kira_sched_validate_eevdf_slice(1000000ULL, -5) == 0);

    /* Out-of-range slice_ns. */
    assert(kira_sched_validate_eevdf_slice(0ULL, 0) != 0);
    assert(kira_sched_validate_eevdf_slice(499999ULL, 0) != 0);
    assert(kira_sched_validate_eevdf_slice(10000001ULL, 0) != 0);
    assert(kira_sched_validate_eevdf_slice(UINT64_MAX, 0) != 0);

    /* Out-of-range nice_val. */
    assert(kira_sched_validate_eevdf_slice(KIRA_EEVDF_DEFAULT_SLICE_NS, -21) != 0);
    assert(kira_sched_validate_eevdf_slice(KIRA_EEVDF_DEFAULT_SLICE_NS, 20) != 0);
    assert(kira_sched_validate_eevdf_slice(KIRA_EEVDF_DEFAULT_SLICE_NS, INT_MIN) != 0);
    assert(kira_sched_validate_eevdf_slice(KIRA_EEVDF_DEFAULT_SLICE_NS, INT_MAX) != 0);
}

static void test_deadline_10pct_cap_validation(void) {
    /* Exact 10% boundary at minimum 1 ms period and typical compositor/PipeWire periods. */
    assert(kira_sched_validate_deadline_cap(100000ULL, 1000000ULL) == 0);
    assert(kira_sched_validate_deadline_cap(1ULL, 1000000ULL) == 0);
    assert(kira_sched_validate_deadline_cap(1666666ULL, 16666667ULL) == 0);
    assert(kira_sched_validate_deadline_cap(266666ULL, 2666667ULL) == 0);

    /* Overflow-safe large period check. */
    assert(kira_sched_validate_deadline_cap(UINT64_MAX / 10ULL, UINT64_MAX) == 0);
    assert(kira_sched_validate_deadline_cap((UINT64_MAX / 10ULL) + 1ULL, UINT64_MAX) != 0);

    /* Reject zero runtime, period < 1 ms, or runtime > 10% of period. */
    assert(kira_sched_validate_deadline_cap(0ULL, 1000000ULL) != 0);
    assert(kira_sched_validate_deadline_cap(0ULL, 0ULL) != 0);
    assert(kira_sched_validate_deadline_cap(50000ULL, 999999ULL) != 0);
    assert(kira_sched_validate_deadline_cap(100001ULL, 1000000ULL) != 0);
    assert(kira_sched_validate_deadline_cap(1666667ULL, 16666667ULL) != 0);
    assert(kira_sched_validate_deadline_cap(1000000ULL, 1000000ULL) != 0);
}

static void test_cgroup_weight_for_slice(void) {
    assert(kira_sched_cgroup_weight_for_slice("game.slice") == 400U);
    assert(kira_sched_cgroup_weight_for_slice("compositor.slice") == 300U);
    assert(kira_sched_cgroup_weight_for_slice("default.slice") == 100U);
    assert(kira_sched_cgroup_weight_for_slice("bg.slice") == 50U);

    /* Unknown, empty, case-mismatched, or NULL slices must return 0. */
    assert(kira_sched_cgroup_weight_for_slice(NULL) == 0U);
    assert(kira_sched_cgroup_weight_for_slice("") == 0U);
    assert(kira_sched_cgroup_weight_for_slice("unknown.slice") == 0U);
    assert(kira_sched_cgroup_weight_for_slice("GAME.SLICE") == 0U);
    assert(kira_sched_cgroup_weight_for_slice("game.slice ") == 0U);
    assert(kira_sched_cgroup_weight_for_slice("game") == 0U);
}

int main(void) {
    test_admission_control();
    test_max_32_tasks_table();
    test_throttling_and_replenishment();
    test_compositor_audio_input_edf_preemption();
    test_early_completion_and_deadline_miss_tracking();
    test_eevdf_slice_validation();
    test_deadline_10pct_cap_validation();
    test_cgroup_weight_for_slice();

    printf("PASS: test_sched_edf (admission_control, 32_task_table, cbs_throttling, compositor_audio_edf, deadline_miss_slack, eevdf_slice, deadline_10pct_cap, cgroup_weight)\n");
    return 0;
}
