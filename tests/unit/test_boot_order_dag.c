/*
 * KiraOS v0.1.0-alpha — N162 Kira-BootOrderDAG Unit & Adversarial Test Suite
 * Pure ISO C11, zero static mutable state.
 */

#include "kira_boot_order_dag.h"

#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_selftest_builtin(void)
{
    CHECK(kira_boot_order_dag_selftest() == 0, "built-in selftest must pass");
    return 0;
}

static int test_parallel_waves_and_critical_path(void)
{
    kira_boot_dag_t dag;
    kira_bod_schedule_t sched;
    uint16_t u_root = 0u, u_a = 0u, u_b = 0u, u_c = 0u, u_join = 0u, u_indep = 0u;

    kira_boot_order_dag_init(&dag);

    CHECK(kira_boot_order_dag_add_unit(&dag, "udev-coldplug", 25u, KIRA_BOD_FLAG_EARLY, &u_root) == KIRA_BOD_OK,
          "add udev-coldplug");
    CHECK(kira_boot_order_dag_add_unit(&dag, "verity-root",  120u, KIRA_BOD_FLAG_CRITICAL, &u_a) == KIRA_BOD_OK,
          "add verity-root");
    CHECK(kira_boot_order_dag_add_unit(&dag, "net-loopback",  15u, KIRA_BOD_FLAG_ONESHOT, &u_b) == KIRA_BOD_OK,
          "add net-loopback");
    CHECK(kira_boot_order_dag_add_unit(&dag, "tpm2-abrmd",    80u, KIRA_BOD_FLAG_DAEMON, &u_c) == KIRA_BOD_OK,
          "add tpm2-abrmd");
    CHECK(kira_boot_order_dag_add_unit(&dag, "compositor",    45u, KIRA_BOD_FLAG_DAEMON, &u_join) == KIRA_BOD_OK,
          "add compositor");
    CHECK(kira_boot_order_dag_add_unit(&dag, "entropy-seed",  10u, KIRA_BOD_FLAG_EARLY, &u_indep) == KIRA_BOD_OK,
          "add entropy-seed");

    CHECK(kira_boot_order_dag_add_dep_by_name(&dag, "verity-root", "udev-coldplug") == KIRA_BOD_OK,
          "verity depends on udev");
    CHECK(kira_boot_order_dag_add_dep_by_name(&dag, "net-loopback", "udev-coldplug") == KIRA_BOD_OK,
          "net depends on udev");
    CHECK(kira_boot_order_dag_add_dep_by_name(&dag, "tpm2-abrmd", "udev-coldplug") == KIRA_BOD_OK,
          "tpm2 depends on udev");
    CHECK(kira_boot_order_dag_add_dep(&dag, u_join, u_a) == KIRA_BOD_OK, "compositor depends on verity");
    CHECK(kira_boot_order_dag_add_dep(&dag, u_join, u_b) == KIRA_BOD_OK, "compositor depends on net");
    CHECK(kira_boot_order_dag_add_dep(&dag, u_join, u_c) == KIRA_BOD_OK, "compositor depends on tpm2");

    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_OK, "schedule succeeds");

    /*
     * Wave 0: udev-coldplug (25), entropy-seed (10) -> max 25 ms
     * Wave 1: verity-root (120), net-loopback (15), tpm2-abrmd (80) -> max 120 ms
     * Wave 2: compositor (45) -> max 45 ms
     */
    CHECK(sched.wave_count == 3u, "expected 3 parallel boot waves");
    CHECK(sched.topo_count == 6u, "all 6 units scheduled");
    CHECK(sched.max_parallelism == 3u, "max parallelism is 3 in wave 1");
    CHECK(sched.waves[0].count == 2u && sched.waves[0].wave_latency_ms == 25u, "wave 0 metrics");
    CHECK(sched.waves[1].count == 3u && sched.waves[1].wave_latency_ms == 120u, "wave 1 metrics");
    CHECK(sched.waves[2].count == 1u && sched.waves[2].wave_latency_ms == 45u, "wave 2 metrics");

    /* Critical path: udev-coldplug (25) -> verity-root (120) -> compositor (45) = 190 ms */
    CHECK(sched.critical_path_ms == 190u, "critical path latency 190 ms");
    CHECK(sched.wave_barrier_ms == 190u, "wave barrier latency 190 ms");
    CHECK(sched.sequential_ms == 295u, "sequential boot sum 295 ms");
    CHECK(sched.critical_path_len == 3u, "critical path has 3 units");
    CHECK(sched.critical_path[0] == u_root &&
          sched.critical_path[1] == u_a &&
          sched.critical_path[2] == u_join,
          "exact critical path chain");
    CHECK(sched.earliest_start_ms[u_join] == 145u, "compositor ES == 145 ms");
    CHECK(sched.earliest_finish_ms[u_join] == 190u, "compositor EF == 190 ms");
    CHECK(sched.unit_wave[u_indep] == 0u, "independent unit runs in wave 0");

    return 0;
}

static int test_adversarial_cycles_and_edge_cases(void)
{
    kira_boot_dag_t dag;
    kira_bod_schedule_t sched;
    uint16_t u0 = 0u, u1 = 0u, u2 = 0u, u3 = 0u;

    /* Empty DAG & NULL guards */
    kira_boot_order_dag_init(&dag);
    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_ERR_EMPTY, "empty DAG returns ERR_EMPTY");
    CHECK(kira_boot_order_dag_schedule(NULL, &sched) == KIRA_BOD_ERR_INVALID, "NULL dag rejected");
    CHECK(kira_boot_order_dag_schedule(&dag, NULL) == KIRA_BOD_ERR_INVALID, "NULL sched rejected");

    /* Duplicate unit, self-dependency, duplicate edge */
    CHECK(kira_boot_order_dag_add_unit(&dag, "unit-0", 10u, 0u, &u0) == KIRA_BOD_OK, "add unit-0");
    CHECK(kira_boot_order_dag_add_unit(&dag, "unit-0", 10u, 0u, NULL) == KIRA_BOD_ERR_DUP_UNIT, "dup unit rejected");
    CHECK(kira_boot_order_dag_add_dep(&dag, u0, u0) == KIRA_BOD_ERR_SELF_DEP, "self dep rejected");

    CHECK(kira_boot_order_dag_add_unit(&dag, "unit-1", 20u, 0u, &u1) == KIRA_BOD_OK, "add unit-1");
    CHECK(kira_boot_order_dag_add_unit(&dag, "unit-2", 30u, 0u, &u2) == KIRA_BOD_OK, "add unit-2");
    CHECK(kira_boot_order_dag_add_unit(&dag, "unit-3", 40u, 0u, &u3) == KIRA_BOD_OK, "add unit-3");

    /* Partial cycle: unit-0 is acyclic root, but unit-1 <-> unit-2 <-> unit-3 forms a 3-cycle */
    CHECK(kira_boot_order_dag_add_dep(&dag, u1, u0) == KIRA_BOD_OK, "u1 -> u0");
    CHECK(kira_boot_order_dag_add_dep(&dag, u1, u0) == KIRA_BOD_ERR_DUP_EDGE, "dup edge rejected");
    CHECK(kira_boot_order_dag_add_dep(&dag, u1, u3) == KIRA_BOD_OK, "u1 -> u3");
    CHECK(kira_boot_order_dag_add_dep(&dag, u2, u1) == KIRA_BOD_OK, "u2 -> u1");
    CHECK(kira_boot_order_dag_add_dep(&dag, u3, u2) == KIRA_BOD_OK, "u3 -> u2");

    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_ERR_CYCLE, "3-node cycle detected");
    CHECK(sched.topo_count == 1u, "only acyclic root scheduled before cycle halt");
    CHECK(sched.cycle_unit_count == 3u, "3 units remain in cycle");
    CHECK(sched.cycle_unit_mask == ((1ULL << u1) | (1ULL << u2) | (1ULL << u3)),
          "cycle unit bitmask matches exact cyclic nodes");

    /* Direct 2-node cycle */
    kira_boot_order_dag_init(&dag);
    CHECK(kira_boot_order_dag_add_unit(&dag, "alpha", 5u, 0u, &u0) == KIRA_BOD_OK, "add alpha");
    CHECK(kira_boot_order_dag_add_unit(&dag, "beta",  5u, 0u, &u1) == KIRA_BOD_OK, "add beta");
    CHECK(kira_boot_order_dag_add_dep(&dag, u0, u1) == KIRA_BOD_OK, "alpha -> beta");
    CHECK(kira_boot_order_dag_add_dep(&dag, u1, u0) == KIRA_BOD_OK, "beta -> alpha");
    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_ERR_CYCLE, "2-node cycle detected");
    CHECK(sched.cycle_unit_count == 2u, "both nodes in 2-cycle");

    /* Defensive check: corrupted self-bit in dep_mask detected as cycle */
    kira_boot_order_dag_init(&dag);
    CHECK(kira_boot_order_dag_add_unit(&dag, "corrupt", 1u, 0u, &u0) == KIRA_BOD_OK, "add corrupt");
    dag.units[u0].dep_mask |= (1ULL << u0);
    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_ERR_CYCLE, "corrupt self-bit caught");

    return 0;
}

static int test_max_64_units_capacity(void)
{
    kira_boot_dag_t dag;
    kira_bod_schedule_t sched;
    uint16_t i;
    char name_buf[KIRA_BOD_NAME_MAX];

    kira_boot_order_dag_init(&dag);
    for (i = 0u; i < KIRA_BOD_MAX_UNITS; i++) {
        uint16_t id = 0u;
        snprintf(name_buf, sizeof(name_buf), "svc-%02u", (unsigned)i);
        CHECK(kira_boot_order_dag_add_unit(&dag, name_buf, 10u, KIRA_BOD_FLAG_DAEMON, &id) == KIRA_BOD_OK,
              "add unit up to 64");
        CHECK(id == i, "unit ID matches sequential index");
        if (i > 0u) {
            CHECK(kira_boot_order_dag_add_dep(&dag, i, (uint16_t)(i - 1u)) == KIRA_BOD_OK,
                  "chain dep");
        }
    }

    /* 65th unit must fail cleanly with ERR_FULL */
    CHECK(kira_boot_order_dag_add_unit(&dag, "svc-overflow", 1u, 0u, NULL) == KIRA_BOD_ERR_FULL,
          "65th unit returns ERR_FULL");

    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_OK, "64-unit chain schedules cleanly");
    CHECK(sched.wave_count == 64u, "64-unit linear chain has 64 waves");
    CHECK(sched.critical_path_ms == 640u, "64-unit linear chain critical path == 640 ms");
    CHECK(sched.critical_path_len == 64u, "critical path covers all 64 units");

    /* Close loop from unit 0 -> unit 63 to test 64-unit cycle */
    CHECK(kira_boot_order_dag_add_dep(&dag, 0u, 63u) == KIRA_BOD_OK, "close 64-unit cycle");
    CHECK(kira_boot_order_dag_schedule(&dag, &sched) == KIRA_BOD_ERR_CYCLE, "64-unit cycle detected");
    CHECK(sched.cycle_unit_count == 64u && sched.cycle_unit_mask == UINT64_MAX,
          "all 64 bits set in cycle_unit_mask");

    return 0;
}

static int test_ab_slot_rollback_fsm(void)
{
    kira_bod_ab_fsm_t fsm;
    kira_bod_slot_id_t slot = KIRA_BOD_SLOT_NONE;

    /* Invalid init parameters */
    CHECK(kira_boot_order_dag_ab_init(NULL, KIRA_BOD_SLOT_A, 3u) == KIRA_BOD_ERR_INVALID, "NULL fsm rejected");
    CHECK(kira_boot_order_dag_ab_init(&fsm, KIRA_BOD_SLOT_NONE, 3u) == KIRA_BOD_ERR_INVALID, "SLOT_NONE rejected");
    CHECK(kira_boot_order_dag_ab_init(&fsm, KIRA_BOD_SLOT_A, 0u) == KIRA_BOD_ERR_INVALID, "max_attempts=0 rejected");

    /* Happy path: Slot A succeeds on attempt 2 -> promoted to GOOD */
    CHECK(kira_boot_order_dag_ab_init(&fsm, KIRA_BOD_SLOT_A, 3u) == KIRA_BOD_OK, "init A trial");
    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "boot 1 on A");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "fail 1 on A");
    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "boot 2 on A");
    CHECK(kira_boot_order_dag_ab_mark_good(&fsm) == KIRA_BOD_OK, "mark A good");
    CHECK(fsm.slots[KIRA_BOD_SLOT_A].state == (uint8_t)KIRA_BOD_SLOT_GOOD &&
          fsm.slots[KIRA_BOD_SLOT_A].attempts == 0u,
          "A promoted to GOOD with reset attempts");

    /* Stage OTA update on Slot B with max_attempts = 3, exhaust all 3 -> rollback to A */
    CHECK(kira_boot_order_dag_ab_stage_update(&fsm, KIRA_BOD_SLOT_B, 3u) == KIRA_BOD_OK, "stage B update");
    CHECK(fsm.active_slot == (uint8_t)KIRA_BOD_SLOT_B, "B is now active");

    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_B, "B attempt 1");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_B, "B fail 1");

    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_B, "B attempt 2");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_B, "B fail 2");

    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_B, "B attempt 3");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_ERR_ROLLBACK &&
          slot == KIRA_BOD_SLOT_A,
          "B exhausted -> automatic rollback to A");
    CHECK(fsm.slots[KIRA_BOD_SLOT_B].state == (uint8_t)KIRA_BOD_SLOT_BAD, "B marked BAD");
    CHECK(fsm.active_slot == (uint8_t)KIRA_BOD_SLOT_A && fsm.rollback_count == 1u, "active is A, rollback_count=1");

    /* Adversarial double-slot exhaustion: fallback Slot A also fails 3 times -> halt */
    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "A fallback boot 1");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "A fail 1");

    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "A fallback boot 2");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "A fail 2");

    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_OK && slot == KIRA_BOD_SLOT_A, "A fallback boot 3");
    CHECK(kira_boot_order_dag_ab_record_failure(&fsm, &slot) == KIRA_BOD_ERR_NO_BOOTABLE_SLOT &&
          slot == KIRA_BOD_SLOT_NONE,
          "both slots exhausted -> halt");
    CHECK(fsm.halted == 1u && fsm.active_slot == (uint8_t)KIRA_BOD_SLOT_NONE, "FSM halted");
    CHECK(kira_boot_order_dag_ab_begin_boot(&fsm, &slot) == KIRA_BOD_ERR_NO_BOOTABLE_SLOT,
          "subsequent boot rejected while halted");

    /* Verify strerror returns non-empty strings */
    CHECK(strlen(kira_boot_order_dag_strerror(KIRA_BOD_OK)) > 0u, "strerror OK");
    CHECK(strlen(kira_boot_order_dag_strerror(KIRA_BOD_ERR_CYCLE)) > 0u, "strerror CYCLE");
    CHECK(strlen(kira_boot_order_dag_strerror(KIRA_BOD_ERR_ROLLBACK)) > 0u, "strerror ROLLBACK");

    return 0;
}

int main(void)
{
    if (test_selftest_builtin() != 0) {
        return 1;
    }
    if (test_parallel_waves_and_critical_path() != 0) {
        return 1;
    }
    if (test_adversarial_cycles_and_edge_cases() != 0) {
        return 1;
    }
    if (test_max_64_units_capacity() != 0) {
        return 1;
    }
    if (test_ab_slot_rollback_fsm() != 0) {
        return 1;
    }

    printf("PASS: test_kira_boot_order_dag (5/5 test suites passed)\n");
    return 0;
}
