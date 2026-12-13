#include "kira_wait_graph.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int test_null_and_bounds(void) {
    kira_wait_graph_t g;
    kira_wait_node_info_t info;
    kira_wait_graph_stats_t stats;
    uint8_t prio = 0U;
    uint32_t victim = 0U;
    uint32_t tids[1] = { 1U };

    CHECK(kira_wait_graph_init(NULL) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_node_count(NULL) == 0U);
    CHECK(kira_wait_graph_edge_count(NULL) == 0U);
    CHECK(!kira_wait_graph_detect_cycle(NULL, NULL));
    CHECK(kira_wait_graph_get_node(NULL, 1U, &info) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_effective_prio(NULL, 1U, &prio) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_get_stats(NULL, &stats) == KIRA_WAIT_ERR_INVALID);

    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 0U, 10U) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_remove_node(&g, 0U) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_remove_node(&g, 99U) == KIRA_WAIT_ERR_NOT_FOUND);
    CHECK(kira_wait_graph_add_wait(&g, 1U, 2U, 0U, NULL) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_select_victim(&g, tids, 0U, &victim) == KIRA_WAIT_ERR_INVALID);
    CHECK(kira_wait_graph_select_victim(&g, tids, 1U, &victim) == KIRA_WAIT_ERR_NOT_FOUND);

    /* Fill to exact 64-node capacity; 65th must fail closed with FULL. */
    for (uint32_t t = 1U; t <= KIRA_WAIT_GRAPH_MAX_NODES; ++t) {
        CHECK(kira_wait_graph_add_node(&g, t, (uint8_t)(t & 0xFFU)) == KIRA_WAIT_OK);
    }
    CHECK(kira_wait_graph_node_count(&g) == KIRA_WAIT_GRAPH_MAX_NODES);
    CHECK(kira_wait_graph_add_node(&g, 1U, 10U) == KIRA_WAIT_ERR_EXISTS);
    CHECK(kira_wait_graph_add_node(&g, 65U, 10U) == KIRA_WAIT_ERR_FULL);

    return 0;
}

static int test_self_and_multinode_cycles(void) {
    kira_wait_graph_t g;
    kira_wait_cycle_info_t cyc;
    kira_wait_graph_stats_t stats;

    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 10U, 50U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 20U, 30U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 30U, 70U) == KIRA_WAIT_OK);

    /* Self-deadlock must be rejected without modifying edge count. */
    CHECK(kira_wait_graph_add_wait(&g, 10U, 10U, 1U, &cyc) == KIRA_WAIT_ERR_DEADLOCK);
    CHECK(cyc.cycle_len == 1U);
    CHECK(cyc.cycle_tids[0] == 10U);
    CHECK(cyc.victim_tid == 10U);
    CHECK(kira_wait_graph_edge_count(&g) == 0U);

    /* Duplicate waiter edge rejection. */
    CHECK(kira_wait_graph_add_wait(&g, 10U, 20U, 1U, &cyc) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_wait(&g, 10U, 30U, 2U, &cyc) == KIRA_WAIT_ERR_ALREADY_WAITING);

    /* 3-node cycle: 10(50) -> 20(30) -> 30(70), attempt 30 -> 10. */
    CHECK(kira_wait_graph_add_wait(&g, 20U, 30U, 2U, &cyc) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_wait(&g, 30U, 10U, 3U, &cyc) == KIRA_WAIT_ERR_DEADLOCK);
    CHECK(cyc.cycle_len == 3U);
    /* Lowest base_prio in cycle is TID 20 (prio 30). */
    CHECK(cyc.victim_tid == 20U);
    CHECK(kira_wait_graph_edge_count(&g) == 2U);
    CHECK(!kira_wait_graph_detect_cycle(&g, NULL));

    CHECK(kira_wait_graph_get_stats(&g, &stats) == KIRA_WAIT_OK);
    CHECK(stats.deadlocks_detected == 2U);

    return 0;
}

static int test_adversarial_full_64_node_cycle(void) {
    kira_wait_graph_t g;
    kira_wait_cycle_info_t cyc;

    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    /* All 64 nodes equal base_prio except TID 37 has lowest base_prio = 5. */
    for (uint32_t t = 1U; t <= KIRA_WAIT_GRAPH_MAX_NODES; ++t) {
        uint8_t prio = (t == 37U) ? 5U : 50U;
        CHECK(kira_wait_graph_add_node(&g, t, prio) == KIRA_WAIT_OK);
    }
    for (uint32_t t = 1U; t < KIRA_WAIT_GRAPH_MAX_NODES; ++t) {
        CHECK(kira_wait_graph_add_wait(&g, t, t + 1U, t, NULL) == KIRA_WAIT_OK);
    }
    CHECK(kira_wait_graph_edge_count(&g) == KIRA_WAIT_GRAPH_MAX_NODES - 1U);

    /* Closing 64 -> 1 must be caught iteratively in O(V) with zero recursion. */
    CHECK(kira_wait_graph_add_wait(&g, 64U, 1U, 64U, &cyc) == KIRA_WAIT_ERR_DEADLOCK);
    CHECK(cyc.cycle_len == KIRA_WAIT_GRAPH_MAX_NODES);
    CHECK(cyc.victim_tid == 37U);
    CHECK(!kira_wait_graph_detect_cycle(&g, NULL));

    return 0;
}

static int test_deterministic_victim_tiebreakers(void) {
    kira_wait_graph_t g;
    kira_wait_cycle_info_t cyc;
    uint32_t victim_a = 0U;
    uint32_t victim_b = 0U;

    /*
     * Equal base_prio tie-breaker: newest wait_seq (youngest waiter) is chosen
     * to prevent starving older waiters.
     */
    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 100U, 40U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 200U, 40U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 300U, 40U) == KIRA_WAIT_OK);

    CHECK(kira_wait_graph_add_wait(&g, 100U, 200U, 1U, NULL) == KIRA_WAIT_OK); /* seq 1 */
    CHECK(kira_wait_graph_add_wait(&g, 200U, 300U, 2U, NULL) == KIRA_WAIT_OK); /* seq 2 */
    /* Tentative edge 300 -> 100 has seq 3 (newest), so 300 must be victim. */
    CHECK(kira_wait_graph_add_wait(&g, 300U, 100U, 3U, &cyc) == KIRA_WAIT_ERR_DEADLOCK);
    CHECK(cyc.victim_tid == 300U);

    /* Permutation invariance of kira_wait_graph_select_victim:
     * among {100 (seq 1), 200 (seq 2)}, 200 has higher wait_seq regardless of order. */
    uint32_t perm1[2] = { 100U, 200U };
    uint32_t perm2[2] = { 200U, 100U };
    CHECK(kira_wait_graph_select_victim(&g, perm1, 2U, &victim_a) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_select_victim(&g, perm2, 2U, &victim_b) == KIRA_WAIT_OK);
    CHECK(victim_a == 200U && victim_b == 200U);

    /* Equal base_prio and equal wait_seq (0): highest TID wins deterministically. */
    CHECK(kira_wait_graph_clear_wait(&g, 100U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_clear_wait(&g, 200U) == KIRA_WAIT_OK);
    uint32_t eq_perm1[3] = { 100U, 300U, 200U };
    uint32_t eq_perm2[3] = { 200U, 100U, 300U };
    CHECK(kira_wait_graph_select_victim(&g, eq_perm1, 3U, &victim_a) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_select_victim(&g, eq_perm2, 3U, &victim_b) == KIRA_WAIT_OK);
    CHECK(victim_a == 300U && victim_b == 300U);

    return 0;
}

static int test_pi_propagation_fanin_and_depth_guard(void) {
    kira_wait_graph_t g;
    kira_wait_graph_stats_t stats;
    uint8_t prio = 0U;

    /* Fan-in + de-boost: two waiters (prio 90, prio 140) on owner (base 20). */
    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 1U, 20U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 2U, 90U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 3U, 140U) == KIRA_WAIT_OK);

    CHECK(kira_wait_graph_add_wait(&g, 2U, 1U, 10U, NULL) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 90U);

    CHECK(kira_wait_graph_add_wait(&g, 3U, 1U, 10U, NULL) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 140U);

    /* Clearing highest waiter drops owner to remaining waiter's priority (90). */
    CHECK(kira_wait_graph_clear_wait(&g, 3U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 90U);

    /* Dynamic base_prio update on waiter propagates immediately. */
    CHECK(kira_wait_graph_set_base_prio(&g, 2U, 110U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 110U);

    /* Clearing last waiter restores owner's base_prio (20). */
    CHECK(kira_wait_graph_clear_wait(&g, 2U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 20U);

    /* Depth guard: 12-node chain must propagate exactly 8 hops and clamp hops 9..11. */
    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 1U, 250U) == KIRA_WAIT_OK);
    for (uint32_t t = 2U; t <= 12U; ++t) {
        CHECK(kira_wait_graph_add_node(&g, t, 15U) == KIRA_WAIT_OK);
    }
    for (uint32_t t = 1U; t < 12U; ++t) {
        CHECK(kira_wait_graph_add_wait(&g, t, t + 1U, t, NULL) == KIRA_WAIT_OK);
    }
    for (uint32_t t = 2U; t <= 9U; ++t) {
        CHECK(kira_wait_graph_effective_prio(&g, t, &prio) == KIRA_WAIT_OK && prio == 250U);
    }
    for (uint32_t t = 10U; t <= 12U; ++t) {
        CHECK(kira_wait_graph_effective_prio(&g, t, &prio) == KIRA_WAIT_OK && prio == 15U);
    }
    CHECK(kira_wait_graph_get_stats(&g, &stats) == KIRA_WAIT_OK);
    CHECK(stats.pi_depth_clamps > 0U);

    return 0;
}

static int test_removal_reacquisition_and_handoff(void) {
    kira_wait_graph_t g;
    kira_wait_node_info_t info;
    kira_wait_cycle_info_t cyc;
    uint8_t prio = 0U;

    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 1U, 10U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 2U, 50U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 3U, 120U) == KIRA_WAIT_OK);

    /* Both 2 and 3 wait on 1 for resource 77. */
    CHECK(kira_wait_graph_add_wait(&g, 2U, 1U, 77U, NULL) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_wait(&g, 3U, 1U, 77U, NULL) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 120U);

    /* Handoff resource 77 from 1 -> 2: 2 stops waiting, 3 now waits on 2, 1 de-boosts. */
    CHECK(kira_wait_graph_transfer_owner(&g, 77U, 1U, 2U, &cyc) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_edge_count(&g) == 1U);
    CHECK(kira_wait_graph_effective_prio(&g, 1U, &prio) == KIRA_WAIT_OK && prio == 10U);
    CHECK(kira_wait_graph_effective_prio(&g, 2U, &prio) == KIRA_WAIT_OK && prio == 120U);
    CHECK(kira_wait_graph_get_node(&g, 3U, &info) == KIRA_WAIT_OK);
    CHECK(info.is_waiting && info.waiting_on_tid == 2U && info.wait_resource_id == 77U);

    /* Adversarial cyclic handoff: 1 waits on 3 (res 88), try handing res 77 from 2 -> 1.
     * That would retarget 3 -> 1 while 1 -> 3: must fail closed! */
    CHECK(kira_wait_graph_add_wait(&g, 1U, 3U, 88U, NULL) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_transfer_owner(&g, 77U, 2U, 1U, &cyc) == KIRA_WAIT_ERR_DEADLOCK);
    CHECK(cyc.cycle_len == 2U);
    CHECK(cyc.victim_tid == 1U); /* base_prio 10 < 120 */
    CHECK(!kira_wait_graph_detect_cycle(&g, NULL));

    /* Safe removal & repeated re-acquisition churn: verify zero stale edges. */
    for (uint32_t round = 0U; round < 32U; ++round) {
        CHECK(kira_wait_graph_remove_node(&g, 2U) == KIRA_WAIT_OK);
        CHECK(kira_wait_graph_get_node(&g, 3U, &info) == KIRA_WAIT_OK);
        CHECK(!info.is_waiting && info.waiting_on_tid == KIRA_WAIT_TID_NONE);

        CHECK(kira_wait_graph_add_node(&g, 2U, 50U) == KIRA_WAIT_OK);
        CHECK(kira_wait_graph_add_wait(&g, 3U, 2U, 77U, NULL) == KIRA_WAIT_OK);
        CHECK(kira_wait_graph_effective_prio(&g, 2U, &prio) == KIRA_WAIT_OK && prio == 120U);
    }

    return 0;
}

static int test_adversarial_starvation_churn(void) {
    kira_wait_graph_t g;
    kira_wait_cycle_info_t cyc;

    /*
     * Simulate an old low-TID waiter (TID 1, base_prio 60) vs. a stream of
     * newer equal-priority contenders (TID 2..20, base_prio 60) attempting to
     * form cycles. The deterministic victim selector must always abort the
     * newcomer (higher wait_seq) rather than starving TID 1.
     */
    CHECK(kira_wait_graph_init(&g) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 1U, 60U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_node(&g, 2U, 60U) == KIRA_WAIT_OK);
    CHECK(kira_wait_graph_add_wait(&g, 1U, 2U, 10U, NULL) == KIRA_WAIT_OK);

    for (uint32_t t = 3U; t <= 20U; ++t) {
        CHECK(kira_wait_graph_add_node(&g, t, 60U) == KIRA_WAIT_OK);
        CHECK(kira_wait_graph_add_wait(&g, 2U, t, 20U + t, NULL) == KIRA_WAIT_OK);
        CHECK(kira_wait_graph_add_wait(&g, t, 1U, 50U + t, &cyc) == KIRA_WAIT_ERR_DEADLOCK);
        CHECK(cyc.victim_tid == t);
        CHECK(kira_wait_graph_remove_node(&g, t) == KIRA_WAIT_OK);
    }

    CHECK(kira_wait_graph_node_count(&g) == 2U);
    CHECK(kira_wait_graph_edge_count(&g) == 1U);
    return 0;
}

int main(void) {
    if (kira_wait_graph_selftest() != 0) {
        fprintf(stderr, "FAIL: kira_wait_graph_selftest()\n");
        return 1;
    }
    if (test_null_and_bounds() != 0) {
        return 1;
    }
    if (test_self_and_multinode_cycles() != 0) {
        return 1;
    }
    if (test_adversarial_full_64_node_cycle() != 0) {
        return 1;
    }
    if (test_deterministic_victim_tiebreakers() != 0) {
        return 1;
    }
    if (test_pi_propagation_fanin_and_depth_guard() != 0) {
        return 1;
    }
    if (test_removal_reacquisition_and_handoff() != 0) {
        return 1;
    }
    if (test_adversarial_starvation_churn() != 0) {
        return 1;
    }

    printf("PASS: test_kira_wait_graph (all unit + adversarial tests passed)\n");
    return 0;
}
