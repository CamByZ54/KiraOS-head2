#include "kira_loop_breaker.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static void test_sizes_and_constants(void) {
    assert(KIRA_LB_MAX_TOOLS == 64U);
    assert(KIRA_LB_NONCE_RING == 64U);
    assert(KIRA_LB_CUSUM_TRIP == 4U);
    assert(sizeof(kira_loop_breaker_t) <= 1280U);
    assert(sizeof(kira_lb_located_hint_t) == 4U * sizeof(uint32_t));
}

static void test_init_and_invalid_args(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;

    assert(kira_lb_init(NULL, 10U) == -EINVAL);
    assert(kira_lb_init(&lb, 12U) == 0);
    assert(lb.budget_remaining == 12U);
    assert(lb.step_count == 0U);
    assert(lb.cusum_fail == 0U);
    assert(lb.cusum_repeat == 0U);
    assert(lb.nonce_head == 0U);
    assert(!lb.tripped);

    /* NULL lb */
    memset(&hint, 0xFF, sizeof(hint));
    assert(kira_lb_spend_step(NULL, 1U, 1ULL, 0xAAULL, 100ULL, &hint) == -EINVAL);
    assert(hint.tool_id == 1U);
    assert(hint.error_code == (uint32_t)EINVAL);
    assert(hint.repeat_count == 0U);
    assert(hint.remaining_budget == 0U);

    /* tool_id out of bounds */
    assert(kira_lb_spend_step(&lb, KIRA_LB_MAX_TOOLS, 1ULL, 0xAAULL, 100ULL, &hint) == -EINVAL);
    assert(hint.error_code == (uint32_t)EINVAL);
    assert(hint.remaining_budget == 12U);
    assert(lb.budget_remaining == 12U);
    assert(lb.step_count == 0U);

    /* zero step_nonce */
    assert(kira_lb_spend_step(&lb, 0U, 0ULL, 0xAAULL, 100ULL, &hint) == -EINVAL);
    assert(hint.error_code == (uint32_t)EINVAL);
    assert(lb.budget_remaining == 12U);

    /* NULL out_hint is permitted */
    assert(kira_lb_spend_step(&lb, 0U, 1ULL, 0ULL, 100ULL, NULL) == 0);
    assert(lb.budget_remaining == 11U);
    assert(lb.step_count == 1U);
    /* First step with (tool_id=0, args_hash=0) must NOT count as a repeat. */
    assert(lb.cusum_repeat == 0U);

    /* Invalid record_outcome arguments */
    assert(kira_lb_record_outcome(NULL, 0U, true, 100ULL, 10ULL) == -EINVAL);
    assert(kira_lb_record_outcome(&lb, KIRA_LB_MAX_TOOLS, true, 100ULL, 10ULL) == -EINVAL);
}

static void test_affine_nonce_single_spend_and_ring_wrap(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;

    assert(kira_lb_init(&lb, 200U) == 0);

    /* Spend 64 unique nonces (fill entire ring). */
    for (uint32_t i = 0U; i < KIRA_LB_NONCE_RING; i++) {
        uint64_t nonce = 1000ULL + i;
        assert(kira_lb_spend_step(&lb, i % KIRA_LB_MAX_TOOLS, nonce,
                                  0xCAFE0000ULL + i, 100ULL + i, &hint) == 0);
        assert(hint.error_code == 0U);
        assert(hint.remaining_budget == 200U - (i + 1U));
    }
    assert(lb.nonce_head == 0U);

    /* Every nonce currently in the ring must be rejected with -EACCES. */
    uint32_t budget_before = lb.budget_remaining;
    for (uint32_t i = 0U; i < KIRA_LB_NONCE_RING; i++) {
        uint64_t nonce = 1000ULL + i;
        assert(kira_lb_spend_step(&lb, 1U, nonce, 0x9999ULL + i, 500ULL, &hint) == -EACCES);
        assert(hint.error_code == (uint32_t)EACCES);
    }
    /* Rejections must not consume budget or increment step_count. */
    assert(lb.budget_remaining == budget_before);
    assert(lb.step_count == KIRA_LB_NONCE_RING);

    /* Advance one more slot: overwrites slot 0 (nonce 1000), keeps 1001..1063. */
    assert(kira_lb_spend_step(&lb, 5U, 2000ULL, 0x1234ULL, 600ULL, &hint) == 0);
    assert(lb.nonce_head == 1U);
    assert(kira_lb_spend_step(&lb, 5U, 2000ULL, 0x1235ULL, 601ULL, &hint) == -EACCES);
    assert(kira_lb_spend_step(&lb, 5U, 1001ULL, 0x1236ULL, 602ULL, &hint) == -EACCES);
}

static void test_budget_exhaustion(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;

    assert(kira_lb_init(&lb, 0U) == 0);
    assert(kira_lb_spend_step(&lb, 0U, 1ULL, 1ULL, 10ULL, &hint) == -EDQUOT);
    assert(hint.error_code == (uint32_t)EDQUOT);
    assert(hint.remaining_budget == 0U);
    assert(lb.step_count == 0U);

    assert(kira_lb_init(&lb, 2U) == 0);
    assert(kira_lb_spend_step(&lb, 1U, 10ULL, 0x1ULL, 10ULL, &hint) == 0);
    assert(hint.remaining_budget == 1U);
    assert(kira_lb_spend_step(&lb, 2U, 11ULL, 0x2ULL, 11ULL, &hint) == 0);
    assert(hint.remaining_budget == 0U);
    assert(kira_lb_spend_step(&lb, 3U, 12ULL, 0x3ULL, 12ULL, &hint) == -EDQUOT);
    assert(hint.error_code == (uint32_t)EDQUOT);
    assert(hint.remaining_budget == 0U);
}

static void test_cooldown_per_tool_and_overflow(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;

    assert(kira_lb_init(&lb, 10U) == 0);
    assert(kira_lb_record_outcome(&lb, 7U, true, 1000ULL, 250ULL) == 0);
    assert(lb.cooldown_until_ms[7U] == 1250ULL);
    assert(lb.cusum_fail == 1U);

    /* Tool 7 blocked before 1250ms */
    assert(kira_lb_spend_step(&lb, 7U, 1ULL, 0x1ULL, 1000ULL, &hint) == -EAGAIN);
    assert(hint.error_code == (uint32_t)EAGAIN);
    assert(hint.remaining_budget == 10U);
    assert(kira_lb_spend_step(&lb, 7U, 1ULL, 0x1ULL, 1249ULL, &hint) == -EAGAIN);

    /* Unrelated tool 8 is NOT affected by tool 7's cooldown */
    assert(kira_lb_spend_step(&lb, 8U, 2ULL, 0x2ULL, 1100ULL, &hint) == 0);
    assert(lb.budget_remaining == 9U);

    /* Nonce 1 was never spent because tool 7 was rejected with -EAGAIN */
    assert(kira_lb_spend_step(&lb, 7U, 1ULL, 0x1ULL, 1250ULL, &hint) == 0);
    assert(lb.budget_remaining == 8U);

    /* Overflow-clamped cooldown */
    assert(kira_lb_record_outcome(&lb, 9U, true, UINT64_MAX - 10ULL, 100ULL) == 0);
    assert(lb.cooldown_until_ms[9U] == UINT64_MAX);
    assert(kira_lb_spend_step(&lb, 9U, 3ULL, 0x3ULL, UINT64_MAX - 1ULL, &hint) == -EAGAIN);
}

static void test_repeat_cusum_decay_and_trip(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;

    assert(kira_lb_init(&lb, 32U) == 0);

    /* Initial call: cusum_repeat = 0 */
    assert(kira_lb_spend_step(&lb, 4U, 1ULL, 0xABCDULL, 100ULL, &hint) == 0);
    assert(lb.cusum_repeat == 0U);

    /* 3 consecutive repeats -> cusum_repeat = 3 (not tripped yet) */
    assert(kira_lb_spend_step(&lb, 4U, 2ULL, 0xABCDULL, 101ULL, &hint) == 0);
    assert(lb.cusum_repeat == 1U);
    assert(kira_lb_spend_step(&lb, 4U, 3ULL, 0xABCDULL, 102ULL, &hint) == 0);
    assert(lb.cusum_repeat == 2U);
    assert(kira_lb_spend_step(&lb, 4U, 4ULL, 0xABCDULL, 103ULL, &hint) == 0);
    assert(lb.cusum_repeat == 3U);
    assert(!lb.tripped);

    /* Different args_hash decays cusum_repeat by 1 (3 -> 2) */
    assert(kira_lb_spend_step(&lb, 4U, 5ULL, 0x1111ULL, 104ULL, &hint) == 0);
    assert(lb.cusum_repeat == 2U);

    /* Different tool_id decays cusum_repeat by 1 (2 -> 1) */
    assert(kira_lb_spend_step(&lb, 5U, 6ULL, 0x1111ULL, 105ULL, &hint) == 0);
    assert(lb.cusum_repeat == 1U);

    /* Now 3 repeats of (5, 0x1111) take cusum_repeat: 1 -> 2 -> 3 -> 4 (TRIP!) */
    assert(kira_lb_spend_step(&lb, 5U, 7ULL, 0x1111ULL, 106ULL, &hint) == 0);
    assert(lb.cusum_repeat == 2U);
    assert(kira_lb_spend_step(&lb, 5U, 8ULL, 0x1111ULL, 107ULL, &hint) == 0);
    assert(lb.cusum_repeat == 3U);
    assert(kira_lb_spend_step(&lb, 5U, 9ULL, 0x1111ULL, 108ULL, &hint) == -EACCES);
    assert(lb.cusum_repeat == KIRA_LB_CUSUM_TRIP);
    assert(lb.tripped);
    assert(hint.tool_id == 5U);
    assert(hint.error_code == (uint32_t)EACCES);
    assert(hint.repeat_count == KIRA_LB_CUSUM_TRIP);

    /* Any further spend on any tool is rejected with -EACCES */
    assert(kira_lb_spend_step(&lb, 0U, 10ULL, 0x9999ULL, 9999ULL, &hint) == -EACCES);
    assert(hint.error_code == (uint32_t)EACCES);
}

static void test_failure_cusum_decay_and_trip(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;

    assert(kira_lb_init(&lb, 20U) == 0);

    /* 3 failures -> cusum_fail = 3, not tripped */
    assert(kira_lb_record_outcome(&lb, 1U, true, 100ULL, 10ULL) == 0);
    assert(kira_lb_record_outcome(&lb, 2U, true, 200ULL, 10ULL) == 0);
    assert(kira_lb_record_outcome(&lb, 3U, true, 300ULL, 10ULL) == 0);
    assert(lb.cusum_fail == 3U);
    assert(!lb.tripped);

    /* 1 success decays cusum_fail (3 -> 2) */
    assert(kira_lb_record_outcome(&lb, 3U, false, 400ULL, 0ULL) == 0);
    assert(lb.cusum_fail == 2U);
    assert(!lb.tripped);

    /* 2 more failures -> cusum_fail = 4 -> TRIP */
    assert(kira_lb_record_outcome(&lb, 3U, true, 500ULL, 10ULL) == 0);
    assert(lb.cusum_fail == 3U);
    assert(!lb.tripped);
    assert(kira_lb_record_outcome(&lb, 3U, true, 600ULL, 10ULL) == 0);
    assert(lb.cusum_fail == KIRA_LB_CUSUM_TRIP);
    assert(lb.tripped);

    /* Subsequent spend rejected with -EACCES */
    assert(kira_lb_spend_step(&lb, 0U, 99ULL, 0x1ULL, 9999ULL, &hint) == -EACCES);
    assert(hint.error_code == (uint32_t)EACCES);

    /* Success on zero cusum_fail clamps at 0 */
    assert(kira_lb_init(&lb, 5U) == 0);
    assert(kira_lb_record_outcome(&lb, 0U, false, 10ULL, 0ULL) == 0);
    assert(lb.cusum_fail == 0U);
}

int main(void) {
    test_sizes_and_constants();
    test_init_and_invalid_args();
    test_affine_nonce_single_spend_and_ring_wrap();
    test_budget_exhaustion();
    test_cooldown_per_tool_and_overflow();
    test_repeat_cusum_decay_and_trip();
    test_failure_cusum_decay_and_trip();
    assert(kira_lb_selftest() == 0);

    printf("test_loop_breaker: ALL PASS (sizeof(kira_loop_breaker_t)=%zu bytes)\n",
           sizeof(kira_loop_breaker_t));
    return 0;
}
