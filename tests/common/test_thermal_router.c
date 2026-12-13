#include "kira_thermal_router.h"

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static void test_struct_layout(void) {
    assert(sizeof(kira_thermal_shm_t) == 64U);
    assert(offsetof(kira_thermal_shm_t, seq) == 0U);
    assert(offsetof(kira_thermal_shm_t, temp_mc) == 4U);
    assert(offsetof(kira_thermal_shm_t, on_ac) == 8U);
    assert(offsetof(kira_thermal_shm_t, battery_pct) == 9U);
    assert(offsetof(kira_thermal_shm_t, psi_tier) == 10U);
    assert(offsetof(kira_thermal_shm_t, sustain_state) == 11U);
    assert(offsetof(kira_thermal_shm_t, reserved) == 12U);
    printf("[PASS] test_struct_layout (64B exact layout with sustain_state @11)\n");
}

static void test_seqlock_read_write(void) {
    kira_thermal_shm_t shm;
    kira_thermal_shm_t out;
    memset(&shm, 0, sizeof(shm));
    memset(&out, 0xAA, sizeof(out));

    /* Initial zeroed state has even seq=0 and is readable */
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.seq == 0U);
    assert(out.temp_mc == 0U);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_NOMINAL);

    /* First write transitions seq 0 -> 1 -> 2 */
    kira_thermal_shm_write(&shm, 58200U, 1U, 95U, 0U);
    assert(shm.seq == 2U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.seq == 2U);
    assert(out.temp_mc == 58200U);
    assert(out.on_ac == 1U);
    assert(out.battery_pct == 95U);
    assert(out.psi_tier == 0U);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_NOMINAL);
    for (size_t i = 0U; i < 13U; ++i) {
        assert(out.reserved[i] == 0U);
    }

    /* Second write transitions seq 2 -> 3 -> 4 */
    kira_thermal_shm_write(&shm, 76500U, 0U, 20U, 2U);
    assert(shm.seq == 4U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.seq == 4U);
    assert(out.temp_mc == 76500U);
    assert(out.on_ac == 0U);
    assert(out.battery_pct == 20U);
    assert(out.psi_tier == 2U);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_FAIR);

    /* Wraparound across UINT32_MAX preserves even/odd parity */
    shm.seq = 0xFFFFFFFEU;
    kira_thermal_shm_write(&shm, 61000U, 1U, 80U, 0U);
    assert(shm.seq == 0U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.seq == 0U);
    assert(out.temp_mc == 61000U);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_NOMINAL);

    printf("[PASS] test_seqlock_read_write\n");
}

static void test_torn_and_null_rejection(void) {
    kira_thermal_shm_t shm;
    kira_thermal_shm_t out;
    memset(&shm, 0, sizeof(shm));
    kira_thermal_shm_write(&shm, 62000U, 1U, 90U, 0U);

    /* Establish sentinel in out; failed reads must not clobber out */
    memset(&out, 0x5A, sizeof(out));

    /* Odd sequence numbers indicate in-progress / torn writes */
    shm.seq = 1U;
    assert(kira_thermal_shm_read(&shm, &out) != 0);
    assert(out.temp_mc == 0x5A5A5A5AU);

    shm.seq = 3U;
    assert(kira_thermal_shm_read(&shm, &out) != 0);
    assert(out.temp_mc == 0x5A5A5A5AU);

    shm.seq = 0xFFFFFFFFU;
    assert(kira_thermal_shm_read(&shm, &out) != 0);
    assert(out.temp_mc == 0x5A5A5A5AU);

    /* Subsequent write recovers cleanly from odd seq to next even seq */
    kira_thermal_shm_write(&shm, 63000U, 1U, 88U, 0U);
    assert((shm.seq & 1U) == 0U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.temp_mc == 63000U);

    /* NULL argument guards */
    kira_thermal_shm_write(NULL, 50000U, 1U, 100U, 0U);
    kira_thermal_shm_update_sustain(NULL, 80000U);
    assert(kira_thermal_shm_read(NULL, &out) != 0);
    assert(kira_thermal_shm_read(&shm, NULL) != 0);
    assert(kira_thermal_shm_read(NULL, NULL) != 0);

    printf("[PASS] test_torn_and_null_rejection\n");
}

static void test_routing_tiers(void) {
    kira_thermal_shm_t st;
    uint32_t max_ctx = 0U;
    memset(&st, 0, sizeof(st));

    /* 1. FULL tier: AC && temp_mc < 70000 && psi_tier == 0 -> 8192 */
    kira_thermal_shm_write(&st, 45000U, 1U, 100U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_FULL);
    assert(max_ctx == 8192U);

    /* Boundary: AC, 69999 mC, low battery still FULL because on AC, psi=0 */
    kira_thermal_shm_write(&st, 69999U, 1U, 10U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_FULL);
    assert(max_ctx == 8192U);

    /* 2. BALANCED tier: AC, temp_mc == 70000 (not < 70000, not >= 75000) -> 4096 */
    kira_thermal_shm_write(&st, 70000U, 1U, 100U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_BALANCED);
    assert(max_ctx == 4096U);

    /* Boundary: AC, 74999 mC, psi=0 -> BALANCED */
    kira_thermal_shm_write(&st, 74999U, 1U, 100U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_BALANCED);
    assert(max_ctx == 4096U);

    /* AC, cool, psi_tier == 1 -> BALANCED */
    kira_thermal_shm_write(&st, 55000U, 1U, 100U, 1U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_BALANCED);
    assert(max_ctx == 4096U);

    /* On battery, battery_pct == 26 (> 25), cool, psi=0 -> BALANCED */
    kira_thermal_shm_write(&st, 55000U, 0U, 26U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_BALANCED);
    assert(max_ctx == 4096U);

    /* On battery, battery_pct == 80, cool, psi=1 -> BALANCED */
    kira_thermal_shm_write(&st, 60000U, 0U, 80U, 1U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_BALANCED);
    assert(max_ctx == 4096U);

    /* 3. EFFICIENT tier: temp_mc >= 75000 -> 2048 */
    kira_thermal_shm_write(&st, 75000U, 1U, 100U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);

    kira_thermal_shm_write(&st, 88000U, 1U, 100U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);

    /* EFFICIENT tier: !on_ac && battery_pct <= 25 -> 2048 */
    kira_thermal_shm_write(&st, 45000U, 0U, 25U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);

    kira_thermal_shm_write(&st, 45000U, 0U, 0U, 0U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);

    /* EFFICIENT tier: psi_tier >= 2 -> 2048 */
    kira_thermal_shm_write(&st, 45000U, 1U, 100U, 2U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);

    kira_thermal_shm_write(&st, 45000U, 1U, 100U, 5U);
    assert(kira_thermal_route_turn(&st, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);

    /* NULL out_max_ctx is permitted; NULL st fails safe to EFFICIENT */
    kira_thermal_shm_write(&st, 50000U, 1U, 100U, 0U);
    assert(kira_thermal_route_turn(&st, NULL) == KIRA_THERM_TIER_FULL);
    assert(kira_thermal_route_turn(NULL, &max_ctx) == KIRA_THERM_TIER_EFFICIENT);
    assert(max_ctx == 2048U);
    assert(kira_thermal_route_turn(NULL, NULL) == KIRA_THERM_TIER_EFFICIENT);

    printf("[PASS] test_routing_tiers (FULL/BALANCED/EFFICIENT + boundaries)\n");
}

static void test_sustain_states_and_blur_shed(void) {
    /* 1. Enum values */
    assert(KIRA_THERMAL_NOMINAL == 0);
    assert(KIRA_THERMAL_FAIR == 1);
    assert(KIRA_THERMAL_SERIOUS == 2);
    assert(KIRA_THERMAL_CRITICAL == 3);

    /* 2. All 4 temperature threshold bands and exact boundaries */
    assert(kira_thermal_eval_sustain_state(0U) == (uint8_t)KIRA_THERMAL_NOMINAL);
    assert(kira_thermal_eval_sustain_state(45000U) == (uint8_t)KIRA_THERMAL_NOMINAL);
    assert(kira_thermal_eval_sustain_state(64999U) == (uint8_t)KIRA_THERMAL_NOMINAL);

    assert(kira_thermal_eval_sustain_state(65000U) == (uint8_t)KIRA_THERMAL_FAIR);
    assert(kira_thermal_eval_sustain_state(72000U) == (uint8_t)KIRA_THERMAL_FAIR);
    assert(kira_thermal_eval_sustain_state(77999U) == (uint8_t)KIRA_THERMAL_FAIR);

    assert(kira_thermal_eval_sustain_state(78000U) == (uint8_t)KIRA_THERMAL_SERIOUS);
    assert(kira_thermal_eval_sustain_state(83000U) == (uint8_t)KIRA_THERMAL_SERIOUS);
    assert(kira_thermal_eval_sustain_state(87999U) == (uint8_t)KIRA_THERMAL_SERIOUS);

    assert(kira_thermal_eval_sustain_state(88000U) == (uint8_t)KIRA_THERMAL_CRITICAL);
    assert(kira_thermal_eval_sustain_state(105000U) == (uint8_t)KIRA_THERMAL_CRITICAL);

    /* 3. Blur-shedding predicate */
    assert(kira_thermal_should_shed_blur((uint8_t)KIRA_THERMAL_NOMINAL) == false);
    assert(kira_thermal_should_shed_blur((uint8_t)KIRA_THERMAL_FAIR) == false);
    assert(kira_thermal_should_shed_blur((uint8_t)KIRA_THERMAL_SERIOUS) == true);
    assert(kira_thermal_should_shed_blur((uint8_t)KIRA_THERMAL_CRITICAL) == true);

    /* 4. Seqlock-protected sustain update preserves unrelated fields & increments seq */
    kira_thermal_shm_t shm;
    kira_thermal_shm_t out;
    memset(&shm, 0, sizeof(shm));
    kira_thermal_shm_write(&shm, 55000U, 1U, 82U, 1U);
    assert(shm.seq == 2U);

    kira_thermal_shm_update_sustain(&shm, 78000U);
    assert(shm.seq == 4U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.seq == 4U);
    assert(out.temp_mc == 78000U);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_SERIOUS);
    assert(out.on_ac == 1U);
    assert(out.battery_pct == 82U);
    assert(out.psi_tier == 1U);
    assert(kira_thermal_should_shed_blur(out.sustain_state) == true);

    kira_thermal_shm_update_sustain(&shm, 91000U);
    assert(shm.seq == 6U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_CRITICAL);
    assert(kira_thermal_should_shed_blur(out.sustain_state) == true);

    kira_thermal_shm_update_sustain(&shm, 60000U);
    assert(shm.seq == 8U);
    assert(kira_thermal_shm_read(&shm, &out) == 0);
    assert(out.sustain_state == (uint8_t)KIRA_THERMAL_NOMINAL);
    assert(kira_thermal_should_shed_blur(out.sustain_state) == false);

    printf("[PASS] test_sustain_states_and_blur_shed (4 thresholds + blur-shed + seqlock update)\n");
}

int main(void) {
    test_struct_layout();
    test_seqlock_read_write();
    test_torn_and_null_rejection();
    test_routing_tiers();
    test_sustain_states_and_blur_shed();
    printf("ALL THERMAL ROUTER TESTS PASSED\n");
    return 0;
}
