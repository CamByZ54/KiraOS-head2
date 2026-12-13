#include "kira_thermal_router.h"

#include <stdatomic.h>
#include <stddef.h>

uint8_t kira_thermal_eval_sustain_state(uint32_t temp_mc) {
    if (temp_mc < KIRA_THERM_SUSTAIN_FAIR_MIN_MC) {
        return (uint8_t)KIRA_THERMAL_NOMINAL;
    }
    if (temp_mc < KIRA_THERM_SUSTAIN_SERIOUS_MIN_MC) {
        return (uint8_t)KIRA_THERMAL_FAIR;
    }
    if (temp_mc < KIRA_THERM_SUSTAIN_CRITICAL_MIN_MC) {
        return (uint8_t)KIRA_THERMAL_SERIOUS;
    }
    return (uint8_t)KIRA_THERMAL_CRITICAL;
}

bool kira_thermal_should_shed_blur(uint8_t sustain_state) {
    return sustain_state >= (uint8_t)KIRA_THERMAL_SERIOUS;
}

void kira_thermal_shm_update_sustain(kira_thermal_shm_t *shm, uint32_t temp_mc) {
    if (shm == NULL) {
        return;
    }

    uint32_t cur = __atomic_load_n(&shm->seq, __ATOMIC_RELAXED);
    uint32_t odd = ((cur & 1U) != 0U) ? (cur + 2U) : (cur + 1U);

    /* Begin seqlock critical section: publish odd sequence number */
    __atomic_store_n(&shm->seq, odd, __ATOMIC_RELAXED);
    atomic_thread_fence(memory_order_release);

    __atomic_store_n(&shm->temp_mc, temp_mc, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->sustain_state,
                     kira_thermal_eval_sustain_state(temp_mc),
                     __ATOMIC_RELAXED);

    /* End seqlock critical section: publish even sequence number */
    atomic_thread_fence(memory_order_release);
    __atomic_store_n(&shm->seq, odd + 1U, __ATOMIC_RELEASE);
}

void kira_thermal_shm_write(kira_thermal_shm_t *shm,
                            uint32_t temp_mc,
                            uint8_t on_ac,
                            uint8_t battery_pct,
                            uint8_t psi_tier) {
    if (shm == NULL) {
        return;
    }

    uint32_t cur = __atomic_load_n(&shm->seq, __ATOMIC_RELAXED);
    uint32_t odd = ((cur & 1U) != 0U) ? (cur + 2U) : (cur + 1U);

    /* Begin seqlock critical section: publish odd sequence number */
    __atomic_store_n(&shm->seq, odd, __ATOMIC_RELAXED);
    atomic_thread_fence(memory_order_release);

    __atomic_store_n(&shm->temp_mc, temp_mc, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->on_ac, on_ac, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->battery_pct, battery_pct, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->psi_tier, psi_tier, __ATOMIC_RELAXED);
    __atomic_store_n(&shm->sustain_state,
                     kira_thermal_eval_sustain_state(temp_mc),
                     __ATOMIC_RELAXED);
    for (size_t i = 0U; i < 13U; ++i) {
        __atomic_store_n(&shm->reserved[i], 0U, __ATOMIC_RELAXED);
    }

    /* End seqlock critical section: publish even sequence number */
    atomic_thread_fence(memory_order_release);
    __atomic_store_n(&shm->seq, odd + 1U, __ATOMIC_RELEASE);
}

int kira_thermal_shm_read(const kira_thermal_shm_t *shm,
                          kira_thermal_shm_t *out) {
    if (shm == NULL || out == NULL) {
        return -1;
    }

    uint32_t s1 = __atomic_load_n(&shm->seq, __ATOMIC_ACQUIRE);
    if ((s1 & 1U) != 0U) {
        return -1;
    }

    kira_thermal_shm_t snap;
    snap.seq = s1;
    snap.temp_mc = __atomic_load_n(&shm->temp_mc, __ATOMIC_RELAXED);
    snap.on_ac = __atomic_load_n(&shm->on_ac, __ATOMIC_RELAXED);
    snap.battery_pct = __atomic_load_n(&shm->battery_pct, __ATOMIC_RELAXED);
    snap.psi_tier = __atomic_load_n(&shm->psi_tier, __ATOMIC_RELAXED);
    snap.sustain_state = __atomic_load_n(&shm->sustain_state, __ATOMIC_RELAXED);
    for (size_t i = 0U; i < 13U; ++i) {
        snap.reserved[i] = __atomic_load_n(&shm->reserved[i], __ATOMIC_RELAXED);
    }

    atomic_thread_fence(memory_order_acquire);
    uint32_t s2 = __atomic_load_n(&shm->seq, __ATOMIC_ACQUIRE);
    if (s1 != s2) {
        return -1;
    }

    *out = snap;
    return 0;
}

kira_thermal_tier_t kira_thermal_route_turn(const kira_thermal_shm_t *st,
                                            uint32_t *out_max_ctx) {
    kira_thermal_tier_t tier;
    uint32_t max_ctx;

    if (st == NULL) {
        tier = KIRA_THERM_TIER_EFFICIENT;
        max_ctx = KIRA_THERM_CTX_EFFICIENT;
    } else if (st->temp_mc >= KIRA_THERM_TEMP_EFF_MIN_MC ||
               (!st->on_ac && st->battery_pct <= KIRA_THERM_BATT_EFF_MAX_PCT) ||
               st->psi_tier >= 2U) {
        tier = KIRA_THERM_TIER_EFFICIENT;
        max_ctx = KIRA_THERM_CTX_EFFICIENT;
    } else if (st->on_ac &&
               st->temp_mc < KIRA_THERM_TEMP_FULL_MAX_MC &&
               st->psi_tier == 0U) {
        tier = KIRA_THERM_TIER_FULL;
        max_ctx = KIRA_THERM_CTX_FULL;
    } else {
        tier = KIRA_THERM_TIER_BALANCED;
        max_ctx = KIRA_THERM_CTX_BALANCED;
    }

    if (out_max_ctx != NULL) {
        *out_max_ctx = max_ctx;
    }
    return tier;
}

void kira_ai_quota_init(kira_ai_quota_t *q,
                        uint32_t max_tokens,
                        uint32_t max_temp_mc,
                        uint32_t max_psi_pct) {
    if (q == NULL) {
        return;
    }

    q->max_tokens_per_session =
        (max_tokens != 0U) ? max_tokens : KIRA_AI_QUOTA_DEFAULT_MAX_TOKENS;
    q->tokens_used = 0U;
    q->max_temp_mc =
        (max_temp_mc != 0U) ? max_temp_mc : KIRA_AI_QUOTA_DEFAULT_MAX_TEMP_MC;
    q->current_temp_mc = 0U;
    q->max_psi_some_pct =
        (max_psi_pct != 0U) ? max_psi_pct : KIRA_AI_QUOTA_DEFAULT_MAX_PSI_PCT;
    q->current_psi_some_pct = 0U;
    q->battery_saver = false;
}

kira_ai_quota_rc_t kira_ai_quota_admit(kira_ai_quota_t *q,
                                       uint32_t requested_tokens,
                                       uint32_t *granted_tokens_out) {
    if (granted_tokens_out != NULL) {
        *granted_tokens_out = 0U;
    }

    if (q == NULL || granted_tokens_out == NULL || requested_tokens == 0U) {
        return KIRA_QUOTA_INVALID;
    }

    if (q->current_temp_mc >= q->max_temp_mc) {
        return KIRA_QUOTA_THROTTLED_THERMAL;
    }

    if (q->current_psi_some_pct >= q->max_psi_some_pct) {
        return KIRA_QUOTA_THROTTLED_PSI;
    }

    uint32_t cap = q->max_tokens_per_session;
    if (q->battery_saver) {
        cap = q->max_tokens_per_session / 2U;
        if (cap < 1U) {
            cap = 1U;
        }
    }

    if (q->tokens_used >= cap || requested_tokens > (cap - q->tokens_used)) {
        return KIRA_QUOTA_EXCEEDED_TOKENS;
    }

    q->tokens_used += requested_tokens;
    *granted_tokens_out = requested_tokens;
    return KIRA_QUOTA_OK;
}

int kira_tr_w31_selftest(void) {
    kira_ai_quota_t q;
    uint32_t granted = 99U;

    /* Invalid inputs */
    if (kira_ai_quota_admit(NULL, 100U, &granted) != KIRA_QUOTA_INVALID ||
        granted != 0U) {
        return -1;
    }

    kira_ai_quota_init(&q, 0U, 0U, 0U);
    if (q.max_tokens_per_session != 4096U || q.max_temp_mc != 85000U ||
        q.max_psi_some_pct != 60U || q.tokens_used != 0U || q.battery_saver) {
        return -2;
    }

    if (kira_ai_quota_admit(&q, 0U, &granted) != KIRA_QUOTA_INVALID ||
        granted != 0U) {
        return -3;
    }

    if (kira_ai_quota_admit(&q, 100U, NULL) != KIRA_QUOTA_INVALID) {
        return -4;
    }

    /* Normal admission */
    q.current_temp_mc = 62000U;
    q.current_psi_some_pct = 15U;
    if (kira_ai_quota_admit(&q, 1024U, &granted) != KIRA_QUOTA_OK ||
        granted != 1024U || q.tokens_used != 1024U) {
        return -5;
    }

    /* Battery-saver 50% cap (4096 / 2 = 2048; 1024 already used, 1024 left) */
    q.battery_saver = true;
    if (kira_ai_quota_admit(&q, 1025U, &granted) != KIRA_QUOTA_EXCEEDED_TOKENS ||
        granted != 0U || q.tokens_used != 1024U) {
        return -6;
    }
    if (kira_ai_quota_admit(&q, 1024U, &granted) != KIRA_QUOTA_OK ||
        granted != 1024U || q.tokens_used != 2048U) {
        return -7;
    }

    /* Token exhaustion on full cap (2048 remaining out of 4096) */
    q.battery_saver = false;
    if (kira_ai_quota_admit(&q, 2048U, &granted) != KIRA_QUOTA_OK ||
        granted != 2048U || q.tokens_used != 4096U) {
        return -8;
    }
    if (kira_ai_quota_admit(&q, 1U, &granted) != KIRA_QUOTA_EXCEEDED_TOKENS ||
        granted != 0U || q.tokens_used != 4096U) {
        return -9;
    }

    /* Thermal throttle: 86000 mC >= 85000 mC */
    kira_ai_quota_init(&q, 0U, 0U, 0U);
    q.current_temp_mc = 86000U;
    q.current_psi_some_pct = 10U;
    if (kira_ai_quota_admit(&q, 128U, &granted) != KIRA_QUOTA_THROTTLED_THERMAL ||
        granted != 0U || q.tokens_used != 0U) {
        return -10;
    }

    /* PSI throttle: 70% >= 60% */
    q.current_temp_mc = 60000U;
    q.current_psi_some_pct = 70U;
    if (kira_ai_quota_admit(&q, 128U, &granted) != KIRA_QUOTA_THROTTLED_PSI ||
        granted != 0U || q.tokens_used != 0U) {
        return -11;
    }

    return 0;
}
