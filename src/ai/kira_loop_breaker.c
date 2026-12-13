#include "kira_loop_breaker.h"

#include <errno.h>
#include <string.h>

static void kira_lb_fill_hint(kira_lb_located_hint_t *out_hint,
                              uint32_t tool_id,
                              uint32_t error_code,
                              uint32_t repeat_count,
                              uint32_t remaining_budget) {
    if (out_hint != NULL) {
        out_hint->tool_id = tool_id;
        out_hint->error_code = error_code;
        out_hint->repeat_count = repeat_count;
        out_hint->remaining_budget = remaining_budget;
    }
}

static bool kira_lb_nonce_is_spent(const kira_loop_breaker_t *lb,
                                   uint64_t step_nonce) {
    for (uint32_t i = 0U; i < KIRA_LB_NONCE_RING; i++) {
        if (lb->spent_nonces[i] == step_nonce) {
            return true;
        }
    }
    return false;
}

int kira_lb_init(kira_loop_breaker_t *lb, uint32_t initial_budget) {
    if (lb == NULL) {
        return -EINVAL;
    }
    memset(lb, 0, sizeof(*lb));
    lb->budget_remaining = initial_budget;
    lb->last_tool_id = KIRA_LB_MAX_TOOLS;
    return 0;
}

int kira_lb_spend_step(kira_loop_breaker_t *lb,
                       uint32_t tool_id,
                       uint64_t step_nonce,
                       uint64_t args_hash,
                       uint64_t now_ms,
                       kira_lb_located_hint_t *out_hint) {
    if (lb == NULL) {
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EINVAL, 0U, 0U);
        return -EINVAL;
    }

    if (tool_id >= KIRA_LB_MAX_TOOLS || step_nonce == 0ULL) {
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EINVAL,
                          lb->cusum_repeat, lb->budget_remaining);
        return -EINVAL;
    }

    if (lb->tripped) {
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EACCES,
                          lb->cusum_repeat, lb->budget_remaining);
        return -EACCES;
    }

    if (kira_lb_nonce_is_spent(lb, step_nonce)) {
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EACCES,
                          lb->cusum_repeat, lb->budget_remaining);
        return -EACCES;
    }

    if (now_ms < lb->cooldown_until_ms[tool_id]) {
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EAGAIN,
                          lb->cusum_repeat, lb->budget_remaining);
        return -EAGAIN;
    }

    if (lb->budget_remaining == 0U) {
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EDQUOT,
                          lb->cusum_repeat, 0U);
        return -EDQUOT;
    }

    /* Record affine single-spend nonce in ring buffer. */
    lb->spent_nonces[lb->nonce_head] = step_nonce;
    lb->nonce_head = (lb->nonce_head + 1U) % KIRA_LB_NONCE_RING;

    /* Consume one step from budget. */
    lb->budget_remaining--;

    /* Update repeat-only CUSUM for identical (tool_id, args_hash) pairs. */
    if (lb->step_count > 0U &&
        lb->last_tool_id == tool_id &&
        lb->last_args_hash == args_hash) {
        if (lb->cusum_repeat < UINT32_MAX) {
            lb->cusum_repeat++;
        }
    } else if (lb->cusum_repeat > 0U) {
        lb->cusum_repeat--;
    }

    lb->last_tool_id = tool_id;
    lb->last_args_hash = args_hash;
    if (lb->step_count < UINT32_MAX) {
        lb->step_count++;
    }

    if (lb->cusum_repeat >= KIRA_LB_CUSUM_TRIP) {
        lb->tripped = true;
        kira_lb_fill_hint(out_hint, tool_id, (uint32_t)EACCES,
                          lb->cusum_repeat, lb->budget_remaining);
        return -EACCES;
    }

    kira_lb_fill_hint(out_hint, tool_id, 0U,
                      lb->cusum_repeat, lb->budget_remaining);
    return 0;
}

int kira_lb_record_outcome(kira_loop_breaker_t *lb,
                           uint32_t tool_id,
                           bool failed,
                           uint64_t now_ms,
                           uint64_t cooldown_ms) {
    if (lb == NULL || tool_id >= KIRA_LB_MAX_TOOLS) {
        return -EINVAL;
    }

    if (failed) {
        if (lb->cusum_fail < UINT32_MAX) {
            lb->cusum_fail++;
        }
        if (cooldown_ms > UINT64_MAX - now_ms) {
            lb->cooldown_until_ms[tool_id] = UINT64_MAX;
        } else {
            lb->cooldown_until_ms[tool_id] = now_ms + cooldown_ms;
        }
        if (lb->cusum_fail >= KIRA_LB_CUSUM_TRIP) {
            lb->tripped = true;
        }
    } else if (lb->cusum_fail > 0U) {
        lb->cusum_fail--;
    }

    return 0;
}

int kira_lb_selftest(void) {
    kira_loop_breaker_t lb;
    kira_lb_located_hint_t hint;
    int rc;

    if (sizeof(kira_loop_breaker_t) > 1280U) {
        return -EOVERFLOW;
    }

    /* 1. Init and invalid input checks. */
    if (kira_lb_init(NULL, 10U) != -EINVAL) {
        return -EFAULT;
    }
    if (kira_lb_init(&lb, 16U) != 0) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, KIRA_LB_MAX_TOOLS, 1ULL, 0x11ULL, 100ULL, &hint) != -EINVAL) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, 0U, 0ULL, 0x11ULL, 100ULL, &hint) != -EINVAL) {
        return -EFAULT;
    }

    /* 2. Normal spend + affine nonce replay rejection. */
    rc = kira_lb_spend_step(&lb, 0U, 0xA1ULL, 0ULL, 100ULL, &hint);
    if (rc != 0 || hint.error_code != 0U || hint.repeat_count != 0U ||
        hint.remaining_budget != 15U) {
        return -EFAULT;
    }
    rc = kira_lb_spend_step(&lb, 0U, 0xA1ULL, 0x22ULL, 101ULL, &hint);
    if (rc != -EACCES || hint.error_code != (uint32_t)EACCES) {
        return -EFAULT;
    }

    /* 3. Cooldown enforcement and expiry. */
    if (kira_lb_record_outcome(&lb, 2U, true, 200ULL, 500ULL) != 0) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, 2U, 0xA2ULL, 0x33ULL, 699ULL, &hint) != -EAGAIN) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, 2U, 0xA2ULL, 0x33ULL, 700ULL, &hint) != 0) {
        return -EFAULT;
    }

    /* 4. Budget exhaustion. */
    if (kira_lb_init(&lb, 1U) != 0) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, 1U, 10ULL, 0x1ULL, 100ULL, &hint) != 0) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, 1U, 11ULL, 0x2ULL, 101ULL, &hint) != -EDQUOT) {
        return -EFAULT;
    }

    /* 5. Repeat CUSUM trip. */
    if (kira_lb_init(&lb, 16U) != 0) {
        return -EFAULT;
    }
    for (uint64_t i = 0ULL; i < KIRA_LB_CUSUM_TRIP; i++) {
        if (kira_lb_spend_step(&lb, 3U, 100ULL + i, 0xBEEFULL, 1000ULL + i, &hint) != 0) {
            return -EFAULT;
        }
    }
    rc = kira_lb_spend_step(&lb, 3U, 100ULL + KIRA_LB_CUSUM_TRIP, 0xBEEFULL, 2000ULL, &hint);
    if (rc != -EACCES || !lb.tripped || lb.cusum_repeat != KIRA_LB_CUSUM_TRIP) {
        return -EFAULT;
    }

    /* 6. Failure CUSUM trip. */
    if (kira_lb_init(&lb, 16U) != 0) {
        return -EFAULT;
    }
    for (uint32_t i = 0U; i < KIRA_LB_CUSUM_TRIP; i++) {
        if (kira_lb_record_outcome(&lb, 4U, true, 1000ULL + i, 10ULL) != 0) {
            return -EFAULT;
        }
    }
    if (!lb.tripped || lb.cusum_fail != KIRA_LB_CUSUM_TRIP) {
        return -EFAULT;
    }
    if (kira_lb_spend_step(&lb, 5U, 500ULL, 0x55ULL, 5000ULL, &hint) != -EACCES) {
        return -EFAULT;
    }

    return 0;
}
