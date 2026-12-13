#ifndef KIRA_LOOP_BREAKER_H
#define KIRA_LOOP_BREAKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v0.1.0-alpha (RFC-W29-T4 / I12): KiraLoopBreaker
 *
 * Pure C11, zero-heap, <= 1.2 KiB L1d BSS affine step-budget loop breaker
 * with single-spend nonce ring, per-tool cooldowns, and failure/repeat-only
 * CUSUM tripping (no latency CUSUM, numeric-only located hints).
 */

#define KIRA_LB_MAX_TOOLS  64U
#define KIRA_LB_NONCE_RING 64U
#define KIRA_LB_CUSUM_TRIP 4U

/* Numeric-only diagnostic hint (zero untrusted prose). */
typedef struct {
    uint32_t tool_id;
    uint32_t error_code;
    uint32_t repeat_count;
    uint32_t remaining_budget;
} kira_lb_located_hint_t;

typedef struct {
    uint32_t budget_remaining;
    uint32_t step_count;
    uint32_t cusum_fail;
    uint32_t cusum_repeat;
    uint32_t last_tool_id;
    uint64_t last_args_hash;
    uint64_t spent_nonces[KIRA_LB_NONCE_RING];
    uint32_t nonce_head;
    uint64_t cooldown_until_ms[KIRA_LB_MAX_TOOLS];
    bool     tripped;
} kira_loop_breaker_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_loop_breaker_t) <= 1280U,
               "kira_loop_breaker_t exceeds 1280-byte L1d BSS budget");
#endif

/* Initialize loop breaker state with an affine initial step budget. */
int kira_lb_init(kira_loop_breaker_t *lb, uint32_t initial_budget);

/*
 * Attempt to spend one affine step for (tool_id, step_nonce, args_hash).
 *
 * Returns:
 *   0       on success
 *  -EINVAL  if lb == NULL, tool_id >= KIRA_LB_MAX_TOOLS, or step_nonce == 0
 *  -EACCES  if already tripped, step_nonce already spent, or repeat CUSUM trips
 *  -EAGAIN  if tool_id is currently in cooldown (now_ms < cooldown_until_ms)
 *  -EDQUOT  if budget_remaining == 0
 */
int kira_lb_spend_step(kira_loop_breaker_t *lb,
                       uint32_t tool_id,
                       uint64_t step_nonce,
                       uint64_t args_hash,
                       uint64_t now_ms,
                       kira_lb_located_hint_t *out_hint);

/*
 * Record tool execution outcome (failure/repeat-only CUSUM; no latency CUSUM).
 * On failure, updates cusum_fail, sets cooldown_until_ms[tool_id] = now_ms + cooldown_ms
 * (clamped on uint64_t overflow), and trips if cusum_fail >= KIRA_LB_CUSUM_TRIP.
 * On success, decays cusum_fail by 1 (clamped at 0).
 */
int kira_lb_record_outcome(kira_loop_breaker_t *lb,
                           uint32_t tool_id,
                           bool failed,
                           uint64_t now_ms,
                           uint64_t cooldown_ms);

/* Self-test returning 0 on pass, negative errno on failure. */
int kira_lb_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LOOP_BREAKER_H */
