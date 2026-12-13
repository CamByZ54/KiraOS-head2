/*
 * KiraOS v0.1.0-alpha — Quarantine KV Slot & Taint Mask (RFC-W23-T4 D7)
 *
 * Clean-room C11 dual KV slot isolation (privileged vs. quarantined),
 * tools=NULL enforcement for untrusted contexts, 64-entry argument taint
 * bitmask, and compiler-barrier volatile scratch wipe.
 */

#ifndef KIRA_QUARANTINE_H
#define KIRA_QUARANTINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SEQ_PRIV        0U
#define KIRA_SEQ_QUAR        1U
#define KIRA_QUAR_MAX_TOKENS 2048U

typedef struct {
    uint32_t seq_id;
    uint32_t token_budget;
    uint8_t  tools_allowed;
    uint64_t taint_mask;
    uint8_t  active;
} kira_quarantine_slot_t;

/*
 * Initializes a quarantine slot for the given KV sequence ID and token budget.
 * - KIRA_SEQ_QUAR: forces tools_allowed = 0 and clamps token_budget to
 *   KIRA_QUAR_MAX_TOKENS.
 * - KIRA_SEQ_PRIV: sets tools_allowed = 1 with the requested token_budget.
 * - Any other seq_id fails closed (tools_allowed = 0, active = 0, clamped).
 */
void kira_quarantine_init(kira_quarantine_slot_t *slot,
                          uint32_t seq_id,
                          uint32_t requested_tokens);

/*
 * Marks argument index arg_index (0..63) as tainted in slot->taint_mask.
 * Returns 0 on success, or -1 if slot is NULL or arg_index >= 64.
 */
int kira_quarantine_mark_tainted(kira_quarantine_slot_t *slot,
                                 uint32_t arg_index);

/*
 * Returns 1 only if slot is non-NULL, active, bound to KIRA_SEQ_PRIV, and
 * has tools_allowed == 1; returns 0 otherwise.
 */
int kira_quarantine_can_invoke_tools(const kira_quarantine_slot_t *slot);

/*
 * Performs a volatile byte-wise zero wipe of scratch (if non-NULL and
 * scratch_len > 0) and resets slot state (taint_mask = 0, active = 0,
 * tools_allowed = 0, token_budget = 0).
 */
void kira_quarantine_wipe(kira_quarantine_slot_t *slot,
                          void *scratch,
                          size_t scratch_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_QUARANTINE_H */
