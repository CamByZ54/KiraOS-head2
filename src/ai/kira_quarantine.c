/*
 * KiraOS v0.1.0-alpha — Quarantine KV Slot & Taint Mask (RFC-W23-T4 D7)
 *
 * Clean-room C11 implementation of dual KV slot isolation, tools=NULL
 * enforcement, 64-entry taint tracking, and volatile scratch wiping.
 */

#include "kira_quarantine.h"

void kira_quarantine_init(kira_quarantine_slot_t *slot,
                          uint32_t seq_id,
                          uint32_t requested_tokens) {
    if (slot == NULL) {
        return;
    }

    slot->seq_id = seq_id;
    slot->taint_mask = 0ULL;

    if (seq_id == KIRA_SEQ_QUAR) {
        slot->tools_allowed = 0U;
        slot->token_budget = (requested_tokens > KIRA_QUAR_MAX_TOKENS)
                                 ? KIRA_QUAR_MAX_TOKENS
                                 : requested_tokens;
        slot->active = 1U;
    } else if (seq_id == KIRA_SEQ_PRIV) {
        slot->tools_allowed = 1U;
        slot->token_budget = requested_tokens;
        slot->active = 1U;
    } else {
        /* Fail closed for any unknown sequence ID. */
        slot->tools_allowed = 0U;
        slot->token_budget = (requested_tokens > KIRA_QUAR_MAX_TOKENS)
                                 ? KIRA_QUAR_MAX_TOKENS
                                 : requested_tokens;
        slot->active = 0U;
    }
}

int kira_quarantine_mark_tainted(kira_quarantine_slot_t *slot,
                                 uint32_t arg_index) {
    if (slot == NULL || arg_index >= 64U) {
        return -1;
    }

    slot->taint_mask |= (1ULL << arg_index);
    return 0;
}

int kira_quarantine_can_invoke_tools(const kira_quarantine_slot_t *slot) {
    if (slot != NULL &&
        slot->active != 0U &&
        slot->seq_id == KIRA_SEQ_PRIV &&
        slot->tools_allowed == 1U) {
        return 1;
    }
    return 0;
}

void kira_quarantine_wipe(kira_quarantine_slot_t *slot,
                          void *scratch,
                          size_t scratch_len) {
    if (scratch != NULL && scratch_len > 0U) {
        volatile unsigned char *p = (volatile unsigned char *)scratch;
        for (size_t i = 0U; i < scratch_len; ++i) {
            p[i] = 0U;
        }
    }

    if (slot != NULL) {
        slot->taint_mask = 0ULL;
        slot->active = 0U;
        slot->tools_allowed = 0U;
        slot->token_budget = 0U;
    }
}
