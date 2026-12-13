#ifndef KIRA_AI_SHELL_GATE_H
#define KIRA_AI_SHELL_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_ambient_drop.h"
#include "kira_clipboard_mime.h"
#include "kira_crypto.h"

/*
 * KiraOS v0.1.0-alpha — AI Shell Gate: Clipboard Secret Redaction, Action Chips,
 * Sanitized Diff Preview, and IntentGate + WAL Diff Application (RFC-W29-T2).
 *
 * Pure C11, zero hot-path heap allocations, <= 32 KiB BSS.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_AISHELL_MAX_CHIPS      4U
#define KIRA_AISHELL_DIFF_CAP_BYTES 4096U

typedef enum {
    KIRA_CHIP_SUMMARIZE    = 1,
    KIRA_CHIP_EXPLAIN_CODE = 2,
    KIRA_CHIP_FIX_CMD      = 3,
    KIRA_CHIP_DRAFT_REPLY  = 4
} kira_action_chip_kind_t;

typedef struct {
    uint32_t                redacted_count;
    bool                    blocked_password_hint;
    char                    sanitized[KIRA_CMIME_MAX_PAYLOAD_SIZE];
    size_t                  sanitized_len;
    uint32_t                chip_count;
    kira_action_chip_kind_t chips[KIRA_AISHELL_MAX_CHIPS];
} kira_clipboard_chips_t;

typedef struct {
    int                    parent_dirfd;
    char                   rel_name[128];
    uint8_t                base_sha256[32];
    char                   unified_diff[KIRA_AISHELL_DIFF_CAP_BYTES];
    size_t                 diff_len;
    kira_intent_approval_t approval;
} kira_diff_preview_t;

/*
 * Redact secrets from a clipboard offer in a locked, non-dumpable scratch buffer
 * and classify up to KIRA_AISHELL_MAX_CHIPS deterministic Action Chips.
 * Hard-blocks when secure_input is true or the offer carries a password/sensitive hint.
 */
int kira_aishell_redact_and_classify(const kira_cmime_offer_t *offer,
                                     bool secure_input,
                                     kira_clipboard_chips_t *out);

/*
 * Validate parent_dirfd and rel_name (rejecting traversal and sensitive filenames),
 * hash the base file, and strip ANSI CSI/OSC and Unicode BiDi override sequences
 * from raw_diff into a bounded preview (capped at 4095 bytes + NUL).
 */
int kira_aishell_prepare_diff(int parent_dirfd,
                              const char *rel_name,
                              const char *raw_diff,
                              kira_diff_preview_t *out);

/*
 * Verify IntentGate approval (including 350 ms arming delay, epoch, expiry, and
 * HMAC-SHA256), check base file SHA-256 against TOCTOU drift, write a durable WAL,
 * and atomically commit the diff into parent_dirfd/rel_name.
 */
int kira_aishell_apply_diff_with_wal(const uint8_t k_comp_ai[32],
                                     const kira_diff_preview_t *prev,
                                     uint64_t expected_epoch,
                                     uint64_t now_ns);

/* Self-test covering redaction, entropy, chips, diff sanitization, and WAL commit. */
int kira_aishell_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AI_SHELL_GATE_H */
