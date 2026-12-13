#ifndef KIRA_SUFFIX_SPEC_H
#define KIRA_SUFFIX_SPEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-SuffixSpec (S2) — Model-Free Token-Suffix Speculative Draft Matcher
 * Pure C11, zero heap, bounded ring history, volatile session wipe on switch.
 */

#define KIRA_SUFFIX_HISTORY_CAP  512u
#define KIRA_SUFFIX_MAX_DRAFT    8u
#define KIRA_SUFFIX_MIN_MATCH    2u

typedef struct {
    uint32_t session_id;
    uint32_t len;
    uint32_t tokens[KIRA_SUFFIX_HISTORY_CAP];
} kira_suffix_ctx_t;

/* Initialize context for a session ID (wipes prior token history). */
void kira_suffix_init(kira_suffix_ctx_t *ctx, uint32_t session_id);

/* Securely wipe token history on session switch (zero cross-session leak). */
void kira_suffix_wipe(kira_suffix_ctx_t *ctx);

/* Append token to history (rotates window cleanly when full). */
int kira_suffix_push(kira_suffix_ctx_t *ctx, uint32_t session_id, uint32_t token);

/* Propose up to max_draft speculative continuation tokens matching the longest recent suffix. */
size_t kira_suffix_propose(const kira_suffix_ctx_t *ctx, uint32_t session_id,
                           uint32_t *out_draft, size_t max_draft);

/* Built-in selftest (0 on pass). */
int kira_suffix_spec_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SUFFIX_SPEC_H */
