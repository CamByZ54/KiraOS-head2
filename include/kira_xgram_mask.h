#ifndef KIRA_XGRAM_MASK_H
#define KIRA_XGRAM_MASK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-XGramMask (S6) — Zero-Heap Deterministic JSON/Tool-Call Grammar Logit Mask
 * Supports arbitrary vocab sizes (>131,072 tokens) via chunked bitset evaluation.
 */

#define KIRA_XGRAM_MAX_DEPTH  32u
#define KIRA_XGRAM_MAX_VOCAB  262144u

typedef enum {
    KIRA_XGRAM_ST_ROOT      = 0,
    KIRA_XGRAM_ST_OBJ_KEY   = 1,
    KIRA_XGRAM_ST_OBJ_COLON = 2,
    KIRA_XGRAM_ST_VALUE     = 3,
    KIRA_XGRAM_ST_AFTER_VAL = 4,
    KIRA_XGRAM_ST_IN_STR    = 5,
    KIRA_XGRAM_ST_STR_ESC   = 6,
    KIRA_XGRAM_ST_DONE      = 7,
    KIRA_XGRAM_ST_ERROR     = 8
} kira_xgram_state_t;

typedef struct {
    kira_xgram_state_t state;
    uint32_t           depth;
    bool               in_array[KIRA_XGRAM_MAX_DEPTH];
} kira_xgram_t;

/* Initialize JSON object/tool-call grammar FSM. */
void kira_xgram_init(kira_xgram_t *g);

/* Advance FSM by a single ASCII/UTF-8 byte; returns 0 if valid, -1 on syntax violation. */
int kira_xgram_feed_byte(kira_xgram_t *g, uint8_t ch);

/* Check if a candidate token string is valid from current state without mutating g. */
bool kira_xgram_allows_token(const kira_xgram_t *g, const char *tok_str, size_t tok_len);

/* Apply logit mask (-1e30f for disallowed tokens) over a chunk of arbitrary vocab size. */
int kira_xgram_mask_logits(const kira_xgram_t *g,
                           const char *const *vocab, size_t vocab_size,
                           float *logits);

/* Built-in selftest (0 on pass). */
int kira_xgram_mask_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_XGRAM_MASK_H */
