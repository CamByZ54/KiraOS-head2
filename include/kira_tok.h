#ifndef KIRA_TOK_H
#define KIRA_TOK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.0.0 Local AI Byte-Level BPE Tokenizer & Context Window Manager
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Designed for kira-ai on-device inference:
 *   - Complete 256-byte base alphabet (0..255) for 100% lossless UTF-8 and
 *     arbitrary binary round-trip encoding/decoding with zero UNK loss.
 *   - Reserved special tokens: PAD (256), BOS (257), EOS (258).
 *   - Deterministic rank-ordered Byte-Pair Encoding (BPE) merge table with
 *     open-addressed O(1) pair lookup.
 *   - Non-recursive, bounds-checked token decoder.
 *   - Sliding-window context-budget trimmer (`kira_tok_trim_context`) that
 *     pins system-prompt prefix tokens while retaining the most recent
 *     conversation tokens within a hard token budget (supports in-place use).
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_TOK_OK                0
#define KIRA_TOK_ERR_ARGS         -1
#define KIRA_TOK_ERR_BUF_TOO_SMALL -2
#define KIRA_TOK_ERR_FULL         -3
#define KIRA_TOK_ERR_DUPLICATE    -4
#define KIRA_TOK_ERR_INVALID_TOKEN -5
#define KIRA_TOK_ERR_NOMEM        -6
#define KIRA_TOK_ERR_OVERFLOW     -7

/* Token ID type */
typedef uint32_t kira_tok_id_t;

/* Base vocabulary & special token IDs */
#define KIRA_TOK_BASE_BYTES        256U
#define KIRA_TOK_PAD               256U
#define KIRA_TOK_BOS               257U
#define KIRA_TOK_EOS               258U
#define KIRA_TOK_FIRST_MERGE       259U

/* Capacity constants (power-of-two hash table at <= 50% load factor) */
#define KIRA_TOK_MAX_MERGES        2048U
#define KIRA_TOK_HASH_SIZE         4096U
#define KIRA_TOK_HASH_EMPTY        0xFFFFFFFFU

/* Encoding flags */
#define KIRA_TOK_ENC_NONE          0U
#define KIRA_TOK_ENC_ADD_BOS       (1U << 0)
#define KIRA_TOK_ENC_ADD_EOS       (1U << 1)

/* Decoding flags */
#define KIRA_TOK_DEC_NONE          0U
#define KIRA_TOK_DEC_STOP_AT_EOS   (1U << 0)

/* Single BPE merge rule: (left, right) -> (KIRA_TOK_FIRST_MERGE + rank) */
typedef struct kira_tok_merge {
    kira_tok_id_t left;
    kira_tok_id_t right;
} kira_tok_merge_t;

/* Self-contained byte-level BPE tokenizer state (no heap ownership) */
typedef struct kira_tok {
    uint32_t vocab_size;
    uint32_t num_merges;
    kira_tok_merge_t merges[KIRA_TOK_MAX_MERGES];
    uint32_t hash_table[KIRA_TOK_HASH_SIZE];
} kira_tok_t;

/* Statistics reported by kira_tok_trim_context */
typedef struct kira_tok_trim_stats {
    size_t input_tokens;   /* Total tokens provided */
    size_t output_tokens;  /* Total tokens emitted */
    size_t dropped_tokens; /* Middle/oldest tokens evicted to fit budget */
    size_t kept_prefix;    /* Pinned prefix tokens retained */
    size_t kept_suffix;    /* Recent sliding-window suffix tokens retained */
} kira_tok_trim_stats_t;

/*
 * Initialize a tokenizer with the 256 raw byte tokens and special tokens
 * (PAD, BOS, EOS) and an empty BPE merge table.
 */
int kira_tok_init(kira_tok_t *tok);

/*
 * Return the current vocabulary size (base bytes + special tokens + merges),
 * or 0 if `tok` is NULL.
 */
uint32_t kira_tok_vocab_size(const kira_tok_t *tok);

/*
 * Return true if `id` is one of the reserved special tokens (PAD, BOS, EOS).
 */
bool kira_tok_is_special(kira_tok_id_t id);

/*
 * Register a new BPE merge rule `(left, right) -> new_id`.
 * Rules added earlier have higher merge priority (lower rank).
 * `left` and `right` must be existing non-special token IDs.
 *
 * If `out_id` is non-NULL, receives the newly assigned merged token ID.
 * Returns KIRA_TOK_OK, KIRA_TOK_ERR_ARGS, KIRA_TOK_ERR_INVALID_TOKEN,
 * KIRA_TOK_ERR_DUPLICATE, or KIRA_TOK_ERR_FULL.
 */
int kira_tok_add_merge(kira_tok_t *tok,
                       kira_tok_id_t left,
                       kira_tok_id_t right,
                       kira_tok_id_t *out_id);

/*
 * Look up an existing merge rule for `(left, right)`.
 * If found, writes the merged token ID to `*out_id` (if non-NULL) and
 * returns true; otherwise returns false.
 */
bool kira_tok_find_merge(const kira_tok_t *tok,
                         kira_tok_id_t left,
                         kira_tok_id_t right,
                         kira_tok_id_t *out_id);

/*
 * Encode raw input bytes into BPE token IDs.
 *
 * Parameters:
 *   tok        - Initialized tokenizer (non-NULL).
 *   input      - Input byte buffer (may be NULL only when input_len == 0).
 *   input_len  - Input length in bytes.
 *   flags      - Bitmask of KIRA_TOK_ENC_* (e.g., ADD_BOS | ADD_EOS).
 *   out_tokens - Destination token array (may be NULL only when out_cap == 0).
 *   out_cap    - Capacity of `out_tokens` in token elements.
 *   out_len    - Receives required/written token count (non-NULL).
 *
 * If the encoded output exceeds `out_cap`, `*out_len` is set to the exact
 * required count and KIRA_TOK_ERR_BUF_TOO_SMALL is returned.
 */
int kira_tok_encode(const kira_tok_t *tok,
                    const uint8_t *input,
                    size_t input_len,
                    uint32_t flags,
                    kira_tok_id_t *out_tokens,
                    size_t out_cap,
                    size_t *out_len);

/*
 * Decode a sequence of token IDs back into raw bytes losslessly.
 * Special tokens (PAD, BOS, EOS) produce 0 output bytes; if
 * KIRA_TOK_DEC_STOP_AT_EOS is set in `flags`, decoding stops at the first EOS.
 *
 * Parameters:
 *   tok        - Initialized tokenizer (non-NULL).
 *   tokens     - Input token array (may be NULL only when num_tokens == 0).
 *   num_tokens - Number of input tokens.
 *   flags      - Bitmask of KIRA_TOK_DEC_*.
 *   out_bytes  - Destination byte buffer (may be NULL only when out_cap == 0).
 *   out_cap    - Capacity of `out_bytes` in bytes.
 *   out_len    - Receives required/written byte count (non-NULL).
 *
 * If the decoded output exceeds `out_cap`, `*out_len` is set to the exact
 * required byte count and KIRA_TOK_ERR_BUF_TOO_SMALL is returned.
 */
int kira_tok_decode(const kira_tok_t *tok,
                    const kira_tok_id_t *tokens,
                    size_t num_tokens,
                    uint32_t flags,
                    uint8_t *out_bytes,
                    size_t out_cap,
                    size_t *out_len);

/*
 * Sliding-window context-budget trimmer for kira-ai.
 *
 * Keeps the first `keep_prefix` tokens pinned (e.g., BOS + system prompt) and
 * retains the most recent `(max_tokens - keep_prefix)` suffix tokens when
 * `num_tokens > max_tokens`, evicting the oldest middle tokens.
 * Safe for in-place operation (`out_tokens == tokens`).
 *
 * Parameters:
 *   tokens      - Input token sequence (may be NULL only when num_tokens == 0).
 *   num_tokens  - Input token count.
 *   max_tokens  - Maximum allowed token budget.
 *   keep_prefix - Number of leading tokens to pin (must be <= max_tokens).
 *   out_tokens  - Destination buffer (may alias `tokens`, or NULL if out_cap == 0).
 *   out_cap     - Capacity of `out_tokens` in tokens.
 *   out_len     - Receives required/written token count (non-NULL).
 *   stats       - Optional trimming statistics output (may be NULL).
 */
int kira_tok_trim_context(const kira_tok_id_t *tokens,
                          size_t num_tokens,
                          size_t max_tokens,
                          size_t keep_prefix,
                          kira_tok_id_t *out_tokens,
                          size_t out_cap,
                          size_t *out_len,
                          kira_tok_trim_stats_t *stats);

/*
 * Right-pad a token sequence with KIRA_TOK_PAD up to `target_len` tokens.
 * If `num_tokens >= target_len`, copies the first `target_len` tokens.
 * Safe for in-place operation (`out_tokens == tokens`).
 */
int kira_tok_pad(const kira_tok_id_t *tokens,
                 size_t num_tokens,
                 size_t target_len,
                 kira_tok_id_t *out_tokens,
                 size_t out_cap,
                 size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TOK_H */
