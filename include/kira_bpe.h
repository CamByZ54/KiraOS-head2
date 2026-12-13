#ifndef KIRA_BPE_H
#define KIRA_BPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.2.0 KiraAI Byte-Pair Encoding (BPE) Merge Engine & UTF-8 Token Codec
 * Pure C11, self-contained, zero external libraries.
 *
 * Features:
 *   - Complete 256-byte base vocabulary (IDs 0..255) for lossless UTF-8 and
 *     arbitrary binary round-trip encoding/decoding.
 *   - Configurable special tokens (e.g., "<|bos|>", "<|eos|>", "<|tool|>")
 *     matched verbatim with longest-match precedence and never merged.
 *   - Priority-rank-ordered BPE merge rules: (left_id, right_id) -> merged_id
 *     with O(1) open-addressed pair lookup and bounded merge-loop budget.
 *   - Non-recursive, bounds-checked UTF-8 decoder with guaranteed NUL termination.
 *   - Strict RFC 3629 UTF-8 validator rejecting overlongs, surrogates, >U+10FFFF,
 *     and truncated trailing sequences.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes */
#define KIRA_BPE_OK                 0
#define KIRA_BPE_ERR_ARGS          -1
#define KIRA_BPE_ERR_BUF_TOO_SMALL -2
#define KIRA_BPE_ERR_FULL          -3
#define KIRA_BPE_ERR_DUPLICATE     -4
#define KIRA_BPE_ERR_INVALID_TOKEN -5
#define KIRA_BPE_ERR_NOMEM         -6
#define KIRA_BPE_ERR_OVERFLOW      -7

/* Token ID type */
typedef uint32_t kira_bpe_id_t;

/* Vocabulary and table capacity limits */
#define KIRA_BPE_BASE_BYTES        256U
#define KIRA_BPE_MAX_SPECIALS      64U
#define KIRA_BPE_MAX_SPECIAL_LEN   64U
#define KIRA_BPE_MAX_MERGES        2048U
#define KIRA_BPE_MAX_VOCAB         (KIRA_BPE_BASE_BYTES + KIRA_BPE_MAX_SPECIALS + KIRA_BPE_MAX_MERGES)
#define KIRA_BPE_HASH_SIZE         4096U
#define KIRA_BPE_HASH_EMPTY        0xFFFFFFFFU
#define KIRA_BPE_DECODE_STACK_MAX  512U
#define KIRA_BPE_MAX_MERGE_ITERS   4096U
#define KIRA_BPE_MAX_MERGE_OPS     1048576U

/* Token entry classification */
typedef enum kira_bpe_tok_kind {
    KIRA_BPE_TOK_UNUSED  = 0,
    KIRA_BPE_TOK_BYTE    = 1,
    KIRA_BPE_TOK_SPECIAL = 2,
    KIRA_BPE_TOK_MERGE   = 3
} kira_bpe_tok_kind_t;

/* Special token descriptor */
typedef struct kira_bpe_special {
    kira_bpe_id_t id;
    uint16_t      len;
    char          text[KIRA_BPE_MAX_SPECIAL_LEN + 1U];
} kira_bpe_special_t;

/* Ordered BPE merge rule: (left_id, right_id) -> merged_id with priority rank */
typedef struct kira_bpe_merge {
    kira_bpe_id_t left_id;
    kira_bpe_id_t right_id;
    kira_bpe_id_t merged_id;
    uint32_t      rank;
} kira_bpe_merge_t;

/* Vocabulary metadata entry */
typedef struct kira_bpe_vocab_entry {
    uint8_t  kind;       /* kira_bpe_tok_kind_t */
    uint8_t  byte_val;   /* valid when kind == KIRA_BPE_TOK_BYTE */
    uint16_t aux_index;  /* index into specials[] or merges[] */
} kira_bpe_vocab_entry_t;

/* Self-contained BPE engine context */
typedef struct kira_bpe_ctx {
    uint32_t               next_id;
    uint32_t               num_specials;
    uint32_t               num_merges;
    kira_bpe_special_t     specials[KIRA_BPE_MAX_SPECIALS];
    kira_bpe_merge_t       merges[KIRA_BPE_MAX_MERGES];
    kira_bpe_vocab_entry_t vocab[KIRA_BPE_MAX_VOCAB];
    uint32_t               pair_hash[KIRA_BPE_HASH_SIZE];
} kira_bpe_ctx_t;

/*
 * Initialize a BPE context with the 256 raw byte tokens (IDs 0..255),
 * zero special tokens, and an empty merge table.
 */
int kira_bpe_init(kira_bpe_ctx_t *ctx);

/*
 * Return total vocabulary size (base bytes + specials + merges), or 0 if NULL.
 */
uint32_t kira_bpe_vocab_size(const kira_bpe_ctx_t *ctx);

/*
 * Register a configurable special token (e.g., "<|bos|>", "<|eos|>", "<|tool|>").
 * Assigns the next available token ID and writes it to `*out_id` if non-NULL.
 * Returns KIRA_BPE_OK on success or a negative KIRA_BPE_ERR_* code on error.
 */
int kira_bpe_add_special(kira_bpe_ctx_t *ctx, const char *text, kira_bpe_id_t *out_id);

/*
 * Look up a registered special token by exact string.
 * Writes its ID to `*out_id` if non-NULL and returns KIRA_BPE_OK, or
 * KIRA_BPE_ERR_INVALID_TOKEN if not found.
 */
int kira_bpe_find_special(const kira_bpe_ctx_t *ctx, const char *text, kira_bpe_id_t *out_id);

/*
 * Return true if `id` is a registered special token in `ctx`.
 */
bool kira_bpe_is_special(const kira_bpe_ctx_t *ctx, kira_bpe_id_t id);

/*
 * Register an ordered BPE merge rule `(left_id, right_id) -> merged_id` with
 * priority `rank` (lower numeric rank = higher priority, merged earlier).
 * Writes the newly allocated `merged_id` to `*out_merged_id` if non-NULL.
 * Returns KIRA_BPE_OK on success or a negative KIRA_BPE_ERR_* code on error.
 */
int kira_bpe_add_merge(kira_bpe_ctx_t *ctx,
                       kira_bpe_id_t left_id,
                       kira_bpe_id_t right_id,
                       uint32_t rank,
                       kira_bpe_id_t *out_merged_id);

/*
 * Encode `text` (length `text_len` bytes) into token IDs stored in `out_ids`
 * (capacity `max_ids`). Recognizes registered special tokens verbatim (longest
 * match first) and iteratively applies the lowest-rank adjacent BPE merges on
 * non-special byte spans within a bounded merge-iteration budget.
 *
 * Returns the number of tokens written (>= 0) on success, or a negative
 * KIRA_BPE_ERR_* code on failure.
 */
int kira_bpe_encode(const kira_bpe_ctx_t *ctx,
                    const char *text,
                    size_t text_len,
                    kira_bpe_id_t *out_ids,
                    size_t max_ids);

/*
 * Decode `count` token IDs from `ids` into `out_buf` (capacity `buf_sz` bytes).
 * Losslessly reconstructs exact UTF-8 bytes (including special token strings)
 * and always writes a trailing NUL terminator (requiring `buf_sz >= out_len + 1`).
 *
 * Returns the number of decoded bytes written (excluding NUL, >= 0) on success,
 * or a negative KIRA_BPE_ERR_* code on failure.
 */
int kira_bpe_decode(const kira_bpe_ctx_t *ctx,
                    const kira_bpe_id_t *ids,
                    size_t count,
                    char *out_buf,
                    size_t buf_sz);

/*
 * Strictly validate `buf[0..len)` as well-formed RFC 3629 UTF-8.
 * Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), code points
 * above U+10FFFF, stray continuation bytes, and truncated trailing sequences
 * without out-of-bounds reads.
 */
bool kira_bpe_utf8_valid_strict(const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BPE_H */
