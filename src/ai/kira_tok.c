#include "kira_tok.h"

#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v1.0.0 Local AI Byte-Level BPE Tokenizer & Context Window Manager
 * Pure C11, 100% self-contained, zero external libraries.
 */

/* Stack scratch threshold for small inputs to avoid heap allocation */
#define KIRA_TOK_STACK_SCRATCH 1024U

/* Validate internal tokenizer metadata invariants against corruption */
static bool kira_tok_state_valid(const kira_tok_t *tok)
{
    if (tok == NULL) {
        return false;
    }
    if (tok->num_merges > KIRA_TOK_MAX_MERGES) {
        return false;
    }
    if (tok->vocab_size != KIRA_TOK_FIRST_MERGE + tok->num_merges) {
        return false;
    }
    return true;
}

/* FNV-1a inspired mix for a pair of 32-bit token IDs */
static uint32_t kira_tok_pair_hash(kira_tok_id_t left, kira_tok_id_t right)
{
    uint64_t key = ((uint64_t)left << 32) | (uint64_t)right;
    key ^= key >> 33;
    key *= 0xff51afd7ed558ccdULL;
    key ^= key >> 33;
    key *= 0xc4ceb9fe1a85ec53ULL;
    key ^= key >> 33;
    return (uint32_t)(key & (uint64_t)(KIRA_TOK_HASH_SIZE - 1U));
}

/* Return merge rank (0..num_merges-1) or KIRA_TOK_HASH_EMPTY if not found */
static uint32_t kira_tok_lookup_rank(const kira_tok_t *tok,
                                     kira_tok_id_t left,
                                     kira_tok_id_t right)
{
    uint32_t mask = KIRA_TOK_HASH_SIZE - 1U;
    uint32_t slot = kira_tok_pair_hash(left, right);

    for (uint32_t probe = 0U; probe < KIRA_TOK_HASH_SIZE; ++probe) {
        uint32_t idx = tok->hash_table[(slot + probe) & mask];
        if (idx == KIRA_TOK_HASH_EMPTY) {
            return KIRA_TOK_HASH_EMPTY;
        }
        if (idx < tok->num_merges && idx < KIRA_TOK_MAX_MERGES &&
            tok->merges[idx].left == left && tok->merges[idx].right == right) {
            return idx;
        }
    }
    return KIRA_TOK_HASH_EMPTY;
}

int kira_tok_init(kira_tok_t *tok)
{
    if (tok == NULL) {
        return KIRA_TOK_ERR_ARGS;
    }

    tok->vocab_size = KIRA_TOK_FIRST_MERGE;
    tok->num_merges = 0U;
    memset(tok->merges, 0, sizeof(tok->merges));
    for (uint32_t i = 0U; i < KIRA_TOK_HASH_SIZE; ++i) {
        tok->hash_table[i] = KIRA_TOK_HASH_EMPTY;
    }
    return KIRA_TOK_OK;
}

uint32_t kira_tok_vocab_size(const kira_tok_t *tok)
{
    if (tok == NULL) {
        return 0U;
    }
    return tok->vocab_size;
}

bool kira_tok_is_special(kira_tok_id_t id)
{
    return (id == KIRA_TOK_PAD) || (id == KIRA_TOK_BOS) || (id == KIRA_TOK_EOS);
}

int kira_tok_add_merge(kira_tok_t *tok,
                       kira_tok_id_t left,
                       kira_tok_id_t right,
                       kira_tok_id_t *out_id)
{
    if (!kira_tok_state_valid(tok)) {
        return KIRA_TOK_ERR_ARGS;
    }

    /* Validate pair IDs strictly against current vocab bounds (< new_id) */
    kira_tok_id_t current_vocab = KIRA_TOK_FIRST_MERGE + tok->num_merges;
    if (left >= current_vocab || right >= current_vocab ||
        kira_tok_is_special(left) || kira_tok_is_special(right)) {
        return KIRA_TOK_ERR_INVALID_TOKEN;
    }
    if (kira_tok_lookup_rank(tok, left, right) != KIRA_TOK_HASH_EMPTY) {
        return KIRA_TOK_ERR_DUPLICATE;
    }
    if (tok->num_merges >= KIRA_TOK_MAX_MERGES) {
        return KIRA_TOK_ERR_FULL;
    }

    uint32_t idx = tok->num_merges;
    uint32_t mask = KIRA_TOK_HASH_SIZE - 1U;
    uint32_t slot = kira_tok_pair_hash(left, right);
    bool inserted = false;
    for (uint32_t probe = 0U; probe < KIRA_TOK_HASH_SIZE; ++probe) {
        uint32_t pos = (slot + probe) & mask;
        if (tok->hash_table[pos] == KIRA_TOK_HASH_EMPTY) {
            tok->merges[idx].left = left;
            tok->merges[idx].right = right;
            tok->hash_table[pos] = idx;
            inserted = true;
            break;
        }
    }
    if (!inserted) {
        return KIRA_TOK_ERR_FULL;
    }

    kira_tok_id_t new_id = KIRA_TOK_FIRST_MERGE + idx;
    tok->num_merges++;
    tok->vocab_size++;

    if (out_id != NULL) {
        *out_id = new_id;
    }
    return KIRA_TOK_OK;
}

bool kira_tok_find_merge(const kira_tok_t *tok,
                         kira_tok_id_t left,
                         kira_tok_id_t right,
                         kira_tok_id_t *out_id)
{
    if (!kira_tok_state_valid(tok)) {
        return false;
    }
    uint32_t rank = kira_tok_lookup_rank(tok, left, right);
    if (rank == KIRA_TOK_HASH_EMPTY) {
        return false;
    }
    if (out_id != NULL) {
        *out_id = KIRA_TOK_FIRST_MERGE + rank;
    }
    return true;
}

int kira_tok_encode(const kira_tok_t *tok,
                    const uint8_t *input,
                    size_t input_len,
                    uint32_t flags,
                    kira_tok_id_t *out_tokens,
                    size_t out_cap,
                    size_t *out_len)
{
    if (!kira_tok_state_valid(tok) || out_len == NULL) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (input == NULL && input_len > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (out_tokens == NULL && out_cap > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if ((flags & ~(KIRA_TOK_ENC_ADD_BOS | KIRA_TOK_ENC_ADD_EOS)) != 0U) {
        return KIRA_TOK_ERR_ARGS;
    }

    *out_len = 0U;

    bool add_bos = (flags & KIRA_TOK_ENC_ADD_BOS) != 0U;
    bool add_eos = (flags & KIRA_TOK_ENC_ADD_EOS) != 0U;
    size_t extra = (add_bos ? 1U : 0U) + (add_eos ? 1U : 0U);

    kira_tok_id_t stack_buf[KIRA_TOK_STACK_SCRATCH];
    kira_tok_id_t *work = stack_buf;
    bool heap_alloc = false;

    if (input_len > KIRA_TOK_STACK_SCRATCH) {
        if (input_len > SIZE_MAX / sizeof(kira_tok_id_t)) {
            return KIRA_TOK_ERR_OVERFLOW;
        }
        work = (kira_tok_id_t *)malloc(input_len * sizeof(kira_tok_id_t));
        if (work == NULL) {
            return KIRA_TOK_ERR_NOMEM;
        }
        heap_alloc = true;
    }

    for (size_t i = 0U; i < input_len; ++i) {
        work[i] = (kira_tok_id_t)input[i];
    }

    size_t len = input_len;

    /* Standard rank-ordered greedy BPE merge loop */
    if (tok->num_merges > 0U) {
        while (len >= 2U) {
            uint32_t best_rank = KIRA_TOK_HASH_EMPTY;
            for (size_t i = 0U; i + 1U < len; ++i) {
                uint32_t rank = kira_tok_lookup_rank(tok, work[i], work[i + 1U]);
                if (rank < best_rank) {
                    best_rank = rank;
                    if (best_rank == 0U) {
                        break; /* Highest possible priority found */
                    }
                }
            }

            if (best_rank == KIRA_TOK_HASH_EMPTY) {
                break;
            }
            if (best_rank >= tok->num_merges || best_rank >= KIRA_TOK_MAX_MERGES) {
                if (heap_alloc) {
                    free(work);
                }
                return KIRA_TOK_ERR_INVALID_TOKEN;
            }

            kira_tok_id_t target_left = tok->merges[best_rank].left;
            kira_tok_id_t target_right = tok->merges[best_rank].right;
            kira_tok_id_t merged_id = KIRA_TOK_FIRST_MERGE + best_rank;

            size_t write_idx = 0U;
            size_t read_idx = 0U;
            while (read_idx < len) {
                if (read_idx + 1U < len &&
                    work[read_idx] == target_left &&
                    work[read_idx + 1U] == target_right) {
                    work[write_idx++] = merged_id;
                    read_idx += 2U;
                } else {
                    work[write_idx++] = work[read_idx++];
                }
            }
            len = write_idx;
        }
    }

    if (len > SIZE_MAX - extra) {
        if (heap_alloc) {
            free(work);
        }
        return KIRA_TOK_ERR_OVERFLOW;
    }

    size_t total = len + extra;
    *out_len = total;

    if (total == 0U) {
        if (heap_alloc) {
            free(work);
        }
        return KIRA_TOK_OK;
    }

    if (out_tokens == NULL || total > out_cap) {
        if (heap_alloc) {
            free(work);
        }
        return KIRA_TOK_ERR_BUF_TOO_SMALL;
    }

    size_t pos = 0U;
    if (add_bos) {
        out_tokens[pos++] = KIRA_TOK_BOS;
    }
    if (len > 0U) {
        memcpy(out_tokens + pos, work, len * sizeof(kira_tok_id_t));
        pos += len;
    }
    if (add_eos) {
        out_tokens[pos++] = KIRA_TOK_EOS;
    }

    if (heap_alloc) {
        free(work);
    }
    return KIRA_TOK_OK;
}

int kira_tok_decode(const kira_tok_t *tok,
                    const kira_tok_id_t *tokens,
                    size_t num_tokens,
                    uint32_t flags,
                    uint8_t *out_bytes,
                    size_t out_cap,
                    size_t *out_len)
{
    if (!kira_tok_state_valid(tok) || out_len == NULL) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (tokens == NULL && num_tokens > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (out_bytes == NULL && out_cap > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if ((flags & ~KIRA_TOK_DEC_STOP_AT_EOS) != 0U) {
        return KIRA_TOK_ERR_ARGS;
    }

    *out_len = 0U;

    bool stop_at_eos = (flags & KIRA_TOK_DEC_STOP_AT_EOS) != 0U;
    size_t total_written = 0U;

    /* Explicit DFS stack: max depth is strictly bounded by num_merges + 1 */
    kira_tok_id_t stack[KIRA_TOK_MAX_MERGES + 1U];

    for (size_t i = 0U; i < num_tokens; ++i) {
        kira_tok_id_t id = tokens[i];

        if (id == KIRA_TOK_PAD || id == KIRA_TOK_BOS) {
            continue;
        }
        if (id == KIRA_TOK_EOS) {
            if (stop_at_eos) {
                break;
            }
            continue;
        }
        if (id >= tok->vocab_size) {
            return KIRA_TOK_ERR_INVALID_TOKEN;
        }

        size_t sp = 0U;
        stack[sp++] = id;

        while (sp > 0U) {
            kira_tok_id_t cur = stack[--sp];
            if (cur < KIRA_TOK_BASE_BYTES) {
                if (total_written == SIZE_MAX) {
                    return KIRA_TOK_ERR_OVERFLOW;
                }
                if (out_bytes != NULL && total_written < out_cap) {
                    out_bytes[total_written] = (uint8_t)cur;
                }
                total_written++;
            } else {
                if (cur < KIRA_TOK_FIRST_MERGE || cur >= tok->vocab_size) {
                    return KIRA_TOK_ERR_INVALID_TOKEN;
                }
                uint32_t idx = cur - KIRA_TOK_FIRST_MERGE;
                if (idx >= tok->num_merges || idx >= KIRA_TOK_MAX_MERGES) {
                    return KIRA_TOK_ERR_INVALID_TOKEN;
                }
                kira_tok_id_t left = tok->merges[idx].left;
                kira_tok_id_t right = tok->merges[idx].right;
                /* Strict DAG & vocab bounds check: children must be strictly
                 * smaller than cur, within vocab_size, and non-special to
                 * prevent self-referential cycles, mutual cycles, or OOB reads. */
                if (left >= cur || right >= cur ||
                    left >= tok->vocab_size || right >= tok->vocab_size ||
                    kira_tok_is_special(left) || kira_tok_is_special(right)) {
                    return KIRA_TOK_ERR_INVALID_TOKEN;
                }
                if (sp + 2U > KIRA_TOK_MAX_MERGES + 1U) {
                    return KIRA_TOK_ERR_OVERFLOW;
                }
                /* Push right first so left is popped and emitted first */
                stack[sp++] = right;
                stack[sp++] = left;
            }
        }
    }

    *out_len = total_written;
    if (total_written > 0U && (out_bytes == NULL || total_written > out_cap)) {
        return KIRA_TOK_ERR_BUF_TOO_SMALL;
    }
    return KIRA_TOK_OK;
}

int kira_tok_trim_context(const kira_tok_id_t *tokens,
                          size_t num_tokens,
                          size_t max_tokens,
                          size_t keep_prefix,
                          kira_tok_id_t *out_tokens,
                          size_t out_cap,
                          size_t *out_len,
                          kira_tok_trim_stats_t *stats)
{
    if (out_len == NULL) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (tokens == NULL && num_tokens > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (out_tokens == NULL && out_cap > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (keep_prefix > max_tokens) {
        return KIRA_TOK_ERR_ARGS;
    }

    size_t kept_prefix = 0U;
    size_t kept_suffix = 0U;
    size_t out_count = 0U;
    size_t dropped = 0U;

    if (num_tokens <= max_tokens) {
        out_count = num_tokens;
        kept_prefix = (keep_prefix < num_tokens) ? keep_prefix : num_tokens;
        kept_suffix = num_tokens - kept_prefix;
        dropped = 0U;
    } else {
        out_count = max_tokens;
        kept_prefix = keep_prefix;
        kept_suffix = max_tokens - keep_prefix;
        dropped = num_tokens - max_tokens;
    }

    *out_len = out_count;
    if (stats != NULL) {
        stats->input_tokens = num_tokens;
        stats->output_tokens = out_count;
        stats->dropped_tokens = dropped;
        stats->kept_prefix = kept_prefix;
        stats->kept_suffix = kept_suffix;
    }

    if (out_count == 0U) {
        return KIRA_TOK_OK;
    }

    if (out_tokens == NULL || out_count > out_cap) {
        return KIRA_TOK_ERR_BUF_TOO_SMALL;
    }

    if (num_tokens <= max_tokens) {
        if (out_tokens != tokens) {
            memmove(out_tokens, tokens, out_count * sizeof(kira_tok_id_t));
        }
    } else {
        if (kept_prefix > 0U && out_tokens != tokens) {
            memmove(out_tokens, tokens, kept_prefix * sizeof(kira_tok_id_t));
        }
        if (kept_suffix > 0U) {
            size_t suffix_start = num_tokens - kept_suffix;
            memmove(out_tokens + kept_prefix,
                    tokens + suffix_start,
                    kept_suffix * sizeof(kira_tok_id_t));
        }
    }

    return KIRA_TOK_OK;
}

int kira_tok_pad(const kira_tok_id_t *tokens,
                 size_t num_tokens,
                 size_t target_len,
                 kira_tok_id_t *out_tokens,
                 size_t out_cap,
                 size_t *out_len)
{
    if (out_len == NULL) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (tokens == NULL && num_tokens > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }
    if (out_tokens == NULL && out_cap > 0U) {
        return KIRA_TOK_ERR_ARGS;
    }

    *out_len = target_len;
    if (target_len == 0U) {
        return KIRA_TOK_OK;
    }
    if (out_tokens == NULL || target_len > out_cap) {
        return KIRA_TOK_ERR_BUF_TOO_SMALL;
    }

    size_t copy_len = (num_tokens < target_len) ? num_tokens : target_len;
    if (copy_len > 0U && out_tokens != tokens) {
        memmove(out_tokens, tokens, copy_len * sizeof(kira_tok_id_t));
    }
    for (size_t i = copy_len; i < target_len; ++i) {
        out_tokens[i] = KIRA_TOK_PAD;
    }
    return KIRA_TOK_OK;
}
