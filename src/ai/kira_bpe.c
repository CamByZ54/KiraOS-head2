#include "kira_bpe.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_BPE_STACK_WORK_CAP 1024U

_Static_assert((KIRA_BPE_HASH_SIZE & (KIRA_BPE_HASH_SIZE - 1U)) == 0U,
               "KIRA_BPE_HASH_SIZE must be a power of two");
_Static_assert(KIRA_BPE_MAX_VOCAB <= (uint32_t)INT_MAX,
               "KIRA_BPE_MAX_VOCAB must fit in int");
_Static_assert(KIRA_BPE_MAX_SPECIALS <= (uint32_t)UINT16_MAX &&
               KIRA_BPE_MAX_MERGES <= (uint32_t)UINT16_MAX,
               "table limits must fit in uint16_t aux_index");
_Static_assert(KIRA_BPE_DECODE_STACK_MAX >= 2U,
               "KIRA_BPE_DECODE_STACK_MAX must hold at least two entries");

/* Bounded strlen to avoid unbounded scans on oversized or untrusted strings. */
static size_t kira_bpe_bounded_strlen(const char *s, size_t limit) {
    if (s == NULL) {
        return 0U;
    }
    size_t n = 0U;
    while (n < limit && s[n] != '\0') {
        n++;
    }
    return n;
}

/* Verify internal table counters and bounds of a BPE context. */
static bool kira_bpe_ctx_valid(const kira_bpe_ctx_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    if (ctx->num_specials > KIRA_BPE_MAX_SPECIALS ||
        ctx->num_merges > KIRA_BPE_MAX_MERGES ||
        ctx->next_id < KIRA_BPE_BASE_BYTES ||
        ctx->next_id > KIRA_BPE_MAX_VOCAB) {
        return false;
    }
    if (ctx->next_id != KIRA_BPE_BASE_BYTES + ctx->num_specials + ctx->num_merges) {
        return false;
    }
    return true;
}

/* Verify that specials[sidx] is internally consistent with vocab[]. */
static bool kira_bpe_special_entry_valid(const kira_bpe_ctx_t *ctx, uint32_t sidx) {
    if (sidx >= ctx->num_specials || sidx >= KIRA_BPE_MAX_SPECIALS) {
        return false;
    }
    const kira_bpe_special_t *spec = &ctx->specials[sidx];
    if (spec->len == 0U || spec->len > KIRA_BPE_MAX_SPECIAL_LEN) {
        return false;
    }
    if (spec->id < KIRA_BPE_BASE_BYTES ||
        spec->id >= ctx->next_id ||
        spec->id >= KIRA_BPE_MAX_VOCAB) {
        return false;
    }
    const kira_bpe_vocab_entry_t *ent = &ctx->vocab[spec->id];
    if (ent->kind != (uint8_t)KIRA_BPE_TOK_SPECIAL ||
        (uint32_t)ent->aux_index != sidx) {
        return false;
    }
    return true;
}

/* Verify that merges[midx] is acyclic and consistent with vocab[]. */
static bool kira_bpe_merge_entry_valid(const kira_bpe_ctx_t *ctx, uint32_t midx) {
    if (midx >= ctx->num_merges || midx >= KIRA_BPE_MAX_MERGES) {
        return false;
    }
    const kira_bpe_merge_t *m = &ctx->merges[midx];
    if (m->merged_id < KIRA_BPE_BASE_BYTES ||
        m->merged_id >= ctx->next_id ||
        m->merged_id >= KIRA_BPE_MAX_VOCAB) {
        return false;
    }
    if (m->left_id >= m->merged_id || m->right_id >= m->merged_id) {
        return false;
    }
    const kira_bpe_vocab_entry_t *ent = &ctx->vocab[m->merged_id];
    if (ent->kind != (uint8_t)KIRA_BPE_TOK_MERGE ||
        (uint32_t)ent->aux_index != midx) {
        return false;
    }
    return true;
}

/* Mix two 32-bit token IDs into a hash slot index. */
static uint32_t kira_bpe_hash_pair(kira_bpe_id_t left_id, kira_bpe_id_t right_id) {
    uint64_t key = ((uint64_t)left_id << 32) | (uint64_t)right_id;
    key ^= key >> 33;
    key *= 0xff51afd7ed558ccdULL;
    key ^= key >> 33;
    key *= 0xc4ceb9fe1a85ec53ULL;
    key ^= key >> 33;
    return (uint32_t)(key & (uint64_t)(KIRA_BPE_HASH_SIZE - 1U));
}

/* Look up merge index for (left_id, right_id), or KIRA_BPE_HASH_EMPTY if absent. */
static uint32_t kira_bpe_lookup_merge(const kira_bpe_ctx_t *ctx,
                                      kira_bpe_id_t left_id,
                                      kira_bpe_id_t right_id) {
    uint32_t slot = kira_bpe_hash_pair(left_id, right_id);
    for (uint32_t probe = 0; probe < KIRA_BPE_HASH_SIZE; ++probe) {
        uint32_t idx = ctx->pair_hash[(slot + probe) & (KIRA_BPE_HASH_SIZE - 1U)];
        if (idx == KIRA_BPE_HASH_EMPTY) {
            return KIRA_BPE_HASH_EMPTY;
        }
        if (idx >= ctx->num_merges || idx >= KIRA_BPE_MAX_MERGES) {
            return KIRA_BPE_HASH_EMPTY;
        }
        if (ctx->merges[idx].left_id == left_id &&
            ctx->merges[idx].right_id == right_id) {
            return idx;
        }
    }
    return KIRA_BPE_HASH_EMPTY;
}

int kira_bpe_init(kira_bpe_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->next_id = KIRA_BPE_BASE_BYTES;

    for (uint32_t b = 0; b < KIRA_BPE_BASE_BYTES; ++b) {
        ctx->vocab[b].kind = (uint8_t)KIRA_BPE_TOK_BYTE;
        ctx->vocab[b].byte_val = (uint8_t)b;
        ctx->vocab[b].aux_index = 0U;
    }

    for (uint32_t i = 0; i < KIRA_BPE_HASH_SIZE; ++i) {
        ctx->pair_hash[i] = KIRA_BPE_HASH_EMPTY;
    }

    return KIRA_BPE_OK;
}

uint32_t kira_bpe_vocab_size(const kira_bpe_ctx_t *ctx) {
    if (!kira_bpe_ctx_valid(ctx)) {
        return 0U;
    }
    return ctx->next_id;
}

int kira_bpe_add_special(kira_bpe_ctx_t *ctx, const char *text, kira_bpe_id_t *out_id) {
    if (!kira_bpe_ctx_valid(ctx) || text == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }

    size_t len = kira_bpe_bounded_strlen(text, KIRA_BPE_MAX_SPECIAL_LEN + 1U);
    if (len == 0U || len > KIRA_BPE_MAX_SPECIAL_LEN) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (!kira_bpe_utf8_valid_strict((const uint8_t *)text, len)) {
        return KIRA_BPE_ERR_ARGS;
    }

    for (uint32_t i = 0; i < ctx->num_specials; ++i) {
        if (!kira_bpe_special_entry_valid(ctx, i)) {
            return KIRA_BPE_ERR_INVALID_TOKEN;
        }
        if ((size_t)ctx->specials[i].len == len &&
            memcmp(ctx->specials[i].text, text, len) == 0) {
            return KIRA_BPE_ERR_DUPLICATE;
        }
    }

    if (ctx->num_specials >= KIRA_BPE_MAX_SPECIALS ||
        ctx->next_id >= KIRA_BPE_MAX_VOCAB) {
        return KIRA_BPE_ERR_FULL;
    }

    uint32_t sidx = ctx->num_specials;
    kira_bpe_id_t new_id = ctx->next_id;

    ctx->specials[sidx].id = new_id;
    ctx->specials[sidx].len = (uint16_t)len;
    memcpy(ctx->specials[sidx].text, text, len);
    ctx->specials[sidx].text[len] = '\0';

    ctx->vocab[new_id].kind = (uint8_t)KIRA_BPE_TOK_SPECIAL;
    ctx->vocab[new_id].byte_val = 0U;
    ctx->vocab[new_id].aux_index = (uint16_t)sidx;

    ctx->num_specials++;
    ctx->next_id++;

    if (out_id != NULL) {
        *out_id = new_id;
    }
    return KIRA_BPE_OK;
}

int kira_bpe_find_special(const kira_bpe_ctx_t *ctx, const char *text, kira_bpe_id_t *out_id) {
    if (!kira_bpe_ctx_valid(ctx) || text == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }

    size_t len = kira_bpe_bounded_strlen(text, KIRA_BPE_MAX_SPECIAL_LEN + 1U);
    if (len == 0U) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (len > KIRA_BPE_MAX_SPECIAL_LEN) {
        return KIRA_BPE_ERR_INVALID_TOKEN;
    }

    for (uint32_t i = 0; i < ctx->num_specials; ++i) {
        if (!kira_bpe_special_entry_valid(ctx, i)) {
            return KIRA_BPE_ERR_INVALID_TOKEN;
        }
        if ((size_t)ctx->specials[i].len == len &&
            memcmp(ctx->specials[i].text, text, len) == 0) {
            if (out_id != NULL) {
                *out_id = ctx->specials[i].id;
            }
            return KIRA_BPE_OK;
        }
    }
    return KIRA_BPE_ERR_INVALID_TOKEN;
}

bool kira_bpe_is_special(const kira_bpe_ctx_t *ctx, kira_bpe_id_t id) {
    if (!kira_bpe_ctx_valid(ctx) || id >= ctx->next_id || id >= KIRA_BPE_MAX_VOCAB) {
        return false;
    }
    if (ctx->vocab[id].kind != (uint8_t)KIRA_BPE_TOK_SPECIAL) {
        return false;
    }
    uint32_t sidx = (uint32_t)ctx->vocab[id].aux_index;
    return kira_bpe_special_entry_valid(ctx, sidx) && ctx->specials[sidx].id == id;
}

int kira_bpe_add_merge(kira_bpe_ctx_t *ctx,
                       kira_bpe_id_t left_id,
                       kira_bpe_id_t right_id,
                       uint32_t rank,
                       kira_bpe_id_t *out_merged_id) {
    if (!kira_bpe_ctx_valid(ctx)) {
        return KIRA_BPE_ERR_ARGS;
    }

    if (left_id >= ctx->next_id || right_id >= ctx->next_id ||
        left_id >= KIRA_BPE_MAX_VOCAB || right_id >= KIRA_BPE_MAX_VOCAB) {
        return KIRA_BPE_ERR_INVALID_TOKEN;
    }

    uint8_t lkind = ctx->vocab[left_id].kind;
    uint8_t rkind = ctx->vocab[right_id].kind;
    bool lvalid = (lkind == (uint8_t)KIRA_BPE_TOK_BYTE ||
                   (lkind == (uint8_t)KIRA_BPE_TOK_MERGE &&
                    kira_bpe_merge_entry_valid(ctx, (uint32_t)ctx->vocab[left_id].aux_index)));
    bool rvalid = (rkind == (uint8_t)KIRA_BPE_TOK_BYTE ||
                   (rkind == (uint8_t)KIRA_BPE_TOK_MERGE &&
                    kira_bpe_merge_entry_valid(ctx, (uint32_t)ctx->vocab[right_id].aux_index)));
    if (!lvalid || !rvalid) {
        return KIRA_BPE_ERR_INVALID_TOKEN;
    }

    if (kira_bpe_lookup_merge(ctx, left_id, right_id) != KIRA_BPE_HASH_EMPTY) {
        return KIRA_BPE_ERR_DUPLICATE;
    }

    if (ctx->num_merges >= KIRA_BPE_MAX_MERGES ||
        ctx->next_id >= KIRA_BPE_MAX_VOCAB) {
        return KIRA_BPE_ERR_FULL;
    }

    uint32_t midx = ctx->num_merges;
    kira_bpe_id_t merged_id = ctx->next_id;

    uint32_t slot = kira_bpe_hash_pair(left_id, right_id);
    bool inserted = false;
    for (uint32_t probe = 0; probe < KIRA_BPE_HASH_SIZE; ++probe) {
        uint32_t pos = (slot + probe) & (KIRA_BPE_HASH_SIZE - 1U);
        if (ctx->pair_hash[pos] == KIRA_BPE_HASH_EMPTY) {
            ctx->pair_hash[pos] = midx;
            inserted = true;
            break;
        }
    }
    if (!inserted) {
        return KIRA_BPE_ERR_FULL;
    }

    ctx->merges[midx].left_id = left_id;
    ctx->merges[midx].right_id = right_id;
    ctx->merges[midx].merged_id = merged_id;
    ctx->merges[midx].rank = rank;

    ctx->vocab[merged_id].kind = (uint8_t)KIRA_BPE_TOK_MERGE;
    ctx->vocab[merged_id].byte_val = 0U;
    ctx->vocab[merged_id].aux_index = (uint16_t)midx;

    ctx->num_merges++;
    ctx->next_id++;

    if (out_merged_id != NULL) {
        *out_merged_id = merged_id;
    }
    return KIRA_BPE_OK;
}

/*
 * Check whether any registered special token matches at `ptr` (up to `rem` bytes).
 * Uses longest-match precedence when multiple special tokens share a prefix.
 * Returns 1 on match, 0 on no match, or KIRA_BPE_ERR_INVALID_TOKEN if a special
 * table entry is corrupted.
 */
static int kira_bpe_match_special_at(const kira_bpe_ctx_t *ctx,
                                     const char *ptr,
                                     size_t rem,
                                     kira_bpe_id_t *out_id,
                                     size_t *out_len) {
    size_t best_len = 0U;
    kira_bpe_id_t best_id = 0U;
    uint32_t nspec = ctx->num_specials;
    if (nspec > KIRA_BPE_MAX_SPECIALS) {
        return KIRA_BPE_ERR_INVALID_TOKEN;
    }

    for (uint32_t i = 0; i < nspec; ++i) {
        if (!kira_bpe_special_entry_valid(ctx, i)) {
            return KIRA_BPE_ERR_INVALID_TOKEN;
        }
        size_t slen = (size_t)ctx->specials[i].len;
        if (slen <= rem && slen > best_len &&
            memcmp(ptr, ctx->specials[i].text, slen) == 0) {
            best_len = slen;
            best_id = ctx->specials[i].id;
        }
    }

    if (best_len > 0U) {
        *out_id = best_id;
        *out_len = best_len;
        return 1;
    }
    return 0;
}

/*
 * Apply priority-ordered BPE merges to a plain byte span `span[0..span_len)`
 * within a bounded merge-iteration budget (`max_iters`) and append the
 * resulting token IDs to `out_ids` starting at `*out_count`.
 */
static int kira_bpe_encode_span(const kira_bpe_ctx_t *ctx,
                                const char *span,
                                size_t span_len,
                                kira_bpe_id_t *out_ids,
                                size_t max_ids,
                                size_t *out_count) {
    if (span_len == 0U) {
        return KIRA_BPE_OK;
    }
    if (ctx == NULL || span == NULL || out_ids == NULL || out_count == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }

    kira_bpe_id_t stack_buf[KIRA_BPE_STACK_WORK_CAP];
    kira_bpe_id_t *work = stack_buf;
    bool heap_alloc = false;

    if (span_len > KIRA_BPE_STACK_WORK_CAP) {
        if (span_len > SIZE_MAX / sizeof(kira_bpe_id_t)) {
            return KIRA_BPE_ERR_OVERFLOW;
        }
        work = (kira_bpe_id_t *)malloc(span_len * sizeof(kira_bpe_id_t));
        if (work == NULL) {
            return KIRA_BPE_ERR_NOMEM;
        }
        heap_alloc = true;
    }

    for (size_t i = 0; i < span_len; ++i) {
        work[i] = (kira_bpe_id_t)(uint8_t)span[i];
    }

    size_t cur_len = span_len;

    if (ctx->num_merges > 0U) {
        size_t max_iters = KIRA_BPE_MAX_MERGE_ITERS;
        if (span_len < max_iters) {
            max_iters = span_len;
        }
        size_t ops_budget_iters = (size_t)KIRA_BPE_MAX_MERGE_OPS / span_len;
        if (ops_budget_iters < 1U) {
            ops_budget_iters = 1U;
        }
        if (ops_budget_iters < max_iters) {
            max_iters = ops_budget_iters;
        }

        for (size_t iter = 0U; cur_len >= 2U && iter < max_iters; ++iter) {
            uint32_t best_rank = UINT32_MAX;
            size_t best_pos = SIZE_MAX;
            kira_bpe_id_t best_merged = 0U;
            bool found = false;

            for (size_t i = 0; i + 1U < cur_len; ++i) {
                uint32_t midx = kira_bpe_lookup_merge(ctx, work[i], work[i + 1U]);
                if (midx != KIRA_BPE_HASH_EMPTY) {
                    if (!kira_bpe_merge_entry_valid(ctx, midx)) {
                        if (heap_alloc) {
                            free(work);
                        }
                        return KIRA_BPE_ERR_INVALID_TOKEN;
                    }
                    uint32_t r = ctx->merges[midx].rank;
                    if (!found || r < best_rank) {
                        found = true;
                        best_rank = r;
                        best_pos = i;
                        best_merged = ctx->merges[midx].merged_id;
                    }
                }
            }

            if (!found) {
                break;
            }

            /* Merge the leftmost lowest-rank adjacent pair in place. */
            work[best_pos] = best_merged;
            size_t tail = cur_len - best_pos - 2U;
            if (tail > 0U) {
                memmove(&work[best_pos + 1U],
                        &work[best_pos + 2U],
                        tail * sizeof(kira_bpe_id_t));
            }
            cur_len--;
        }
    }

    /* Overflow-safe bounds checks against INT_MAX, size_t byte length, and max_ids. */
    if (*out_count > (size_t)INT_MAX ||
        cur_len > (size_t)INT_MAX - *out_count ||
        cur_len > SIZE_MAX / sizeof(kira_bpe_id_t)) {
        if (heap_alloc) {
            free(work);
        }
        return KIRA_BPE_ERR_OVERFLOW;
    }
    if (*out_count > max_ids || cur_len > max_ids - *out_count) {
        if (heap_alloc) {
            free(work);
        }
        return KIRA_BPE_ERR_BUF_TOO_SMALL;
    }

    memcpy(&out_ids[*out_count], work, cur_len * sizeof(kira_bpe_id_t));
    *out_count += cur_len;

    if (heap_alloc) {
        free(work);
    }
    return KIRA_BPE_OK;
}

int kira_bpe_encode(const kira_bpe_ctx_t *ctx,
                    const char *text,
                    size_t text_len,
                    kira_bpe_id_t *out_ids,
                    size_t max_ids) {
    if (!kira_bpe_ctx_valid(ctx)) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (text_len > 0U && text == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (max_ids > 0U && out_ids == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (text_len == 0U) {
        return 0;
    }
    if (out_ids == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (text_len > (size_t)INT_MAX) {
        return KIRA_BPE_ERR_OVERFLOW;
    }
    if (max_ids == 0U) {
        return KIRA_BPE_ERR_BUF_TOO_SMALL;
    }

    size_t out_count = 0U;
    size_t span_start = 0U;
    size_t pos = 0U;

    while (pos < text_len) {
        kira_bpe_id_t spec_id = 0U;
        size_t spec_len = 0U;
        int match_rc = 0;

        if (ctx->num_specials > 0U) {
            match_rc = kira_bpe_match_special_at(ctx,
                                                 text + pos,
                                                 text_len - pos,
                                                 &spec_id,
                                                 &spec_len);
            if (match_rc < 0) {
                return match_rc;
            }
        }

        if (match_rc > 0) {
            if (spec_len == 0U || spec_len > text_len - pos) {
                return KIRA_BPE_ERR_INVALID_TOKEN;
            }
            if (pos > span_start) {
                int rc = kira_bpe_encode_span(ctx,
                                              text + span_start,
                                              pos - span_start,
                                              out_ids,
                                              max_ids,
                                              &out_count);
                if (rc != KIRA_BPE_OK) {
                    return rc;
                }
            }

            if (out_count >= (size_t)INT_MAX) {
                return KIRA_BPE_ERR_OVERFLOW;
            }
            if (out_count >= max_ids) {
                return KIRA_BPE_ERR_BUF_TOO_SMALL;
            }
            out_ids[out_count++] = spec_id;

            pos += spec_len;
            span_start = pos;
        } else {
            pos++;
        }
    }

    if (pos > span_start) {
        int rc = kira_bpe_encode_span(ctx,
                                      text + span_start,
                                      pos - span_start,
                                      out_ids,
                                      max_ids,
                                      &out_count);
        if (rc != KIRA_BPE_OK) {
            return rc;
        }
    }

    if (out_count > (size_t)INT_MAX) {
        return KIRA_BPE_ERR_OVERFLOW;
    }
    return (int)out_count;
}

int kira_bpe_decode(const kira_bpe_ctx_t *ctx,
                    const kira_bpe_id_t *ids,
                    size_t count,
                    char *out_buf,
                    size_t buf_sz) {
    /* Always NUL-terminate out_buf on entry so every error/truncation path is safe. */
    if (out_buf != NULL && buf_sz > 0U) {
        out_buf[0] = '\0';
    }
    if (!kira_bpe_ctx_valid(ctx) || out_buf == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (count > 0U && ids == NULL) {
        return KIRA_BPE_ERR_ARGS;
    }
    if (buf_sz == 0U) {
        return KIRA_BPE_ERR_BUF_TOO_SMALL;
    }

    size_t out_len = 0U;
    size_t max_bytes = buf_sz - 1U; /* Reserve 1 byte for NUL terminator */
    kira_bpe_id_t stack[KIRA_BPE_DECODE_STACK_MAX];

    for (size_t i = 0; i < count; ++i) {
        size_t sp = 0U;
        stack[sp++] = ids[i];

        while (sp > 0U) {
            kira_bpe_id_t tok = stack[--sp];
            if (tok >= ctx->next_id || tok >= KIRA_BPE_MAX_VOCAB) {
                out_buf[0] = '\0';
                return KIRA_BPE_ERR_INVALID_TOKEN;
            }

            const kira_bpe_vocab_entry_t *ent = &ctx->vocab[tok];
            if (ent->kind == (uint8_t)KIRA_BPE_TOK_BYTE) {
                if (out_len >= (size_t)INT_MAX) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_OVERFLOW;
                }
                if (out_len >= max_bytes) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_BUF_TOO_SMALL;
                }
                out_buf[out_len++] = (char)ent->byte_val;
            } else if (ent->kind == (uint8_t)KIRA_BPE_TOK_SPECIAL) {
                uint32_t sidx = (uint32_t)ent->aux_index;
                if (!kira_bpe_special_entry_valid(ctx, sidx) ||
                    ctx->specials[sidx].id != tok) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_INVALID_TOKEN;
                }
                const kira_bpe_special_t *spec = &ctx->specials[sidx];
                size_t slen = (size_t)spec->len;
                if (slen > (size_t)INT_MAX - out_len) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_OVERFLOW;
                }
                if (slen > max_bytes - out_len) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_BUF_TOO_SMALL;
                }
                memcpy(out_buf + out_len, spec->text, slen);
                out_len += slen;
            } else if (ent->kind == (uint8_t)KIRA_BPE_TOK_MERGE) {
                uint32_t midx = (uint32_t)ent->aux_index;
                if (!kira_bpe_merge_entry_valid(ctx, midx) ||
                    ctx->merges[midx].merged_id != tok) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_INVALID_TOKEN;
                }
                const kira_bpe_merge_t *m = &ctx->merges[midx];
                if (sp > KIRA_BPE_DECODE_STACK_MAX - 2U) {
                    out_buf[0] = '\0';
                    return KIRA_BPE_ERR_OVERFLOW;
                }
                /* Push right first so left is popped and emitted first. */
                stack[sp++] = m->right_id;
                stack[sp++] = m->left_id;
            } else {
                out_buf[0] = '\0';
                return KIRA_BPE_ERR_INVALID_TOKEN;
            }
        }
    }

    if (out_len > (size_t)INT_MAX) {
        out_buf[0] = '\0';
        return KIRA_BPE_ERR_OVERFLOW;
    }

    out_buf[out_len] = '\0';
    return (int)out_len;
}

bool kira_bpe_utf8_valid_strict(const uint8_t *buf, size_t len) {
    if (len == 0U) {
        return true;
    }
    if (buf == NULL) {
        return false;
    }

    size_t i = 0U;
    while (i < len) {
        uint8_t b0 = buf[i];

        if (b0 <= 0x7FU) {
            /* 1-byte ASCII (U+0000..U+007F) */
            i += 1U;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            /* 2-byte sequence (U+0080..U+07FF); rejects overlong 0xC0..0xC1 */
            if (len - i < 2U) {
                return false;
            }
            if ((buf[i + 1U] & 0xC0U) != 0x80U) {
                return false;
            }
            i += 2U;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            /* 3-byte sequence (U+0800..U+FFFF excluding U+D800..U+DFFF) */
            if (len - i < 3U) {
                return false;
            }
            uint8_t b1 = buf[i + 1U];
            uint8_t b2 = buf[i + 2U];
            if ((b2 & 0xC0U) != 0x80U) {
                return false;
            }
            if (b0 == 0xE0U) {
                /* Reject overlong encodings below U+0800 */
                if (b1 < 0xA0U || b1 > 0xBFU) {
                    return false;
                }
            } else if (b0 == 0xEDU) {
                /* Reject UTF-16 surrogates U+D800..U+DFFF */
                if (b1 < 0x80U || b1 > 0x9FU) {
                    return false;
                }
            } else {
                if ((b1 & 0xC0U) != 0x80U) {
                    return false;
                }
            }
            i += 3U;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            /* 4-byte sequence (U+10000..U+10FFFF) */
            if (len - i < 4U) {
                return false;
            }
            uint8_t b1 = buf[i + 1U];
            uint8_t b2 = buf[i + 2U];
            uint8_t b3 = buf[i + 3U];
            if ((b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
                return false;
            }
            if (b0 == 0xF0U) {
                /* Reject overlong encodings below U+10000 */
                if (b1 < 0x90U || b1 > 0xBFU) {
                    return false;
                }
            } else if (b0 == 0xF4U) {
                /* Reject code points above U+10FFFF */
                if (b1 < 0x80U || b1 > 0x8FU) {
                    return false;
                }
            } else {
                if ((b1 & 0xC0U) != 0x80U) {
                    return false;
                }
            }
            i += 4U;
        } else {
            /* Stray continuation (0x80..0xBF), overlong lead (0xC0..0xC1), or >U+10FFFF (0xF5..0xFF) */
            return false;
        }
    }

    return true;
}
