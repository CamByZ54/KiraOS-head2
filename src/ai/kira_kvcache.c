#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_kvcache.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/*
 * KiraOS v0.1.0-alpha — KiraAI Paged KV-Cache Block Allocator & Prefix-Sharing Manager
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#define KVC_FNV1A_OFFSET_BASIS 14695981039346656037ULL
#define KVC_FNV1A_PRIME        1099511628211ULL

typedef struct kira_kvc_block {
    uint32_t id;
    uint32_t refcount;
    uint32_t num_tokens;
    uint64_t prefix_hash;
    uint64_t parent_hash;
    bool     is_cached;
    bool     in_clean_free;
    bool     in_lru;
    uint32_t list_prev; /* Intrusive link for clean-free list OR LRU list */
    uint32_t list_next;
    uint32_t hash_prev; /* Intrusive link for prefix hash table bucket    */
    uint32_t hash_next;
} kira_kvc_block_t;

typedef struct kira_kvc_seq {
    bool      active;
    uint32_t  seq_id;
    uint32_t *blocks;
    uint32_t  num_blocks;
    uint32_t  cap_blocks;
    uint32_t  num_tokens;
    bool      prefix_pinned;
    uint32_t  pinned_prefix_tokens;
    uint32_t  ctx_limit_tokens;
} kira_kvc_seq_t;

struct kira_kvc_ctx {
    uint32_t num_blocks;
    uint32_t block_size_tokens;
    size_t   bytes_per_block;
    uint32_t max_sequences;
    bool     enable_prefix_cache;
    bool     allocate_backing_memory;

    kira_kvc_block_t *blocks;
    int32_t          *token_arena; /* num_blocks * block_size_tokens */
    uint8_t          *kv_arena;    /* num_blocks * bytes_per_block (optional) */
    kira_huge_buf_t   kv_arena_buf;
    int32_t          *scratch_tokens; /* block_size_tokens scratch buffer */

    /* Clean free list (uncached, refcount == 0) */
    uint32_t clean_free_head;
    uint32_t clean_free_tail;
    uint32_t clean_free_count;

    /* LRU evictable list (cached, refcount == 0; head = LRU, tail = MRU) */
    uint32_t lru_head;
    uint32_t lru_tail;
    uint32_t lru_count;

    /* Prefix-cache hash table (intrusive chaining) */
    uint32_t *hash_buckets;
    uint32_t  hash_bucket_count;
    uint32_t  hash_bucket_mask;

    /* Sequences */
    kira_kvc_seq_t *seqs;
    uint32_t        active_sequences;
    uint32_t        next_seq_id;

    /* Bound KV tensor layout for consistent (num_layers, kv_dim) validation */
    bool     kv_layout_bound;
    uint32_t kv_num_layers;
    uint32_t kv_dim;

    /* Pool counters & telemetry */
    uint32_t used_count;
    uint32_t shared_count;
    uint32_t cached_count;
    uint64_t total_extra_refs; /* Sum of (refcount - 1) for refcount > 1 */
    uint64_t prefix_lookups;
    uint64_t prefix_hits;
    uint64_t prefix_misses;
    uint64_t cow_copies;
    uint64_t evictions;
};

/* ---------- Internal Helpers ---------- */

static void kvc_secure_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0U) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

static bool kvc_mul_overflow_size(size_t a, size_t b, size_t *out) {
    if (a != 0U && b > SIZE_MAX / a) {
        return true;
    }
    *out = a * b;
    return false;
}

static bool kvc_add_overflow_size(size_t a, size_t b, size_t *out) {
    if (b > SIZE_MAX - a) {
        return true;
    }
    *out = a + b;
    return false;
}

static inline int32_t *kvc_block_tokens(const kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || !ctx->token_arena || block_id >= ctx->num_blocks) {
        return NULL;
    }
    size_t offset = 0U;
    if (kvc_mul_overflow_size((size_t)block_id, (size_t)ctx->block_size_tokens, &offset)) {
        return NULL;
    }
    return ctx->token_arena + offset;
}

static inline uint8_t *kvc_block_kv(const kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || !ctx->kv_arena || block_id >= ctx->num_blocks) {
        return NULL;
    }
    size_t offset = 0U;
    if (kvc_mul_overflow_size((size_t)block_id, ctx->bytes_per_block, &offset)) {
        return NULL;
    }
    return ctx->kv_arena + offset;
}

static uint32_t kvc_next_pow2(uint32_t v) {
    if (v <= 16U) {
        return 16U;
    }
    if (v > (1U << 30)) {
        return (1U << 30);
    }
    v--;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    v++;
    return v;
}

static int kvc_compute_kv_slot_offsets(const kira_kvc_ctx_t *ctx,
                                       uint32_t num_layers,
                                       uint32_t layer,
                                       uint32_t pos_in_block,
                                       uint32_t kv_dim,
                                       size_t *out_k_offset,
                                       size_t *out_v_offset,
                                       size_t *out_vec_bytes) {
    if (!ctx || !out_k_offset || !out_v_offset || !out_vec_bytes) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (num_layers == 0U || kv_dim == 0U || ctx->block_size_tokens == 0U ||
        layer >= num_layers || pos_in_block >= ctx->block_size_tokens) {
        return KIRA_KVC_ERR_ARGS;
    }

    size_t required_block_bytes = 0U;
    int rc = kira_kvc_compute_block_bytes(num_layers, ctx->block_size_tokens,
                                          kv_dim, &required_block_bytes);
    if (rc != KIRA_KVC_OK) {
        return rc;
    }
    if (required_block_bytes > ctx->bytes_per_block) {
        return KIRA_KVC_ERR_ARGS;
    }

    size_t vec_bytes = 0U;
    size_t pair_bytes = 0U;
    size_t layer_base_tokens = 0U;
    size_t slot_idx = 0U;
    size_t k_offset = 0U;
    size_t v_offset = 0U;

    if (kvc_mul_overflow_size((size_t)kv_dim, sizeof(float), &vec_bytes) ||
        kvc_mul_overflow_size(vec_bytes, 2U, &pair_bytes) ||
        kvc_mul_overflow_size((size_t)layer, (size_t)ctx->block_size_tokens, &layer_base_tokens) ||
        kvc_add_overflow_size(layer_base_tokens, (size_t)pos_in_block, &slot_idx) ||
        kvc_mul_overflow_size(slot_idx, pair_bytes, &k_offset) ||
        kvc_add_overflow_size(k_offset, vec_bytes, &v_offset)) {
        return KIRA_KVC_ERR_OVERFLOW;
    }

    if (k_offset > ctx->bytes_per_block || vec_bytes > ctx->bytes_per_block - k_offset ||
        v_offset > ctx->bytes_per_block || vec_bytes > ctx->bytes_per_block - v_offset) {
        return KIRA_KVC_ERR_ARGS;
    }

    *out_k_offset = k_offset;
    *out_v_offset = v_offset;
    *out_vec_bytes = vec_bytes;
    return KIRA_KVC_OK;
}

/* ---------- FNV-1a 64-bit Chained Prefix Hashing ---------- */

uint64_t kira_kvc_fnv1a_prefix_hash(uint64_t parent_hash,
                                    const int32_t *token_ids,
                                    uint32_t count) {
    uint64_t h = KVC_FNV1A_OFFSET_BASIS;

    /* Mix 8 bytes of parent_hash in little-endian order */
    for (unsigned i = 0U; i < 8U; ++i) {
        uint8_t byte = (uint8_t)((parent_hash >> (i * 8U)) & 0xFFU);
        h ^= (uint64_t)byte;
        h *= KVC_FNV1A_PRIME;
    }

    if (token_ids != NULL) {
        for (uint32_t t = 0U; t < count; ++t) {
            uint32_t v = (uint32_t)token_ids[t];
            for (unsigned b = 0U; b < 4U; ++b) {
                uint8_t byte = (uint8_t)((v >> (b * 8U)) & 0xFFU);
                h ^= (uint64_t)byte;
                h *= KVC_FNV1A_PRIME;
            }
        }
    }

    return h;
}

/* ---------- Intrusive Clean-Free & LRU List Operations ---------- */

static void kvc_lru_remove(kira_kvc_ctx_t *ctx, uint32_t block_id);
static void kvc_clean_free_remove(kira_kvc_ctx_t *ctx, uint32_t block_id);

static void kvc_clean_free_push_tail(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (blk->in_clean_free) {
        return;
    }
    if (blk->in_lru) {
        kvc_lru_remove(ctx, block_id);
    }
    blk->in_clean_free = true;
    blk->in_lru = false;
    blk->list_prev = ctx->clean_free_tail;
    blk->list_next = KIRA_KVC_INVALID_ID;
    if (ctx->clean_free_tail != KIRA_KVC_INVALID_ID &&
        ctx->clean_free_tail < ctx->num_blocks) {
        ctx->blocks[ctx->clean_free_tail].list_next = block_id;
    } else {
        ctx->clean_free_head = block_id;
    }
    ctx->clean_free_tail = block_id;
    ctx->clean_free_count++;
}

static void kvc_clean_free_remove(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (!blk->in_clean_free) {
        return;
    }
    if (blk->list_prev != KIRA_KVC_INVALID_ID && blk->list_prev < ctx->num_blocks) {
        ctx->blocks[blk->list_prev].list_next = blk->list_next;
    } else {
        ctx->clean_free_head = blk->list_next;
    }
    if (blk->list_next != KIRA_KVC_INVALID_ID && blk->list_next < ctx->num_blocks) {
        ctx->blocks[blk->list_next].list_prev = blk->list_prev;
    } else {
        ctx->clean_free_tail = blk->list_prev;
    }
    blk->list_prev = KIRA_KVC_INVALID_ID;
    blk->list_next = KIRA_KVC_INVALID_ID;
    blk->in_clean_free = false;
    if (ctx->clean_free_count > 0U) {
        ctx->clean_free_count--;
    }
}

static void kvc_lru_push_tail(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (blk->in_lru) {
        return;
    }
    if (blk->in_clean_free) {
        kvc_clean_free_remove(ctx, block_id);
    }
    blk->in_lru = true;
    blk->in_clean_free = false;
    blk->list_prev = ctx->lru_tail;
    blk->list_next = KIRA_KVC_INVALID_ID;
    if (ctx->lru_tail != KIRA_KVC_INVALID_ID && ctx->lru_tail < ctx->num_blocks) {
        ctx->blocks[ctx->lru_tail].list_next = block_id;
    } else {
        ctx->lru_head = block_id;
    }
    ctx->lru_tail = block_id;
    ctx->lru_count++;
}

static void kvc_lru_remove(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (!blk->in_lru) {
        return;
    }
    if (blk->list_prev != KIRA_KVC_INVALID_ID && blk->list_prev < ctx->num_blocks) {
        ctx->blocks[blk->list_prev].list_next = blk->list_next;
    } else {
        ctx->lru_head = blk->list_next;
    }
    if (blk->list_next != KIRA_KVC_INVALID_ID && blk->list_next < ctx->num_blocks) {
        ctx->blocks[blk->list_next].list_prev = blk->list_prev;
    } else {
        ctx->lru_tail = blk->list_prev;
    }
    blk->list_prev = KIRA_KVC_INVALID_ID;
    blk->list_next = KIRA_KVC_INVALID_ID;
    blk->in_lru = false;
    if (ctx->lru_count > 0U) {
        ctx->lru_count--;
    }
}

/* ---------- Prefix-Cache Hash Table Operations ---------- */

static uint32_t kvc_hash_lookup(const kira_kvc_ctx_t *ctx,
                                uint64_t prefix_hash,
                                uint64_t parent_hash,
                                const int32_t *tokens) {
    if (!ctx || !ctx->hash_buckets || !tokens || ctx->hash_bucket_count == 0U) {
        return KIRA_KVC_INVALID_ID;
    }
    uint32_t bucket = (uint32_t)(prefix_hash & (uint64_t)ctx->hash_bucket_mask);
    uint32_t cur = ctx->hash_buckets[bucket];
    size_t tok_bytes = 0U;
    if (kvc_mul_overflow_size((size_t)ctx->block_size_tokens, sizeof(int32_t), &tok_bytes)) {
        return KIRA_KVC_INVALID_ID;
    }

    uint32_t steps = 0U;
    while (cur != KIRA_KVC_INVALID_ID && cur < ctx->num_blocks && steps < ctx->num_blocks) {
        steps++;
        const kira_kvc_block_t *blk = &ctx->blocks[cur];
        const int32_t *blk_toks = kvc_block_tokens(ctx, cur);
        if (blk->is_cached &&
            blk->prefix_hash == prefix_hash &&
            blk->parent_hash == parent_hash &&
            blk->num_tokens == ctx->block_size_tokens &&
            blk_toks != NULL &&
            memcmp(blk_toks, tokens, tok_bytes) == 0) {
            return cur;
        }
        cur = blk->hash_next;
    }
    return KIRA_KVC_INVALID_ID;
}

static void kvc_hash_insert(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || !ctx->hash_buckets || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (blk->is_cached) {
        return;
    }
    uint32_t bucket = (uint32_t)(blk->prefix_hash & (uint64_t)ctx->hash_bucket_mask);
    uint32_t head = ctx->hash_buckets[bucket];

    blk->hash_prev = KIRA_KVC_INVALID_ID;
    blk->hash_next = head;
    if (head != KIRA_KVC_INVALID_ID && head < ctx->num_blocks) {
        ctx->blocks[head].hash_prev = block_id;
    }
    ctx->hash_buckets[bucket] = block_id;
    blk->is_cached = true;
    ctx->cached_count++;
}

static void kvc_hash_remove(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || !ctx->hash_buckets || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (!blk->is_cached) {
        return;
    }
    uint32_t bucket = (uint32_t)(blk->prefix_hash & (uint64_t)ctx->hash_bucket_mask);

    if (blk->hash_prev != KIRA_KVC_INVALID_ID && blk->hash_prev < ctx->num_blocks) {
        ctx->blocks[blk->hash_prev].hash_next = blk->hash_next;
    } else {
        ctx->hash_buckets[bucket] = blk->hash_next;
    }
    if (blk->hash_next != KIRA_KVC_INVALID_ID && blk->hash_next < ctx->num_blocks) {
        ctx->blocks[blk->hash_next].hash_prev = blk->hash_prev;
    }
    blk->hash_prev = KIRA_KVC_INVALID_ID;
    blk->hash_next = KIRA_KVC_INVALID_ID;
    blk->is_cached = false;
    if (ctx->cached_count > 0U) {
        ctx->cached_count--;
    }
}

/* ---------- Physical Block Reference & Allocation ---------- */

static void kvc_acquire_block(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (blk->refcount == UINT32_MAX) {
        return;
    }
    if (blk->refcount == 0U) {
        if (blk->in_lru) {
            kvc_lru_remove(ctx, block_id);
        } else if (blk->in_clean_free) {
            kvc_clean_free_remove(ctx, block_id);
        }
        ctx->used_count++;
    } else if (blk->refcount == 1U) {
        ctx->shared_count++;
        ctx->total_extra_refs++;
    } else {
        ctx->total_extra_refs++;
    }
    blk->refcount++;
}

static void kvc_release_block(kira_kvc_ctx_t *ctx, uint32_t block_id) {
    if (!ctx || block_id >= ctx->num_blocks) {
        return;
    }
    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    if (blk->refcount == 0U) {
        return;
    }
    if (blk->refcount > 2U) {
        if (ctx->total_extra_refs > 0ULL) {
            ctx->total_extra_refs--;
        }
    } else if (blk->refcount == 2U) {
        if (ctx->shared_count > 0U) {
            ctx->shared_count--;
        }
        if (ctx->total_extra_refs > 0ULL) {
            ctx->total_extra_refs--;
        }
    }
    blk->refcount--;

    if (blk->refcount == 0U) {
        if (ctx->used_count > 0U) {
            ctx->used_count--;
        }
        if (blk->is_cached) {
            kvc_lru_push_tail(ctx, block_id);
        } else {
            blk->num_tokens = 0U;
            blk->prefix_hash = 0ULL;
            blk->parent_hash = 0ULL;
            kvc_clean_free_push_tail(ctx, block_id);
        }
    }
}

static uint32_t kvc_alloc_fresh_block(kira_kvc_ctx_t *ctx) {
    if (!ctx) {
        return KIRA_KVC_INVALID_ID;
    }
    uint32_t block_id = KIRA_KVC_INVALID_ID;

    if (ctx->clean_free_head != KIRA_KVC_INVALID_ID &&
        ctx->clean_free_head < ctx->num_blocks) {
        block_id = ctx->clean_free_head;
        kvc_clean_free_remove(ctx, block_id);
    } else if (ctx->lru_head != KIRA_KVC_INVALID_ID &&
               ctx->lru_head < ctx->num_blocks) {
        block_id = ctx->lru_head;
        kvc_lru_remove(ctx, block_id);
        kvc_hash_remove(ctx, block_id);
        ctx->evictions++;
    } else {
        return KIRA_KVC_INVALID_ID;
    }

    kira_kvc_block_t *blk = &ctx->blocks[block_id];
    blk->num_tokens = 0U;
    blk->prefix_hash = 0ULL;
    blk->parent_hash = 0ULL;
    blk->refcount = 1U;
    ctx->used_count++;

    uint8_t *kv = kvc_block_kv(ctx, block_id);
    if (kv != NULL) {
        memset(kv, 0, ctx->bytes_per_block);
    }

    return block_id;
}

/* ---------- Sequence Helpers ---------- */

static kira_kvc_seq_t *kvc_find_seq(const kira_kvc_ctx_t *ctx, uint32_t seq_id) {
    if (!ctx || seq_id == 0U || seq_id == KIRA_KVC_INVALID_ID) {
        return NULL;
    }
    for (uint32_t i = 0U; i < ctx->max_sequences; ++i) {
        if (ctx->seqs[i].active && ctx->seqs[i].seq_id == seq_id) {
            return &ctx->seqs[i];
        }
    }
    return NULL;
}

static int kvc_seq_reserve_blocks(kira_kvc_seq_t *seq, uint32_t needed_blocks) {
    if (needed_blocks <= seq->cap_blocks) {
        return KIRA_KVC_OK;
    }
    uint32_t new_cap = seq->cap_blocks == 0U ? 8U : seq->cap_blocks;
    while (new_cap < needed_blocks) {
        if (new_cap > (UINT32_MAX / 2U)) {
            new_cap = needed_blocks;
            break;
        }
        new_cap *= 2U;
    }
    size_t alloc_bytes = 0U;
    if (kvc_mul_overflow_size((size_t)new_cap, sizeof(uint32_t), &alloc_bytes)) {
        return KIRA_KVC_ERR_NOMEM;
    }
    uint32_t *grown = (uint32_t *)realloc(seq->blocks, alloc_bytes);
    if (!grown) {
        return KIRA_KVC_ERR_NOMEM;
    }
    seq->blocks = grown;
    seq->cap_blocks = new_cap;
    return KIRA_KVC_OK;
}

static uint64_t kvc_parent_hash_for_logical_block(const kira_kvc_ctx_t *ctx,
                                                  const kira_kvc_seq_t *seq,
                                                  uint32_t logical_idx) {
    if (!ctx || !seq || !seq->blocks || logical_idx == 0U || logical_idx > seq->num_blocks) {
        return 0ULL;
    }
    uint32_t prev_phys = seq->blocks[logical_idx - 1U];
    if (prev_phys >= ctx->num_blocks) {
        return 0ULL;
    }
    return ctx->blocks[prev_phys].prefix_hash;
}

/*
 * Ensure logical_idx in seq points to a private, uncached physical block
 * (refcount == 1 && !is_cached). Performs Copy-on-Write if shared or cached.
 */
static int kvc_cow_block(kira_kvc_ctx_t *ctx,
                         kira_kvc_seq_t *seq,
                         uint32_t logical_idx) {
    if (!ctx || !seq || !seq->blocks || logical_idx >= seq->num_blocks) {
        return KIRA_KVC_ERR_STATE;
    }
    uint32_t old_id = seq->blocks[logical_idx];
    if (old_id >= ctx->num_blocks) {
        return KIRA_KVC_ERR_STATE;
    }
    kira_kvc_block_t *old_blk = &ctx->blocks[old_id];

    if (old_blk->refcount == 1U && !old_blk->is_cached) {
        return KIRA_KVC_OK;
    }
    if (old_blk->num_tokens > ctx->block_size_tokens) {
        return KIRA_KVC_ERR_STATE;
    }

    uint32_t new_id = kvc_alloc_fresh_block(ctx);
    if (new_id == KIRA_KVC_INVALID_ID) {
        return KIRA_KVC_ERR_OOM;
    }

    kira_kvc_block_t *new_blk = &ctx->blocks[new_id];
    new_blk->num_tokens = old_blk->num_tokens;
    new_blk->parent_hash = old_blk->parent_hash;
    new_blk->prefix_hash = old_blk->prefix_hash;

    if (old_blk->num_tokens > 0U) {
        int32_t *dst_toks = kvc_block_tokens(ctx, new_id);
        const int32_t *src_toks = kvc_block_tokens(ctx, old_id);
        if (dst_toks != NULL && src_toks != NULL) {
            memcpy(dst_toks, src_toks, (size_t)old_blk->num_tokens * sizeof(int32_t));
        }
    }
    if (ctx->kv_arena != NULL) {
        uint8_t *dst_kv = kvc_block_kv(ctx, new_id);
        const uint8_t *src_kv = kvc_block_kv(ctx, old_id);
        if (dst_kv != NULL && src_kv != NULL) {
            memcpy(dst_kv, src_kv, ctx->bytes_per_block);
        }
    }

    kvc_release_block(ctx, old_id);
    seq->blocks[logical_idx] = new_id;
    ctx->cow_copies++;
    return KIRA_KVC_OK;
}

/* ---------- Public API Implementation ---------- */

void kira_kvc_config_default(kira_kvc_config_t *cfg,
                             uint32_t num_blocks,
                             uint32_t block_size_tokens,
                             size_t bytes_per_block) {
    if (!cfg) {
        return;
    }
    cfg->num_blocks = num_blocks;
    cfg->block_size_tokens = block_size_tokens > 0U
                                 ? block_size_tokens
                                 : KIRA_KVC_DEFAULT_BLOCK_TOKENS;
    cfg->bytes_per_block = bytes_per_block;
    cfg->max_sequences = KIRA_KVC_DEFAULT_MAX_SEQUENCES;
    cfg->enable_prefix_cache = true;
    cfg->allocate_backing_memory = true;
}

int kira_kvc_compute_tensor_bytes(uint32_t num_layers,
                                  uint32_t max_seq_len,
                                  uint32_t kv_dim,
                                  size_t elem_size,
                                  size_t *out_bytes) {
    if (!out_bytes || num_layers == 0U || max_seq_len == 0U ||
        kv_dim == 0U || elem_size == 0U) {
        return KIRA_KVC_ERR_ARGS;
    }

    size_t prod = 0U;
    if (kvc_mul_overflow_size((size_t)num_layers, (size_t)max_seq_len, &prod) ||
        kvc_mul_overflow_size(prod, (size_t)kv_dim, &prod) ||
        kvc_mul_overflow_size(prod, 2U, &prod) ||
        kvc_mul_overflow_size(prod, elem_size, &prod)) {
        return KIRA_KVC_ERR_OVERFLOW;
    }

    *out_bytes = prod;
    return KIRA_KVC_OK;
}

int kira_kvc_compute_block_bytes(uint32_t num_layers,
                                 uint32_t block_size_tokens,
                                 uint32_t kv_dim,
                                 size_t *out_bytes_per_block) {
    return kira_kvc_compute_tensor_bytes(num_layers, block_size_tokens,
                                         kv_dim, sizeof(float),
                                         out_bytes_per_block);
}

kira_kvc_ctx_t *kira_kvc_create(const kira_kvc_config_t *cfg) {
    if (!cfg ||
        cfg->num_blocks == 0U ||
        cfg->num_blocks >= KIRA_KVC_INVALID_ID ||
        cfg->block_size_tokens == 0U ||
        cfg->block_size_tokens >= KIRA_KVC_INVALID_ID ||
        cfg->bytes_per_block == 0U ||
        cfg->max_sequences >= KIRA_KVC_INVALID_ID) {
        return NULL;
    }

    size_t total_kv_bytes = 0U;
    if (kvc_mul_overflow_size((size_t)cfg->num_blocks, cfg->bytes_per_block, &total_kv_bytes)) {
        return NULL;
    }

    size_t total_token_slots = 0U;
    size_t total_token_bytes = 0U;
    size_t blocks_bytes = 0U;
    size_t scratch_bytes = 0U;
    if (kvc_mul_overflow_size((size_t)cfg->num_blocks, (size_t)cfg->block_size_tokens, &total_token_slots) ||
        kvc_mul_overflow_size(total_token_slots, sizeof(int32_t), &total_token_bytes) ||
        kvc_mul_overflow_size((size_t)cfg->num_blocks, sizeof(kira_kvc_block_t), &blocks_bytes) ||
        kvc_mul_overflow_size((size_t)cfg->block_size_tokens, sizeof(int32_t), &scratch_bytes)) {
        return NULL;
    }

    uint32_t max_seqs = cfg->max_sequences > 0U
                            ? cfg->max_sequences
                            : KIRA_KVC_DEFAULT_MAX_SEQUENCES;

    /* Hash table sized to next power-of-two >= 2 * num_blocks for low load factor */
    uint32_t target_buckets = cfg->num_blocks > (UINT32_MAX / 2U)
                                  ? (1U << 30)
                                  : (cfg->num_blocks * 2U);
    uint32_t hash_bucket_count = kvc_next_pow2(target_buckets);

    size_t hash_bucket_bytes = 0U;
    size_t seqs_bytes = 0U;
    if (kvc_mul_overflow_size((size_t)hash_bucket_count, sizeof(uint32_t), &hash_bucket_bytes) ||
        kvc_mul_overflow_size((size_t)max_seqs, sizeof(kira_kvc_seq_t), &seqs_bytes)) {
        return NULL;
    }
    (void)total_token_bytes;
    (void)blocks_bytes;
    (void)scratch_bytes;
    (void)seqs_bytes;

    kira_kvc_ctx_t *ctx = (kira_kvc_ctx_t *)calloc(1U, sizeof(kira_kvc_ctx_t));
    if (!ctx) {
        return NULL;
    }

    ctx->num_blocks = cfg->num_blocks;
    ctx->block_size_tokens = cfg->block_size_tokens;
    ctx->bytes_per_block = cfg->bytes_per_block;
    ctx->max_sequences = max_seqs;
    ctx->enable_prefix_cache = cfg->enable_prefix_cache;
    ctx->allocate_backing_memory = cfg->allocate_backing_memory;

    ctx->clean_free_head = KIRA_KVC_INVALID_ID;
    ctx->clean_free_tail = KIRA_KVC_INVALID_ID;
    ctx->lru_head = KIRA_KVC_INVALID_ID;
    ctx->lru_tail = KIRA_KVC_INVALID_ID;
    ctx->next_seq_id = 1U;

    ctx->hash_bucket_count = hash_bucket_count;
    ctx->hash_bucket_mask = ctx->hash_bucket_count - 1U;

    ctx->blocks = (kira_kvc_block_t *)calloc(cfg->num_blocks, sizeof(kira_kvc_block_t));
    if (!ctx->blocks) {
        kira_kvc_destroy(ctx);
        return NULL;
    }
    ctx->token_arena = (int32_t *)calloc(total_token_slots, sizeof(int32_t));
    if (!ctx->token_arena) {
        kira_kvc_destroy(ctx);
        return NULL;
    }
    ctx->scratch_tokens = (int32_t *)calloc(cfg->block_size_tokens, sizeof(int32_t));
    if (!ctx->scratch_tokens) {
        kira_kvc_destroy(ctx);
        return NULL;
    }
    ctx->hash_buckets = (uint32_t *)malloc(hash_bucket_bytes);
    if (!ctx->hash_buckets) {
        kira_kvc_destroy(ctx);
        return NULL;
    }
    ctx->seqs = (kira_kvc_seq_t *)calloc(max_seqs, sizeof(kira_kvc_seq_t));
    if (!ctx->seqs) {
        kira_kvc_destroy(ctx);
        return NULL;
    }

    if (cfg->allocate_backing_memory) {
        if (!kira_huge_alloc(total_kv_bytes, true, &ctx->kv_arena_buf)) {
            kira_kvc_destroy(ctx);
            return NULL;
        }
        ctx->kv_arena = (uint8_t *)ctx->kv_arena_buf.ptr;
    }

    for (uint32_t i = 0U; i < ctx->hash_bucket_count; ++i) {
        ctx->hash_buckets[i] = KIRA_KVC_INVALID_ID;
    }

    for (uint32_t i = 0U; i < cfg->num_blocks; ++i) {
        ctx->blocks[i].id = i;
        ctx->blocks[i].list_prev = KIRA_KVC_INVALID_ID;
        ctx->blocks[i].list_next = KIRA_KVC_INVALID_ID;
        ctx->blocks[i].hash_prev = KIRA_KVC_INVALID_ID;
        ctx->blocks[i].hash_next = KIRA_KVC_INVALID_ID;
        kvc_clean_free_push_tail(ctx, i);
    }

    return ctx;
}

void kira_kvc_destroy(kira_kvc_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->seqs) {
        for (uint32_t i = 0U; i < ctx->max_sequences; ++i) {
            free(ctx->seqs[i].blocks);
        }
        free(ctx->seqs);
    }
    free(ctx->hash_buckets);
    free(ctx->scratch_tokens);
    kira_huge_free(&ctx->kv_arena_buf);
    ctx->kv_arena = NULL;
    free(ctx->token_arena);
    free(ctx->blocks);
    free(ctx);
}

int kira_kvc_seq_create(kira_kvc_ctx_t *ctx, uint32_t *out_seq_id) {
    if (!ctx || !out_seq_id) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (ctx->active_sequences >= ctx->max_sequences) {
        return KIRA_KVC_ERR_LIMIT;
    }

    for (uint32_t i = 0U; i < ctx->max_sequences; ++i) {
        if (!ctx->seqs[i].active) {
            uint32_t id = 0U;
            bool found_id = false;
            for (uint32_t tries = 0U; tries <= ctx->max_sequences; ++tries) {
                id = ctx->next_seq_id++;
                if (id == 0U || id == KIRA_KVC_INVALID_ID) {
                    ctx->next_seq_id = 1U;
                    id = ctx->next_seq_id++;
                }
                if (kvc_find_seq(ctx, id) == NULL) {
                    found_id = true;
                    break;
                }
            }
            if (!found_id) {
                return KIRA_KVC_ERR_LIMIT;
            }
            ctx->seqs[i].active = true;
            ctx->seqs[i].seq_id = id;
            ctx->seqs[i].blocks = NULL;
            ctx->seqs[i].num_blocks = 0U;
            ctx->seqs[i].cap_blocks = 0U;
            ctx->seqs[i].num_tokens = 0U;
            ctx->seqs[i].prefix_pinned = false;
            ctx->seqs[i].pinned_prefix_tokens = 0U;
            ctx->seqs[i].ctx_limit_tokens = 0U;
            ctx->active_sequences++;
            *out_seq_id = id;
            return KIRA_KVC_OK;
        }
    }

    return KIRA_KVC_ERR_LIMIT;
}

int kira_kvc_seq_fork(kira_kvc_ctx_t *ctx,
                      uint32_t src_seq_id,
                      uint32_t *out_dst_seq_id) {
    if (!ctx || !out_dst_seq_id) {
        return KIRA_KVC_ERR_ARGS;
    }

    kira_kvc_seq_t *src = kvc_find_seq(ctx, src_seq_id);
    if (!src) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    for (uint32_t i = 0U; i < src->num_blocks; ++i) {
        if (!src->blocks || src->blocks[i] >= ctx->num_blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        if (ctx->blocks[src->blocks[i]].refcount == UINT32_MAX) {
            return KIRA_KVC_ERR_LIMIT;
        }
    }

    uint32_t dst_id = 0U;
    int rc = kira_kvc_seq_create(ctx, &dst_id);
    if (rc != KIRA_KVC_OK) {
        return rc;
    }

    kira_kvc_seq_t *dst = kvc_find_seq(ctx, dst_id);
    if (!dst) {
        (void)kira_kvc_seq_free(ctx, dst_id);
        return KIRA_KVC_ERR_STATE;
    }
    if (src->num_blocks > 0U) {
        rc = kvc_seq_reserve_blocks(dst, src->num_blocks);
        if (rc != KIRA_KVC_OK) {
            (void)kira_kvc_seq_free(ctx, dst_id);
            return rc;
        }
        for (uint32_t i = 0U; i < src->num_blocks; ++i) {
            uint32_t phys = src->blocks[i];
            kvc_acquire_block(ctx, phys);
            dst->blocks[i] = phys;
        }
        dst->num_blocks = src->num_blocks;
    }
    dst->num_tokens = src->num_tokens;
    dst->prefix_pinned = src->prefix_pinned;
    dst->pinned_prefix_tokens = src->pinned_prefix_tokens;
    dst->ctx_limit_tokens = src->ctx_limit_tokens;
    *out_dst_seq_id = dst_id;
    return KIRA_KVC_OK;
}

/*
 * Dry-run check to guarantee append_tokens never leaves a sequence partially
 * mutated if the physical block pool cannot satisfy the request (atomic OOM).
 */
static bool kvc_can_satisfy_append(const kira_kvc_ctx_t *ctx,
                                   const kira_kvc_seq_t *seq,
                                   const int32_t *token_ids,
                                   uint32_t count) {
    if (!ctx || !seq || ctx->block_size_tokens == 0U) {
        return false;
    }
    uint32_t B = ctx->block_size_tokens;
    uint64_t avail_free = (uint64_t)ctx->clean_free_count + (uint64_t)ctx->lru_count;
    uint64_t needed_free = 0ULL;

    uint32_t pos = 0U;
    uint32_t rem = seq->num_tokens % B;
    uint64_t parent_hash = 0ULL;

    if (rem > 0U) {
        if (seq->num_blocks == 0U || !seq->blocks) {
            return false;
        }
        uint32_t last_idx = seq->num_blocks - 1U;
        uint32_t tail_id = seq->blocks[last_idx];
        if (tail_id >= ctx->num_blocks) {
            return false;
        }
        const kira_kvc_block_t *tail_blk = &ctx->blocks[tail_id];
        parent_hash = kvc_parent_hash_for_logical_block(ctx, seq, last_idx);

        uint32_t space = B - rem;
        uint32_t take = count < space ? count : space;

        if (rem + take == B) {
            const int32_t *tail_toks = kvc_block_tokens(ctx, tail_id);
            if (!tail_toks) {
                return false;
            }
            memcpy(ctx->scratch_tokens,
                   tail_toks,
                   (size_t)rem * sizeof(int32_t));
            memcpy(ctx->scratch_tokens + rem,
                   token_ids,
                   (size_t)take * sizeof(int32_t));
            uint64_t h = kira_kvc_fnv1a_prefix_hash(parent_hash, ctx->scratch_tokens, B);

            if (ctx->enable_prefix_cache) {
                uint32_t hit = kvc_hash_lookup(ctx, h, parent_hash, ctx->scratch_tokens);
                if (hit != KIRA_KVC_INVALID_ID && ctx->blocks[hit].refcount < UINT32_MAX) {
                    /* Hit replaces tail_id; only consumes a free block if hit is warm LRU
                     * and tail_id is shared (so releasing tail_id doesn't return a block). */
                    if (ctx->blocks[hit].refcount == 0U && tail_blk->refcount > 1U) {
                        needed_free++;
                    }
                    parent_hash = h;
                    pos += take;
                    goto full_blocks;
                }
            }
            /* Miss: COW needed only if tail_blk is shared or cached */
            if (tail_blk->refcount > 1U || tail_blk->is_cached) {
                needed_free++;
            }
            parent_hash = h;
        } else {
            /* Still partial: COW needed only if tail_blk is shared or cached */
            if (tail_blk->refcount > 1U || tail_blk->is_cached) {
                needed_free++;
            }
        }
        pos += take;
    } else if (seq->num_blocks > 0U) {
        if (!seq->blocks) {
            return false;
        }
        uint32_t last_id = seq->blocks[seq->num_blocks - 1U];
        if (last_id >= ctx->num_blocks) {
            return false;
        }
        parent_hash = ctx->blocks[last_id].prefix_hash;
    }

full_blocks:
    if (needed_free > avail_free) {
        return false;
    }

    while (count - pos >= B) {
        uint64_t h = kira_kvc_fnv1a_prefix_hash(parent_hash, token_ids + pos, B);
        if (ctx->enable_prefix_cache) {
            uint32_t hit = kvc_hash_lookup(ctx, h, parent_hash, token_ids + pos);
            if (hit != KIRA_KVC_INVALID_ID && ctx->blocks[hit].refcount < UINT32_MAX) {
                if (ctx->blocks[hit].refcount == 0U) {
                    needed_free++;
                    if (needed_free > avail_free) {
                        return false;
                    }
                }
                parent_hash = h;
                pos += B;
                continue;
            }
        }
        needed_free++;
        if (needed_free > avail_free) {
            return false;
        }
        parent_hash = h;
        pos += B;
    }

    if (pos < count) {
        /* Trailing partial block */
        needed_free++;
    }

    return needed_free <= avail_free;
}

int kira_kvc_seq_append_tokens(kira_kvc_ctx_t *ctx,
                               uint32_t seq_id,
                               const int32_t *token_ids,
                               uint32_t count) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (count > 0U && !token_ids) {
        return KIRA_KVC_ERR_ARGS;
    }

    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (count == 0U) {
        return KIRA_KVC_OK;
    }
    if (count > UINT32_MAX - seq->num_tokens) {
        return KIRA_KVC_ERR_LIMIT;
    }
    if (seq->prefix_pinned && (seq->num_tokens + count) > seq->ctx_limit_tokens) {
        return KIRA_KVC_ERR_LIMIT;
    }

    /* Reject out-of-bounds negative token IDs before mutating any state */
    for (uint32_t i = 0U; i < count; ++i) {
        if (token_ids[i] < 0) {
            return KIRA_KVC_ERR_ARGS;
        }
    }

    if (!kvc_can_satisfy_append(ctx, seq, token_ids, count)) {
        return KIRA_KVC_ERR_OOM;
    }

    uint32_t B = ctx->block_size_tokens;
    uint32_t final_tokens = seq->num_tokens + count;
    uint32_t target_blocks = (final_tokens / B) + ((final_tokens % B) != 0U ? 1U : 0U);

    int rc = kvc_seq_reserve_blocks(seq, target_blocks);
    if (rc != KIRA_KVC_OK) {
        return rc;
    }

    uint32_t pos = 0U;
    uint32_t rem = seq->num_tokens % B;
    uint64_t parent_hash = 0ULL;

    /* Step 1: Fill existing partial tail block, if any */
    if (rem > 0U) {
        if (seq->num_blocks == 0U || !seq->blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        uint32_t last_idx = seq->num_blocks - 1U;
        uint32_t tail_id = seq->blocks[last_idx];
        if (tail_id >= ctx->num_blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        parent_hash = kvc_parent_hash_for_logical_block(ctx, seq, last_idx);

        uint32_t space = B - rem;
        uint32_t take = count < space ? count : space;

        if (rem + take == B) {
            /* Completing this block: check prefix cache first to avoid unnecessary COW */
            const int32_t *tail_toks = kvc_block_tokens(ctx, tail_id);
            if (!tail_toks) {
                return KIRA_KVC_ERR_STATE;
            }
            memcpy(ctx->scratch_tokens,
                   tail_toks,
                   (size_t)rem * sizeof(int32_t));
            memcpy(ctx->scratch_tokens + rem,
                   token_ids,
                   (size_t)take * sizeof(int32_t));
            uint64_t h = kira_kvc_fnv1a_prefix_hash(parent_hash, ctx->scratch_tokens, B);

            bool deduplicated = false;
            if (ctx->enable_prefix_cache) {
                ctx->prefix_lookups++;
                uint32_t hit = kvc_hash_lookup(ctx, h, parent_hash, ctx->scratch_tokens);
                if (hit != KIRA_KVC_INVALID_ID && ctx->blocks[hit].refcount < UINT32_MAX) {
                    ctx->prefix_hits++;
                    kvc_acquire_block(ctx, hit);
                    kvc_release_block(ctx, tail_id);
                    seq->blocks[last_idx] = hit;
                    deduplicated = true;
                } else {
                    ctx->prefix_misses++;
                }
            }

            if (!deduplicated) {
                rc = kvc_cow_block(ctx, seq, last_idx);
                if (rc != KIRA_KVC_OK) {
                    return rc;
                }
                uint32_t priv_id = seq->blocks[last_idx];
                if (priv_id >= ctx->num_blocks) {
                    return KIRA_KVC_ERR_STATE;
                }
                int32_t *priv_toks = kvc_block_tokens(ctx, priv_id);
                if (!priv_toks) {
                    return KIRA_KVC_ERR_STATE;
                }
                kira_kvc_block_t *priv_blk = &ctx->blocks[priv_id];
                memcpy(priv_toks + rem,
                       token_ids,
                       (size_t)take * sizeof(int32_t));
                priv_blk->num_tokens = B;
                priv_blk->parent_hash = parent_hash;
                priv_blk->prefix_hash = h;
                if (ctx->enable_prefix_cache) {
                    kvc_hash_insert(ctx, priv_id);
                }
            }

            parent_hash = h;
        } else {
            /* Still partial after appending */
            rc = kvc_cow_block(ctx, seq, last_idx);
            if (rc != KIRA_KVC_OK) {
                return rc;
            }
            uint32_t priv_id = seq->blocks[last_idx];
            if (priv_id >= ctx->num_blocks) {
                return KIRA_KVC_ERR_STATE;
            }
            int32_t *priv_toks = kvc_block_tokens(ctx, priv_id);
            if (!priv_toks) {
                return KIRA_KVC_ERR_STATE;
            }
            kira_kvc_block_t *priv_blk = &ctx->blocks[priv_id];
            memcpy(priv_toks + rem,
                   token_ids,
                   (size_t)take * sizeof(int32_t));
            priv_blk->num_tokens = rem + take;
            priv_blk->parent_hash = parent_hash;
        }

        seq->num_tokens += take;
        pos += take;
    } else if (seq->num_blocks > 0U) {
        if (!seq->blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        uint32_t last_id = seq->blocks[seq->num_blocks - 1U];
        if (last_id >= ctx->num_blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        parent_hash = ctx->blocks[last_id].prefix_hash;
    }

    /* Step 2: Append complete blocks (with automatic prefix-cache deduplication) */
    while (count - pos >= B) {
        const int32_t *chunk = token_ids + pos;
        uint64_t h = kira_kvc_fnv1a_prefix_hash(parent_hash, chunk, B);
        uint32_t phys_id = KIRA_KVC_INVALID_ID;

        if (ctx->enable_prefix_cache) {
            ctx->prefix_lookups++;
            uint32_t hit = kvc_hash_lookup(ctx, h, parent_hash, chunk);
            if (hit != KIRA_KVC_INVALID_ID && ctx->blocks[hit].refcount < UINT32_MAX) {
                ctx->prefix_hits++;
                kvc_acquire_block(ctx, hit);
                phys_id = hit;
            } else {
                ctx->prefix_misses++;
            }
        }

        if (phys_id == KIRA_KVC_INVALID_ID) {
            phys_id = kvc_alloc_fresh_block(ctx);
            if (phys_id == KIRA_KVC_INVALID_ID) {
                return KIRA_KVC_ERR_OOM;
            }
            int32_t *blk_toks = kvc_block_tokens(ctx, phys_id);
            if (!blk_toks) {
                return KIRA_KVC_ERR_STATE;
            }
            kira_kvc_block_t *blk = &ctx->blocks[phys_id];
            memcpy(blk_toks, chunk, (size_t)B * sizeof(int32_t));
            blk->num_tokens = B;
            blk->parent_hash = parent_hash;
            blk->prefix_hash = h;
            if (ctx->enable_prefix_cache) {
                kvc_hash_insert(ctx, phys_id);
            }
        }

        seq->blocks[seq->num_blocks++] = phys_id;
        seq->num_tokens += B;
        parent_hash = h;
        pos += B;
    }

    /* Step 3: Append trailing partial block, if any */
    if (pos < count) {
        uint32_t tail_count = count - pos;
        uint32_t phys_id = kvc_alloc_fresh_block(ctx);
        if (phys_id == KIRA_KVC_INVALID_ID) {
            return KIRA_KVC_ERR_OOM;
        }
        int32_t *blk_toks = kvc_block_tokens(ctx, phys_id);
        if (!blk_toks) {
            return KIRA_KVC_ERR_STATE;
        }
        kira_kvc_block_t *blk = &ctx->blocks[phys_id];
        memcpy(blk_toks,
               token_ids + pos,
               (size_t)tail_count * sizeof(int32_t));
        blk->num_tokens = tail_count;
        blk->parent_hash = parent_hash;
        blk->prefix_hash = 0ULL;

        seq->blocks[seq->num_blocks++] = phys_id;
        seq->num_tokens += tail_count;
    }

    return KIRA_KVC_OK;
}

int kira_kvc_seq_truncate(kira_kvc_ctx_t *ctx,
                          uint32_t seq_id,
                          uint32_t new_token_count) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (new_token_count > seq->num_tokens) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (seq->prefix_pinned && new_token_count < seq->pinned_prefix_tokens) {
        return KIRA_KVC_ERR_STATE;
    }
    if (new_token_count == seq->num_tokens) {
        return KIRA_KVC_OK;
    }

    uint32_t B = ctx->block_size_tokens;
    uint32_t new_blocks = (new_token_count / B) + ((new_token_count % B) != 0U ? 1U : 0U);
    uint32_t new_rem = new_token_count % B;
    if (new_blocks > seq->num_blocks || (seq->num_blocks > 0U && !seq->blocks)) {
        return KIRA_KVC_ERR_STATE;
    }

    /*
     * If truncating into the middle of a shared or cached block, verify COW
     * feasibility before releasing any trailing blocks so OOM is atomic.
     */
    if (new_rem > 0U && new_blocks > 0U) {
        uint32_t tail_idx = new_blocks - 1U;
        uint32_t tail_phys = seq->blocks[tail_idx];
        if (tail_phys >= ctx->num_blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        kira_kvc_block_t *tail_blk = &ctx->blocks[tail_phys];
        if (tail_blk->refcount > 1U || tail_blk->is_cached) {
            uint64_t freed_by_tail = 0ULL;
            for (uint32_t i = new_blocks; i < seq->num_blocks; ++i) {
                if (seq->blocks[i] < ctx->num_blocks &&
                    ctx->blocks[seq->blocks[i]].refcount == 1U) {
                    freed_by_tail++;
                }
            }
            if (((uint64_t)ctx->clean_free_count + (uint64_t)ctx->lru_count + freed_by_tail) == 0ULL) {
                return KIRA_KVC_ERR_OOM;
            }
        }
    }

    /* Release blocks beyond new_blocks */
    for (uint32_t i = new_blocks; i < seq->num_blocks; ++i) {
        kvc_release_block(ctx, seq->blocks[i]);
    }
    seq->num_blocks = new_blocks;

    if (new_rem > 0U && new_blocks > 0U) {
        uint32_t tail_idx = new_blocks - 1U;
        int rc = kvc_cow_block(ctx, seq, tail_idx);
        if (rc != KIRA_KVC_OK) {
            return rc;
        }
        uint32_t priv_id = seq->blocks[tail_idx];
        kira_kvc_block_t *priv_blk = &ctx->blocks[priv_id];
        int32_t *priv_toks = kvc_block_tokens(ctx, priv_id);
        if (priv_toks != NULL && new_rem < B) {
            memset(priv_toks + new_rem, 0, (size_t)(B - new_rem) * sizeof(int32_t));
        }
        priv_blk->num_tokens = new_rem;
        priv_blk->prefix_hash = 0ULL;
    }

    seq->num_tokens = new_token_count;
    return KIRA_KVC_OK;
}

int kira_kvc_seq_free(kira_kvc_ctx_t *ctx, uint32_t seq_id) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    if (seq->blocks != NULL) {
        for (uint32_t i = 0U; i < seq->num_blocks; ++i) {
            kvc_release_block(ctx, seq->blocks[i]);
        }
    }
    free(seq->blocks);
    seq->blocks = NULL;
    seq->num_blocks = 0U;
    seq->cap_blocks = 0U;
    seq->num_tokens = 0U;
    seq->prefix_pinned = false;
    seq->pinned_prefix_tokens = 0U;
    seq->ctx_limit_tokens = 0U;
    seq->seq_id = 0U;
    seq->active = false;
    if (ctx->active_sequences > 0U) {
        ctx->active_sequences--;
    }

    return KIRA_KVC_OK;
}

int kira_kvc_seq_abort_zeroize(kira_kvc_ctx_t *ctx, uint32_t seq_id) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    size_t tok_bytes = 0U;
    bool tok_ok = !kvc_mul_overflow_size((size_t)ctx->block_size_tokens, sizeof(int32_t), &tok_bytes);
    if (seq->blocks != NULL) {
        for (uint32_t i = 0U; i < seq->num_blocks; ++i) {
            uint32_t phys_id = seq->blocks[i];
            if (phys_id >= ctx->num_blocks) {
                continue;
            }
            kira_kvc_block_t *blk = &ctx->blocks[phys_id];

            if (!blk->is_cached && blk->refcount == 1U) {
                if (ctx->kv_arena != NULL) {
                    kvc_secure_zeroize(kvc_block_kv(ctx, phys_id), ctx->bytes_per_block);
                }
                if (tok_ok) {
                    kvc_secure_zeroize(kvc_block_tokens(ctx, phys_id), tok_bytes);
                }
            }
            kvc_release_block(ctx, phys_id);
        }
    }

    if (seq->blocks != NULL) {
        size_t cap_bytes = 0U;
        if (!kvc_mul_overflow_size((size_t)seq->cap_blocks, sizeof(uint32_t), &cap_bytes)) {
            kvc_secure_zeroize(seq->blocks, cap_bytes);
        }
        free(seq->blocks);
    }
    seq->blocks = NULL;
    seq->num_blocks = 0U;
    seq->cap_blocks = 0U;
    seq->num_tokens = 0U;
    seq->prefix_pinned = false;
    seq->pinned_prefix_tokens = 0U;
    seq->ctx_limit_tokens = 0U;
    seq->seq_id = 0U;
    seq->active = false;
    if (ctx->active_sequences > 0U) {
        ctx->active_sequences--;
    }

    return KIRA_KVC_OK;
}

int kira_kvc_pin_safety_prefix(kira_kvc_ctx_t *ctx,
                               uint32_t seq_id,
                               uint32_t n_sys_tokens,
                               uint32_t n_ctx_limit) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (n_sys_tokens == 0U ||
        n_ctx_limit < KIRA_KVC_SAFETY_MIN_HEADROOM ||
        n_sys_tokens > n_ctx_limit - KIRA_KVC_SAFETY_MIN_HEADROOM) {
        return KIRA_KVC_ERR_ARGS;
    }

    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (seq->prefix_pinned) {
        return KIRA_KVC_ERR_STATE;
    }
    if (seq->num_tokens > n_ctx_limit) {
        return KIRA_KVC_ERR_ARGS;
    }

    seq->prefix_pinned = true;
    seq->pinned_prefix_tokens = n_sys_tokens;
    seq->ctx_limit_tokens = n_ctx_limit;
    return KIRA_KVC_OK;
}

int kira_kvc_seq_get_pinned_prefix(const kira_kvc_ctx_t *ctx,
                                   uint32_t seq_id,
                                   uint32_t *out_pinned_tokens,
                                   uint32_t *out_ctx_limit) {
    if (!ctx || (!out_pinned_tokens && !out_ctx_limit)) {
        return KIRA_KVC_ERR_ARGS;
    }
    const kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (out_pinned_tokens) {
        *out_pinned_tokens = seq->pinned_prefix_tokens;
    }
    if (out_ctx_limit) {
        *out_ctx_limit = seq->ctx_limit_tokens;
    }
    return KIRA_KVC_OK;
}

int kira_kvc_seq_write_block_data(kira_kvc_ctx_t *ctx,
                                  uint32_t seq_id,
                                  uint32_t logical_block_idx,
                                  size_t offset,
                                  const void *data,
                                  size_t len) {
    if (!ctx || (!data && len > 0U)) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (!ctx->kv_arena) {
        return KIRA_KVC_ERR_STATE;
    }
    if (offset > ctx->bytes_per_block || len > ctx->bytes_per_block - offset) {
        return KIRA_KVC_ERR_ARGS;
    }

    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (logical_block_idx >= seq->num_blocks) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (len == 0U) {
        return KIRA_KVC_OK;
    }

    /* Copy-on-Write if block is shared or cached (cached prefix blocks are immutable) */
    if (!seq->blocks) {
        return KIRA_KVC_ERR_STATE;
    }
    uint32_t cur_id = seq->blocks[logical_block_idx];
    if (cur_id >= ctx->num_blocks) {
        return KIRA_KVC_ERR_STATE;
    }
    if (ctx->blocks[cur_id].refcount > 1U || ctx->blocks[cur_id].is_cached) {
        int rc = kvc_cow_block(ctx, seq, logical_block_idx);
        if (rc != KIRA_KVC_OK) {
            return rc;
        }
    }

    uint32_t target_id = seq->blocks[logical_block_idx];
    uint8_t *blk_kv = kvc_block_kv(ctx, target_id);
    if (!blk_kv) {
        return KIRA_KVC_ERR_STATE;
    }
    memcpy(blk_kv + offset, data, len);
    return KIRA_KVC_OK;
}

int kira_kvc_seq_seal_prefix(kira_kvc_ctx_t *ctx, uint32_t seq_id) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (!ctx->enable_prefix_cache) {
        return KIRA_KVC_OK;
    }

    if (seq->num_blocks > 0U && !seq->blocks) {
        return KIRA_KVC_ERR_STATE;
    }

    uint32_t B = ctx->block_size_tokens;
    for (uint32_t i = 0U; i < seq->num_blocks; ++i) {
        uint32_t phys_id = seq->blocks[i];
        if (phys_id >= ctx->num_blocks) {
            return KIRA_KVC_ERR_STATE;
        }
        kira_kvc_block_t *blk = &ctx->blocks[phys_id];
        if (blk->num_tokens != B) {
            break;
        }
        if (blk->is_cached) {
            continue;
        }

        const int32_t *phys_toks = kvc_block_tokens(ctx, phys_id);
        if (!phys_toks) {
            return KIRA_KVC_ERR_STATE;
        }
        uint64_t parent_hash = kvc_parent_hash_for_logical_block(ctx, seq, i);
        uint64_t h = kira_kvc_fnv1a_prefix_hash(parent_hash, phys_toks, B);
        blk->parent_hash = parent_hash;
        blk->prefix_hash = h;

        uint32_t existing = kvc_hash_lookup(ctx, h, parent_hash, phys_toks);
        if (existing != KIRA_KVC_INVALID_ID && existing != phys_id) {
            kvc_hash_remove(ctx, existing);
            if (ctx->blocks[existing].refcount == 0U) {
                kvc_lru_remove(ctx, existing);
                ctx->blocks[existing].num_tokens = 0U;
                ctx->blocks[existing].prefix_hash = 0ULL;
                ctx->blocks[existing].parent_hash = 0ULL;
                kvc_clean_free_push_tail(ctx, existing);
            }
        }

        kvc_hash_insert(ctx, phys_id);
    }

    return KIRA_KVC_OK;
}

int kira_kvc_seq_read_block_data(const kira_kvc_ctx_t *ctx,
                                 uint32_t seq_id,
                                 uint32_t logical_block_idx,
                                 size_t offset,
                                 void *out_data,
                                 size_t len) {
    if (!ctx || (!out_data && len > 0U)) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (!ctx->kv_arena) {
        return KIRA_KVC_ERR_STATE;
    }
    if (offset > ctx->bytes_per_block || len > ctx->bytes_per_block - offset) {
        return KIRA_KVC_ERR_ARGS;
    }

    const kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (logical_block_idx >= seq->num_blocks) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (len == 0U) {
        return KIRA_KVC_OK;
    }
    if (!seq->blocks) {
        return KIRA_KVC_ERR_STATE;
    }

    uint32_t phys_id = seq->blocks[logical_block_idx];
    const uint8_t *blk_kv = kvc_block_kv(ctx, phys_id);
    if (!blk_kv) {
        return KIRA_KVC_ERR_STATE;
    }
    memcpy(out_data, blk_kv + offset, len);
    return KIRA_KVC_OK;
}

int kira_kvc_seq_write_kv_f32(kira_kvc_ctx_t *ctx,
                              uint32_t seq_id,
                              uint32_t num_layers,
                              uint32_t layer,
                              uint32_t token_pos,
                              uint32_t kv_dim,
                              const float *k_vec,
                              const float *v_vec) {
    if (!ctx || !k_vec || !v_vec || num_layers == 0U || kv_dim == 0U ||
        layer >= num_layers) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (!ctx->kv_arena) {
        return KIRA_KVC_ERR_STATE;
    }

    kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (token_pos >= seq->num_tokens) {
        return KIRA_KVC_ERR_ARGS;
    }

    uint32_t logical_block_idx = token_pos / ctx->block_size_tokens;
    uint32_t pos_in_block = token_pos % ctx->block_size_tokens;
    if (logical_block_idx >= seq->num_blocks) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    /* Validate offset bounds & overflow BEFORE scanning/mutating */
    size_t k_offset = 0U;
    size_t v_offset = 0U;
    size_t vec_bytes = 0U;
    int rc = kvc_compute_kv_slot_offsets(ctx, num_layers, layer, pos_in_block,
                                         kv_dim, &k_offset, &v_offset, &vec_bytes);
    if (rc != KIRA_KVC_OK) {
        return rc;
    }
    if (ctx->kv_layout_bound &&
        (ctx->kv_num_layers != num_layers || ctx->kv_dim != kv_dim)) {
        return KIRA_KVC_ERR_ARGS;
    }

    /* Reject NaN / +Inf / -Inf cleanly before any COW or payload write */
    for (uint32_t d = 0U; d < kv_dim; ++d) {
        if (!isfinite(k_vec[d]) || !isfinite(v_vec[d])) {
            return KIRA_KVC_ERR_NAN;
        }
    }

    /* Copy-on-Write if block is shared or cached (cached prefix blocks are immutable) */
    if (!seq->blocks) {
        return KIRA_KVC_ERR_STATE;
    }
    uint32_t cur_id = seq->blocks[logical_block_idx];
    if (cur_id >= ctx->num_blocks) {
        return KIRA_KVC_ERR_STATE;
    }
    if (ctx->blocks[cur_id].refcount > 1U || ctx->blocks[cur_id].is_cached) {
        rc = kvc_cow_block(ctx, seq, logical_block_idx);
        if (rc != KIRA_KVC_OK) {
            return rc;
        }
    }

    uint8_t *base = kvc_block_kv(ctx, seq->blocks[logical_block_idx]);
    if (!base) {
        return KIRA_KVC_ERR_STATE;
    }
    memcpy(base + k_offset, k_vec, vec_bytes);
    memcpy(base + v_offset, v_vec, vec_bytes);
    if (!ctx->kv_layout_bound) {
        ctx->kv_layout_bound = true;
        ctx->kv_num_layers = num_layers;
        ctx->kv_dim = kv_dim;
    }
    return KIRA_KVC_OK;
}

int kira_kvc_seq_read_kv_f32(const kira_kvc_ctx_t *ctx,
                             uint32_t seq_id,
                             uint32_t num_layers,
                             uint32_t layer,
                             uint32_t token_pos,
                             uint32_t kv_dim,
                             float *out_k_vec,
                             float *out_v_vec) {
    if (!ctx || !out_k_vec || !out_v_vec || num_layers == 0U || kv_dim == 0U ||
        layer >= num_layers) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (!ctx->kv_arena) {
        return KIRA_KVC_ERR_STATE;
    }

    const kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    if (token_pos >= seq->num_tokens) {
        return KIRA_KVC_ERR_ARGS;
    }

    uint32_t logical_block_idx = token_pos / ctx->block_size_tokens;
    uint32_t pos_in_block = token_pos % ctx->block_size_tokens;
    if (logical_block_idx >= seq->num_blocks) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    size_t k_offset = 0U;
    size_t v_offset = 0U;
    size_t vec_bytes = 0U;
    int rc = kvc_compute_kv_slot_offsets(ctx, num_layers, layer, pos_in_block,
                                         kv_dim, &k_offset, &v_offset, &vec_bytes);
    if (rc != KIRA_KVC_OK) {
        return rc;
    }
    if (ctx->kv_layout_bound &&
        (ctx->kv_num_layers != num_layers || ctx->kv_dim != kv_dim)) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (!seq->blocks) {
        return KIRA_KVC_ERR_STATE;
    }

    const uint8_t *base = kvc_block_kv(ctx, seq->blocks[logical_block_idx]);
    if (!base) {
        return KIRA_KVC_ERR_STATE;
    }
    memcpy(out_k_vec, base + k_offset, vec_bytes);
    memcpy(out_v_vec, base + v_offset, vec_bytes);
    return KIRA_KVC_OK;
}

int kira_kvc_get_stats(const kira_kvc_ctx_t *ctx, kira_kvc_stats_t *out_stats) {
    if (!ctx || !out_stats) {
        return KIRA_KVC_ERR_ARGS;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->total_blocks = ctx->num_blocks;
    out_stats->used_blocks = ctx->used_count;
    out_stats->free_blocks = ctx->clean_free_count + ctx->lru_count;
    out_stats->shared_blocks = ctx->shared_count;
    out_stats->cached_blocks = ctx->cached_count;
    out_stats->evictable_blocks = ctx->lru_count;
    out_stats->active_sequences = ctx->active_sequences;
    out_stats->prefix_lookups = ctx->prefix_lookups;
    out_stats->prefix_hits = ctx->prefix_hits;
    out_stats->prefix_misses = ctx->prefix_misses;
    out_stats->hit_rate = ctx->prefix_lookups > 0ULL
                              ? ((double)ctx->prefix_hits / (double)ctx->prefix_lookups)
                              : 0.0;
    out_stats->cow_copies = ctx->cow_copies;
    out_stats->evictions = ctx->evictions;
    out_stats->bytes_per_block = ctx->bytes_per_block;
    size_t total_mem = 0U;
    if (kvc_mul_overflow_size((size_t)ctx->num_blocks, ctx->bytes_per_block, &total_mem)) {
        total_mem = SIZE_MAX;
    }
    size_t used_mem = 0U;
    if (kvc_mul_overflow_size((size_t)ctx->used_count, ctx->bytes_per_block, &used_mem)) {
        used_mem = SIZE_MAX;
    }
    out_stats->total_memory_bytes = total_mem;
    out_stats->used_memory_bytes = used_mem;

    size_t saved_bytes = 0U;
    if (ctx->total_extra_refs > (uint64_t)SIZE_MAX ||
        kvc_mul_overflow_size((size_t)ctx->total_extra_refs, ctx->bytes_per_block, &saved_bytes)) {
        saved_bytes = SIZE_MAX;
    }
    out_stats->saved_memory_bytes = saved_bytes;

    return KIRA_KVC_OK;
}

int kira_kvc_seq_get_blocks(const kira_kvc_ctx_t *ctx,
                            uint32_t seq_id,
                            uint32_t *out_block_ids,
                            uint32_t max_blocks,
                            uint32_t *out_count) {
    if (!ctx || !out_count) {
        return KIRA_KVC_ERR_ARGS;
    }
    const kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    *out_count = seq->num_blocks;
    if (out_block_ids != NULL && seq->blocks != NULL && max_blocks > 0U && seq->num_blocks > 0U) {
        uint32_t to_copy = seq->num_blocks < max_blocks ? seq->num_blocks : max_blocks;
        memcpy(out_block_ids, seq->blocks, (size_t)to_copy * sizeof(uint32_t));
    }
    return KIRA_KVC_OK;
}

int kira_kvc_seq_get_token_count(const kira_kvc_ctx_t *ctx,
                                 uint32_t seq_id,
                                 uint32_t *out_tokens) {
    if (!ctx || !out_tokens) {
        return KIRA_KVC_ERR_ARGS;
    }
    const kira_kvc_seq_t *seq = kvc_find_seq(ctx, seq_id);
    if (!seq) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    *out_tokens = seq->num_tokens;
    return KIRA_KVC_OK;
}

int kira_kvc_block_get_refcount(const kira_kvc_ctx_t *ctx,
                                uint32_t block_id,
                                uint32_t *out_refcount) {
    if (!ctx || !out_refcount) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (block_id >= ctx->num_blocks) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }
    *out_refcount = ctx->blocks[block_id].refcount;
    return KIRA_KVC_OK;
}

int kira_kvc_block_is_zeroized(const kira_kvc_ctx_t *ctx,
                               uint32_t block_id,
                               bool *out_is_zeroized) {
    if (!ctx || !out_is_zeroized) {
        return KIRA_KVC_ERR_ARGS;
    }
    if (block_id >= ctx->num_blocks) {
        return KIRA_KVC_ERR_NOT_FOUND;
    }

    bool all_zero = true;
    const unsigned char *tok_bytes =
        (const unsigned char *)kvc_block_tokens(ctx, block_id);
    size_t tok_len = 0U;
    if (!tok_bytes ||
        kvc_mul_overflow_size((size_t)ctx->block_size_tokens, sizeof(int32_t), &tok_len)) {
        return KIRA_KVC_ERR_STATE;
    }
    for (size_t i = 0U; i < tok_len; ++i) {
        if (tok_bytes[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    if (all_zero && ctx->kv_arena != NULL) {
        const unsigned char *kv_bytes = kvc_block_kv(ctx, block_id);
        if (!kv_bytes) {
            return KIRA_KVC_ERR_STATE;
        }
        for (size_t i = 0U; i < ctx->bytes_per_block; ++i) {
            if (kv_bytes[i] != 0U) {
                all_zero = false;
                break;
            }
        }
    }

    *out_is_zeroized = all_zero;
    return KIRA_KVC_OK;
}

int kira_kvc_flush_prefix_cache(kira_kvc_ctx_t *ctx) {
    if (!ctx) {
        return KIRA_KVC_ERR_ARGS;
    }
    uint32_t guard = 0U;
    while (ctx->lru_head != KIRA_KVC_INVALID_ID && guard < ctx->num_blocks) {
        guard++;
        uint32_t block_id = ctx->lru_head;
        if (block_id >= ctx->num_blocks) {
            ctx->lru_head = KIRA_KVC_INVALID_ID;
            ctx->lru_tail = KIRA_KVC_INVALID_ID;
            ctx->lru_count = 0U;
            break;
        }
        kvc_lru_remove(ctx, block_id);
        kvc_hash_remove(ctx, block_id);
        ctx->blocks[block_id].num_tokens = 0U;
        ctx->blocks[block_id].prefix_hash = 0ULL;
        ctx->blocks[block_id].parent_hash = 0ULL;
        kvc_clean_free_push_tail(ctx, block_id);
        ctx->evictions++;
    }
    return KIRA_KVC_OK;
}

/* ---------- Radix Prefix 128-bit Hash & Taint-Namespace Isolation ---------- */

static uint64_t kvc_rotl64(uint64_t x, unsigned r) {
    r &= 63U;
    if (r == 0U) {
        return x;
    }
    return (x << r) | (x >> (64U - r));
}

static uint64_t kvc_mix64(uint64_t x) {
    x ^= x >> 30U;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27U;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31U;
    return x;
}

void kira_kv_prefix_hash(uint32_t taint_ns,
                         const uint32_t *tokens,
                         size_t len,
                         uint64_t *out_lo,
                         uint64_t *out_hi) {
    /* Domain-separated 128-bit keyed state */
    uint64_t s0 = 0x6A09E667F3BCC908ULL ^
                  kvc_mix64((uint64_t)taint_ns ^ 0x9E3779B97F4A7C15ULL);
    uint64_t s1 = 0xBB67AE8584CAA73BULL ^
                  kvc_mix64(((uint64_t)taint_ns << 32U) ^ 0x517CC1B727220A95ULL);

    /* Absorb length and taint namespace into both lanes */
    s0 = kvc_mix64(s0 ^ (uint64_t)len ^ ((uint64_t)taint_ns * 0xD6E8FEB86659FD93ULL));
    s1 = kvc_mix64(s1 ^ kvc_rotl64((uint64_t)len, 17U) ^
                   ((uint64_t)taint_ns * 0xA0761D6478BD642FULL));

    if (tokens != NULL) {
        for (size_t i = 0U; i < len; ++i) {
            uint64_t tok = (uint64_t)tokens[i];
            uint64_t idx = (uint64_t)i + 1ULL;
            uint64_t w0 = kvc_mix64(tok ^ (idx * 0x9E3779B97F4A7C15ULL));
            uint64_t w1 = kvc_mix64(tok ^ (idx * 0xBF58476D1CE4E5B9ULL));

            s0 ^= w0;
            s0 = kvc_rotl64(s0, 27U) * 0x94D049BB133111EBULL + s1;
            s1 ^= w1;
            s1 = kvc_rotl64(s1, 31U) * 0xBF58476D1CE4E5B9ULL + s0;
        }
    }

    /* Final cross-lane avalanche */
    s0 ^= kvc_rotl64(s1, 13U) ^ (uint64_t)taint_ns;
    s1 ^= kvc_rotl64(s0, 29U) ^ (uint64_t)len;
    s0 = kvc_mix64(s0 ^ 0x243F6A8885A308D3ULL);
    s1 = kvc_mix64(s1 ^ 0x13198A2E03707344ULL);
    s0 ^= s1 >> 32U;
    s1 ^= s0 >> 32U;

    if (out_lo != NULL) {
        *out_lo = s0;
    }
    if (out_hi != NULL) {
        *out_hi = s1;
    }
}

int kira_kv_prefix_match(const kira_kv_prefix_entry_t *entry,
                         uint32_t taint_ns,
                         const uint32_t *tokens,
                         size_t len) {
    if (entry == NULL) {
        return 0;
    }
    if (len > KIRA_KV_PREFIX_MAX_TOKS || entry->len > KIRA_KV_PREFIX_MAX_TOKS) {
        return 0;
    }
    if (len > 0U && tokens == NULL) {
        return 0;
    }
    /* Strict taint-namespace isolation: SEQ_QUAR can NEVER match SEQ_PRIV */
    if (entry->taint_ns != taint_ns) {
        return 0;
    }
    if (entry->len != len) {
        return 0;
    }

    uint64_t h_lo = 0ULL;
    uint64_t h_hi = 0ULL;
    kira_kv_prefix_hash(taint_ns, tokens, len, &h_lo, &h_hi);
    if (entry->hash_lo != h_lo || entry->hash_hi != h_hi) {
        return 0;
    }

    if (len > 0U && memcmp(entry->tokens, tokens, len * sizeof(uint32_t)) != 0) {
        return 0;
    }

    return 1;
}

/* ---------- Safety-Pinned Tool-Span KV Eviction ---------- */

void kira_kvc_span_table_init(kira_kv_span_table_t *tbl, uint32_t n_sys_pinned) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    tbl->n_sys_pinned = n_sys_pinned;
}

int kira_kvc_span_register(kira_kv_span_table_t *tbl,
                           uint32_t start_pos,
                           uint32_t len,
                           bool pinned,
                           bool is_tool_output,
                           uint32_t *out_span_id) {
    if (tbl == NULL || len == 0u) {
        return -EINVAL;
    }
    if (start_pos > KIRA_KVC_MAX_EVICT_TOK ||
        len > (KIRA_KVC_MAX_EVICT_TOK - start_pos)) {
        return -ERANGE;
    }
    if (tbl->total_tokens > KIRA_KVC_MAX_EVICT_TOK ||
        len > (KIRA_KVC_MAX_EVICT_TOK - tbl->total_tokens)) {
        return -ERANGE;
    }
    if (tbl->span_count >= KIRA_KVC_MAX_SPANS) {
        return -ENOSPC;
    }

    uint32_t idx = tbl->span_count;
    uint32_t id = idx + 1u;
    bool effective_pinned = pinned || (start_pos < tbl->n_sys_pinned);

    kira_kv_span_t *sp = &tbl->spans[idx];
    sp->span_id = id;
    sp->start_pos = start_pos;
    sp->len = len;
    sp->pinned = effective_pinned;
    sp->is_tool_output = is_tool_output;
    sp->active = true;

    tbl->span_count++;
    tbl->total_tokens += len;

    if (out_span_id != NULL) {
        *out_span_id = id;
    }
    return 0;
}

int kira_kvc_evict_tool_span(kira_kv_span_table_t *tbl,
                             uint32_t span_id,
                             uint32_t *out_tokens_freed) {
    if (out_tokens_freed != NULL) {
        *out_tokens_freed = 0u;
    }
    if (tbl == NULL || span_id == 0u || tbl->span_count > KIRA_KVC_MAX_SPANS) {
        return -EINVAL;
    }

    kira_kv_span_t *target = NULL;
    for (uint32_t i = 0u; i < tbl->span_count && i < KIRA_KVC_MAX_SPANS; ++i) {
        if (tbl->spans[i].span_id == span_id) {
            target = &tbl->spans[i];
            break;
        }
    }
    if (target == NULL || !target->active) {
        return -ENOENT;
    }

    /* Strictly refuse to evict pinned, non-tool, or [0, n_sys_pinned) spans */
    if (target->pinned ||
        !target->is_tool_output ||
        target->start_pos < tbl->n_sys_pinned) {
        return -EPERM;
    }
    if (target->len == 0u ||
        target->len > KIRA_KVC_MAX_EVICT_TOK ||
        target->start_pos > KIRA_KVC_MAX_EVICT_TOK ||
        target->len > (KIRA_KVC_MAX_EVICT_TOK - target->start_pos)) {
        return -EINVAL;
    }

    uint32_t freed = target->len;
    uint32_t evicted_start = target->start_pos;
    target->active = false;

    for (uint32_t j = 0u; j < tbl->span_count && j < KIRA_KVC_MAX_SPANS; ++j) {
        kira_kv_span_t *other = &tbl->spans[j];
        if (!other->active) {
            continue;
        }
        if (other->start_pos > evicted_start) {
            if ((other->start_pos - evicted_start) >= freed) {
                other->start_pos -= freed;
            } else {
                other->start_pos = evicted_start;
            }
        }
    }

    if (tbl->total_tokens >= freed) {
        tbl->total_tokens -= freed;
    } else {
        tbl->total_tokens = 0u;
    }

    if (out_tokens_freed != NULL) {
        *out_tokens_freed = freed;
    }
    return 0;
}

/* ---------- KV-Cache Guard Pages & 128-Slot Shadow Bitset ---------- */

void kira_kvguard_init(kira_kvguard_t *g, uint32_t epoch) {
    if (g == NULL) {
        return;
    }
    memset(g, 0, sizeof(*g));
    g->epoch = epoch;
}

int kira_kvguard_mark_slot(kira_kvguard_t *g, uint32_t slot_idx, bool occupied) {
    if (g == NULL || slot_idx >= 128U) {
        return -EINVAL;
    }
    uint32_t byte_idx = slot_idx >> 3U;
    uint8_t mask = (uint8_t)(1U << (slot_idx & 7U));
    bool was_occupied = (g->shadow_bits[byte_idx] & mask) != 0U;

    if (occupied) {
        if (!was_occupied) {
            g->shadow_bits[byte_idx] |= mask;
            g->active_slots++;
        }
    } else {
        if (was_occupied) {
            g->shadow_bits[byte_idx] &= (uint8_t)(~mask);
            if (g->active_slots > 0U) {
                g->active_slots--;
            }
        }
    }
    return 0;
}

bool kira_kvguard_is_slot_occupied(const kira_kvguard_t *g, uint32_t slot_idx) {
    if (g == NULL || slot_idx >= 128U) {
        return false;
    }
    uint32_t byte_idx = slot_idx >> 3U;
    uint8_t mask = (uint8_t)(1U << (slot_idx & 7U));
    return (g->shadow_bits[byte_idx] & mask) != 0U;
}

int kira_kvguard_teardown_page(void *page_aligned_addr, size_t len, kira_kvguard_t *g) {
    if (page_aligned_addr == NULL || len == 0U || g == NULL) {
        return -EINVAL;
    }
    if (len > (size_t)(UINTPTR_MAX - (uintptr_t)page_aligned_addr)) {
        return -EINVAL;
    }

    /* Wipe sensitive KV bytes using volatile byte zeroing before guard install */
    kvc_secure_zeroize(page_aligned_addr, len);

    if (madvise(page_aligned_addr, len, MADV_GUARD_INSTALL) == 0) {
        g->used_madv_guard = true;
    } else {
        int err = errno;
        if (err == EINVAL || err == ENOSYS) {
            g->used_madv_guard = false;
        } else {
            return err != 0 ? -err : -EIO;
        }
    }

    g->epoch++;
    memset(g->shadow_bits, 0, sizeof(g->shadow_bits));
    g->active_slots = 0U;
    return 0;
}

int kira_kvguard_selftest(void) {
    const size_t page_len = 4096U;
    void *page = mmap(NULL, page_len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        return -ENOMEM;
    }

    /* Write sensitive sentinel bytes */
    memset(page, 0xA5, page_len);

    kira_kvguard_t g;
    kira_kvguard_init(&g, 1U);

    if (kira_kvguard_mark_slot(&g, 0U, true) != 0 ||
        kira_kvguard_mark_slot(&g, 63U, true) != 0 ||
        kira_kvguard_mark_slot(&g, 127U, true) != 0 ||
        g.active_slots != 3U) {
        (void)munmap(page, page_len);
        return -EFAULT;
    }

    int rc = kira_kvguard_teardown_page(page, page_len, &g);
    if (rc != 0) {
        (void)munmap(page, page_len);
        return rc;
    }

    /* If kernel did not install a guard page, verify volatile wipe zeroed the page */
    if (!g.used_madv_guard) {
        const volatile unsigned char *p = (const volatile unsigned char *)page;
        for (size_t i = 0U; i < page_len; ++i) {
            if (p[i] != 0U) {
                (void)munmap(page, page_len);
                return -EIO;
            }
        }
    }

    if (munmap(page, page_len) != 0) {
        int err = errno;
        return err != 0 ? -err : -EIO;
    }

    if (g.epoch != 2U || g.active_slots != 0U ||
        kira_kvguard_is_slot_occupied(&g, 0U) ||
        kira_kvguard_is_slot_occupied(&g, 63U) ||
        kira_kvguard_is_slot_occupied(&g, 127U)) {
        return -EFAULT;
    }

    return 0;
}

/* ---------- Overflow-Safe KV-Cache Admission Guard ---------- */

static bool kvc_mul_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0ULL && b > UINT64_MAX / a) {
        return true;
    }
    *out = a * b;
    return false;
}

int kira_kvcache_admit_bounds(uint32_t n_layers,
                              uint32_t n_kv_heads,
                              uint32_t head_dim,
                              uint32_t seq_len,
                              uint32_t elem_bytes,
                              uint64_t budget_bytes,
                              uint64_t *out_bytes) {
    if (out_bytes != NULL) {
        *out_bytes = 0ULL;
    }
    if (n_layers == 0U || n_kv_heads == 0U || head_dim == 0U ||
        seq_len == 0U || elem_bytes == 0U || budget_bytes == 0ULL) {
        return KIRA_KVC_ERR_ARGS;
    }

    uint64_t total = 2ULL;
    if (kvc_mul_overflow_u64(total, (uint64_t)n_layers, &total) ||
        kvc_mul_overflow_u64(total, (uint64_t)n_kv_heads, &total) ||
        kvc_mul_overflow_u64(total, (uint64_t)head_dim, &total) ||
        kvc_mul_overflow_u64(total, (uint64_t)seq_len, &total) ||
        kvc_mul_overflow_u64(total, (uint64_t)elem_bytes, &total)) {
        return KIRA_KVC_ERR_OVERFLOW;
    }

    if (total > budget_bytes) {
        return KIRA_KVC_ERR_LIMIT;
    }

    if (out_bytes != NULL) {
        *out_bytes = total;
    }
    return KIRA_KVC_OK;
}

int kira_kvcache_bounds_selftest(void) {
    uint64_t bytes = 12345ULL;
    const uint64_t expected = 268435456ULL; /* 2 * 32 * 8 * 128 * 2048 * 2 */

    /* Exact budget boundary succeeds */
    if (kira_kvcache_admit_bounds(32U, 8U, 128U, 2048U, 2U, expected, &bytes) != KIRA_KVC_OK ||
        bytes != expected) {
        return KIRA_KVC_ERR_STATE;
    }

    /* Optional out_bytes == NULL succeeds */
    if (kira_kvcache_admit_bounds(32U, 8U, 128U, 2048U, 2U, expected, NULL) != KIRA_KVC_OK) {
        return KIRA_KVC_ERR_STATE;
    }

    /* Exceeding budget by 1 byte is rejected and resets out_bytes */
    bytes = 999ULL;
    if (kira_kvcache_admit_bounds(32U, 8U, 128U, 2048U, 2U, expected - 1ULL, &bytes) != KIRA_KVC_ERR_LIMIT ||
        bytes != 0ULL) {
        return KIRA_KVC_ERR_STATE;
    }

    /* Zero parameters are rejected */
    if (kira_kvcache_admit_bounds(0U, 8U, 128U, 2048U, 2U, expected, &bytes) != KIRA_KVC_ERR_ARGS ||
        kira_kvcache_admit_bounds(32U, 0U, 128U, 2048U, 2U, expected, &bytes) != KIRA_KVC_ERR_ARGS ||
        kira_kvcache_admit_bounds(32U, 8U, 0U, 2048U, 2U, expected, &bytes) != KIRA_KVC_ERR_ARGS ||
        kira_kvcache_admit_bounds(32U, 8U, 128U, 0U, 2U, expected, &bytes) != KIRA_KVC_ERR_ARGS ||
        kira_kvcache_admit_bounds(32U, 8U, 128U, 2048U, 0U, expected, &bytes) != KIRA_KVC_ERR_ARGS ||
        kira_kvcache_admit_bounds(32U, 8U, 128U, 2048U, 2U, 0ULL, &bytes) != KIRA_KVC_ERR_ARGS) {
        return KIRA_KVC_ERR_STATE;
    }

    /* Arithmetic overflow at intermediate and final multiplication steps */
    bytes = 777ULL;
    if (kira_kvcache_admit_bounds(UINT32_MAX, UINT32_MAX, UINT32_MAX, 1U, 1U, UINT64_MAX, &bytes) != KIRA_KVC_ERR_OVERFLOW ||
        bytes != 0ULL) {
        return KIRA_KVC_ERR_STATE;
    }
    if (kira_kvcache_admit_bounds(1U << 30, 1U << 30, 4U, 1U, 2U, UINT64_MAX, &bytes) != KIRA_KVC_ERR_OVERFLOW ||
        bytes != 0ULL) {
        return KIRA_KVC_ERR_STATE;
    }

    return KIRA_KVC_OK;
}
