#ifndef KIRA_KVCACHE_H
#define KIRA_KVCACHE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — KiraAI Paged KV-Cache Block Allocator & Prefix-Sharing Manager
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements a vLLM / PagedAttention-style fixed-size physical KV block pool
 * with Automatic Prefix Caching (APC) and Copy-on-Write (COW):
 *   - Configurable physical pool (num_blocks, block_size_tokens, bytes_per_block)
 *   - Per-sequence logical-to-physical block tables (create, append, fork,
 *     truncate, free)
 *   - Chained FNV-1a 64-bit prefix hashing over token IDs with exact token
 *     verification for collision-free prefix deduplication (refcount++)
 *   - LRU eviction of unreferenced (refcount == 0) cached prefix blocks under
 *     memory pressure, prioritizing clean free blocks first
 *   - Automatic Copy-on-Write (COW) on sequence divergence or payload mutation
 *   - Real backing memory pool for KV tensor payloads + overflow-safe tensor
 *     sizing & NaN/Inf-guarded float32 K/V read/write helpers
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_KVC_OK             0
#define KIRA_KVC_ERR_ARGS      -1
#define KIRA_KVC_ERR_NOMEM     -2
#define KIRA_KVC_ERR_OOM       -3
#define KIRA_KVC_ERR_NOT_FOUND -4
#define KIRA_KVC_ERR_LIMIT     -5
#define KIRA_KVC_ERR_STATE     -6
#define KIRA_KVC_ERR_OVERFLOW  -7
#define KIRA_KVC_ERR_NAN       -8

/* Sentinel for invalid physical block / sequence IDs */
#define KIRA_KVC_INVALID_ID    UINT32_MAX

/* Default configuration values */
#define KIRA_KVC_DEFAULT_BLOCK_TOKENS   16U
#define KIRA_KVC_DEFAULT_MAX_SEQUENCES  256U
#define KIRA_KVC_SAFETY_MIN_HEADROOM    64U

typedef struct kira_kvc_ctx kira_kvc_ctx_t;

typedef struct kira_kvc_config {
    uint32_t num_blocks;              /* Total physical blocks in the pool (> 0)   */
    uint32_t block_size_tokens;       /* Tokens per physical block (e.g. 16, > 0)  */
    size_t   bytes_per_block;         /* KV payload size in bytes per block (> 0)  */
    uint32_t max_sequences;           /* Max concurrent sequences (0 = default)    */
    bool     enable_prefix_cache;     /* Enable automatic prefix deduplication     */
    bool     allocate_backing_memory; /* Allocate real num_blocks*bytes_per_block  */
} kira_kvc_config_t;

typedef struct kira_kvc_stats {
    uint32_t total_blocks;       /* Total physical blocks in pool                  */
    uint32_t free_blocks;        /* Blocks with refcount == 0 (allocatable)        */
    uint32_t used_blocks;        /* Blocks with refcount > 0 (held by sequences)   */
    uint32_t shared_blocks;      /* Blocks with refcount > 1 (shared across seqs)  */
    uint32_t cached_blocks;      /* Full blocks indexed in the prefix cache        */
    uint32_t evictable_blocks;   /* Cached blocks with refcount == 0 (LRU warm)    */
    uint32_t active_sequences;   /* Currently live sequences                       */
    uint64_t prefix_lookups;     /* Total full-block prefix cache lookups          */
    uint64_t prefix_hits;        /* Full-block prefix cache hits                   */
    uint64_t prefix_misses;      /* Full-block prefix cache misses                 */
    double   hit_rate;           /* prefix_hits / prefix_lookups (0.0 if 0)        */
    uint64_t cow_copies;         /* Copy-on-Write block duplications performed     */
    uint64_t evictions;          /* Warm cached blocks evicted on memory pressure  */
    size_t   bytes_per_block;    /* Configured bytes per physical block            */
    size_t   total_memory_bytes; /* total_blocks * bytes_per_block                 */
    size_t   used_memory_bytes;  /* used_blocks * bytes_per_block                  */
    size_t   saved_memory_bytes; /* Sum of (refcount - 1) * bytes_per_block        */
} kira_kvc_stats_t;

/* Populate a configuration struct with sensible defaults. */
void kira_kvc_config_default(kira_kvc_config_t *cfg,
                             uint32_t num_blocks,
                             uint32_t block_size_tokens,
                             size_t bytes_per_block);

/* Create and destroy a paged KV-cache allocator context. */
kira_kvc_ctx_t *kira_kvc_create(const kira_kvc_config_t *cfg);
void kira_kvc_destroy(kira_kvc_ctx_t *ctx);

/*
 * Sequence lifecycle:
 *   - kira_kvc_seq_create: allocate a new empty sequence and return its ID.
 *   - kira_kvc_seq_fork:   clone a sequence's block table via refcount++ (COW).
 *   - kira_kvc_seq_append_tokens: append token IDs with automatic prefix
 *     deduplication on full blocks and COW when mutating a shared tail block.
 *   - kira_kvc_seq_truncate: shrink a sequence to new_token_count tokens
 *     (performing COW if truncating into the middle of a shared/cached block).
 *   - kira_kvc_seq_free:   release all blocks held by a sequence (full cached
 *     blocks remain warm in the LRU prefix cache until evicted).
 */
int kira_kvc_seq_create(kira_kvc_ctx_t *ctx, uint32_t *out_seq_id);
int kira_kvc_seq_fork(kira_kvc_ctx_t *ctx,
                      uint32_t src_seq_id,
                      uint32_t *out_dst_seq_id);
int kira_kvc_seq_append_tokens(kira_kvc_ctx_t *ctx,
                               uint32_t seq_id,
                               const int32_t *token_ids,
                               uint32_t count);
int kira_kvc_seq_truncate(kira_kvc_ctx_t *ctx,
                          uint32_t seq_id,
                          uint32_t new_token_count);
int kira_kvc_seq_free(kira_kvc_ctx_t *ctx, uint32_t seq_id);

/*
 * Abort a sequence and explicitly zeroize KV payloads and token buffers of
 * all unsealed, exclusively-owned blocks using a volatile zeroizer before
 * releasing them back to the pool so cross-session prompt leakage cannot
 * occur on abort. Sealed prefix-cached blocks and blocks shared with other
 * active sequences are dereferenced without wiping.
 */
int kira_kvc_seq_abort_zeroize(kira_kvc_ctx_t *ctx, uint32_t seq_id);

/*
 * Pin an immutable safety prefix [0, n_sys_tokens) on a sequence within a
 * context window limit of n_ctx_limit tokens. Validates n_sys_tokens > 0
 * and n_sys_tokens + 64 <= n_ctx_limit without unsigned underflow/overflow,
 * prevents subsequent re-pinning, blocks truncation below n_sys_tokens, and
 * enforces the n_ctx_limit ceiling so eviction/ring-wrap never drops [0, n_sys).
 */
int kira_kvc_pin_safety_prefix(kira_kvc_ctx_t *ctx,
                               uint32_t seq_id,
                               uint32_t n_sys_tokens,
                               uint32_t n_ctx_limit);
int kira_kvc_seq_get_pinned_prefix(const kira_kvc_ctx_t *ctx,
                                   uint32_t seq_id,
                                   uint32_t *out_pinned_tokens,
                                   uint32_t *out_ctx_limit);

/*
 * Publish/seal a sequence's full blocks into the prefix cache after their KV
 * payloads have been written. Replaces any superseded unreferenced cached
 * block for the same prefix chain so future sequences share the sealed KV data.
 */
int kira_kvc_seq_seal_prefix(kira_kvc_ctx_t *ctx, uint32_t seq_id);

/*
 * KV payload read/write on a sequence's logical block (requires
 * allocate_backing_memory == true). Writing to a shared (refcount > 1) or
 * cached (is_cached) block triggers Copy-on-Write so cached prefix blocks
 * remain strictly immutable and other sequences are unaffected.
 */
int kira_kvc_seq_write_block_data(kira_kvc_ctx_t *ctx,
                                  uint32_t seq_id,
                                  uint32_t logical_block_idx,
                                  size_t offset,
                                  const void *data,
                                  size_t len);
int kira_kvc_seq_read_block_data(const kira_kvc_ctx_t *ctx,
                                 uint32_t seq_id,
                                 uint32_t logical_block_idx,
                                 size_t offset,
                                 void *out_data,
                                 size_t len);

/*
 * Overflow-safe KV tensor sizing and bounds/NaN-hardened float32 K/V accessors.
 *   - kira_kvc_compute_tensor_bytes: computes 2 * num_layers * max_seq_len * kv_dim * elem_size
 *     with full size_t overflow checks (returns KIRA_KVC_ERR_OVERFLOW on overflow).
 *   - kira_kvc_compute_block_bytes: computes 2 * num_layers * block_size_tokens * kv_dim * sizeof(float)
 *     with full size_t overflow checks.
 *   - kira_kvc_seq_write_kv_f32: validates layer < num_layers, token_pos < seq->num_tokens,
 *     offset bounds, and rejects any NaN/Inf float in k_vec or v_vec (KIRA_KVC_ERR_NAN)
 *     before performing COW or writing payload bytes.
 *   - kira_kvc_seq_read_kv_f32: validates bounds and reads K/V float32 vectors for (layer, token_pos).
 */
int kira_kvc_compute_tensor_bytes(uint32_t num_layers,
                                  uint32_t max_seq_len,
                                  uint32_t kv_dim,
                                  size_t elem_size,
                                  size_t *out_bytes);
int kira_kvc_compute_block_bytes(uint32_t num_layers,
                                 uint32_t block_size_tokens,
                                 uint32_t kv_dim,
                                 size_t *out_bytes_per_block);
int kira_kvc_seq_write_kv_f32(kira_kvc_ctx_t *ctx,
                              uint32_t seq_id,
                              uint32_t num_layers,
                              uint32_t layer,
                              uint32_t token_pos,
                              uint32_t kv_dim,
                              const float *k_vec,
                              const float *v_vec);
int kira_kvc_seq_read_kv_f32(const kira_kvc_ctx_t *ctx,
                             uint32_t seq_id,
                             uint32_t num_layers,
                             uint32_t layer,
                             uint32_t token_pos,
                             uint32_t kv_dim,
                             float *out_k_vec,
                             float *out_v_vec);

/* Inspection & pool statistics. */
int kira_kvc_get_stats(const kira_kvc_ctx_t *ctx, kira_kvc_stats_t *out_stats);
int kira_kvc_seq_get_blocks(const kira_kvc_ctx_t *ctx,
                            uint32_t seq_id,
                            uint32_t *out_block_ids,
                            uint32_t max_blocks,
                            uint32_t *out_count);
int kira_kvc_seq_get_token_count(const kira_kvc_ctx_t *ctx,
                                 uint32_t seq_id,
                                 uint32_t *out_tokens);
int kira_kvc_block_get_refcount(const kira_kvc_ctx_t *ctx,
                                uint32_t block_id,
                                uint32_t *out_refcount);
int kira_kvc_block_is_zeroized(const kira_kvc_ctx_t *ctx,
                               uint32_t block_id,
                               bool *out_is_zeroized);

/* Evict all unreferenced (refcount == 0) cached prefix blocks. */
int kira_kvc_flush_prefix_cache(kira_kvc_ctx_t *ctx);

/* Chained FNV-1a 64-bit hash over parent_hash and count token IDs. */
uint64_t kira_kvc_fnv1a_prefix_hash(uint64_t parent_hash,
                                    const int32_t *token_ids,
                                    uint32_t count);

/*
 * RFC-W23-T4 D6: Radix Prefix Hash & Taint-Namespace Isolation (SEQ_PRIV / SEQ_QUAR)
 * Deterministic 128-bit keyed prefix hashing and strict namespace-isolated
 * prefix matching. Entries in KIRA_KV_NS_QUAR can never match KIRA_KV_NS_PRIV
 * even for identical token sequences.
 */
#define KIRA_KV_NS_PRIV         0U
#define KIRA_KV_NS_QUAR         1U
#define KIRA_KV_PREFIX_MAX_TOKS 64U

typedef struct {
    uint64_t hash_lo;
    uint64_t hash_hi;
    uint32_t taint_ns;
    size_t   len;
    uint32_t tokens[KIRA_KV_PREFIX_MAX_TOKS];
} kira_kv_prefix_entry_t;

void kira_kv_prefix_hash(uint32_t taint_ns,
                         const uint32_t *tokens,
                         size_t len,
                         uint64_t *out_lo,
                         uint64_t *out_hi);

int kira_kv_prefix_match(const kira_kv_prefix_entry_t *entry,
                         uint32_t taint_ns,
                         const uint32_t *tokens,
                         size_t len);

/*
 * RFC-W26-T4 F5: Safety-Pinned Tool-Span KV Eviction
 * Tracks logical KV token spans with an immutable [0, n_sys_pinned) system
 * prefix and selective eviction of unpinned tool-output spans.
 */
#define KIRA_KVC_MAX_SPANS     64u
#define KIRA_KVC_MAX_EVICT_TOK 65536u

typedef struct {
    uint32_t span_id;
    uint32_t start_pos;
    uint32_t len;
    bool     pinned;
    bool     is_tool_output;
    bool     active;
} kira_kv_span_t;

typedef struct {
    uint32_t       n_sys_pinned;
    uint32_t       total_tokens;
    uint32_t       span_count;
    kira_kv_span_t spans[KIRA_KVC_MAX_SPANS];
} kira_kv_span_table_t;

void kira_kvc_span_table_init(kira_kv_span_table_t *tbl, uint32_t n_sys_pinned);

int kira_kvc_span_register(kira_kv_span_table_t *tbl,
                           uint32_t start_pos,
                           uint32_t len,
                           bool pinned,
                           bool is_tool_output,
                           uint32_t *out_span_id);

int kira_kvc_evict_tool_span(kira_kv_span_table_t *tbl,
                             uint32_t span_id,
                             uint32_t *out_tokens_freed);

/*
 * RFC-W27-T4 G6: kira_kvguard — KV-Cache Guard Pages & Shadow Occupancy Bitset
 * Tracks 128 KV slots in a 16-byte shadow bitset, wipes memory with volatile
 * byte zeroing on teardown, and attempts Linux 6.13+ MADV_GUARD_INSTALL with
 * graceful fallback on older kernels.
 */
#ifndef MADV_GUARD_INSTALL
#define MADV_GUARD_INSTALL 102
#endif

typedef struct {
    uint8_t  shadow_bits[16];
    uint32_t epoch;
    uint32_t active_slots;
    bool     used_madv_guard;
} kira_kvguard_t;

_Static_assert(sizeof(((kira_kvguard_t *)0)->shadow_bits) == 16U, "16B shadow bitset");

void kira_kvguard_init(kira_kvguard_t *g, uint32_t epoch);
int  kira_kvguard_mark_slot(kira_kvguard_t *g, uint32_t slot_idx, bool occupied);
bool kira_kvguard_is_slot_occupied(const kira_kvguard_t *g, uint32_t slot_idx);
int  kira_kvguard_teardown_page(void *page_aligned_addr, size_t len, kira_kvguard_t *g);
int  kira_kvguard_selftest(void);

/*
 * Overflow-safe KV-cache memory admission guard.
 * Computes 2 * n_layers * n_kv_heads * head_dim * seq_len * elem_bytes with
 * strict uint64_t overflow checks, rejecting zero parameters, arithmetic
 * overflow, and allocations exceeding budget_bytes.
 */
int kira_kvcache_admit_bounds(uint32_t n_layers,
                              uint32_t n_kv_heads,
                              uint32_t head_dim,
                              uint32_t seq_len,
                              uint32_t elem_bytes,
                              uint64_t budget_bytes,
                              uint64_t *out_bytes);
int kira_kvcache_bounds_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_KVCACHE_H */
