#ifndef KIRA_RADIX_SINK_KV_H
#define KIRA_RADIX_SINK_KV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-RadixSinkKV (S3, Prefix-Only) — Bounded Prefix-Cache KV Block Manager
 * Per-namespace quotas, attention-sink pin protection, volatile wipe on reset.
 */

#define KIRA_RKV_MAX_BLOCKS    64u
#define KIRA_RKV_MAX_NS        8u
#define KIRA_RKV_MIN_SINKS     4u

typedef struct {
    bool     used;
    bool     pinned_sink;
    uint32_t ns_id;
    uint64_t prefix_hash;
    uint64_t last_tick;
    uint32_t token_count;
} kira_rkv_block_t;

typedef struct {
    uint64_t         tick;
    uint32_t         max_blocks_per_ns;
    kira_rkv_block_t blocks[KIRA_RKV_MAX_BLOCKS];
} kira_rkv_cache_t;

/* Initialize prefix-only KV cache with per-namespace block quota. */
int kira_rkv_init(kira_rkv_cache_t *c, uint32_t max_blocks_per_ns);

/* Insert or touch a prefix KV block (evicts oldest unpinned block in same namespace when full). */
int kira_rkv_touch(kira_rkv_cache_t *c, uint32_t ns_id, uint64_t prefix_hash,
                   uint32_t token_count, bool pinned_sink);

/* Look up a prefix hash strictly within ns_id (zero cross-namespace sharing). */
bool kira_rkv_lookup(kira_rkv_cache_t *c, uint32_t ns_id, uint64_t prefix_hash);

/* Purge and volatile-wipe all blocks belonging to ns_id. */
size_t kira_rkv_purge_ns(kira_rkv_cache_t *c, uint32_t ns_id);

/* Built-in selftest (0 on pass). */
int kira_radix_sink_kv_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_RADIX_SINK_KV_H */
