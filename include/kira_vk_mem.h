/*
 * KiraOS v3.2.0 - Vulkan GPU Device-Memory Sub-Allocator (VMA-style, Layer-3)
 *
 * Production-grade ISO C11 sub-allocator for VkDeviceMemory blocks:
 *   - 32 power-of-two segregated free buckets + uint32_t occupancy bitmap
 *     for O(1) best-fit bucket selection.
 *   - <= 64 KiB integer buddy/slab fast path (orders 0..16) with per-type
 *     lookaside cache and power-of-two buddy splitting.
 *   - O(1) intrusive open-chained hash table keyed by `alloc_id`.
 *   - Chained multi-2 MiB MADV_HUGEPAGE metadata arenas (no 4 MiB cap).
 *   - Spec-compliant `bufferImageGranularity` page-boundary isolation between
 *     BUFFER (linear) and IMAGE (non-linear / optimal) suballocations.
 *   - Immediate O(1) left+right adjacent free-block coalescing on free,
 *     with double-free and invalid-handle detection.
 *   - Zero-float Q16.16 fixed-point and basis-points (bps) telemetry.
 */

#ifndef KIRA_VK_MEM_H
#define KIRA_VK_MEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_VKMEM_INVALID_ID        ((uint64_t)0u)
#define KIRA_VKMEM_NUM_BUCKETS       32u
#define KIRA_VKMEM_BUDDY_MAX_BYTES   ((uint64_t)65536u)
#define KIRA_VKMEM_BUDDY_ORDERS      17u /* 2^0 .. 2^16 (1 B .. 64 KiB) */
#define KIRA_VKMEM_HASH_INLINE_CAP   64u
#define KIRA_VKMEM_HUGEPAGE_ALIGN    ((uint64_t)2097152u) /* 2 MiB HugePage alignment */
#define KIRA_VKMEM_Q16_ONE           UINT32_C(65536)
#define KIRA_VKMEM_BPS_ONE           UINT32_C(10000)

/* Status / error codes */
typedef enum {
    KIRA_VKMEM_OK = 0,
    KIRA_VKMEM_ERR_INVALID_ARG = -1,
    KIRA_VKMEM_ERR_INVALID_ALIGNMENT = -2,
    KIRA_VKMEM_ERR_OUT_OF_MEMORY = -3,
    KIRA_VKMEM_ERR_NOT_FOUND = -4,
    KIRA_VKMEM_ERR_HOST_OOM = -5,
    KIRA_VKMEM_ERR_CORRUPTED = -6
} kira_vkmem_status_t;

/* Vulkan-style memory property / heap flags (bitmask) */
typedef enum {
    KIRA_VKMEM_HEAP_NONE          = 0u,
    KIRA_VKMEM_HEAP_DEVICE_LOCAL  = (1u << 0),
    KIRA_VKMEM_HEAP_HOST_VISIBLE  = (1u << 1),
    KIRA_VKMEM_HEAP_HOST_COHERENT = (1u << 2),
    KIRA_VKMEM_HEAP_HOST_CACHED   = (1u << 3)
} kira_vkmem_heap_flags_t;

/* Suballocation resource class for bufferImageGranularity isolation */
typedef enum {
    KIRA_VKMEM_TYPE_BUFFER = 0, /* Linear resource (VkBuffer / linear image) */
    KIRA_VKMEM_TYPE_IMAGE  = 1  /* Non-linear resource (VkImage OPTIMAL) */
} kira_vkmem_suballoc_type_t;

/* Pool configuration */
typedef struct {
    uint64_t total_size;               /* Total GPU memory block size in bytes */
    uint64_t buffer_image_granularity; /* Power-of-two page size (0 or 1 = disabled) */
    uint32_t heap_flags;               /* Bitmask of kira_vkmem_heap_flags_t */
} kira_vkmem_pool_config_t;

/* Allocation descriptor returned by kira_vkmem_alloc / kira_vkmem_find_alloc */
typedef struct {
    uint64_t alloc_id;                 /* Unique monotonic allocation handle */
    uint64_t offset;                   /* Aligned byte offset within pool */
    uint64_t size;                     /* Requested allocation size in bytes */
    uint64_t alignment;                /* Requested power-of-two alignment */
    uint64_t granularity_padding;      /* Extra bytes skipped for page isolation */
    kira_vkmem_suballoc_type_t type;   /* BUFFER or IMAGE */
    uint32_t heap_flags;               /* Inherited pool heap flags */
} kira_vkmem_alloc_t;

/* Zero-float fragmentation, utilization, and operational telemetry */
typedef struct {
    uint64_t total_size;
    uint64_t used_bytes;
    uint64_t free_bytes;
    uint64_t alloc_count;
    uint64_t free_block_count;
    uint64_t largest_free_block;
    uint64_t smallest_free_block;
    uint64_t total_alloc_ops;
    uint64_t total_free_ops;
    uint64_t total_coalesce_ops;
    uint64_t granularity_pad_events;
    uint64_t granularity_pad_bytes;
    uint64_t buddy_fast_hits;
    uint32_t arena_count;
    uint32_t utilization_q16;            /* Q16.16 fixed-point [0, 65536] */
    uint32_t external_fragmentation_q16; /* Q16.16 fixed-point [0, 65536] */
    uint32_t utilization_bps;            /* Basis points [0, 10000] */
    uint32_t external_fragmentation_bps; /* Basis points [0, 10000] */
} kira_vkmem_stats_t;

/* Internal doubly-linked block node and metadata arena (opaque to callers) */
typedef struct kira_vkmem_block kira_vkmem_block_t;
typedef struct kira_vkmem_arena kira_vkmem_arena_t;

/* GPU device-memory block pool */
typedef struct {
    uint64_t total_size;
    uint64_t buffer_image_granularity;
    uint32_t heap_flags;
    uint64_t next_alloc_id;
    uint64_t used_bytes;
    uint64_t free_bytes;
    uint64_t alloc_count;
    uint64_t free_block_count;
    uint64_t total_alloc_ops;
    uint64_t total_free_ops;
    uint64_t total_coalesce_ops;
    uint64_t granularity_pad_events;
    uint64_t granularity_pad_bytes;
    uint64_t buddy_fast_hits;
    kira_vkmem_block_t *head;
    kira_vkmem_block_t *tail;
    kira_vkmem_block_t *free_buckets[KIRA_VKMEM_NUM_BUCKETS];
    uint32_t free_bitmap;
    kira_vkmem_block_t **hash_buckets;
    size_t hash_cap;
    kira_vkmem_block_t *hash_inline[KIRA_VKMEM_HASH_INLINE_CAP];
    kira_vkmem_block_t *buddy_cache[2][KIRA_VKMEM_BUDDY_ORDERS];
    kira_vkmem_arena_t *arenas;
    kira_vkmem_block_t *node_free_list;
    uint32_t arena_count;
    bool use_hugepage_arenas;
    bool initialized;
} kira_vkmem_pool_t;

/*
 * Contract: kira_vkmem_pool_init
 *   requires:   pool != NULL, config != NULL, config->total_size > 0,
 *               config->buffer_image_granularity == 0 or power-of-two.
 *   ensures:    on KIRA_VKMEM_OK, pool is initialized with a single contiguous
 *               free block [0, total_size), 32-bucket bitmap, O(1) hash table,
 *               and chained 2 MiB MADV_HUGEPAGE arenas when enabled.
 *   terminates: O(1).
 *   effects:    allocates initial metadata node/arena and initializes *pool.
 */
kira_vkmem_status_t kira_vkmem_pool_init(
    kira_vkmem_pool_t *pool,
    const kira_vkmem_pool_config_t *config);

/*
 * Contract: kira_vkmem_pool_reset
 *   requires:   pool != NULL, pool->initialized == true.
 *   ensures:    on KIRA_VKMEM_OK, all prior blocks are released and pool holds
 *               a single free block [0, pool->total_size); on HOST_OOM, pool is
 *               unmodified.
 *   terminates: bounded by current block and extra arena count.
 *   effects:    resets pool block list, buckets, hash table, and counters.
 */
kira_vkmem_status_t kira_vkmem_pool_reset(kira_vkmem_pool_t *pool);

/*
 * Contract: kira_vkmem_pool_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    all block metadata, hash table, and hugepage backing arenas are
 *               freed and *pool is zeroed.
 *   terminates: bounded by current block and arena count.
 *   effects:    frees host memory/mappings and zeroes *pool.
 */
void kira_vkmem_pool_destroy(kira_vkmem_pool_t *pool);

/*
 * Contract: kira_vkmem_alloc
 *   requires:   pool != NULL, pool->initialized, out_alloc != NULL, size > 0,
 *               alignment is a power-of-two, valid suballoc_type.
 *   ensures:    overflow-safe aligned sub-allocation within pool capacity
 *               with bufferImageGranularity isolation; uses O(1) <= 64 KiB
 *               buddy/slab fast path and 32-bucket bitmap best-fit; on error,
 *               pool is unmodified.
 *   terminates: O(1) fast path or bounded by matching free bucket blocks.
 *   effects:    updates pool buckets, hash table, counters, and *out_alloc.
 */
kira_vkmem_status_t kira_vkmem_alloc(
    kira_vkmem_pool_t *pool,
    uint64_t size,
    uint64_t alignment,
    kira_vkmem_suballoc_type_t suballoc_type,
    kira_vkmem_alloc_t *out_alloc);

/*
 * Contract: kira_vkmem_free
 *   requires:   pool != NULL, pool->initialized, alloc_id != KIRA_VKMEM_INVALID_ID.
 *   ensures:    matching active block is found in O(1), freed, and immediately
 *               coalesced with adjacent left/right free blocks without overflow.
 *   terminates: O(1) expected.
 *   effects:    updates pool hash table, buckets, block list, and counters.
 */
kira_vkmem_status_t kira_vkmem_free(
    kira_vkmem_pool_t *pool,
    uint64_t alloc_id);

/*
 * Contract: kira_vkmem_find_alloc
 *   requires:   pool != NULL, pool->initialized, out_alloc != NULL,
 *               alloc_id != KIRA_VKMEM_INVALID_ID.
 *   ensures:    on KIRA_VKMEM_OK, *out_alloc describes the active allocation.
 *   terminates: O(1) expected via hash table lookup.
 *   effects:    writes *out_alloc on success only.
 */
kira_vkmem_status_t kira_vkmem_find_alloc(
    const kira_vkmem_pool_t *pool,
    uint64_t alloc_id,
    kira_vkmem_alloc_t *out_alloc);

/*
 * Contract: kira_vkmem_get_stats
 *   requires:   pool != NULL, pool->initialized, out_stats != NULL.
 *   ensures:    populates *out_stats with exact byte counts and 0-float
 *               Q16.16 fixed-point and basis-points (bps) utilization &
 *               external fragmentation.
 *   terminates: bounded by highest/lowest non-empty free bucket occupancy.
 *   effects:    writes *out_stats.
 */
kira_vkmem_status_t kira_vkmem_get_stats(
    const kira_vkmem_pool_t *pool,
    kira_vkmem_stats_t *out_stats);

/*
 * Contract: kira_vkmem_validate
 *   requires:   pool != NULL, pool->initialized.
 *   ensures:    verifies contiguous [0, total_size) coverage, doubly-linked
 *               symmetry, 32-bucket/bitmap, buddy cache, hash table, arena
 *               backing, coalescing, alignment, and bufferImageGranularity.
 *   terminates: bounded by block, bucket, arena, and buddy-cache counts.
 *   effects:    none (read-only).
 */
kira_vkmem_status_t kira_vkmem_validate(const kira_vkmem_pool_t *pool);

/*
 * Contract: kira_vkmem_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_VKMEM_OK iff 2 MiB HugePage alignment, > 4 MiB
 *               suballocation, overflow-safe splitting, coalescing, 0-float
 *               Q16.16/bps telemetry, and deterministic replay checks pass.
 *   terminates: always (fixed deterministic test sequence).
 *   effects:    allocates and frees temporary test pools.
 */
kira_vkmem_status_t kira_vkmem_selftest(void);

/* ---- Study 149 S9: Generation-Tagged GPU Residency Table ---- */

#define KIRA_VKMEM_RES_PRESSURE_THRESHOLD ((int8_t)64)
#define KIRA_VKMEM_RES_INVALID_INDEX      UINT32_MAX

/* Residency slot lifecycle state */
typedef enum {
    KIRA_VKMEM_RES_UNPINNED = 0,
    KIRA_VKMEM_RES_PINNED   = 1,
    KIRA_VKMEM_RES_RETIRED  = 2
} kira_vkmem_res_state_t;

/* Generation-tagged GPU residency handle (generation == 0 is invalid) */
typedef struct {
    uint32_t index;
    uint32_t generation;
} kira_vkmem_res_handle_t;

/* Internal residency slot and 2 MiB HugePage arena (opaque to callers) */
typedef struct kira_vkmem_res_slot kira_vkmem_res_slot_t;
typedef struct kira_vkmem_res_arena kira_vkmem_res_arena_t;

/* Generation-tagged GPU residency table backed by 2 MiB HugePage arena */
typedef struct {
    kira_vkmem_pool_t *pool;
    kira_vkmem_res_arena_t *arena;
    kira_vkmem_res_slot_t *slots;
    uint32_t capacity;
    uint32_t active_count;
    uint32_t free_head;
    uint64_t retired_seq;
    uint64_t lru_clock;
    bool initialized;
} kira_vkmem_res_table_t;

/*
 * Contract: kira_vkmem_res_table_init
 *   requires:   tbl != NULL, pool != NULL, pool->initialized == true,
 *               capacity > 0.
 *   ensures:    on KIRA_VKMEM_OK, *tbl is initialized with `capacity` slots
 *               backed by a 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap) and an
 *               O(1) free-slot list; on error, *tbl is clean/uninitialized.
 *   terminates: O(capacity) to link initial free-slot list.
 *   effects:    allocates 2 MiB HugePage arena and initializes *tbl.
 */
kira_vkmem_status_t kira_vkmem_res_table_init(
    kira_vkmem_res_table_t *tbl,
    kira_vkmem_pool_t *pool,
    uint32_t capacity);

/*
 * Contract: kira_vkmem_res_table_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    unmaps/frees the 2 MiB HugePage residency arena and zeroes *tbl.
 *   terminates: O(1).
 *   effects:    frees host mapping/memory and zeroes *tbl.
 */
void kira_vkmem_res_table_destroy(kira_vkmem_res_table_t *tbl);

/*
 * Contract: kira_vkmem_res_bind
 *   requires:   tbl != NULL, tbl->initialized, tbl->pool != NULL,
 *               alloc_id != KIRA_VKMEM_INVALID_ID, out_handle != NULL.
 *   ensures:    verifies alloc_id is live in tbl->pool, allocates a free slot,
 *               advances its non-zero generation tag, sets PINNED or UNPINNED
 *               state, and writes *out_handle; on error, tbl is unmodified.
 *   terminates: O(1).
 *   effects:    updates slot metadata, free list, lru_clock, and *out_handle.
 */
kira_vkmem_status_t kira_vkmem_res_bind(
    kira_vkmem_res_table_t *tbl,
    uint64_t alloc_id,
    uint64_t pipeline_key_lo,
    bool pinned,
    kira_vkmem_res_handle_t *out_handle);

/*
 * Contract: kira_vkmem_res_submit
 *   requires:   tbl != NULL, tbl->initialized.
 *   ensures:    rejects stale/invalid handles (generation mismatch or inactive
 *               or RETIRED); on KIRA_VKMEM_OK, latches monotonic submit_seq and
 *               refreshes LRU timestamp.
 *   terminates: O(1).
 *   effects:    updates slot->submit_seq, slot->has_submit_seq, and lru_clock.
 */
kira_vkmem_status_t kira_vkmem_res_submit(
    kira_vkmem_res_table_t *tbl,
    kira_vkmem_res_handle_t handle,
    uint64_t submit_seq);

/*
 * Contract: kira_vkmem_res_retire_defer
 *   requires:   tbl != NULL, tbl->initialized.
 *   ensures:    rejects stale/invalid handles; on KIRA_VKMEM_OK, transitions the
 *               slot to KIRA_VKMEM_RES_RETIRED without immediately freeing its
 *               pool allocation until retired_seq >= submit_seq.
 *   terminates: O(1).
 *   effects:    updates slot->state to KIRA_VKMEM_RES_RETIRED.
 */
kira_vkmem_status_t kira_vkmem_res_retire_defer(
    kira_vkmem_res_table_t *tbl,
    kira_vkmem_res_handle_t handle);

/*
 * Contract: kira_vkmem_res_advance_timeline
 *   requires:   tbl != NULL, tbl->initialized, tbl->pool != NULL.
 *   ensures:    advances monotonic retired_seq, reclaims all RETIRED slots
 *               with !has_submit_seq or submit_seq <= retired_seq (freeing
 *               their pool allocations), and when pressure_q7 >= 64 evicts the
 *               least-recently-used non-in-flight UNPINNED slot while
 *               preserving all PINNED slots; writes reclaimed count if
 *               out_reclaimed != NULL.
 *   terminates: bounded by 2 * tbl->capacity.
 *   effects:    frees reclaimed/evicted allocations in tbl->pool, recycles
 *               slots, and writes *out_reclaimed when non-NULL.
 */
kira_vkmem_status_t kira_vkmem_res_advance_timeline(
    kira_vkmem_res_table_t *tbl,
    uint64_t retired_seq,
    int8_t pressure_q7,
    uint32_t *out_reclaimed);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VK_MEM_H */
