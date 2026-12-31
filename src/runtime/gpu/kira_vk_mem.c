/*
 * KiraOS v3.2.0 - Vulkan GPU Device-Memory Sub-Allocator Implementation
 *
 * Implements VMA-style best-fit sub-allocation over a contiguous GPU memory
 * block with:
 *   - 32 power-of-two segregated free buckets + uint32_t occupancy bitmap
 *   - <= 64 KiB integer buddy/slab fast path (orders 0..16)
 *   - O(1) intrusive open-chained hash table keyed by `alloc_id`
 *   - Chained multi-2 MiB MADV_HUGEPAGE metadata arenas
 *   - Strict power-of-two alignment (including 2 MiB HugePage alignment) and
 *     Vulkan `bufferImageGranularity` page-boundary isolation
 *   - Immediate bidirectional free-block coalescing
 *   - Pure integer Q16.16 and basis-points (bps) telemetry (0-float)
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_vk_mem.h"
#include "kira_hugepage.h"

#include <stdlib.h>
#include <string.h>
#if defined(__unix__) || defined(__APPLE__)
#include <unistd.h>
#endif

struct kira_vkmem_arena {
    kira_huge_buf_t buf;
    size_t capacity;
    size_t used;
    struct kira_vkmem_arena *next;
};

#define KIRA_VKMEM_BLOCK_MAGIC_LIVE  UINT32_C(0x4B564D4C) /* "KVML" */
#define KIRA_VKMEM_BLOCK_MAGIC_FREED UINT32_C(0x4B564D46) /* "KVMF" */

struct kira_vkmem_block {
    uint64_t offset;
    uint64_t size;
    uint64_t alloc_id;
    uint64_t alignment;
    uint64_t granularity_padding;
    kira_vkmem_suballoc_type_t type;
    uint32_t magic;
    uint8_t bucket_idx;
    bool in_use;
    bool from_arena;
    bool in_bucket;
    bool zeroed;
    struct kira_vkmem_block *prev;
    struct kira_vkmem_block *next;
    struct kira_vkmem_block *free_prev;
    struct kira_vkmem_block *free_next;
    struct kira_vkmem_block *hash_next;
};

_Static_assert(sizeof(kira_vkmem_pool_t) < 65536u, "kira_vkmem_pool_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_block_t) < 65536u, "kira_vkmem_block_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_arena_t) < 65536u, "kira_vkmem_arena_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_alloc_t) < 65536u, "kira_vkmem_alloc_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_stats_t) < 65536u, "kira_vkmem_stats_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_res_table_t) < 65536u, "kira_vkmem_res_table_t exceeds 64 KiB stack guard");
_Static_assert(KIRA_VKMEM_HUGEPAGE_ALIGN == (uint64_t)KIRA_HUGEPAGE_SIZE, "HugePage alignment mismatch");
_Static_assert((KIRA_HUGEPAGE_SIZE & (KIRA_HUGEPAGE_SIZE - 1u)) == 0u, "KIRA_HUGEPAGE_SIZE must be power of two");

/*
 * Contract: kira_vkmem_block_is_zeroed
 *   requires:   none (fail-closed false on NULL or non-live block).
 *   ensures:    returns true iff blk != NULL,
 *               blk->magic == KIRA_VKMEM_BLOCK_MAGIC_LIVE, and blk->zeroed.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_block_is_zeroed(const kira_vkmem_block_t *blk) {
    return (blk != NULL) &&
           (blk->magic == KIRA_VKMEM_BLOCK_MAGIC_LIVE) &&
           blk->zeroed;
}

/*
 * Contract: kira_vkmem_check_neighbor_guards
 *   requires:   none (fail-closed false on NULL or corrupted neighbor links).
 *   ensures:    returns true iff blk is live with a non-zero non-wrapping
 *               [offset, offset + size) span, and any present prev/next
 *               neighbor is live with a non-zero non-wrapping span, symmetric
 *               prev->next/next->prev linkage, and exact byte-boundary
 *               adjacency with blk.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static bool kira_vkmem_check_neighbor_guards(const kira_vkmem_block_t *blk) {
    if (blk == NULL || blk->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
        blk->size == 0u || blk->size > UINT64_MAX - blk->offset) {
        return false;
    }
    if (blk->prev != NULL) {
        const kira_vkmem_block_t *p = blk->prev;
        if (p->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
            p->size == 0u || p->size > UINT64_MAX - p->offset ||
            p->next != blk ||
            p->offset + p->size != blk->offset) {
            return false;
        }
    }
    if (blk->next != NULL) {
        const kira_vkmem_block_t *n = blk->next;
        if (n->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
            n->size == 0u || n->size > UINT64_MAX - n->offset ||
            n->prev != blk ||
            blk->offset + blk->size != n->offset) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_vkmem_is_power_of_two
 *   requires:   none.
 *   ensures:    returns true iff value != 0 and value is an exact power of two.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_is_power_of_two(uint64_t value) {
    return (value != 0u) && ((value & (value - 1u)) == 0u);
}

/*
 * Contract: kira_vkmem_valid_type
 *   requires:   none.
 *   ensures:    returns true iff type is KIRA_VKMEM_TYPE_BUFFER or KIRA_VKMEM_TYPE_IMAGE.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_valid_type(kira_vkmem_suballoc_type_t type) {
    return (type == KIRA_VKMEM_TYPE_BUFFER) || (type == KIRA_VKMEM_TYPE_IMAGE);
}

/*
 * Contract: kira_vkmem_types_conflict
 *   requires:   none.
 *   ensures:    returns true iff adjacent allocations of classes a and b require
 *               bufferImageGranularity page separation.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_types_conflict(
    kira_vkmem_suballoc_type_t a,
    kira_vkmem_suballoc_type_t b) {
    return a != b;
}

/*
 * Contract: kira_vkmem_ctz32
 *   requires:   none.
 *   ensures:    returns 32 if x == 0; otherwise returns exact count of
 *               trailing zero bits in [0, 31] using portable ISO C11.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkmem_ctz32(uint32_t x) {
    if (x == 0u) {
        return 32u;
    }
    uint32_t n = 0u;
    if ((x & 0x0000FFFFu) == 0u) { n += 16u; x >>= 16u; }
    if ((x & 0x000000FFu) == 0u) { n += 8u;  x >>= 8u;  }
    if ((x & 0x0000000Fu) == 0u) { n += 4u;  x >>= 4u;  }
    if ((x & 0x00000003u) == 0u) { n += 2u;  x >>= 2u;  }
    if ((x & 0x00000001u) == 0u) { n += 1u; }
    return n;
}

/*
 * Contract: kira_vkmem_msb64
 *   requires:   none.
 *   ensures:    returns 0 if x <= 1; otherwise returns floor(log2(x)) in [1, 63]
 *               using portable ISO C11.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkmem_msb64(uint64_t x) {
    uint32_t r = 0u;
    if (x >= (UINT64_C(1) << 32)) { x >>= 32; r += 32u; }
    if (x >= (UINT64_C(1) << 16)) { x >>= 16; r += 16u; }
    if (x >= (UINT64_C(1) << 8))  { x >>= 8;  r += 8u;  }
    if (x >= (UINT64_C(1) << 4))  { x >>= 4;  r += 4u;  }
    if (x >= (UINT64_C(1) << 2))  { x >>= 2;  r += 2u;  }
    if (x >= (UINT64_C(1) << 1))  { r += 1u; }
    return r;
}

/*
 * Contract: kira_vkmem_size_to_bucket
 *   requires:   none.
 *   ensures:    returns segregated free-bucket index in [0, KIRA_VKMEM_NUM_BUCKETS - 1].
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkmem_size_to_bucket(uint64_t sz) {
    if (sz <= 1u) {
        return 0u;
    }
    uint32_t msb = kira_vkmem_msb64(sz);
    return (msb >= KIRA_VKMEM_NUM_BUCKETS) ? (KIRA_VKMEM_NUM_BUCKETS - 1u) : msb;
}

/*
 * Contract: kira_vkmem_size_to_order_ceil
 *   requires:   none.
 *   ensures:    returns ceil(log2(sz)) clamped to [0, KIRA_VKMEM_BUDDY_ORDERS - 1].
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkmem_size_to_order_ceil(uint64_t sz) {
    if (sz <= 1u) {
        return 0u;
    }
    uint32_t msb = kira_vkmem_msb64(sz - 1u) + 1u;
    return (msb >= KIRA_VKMEM_BUDDY_ORDERS) ? (KIRA_VKMEM_BUDDY_ORDERS - 1u) : msb;
}

/*
 * Contract: kira_vkmem_align_up
 *   requires:   out != NULL, alignment is a power of two.
 *   ensures:    on true, *out is the smallest multiple of alignment >= value
 *               without uint64_t wraparound; on false, *out is unmodified.
 *   terminates: O(1) immediate return.
 *   effects:    writes *out on success only.
 */
static bool kira_vkmem_align_up(uint64_t value, uint64_t alignment, uint64_t *out) {
    if (out == NULL || !kira_vkmem_is_power_of_two(alignment)) {
        return false;
    }
    uint64_t mask = alignment - 1u;
    if (value > UINT64_MAX - mask) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

/*
 * Contract: kira_vkmem_split_range
 *   requires:   out_leading_size != NULL, out_trailing_offset != NULL,
 *               out_trailing_size != NULL, alloc_size > 0.
 *   ensures:    on true, [alloc_offset, alloc_offset + alloc_size) lies within
 *               [block_offset, block_offset + block_size) without uint64_t
 *               overflow, and *out_leading_size + alloc_size + *out_trailing_size
 *               == block_size; on false, outputs are unmodified.
 *   terminates: O(1) immediate return.
 *   effects:    writes *out_leading_size, *out_trailing_offset, and
 *               *out_trailing_size on success only.
 */
static bool kira_vkmem_split_range(
    uint64_t block_offset,
    uint64_t block_size,
    uint64_t alloc_offset,
    uint64_t alloc_size,
    uint64_t *out_leading_size,
    uint64_t *out_trailing_offset,
    uint64_t *out_trailing_size) {
    if (out_leading_size == NULL || out_trailing_offset == NULL ||
        out_trailing_size == NULL || alloc_size == 0u) {
        return false;
    }
    if (block_size > UINT64_MAX - block_offset ||
        alloc_offset < block_offset ||
        alloc_size > UINT64_MAX - alloc_offset) {
        return false;
    }
    uint64_t block_end = block_offset + block_size;
    uint64_t trailing_offset = alloc_offset + alloc_size;
    if (trailing_offset > block_end) {
        return false;
    }
    *out_leading_size = alloc_offset - block_offset;
    *out_trailing_offset = trailing_offset;
    *out_trailing_size = block_end - trailing_offset;
    return true;
}

/*
 * Contract: kira_vkmem_pages_conflict
 *   requires:   granularity is 0 or a power of 2.
 *   ensures:    returns true iff two adjacent allocations share a bufferImageGranularity page.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static bool kira_vkmem_pages_conflict(
    uint64_t left_end,
    uint64_t right_start,
    uint64_t granularity) {
    if (granularity <= 1u || left_end == 0u) {
        return false;
    }
    uint64_t left_last_page = (left_end - 1u) / granularity;
    uint64_t right_first_page = right_start / granularity;
    return left_last_page >= right_first_page;
}

/*
 * Contract: kira_vkmem_ratio_scaled
 *   requires:   none.
 *   ensures:    returns floor((num * scale) / den) clamped to [0, scale]
 *               using pure integer arithmetic with zero uint64_t overflow.
 *   terminates: bounded by <= 64 right-shift iterations.
 *   effects:    none (pure).
 */
static uint32_t kira_vkmem_ratio_scaled(uint64_t num, uint64_t den, uint32_t scale) {
    if (den == 0u || num == 0u || scale == 0u) {
        return 0u;
    }
    if (num >= den) {
        return scale;
    }
    uint64_t s = (uint64_t)scale;
    uint64_t n = num;
    uint64_t d = den;
    while (n > (UINT64_MAX / s)) {
        n >>= 1u;
        d >>= 1u;
    }
    if (d == 0u) {
        return 0u;
    }
    uint64_t q = (n * s) / d;
    return (q > s) ? scale : (uint32_t)q;
}

/* ---- Checked HugePage-Aware Host Allocation Helpers ---- */

#define KIRA_VKMEM_HUGE_HDR_MAGIC UINT64_C(0x4B564D4848445231) /* "KVMHHDR1" */

typedef struct {
    kira_huge_buf_t buf;
    size_t          user_bytes;
    uint64_t        magic;
} kira_vkmem_huge_hdr_t;

#define KIRA_VKMEM_HUGE_HDR_STRIDE \
    (((sizeof(kira_vkmem_huge_hdr_t) + (_Alignof(max_align_t) - 1u)) / \
      _Alignof(max_align_t)) * _Alignof(max_align_t))

/*
 * Contract: kira_vkmem_checked_calloc
 *   requires:   none (out_bytes may be NULL).
 *   ensures:    returns NULL (and sets *out_bytes = 0 if out_bytes != NULL) when
 *               count == 0, elem_size == 0, count * elem_size + header overflows
 *               size_t, or kira_huge_alloc fails; otherwise returns a zeroed,
 *               max_align_t-aligned buffer owned by the caller (released with
 *               kira_vkmem_checked_free()) and stores the exact user byte count
 *               in *out_bytes when non-NULL.
 *   terminates: O(1) overflow check plus kira_huge_alloc.
 *   effects:    may allocate via kira_huge_alloc (2 MiB MADV_HUGEPAGE mmap when
 *               total allocation >= 2 MiB, heap fallback otherwise); writes
 *               *out_bytes when non-NULL.
 */
static void *kira_vkmem_checked_calloc(
    size_t count,
    size_t elem_size,
    size_t *out_bytes) {
    if (out_bytes != NULL) {
        *out_bytes = 0u;
    }
    if (count == 0u || elem_size == 0u || count > (SIZE_MAX / elem_size)) {
        return NULL;
    }
    size_t total_bytes = count * elem_size;
    size_t hdr_stride = KIRA_VKMEM_HUGE_HDR_STRIDE;
    if (total_bytes > (SIZE_MAX - hdr_stride)) {
        return NULL;
    }
    size_t alloc_bytes = hdr_stride + total_bytes;
    kira_huge_buf_t buf = {0};
    if (!kira_huge_alloc(alloc_bytes, true, &buf) ||
        !kira_huge_truss_buf_valid(&buf, alloc_bytes)) {
        kira_huge_free(&buf);
        return NULL;
    }
    uint8_t *base = (uint8_t *)buf.ptr;
    kira_vkmem_huge_hdr_t *hdr = (kira_vkmem_huge_hdr_t *)base;
    hdr->buf = buf;
    hdr->user_bytes = total_bytes;
    hdr->magic = KIRA_VKMEM_HUGE_HDR_MAGIC;
    if (out_bytes != NULL) {
        *out_bytes = total_bytes;
    }
    return (void *)(base + hdr_stride);
}

/*
 * Contract: kira_vkmem_checked_free
 *   requires:   ptr is NULL or was returned by kira_vkmem_checked_calloc().
 *   ensures:    safely ignores NULL or invalid magic; otherwise clears magic
 *               and releases the backing buffer via kira_huge_free().
 *   terminates: O(1).
 *   effects:    unmaps or frees the underlying kira_huge_buf_t allocation.
 */
static void kira_vkmem_checked_free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    const size_t hdr_stride = KIRA_VKMEM_HUGE_HDR_STRIDE;
    const uintptr_t addr = (uintptr_t)ptr;
    const uintptr_t align_mask = (uintptr_t)(_Alignof(max_align_t) - 1u);
    if (addr < (uintptr_t)hdr_stride || (addr & align_mask) != 0u) {
        return;
    }
    uint8_t *base = (uint8_t *)ptr - hdr_stride;
    kira_vkmem_huge_hdr_t *hdr = (kira_vkmem_huge_hdr_t *)base;
    if (hdr->magic != KIRA_VKMEM_HUGE_HDR_MAGIC) {
        return;
    }
    kira_huge_buf_t buf = hdr->buf;
    memset(hdr, 0, sizeof(*hdr));
    kira_huge_free(&buf);
}

/* ---- Chained Multi-2 MiB Metadata Arenas ---- */

/*
 * Contract: kira_vkmem_arena_create
 *   requires:   none.
 *   ensures:    on non-NULL return, arena is a zeroed control struct released
 *               with kira_vkmem_checked_free(), arena->buf satisfies
 *               kira_huge_truss_buf_valid for KIRA_HUGEPAGE_SIZE (2 MiB), and
 *               arena->capacity > 0.
 *   terminates: O(1).
 *   effects:    allocates arena control struct (kira_huge_alloc) and 2 MiB
 *               HugePage-advised backing buffer via kira_huge_alloc_tier.
 */
static kira_vkmem_arena_t *kira_vkmem_arena_create(void) {
    kira_vkmem_arena_t *arena =
        (kira_vkmem_arena_t *)kira_vkmem_checked_calloc(1u, sizeof(*arena), NULL);
    if (arena == NULL) {
        return NULL;
    }
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &arena->buf) ||
        !kira_huge_truss_buf_valid(&arena->buf, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena->buf);
        kira_vkmem_checked_free(arena);
        return NULL;
    }
    size_t backing_bytes =
        (arena->buf.mapped_len > 0u) ? arena->buf.mapped_len : KIRA_HUGEPAGE_SIZE;
    arena->capacity = backing_bytes / sizeof(kira_vkmem_block_t);
    if (arena->capacity == 0u) {
        kira_huge_free(&arena->buf);
        kira_vkmem_checked_free(arena);
        return NULL;
    }
    arena->used = 0u;
    arena->next = NULL;
    return arena;
}

/*
 * Contract: kira_vkmem_arena_destroy_all
 *   requires:   pool != NULL.
 *   ensures:    all chained 2 MiB metadata arenas are unmapped/freed and
 *               pool->arenas == NULL, pool->arena_count == 0,
 *               pool->node_free_list == NULL.
 *   terminates: bounded by pool->arena_count.
 *   effects:    frees arena buffers and structs; updates pool arena fields.
 */
static void kira_vkmem_arena_destroy_all(kira_vkmem_pool_t *pool) {
    kira_vkmem_arena_t *curr = pool->arenas;
    while (curr != NULL) {
        kira_vkmem_arena_t *next = curr->next;
        kira_huge_free(&curr->buf);
        kira_vkmem_checked_free(curr);
        curr = next;
    }
    pool->arenas = NULL;
    pool->arena_count = 0u;
    pool->node_free_list = NULL;
}

/*
 * Contract: kira_vkmem_block_alloc
 *   requires:   none (pool may be NULL for standalone fallback).
 *   ensures:    returns zero-initialized block node with KIRA_VKMEM_BLOCK_MAGIC_LIVE
 *               from node_free_list (requiring KIRA_VKMEM_BLOCK_MAGIC_FREED),
 *               active 2 MiB arena, newly chained 2 MiB arena, or checked
 *               kira_huge_alloc fallback; returns NULL on host OOM.
 *   terminates: O(1).
 *   effects:    may pop pool->node_free_list, bump arena->used, chain a new
 *               2 MiB arena, or allocate via kira_vkmem_checked_calloc.
 */
static kira_vkmem_block_t *kira_vkmem_block_alloc(kira_vkmem_pool_t *pool) {
    if (pool != NULL) {
        if (pool->node_free_list != NULL) {
            kira_vkmem_block_t *node = pool->node_free_list;
            if (node->magic != KIRA_VKMEM_BLOCK_MAGIC_FREED) {
                return NULL;
            }
            pool->node_free_list = node->next;
            memset(node, 0, sizeof(*node));
            node->magic = KIRA_VKMEM_BLOCK_MAGIC_LIVE;
            node->from_arena = true;
            return node;
        }
        if (pool->arenas != NULL &&
            pool->arenas->used < pool->arenas->capacity &&
            pool->arenas->buf.ptr != NULL) {
            kira_vkmem_block_t *base = (kira_vkmem_block_t *)pool->arenas->buf.ptr;
            kira_vkmem_block_t *node = &base[pool->arenas->used++];
            memset(node, 0, sizeof(*node));
            node->magic = KIRA_VKMEM_BLOCK_MAGIC_LIVE;
            node->from_arena = true;
            return node;
        }
        if (pool->use_hugepage_arenas && pool->arena_count < UINT32_MAX) {
            kira_vkmem_arena_t *next_arena = kira_vkmem_arena_create();
            if (next_arena != NULL && next_arena->capacity > 0u &&
                next_arena->buf.ptr != NULL) {
                next_arena->next = pool->arenas;
                pool->arenas = next_arena;
                pool->arena_count += 1u;
                kira_vkmem_block_t *base = (kira_vkmem_block_t *)next_arena->buf.ptr;
                kira_vkmem_block_t *node = &base[next_arena->used++];
                memset(node, 0, sizeof(*node));
                node->magic = KIRA_VKMEM_BLOCK_MAGIC_LIVE;
                node->from_arena = true;
                return node;
            }
            if (next_arena != NULL) {
                kira_huge_free(&next_arena->buf);
                kira_vkmem_checked_free(next_arena);
            }
        }
    }

    kira_vkmem_block_t *heap_node =
        (kira_vkmem_block_t *)kira_vkmem_checked_calloc(1u, sizeof(*heap_node), NULL);
    if (heap_node != NULL) {
        heap_node->magic = KIRA_VKMEM_BLOCK_MAGIC_LIVE;
        heap_node->from_arena = false;
    }
    return heap_node;
}

/*
 * Contract: kira_vkmem_block_free
 *   requires:   none (node may be NULL).
 *   ensures:    guards against NULL, double-free, and corrupted magic by
 *               requiring KIRA_VKMEM_BLOCK_MAGIC_LIVE, scrubs node metadata,
 *               pushes arena-backed nodes onto pool->node_free_list, and frees
 *               heap-backed nodes via kira_vkmem_checked_free().
 *   terminates: O(1) immediate return.
 *   effects:    updates pool->node_free_list or releases backing buffer.
 */
static void kira_vkmem_block_free(kira_vkmem_pool_t *pool, kira_vkmem_block_t *node) {
    if (node == NULL || node->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE) {
        return;
    }
    bool is_arena = node->from_arena;
    memset(node, 0, sizeof(*node));
    node->magic = KIRA_VKMEM_BLOCK_MAGIC_FREED;
    if (is_arena && pool != NULL) {
        node->from_arena = true;
        node->next = pool->node_free_list;
        pool->node_free_list = node;
        return;
    }
    kira_vkmem_checked_free(node);
}

/* ---- 32 Power-of-Two Free Buckets + Bitmap + <= 64 KiB Buddy Cache ---- */

/*
 * Contract: kira_vkmem_buddy_cache_invalidate
 *   requires:   pool != NULL, blk != NULL.
 *   ensures:    if blk->size <= KIRA_VKMEM_BUDDY_MAX_BYTES, any buddy_cache slot
 *               pointing to blk is cleared to NULL.
 *   terminates: O(1) immediate return.
 *   effects:    updates pool->buddy_cache[0..1][ord] when matching blk.
 */
static void kira_vkmem_buddy_cache_invalidate(
    kira_vkmem_pool_t *pool,
    const kira_vkmem_block_t *blk) {
    if (blk->size <= KIRA_VKMEM_BUDDY_MAX_BYTES) {
        uint32_t ord = kira_vkmem_size_to_order_ceil(blk->size);
        if (pool->buddy_cache[0][ord] == blk) {
            pool->buddy_cache[0][ord] = NULL;
        }
        if (pool->buddy_cache[1][ord] == blk) {
            pool->buddy_cache[1][ord] = NULL;
        }
    }
}

/*
 * Contract: kira_vkmem_buddy_cache_record
 *   requires:   pool != NULL, blk != NULL, !blk->in_use, blk->in_bucket.
 *   ensures:    if blk->size <= KIRA_VKMEM_BUDDY_MAX_BYTES and blk->type is
 *               valid, records blk in pool->buddy_cache[blk->type][ord] only,
 *               preventing cross-type cache pollution.
 *   terminates: O(1) immediate return.
 *   effects:    updates pool->buddy_cache[blk->type][ord].
 */
static void kira_vkmem_buddy_cache_record(
    kira_vkmem_pool_t *pool,
    kira_vkmem_block_t *blk) {
    if (blk->size <= KIRA_VKMEM_BUDDY_MAX_BYTES && kira_vkmem_valid_type(blk->type)) {
        uint32_t ord = kira_vkmem_size_to_order_ceil(blk->size);
        pool->buddy_cache[blk->type][ord] = blk;
    }
}

/*
 * Contract: kira_vkmem_bucket_insert
 *   requires:   pool != NULL, blk != NULL, !blk->in_use, !blk->in_bucket.
 *   ensures:    inserts blk at head of its power-of-two free bucket, sets
 *               blk->in_bucket = true, sets bitmap bit, and updates buddy_cache.
 *   terminates: O(1) immediate return.
 *   effects:    mutates pool->free_buckets, pool->free_bitmap, pool->buddy_cache,
 *               and blk->bucket_idx/in_bucket/free_prev/free_next.
 */
static void kira_vkmem_bucket_insert(
    kira_vkmem_pool_t *pool,
    kira_vkmem_block_t *blk) {
    uint32_t b = kira_vkmem_size_to_bucket(blk->size);
    blk->bucket_idx = (uint8_t)b;
    blk->in_bucket = true;
    blk->free_prev = NULL;
    blk->free_next = pool->free_buckets[b];
    if (pool->free_buckets[b] != NULL) {
        pool->free_buckets[b]->free_prev = blk;
    }
    pool->free_buckets[b] = blk;
    pool->free_bitmap |= (UINT32_C(1) << b);
    kira_vkmem_buddy_cache_record(pool, blk);
}

/*
 * Contract: kira_vkmem_bucket_links_valid
 *   requires:   pool != NULL, blk != NULL.
 *   ensures:    returns true iff blk is marked in_bucket with a valid bucket
 *               index and symmetric free_prev/free_next linkage anchored at
 *               pool->free_buckets[blk->bucket_idx].
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static bool kira_vkmem_bucket_links_valid(
    const kira_vkmem_pool_t *pool,
    const kira_vkmem_block_t *blk) {
    if (pool == NULL || blk == NULL || !blk->in_bucket) {
        return false;
    }
    uint32_t b = (uint32_t)blk->bucket_idx;
    if (b >= KIRA_VKMEM_NUM_BUCKETS) {
        return false;
    }
    if (blk->free_prev != NULL) {
        if (blk->free_prev->free_next != blk) {
            return false;
        }
    } else if (pool->free_buckets[b] != blk) {
        return false;
    }
    if (blk->free_next != NULL && blk->free_next->free_prev != blk) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_vkmem_bucket_remove
 *   requires:   pool != NULL, blk != NULL.
 *   ensures:    if blk->in_bucket and bucket links are valid, unlinks blk from
 *               its free bucket, clears bitmap bit if bucket becomes empty,
 *               invalidates buddy_cache, and sets blk->in_bucket = false.
 *   terminates: O(1) immediate return.
 *   effects:    mutates pool->free_buckets, pool->free_bitmap, pool->buddy_cache,
 *               and blk->in_bucket/free_prev/free_next.
 */
static void kira_vkmem_bucket_remove(
    kira_vkmem_pool_t *pool,
    kira_vkmem_block_t *blk) {
    if (!blk->in_bucket) {
        return;
    }
    if (!kira_vkmem_bucket_links_valid(pool, blk)) {
        return;
    }
    kira_vkmem_buddy_cache_invalidate(pool, blk);
    uint32_t b = (uint32_t)blk->bucket_idx;
    if (blk->free_prev != NULL) {
        blk->free_prev->free_next = blk->free_next;
    } else {
        pool->free_buckets[b] = blk->free_next;
    }
    if (blk->free_next != NULL) {
        blk->free_next->free_prev = blk->free_prev;
    }
    if (pool->free_buckets[b] == NULL) {
        pool->free_bitmap &= ~(UINT32_C(1) << b);
    }
    blk->free_prev = NULL;
    blk->free_next = NULL;
    blk->in_bucket = false;
}

/* ---- O(1) alloc_id Intrusive Hash Table ---- */

/*
 * Contract: kira_vkmem_hash_slot
 *   requires:   cap is 0 or a power of two.
 *   ensures:    returns 0 if cap == 0; otherwise returns deterministic bucket
 *               index in [0, cap - 1].
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline size_t kira_vkmem_hash_slot(uint64_t alloc_id, size_t cap) {
    if (cap == 0u) {
        return 0u;
    }
    uint64_t h = alloc_id * UINT64_C(0x9E3779B97F4A7C15);
    h ^= h >> 30u;
    h *= UINT64_C(0xBF58476D1CE4E5B9);
    h ^= h >> 27u;
    return (size_t)(h & (uint64_t)(cap - 1u));
}

/*
 * Contract: kira_vkmem_hash_grow
 *   requires:   pool != NULL, pool->hash_buckets != NULL, pool->hash_cap > 0.
 *   ensures:    on allocation success, doubles hash_cap without size_t overflow
 *               or zero-byte allocation, backs >= 2 MiB tables with 2 MiB
 *               MADV_HUGEPAGE mmap via kira_huge_alloc, preserves paired
 *               kira_vkmem_checked_free() teardown for pool->hash_buckets, and
 *               rehashes all active entries; on OOM or overflow, preserves
 *               existing hash table unchanged.
 *   terminates: bounded by pool->hash_cap + pool->alloc_count.
 *   effects:    may allocate new bucket array via kira_vkmem_checked_calloc,
 *               release old bucket array via kira_vkmem_checked_free, and
 *               update pool->hash_buckets/pool->hash_cap.
 */
static void kira_vkmem_hash_grow(kira_vkmem_pool_t *pool) {
    if (pool->hash_cap == 0u || pool->hash_cap > (SIZE_MAX / 2u)) {
        return;
    }
    size_t new_cap = pool->hash_cap * 2u;
    kira_vkmem_block_t **new_table =
        (kira_vkmem_block_t **)kira_vkmem_checked_calloc(
            new_cap, sizeof(kira_vkmem_block_t *), NULL);
    if (new_table == NULL) {
        return; /* Non-fatal: keep existing table with higher load factor */
    }
    for (size_t i = 0u; i < pool->hash_cap; ++i) {
        kira_vkmem_block_t *curr = pool->hash_buckets[i];
        while (curr != NULL) {
            kira_vkmem_block_t *next = curr->hash_next;
            size_t slot = kira_vkmem_hash_slot(curr->alloc_id, new_cap);
            curr->hash_next = new_table[slot];
            new_table[slot] = curr;
            curr = next;
        }
    }
    if (pool->hash_buckets != pool->hash_inline) {
        kira_vkmem_checked_free(pool->hash_buckets);
    }
    pool->hash_buckets = new_table;
    pool->hash_cap = new_cap;
}

/*
 * Contract: kira_vkmem_hash_insert
 *   requires:   pool != NULL, blk != NULL, blk->in_use,
 *               blk->alloc_id != KIRA_VKMEM_INVALID_ID.
 *   ensures:    blk is reachable via kira_vkmem_hash_find(pool, blk->alloc_id).
 *   terminates: O(1) amortized.
 *   effects:    may grow hash table and inserts blk into bucket chain.
 */
static void kira_vkmem_hash_insert(
    kira_vkmem_pool_t *pool,
    kira_vkmem_block_t *blk) {
    if (pool->alloc_count >= pool->hash_cap) {
        kira_vkmem_hash_grow(pool);
    }
    size_t slot = kira_vkmem_hash_slot(blk->alloc_id, pool->hash_cap);
    blk->hash_next = pool->hash_buckets[slot];
    pool->hash_buckets[slot] = blk;
}

/*
 * Contract: kira_vkmem_hash_find
 *   requires:   pool != NULL.
 *   ensures:    returns live active block matching alloc_id, or NULL if absent.
 *   terminates: O(1) expected (bounded by bucket chain length).
 *   effects:    none (read-only).
 */
static kira_vkmem_block_t *kira_vkmem_hash_find(
    const kira_vkmem_pool_t *pool,
    uint64_t alloc_id) {
    if (pool->hash_buckets == NULL || pool->hash_cap == 0u) {
        return NULL;
    }
    size_t slot = kira_vkmem_hash_slot(alloc_id, pool->hash_cap);
    for (kira_vkmem_block_t *curr = pool->hash_buckets[slot];
         curr != NULL;
         curr = curr->hash_next) {
        if (curr->magic == KIRA_VKMEM_BLOCK_MAGIC_LIVE &&
            curr->in_use && curr->alloc_id == alloc_id) {
            return curr;
        }
    }
    return NULL;
}

/*
 * Contract: kira_vkmem_hash_remove
 *   requires:   pool != NULL, blk != NULL.
 *   ensures:    unlinks blk from its hash bucket chain and clears blk->hash_next.
 *   terminates: O(1) expected (bounded by bucket chain length).
 *   effects:    updates pool->hash_buckets[slot] chain and blk->hash_next.
 */
static void kira_vkmem_hash_remove(
    kira_vkmem_pool_t *pool,
    const kira_vkmem_block_t *blk) {
    if (pool->hash_buckets == NULL || pool->hash_cap == 0u) {
        return;
    }
    size_t slot = kira_vkmem_hash_slot(blk->alloc_id, pool->hash_cap);
    kira_vkmem_block_t *prev = NULL;
    kira_vkmem_block_t *curr = pool->hash_buckets[slot];
    while (curr != NULL) {
        if (curr == blk) {
            if (prev != NULL) {
                prev->hash_next = curr->hash_next;
            } else {
                pool->hash_buckets[slot] = curr->hash_next;
            }
            curr->hash_next = NULL;
            return;
        }
        prev = curr;
        curr = curr->hash_next;
    }
}

/*
 * Contract: kira_vkmem_try_fit
 *   requires:   pool != NULL, block != NULL, out_offset != NULL,
 *               out_gran_pad != NULL, size > 0, alignment power-of-two.
 *   ensures:    on true, [*out_offset, *out_offset + size) lies within
 *               [block->offset, block->offset + block->size) without overflow,
 *               satisfies alignment, and avoids bufferImageGranularity page
 *               conflicts with block->prev and block->next.
 *   terminates: O(1) immediate return.
 *   effects:    writes *out_offset and *out_gran_pad on success only.
 */
static bool kira_vkmem_try_fit(
    const kira_vkmem_pool_t *pool,
    const kira_vkmem_block_t *block,
    uint64_t size,
    uint64_t alignment,
    kira_vkmem_suballoc_type_t type,
    uint64_t *out_offset,
    uint64_t *out_gran_pad) {
    if (pool == NULL || block == NULL || out_offset == NULL || out_gran_pad == NULL ||
        size == 0u || !kira_vkmem_is_power_of_two(alignment)) {
        return false;
    }
    if (block->in_use || !kira_vkmem_check_neighbor_guards(block)) {
        return false;
    }

    uint64_t base_aligned = 0u;
    if (!kira_vkmem_align_up(block->offset, alignment, &base_aligned)) {
        return false;
    }

    uint64_t offset = base_aligned;
    uint64_t gran = pool->buffer_image_granularity;
    if (gran > 1u && !kira_vkmem_is_power_of_two(gran)) {
        return false;
    }
    uint64_t gran_pad = 0u;

    /* Left-neighbor bufferImageGranularity check */
    if (gran > 1u &&
        block->prev != NULL &&
        block->prev->in_use &&
        kira_vkmem_types_conflict(block->prev->type, type)) {
        if (block->prev->size > UINT64_MAX - block->prev->offset) {
            return false;
        }
        uint64_t prev_end = block->prev->offset + block->prev->size;
        if (kira_vkmem_pages_conflict(prev_end, offset, gran)) {
            uint64_t prev_last_page = (prev_end - 1u) / gran;
            if (prev_last_page >= (UINT64_MAX / gran)) {
                return false;
            }
            uint64_t next_page_start = (prev_last_page + 1u) * gran;
            if (!kira_vkmem_align_up(next_page_start, alignment, &offset)) {
                return false;
            }
            if (offset < base_aligned) {
                return false;
            }
            gran_pad = offset - base_aligned;
        }
    }

    /* Bounds & uint64_t overflow check inside free block */
    uint64_t block_end = block->offset + block->size;
    if (offset < block->offset || offset > block_end ||
        size > UINT64_MAX - offset || size > (block_end - offset)) {
        return false;
    }
    uint64_t cand_end = offset + size;

    /* Right-neighbor bufferImageGranularity check */
    if (gran > 1u &&
        block->next != NULL &&
        block->next->in_use &&
        kira_vkmem_types_conflict(type, block->next->type)) {
        if (kira_vkmem_pages_conflict(cand_end, block->next->offset, gran)) {
            return false;
        }
    }

    *out_offset = offset;
    *out_gran_pad = gran_pad;
    return true;
}

/*
 * Contract: kira_vkmem_free_all_blocks
 *   requires:   pool != NULL.
 *   ensures:    all heap-allocated blocks, heap hash table, and 2 MiB arenas
 *               are released; pool->head/tail/hash_buckets/arenas are NULL.
 *   terminates: bounded by block count and arena count.
 *   effects:    frees host memory and unmaps 2 MiB arenas.
 */
static void kira_vkmem_free_all_blocks(kira_vkmem_pool_t *pool) {
    kira_vkmem_block_t *curr = pool->head;
    while (curr != NULL) {
        kira_vkmem_block_t *next = curr->next;
        if (!curr->from_arena) {
            kira_vkmem_checked_free(curr);
        }
        curr = next;
    }
    pool->head = NULL;
    pool->tail = NULL;
    if (pool->hash_buckets != NULL && pool->hash_buckets != pool->hash_inline) {
        kira_vkmem_checked_free(pool->hash_buckets);
    }
    pool->hash_buckets = NULL;
    pool->hash_cap = 0u;
    kira_vkmem_arena_destroy_all(pool);
}

/*
 * Contract: kira_vkmem_pool_init
 *   requires:   pool != NULL, config != NULL, config->total_size > 0,
 *               config->buffer_image_granularity == 0 or power-of-two.
 *   ensures:    pool is initialized with a single contiguous free block
 *               [0, total_size), 32-bucket bitmap, O(1) hash table, and
 *               optional chained 2 MiB MADV_HUGEPAGE backing arenas.
 *   terminates: O(1).
 *   effects:    allocates arena/initial node and initializes *pool.
 */
kira_vkmem_status_t kira_vkmem_pool_init(
    kira_vkmem_pool_t *pool,
    const kira_vkmem_pool_config_t *config) {
    if (pool == NULL || config == NULL || config->total_size == 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    uint64_t gran = config->buffer_image_granularity;
    if (gran == 0u) {
        gran = 1u;
    } else if (!kira_vkmem_is_power_of_two(gran)) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    memset(pool, 0, sizeof(*pool));
    pool->use_hugepage_arenas =
        (config->total_size >= (uint64_t)KIRA_HUGEPAGE_SIZE) ||
        ((config->heap_flags & KIRA_VKMEM_HEAP_HOST_VISIBLE) != 0u);

    if (pool->use_hugepage_arenas) {
        kira_vkmem_arena_t *arena = kira_vkmem_arena_create();
        if (arena != NULL) {
            pool->arenas = arena;
            pool->arena_count = 1u;
        }
    }

    kira_vkmem_block_t *initial = kira_vkmem_block_alloc(pool);
    if (initial == NULL) {
        kira_vkmem_arena_destroy_all(pool);
        return KIRA_VKMEM_ERR_HOST_OOM;
    }

    initial->offset = 0u;
    initial->size = config->total_size;
    initial->alloc_id = KIRA_VKMEM_INVALID_ID;
    initial->in_use = false;
    initial->zeroed = true;

    pool->total_size = config->total_size;
    pool->buffer_image_granularity = gran;
    pool->heap_flags = config->heap_flags;
    pool->next_alloc_id = 1u;
    pool->used_bytes = 0u;
    pool->free_bytes = config->total_size;
    pool->alloc_count = 0u;
    pool->free_block_count = 1u;
    pool->head = initial;
    pool->tail = initial;
    pool->hash_buckets = pool->hash_inline;
    pool->hash_cap = KIRA_VKMEM_HASH_INLINE_CAP;
    kira_vkmem_bucket_insert(pool, initial);
    pool->initialized = true;

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_pool_reset
 *   requires:   pool != NULL, pool->initialized == true.
 *   ensures:    on KIRA_VKMEM_OK, all prior blocks are released and pool holds
 *               a single free block [0, pool->total_size); on HOST_OOM, pool is
 *               unmodified.
 *   terminates: bounded by current block and extra arena count.
 *   effects:    resets pool block list, buckets, hash table, and counters.
 */
kira_vkmem_status_t kira_vkmem_pool_reset(kira_vkmem_pool_t *pool) {
    if (pool == NULL || !pool->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (pool->total_size == 0u || pool->hash_buckets == NULL || pool->hash_cap == 0u) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_block_t *initial = NULL;
    if (pool->arenas != NULL && pool->arenas->buf.ptr != NULL && pool->arenas->capacity > 0u) {
        /* Free any heap-allocated fallback blocks */
        kira_vkmem_block_t *curr = pool->head;
        while (curr != NULL) {
            kira_vkmem_block_t *next = curr->next;
            if (!curr->from_arena) {
                kira_vkmem_checked_free(curr);
            }
            curr = next;
        }
        /* Release secondary 2 MiB metadata arenas and MADV_DONTNEED-trim the primary arena */
        kira_vkmem_arena_t *extra = pool->arenas->next;
        while (extra != NULL) {
            kira_vkmem_arena_t *next_extra = extra->next;
            kira_huge_free(&extra->buf);
            kira_vkmem_checked_free(extra);
            extra = next_extra;
        }
        pool->arenas->next = NULL;
        pool->arena_count = 1u;
        pool->node_free_list = NULL;
        if (pool->arenas->buf.mapped_len > 0u &&
            pool->arenas->used <= (SIZE_MAX / sizeof(kira_vkmem_block_t))) {
            size_t touched = pool->arenas->used * sizeof(kira_vkmem_block_t);
            size_t keep_bytes = 4096u;
#if defined(__unix__) || defined(__APPLE__)
            long psize = sysconf(_SC_PAGESIZE);
            if (psize > 0) {
                keep_bytes = (size_t)psize;
            }
#endif
            if (touched > keep_bytes && pool->arenas->buf.mapped_len > keep_bytes) {
                size_t trim_end = (touched < pool->arenas->buf.mapped_len)
                                      ? kira_huge_align_up(touched, keep_bytes)
                                      : pool->arenas->buf.mapped_len;
                if (trim_end == 0u || trim_end > pool->arenas->buf.mapped_len) {
                    trim_end = pool->arenas->buf.mapped_len;
                }
                if (trim_end > keep_bytes) {
                    (void)kira_huge_dontneed(
                        (uint8_t *)pool->arenas->buf.ptr + keep_bytes,
                        trim_end - keep_bytes);
                }
            }
        }
        pool->arenas->used = 1u;
        initial = &((kira_vkmem_block_t *)pool->arenas->buf.ptr)[0];
        memset(initial, 0, sizeof(*initial));
        initial->magic = KIRA_VKMEM_BLOCK_MAGIC_LIVE;
        initial->from_arena = true;
    } else {
        initial = kira_vkmem_block_alloc(pool);
        if (initial == NULL) {
            return KIRA_VKMEM_ERR_HOST_OOM;
        }

        kira_vkmem_block_t *curr = pool->head;
        while (curr != NULL) {
            kira_vkmem_block_t *next = curr->next;
            if (curr != initial) {
                kira_vkmem_block_free(pool, curr);
            }
            curr = next;
        }
    }

    memset(pool->free_buckets, 0, sizeof(pool->free_buckets));
    pool->free_bitmap = 0u;
    memset(pool->buddy_cache, 0, sizeof(pool->buddy_cache));
    if (pool->hash_buckets != NULL && pool->hash_cap > 0u &&
        pool->hash_cap <= (SIZE_MAX / sizeof(kira_vkmem_block_t *))) {
        memset(pool->hash_buckets, 0, pool->hash_cap * sizeof(kira_vkmem_block_t *));
    }

    initial->offset = 0u;
    initial->size = pool->total_size;
    initial->alloc_id = KIRA_VKMEM_INVALID_ID;
    initial->alignment = 0u;
    initial->granularity_padding = 0u;
    initial->in_use = false;
    initial->in_bucket = false;
    initial->zeroed = true;
    initial->prev = NULL;
    initial->next = NULL;
    initial->free_prev = NULL;
    initial->free_next = NULL;
    initial->hash_next = NULL;

    pool->head = initial;
    pool->tail = initial;
    pool->used_bytes = 0u;
    pool->free_bytes = pool->total_size;
    pool->alloc_count = 0u;
    pool->free_block_count = 1u;
    pool->total_alloc_ops = 0u;
    pool->total_free_ops = 0u;
    pool->total_coalesce_ops = 0u;
    pool->granularity_pad_events = 0u;
    pool->granularity_pad_bytes = 0u;
    pool->buddy_fast_hits = 0u;
    kira_vkmem_bucket_insert(pool, initial);

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_pool_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    all block metadata, hash table, and hugepage backing arenas are
 *               freed and *pool is zeroed.
 *   terminates: bounded by current block and arena count.
 *   effects:    frees host memory/mappings and zeroes *pool.
 */
void kira_vkmem_pool_destroy(kira_vkmem_pool_t *pool) {
    if (pool == NULL) {
        return;
    }
    kira_vkmem_free_all_blocks(pool);
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_vkmem_alloc
 *   requires:   pool != NULL, pool->initialized, out_alloc != NULL, size > 0,
 *               alignment is a power-of-two, valid suballoc_type.
 *   ensures:    overflow-safe aligned sub-allocation within pool capacity
 *               with bufferImageGranularity isolation; uses O(1) <= 64 KiB
 *               buddy/slab fast path and 32-bucket bitmap best-fit; on error,
 *               pool is unmodified (strong exception safety).
 *   terminates: O(1) fast path or bounded by matching free bucket blocks.
 *   effects:    updates pool buckets, hash table, counters, and *out_alloc.
 */
kira_vkmem_status_t kira_vkmem_alloc(
    kira_vkmem_pool_t *pool,
    uint64_t size,
    uint64_t alignment,
    kira_vkmem_suballoc_type_t suballoc_type,
    kira_vkmem_alloc_t *out_alloc) {
    if (out_alloc != NULL) {
        memset(out_alloc, 0, sizeof(*out_alloc));
    }
    if (pool == NULL || !pool->initialized || out_alloc == NULL || size == 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (!kira_vkmem_valid_type(suballoc_type)) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (!kira_vkmem_is_power_of_two(alignment)) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    if (pool->free_bytes > pool->total_size ||
        pool->used_bytes > pool->total_size ||
        pool->hash_buckets == NULL || pool->hash_cap == 0u ||
        !kira_vkmem_is_power_of_two(pool->buffer_image_granularity)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (size > pool->free_bytes || size > pool->total_size ||
        pool->used_bytes > UINT64_MAX - size ||
        pool->free_block_count == 0u ||
        pool->alloc_count == UINT64_MAX) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }

    kira_vkmem_block_t *best_block = NULL;
    uint64_t best_offset = 0u;
    uint64_t best_gran_pad = 0u;
    uint64_t best_total_pad = UINT64_MAX;
    bool used_buddy_fast = false;

    /* <= 64 KiB integer buddy/slab O(1) fast path (per-type, no cross-type pollution) */
    if (size <= KIRA_VKMEM_BUDDY_MAX_BYTES) {
        uint32_t ord = kira_vkmem_size_to_order_ceil(size);
        for (uint32_t o = ord; o < KIRA_VKMEM_BUDDY_ORDERS; ++o) {
            kira_vkmem_block_t *cached = pool->buddy_cache[suballoc_type][o];
            if (cached != NULL && cached->magic == KIRA_VKMEM_BLOCK_MAGIC_LIVE &&
                !cached->in_use && cached->in_bucket &&
                cached->type == suballoc_type && cached->size >= size) {
                uint64_t cand_offset = 0u;
                uint64_t cand_gran_pad = 0u;
                if (kira_vkmem_try_fit(pool, cached, size, alignment, suballoc_type,
                                       &cand_offset, &cand_gran_pad) &&
                    cand_offset == cached->offset) {
                    best_block = cached;
                    best_offset = cand_offset;
                    best_gran_pad = cand_gran_pad;
                    used_buddy_fast = true;
                    break;
                }
            }
        }
    }

    /* 32 power-of-two free buckets + uint32_t bitmap best-fit search */
    if (best_block == NULL) {
        uint32_t min_bucket = kira_vkmem_size_to_bucket(size);
        uint32_t avail = (min_bucket < KIRA_VKMEM_NUM_BUCKETS)
                             ? (pool->free_bitmap & (~UINT32_C(0) << min_bucket))
                             : 0u;

        while (avail != 0u) {
            uint32_t b = kira_vkmem_ctz32(avail);
            avail &= (avail - 1u);

            for (kira_vkmem_block_t *curr = pool->free_buckets[b];
                 curr != NULL;
                 curr = curr->free_next) {
                if (curr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE || curr->in_use) {
                    return KIRA_VKMEM_ERR_CORRUPTED;
                }
                if (curr->size < size) {
                    continue;
                }
                uint64_t cand_offset = 0u;
                uint64_t cand_gran_pad = 0u;
                if (!kira_vkmem_try_fit(pool, curr, size, alignment, suballoc_type,
                                        &cand_offset, &cand_gran_pad)) {
                    continue;
                }

                uint64_t cand_total_pad = cand_offset - curr->offset;
                if (best_block == NULL ||
                    curr->size < best_block->size ||
                    (curr->size == best_block->size && cand_total_pad < best_total_pad) ||
                    (curr->size == best_block->size && cand_total_pad == best_total_pad &&
                     curr->offset < best_block->offset)) {
                    best_block = curr;
                    best_offset = cand_offset;
                    best_gran_pad = cand_gran_pad;
                    best_total_pad = cand_total_pad;
                }
            }

            /* All blocks in higher buckets (> b) are strictly larger for b < 31 */
            if (best_block != NULL) {
                if (size <= KIRA_VKMEM_BUDDY_MAX_BYTES &&
                    best_block->size <= KIRA_VKMEM_BUDDY_MAX_BYTES &&
                    best_total_pad == 0u) {
                    used_buddy_fast = true;
                }
                break;
            }
        }
    }

    if (best_block == NULL) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }
    if (!kira_vkmem_check_neighbor_guards(best_block)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    uint64_t leading_size = 0u;
    uint64_t trailing_offset = 0u;
    uint64_t trailing_size = 0u;
    if (!kira_vkmem_split_range(best_block->offset, best_block->size,
                                best_offset, size,
                                &leading_size, &trailing_offset, &trailing_size) ||
        trailing_offset > pool->total_size ||
        trailing_size > pool->total_size - trailing_offset) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Pre-allocate split nodes before mutating the list (strong exception safety) */
    kira_vkmem_block_t *lead_node = NULL;
    kira_vkmem_block_t *trail_node = NULL;

    if (leading_size > 0u) {
        lead_node = kira_vkmem_block_alloc(pool);
        if (lead_node == NULL) {
            return KIRA_VKMEM_ERR_HOST_OOM;
        }
    }
    if (trailing_size > 0u) {
        trail_node = kira_vkmem_block_alloc(pool);
        if (trail_node == NULL) {
            kira_vkmem_block_free(pool, lead_node);
            return KIRA_VKMEM_ERR_HOST_OOM;
        }
    }

    if (best_block->in_use || !kira_vkmem_bucket_links_valid(pool, best_block) ||
        (lead_node != NULL && trail_node != NULL &&
         pool->free_block_count >= UINT64_MAX - 1u) ||
        ((lead_node != NULL || trail_node != NULL) &&
         pool->free_block_count == UINT64_MAX)) {
        kira_vkmem_block_free(pool, lead_node);
        kira_vkmem_block_free(pool, trail_node);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Remove best_block from its free bucket before mutating its size/state */
    kira_vkmem_bucket_remove(pool, best_block);

    /* Splice leading free fragment if padding was needed */
    if (lead_node != NULL) {
        lead_node->offset = best_block->offset;
        lead_node->size = leading_size;
        lead_node->alloc_id = KIRA_VKMEM_INVALID_ID;
        lead_node->type = suballoc_type;
        lead_node->in_use = false;
        lead_node->zeroed = best_block->zeroed;
        lead_node->prev = best_block->prev;
        lead_node->next = best_block;
        if (best_block->prev != NULL) {
            best_block->prev->next = lead_node;
        } else {
            pool->head = lead_node;
        }
        best_block->prev = lead_node;
        pool->free_block_count += 1u;
        kira_vkmem_bucket_insert(pool, lead_node);
    }

    /* Splice trailing free fragment if space remains after allocation */
    if (trail_node != NULL) {
        trail_node->offset = trailing_offset;
        trail_node->size = trailing_size;
        trail_node->alloc_id = KIRA_VKMEM_INVALID_ID;
        trail_node->type = suballoc_type;
        trail_node->in_use = false;
        trail_node->zeroed = best_block->zeroed;
        trail_node->prev = best_block;
        trail_node->next = best_block->next;
        if (best_block->next != NULL) {
            best_block->next->prev = trail_node;
        } else {
            pool->tail = trail_node;
        }
        best_block->next = trail_node;
        pool->free_block_count += 1u;
        kira_vkmem_bucket_insert(pool, trail_node);
    }

    /* Convert best_block into the active allocation */
    uint64_t alloc_id = pool->next_alloc_id++;
    if (pool->next_alloc_id == KIRA_VKMEM_INVALID_ID) {
        pool->next_alloc_id = 1u;
    }
    while (alloc_id == KIRA_VKMEM_INVALID_ID ||
           kira_vkmem_hash_find(pool, alloc_id) != NULL) {
        alloc_id = pool->next_alloc_id++;
        if (pool->next_alloc_id == KIRA_VKMEM_INVALID_ID) {
            pool->next_alloc_id = 1u;
        }
    }

    best_block->offset = best_offset;
    best_block->size = size;
    best_block->alloc_id = alloc_id;
    best_block->alignment = alignment;
    best_block->granularity_padding = best_gran_pad;
    best_block->type = suballoc_type;
    best_block->in_use = true;

    pool->used_bytes += size;
    pool->free_bytes -= size;
    pool->alloc_count += 1u;
    pool->free_block_count -= 1u;
    if (pool->total_alloc_ops < UINT64_MAX) {
        pool->total_alloc_ops += 1u;
    }
    if (used_buddy_fast && pool->buddy_fast_hits < UINT64_MAX) {
        pool->buddy_fast_hits += 1u;
    }
    if (best_gran_pad > 0u) {
        if (pool->granularity_pad_events < UINT64_MAX) {
            pool->granularity_pad_events += 1u;
        }
        if (pool->granularity_pad_bytes <= UINT64_MAX - best_gran_pad) {
            pool->granularity_pad_bytes += best_gran_pad;
        } else {
            pool->granularity_pad_bytes = UINT64_MAX;
        }
    }

    kira_vkmem_hash_insert(pool, best_block);

    memset(out_alloc, 0, sizeof(*out_alloc));
    out_alloc->alloc_id = alloc_id;
    out_alloc->offset = best_offset;
    out_alloc->size = size;
    out_alloc->alignment = alignment;
    out_alloc->granularity_padding = best_gran_pad;
    out_alloc->type = suballoc_type;
    out_alloc->heap_flags = pool->heap_flags;

    return KIRA_VKMEM_OK;
}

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
    uint64_t alloc_id) {
    if (pool == NULL || !pool->initialized || alloc_id == KIRA_VKMEM_INVALID_ID) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    kira_vkmem_block_t *target = kira_vkmem_hash_find(pool, alloc_id);
    if (target == NULL) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }

    if (target->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
        !target->in_use || target->in_bucket || target->size == 0u ||
        target->size > pool->total_size ||
        target->offset > pool->total_size - target->size ||
        target->size > pool->used_bytes ||
        target->size > UINT64_MAX - pool->free_bytes ||
        pool->alloc_count == 0u ||
        pool->free_block_count == UINT64_MAX ||
        !kira_vkmem_check_neighbor_guards(target)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t merged_size = target->size;
    bool coalesce_left = false;
    bool coalesce_right = false;
    if (target->prev != NULL) {
        if (target->prev->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        if (!target->prev->in_use) {
            if (!kira_vkmem_bucket_links_valid(pool, target->prev) ||
                target->prev->size == 0u ||
                target->prev->size > UINT64_MAX - target->prev->offset ||
                target->prev->offset + target->prev->size != target->offset ||
                target->prev->size > UINT64_MAX - merged_size) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            merged_size += target->prev->size;
            coalesce_left = true;
        }
    }
    if (target->next != NULL) {
        if (target->next->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        if (!target->next->in_use) {
            if (!kira_vkmem_bucket_links_valid(pool, target->next) ||
                target->next->size == 0u ||
                target->offset + target->size != target->next->offset ||
                target->next->size > UINT64_MAX - merged_size) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            merged_size += target->next->size;
            coalesce_right = true;
        }
    }
    if (merged_size > pool->total_size) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_hash_remove(pool, target);

    /* Mark block free and update counters */
    pool->used_bytes -= target->size;
    pool->free_bytes += target->size;
    pool->alloc_count -= 1u;
    pool->free_block_count += 1u;
    if (pool->total_free_ops < UINT64_MAX) {
        pool->total_free_ops += 1u;
    }

    target->in_use = false;
    target->zeroed = false;
    target->alloc_id = KIRA_VKMEM_INVALID_ID;
    target->alignment = 0u;
    target->granularity_padding = 0u;

    /* Immediate left-neighbor coalescing (invariants pre-validated above) */
    if (coalesce_left) {
        kira_vkmem_block_t *left = target->prev;
        kira_vkmem_bucket_remove(pool, left);
        left->size += target->size;
        left->zeroed = left->zeroed && target->zeroed;
        left->type = target->type;
        left->next = target->next;
        if (target->next != NULL) {
            target->next->prev = left;
        } else {
            pool->tail = left;
        }
        kira_vkmem_block_free(pool, target);
        target = left;
        pool->free_block_count -= 1u;
        if (pool->total_coalesce_ops < UINT64_MAX) {
            pool->total_coalesce_ops += 1u;
        }
    }

    /* Immediate right-neighbor coalescing (invariants pre-validated above) */
    if (coalesce_right) {
        kira_vkmem_block_t *right = target->next;
        kira_vkmem_bucket_remove(pool, right);
        target->size += right->size;
        target->zeroed = target->zeroed && right->zeroed;
        target->next = right->next;
        if (right->next != NULL) {
            right->next->prev = target;
        } else {
            pool->tail = target;
        }
        kira_vkmem_block_free(pool, right);
        pool->free_block_count -= 1u;
        if (pool->total_coalesce_ops < UINT64_MAX) {
            pool->total_coalesce_ops += 1u;
        }
    }

    kira_vkmem_bucket_insert(pool, target);
    return KIRA_VKMEM_OK;
}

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
    kira_vkmem_alloc_t *out_alloc) {
    if (pool == NULL || !pool->initialized || out_alloc == NULL ||
        alloc_id == KIRA_VKMEM_INVALID_ID) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    const kira_vkmem_block_t *found = kira_vkmem_hash_find(pool, alloc_id);
    if (found == NULL) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }

    memset(out_alloc, 0, sizeof(*out_alloc));
    out_alloc->alloc_id = found->alloc_id;
    out_alloc->offset = found->offset;
    out_alloc->size = found->size;
    out_alloc->alignment = found->alignment;
    out_alloc->granularity_padding = found->granularity_padding;
    out_alloc->type = found->type;
    out_alloc->heap_flags = pool->heap_flags;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_get_stats
 *   requires:   pool != NULL, pool->initialized, out_stats != NULL.
 *   ensures:    populates *out_stats with exact byte counts and 0-float
 *               Q16.16 fixed-point and basis-points (bps) utilization &
 *               external fragmentation by inspecting only the lowest and
 *               highest non-empty free buckets.
 *   terminates: bounded by highest/lowest bucket occupancy.
 *   effects:    writes *out_stats.
 */
kira_vkmem_status_t kira_vkmem_get_stats(
    const kira_vkmem_pool_t *pool,
    kira_vkmem_stats_t *out_stats) {
    if (pool == NULL || !pool->initialized || out_stats == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (pool->total_size == 0u ||
        pool->used_bytes > pool->total_size ||
        pool->free_bytes > pool->total_size ||
        pool->used_bytes != pool->total_size - pool->free_bytes) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    memset(out_stats, 0, sizeof(*out_stats));

    uint64_t largest_free = 0u;
    uint64_t smallest_free = 0u;

    if (pool->free_bitmap != 0u) {
        uint32_t lo_bucket = kira_vkmem_ctz32(pool->free_bitmap);
        uint32_t hi_bucket = kira_vkmem_msb64((uint64_t)pool->free_bitmap);

        if (pool->free_buckets[lo_bucket] == NULL ||
            pool->free_buckets[hi_bucket] == NULL) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        smallest_free = UINT64_MAX;
        for (const kira_vkmem_block_t *curr = pool->free_buckets[lo_bucket];
             curr != NULL;
             curr = curr->free_next) {
            if (curr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE || curr->in_use) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (curr->size < smallest_free) {
                smallest_free = curr->size;
            }
        }
        for (const kira_vkmem_block_t *curr = pool->free_buckets[hi_bucket];
             curr != NULL;
             curr = curr->free_next) {
            if (curr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE || curr->in_use) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (curr->size > largest_free) {
                largest_free = curr->size;
            }
        }
    }

    uint32_t util_q16 =
        kira_vkmem_ratio_scaled(pool->used_bytes, pool->total_size, KIRA_VKMEM_Q16_ONE);
    uint32_t util_bps =
        kira_vkmem_ratio_scaled(pool->used_bytes, pool->total_size, KIRA_VKMEM_BPS_ONE);

    uint32_t frag_q16 = 0u;
    uint32_t frag_bps = 0u;
    if (pool->free_bytes > 0u) {
        uint32_t largest_q16 =
            kira_vkmem_ratio_scaled(largest_free, pool->free_bytes, KIRA_VKMEM_Q16_ONE);
        uint32_t largest_bps =
            kira_vkmem_ratio_scaled(largest_free, pool->free_bytes, KIRA_VKMEM_BPS_ONE);
        frag_q16 = (KIRA_VKMEM_Q16_ONE >= largest_q16)
                       ? (KIRA_VKMEM_Q16_ONE - largest_q16)
                       : 0u;
        frag_bps = (KIRA_VKMEM_BPS_ONE >= largest_bps)
                       ? (KIRA_VKMEM_BPS_ONE - largest_bps)
                       : 0u;
    }

    out_stats->total_size = pool->total_size;
    out_stats->used_bytes = pool->used_bytes;
    out_stats->free_bytes = pool->free_bytes;
    out_stats->alloc_count = pool->alloc_count;
    out_stats->free_block_count = pool->free_block_count;
    out_stats->largest_free_block = largest_free;
    out_stats->smallest_free_block = smallest_free;
    out_stats->total_alloc_ops = pool->total_alloc_ops;
    out_stats->total_free_ops = pool->total_free_ops;
    out_stats->total_coalesce_ops = pool->total_coalesce_ops;
    out_stats->granularity_pad_events = pool->granularity_pad_events;
    out_stats->granularity_pad_bytes = pool->granularity_pad_bytes;
    out_stats->buddy_fast_hits = pool->buddy_fast_hits;
    out_stats->arena_count = pool->arena_count;
    out_stats->utilization_q16 = util_q16;
    out_stats->external_fragmentation_q16 = frag_q16;
    out_stats->utilization_bps = util_bps;
    out_stats->external_fragmentation_bps = frag_bps;

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_validate
 *   requires:   pool != NULL, pool->initialized.
 *   ensures:    verifies contiguous [0, total_size) coverage, doubly-linked
 *               list symmetry, 32-bucket/bitmap consistency, buddy_cache
 *               validity, alloc_id hash table consistency, 2 MiB arena backing,
 *               coalescing invariant, alignment, and bufferImageGranularity.
 *   terminates: bounded by block, bucket, arena, and buddy-cache counts.
 *   effects:    none (read-only).
 */
kira_vkmem_status_t kira_vkmem_validate(const kira_vkmem_pool_t *pool) {
    if (pool == NULL || !pool->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (pool->total_size == 0u ||
        pool->next_alloc_id == KIRA_VKMEM_INVALID_ID ||
        !kira_vkmem_is_power_of_two(pool->buffer_image_granularity) ||
        pool->hash_buckets == NULL || pool->hash_cap == 0u ||
        !kira_vkmem_is_power_of_two((uint64_t)pool->hash_cap)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (pool->used_bytes > pool->total_size || pool->free_bytes > pool->total_size ||
        pool->used_bytes != pool->total_size - pool->free_bytes) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (pool->head == NULL || pool->tail == NULL) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (pool->head->prev != NULL || pool->tail->next != NULL) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    uint64_t expected_offset = 0u;
    uint64_t sum_used = 0u;
    uint64_t sum_free = 0u;
    uint64_t count_alloc = 0u;
    uint64_t count_free = 0u;
    const kira_vkmem_block_t *prev = NULL;
    const kira_vkmem_block_t *last_alloc = NULL;

    for (const kira_vkmem_block_t *curr = pool->head; curr != NULL; curr = curr->next) {
        if (curr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE || curr->prev != prev) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        if (curr->size == 0u || curr->offset != expected_offset) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        if (curr->size > pool->total_size - expected_offset) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        if (curr->size > UINT64_MAX - curr->offset) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }

        if (curr->in_use) {
            if (curr->in_bucket ||
                curr->alloc_id == KIRA_VKMEM_INVALID_ID ||
                !kira_vkmem_valid_type(curr->type)) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (kira_vkmem_hash_find(pool, curr->alloc_id) != curr) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (!kira_vkmem_is_power_of_two(curr->alignment) ||
                (curr->offset & (curr->alignment - 1u)) != 0u) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (last_alloc != NULL &&
                pool->buffer_image_granularity > 1u &&
                kira_vkmem_types_conflict(last_alloc->type, curr->type)) {
                uint64_t last_end = last_alloc->offset + last_alloc->size;
                if (kira_vkmem_pages_conflict(last_end, curr->offset,
                                              pool->buffer_image_granularity)) {
                    return KIRA_VKMEM_ERR_CORRUPTED;
                }
            }
            last_alloc = curr;
            sum_used += curr->size;
            count_alloc += 1u;
        } else {
            /* Strict coalescing invariant: no two adjacent free blocks */
            if (prev != NULL && !prev->in_use) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (!curr->in_bucket ||
                curr->bucket_idx != (uint8_t)kira_vkmem_size_to_bucket(curr->size)) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            sum_free += curr->size;
            count_free += 1u;
        }

        expected_offset += curr->size;
        prev = curr;
    }

    if (prev != pool->tail || expected_offset != pool->total_size) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (sum_used != pool->used_bytes || sum_free != pool->free_bytes ||
        count_alloc != pool->alloc_count || count_free != pool->free_block_count) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Verify 32-bucket linked lists and bitmap consistency */
    uint64_t bucket_free_total = 0u;
    for (uint32_t b = 0u; b < KIRA_VKMEM_NUM_BUCKETS; ++b) {
        bool bit_set = ((pool->free_bitmap & (UINT32_C(1) << b)) != 0u);
        bool non_empty = (pool->free_buckets[b] != NULL);
        if (bit_set != non_empty) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        const kira_vkmem_block_t *fprev = NULL;
        for (const kira_vkmem_block_t *fcurr = pool->free_buckets[b];
             fcurr != NULL;
             fcurr = fcurr->free_next) {
            if (fcurr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
                fcurr->in_use || !fcurr->in_bucket || fcurr->bucket_idx != (uint8_t)b ||
                fcurr->free_prev != fprev) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (bucket_free_total == UINT64_MAX) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            bucket_free_total += 1u;
            fprev = fcurr;
        }
    }
    if (bucket_free_total != pool->free_block_count) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Verify <= 64 KiB buddy lookaside cache entries point to live free bucket blocks of matching type */
    for (uint32_t t = 0u; t < 2u; ++t) {
        for (uint32_t ord = 0u; ord < KIRA_VKMEM_BUDDY_ORDERS; ++ord) {
            const kira_vkmem_block_t *cached = pool->buddy_cache[t][ord];
            if (cached != NULL) {
                if (cached->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
                    cached->in_use || !cached->in_bucket ||
                    cached->type != (kira_vkmem_suballoc_type_t)t ||
                    cached->size > KIRA_VKMEM_BUDDY_MAX_BYTES ||
                    kira_vkmem_size_to_order_ceil(cached->size) != ord) {
                    return KIRA_VKMEM_ERR_CORRUPTED;
                }
            }
        }
    }

    /* Verify chained 2 MiB metadata arenas */
    uint32_t counted_arenas = 0u;
    for (const kira_vkmem_arena_t *arena = pool->arenas;
         arena != NULL;
         arena = arena->next) {
        if (arena->used > arena->capacity ||
            !kira_huge_truss_buf_valid(&arena->buf, KIRA_HUGEPAGE_SIZE)) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        if (counted_arenas == UINT32_MAX) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        counted_arenas += 1u;
    }
    if (counted_arenas != pool->arena_count) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Verify hash table has no orphaned or invalid entries */
    uint64_t hash_entries = 0u;
    for (size_t i = 0u; i < pool->hash_cap; ++i) {
        for (const kira_vkmem_block_t *hcurr = pool->hash_buckets[i];
             hcurr != NULL;
             hcurr = hcurr->hash_next) {
            if (hcurr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
                !hcurr->in_use || hcurr->alloc_id == KIRA_VKMEM_INVALID_ID) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (hash_entries == UINT64_MAX) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            hash_entries += 1u;
        }
    }
    if (hash_entries != pool->alloc_count) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_pressure_anomaly_i8
 *   requires:   none (fail-closed 127 on NULL, uninitialized, or corrupted pool).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure/fragmentation
 *               score in [0, 126] for valid pools, or 127 (fail-closed) on
 *               invalid/corrupted state or free-bucket cycle.
 *   terminates: bounded by pool->free_block_count iterations over hi_bucket.
 *   effects:    none (pure).
 */
static int8_t kira_vkmem_pressure_anomaly_i8(const kira_vkmem_pool_t *pool) {
    if (pool == NULL || !pool->initialized || pool->total_size == 0u ||
        pool->used_bytes > pool->total_size ||
        pool->free_bytes != (pool->total_size - pool->used_bytes)) {
        return 127;
    }
    uint32_t util_q7 = kira_vkmem_ratio_scaled(pool->used_bytes, pool->total_size, 126u);
    uint32_t frag_q7 = 0u;
    if (pool->free_bytes > 0u) {
        if (pool->free_bitmap == 0u || pool->free_block_count == 0u) {
            return 127;
        }
        uint32_t hi_bucket = kira_vkmem_msb64((uint64_t)pool->free_bitmap);
        if (hi_bucket >= KIRA_VKMEM_NUM_BUCKETS) {
            return 127;
        }
        uint64_t largest_free = 0u;
        uint64_t steps = 0u;
        const kira_vkmem_block_t *curr = pool->free_buckets[hi_bucket];
        while (curr != NULL) {
            if (steps >= pool->free_block_count ||
                curr->magic != KIRA_VKMEM_BLOCK_MAGIC_LIVE ||
                curr->in_use || !curr->in_bucket ||
                curr->bucket_idx != (uint8_t)hi_bucket) {
                return 127;
            }
            if (curr->size > largest_free) {
                largest_free = curr->size;
            }
            curr = curr->free_next;
            steps += 1u;
        }
        if (largest_free == 0u || largest_free > pool->free_bytes) {
            return 127;
        }
        uint32_t largest_q7 = kira_vkmem_ratio_scaled(largest_free, pool->free_bytes, 126u);
        frag_q7 = (126u >= largest_q7) ? (126u - largest_q7) : 0u;
    }
    uint32_t score = (util_q7 * 3u + frag_q7) / 4u;
    return (score > 126u) ? (int8_t)126 : (int8_t)score;
}

/* ---- Study 149 S9: Generation-Tagged GPU Residency Table ---- */

struct kira_vkmem_res_arena {
    kira_huge_buf_t buf;
};

struct kira_vkmem_res_slot {
    uint64_t alloc_id;
    uint64_t pipeline_key_lo;
    uint64_t submit_seq;
    uint64_t last_used_tick;
    uint32_t generation;
    uint32_t next_free;
    kira_vkmem_res_state_t state;
    bool active;
    bool has_submit_seq;
};

_Static_assert(sizeof(kira_vkmem_huge_hdr_t) < 65536u, "kira_vkmem_huge_hdr_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_res_arena_t) < 65536u, "kira_vkmem_res_arena_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_res_slot_t) < 65536u, "kira_vkmem_res_slot_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_res_slot_t) > 0u, "kira_vkmem_res_slot_t must be non-empty");

/*
 * Contract: kira_vkmem_res_lookup_slot
 *   requires:   none (returns NULL on invalid/stale handle or uninitialized tbl).
 *   ensures:    returns active slot pointer iff handle.index < tbl->capacity,
 *               handle.generation != 0, slot->active, and
 *               slot->generation == handle.generation.
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static kira_vkmem_res_slot_t *kira_vkmem_res_lookup_slot(
    const kira_vkmem_res_table_t *tbl,
    kira_vkmem_res_handle_t handle) {
    if (tbl == NULL || !tbl->initialized || tbl->slots == NULL) {
        return NULL;
    }
    if (handle.index >= tbl->capacity || handle.generation == 0u) {
        return NULL;
    }
    kira_vkmem_res_slot_t *slot = &tbl->slots[handle.index];
    if (!slot->active || slot->generation != handle.generation) {
        return NULL;
    }
    return slot;
}

/*
 * Contract: kira_vkmem_res_reclaim_slot
 *   requires:   tbl != NULL, tbl->initialized, idx < tbl->capacity,
 *               tbl->slots[idx].active == true.
 *   ensures:    frees slot->alloc_id in tbl->pool (if valid), preserves
 *               slot->generation for stale-handle rejection, clears slot
 *               fields, pushes idx onto free_head, and decrements active_count.
 *   terminates: O(1) expected.
 *   effects:    frees pool allocation and updates tbl->slots[idx] and tbl.
 */
static void kira_vkmem_res_reclaim_slot(
    kira_vkmem_res_table_t *tbl,
    uint32_t idx) {
    kira_vkmem_res_slot_t *slot = &tbl->slots[idx];
    if (slot->alloc_id != KIRA_VKMEM_INVALID_ID && tbl->pool != NULL &&
        tbl->pool->initialized) {
        (void)kira_vkmem_free(tbl->pool, slot->alloc_id);
    }
    slot->alloc_id = KIRA_VKMEM_INVALID_ID;
    slot->pipeline_key_lo = 0u;
    slot->submit_seq = 0u;
    slot->last_used_tick = 0u;
    slot->state = KIRA_VKMEM_RES_UNPINNED;
    slot->active = false;
    slot->has_submit_seq = false;
    slot->next_free = tbl->free_head;
    tbl->free_head = idx;
    if (tbl->active_count > 0u) {
        tbl->active_count -= 1u;
    }
}

/*
 * Contract: kira_vkmem_res_table_init
 *   requires:   tbl != NULL, pool != NULL, pool->initialized == true,
 *               capacity > 0.
 *   ensures:    on KIRA_VKMEM_OK, *tbl has a checked heap control struct
 *               released with kira_vkmem_checked_free() and is backed by a
 *               >= 2 MiB MADV_HUGEPAGE arena (no 4 MiB cap) with `capacity`
 *               slots linked into an O(1) free list; on error, *tbl is zeroed.
 *   terminates: O(capacity).
 *   effects:    allocates arena control struct (kira_huge_alloc) and >= 2 MiB
 *               HugePage arena via kira_huge_alloc_tier; initializes *tbl.
 */
kira_vkmem_status_t kira_vkmem_res_table_init(
    kira_vkmem_res_table_t *tbl,
    kira_vkmem_pool_t *pool,
    uint32_t capacity) {
    if (tbl == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    memset(tbl, 0, sizeof(*tbl));

    if (pool == NULL || !pool->initialized || capacity == 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    const size_t slot_sz = sizeof(kira_vkmem_res_slot_t);
    const size_t cap = (size_t)capacity;
    if (cap > (SIZE_MAX / slot_sz)) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    size_t req_bytes = cap * slot_sz;
    size_t arena_bytes = (req_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : req_bytes;

    kira_vkmem_res_arena_t *arena =
        (kira_vkmem_res_arena_t *)kira_vkmem_checked_calloc(1u, sizeof(*arena), NULL);
    if (arena == NULL) {
        return KIRA_VKMEM_ERR_HOST_OOM;
    }
    if (!kira_huge_alloc_tier(arena_bytes, KIRA_HUGE_TIER_2M, true, &arena->buf) ||
        !kira_huge_truss_buf_valid(&arena->buf, arena_bytes)) {
        kira_huge_free(&arena->buf);
        kira_vkmem_checked_free(arena);
        return KIRA_VKMEM_ERR_HOST_OOM;
    }

    tbl->pool = pool;
    tbl->arena = arena;
    tbl->slots = (kira_vkmem_res_slot_t *)arena->buf.ptr;
    tbl->capacity = capacity;
    tbl->active_count = 0u;
    tbl->free_head = 0u;
    tbl->retired_seq = 0u;
    tbl->lru_clock = 0u;
    tbl->initialized = true;

    for (uint32_t i = 0u; i < capacity; ++i) {
        tbl->slots[i].next_free =
            (i + 1u < capacity) ? (i + 1u) : KIRA_VKMEM_RES_INVALID_INDEX;
    }
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_res_table_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    unmaps/frees the 2 MiB HugePage residency arena and zeroes *tbl.
 *   terminates: O(1).
 *   effects:    frees host mapping/memory and zeroes *tbl.
 */
void kira_vkmem_res_table_destroy(kira_vkmem_res_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    if (tbl->arena != NULL) {
        kira_huge_free(&tbl->arena->buf);
        kira_vkmem_checked_free(tbl->arena);
    }
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_vkmem_res_bind
 *   requires:   tbl != NULL, tbl->initialized, tbl->pool != NULL,
 *               alloc_id != KIRA_VKMEM_INVALID_ID, out_handle != NULL.
 *   ensures:    verifies alloc_id exists in tbl->pool, pops a free slot,
 *               increments its non-zero generation tag, binds metadata and
 *               PINNED/UNPINNED state, and writes *out_handle.
 *   terminates: O(1) expected.
 *   effects:    updates slot, free_head, active_count, lru_clock, and *out_handle.
 */
kira_vkmem_status_t kira_vkmem_res_bind(
    kira_vkmem_res_table_t *tbl,
    uint64_t alloc_id,
    uint64_t pipeline_key_lo,
    bool pinned,
    kira_vkmem_res_handle_t *out_handle) {
    if (tbl == NULL || !tbl->initialized || tbl->slots == NULL || tbl->pool == NULL ||
        !tbl->pool->initialized || alloc_id == KIRA_VKMEM_INVALID_ID ||
        out_handle == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (kira_vkmem_hash_find(tbl->pool, alloc_id) == NULL) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    if (tbl->free_head == KIRA_VKMEM_RES_INVALID_INDEX ||
        tbl->free_head >= tbl->capacity) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }

    uint32_t idx = tbl->free_head;
    kira_vkmem_res_slot_t *slot = &tbl->slots[idx];
    tbl->free_head = slot->next_free;

    uint32_t next_gen = slot->generation + 1u;
    if (next_gen == 0u) {
        next_gen = 1u;
    }

    slot->alloc_id = alloc_id;
    slot->pipeline_key_lo = pipeline_key_lo;
    slot->submit_seq = 0u;
    slot->last_used_tick = ++tbl->lru_clock;
    slot->generation = next_gen;
    slot->next_free = KIRA_VKMEM_RES_INVALID_INDEX;
    slot->state = pinned ? KIRA_VKMEM_RES_PINNED : KIRA_VKMEM_RES_UNPINNED;
    slot->active = true;
    slot->has_submit_seq = false;

    tbl->active_count += 1u;
    out_handle->index = idx;
    out_handle->generation = next_gen;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_res_submit
 *   requires:   tbl != NULL, tbl->initialized.
 *   ensures:    rejects stale/invalid or RETIRED handles; on KIRA_VKMEM_OK,
 *               latches max(submit_seq) and updates LRU timestamp.
 *   terminates: O(1).
 *   effects:    updates slot->submit_seq, slot->has_submit_seq, and lru_clock.
 */
kira_vkmem_status_t kira_vkmem_res_submit(
    kira_vkmem_res_table_t *tbl,
    kira_vkmem_res_handle_t handle,
    uint64_t submit_seq) {
    if (tbl == NULL || !tbl->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    kira_vkmem_res_slot_t *slot = kira_vkmem_res_lookup_slot(tbl, handle);
    if (slot == NULL) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    if (slot->state == KIRA_VKMEM_RES_RETIRED) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (!slot->has_submit_seq || submit_seq > slot->submit_seq) {
        slot->submit_seq = submit_seq;
        slot->has_submit_seq = true;
    }
    slot->last_used_tick = ++tbl->lru_clock;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_res_retire_defer
 *   requires:   tbl != NULL, tbl->initialized.
 *   ensures:    rejects stale/invalid handles; on KIRA_VKMEM_OK, marks slot
 *               KIRA_VKMEM_RES_RETIRED so reclamation waits until
 *               retired_seq >= submit_seq.
 *   terminates: O(1).
 *   effects:    updates slot->state to KIRA_VKMEM_RES_RETIRED.
 */
kira_vkmem_status_t kira_vkmem_res_retire_defer(
    kira_vkmem_res_table_t *tbl,
    kira_vkmem_res_handle_t handle) {
    if (tbl == NULL || !tbl->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    kira_vkmem_res_slot_t *slot = kira_vkmem_res_lookup_slot(tbl, handle);
    if (slot == NULL) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    slot->state = KIRA_VKMEM_RES_RETIRED;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_res_advance_timeline
 *   requires:   tbl != NULL, tbl->initialized, tbl->pool != NULL,
 *               tbl->pool->initialized.
 *   ensures:    monotonically advances tbl->retired_seq, reclaims all RETIRED
 *               slots whose submit_seq <= tbl->retired_seq (or unsubmitted),
 *               and when pressure_q7 >= 64 evicts the LRU non-in-flight
 *               UNPINNED slot while preserving all PINNED slots.
 *   terminates: bounded by 2 * tbl->capacity.
 *   effects:    frees reclaimed/evicted allocations in tbl->pool, recycles
 *               slots, and writes *out_reclaimed when non-NULL.
 */
kira_vkmem_status_t kira_vkmem_res_advance_timeline(
    kira_vkmem_res_table_t *tbl,
    uint64_t retired_seq,
    int8_t pressure_q7,
    uint32_t *out_reclaimed) {
    if (tbl == NULL || !tbl->initialized || tbl->slots == NULL || tbl->pool == NULL ||
        !tbl->pool->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (out_reclaimed != NULL) {
        *out_reclaimed = 0u;
    }
    if (retired_seq > tbl->retired_seq) {
        tbl->retired_seq = retired_seq;
    }

    uint32_t reclaimed = 0u;
    const bool check_lru = (pressure_q7 >= KIRA_VKMEM_RES_PRESSURE_THRESHOLD);
    uint32_t lru_idx = KIRA_VKMEM_RES_INVALID_INDEX;
    uint64_t lru_tick = UINT64_MAX;
    for (uint32_t i = 0u; i < tbl->capacity; ++i) {
        const kira_vkmem_res_slot_t *slot = &tbl->slots[i];
        if (!slot->active) {
            continue;
        }
        if (slot->state == KIRA_VKMEM_RES_RETIRED) {
            if (!slot->has_submit_seq || tbl->retired_seq >= slot->submit_seq) {
                kira_vkmem_res_reclaim_slot(tbl, i);
                reclaimed += 1u;
            }
        } else if (check_lru &&
                   slot->state == KIRA_VKMEM_RES_UNPINNED &&
                   (!slot->has_submit_seq || slot->submit_seq <= tbl->retired_seq)) {
            if (lru_idx == KIRA_VKMEM_RES_INVALID_INDEX ||
                slot->last_used_tick < lru_tick) {
                lru_tick = slot->last_used_tick;
                lru_idx = i;
            }
        }
    }

    if (lru_idx != KIRA_VKMEM_RES_INVALID_INDEX) {
        kira_vkmem_res_reclaim_slot(tbl, lru_idx);
        reclaimed += 1u;
    }

    if (out_reclaimed != NULL) {
        *out_reclaimed = reclaimed;
    }
    return KIRA_VKMEM_OK;
}

/* ---- 2 MiB-Aligned Multi-MiB Extent Contract Validator ---- */

typedef struct {
    uint64_t start_vaddr;
    uint64_t size;
} kira_vkmem_extent_t;

/*
 * Contract: kira_vkmem_validate_extents_2m
 *   requires:   count == 0 or extents != NULL.
 *   ensures:    returns KIRA_VKMEM_OK iff every extent has non-zero size,
 *               2 MiB-aligned start_vaddr and size (KIRA_HUGEPAGE_SIZE),
 *               non-overflowing [start_vaddr, start_vaddr + size), and sorted
 *               disjoint ordering (prev_end <= cur_start). No 4 MiB cap.
 *   terminates: O(count).
 *   effects:    none (pure read-only, 0-float, O(1) stack).
 */
static kira_vkmem_status_t kira_vkmem_validate_extents_2m(
    const kira_vkmem_extent_t *extents,
    size_t count) {
    const uint64_t align_mask = (uint64_t)KIRA_HUGEPAGE_SIZE - 1u;
    if (count == 0u) {
        return KIRA_VKMEM_OK;
    }
    if (extents == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    uint64_t prev_end = 0u;
    for (size_t i = 0u; i < count; ++i) {
        uint64_t start = extents[i].start_vaddr;
        uint64_t size = extents[i].size;
        if (size == 0u) {
            return KIRA_VKMEM_ERR_INVALID_ARG;
        }
        if ((start & align_mask) != 0u || (size & align_mask) != 0u) {
            return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
        }
        if (size > UINT64_MAX - start) {
            return KIRA_VKMEM_ERR_INVALID_ARG;
        }
        if (i > 0u && start < prev_end) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        prev_end = start + size;
    }
    return KIRA_VKMEM_OK;
}

/* ---- Unbounded 2 MiB Segregated Extent Pool, VPN Range Tree & Alloc-Site Tags ---- */

#define KIRA_VKMEM_VPN_SHIFT         12u
#define KIRA_VKMEM_VPN_SHIFT_4K      12u
#define KIRA_VKMEM_VPN_SHIFT_16K     14u
#define KIRA_VKMEM_VPN_SHIFT_64K     16u
#define KIRA_VKMEM_VPN_SHIFT_2M      21u
#define KIRA_VKMEM_VPN_SHIFT_MIN     KIRA_VKMEM_VPN_SHIFT_4K
#define KIRA_VKMEM_VPN_SHIFT_MAX     KIRA_VKMEM_VPN_SHIFT_2M
_Static_assert((UINT64_C(1) << KIRA_VKMEM_VPN_SHIFT_2M) == (uint64_t)KIRA_HUGEPAGE_SIZE,
               "KIRA_VKMEM_VPN_SHIFT_2M must match KIRA_HUGEPAGE_SIZE");
#define KIRA_VKMEM_EXT_BUCKETS       32u
#define KIRA_VKMEM_EXT_MAGIC_LIVE    UINT32_C(0x4B56454C) /* "KVEL" */
#define KIRA_VKMEM_EXT_MAGIC_FREED   UINT32_C(0x4B564546) /* "KVEF" */
#define KIRA_VKMEM_EXT_DEFAULT_SITES 16u
#define KIRA_VKMEM_EXT_DEFAULT_PROOF 64u
#define KIRA_VKMEM_PROT_R            UINT8_C(0x01)
#define KIRA_VKMEM_PROT_W            UINT8_C(0x02)
#define KIRA_VKMEM_PROT_X            UINT8_C(0x04)
#define KIRA_VKMEM_PROT_GUARD        UINT8_C(0x08)
#define KIRA_VKMEM_PROT_NOACCESS     UINT8_C(0x10)
#define KIRA_VKMEM_PROT_SEALED       UINT8_C(0x20)
#define KIRA_VKMEM_PROT_WRITECOPY    UINT8_C(0x40)
#define KIRA_VKMEM_PROT_SECRET       UINT8_C(0x80)
#define KIRA_VKMEM_PROT_RW           (KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_W)
#define KIRA_VKMEM_PROT_VALID        UINT8_C(0xFF)
#define KIRA_VKMEM_FAULT_DEMAND_ZERO       UINT32_C(0x01)
#define KIRA_VKMEM_FAULT_WRITE_WATCH_DIRTY UINT32_C(0x02)
#define KIRA_VKMEM_FAULT_FLAGS_VALID       UINT32_C(0x03)
#define KIRA_VKMEM_MGLRU_GENS              4u
#define KIRA_VKMEM_MGLRU_MAX_GEN           UINT8_C(3)
#define KIRA_VKMEM_COLOR_MASK              UINT8_C(0x0F)
#define KIRA_VKMEM_NODE_SHIFT              4u
#define KIRA_VKMEM_PROOF_SEED_HASH         UINT64_C(0xCBF29CE484222325)
#define KIRA_VKMEM_PROOF_OP_RECLAIM        UINT8_C(4)

typedef struct kira_vkmem_ext_node {
    uint64_t start_vaddr;
    uint64_t size;
    uint64_t start_vpn;
    uint64_t end_vpn;       /* inclusive */
    uint64_t max_end_vpn;   /* subtree augmented max end_vpn */
    uint64_t site_tag;
    uint64_t last_access_seq;
    uint32_t magic;
    uint32_t fault_flags;
    int32_t  height;
    uint8_t  bucket_idx;
    uint8_t  prot_mask;
    uint8_t  node_page_shift;
    uint8_t  color_node;    /* low 4 bits: L2 page color, high 4 bits: NUMA/VRAM partition ID */
    uint8_t  gen_age;       /* 4-gen MGLRU age in [0, KIRA_VKMEM_MGLRU_MAX_GEN] */
    bool     in_use;
    bool     in_bucket;
    bool     from_arena;
    struct kira_vkmem_ext_node *parent;
    struct kira_vkmem_ext_node *left;
    struct kira_vkmem_ext_node *right;
    struct kira_vkmem_ext_node *free_prev;
    struct kira_vkmem_ext_node *free_next;
    struct kira_vkmem_ext_node *pool_next; /* free-node recycling list */
} kira_vkmem_ext_node_t;

typedef struct kira_vkmem_ext_arena {
    kira_huge_buf_t buf;
    size_t capacity;
    size_t used;
    struct kira_vkmem_ext_arena *next;
} kira_vkmem_ext_arena_t;

typedef struct {
    uint64_t site_tag;
    uint64_t live_bytes;
    uint64_t peak_bytes;
    uint64_t alloc_count;
    uint64_t free_count;
    bool     occupied;
} kira_vkmem_site_stat_t;

typedef struct {
    uint64_t seq;
    uint64_t start_vpn;
    uint64_t end_vpn;
    uint64_t site_tag;
    uint64_t chain_hash;
    uint8_t  op; /* 1 = alloc, 2 = free, 3 = seal, 4 = reclaim */
} kira_vkmem_proof_rec_t;

typedef struct {
    kira_vkmem_ext_arena_t *arenas;
    kira_vkmem_ext_node_t  *node_free_list;
    kira_vkmem_ext_node_t  *vpn_root;
    kira_vkmem_ext_node_t  *vad_hint;
    kira_vkmem_ext_node_t  *free_buckets[KIRA_VKMEM_EXT_BUCKETS];
    uint32_t free_bitmap;
    uint32_t arena_count;
    uint64_t active_extents;
    uint64_t free_extents;
    uint64_t active_bytes;
    uint64_t free_bytes;
    uint64_t reclaimed_extents;
    uint64_t reclaimed_bytes;
    uint64_t access_seq;
    uint64_t next_seq;
    uint64_t proof_chain_hash;
    uint64_t proof_hash;
    kira_vkmem_site_stat_t *sites;
    size_t site_cap;
    size_t site_count;
    kira_vkmem_proof_rec_t *proof_ring;
    size_t proof_cap;
    size_t proof_head;
    size_t proof_count;
    uint8_t page_shift;
    uint8_t default_color_node;
    bool initialized;
} kira_vkmem_extpool_t;

_Static_assert(sizeof(kira_vkmem_ext_node_t) < 65536u, "kira_vkmem_ext_node_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_ext_arena_t) < 65536u, "kira_vkmem_ext_arena_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_site_stat_t) < 65536u, "kira_vkmem_site_stat_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_proof_rec_t) < 65536u, "kira_vkmem_proof_rec_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_vkmem_extpool_t) < 65536u, "kira_vkmem_extpool_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_vkmem_hash_u64_mix
 *   requires:   none.
 *   ensures:    returns deterministic 64-bit splitmix64 digest of x (0-float).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint64_t kira_vkmem_hash_u64_mix(uint64_t x) {
    x += UINT64_C(0x9E3779B97F4A7C15);
    x = (x ^ (x >> 30u)) * UINT64_C(0xBF58476D1CE4E5B9);
    x = (x ^ (x >> 27u)) * UINT64_C(0x94D049BB133111EB);
    return x ^ (x >> 31u);
}

/*
 * Contract: kira_vkmem_vpn_height
 *   requires:   none (NULL-safe).
 *   ensures:    returns 0 for NULL, otherwise node->height.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline int32_t kira_vkmem_vpn_height(const kira_vkmem_ext_node_t *n) {
    return (n != NULL) ? n->height : 0;
}

/*
 * Contract: kira_vkmem_vpn_update
 *   requires:   n != NULL.
 *   ensures:    recomputes n->height and n->max_end_vpn from n and its direct
 *               children without recursion.
 *   terminates: O(1).
 *   effects:    updates n->height and n->max_end_vpn.
 */
static inline void kira_vkmem_vpn_update(kira_vkmem_ext_node_t *n) {
    int32_t lh = kira_vkmem_vpn_height(n->left);
    int32_t rh = kira_vkmem_vpn_height(n->right);
    n->height = ((lh > rh) ? lh : rh) + 1;
    uint64_t m = n->end_vpn;
    if (n->left != NULL && n->left->max_end_vpn > m) {
        m = n->left->max_end_vpn;
    }
    if (n->right != NULL && n->right->max_end_vpn > m) {
        m = n->right->max_end_vpn;
    }
    n->max_end_vpn = m;
}

/*
 * Contract: kira_vkmem_vpn_rotate_left
 *   requires:   root != NULL, x != NULL, x->right != NULL.
 *   ensures:    performs O(1) left rotation preserving BST key order, parent
 *               links, height, and max_end_vpn augmentation.
 *   terminates: O(1).
 *   effects:    mutates *root and parent/child pointers around x.
 */
static void kira_vkmem_vpn_rotate_left(
    kira_vkmem_ext_node_t **root,
    kira_vkmem_ext_node_t *x) {
    kira_vkmem_ext_node_t *y = x->right;
    kira_vkmem_ext_node_t *t2 = y->left;
    y->left = x;
    x->right = t2;
    if (t2 != NULL) {
        t2->parent = x;
    }
    y->parent = x->parent;
    if (x->parent == NULL) {
        *root = y;
    } else if (x->parent->left == x) {
        x->parent->left = y;
    } else {
        x->parent->right = y;
    }
    x->parent = y;
    kira_vkmem_vpn_update(x);
    kira_vkmem_vpn_update(y);
}

/*
 * Contract: kira_vkmem_vpn_rotate_right
 *   requires:   root != NULL, y != NULL, y->left != NULL.
 *   ensures:    performs O(1) right rotation preserving BST key order, parent
 *               links, height, and max_end_vpn augmentation.
 *   terminates: O(1).
 *   effects:    mutates *root and parent/child pointers around y.
 */
static void kira_vkmem_vpn_rotate_right(
    kira_vkmem_ext_node_t **root,
    kira_vkmem_ext_node_t *y) {
    kira_vkmem_ext_node_t *x = y->left;
    kira_vkmem_ext_node_t *t2 = x->right;
    x->right = y;
    y->left = t2;
    if (t2 != NULL) {
        t2->parent = y;
    }
    x->parent = y->parent;
    if (y->parent == NULL) {
        *root = x;
    } else if (y->parent->left == y) {
        y->parent->left = x;
    } else {
        y->parent->right = x;
    }
    y->parent = x;
    kira_vkmem_vpn_update(y);
    kira_vkmem_vpn_update(x);
}

/*
 * Contract: kira_vkmem_vpn_rebalance_up
 *   requires:   root != NULL (vad_hint may be NULL).
 *   ensures:    iteratively walks parent pointers from start to *root,
 *               updating height/max_end_vpn, restoring AVL balance |lh-rh|<=1,
 *               and invalidating *vad_hint to NULL whenever a rotation occurs.
 *   terminates: O(log N) iterative walk with O(1) stack.
 *   effects:    mutates *root, ancestor linkage/augmentation, and *vad_hint on rotation.
 */
static void kira_vkmem_vpn_rebalance_up(
    kira_vkmem_ext_node_t **root,
    kira_vkmem_ext_node_t *start,
    kira_vkmem_ext_node_t **vad_hint) {
    kira_vkmem_ext_node_t *cur = start;
    while (cur != NULL) {
        kira_vkmem_vpn_update(cur);
        int32_t bf = kira_vkmem_vpn_height(cur->left) - kira_vkmem_vpn_height(cur->right);
        if (bf > 1 && cur->left != NULL) {
            int32_t lbf = kira_vkmem_vpn_height(cur->left->left) -
                          kira_vkmem_vpn_height(cur->left->right);
            if (lbf < 0) {
                kira_vkmem_vpn_rotate_left(root, cur->left);
            }
            kira_vkmem_vpn_rotate_right(root, cur);
            if (vad_hint != NULL) {
                *vad_hint = NULL;
            }
            cur = cur->parent;
            continue;
        }
        if (bf < -1 && cur->right != NULL) {
            int32_t rbf = kira_vkmem_vpn_height(cur->right->left) -
                          kira_vkmem_vpn_height(cur->right->right);
            if (rbf > 0) {
                kira_vkmem_vpn_rotate_right(root, cur->right);
            }
            kira_vkmem_vpn_rotate_left(root, cur);
            if (vad_hint != NULL) {
                *vad_hint = NULL;
            }
            cur = cur->parent;
            continue;
        }
        cur = cur->parent;
    }
}

/*
 * Contract: kira_vkmem_vpn_tree_find_overlap
 *   requires:   start_vpn <= end_vpn (vad_hint may be NULL).
 *   ensures:    checks *vad_hint first as an O(1) MRU fast path when live and
 *               overlapping [start_vpn, end_vpn]; otherwise iteratively returns
 *               an active overlapping node (updating *vad_hint) or NULL if disjoint.
 *   terminates: O(1) on MRU hit, O(log N) iterative descent with O(1) stack on miss.
 *   effects:    updates *vad_hint on tree hit when vad_hint != NULL.
 */
static kira_vkmem_ext_node_t *kira_vkmem_vpn_tree_find_overlap(
    kira_vkmem_ext_node_t *root,
    uint64_t start_vpn,
    uint64_t end_vpn,
    kira_vkmem_ext_node_t **vad_hint) {
    if (start_vpn > end_vpn) {
        return NULL;
    }
    if (vad_hint != NULL && *vad_hint != NULL) {
        kira_vkmem_ext_node_t *hint = *vad_hint;
        if (hint->magic == KIRA_VKMEM_EXT_MAGIC_LIVE &&
            hint->start_vpn <= end_vpn && start_vpn <= hint->end_vpn) {
            return hint;
        }
    }
    kira_vkmem_ext_node_t *cur = root;
    while (cur != NULL) {
        if (cur->start_vpn <= end_vpn && start_vpn <= cur->end_vpn) {
            if (vad_hint != NULL) {
                *vad_hint = cur;
            }
            return cur;
        }
        if (cur->left != NULL && cur->left->max_end_vpn >= start_vpn) {
            cur = cur->left;
        } else {
            cur = cur->right;
        }
    }
    return NULL;
}

/*
 * Contract: kira_vkmem_vpn_tree_insert
 *   requires:   root != NULL, node != NULL, node->start_vpn <= node->end_vpn.
 *   ensures:    rejects overlapping [start_vpn, end_vpn] with false leaving tree
 *               unmodified; otherwise inserts node iteratively and rebalances.
 *   terminates: O(log N) iterative descent and rebalance with O(1) stack.
 *   effects:    mutates *root and node tree pointers/augmentation on success.
 */
static bool kira_vkmem_vpn_tree_insert(
    kira_vkmem_ext_node_t **root,
    kira_vkmem_ext_node_t *node) {
    if (root == NULL || node == NULL || node->start_vpn > node->end_vpn) {
        return false;
    }
    if (kira_vkmem_vpn_tree_find_overlap(*root, node->start_vpn, node->end_vpn, NULL) != NULL) {
        return false;
    }
    node->left = NULL;
    node->right = NULL;
    node->parent = NULL;
    node->height = 1;
    node->max_end_vpn = node->end_vpn;

    if (*root == NULL) {
        *root = node;
        return true;
    }
    kira_vkmem_ext_node_t *cur = *root;
    kira_vkmem_ext_node_t *parent = NULL;
    while (cur != NULL) {
        parent = cur;
        if (node->start_vpn < cur->start_vpn) {
            cur = cur->left;
        } else {
            cur = cur->right;
        }
    }
    node->parent = parent;
    if (node->start_vpn < parent->start_vpn) {
        parent->left = node;
    } else {
        parent->right = node;
    }
    kira_vkmem_vpn_rebalance_up(root, parent, NULL);
    return true;
}

/*
 * Contract: kira_vkmem_vpn_transplant
 *   requires:   root != NULL, u != NULL.
 *   ensures:    replaces subtree rooted at u with subtree v (may be NULL).
 *   terminates: O(1).
 *   effects:    mutates *root and parent/child linkage.
 */
static void kira_vkmem_vpn_transplant(
    kira_vkmem_ext_node_t **root,
    kira_vkmem_ext_node_t *u,
    kira_vkmem_ext_node_t *v) {
    if (u->parent == NULL) {
        *root = v;
    } else if (u == u->parent->left) {
        u->parent->left = v;
    } else {
        u->parent->right = v;
    }
    if (v != NULL) {
        v->parent = u->parent;
    }
}

/*
 * Contract: kira_vkmem_vpn_tree_remove
 *   requires:   root != NULL, node != NULL (vad_hint may be NULL).
 *   ensures:    iteratively removes node from the AVL range tree, invalidates
 *               *vad_hint to NULL, clears parent/left/right links, and restores
 *               balance & max_end_vpn.
 *   terminates: O(log N) with O(1) stack.
 *   effects:    mutates *root, tree links/augmentation, and *vad_hint.
 */
static void kira_vkmem_vpn_tree_remove(
    kira_vkmem_ext_node_t **root,
    kira_vkmem_ext_node_t *node,
    kira_vkmem_ext_node_t **vad_hint) {
    if (root == NULL || node == NULL) {
        return;
    }
    if (vad_hint != NULL) {
        *vad_hint = NULL;
    }
    kira_vkmem_ext_node_t *rebal = NULL;
    if (node->left == NULL) {
        rebal = node->parent;
        kira_vkmem_vpn_transplant(root, node, node->right);
    } else if (node->right == NULL) {
        rebal = node->parent;
        kira_vkmem_vpn_transplant(root, node, node->left);
    } else {
        kira_vkmem_ext_node_t *succ = node->right;
        while (succ->left != NULL) {
            succ = succ->left;
        }
        if (succ->parent != node) {
            rebal = succ->parent;
            kira_vkmem_vpn_transplant(root, succ, succ->right);
            succ->right = node->right;
            succ->right->parent = succ;
        } else {
            rebal = succ;
        }
        kira_vkmem_vpn_transplant(root, node, succ);
        succ->left = node->left;
        succ->left->parent = succ;
        kira_vkmem_vpn_update(succ);
    }
    node->parent = NULL;
    node->left = NULL;
    node->right = NULL;
    node->height = 0;
    if (rebal != NULL) {
        kira_vkmem_vpn_rebalance_up(root, rebal, vad_hint);
    }
}

/*
 * Contract: kira_vkmem_node_page_shift_allowed
 *   requires:   none.
 *   ensures:    returns true iff shift is one of the supported per-node
 *               granularities: 4 KiB (12), 16 KiB (14), 64 KiB (16), or
 *               2 MiB (21).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_node_page_shift_allowed(uint8_t shift) {
    return (shift == KIRA_VKMEM_VPN_SHIFT_4K) ||
           (shift == KIRA_VKMEM_VPN_SHIFT_16K) ||
           (shift == KIRA_VKMEM_VPN_SHIFT_64K) ||
           (shift == KIRA_VKMEM_VPN_SHIFT_2M);
}

/*
 * Contract: kira_vkmem_vpn_tree_validate
 *   requires:   none (empty tree returns true).
 *   ensures:    iteratively (Morris-free parent-pointer in-order walk, O(1) stack)
 *               verifies strict sorted disjoint VPN order, parent symmetry,
 *               height/balance factor |lh-rh|<=1, max_end_vpn augmentation, and
 *               counts nodes into *out_count when non-NULL.
 *   terminates: O(N) iterative walk with O(1) stack.
 *   effects:    writes *out_count when non-NULL.
 */
static bool kira_vkmem_vpn_tree_validate(
    const kira_vkmem_ext_node_t *root,
    uint64_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0u;
    }
    if (root == NULL) {
        return true;
    }
    if (root->parent != NULL) {
        return false;
    }
    const kira_vkmem_ext_node_t *cur = root;
    while (cur->left != NULL) {
        if (cur->left->parent != cur) {
            return false;
        }
        cur = cur->left;
    }
    bool have_prev = false;
    uint64_t prev_end_vpn = 0u;
    uint64_t count = 0u;

    while (cur != NULL) {
        if (cur->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
            cur->start_vpn > cur->end_vpn ||
            cur->size == 0u ||
            cur->size > UINT64_MAX - cur->start_vaddr ||
            (cur->prot_mask & (uint8_t)(~KIRA_VKMEM_PROT_VALID)) != 0u ||
            (cur->fault_flags & (uint32_t)(~KIRA_VKMEM_FAULT_FLAGS_VALID)) != 0u ||
            (cur->node_page_shift != 0u &&
             !kira_vkmem_node_page_shift_allowed(cur->node_page_shift))) {
            return false;
        }
        if (have_prev && cur->start_vpn <= prev_end_vpn) {
            return false;
        }
        int32_t lh = kira_vkmem_vpn_height(cur->left);
        int32_t rh = kira_vkmem_vpn_height(cur->right);
        int32_t expected_h = ((lh > rh) ? lh : rh) + 1;
        if (cur->height != expected_h || (lh - rh) > 1 || (rh - lh) > 1) {
            return false;
        }
        uint64_t expected_max = cur->end_vpn;
        if (cur->left != NULL) {
            if (cur->left->parent != cur) {
                return false;
            }
            if (cur->left->max_end_vpn > expected_max) {
                expected_max = cur->left->max_end_vpn;
            }
        }
        if (cur->right != NULL) {
            if (cur->right->parent != cur) {
                return false;
            }
            if (cur->right->max_end_vpn > expected_max) {
                expected_max = cur->right->max_end_vpn;
            }
        }
        if (cur->max_end_vpn != expected_max) {
            return false;
        }
        have_prev = true;
        prev_end_vpn = cur->end_vpn;
        if (count == UINT64_MAX) {
            return false;
        }
        count += 1u;

        if (cur->right != NULL) {
            cur = cur->right;
            while (cur->left != NULL) {
                if (cur->left->parent != cur) {
                    return false;
                }
                cur = cur->left;
            }
        } else {
            const kira_vkmem_ext_node_t *p = cur->parent;
            while (p != NULL && cur == p->right) {
                cur = p;
                p = p->parent;
            }
            cur = p;
        }
    }
    if (out_count != NULL) {
        *out_count = count;
    }
    return true;
}

/*
 * Contract: kira_vkmem_ext_node_alloc
 *   requires:   ep != NULL.
 *   ensures:    returns zero-initialized node with KIRA_VKMEM_EXT_MAGIC_LIVE from
 *               free list (requiring KIRA_VKMEM_EXT_MAGIC_FREED), active 2 MiB
 *               arena, newly chained 2 MiB arena, or checked fallback; NULL on
 *               corruption or OOM.
 *   terminates: O(1).
 *   effects:    may allocate/chain a new 2 MiB HugePage arena.
 */
static kira_vkmem_ext_node_t *kira_vkmem_ext_node_alloc(kira_vkmem_extpool_t *ep) {
    if (ep->node_free_list != NULL) {
        kira_vkmem_ext_node_t *n = ep->node_free_list;
        if (n->magic != KIRA_VKMEM_EXT_MAGIC_FREED) {
            return NULL;
        }
        ep->node_free_list = n->pool_next;
        memset(n, 0, sizeof(*n));
        n->magic = KIRA_VKMEM_EXT_MAGIC_LIVE;
        n->from_arena = true;
        return n;
    }
    if (ep->arenas != NULL && ep->arenas->used < ep->arenas->capacity &&
        ep->arenas->buf.ptr != NULL) {
        kira_vkmem_ext_node_t *base = (kira_vkmem_ext_node_t *)ep->arenas->buf.ptr;
        kira_vkmem_ext_node_t *n = &base[ep->arenas->used++];
        memset(n, 0, sizeof(*n));
        n->magic = KIRA_VKMEM_EXT_MAGIC_LIVE;
        n->from_arena = true;
        return n;
    }
    if (ep->arena_count < UINT32_MAX) {
        kira_vkmem_ext_arena_t *a =
            (kira_vkmem_ext_arena_t *)kira_vkmem_checked_calloc(1u, sizeof(*a), NULL);
        if (a != NULL) {
            if (kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &a->buf) &&
                kira_huge_truss_buf_valid(&a->buf, KIRA_HUGEPAGE_SIZE)) {
                size_t backing = (a->buf.mapped_len > 0u) ? a->buf.mapped_len : KIRA_HUGEPAGE_SIZE;
                a->capacity = backing / sizeof(kira_vkmem_ext_node_t);
                if (a->capacity > 0u) {
                    a->used = 1u;
                    a->next = ep->arenas;
                    ep->arenas = a;
                    ep->arena_count += 1u;
                    kira_vkmem_ext_node_t *n = (kira_vkmem_ext_node_t *)a->buf.ptr;
                    memset(n, 0, sizeof(*n));
                    n->magic = KIRA_VKMEM_EXT_MAGIC_LIVE;
                    n->from_arena = true;
                    return n;
                }
            }
            kira_huge_free(&a->buf);
            kira_vkmem_checked_free(a);
        }
    }
    kira_vkmem_ext_node_t *h =
        (kira_vkmem_ext_node_t *)kira_vkmem_checked_calloc(1u, sizeof(*h), NULL);
    if (h != NULL) {
        h->magic = KIRA_VKMEM_EXT_MAGIC_LIVE;
        h->from_arena = false;
    }
    return h;
}

/*
 * Contract: kira_vkmem_ext_node_free
 *   requires:   ep != NULL.
 *   ensures:    guards against NULL, double-free, and corrupted magic by
 *               requiring KIRA_VKMEM_EXT_MAGIC_LIVE, scrubs node metadata, tags
 *               KIRA_VKMEM_EXT_MAGIC_FREED, and recycles or frees backing buffer.
 *   terminates: O(1).
 *   effects:    updates ep->node_free_list or releases heap node.
 */
static void kira_vkmem_ext_node_free(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_ext_node_t *n) {
    if (n == NULL || n->magic != KIRA_VKMEM_EXT_MAGIC_LIVE) {
        return;
    }
    bool is_arena = n->from_arena;
    memset(n, 0, sizeof(*n));
    n->magic = KIRA_VKMEM_EXT_MAGIC_FREED;
    if (is_arena) {
        n->from_arena = true;
        n->pool_next = ep->node_free_list;
        ep->node_free_list = n;
        return;
    }
    kira_vkmem_checked_free(n);
}

/*
 * Contract: kira_vkmem_ext_bucket_insert
 *   requires:   ep != NULL, n != NULL, !n->in_use, !n->in_bucket.
 *   ensures:    inserts n into its power-of-two segregated extent free bucket
 *               and sets the corresponding free_bitmap bit.
 *   terminates: O(1).
 *   effects:    mutates ep->free_buckets, ep->free_bitmap, and n linkage.
 */
static void kira_vkmem_ext_bucket_insert(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_ext_node_t *n) {
    uint32_t b = kira_vkmem_size_to_bucket(n->size);
    n->bucket_idx = (uint8_t)b;
    n->in_bucket = true;
    n->free_prev = NULL;
    n->free_next = ep->free_buckets[b];
    if (ep->free_buckets[b] != NULL) {
        ep->free_buckets[b]->free_prev = n;
    }
    ep->free_buckets[b] = n;
    ep->free_bitmap |= (UINT32_C(1) << b);
}

/*
 * Contract: kira_vkmem_ext_bucket_links_valid
 *   requires:   ep != NULL, n != NULL.
 *   ensures:    returns true iff n is marked in_bucket with a valid bucket
 *               index and symmetric free_prev/free_next linkage anchored at
 *               ep->free_buckets[n->bucket_idx].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool kira_vkmem_ext_bucket_links_valid(
    const kira_vkmem_extpool_t *ep,
    const kira_vkmem_ext_node_t *n) {
    if (ep == NULL || n == NULL || !n->in_bucket) {
        return false;
    }
    uint32_t b = (uint32_t)n->bucket_idx;
    if (b >= KIRA_VKMEM_EXT_BUCKETS) {
        return false;
    }
    if (n->free_prev != NULL) {
        if (n->free_prev->free_next != n) {
            return false;
        }
    } else if (ep->free_buckets[b] != n) {
        return false;
    }
    if (n->free_next != NULL && n->free_next->free_prev != n) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_vkmem_ext_bucket_remove
 *   requires:   ep != NULL, n != NULL.
 *   ensures:    unlinks n from its free bucket if present and links are valid,
 *               and clears bitmap bit when the bucket becomes empty.
 *   terminates: O(1).
 *   effects:    mutates ep->free_buckets, ep->free_bitmap, and n linkage.
 */
static void kira_vkmem_ext_bucket_remove(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_ext_node_t *n) {
    if (!n->in_bucket) {
        return;
    }
    if (!kira_vkmem_ext_bucket_links_valid(ep, n)) {
        return;
    }
    uint32_t b = (uint32_t)n->bucket_idx;
    if (n->free_prev != NULL) {
        n->free_prev->free_next = n->free_next;
    } else {
        ep->free_buckets[b] = n->free_next;
    }
    if (n->free_next != NULL) {
        n->free_next->free_prev = n->free_prev;
    }
    if (ep->free_buckets[b] == NULL) {
        ep->free_bitmap &= ~(UINT32_C(1) << b);
    }
    n->free_prev = NULL;
    n->free_next = NULL;
    n->in_bucket = false;
}

/*
 * Contract: kira_vkmem_ext_site_record
 *   requires:   ep != NULL.
 *   ensures:    updates alloc-site live/peak/alloc/free counters for site_tag,
 *               growing ep->sites geometrically with checked math when needed.
 *   terminates: O(1) expected amortized.
 *   effects:    may grow ep->sites; mutates matching site stat slot.
 */
static void kira_vkmem_ext_site_record(
    kira_vkmem_extpool_t *ep,
    uint64_t site_tag,
    uint64_t bytes,
    bool is_alloc) {
    if (ep->sites == NULL || ep->site_cap == 0u) {
        return;
    }
    if (is_alloc && ep->site_count >= (ep->site_cap / 2u) &&
        ep->site_cap <= (SIZE_MAX / 2u)) {
        size_t new_cap = ep->site_cap * 2u;
        kira_vkmem_site_stat_t *new_tab =
            (kira_vkmem_site_stat_t *)kira_vkmem_checked_calloc(
                new_cap, sizeof(*new_tab), NULL);
        if (new_tab != NULL) {
            for (size_t i = 0u; i < ep->site_cap; ++i) {
                if (!ep->sites[i].occupied) {
                    continue;
                }
                size_t idx = (size_t)(kira_vkmem_hash_u64_mix(ep->sites[i].site_tag) &
                                      (uint64_t)(new_cap - 1u));
                while (new_tab[idx].occupied) {
                    idx = (idx + 1u) & (new_cap - 1u);
                }
                new_tab[idx] = ep->sites[i];
            }
            kira_vkmem_checked_free(ep->sites);
            ep->sites = new_tab;
            ep->site_cap = new_cap;
        }
    }
    size_t mask = ep->site_cap - 1u;
    size_t idx = (size_t)(kira_vkmem_hash_u64_mix(site_tag) & (uint64_t)mask);
    for (size_t probe = 0u; probe < ep->site_cap; ++probe) {
        kira_vkmem_site_stat_t *s = &ep->sites[idx];
        if (!s->occupied) {
            if (!is_alloc) {
                return;
            }
            s->occupied = true;
            s->site_tag = site_tag;
            s->live_bytes = bytes;
            s->peak_bytes = bytes;
            s->alloc_count = 1u;
            s->free_count = 0u;
            ep->site_count += 1u;
            return;
        }
        if (s->site_tag == site_tag) {
            if (is_alloc) {
                if (bytes <= UINT64_MAX - s->live_bytes) {
                    s->live_bytes += bytes;
                }
                if (s->live_bytes > s->peak_bytes) {
                    s->peak_bytes = s->live_bytes;
                }
                if (s->alloc_count < UINT64_MAX) {
                    s->alloc_count += 1u;
                }
            } else {
                s->live_bytes = (s->live_bytes >= bytes) ? (s->live_bytes - bytes) : 0u;
                if (s->free_count < UINT64_MAX) {
                    s->free_count += 1u;
                }
            }
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

/*
 * Contract: kira_vkmem_ext_site_lookup
 *   requires:   ep != NULL, out_stat != NULL.
 *   ensures:    returns true and copies matching alloc-site stats into *out_stat
 *               when present; false otherwise.
 *   terminates: bounded by ep->site_cap.
 *   effects:    writes *out_stat on hit only.
 */
static bool kira_vkmem_ext_site_lookup(
    const kira_vkmem_extpool_t *ep,
    uint64_t site_tag,
    kira_vkmem_site_stat_t *out_stat) {
    if (ep == NULL || out_stat == NULL || ep->sites == NULL || ep->site_cap == 0u) {
        return false;
    }
    size_t mask = ep->site_cap - 1u;
    size_t idx = (size_t)(kira_vkmem_hash_u64_mix(site_tag) & (uint64_t)mask);
    for (size_t probe = 0u; probe < ep->site_cap; ++probe) {
        const kira_vkmem_site_stat_t *s = &ep->sites[idx];
        if (!s->occupied) {
            return false;
        }
        if (s->site_tag == site_tag) {
            *out_stat = *s;
            return true;
        }
        idx = (idx + 1u) & mask;
    }
    return false;
}

/*
 * Contract: kira_vkmem_ext_proof_append
 *   requires:   ep != NULL.
 *   ensures:    appends a hash-chained bounds-proof entry to ep->proof_ring
 *               and advances ep->proof_chain_hash deterministically.
 *   terminates: O(1).
 *   effects:    mutates ep->next_seq, ep->proof_chain_hash, ep->proof_ring.
 */
static void kira_vkmem_ext_proof_append(
    kira_vkmem_extpool_t *ep,
    uint8_t op,
    uint64_t start_vpn,
    uint64_t end_vpn,
    uint64_t site_tag) {
    uint64_t seq = ++ep->next_seq;
    uint64_t h = ep->proof_chain_hash;
    h = kira_vkmem_hash_u64_mix(h ^ seq);
    h = kira_vkmem_hash_u64_mix(h ^ ((uint64_t)op << 48u));
    h = kira_vkmem_hash_u64_mix(h ^ start_vpn);
    h = kira_vkmem_hash_u64_mix(h ^ end_vpn);
    h = kira_vkmem_hash_u64_mix(h ^ site_tag);
    ep->proof_chain_hash = h;
    if (ep->proof_ring != NULL && ep->proof_cap > 0u) {
        size_t slot = ep->proof_head % ep->proof_cap;
        ep->proof_ring[slot].seq = seq;
        ep->proof_ring[slot].start_vpn = start_vpn;
        ep->proof_ring[slot].end_vpn = end_vpn;
        ep->proof_ring[slot].site_tag = site_tag;
        ep->proof_ring[slot].chain_hash = h;
        ep->proof_ring[slot].op = op;
        ep->proof_head = (slot + 1u < ep->proof_cap) ? (slot + 1u) : 0u;
        if (ep->proof_count < ep->proof_cap) {
            ep->proof_count += 1u;
        }
    }
}

/*
 * Contract: kira_vkmem_extpool_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    releases all chained 2 MiB metadata arenas, alloc-site table,
 *               proof ring, and zeroes *ep.
 *   terminates: bounded by ep->arena_count.
 *   effects:    frees host mappings/memory and zeroes *ep.
 */
static void kira_vkmem_extpool_destroy(kira_vkmem_extpool_t *ep) {
    if (ep == NULL) {
        return;
    }
    kira_vkmem_ext_arena_t *a = ep->arenas;
    while (a != NULL) {
        kira_vkmem_ext_arena_t *next = a->next;
        kira_huge_free(&a->buf);
        kira_vkmem_checked_free(a);
        a = next;
    }
    kira_vkmem_checked_free(ep->sites);
    kira_vkmem_checked_free(ep->proof_ring);
    memset(ep, 0, sizeof(*ep));
}

/*
 * Contract: kira_vkmem_page_shift_valid
 *   requires:   none.
 *   ensures:    returns true iff shift is within [KIRA_VKMEM_VPN_SHIFT_MIN,
 *               KIRA_VKMEM_VPN_SHIFT_MAX] (4 KiB .. 2 MiB).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_page_shift_valid(uint8_t shift) {
    return (shift >= KIRA_VKMEM_VPN_SHIFT_MIN) && (shift <= KIRA_VKMEM_VPN_SHIFT_MAX);
}

/*
 * Contract: kira_vkmem_ext_page_shift
 *   requires:   none (defaults safely to KIRA_VKMEM_VPN_SHIFT on NULL or out-of-range).
 *   ensures:    returns runtime page shift clamped to [12, 21].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint8_t kira_vkmem_ext_page_shift(const kira_vkmem_extpool_t *ep) {
    if (ep == NULL || !kira_vkmem_page_shift_valid(ep->page_shift)) {
        return KIRA_VKMEM_VPN_SHIFT;
    }
    return ep->page_shift;
}

/*
 * Contract: kira_vkmem_ext_node_page_shift
 *   requires:   none (defaults safely to kira_vkmem_ext_page_shift(ep) when
 *               node == NULL or node->node_page_shift is 0/unsupported).
 *   ensures:    returns per-node granularity in {12, 14, 16, 21} when set and
 *               valid, otherwise ep->page_shift clamped to [12, 21].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint8_t kira_vkmem_ext_node_page_shift(
    const kira_vkmem_extpool_t *ep,
    const kira_vkmem_ext_node_t *node) {
    if (node != NULL && kira_vkmem_node_page_shift_allowed(node->node_page_shift)) {
        return node->node_page_shift;
    }
    return kira_vkmem_ext_page_shift(ep);
}

/*
 * Contract: kira_vkmem_ext_vaddr_aligned
 *   requires:   none (NULL ep defaults to KIRA_VKMEM_VPN_SHIFT).
 *   ensures:    returns true iff vaddr is aligned to (1ULL << page_shift).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_ext_vaddr_aligned(
    const kira_vkmem_extpool_t *ep,
    uint64_t vaddr) {
    uint8_t shift = kira_vkmem_ext_page_shift(ep);
    uint64_t mask = (UINT64_C(1) << shift) - 1u;
    return (vaddr & mask) == 0u;
}

/*
 * Contract: kira_vkmem_ext_mthp_tier_align
 *   requires:   none.
 *   ensures:    returns power-of-two mTHP tier alignment (64K / 512K / 2M) or
 *               runtime base page size (1 << page_shift), whichever is larger.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint64_t kira_vkmem_ext_mthp_tier_align(
    const kira_vkmem_extpool_t *ep,
    uint64_t size) {
    uint64_t base_page = UINT64_C(1) << kira_vkmem_ext_page_shift(ep);
    kira_huge_tier_t tier =
        kira_huge_select_tier((size > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)size);
    uint64_t tier_align = (uint64_t)kira_huge_tier_bytes(tier);
    if (tier_align < base_page) {
        tier_align = base_page;
    }
    return tier_align;
}

/*
 * Contract: kira_vkmem_extpool_init_with_shift
 *   requires:   ep != NULL, page_shift in [KIRA_VKMEM_VPN_SHIFT_MIN,
 *               KIRA_VKMEM_VPN_SHIFT_MAX] (12..21, e.g. 4 KiB / 16 KiB / 2 MiB),
 *               total_size > 0, base_vaddr and total_size aligned to the
 *               selected mTHP tier or (1 << page_shift) without uint64_t wrap.
 *   ensures:    fails closed with KIRA_VKMEM_ERR_INVALID_ARG on NULL ep or
 *               invalid page_shift, and KIRA_VKMEM_ERR_INVALID_ALIGNMENT on
 *               zero size, misalignment, or [base_vaddr, base_vaddr + total_size)
 *               overflow; on KIRA_VKMEM_OK, initializes *ep with a single free
 *               extent spanning [base_vaddr, base_vaddr + total_size) (no 4 MiB cap),
 *               VPN-keyed iterative AVL tree keyed by page_shift, alloc-site
 *               table, and proof ring.
 *   terminates: O(1).
 *   effects:    allocates initial 2 MiB arena, site table, and proof ring.
 */
static kira_vkmem_status_t kira_vkmem_extpool_init_with_shift(
    kira_vkmem_extpool_t *ep,
    uint64_t base_vaddr,
    uint64_t total_size,
    uint8_t page_shift) {
    if (ep == NULL || !kira_vkmem_page_shift_valid(page_shift)) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    memset(ep, 0, sizeof(*ep));
    ep->page_shift = page_shift;
    const uint64_t tier_align = kira_vkmem_ext_mthp_tier_align(ep, total_size);
    if (!kira_vkmem_is_power_of_two(tier_align)) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    const uint64_t align_mask = tier_align - 1u;
    if (total_size == 0u || (base_vaddr & align_mask) != 0u ||
        (total_size & align_mask) != 0u || total_size > UINT64_MAX - base_vaddr) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    ep->sites = (kira_vkmem_site_stat_t *)kira_vkmem_checked_calloc(
        KIRA_VKMEM_EXT_DEFAULT_SITES, sizeof(*ep->sites), NULL);
    ep->proof_ring = (kira_vkmem_proof_rec_t *)kira_vkmem_checked_calloc(
        KIRA_VKMEM_EXT_DEFAULT_PROOF, sizeof(*ep->proof_ring), NULL);
    if (ep->sites == NULL || ep->proof_ring == NULL) {
        kira_vkmem_extpool_destroy(ep);
        return KIRA_VKMEM_ERR_HOST_OOM;
    }
    ep->site_cap = KIRA_VKMEM_EXT_DEFAULT_SITES;
    ep->proof_cap = KIRA_VKMEM_EXT_DEFAULT_PROOF;
    ep->proof_chain_hash = UINT64_C(0xCBF29CE484222325);
    ep->proof_hash = UINT64_C(0xCBF29CE484222325);
    ep->vad_hint = NULL;

    kira_vkmem_ext_node_t *root = kira_vkmem_ext_node_alloc(ep);
    if (root == NULL) {
        kira_vkmem_extpool_destroy(ep);
        return KIRA_VKMEM_ERR_HOST_OOM;
    }
    root->start_vaddr = base_vaddr;
    root->size = total_size;
    root->start_vpn = base_vaddr >> page_shift;
    root->end_vpn = (base_vaddr + (total_size - 1u)) >> page_shift;
    root->prot_mask = KIRA_VKMEM_PROT_RW;
    root->node_page_shift = kira_vkmem_node_page_shift_allowed(page_shift) ? page_shift : 0u;
    root->in_use = false;
    if (!kira_vkmem_vpn_tree_insert(&ep->vpn_root, root)) {
        kira_vkmem_ext_node_free(ep, root);
        kira_vkmem_extpool_destroy(ep);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_ext_bucket_insert(ep, root);
    ep->free_extents = 1u;
    ep->free_bytes = total_size;
    ep->initialized = true;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_extpool_init
 *   requires:   ep != NULL, base_vaddr and total_size are non-zero and aligned
 *               to the selected mTHP tier (64K/512K/2M) or runtime base page
 *               without uint64_t wraparound.
 *   ensures:    detects host page shift clamped to [12, 21] and delegates to
 *               kira_vkmem_extpool_init_with_shift.
 *   terminates: O(1).
 *   effects:    allocates initial 2 MiB arena, site table, and proof ring.
 */
static kira_vkmem_status_t kira_vkmem_extpool_init(
    kira_vkmem_extpool_t *ep,
    uint64_t base_vaddr,
    uint64_t total_size) {
    uint8_t page_shift = KIRA_VKMEM_VPN_SHIFT;
#if defined(__unix__) || defined(__APPLE__)
    long ps = sysconf(_SC_PAGESIZE);
    if (ps > 0 && ((uint64_t)ps & ((uint64_t)ps - 1u)) == 0u) {
        uint8_t sh = 0u;
        uint64_t v = (uint64_t)ps;
        while (v > 1u && sh < 63u) {
            v >>= 1u;
            sh += 1u;
        }
        if (sh < KIRA_VKMEM_VPN_SHIFT_MIN) {
            sh = KIRA_VKMEM_VPN_SHIFT_MIN;
        } else if (sh > KIRA_VKMEM_VPN_SHIFT_MAX) {
            sh = KIRA_VKMEM_VPN_SHIFT_MAX;
        }
        page_shift = sh;
    }
#endif
    return kira_vkmem_extpool_init_with_shift(ep, base_vaddr, total_size, page_shift);
}

/*
 * Contract: kira_vkmem_ext_proof_fold
 *   requires:   ep != NULL.
 *   ensures:    deterministically folds (op, start_vpn, end_vpn, prot_mask)
 *               into ep->proof_hash using 0-float splitmix64 mixing.
 *   terminates: O(1).
 *   effects:    mutates ep->proof_hash.
 */
static inline void kira_vkmem_ext_proof_fold(
    kira_vkmem_extpool_t *ep,
    uint8_t op,
    uint64_t start_vpn,
    uint64_t end_vpn,
    uint8_t prot_mask) {
    uint64_t h = ep->proof_hash;
    h = kira_vkmem_hash_u64_mix(h ^ (uint64_t)op);
    h = kira_vkmem_hash_u64_mix(h ^ start_vpn);
    h = kira_vkmem_hash_u64_mix(h ^ end_vpn);
    h = kira_vkmem_hash_u64_mix(h ^ (uint64_t)prot_mask);
    ep->proof_hash = h;
}

/*
 * Contract: kira_vkmem_extpool_lookup_prot
 *   requires:   ep != NULL, ep->initialized, start_vpn <= end_vpn,
 *               req_prot within KIRA_VKMEM_PROT_VALID, out_node != NULL.
 *   ensures:    uses ep->vad_hint MRU fast path in VPN lookup; rejects
 *               GUARD/NOACCESS spans and missing requested prot bits fail-closed
 *               with KIRA_VKMEM_ERR_INVALID_ARG; folds lookup (3), deny (4), or
 *               miss (5) into ep->proof_hash; writes *out_node on KIRA_VKMEM_OK.
 *   terminates: O(1) on MRU hit, O(log N) iterative tree walk on miss.
 *   effects:    updates ep->vad_hint, ep->proof_hash, and *out_node on success.
 */
static kira_vkmem_status_t kira_vkmem_extpool_lookup_prot(
    kira_vkmem_extpool_t *ep,
    uint64_t start_vpn,
    uint64_t end_vpn,
    uint8_t req_prot,
    kira_vkmem_ext_node_t **out_node) {
    if (ep == NULL || !ep->initialized || out_node == NULL ||
        start_vpn > end_vpn || (req_prot & (uint8_t)(~KIRA_VKMEM_PROT_VALID)) != 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    *out_node = NULL;
    kira_vkmem_ext_node_t *node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, start_vpn, end_vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE) {
        kira_vkmem_ext_proof_fold(ep, 5u, start_vpn, end_vpn, req_prot);
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    if ((node->prot_mask & (uint8_t)(~KIRA_VKMEM_PROT_VALID)) != 0u ||
        (node->prot_mask & (KIRA_VKMEM_PROT_GUARD | KIRA_VKMEM_PROT_NOACCESS)) != 0u ||
        (req_prot != 0u && (node->prot_mask & req_prot) != req_prot)) {
        kira_vkmem_ext_proof_fold(ep, 4u, start_vpn, end_vpn, node->prot_mask);
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    kira_vkmem_ext_proof_fold(ep, 3u, start_vpn, end_vpn, node->prot_mask);
    *out_node = node;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_extpool_alloc
 *   requires:   ep != NULL, ep->initialized, size > 0, out_vaddr != NULL.
 *   ensures:    rounds size up to the mTHP tier granularity (64K/512K/2M) or
 *               runtime base page (no 4 MiB cap), selects best-fit aligned
 *               segregated bucket in O(1) bitmap time, pre-allocates remainder
 *               node before mutating state so partial failures leave *ep
 *               unmodified (strong exception safety), splits remainder back
 *               into the VPN range tree & buckets, records alloc-site stats,
 *               and appends a replayable proof record.
 *   terminates: bounded by matching free bucket length + O(log N) AVL updates.
 *   effects:    mutates *ep and writes *out_vaddr on KIRA_VKMEM_OK.
 */
static kira_vkmem_status_t kira_vkmem_extpool_alloc(
    kira_vkmem_extpool_t *ep,
    uint64_t size,
    uint64_t site_tag,
    uint64_t *out_vaddr) {
    if (ep == NULL || !ep->initialized || size == 0u || out_vaddr == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    const uint8_t pshift = kira_vkmem_ext_page_shift(ep);
    const uint64_t tier_align = kira_vkmem_ext_mthp_tier_align(ep, size);
    if (!kira_vkmem_is_power_of_two(tier_align)) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    const uint64_t tier_mask = tier_align - 1u;
    uint64_t aligned_sz = 0u;
    if (!kira_vkmem_align_up(size, tier_align, &aligned_sz) ||
        aligned_sz == 0u) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }
    if (ep->free_bytes < aligned_sz || ep->free_extents == 0u ||
        ep->active_extents == UINT64_MAX ||
        ep->active_bytes > UINT64_MAX - aligned_sz) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }
    uint32_t start_b = kira_vkmem_size_to_bucket(aligned_sz);
    uint32_t mask = (start_b >= KIRA_VKMEM_EXT_BUCKETS)
                        ? 0u
                        : (~UINT32_C(0) << start_b);
    uint32_t avail_mask = ep->free_bitmap & mask;
    kira_vkmem_ext_node_t *best = NULL;
    uint64_t best_alloc_start = 0u;
    while (avail_mask != 0u) {
        uint32_t b = kira_vkmem_ctz32(avail_mask);
        for (kira_vkmem_ext_node_t *cur = ep->free_buckets[b];
             cur != NULL;
             cur = cur->free_next) {
            if (cur->magic != KIRA_VKMEM_EXT_MAGIC_LIVE || cur->in_use) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            if (cur->size < aligned_sz || cur->size > UINT64_MAX - cur->start_vaddr) {
                continue;
            }
            uint64_t cand_start = 0u;
            if (!kira_vkmem_align_up(cur->start_vaddr, tier_align, &cand_start)) {
                continue;
            }
            uint64_t lead_sz = cand_start - cur->start_vaddr;
            if (lead_sz > cur->size || (cur->size - lead_sz) < aligned_sz) {
                continue;
            }
            if (best == NULL || cur->size < best->size) {
                best = cur;
                best_alloc_start = cand_start;
                if (best->size == aligned_sz && lead_sz == 0u) {
                    break;
                }
            }
        }
        if (best != NULL) {
            break;
        }
        avail_mask &= ~(UINT32_C(1) << b);
    }
    if (best == NULL) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }

    uint64_t orig_start = best->start_vaddr;
    uint64_t orig_size = best->size;
    if (best->magic != KIRA_VKMEM_EXT_MAGIC_LIVE || best->in_use ||
        !kira_vkmem_ext_bucket_links_valid(ep, best) || orig_size < aligned_sz ||
        orig_size > UINT64_MAX - orig_start ||
        best_alloc_start < orig_start ||
        (best_alloc_start & tier_mask) != 0u) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t lead_size = best_alloc_start - orig_start;
    if (lead_size > orig_size || (orig_size - lead_size) < aligned_sz) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t rem_size = orig_size - lead_size - aligned_sz;
    uint64_t extra_free = (lead_size > 0u ? 1u : 0u) + (rem_size > 0u ? 1u : 0u);
    if (extra_free > 0u && ep->free_extents > UINT64_MAX - extra_free) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Pre-allocate split nodes before mutating buckets or VPN tree */
    kira_vkmem_ext_node_t *lead = NULL;
    if (lead_size > 0u) {
        lead = kira_vkmem_ext_node_alloc(ep);
        if (lead == NULL) {
            return KIRA_VKMEM_ERR_HOST_OOM;
        }
    }
    kira_vkmem_ext_node_t *rem = NULL;
    if (rem_size > 0u) {
        rem = kira_vkmem_ext_node_alloc(ep);
        if (rem == NULL) {
            if (lead != NULL) {
                kira_vkmem_ext_node_free(ep, lead);
            }
            return KIRA_VKMEM_ERR_HOST_OOM;
        }
    }

    kira_vkmem_ext_bucket_remove(ep, best);
    kira_vkmem_vpn_tree_remove(&ep->vpn_root, best, &ep->vad_hint);

    best->start_vaddr = best_alloc_start;
    best->size = aligned_sz;
    best->start_vpn = best_alloc_start >> pshift;
    best->end_vpn = (best_alloc_start + (aligned_sz - 1u)) >> pshift;
    best->site_tag = site_tag;
    best->prot_mask = KIRA_VKMEM_PROT_RW;
    best->node_page_shift = kira_vkmem_node_page_shift_allowed(pshift) ? pshift : 0u;
    best->fault_flags = 0u;
    best->in_use = true;

    if (lead != NULL) {
        lead->start_vaddr = orig_start;
        lead->size = lead_size;
        lead->start_vpn = orig_start >> pshift;
        lead->end_vpn = (orig_start + (lead_size - 1u)) >> pshift;
        lead->prot_mask = KIRA_VKMEM_PROT_RW;
        lead->node_page_shift = kira_vkmem_node_page_shift_allowed(pshift) ? pshift : 0u;
        lead->fault_flags = 0u;
        lead->in_use = false;
        if (!kira_vkmem_vpn_tree_insert(&ep->vpn_root, lead)) {
            kira_vkmem_ext_node_free(ep, lead);
            if (rem != NULL) {
                kira_vkmem_ext_node_free(ep, rem);
            }
            best->start_vaddr = orig_start;
            best->size = orig_size;
            best->start_vpn = orig_start >> pshift;
            best->end_vpn = (orig_start + (orig_size - 1u)) >> pshift;
            best->site_tag = 0u;
            best->prot_mask = KIRA_VKMEM_PROT_RW;
            best->in_use = false;
            (void)kira_vkmem_vpn_tree_insert(&ep->vpn_root, best);
            kira_vkmem_ext_bucket_insert(ep, best);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    if (rem != NULL) {
        uint64_t rem_start = best_alloc_start + aligned_sz;
        rem->start_vaddr = rem_start;
        rem->size = rem_size;
        rem->start_vpn = rem_start >> pshift;
        rem->end_vpn = (rem_start + (rem_size - 1u)) >> pshift;
        rem->prot_mask = KIRA_VKMEM_PROT_RW;
        rem->node_page_shift = kira_vkmem_node_page_shift_allowed(pshift) ? pshift : 0u;
        rem->fault_flags = 0u;
        rem->in_use = false;
        if (!kira_vkmem_vpn_tree_insert(&ep->vpn_root, rem)) {
            if (lead != NULL) {
                kira_vkmem_vpn_tree_remove(&ep->vpn_root, lead, &ep->vad_hint);
                kira_vkmem_ext_node_free(ep, lead);
            }
            kira_vkmem_ext_node_free(ep, rem);
            best->start_vaddr = orig_start;
            best->size = orig_size;
            best->start_vpn = orig_start >> pshift;
            best->end_vpn = (orig_start + (orig_size - 1u)) >> pshift;
            best->site_tag = 0u;
            best->prot_mask = KIRA_VKMEM_PROT_RW;
            best->in_use = false;
            (void)kira_vkmem_vpn_tree_insert(&ep->vpn_root, best);
            kira_vkmem_ext_bucket_insert(ep, best);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    if (!kira_vkmem_vpn_tree_insert(&ep->vpn_root, best)) {
        if (lead != NULL) {
            kira_vkmem_vpn_tree_remove(&ep->vpn_root, lead, &ep->vad_hint);
            kira_vkmem_ext_node_free(ep, lead);
        }
        if (rem != NULL) {
            kira_vkmem_vpn_tree_remove(&ep->vpn_root, rem, &ep->vad_hint);
            kira_vkmem_ext_node_free(ep, rem);
        }
        best->start_vaddr = orig_start;
        best->size = orig_size;
        best->start_vpn = orig_start >> pshift;
        best->end_vpn = (orig_start + (orig_size - 1u)) >> pshift;
        best->site_tag = 0u;
        best->prot_mask = KIRA_VKMEM_PROT_RW;
        best->in_use = false;
        (void)kira_vkmem_vpn_tree_insert(&ep->vpn_root, best);
        kira_vkmem_ext_bucket_insert(ep, best);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    if (lead != NULL) {
        kira_vkmem_ext_bucket_insert(ep, lead);
        ep->free_extents += 1u;
    }
    if (rem != NULL) {
        kira_vkmem_ext_bucket_insert(ep, rem);
        ep->free_extents += 1u;
    }
    ep->free_extents -= 1u;
    ep->active_extents += 1u;
    ep->free_bytes -= aligned_sz;
    ep->active_bytes += aligned_sz;

    kira_vkmem_ext_site_record(ep, site_tag, aligned_sz, true);
    kira_vkmem_ext_proof_append(ep, 1u, best->start_vpn, best->end_vpn, site_tag);
    *out_vaddr = best_alloc_start;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_ext_prot_compatible_for_coalesce
 *   requires:   none.
 *   ensures:    returns false iff either extent carries SEALED, GUARD,
 *               NOACCESS, WRITECOPY, or SECRET protection flags; true otherwise.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline bool kira_vkmem_ext_prot_compatible_for_coalesce(
    uint8_t a,
    uint8_t b) {
    const uint8_t block_mask =
        (uint8_t)(KIRA_VKMEM_PROT_SEALED |
                  KIRA_VKMEM_PROT_GUARD |
                  KIRA_VKMEM_PROT_NOACCESS |
                  KIRA_VKMEM_PROT_WRITECOPY |
                  KIRA_VKMEM_PROT_SECRET);
    return ((a | b) & block_mask) == 0u;
}

/*
 * Contract: kira_vkmem_extpool_seal
 *   requires:   ep != NULL, ep->initialized, vaddr is page-aligned (1 << page_shift).
 *   ensures:    rejects invalid pool/misaligned/missing extents fail-closed;
 *               if already sealed returns KIRA_VKMEM_OK without re-logging;
 *               otherwise marks prot_mask |= KIRA_VKMEM_PROT_SEALED, records
 *               op = 3u in proof_ring / proof_chain_hash, and causes future
 *               extpool_free() calls on this extent to fail closed before
 *               mutating the VPN tree or free buckets.
 *   terminates: O(1) on MRU hit, O(log N) iterative tree walk on miss.
 *   effects:    mutates node->prot_mask, ep->vad_hint, ep->proof_ring, and ep->proof_chain_hash.
 */
static kira_vkmem_status_t kira_vkmem_extpool_seal(
    kira_vkmem_extpool_t *ep,
    uint64_t vaddr) {
    if (ep == NULL || !ep->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    const uint8_t pshift = kira_vkmem_ext_page_shift(ep);
    const uint64_t align_mask = (UINT64_C(1) << pshift) - 1u;
    if ((vaddr & align_mask) != 0u) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    uint64_t vpn = vaddr >> pshift;
    kira_vkmem_ext_node_t *node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !node->in_use || node->start_vaddr != vaddr) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    if ((node->prot_mask & KIRA_VKMEM_PROT_SEALED) == 0u) {
        node->prot_mask |= KIRA_VKMEM_PROT_SEALED;
        kira_vkmem_ext_proof_append(ep, 3u, node->start_vpn, node->end_vpn, node->site_tag);
    }
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_extpool_free
 *   requires:   ep != NULL, ep->initialized, vaddr is page-aligned (1 << page_shift).
 *   ensures:    rejects misaligned vaddr with KIRA_VKMEM_ERR_INVALID_ALIGNMENT,
 *               locates the live extent via the VPN-keyed iterative range tree,
 *               rejects double-free/missing extents and sealed extents before
 *               mutating tree/buckets, validates size and exact byte-boundary
 *               neighbor adjacency, resets prot_mask to RW, coalesces only with
 *               prot-compatible adjacent free left/right neighbors, reinserts
 *               into the VPN range tree & free buckets, updates alloc-site
 *               stats, and appends a proof record.
 *   terminates: O(log N) iterative tree operations.
 *   effects:    mutates *ep.
 */
static kira_vkmem_status_t kira_vkmem_extpool_free(
    kira_vkmem_extpool_t *ep,
    uint64_t vaddr) {
    if (ep == NULL || !ep->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    const uint8_t pshift = kira_vkmem_ext_page_shift(ep);
    const uint64_t align_mask = (UINT64_C(1) << pshift) - 1u;
    if ((vaddr & align_mask) != 0u) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    uint64_t vpn = vaddr >> pshift;
    kira_vkmem_ext_node_t *node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !node->in_use || node->start_vaddr != vaddr) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    if ((node->prot_mask & KIRA_VKMEM_PROT_SEALED) != 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    uint64_t freed_sz = node->size;
    uint64_t site_tag = node->site_tag;
    uint64_t start_vpn = node->start_vpn;
    uint64_t end_vpn = node->end_vpn;

    if (freed_sz == 0u || (freed_sz & align_mask) != 0u ||
        node->start_vpn > node->end_vpn ||
        freed_sz > UINT64_MAX - node->start_vaddr ||
        ep->active_extents == 0u || ep->active_bytes < freed_sz ||
        ep->free_bytes > UINT64_MAX - freed_sz ||
        ep->free_extents == UINT64_MAX) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_vpn_tree_remove(&ep->vpn_root, node, &ep->vad_hint);
    node->in_use = false;
    node->site_tag = 0u;
    node->prot_mask = KIRA_VKMEM_PROT_RW;
    ep->active_extents -= 1u;
    ep->free_extents += 1u;
    ep->active_bytes -= freed_sz;
    ep->free_bytes += freed_sz;

    /* Coalesce with immediate left neighbor */
    if (node->start_vpn > 0u) {
        kira_vkmem_ext_node_t *left = kira_vkmem_vpn_tree_find_overlap(
            ep->vpn_root, node->start_vpn - 1u, node->start_vpn - 1u, NULL);
        if (left != NULL && left->magic == KIRA_VKMEM_EXT_MAGIC_LIVE &&
            !left->in_use && kira_vkmem_ext_bucket_links_valid(ep, left) &&
            kira_vkmem_ext_prot_compatible_for_coalesce(node->prot_mask, left->prot_mask) &&
            left->size > 0u && (left->size & align_mask) == 0u &&
            left->size <= UINT64_MAX - left->start_vaddr &&
            left->start_vaddr + left->size == node->start_vaddr &&
            left->end_vpn < UINT64_MAX &&
            left->end_vpn + 1u == node->start_vpn &&
            left->size <= UINT64_MAX - node->size) {
            kira_vkmem_ext_bucket_remove(ep, left);
            kira_vkmem_vpn_tree_remove(&ep->vpn_root, left, &ep->vad_hint);
            node->start_vaddr = left->start_vaddr;
            node->start_vpn = left->start_vpn;
            node->size += left->size;
            kira_vkmem_ext_node_free(ep, left);
            ep->free_extents -= 1u;
        }
    }
    /* Coalesce with immediate right neighbor */
    if (node->end_vpn < UINT64_MAX) {
        kira_vkmem_ext_node_t *right = kira_vkmem_vpn_tree_find_overlap(
            ep->vpn_root, node->end_vpn + 1u, node->end_vpn + 1u, NULL);
        if (right != NULL && right->magic == KIRA_VKMEM_EXT_MAGIC_LIVE &&
            !right->in_use && kira_vkmem_ext_bucket_links_valid(ep, right) &&
            kira_vkmem_ext_prot_compatible_for_coalesce(node->prot_mask, right->prot_mask) &&
            right->size > 0u && (right->size & align_mask) == 0u &&
            node->size <= UINT64_MAX - node->start_vaddr &&
            node->start_vaddr + node->size == right->start_vaddr &&
            node->end_vpn + 1u == right->start_vpn &&
            node->size <= UINT64_MAX - right->size) {
            kira_vkmem_ext_bucket_remove(ep, right);
            kira_vkmem_vpn_tree_remove(&ep->vpn_root, right, &ep->vad_hint);
            node->end_vpn = right->end_vpn;
            node->size += right->size;
            kira_vkmem_ext_node_free(ep, right);
            ep->free_extents -= 1u;
        }
    }

    if (!kira_vkmem_vpn_tree_insert(&ep->vpn_root, node)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_ext_bucket_insert(ep, node);
    kira_vkmem_ext_site_record(ep, site_tag, freed_sz, false);
    kira_vkmem_ext_proof_append(ep, 2u, start_vpn, end_vpn, site_tag);
    return KIRA_VKMEM_OK;
}

/* ---- Refcounted Shared Sections, WRITECOPY CoW & SECRET Scrubbing ---- */

#define KIRA_VKMEM_SECTION_MAGIC_LIVE  UINT32_C(0x4B56534C) /* "KVSL" */
#define KIRA_VKMEM_SECTION_MAGIC_FREED UINT32_C(0x4B565346) /* "KVSF" */
#define KIRA_VKMEM_COW_PRESSURE_LIMIT  ((int8_t)112)

typedef struct kira_vkmem_section {
    kira_huge_buf_t backing;
    uint64_t size;
    uint64_t refcount;
    uint64_t site_tag;
    uint32_t magic;
    uint8_t  prot_mask;
    uint8_t  tier;
    bool     cow_broken;
    bool     no_change;
} kira_vkmem_section_t;

_Static_assert(sizeof(kira_vkmem_section_t) < 65536u, "kira_vkmem_section_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_vkmem_section_create
 *   requires:   size > 0, size <= SIZE_MAX, prot_mask within KIRA_VKMEM_PROT_VALID,
 *               out_section != NULL.
 *   ensures:    on KIRA_VKMEM_OK, allocates a refcounted shared section with
 *               refcount == 1 (caller ownership) backed by mTHP-aligned storage
 *               (64K/512K/2M); fails closed on invalid flags or host OOM.
 *   terminates: O(1).
 *   effects:    allocates section control struct and mTHP backing buffer.
 */
static kira_vkmem_status_t kira_vkmem_section_create(
    uint64_t size,
    uint8_t prot_mask,
    uint64_t site_tag,
    kira_vkmem_section_t **out_section) {
    if (out_section == NULL || size == 0u || size > (uint64_t)SIZE_MAX ||
        (prot_mask & (uint8_t)(~KIRA_VKMEM_PROT_VALID)) != 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    *out_section = NULL;
    kira_vkmem_section_t *sec =
        (kira_vkmem_section_t *)kira_vkmem_checked_calloc(1u, sizeof(*sec), NULL);
    if (sec == NULL) {
        return KIRA_VKMEM_ERR_HOST_OOM;
    }
    kira_huge_tier_t tier = kira_huge_select_tier((size_t)size);
    if (!kira_huge_alloc_tier((size_t)size, tier, true, &sec->backing) ||
        !kira_huge_truss_buf_valid(&sec->backing, (size_t)size)) {
        kira_huge_free(&sec->backing);
        kira_vkmem_checked_free(sec);
        return KIRA_VKMEM_ERR_HOST_OOM;
    }
    sec->size = size;
    sec->refcount = 1u;
    sec->site_tag = site_tag;
    sec->magic = KIRA_VKMEM_SECTION_MAGIC_LIVE;
    sec->prot_mask = prot_mask;
    sec->tier = (uint8_t)tier;
    sec->cow_broken = false;
    sec->no_change = ((prot_mask & KIRA_VKMEM_PROT_SEALED) != 0u);
    *out_section = sec;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_section_map_view
 *   requires:   ep != NULL, ep->initialized, sec != NULL (live, refcount > 0),
 *               view_prot within KIRA_VKMEM_PROT_VALID, out_vaddr != NULL.
 *   ensures:    allocates a tier-aligned extent in ep, enforces no_change and
 *               propagates KIRA_VKMEM_PROT_SECRET, increments sec->refcount,
 *               appends proof op 4, and writes *out_vaddr on KIRA_VKMEM_OK.
 *   terminates: O(log N) extent allocation and VPN tree lookup.
 *   effects:    mutates *ep, increments sec->refcount, writes *out_vaddr.
 */
static kira_vkmem_status_t kira_vkmem_section_map_view(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_section_t *sec,
    uint8_t view_prot,
    uint64_t *out_vaddr) {
    if (ep == NULL || !ep->initialized || sec == NULL ||
        sec->magic != KIRA_VKMEM_SECTION_MAGIC_LIVE ||
        sec->size == 0u || sec->size > (uint64_t)SIZE_MAX ||
        sec->refcount == 0u || sec->refcount == UINT64_MAX ||
        out_vaddr == NULL ||
        (view_prot & (uint8_t)(~KIRA_VKMEM_PROT_VALID)) != 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    *out_vaddr = 0u;
    if (sec->no_change &&
        (view_prot & (KIRA_VKMEM_PROT_W | KIRA_VKMEM_PROT_WRITECOPY)) != 0u &&
        (sec->prot_mask & (KIRA_VKMEM_PROT_W | KIRA_VKMEM_PROT_WRITECOPY)) == 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    uint8_t eff_prot = view_prot;
    if ((sec->prot_mask & KIRA_VKMEM_PROT_SECRET) != 0u) {
        eff_prot |= KIRA_VKMEM_PROT_SECRET;
    }
    uint64_t vaddr = 0u;
    kira_vkmem_status_t st = kira_vkmem_extpool_alloc(ep, sec->size, sec->site_tag, &vaddr);
    if (st != KIRA_VKMEM_OK) {
        return st;
    }
    const uint8_t pshift = kira_vkmem_ext_page_shift(ep);
    uint64_t vpn = vaddr >> pshift;
    kira_vkmem_ext_node_t *node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !node->in_use || node->start_vaddr != vaddr) {
        (void)kira_vkmem_extpool_free(ep, vaddr);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    node->prot_mask = eff_prot;
    sec->refcount += 1u;
    kira_vkmem_ext_proof_append(ep, 4u, node->start_vpn, node->end_vpn, sec->site_tag);
    *out_vaddr = vaddr;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_ext_break_cow
 *   requires:   ep != NULL, ep->initialized, sec != NULL (live, refcount > 0,
 *               0 < size <= SIZE_MAX), vaddr maps a WRITECOPY non-sealed,
 *               non-GUARD, non-NOACCESS view covering >= sec->size bytes,
 *               out_private_vaddr != NULL.
 *   ensures:    fails closed with KIRA_VKMEM_ERR_OUT_OF_MEMORY when
 *               pressure_q7 >= 112 (0-float INT8 guard) without mutating state;
 *               fails closed with KIRA_VKMEM_ERR_INVALID_ARG on SEALED, GUARD,
 *               NOACCESS, non-WRITECOPY, or invalid section state; otherwise
 *               allocates a private RW extent (re-resolving the source node
 *               after allocation, preserving SECRET if set, clearing WRITECOPY
 *               and X to enforce W^X), marks sec->cow_broken = true, appends
 *               proof op 5, and writes *out_private_vaddr.
 *   terminates: O(log N) extent lookup and allocation.
 *   effects:    mutates *ep, sec->cow_broken, and *out_private_vaddr on success.
 */
static kira_vkmem_status_t kira_vkmem_ext_break_cow(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_section_t *sec,
    uint64_t vaddr,
    int8_t pressure_q7,
    uint64_t *out_private_vaddr) {
    if (ep == NULL || !ep->initialized || sec == NULL ||
        sec->magic != KIRA_VKMEM_SECTION_MAGIC_LIVE ||
        sec->refcount == 0u || sec->size == 0u || sec->size > (uint64_t)SIZE_MAX ||
        out_private_vaddr == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    *out_private_vaddr = 0u;
    if (pressure_q7 >= KIRA_VKMEM_COW_PRESSURE_LIMIT) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }
    const uint8_t pshift = kira_vkmem_ext_page_shift(ep);
    if (!kira_vkmem_ext_vaddr_aligned(ep, vaddr)) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    uint64_t vpn = vaddr >> pshift;
    kira_vkmem_ext_node_t *node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !node->in_use || node->start_vaddr != vaddr) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }
    if ((node->prot_mask & KIRA_VKMEM_PROT_WRITECOPY) == 0u ||
        (node->prot_mask & (KIRA_VKMEM_PROT_SEALED |
                            KIRA_VKMEM_PROT_GUARD |
                            KIRA_VKMEM_PROT_NOACCESS)) != 0u ||
        node->size < sec->size) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    uint64_t priv_vaddr = 0u;
    kira_vkmem_status_t st = kira_vkmem_extpool_alloc(ep, sec->size, sec->site_tag, &priv_vaddr);
    if (st != KIRA_VKMEM_OK) {
        return st;
    }
    uint64_t priv_vpn = priv_vaddr >> pshift;
    kira_vkmem_ext_node_t *priv_node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, priv_vpn, priv_vpn, &ep->vad_hint);
    if (priv_node == NULL || priv_node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !priv_node->in_use || priv_node->start_vaddr != priv_vaddr) {
        (void)kira_vkmem_extpool_free(ep, priv_vaddr);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    /* Re-resolve source node in case tree rotated during allocation */
    node = kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !node->in_use || node->start_vaddr != vaddr) {
        (void)kira_vkmem_extpool_free(ep, priv_vaddr);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    priv_node->prot_mask =
        (uint8_t)((node->prot_mask &
                   (uint8_t)(~(KIRA_VKMEM_PROT_WRITECOPY | KIRA_VKMEM_PROT_X))) |
                  KIRA_VKMEM_PROT_RW);
    sec->cow_broken = true;
    kira_vkmem_ext_proof_append(ep, 5u, priv_node->start_vpn, priv_node->end_vpn, sec->site_tag);
    *out_private_vaddr = priv_vaddr;
    return KIRA_VKMEM_OK;
}

typedef enum {
    KIRA_VKMEM_FAULT_ACTION_NONE = 0,
    KIRA_VKMEM_FAULT_ACTION_ALLOW = 1,
    KIRA_VKMEM_FAULT_ACTION_DEMAND_ZERO = 2,
    KIRA_VKMEM_FAULT_ACTION_COW_BREAK = 3
} kira_vkmem_fault_action_t;

typedef struct {
    uint64_t fault_page_vaddr;
    uint64_t private_vaddr;
    uint64_t extent_start_vaddr;
    uint64_t extent_size;
    uint32_t fault_flags;
    uint8_t  effective_page_shift;
    uint8_t  effective_prot;
    kira_vkmem_fault_action_t action;
} kira_vkmem_fault_result_t;

_Static_assert(sizeof(kira_vkmem_fault_result_t) < 65536u,
               "kira_vkmem_fault_result_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_vkmem_ext_handle_fault
 *   requires:   ep != NULL, ep->initialized, out_result != NULL, access_prot
 *               is a non-empty subset of (R | W | X) obeying strict W^X.
 *   ensures:    resolves interior faulting address via AVL range tree and
 *               vad_hint MRU fast path; enforces per-node node_page_shift
 *               (4K/16K/64K/2M, falling back to ep->page_shift); fails closed
 *               on missing/free extents, invalid flags, GUARD, NOACCESS,
 *               SEALED writes, W^X violations, and pressure_q7 >= 112 during
 *               WRITECOPY CoW breaks without mutating pool/section state. On
 *               allowed demand-zero faults clears DEMAND_ZERO; on allowed
 *               writable faults latches WRITE_WATCH_DIRTY; on allowed
 *               WRITECOPY write faults allocates a private RW extent (clearing
 *               WRITECOPY and X, preserving SECRET), sets sec->cow_broken,
 *               appends proof record op 6, and writes *out_result.
 *   terminates: O(1) on vad_hint hit, O(log N) iterative AVL walk + alloc.
 *   effects:    updates ep->vad_hint, ep->proof_hash, node->fault_flags,
 *               optional CoW extent/section state, and *out_result.
 */
static kira_vkmem_status_t kira_vkmem_ext_handle_fault(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_section_t *sec,
    uint64_t fault_vaddr,
    uint8_t access_prot,
    int8_t pressure_q7,
    kira_vkmem_fault_result_t *out_result) {
    if (out_result != NULL) {
        memset(out_result, 0, sizeof(*out_result));
    }
    if (ep == NULL || !ep->initialized || out_result == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    const uint8_t rwx_mask =
        (uint8_t)(KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_W | KIRA_VKMEM_PROT_X);
    const uint8_t wx_mask =
        (uint8_t)(KIRA_VKMEM_PROT_W | KIRA_VKMEM_PROT_X);
    if (access_prot == 0u || (access_prot & (uint8_t)(~rwx_mask)) != 0u ||
        (access_prot & wx_mask) == wx_mask) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    const uint8_t pool_shift = kira_vkmem_ext_page_shift(ep);
    const uint64_t vpn = fault_vaddr >> pool_shift;
    kira_vkmem_ext_node_t *node =
        kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
    if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
        !node->in_use || node->size == 0u ||
        node->size > UINT64_MAX - node->start_vaddr ||
        fault_vaddr < node->start_vaddr ||
        fault_vaddr >= node->start_vaddr + node->size) {
        kira_vkmem_ext_proof_fold(ep, 7u, vpn, vpn, access_prot);
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }

    if (node->node_page_shift != 0u &&
        !kira_vkmem_node_page_shift_allowed(node->node_page_shift)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if ((node->prot_mask & (uint8_t)(~KIRA_VKMEM_PROT_VALID)) != 0u ||
        (node->fault_flags & (uint32_t)(~KIRA_VKMEM_FAULT_FLAGS_VALID)) != 0u) {
        kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    const uint8_t eff_shift = kira_vkmem_ext_node_page_shift(ep, node);
    const uint64_t eff_page_mask = (UINT64_C(1) << eff_shift) - 1u;
    const uint64_t fault_page_vaddr = fault_vaddr & ~eff_page_mask;

    /* Fail closed on GUARD, NOACCESS, or node W^X violation */
    if ((node->prot_mask & (KIRA_VKMEM_PROT_GUARD | KIRA_VKMEM_PROT_NOACCESS)) != 0u ||
        (node->prot_mask & wx_mask) == wx_mask) {
        kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if ((access_prot & KIRA_VKMEM_PROT_X) != 0u &&
        (node->prot_mask & KIRA_VKMEM_PROT_X) == 0u) {
        kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if ((access_prot & KIRA_VKMEM_PROT_R) != 0u &&
        (node->prot_mask & KIRA_VKMEM_PROT_R) == 0u) {
        kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    if ((access_prot & KIRA_VKMEM_PROT_W) != 0u) {
        if ((node->prot_mask & KIRA_VKMEM_PROT_SEALED) != 0u) {
            kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
            return KIRA_VKMEM_ERR_INVALID_ARG;
        }
        if ((node->prot_mask & KIRA_VKMEM_PROT_WRITECOPY) != 0u) {
            if (pressure_q7 >= KIRA_VKMEM_COW_PRESSURE_LIMIT) {
                kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
                return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
            }
            if (sec == NULL || sec->magic != KIRA_VKMEM_SECTION_MAGIC_LIVE ||
                sec->refcount == 0u || sec->size == 0u ||
                sec->size > (uint64_t)SIZE_MAX || node->size < sec->size) {
                kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
                return KIRA_VKMEM_ERR_INVALID_ARG;
            }
            uint64_t priv_vaddr = 0u;
            kira_vkmem_status_t st =
                kira_vkmem_extpool_alloc(ep, sec->size, sec->site_tag, &priv_vaddr);
            if (st != KIRA_VKMEM_OK) {
                return st;
            }
            uint64_t priv_vpn = priv_vaddr >> pool_shift;
            kira_vkmem_ext_node_t *priv_node =
                kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, priv_vpn, priv_vpn, &ep->vad_hint);
            if (priv_node == NULL || priv_node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE ||
                !priv_node->in_use || priv_node->start_vaddr != priv_vaddr) {
                (void)kira_vkmem_extpool_free(ep, priv_vaddr);
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            /* Re-resolve node in case tree rotated during allocation */
            node = kira_vkmem_vpn_tree_find_overlap(ep->vpn_root, vpn, vpn, &ep->vad_hint);
            if (node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE || !node->in_use) {
                (void)kira_vkmem_extpool_free(ep, priv_vaddr);
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            uint8_t priv_prot =
                (uint8_t)((node->prot_mask &
                           (uint8_t)(~(KIRA_VKMEM_PROT_WRITECOPY | KIRA_VKMEM_PROT_X))) |
                          KIRA_VKMEM_PROT_RW);
            priv_node->prot_mask = priv_prot;
            priv_node->node_page_shift = eff_shift;
            priv_node->fault_flags =
                (uint32_t)((node->fault_flags & (uint32_t)(~KIRA_VKMEM_FAULT_DEMAND_ZERO)) |
                           KIRA_VKMEM_FAULT_WRITE_WATCH_DIRTY);
            node->fault_flags |= KIRA_VKMEM_FAULT_WRITE_WATCH_DIRTY;
            sec->cow_broken = true;
            kira_vkmem_ext_proof_append(
                ep, 6u, priv_node->start_vpn, priv_node->end_vpn, sec->site_tag);
            kira_vkmem_ext_proof_fold(ep, 8u, vpn, vpn, priv_prot);

            out_result->fault_page_vaddr = fault_page_vaddr;
            out_result->private_vaddr = priv_vaddr;
            out_result->extent_start_vaddr = node->start_vaddr;
            out_result->extent_size = node->size;
            out_result->fault_flags = priv_node->fault_flags;
            out_result->effective_page_shift = eff_shift;
            out_result->effective_prot = priv_prot;
            out_result->action = KIRA_VKMEM_FAULT_ACTION_COW_BREAK;
            return KIRA_VKMEM_OK;
        }
        if ((node->prot_mask & KIRA_VKMEM_PROT_W) == 0u) {
            kira_vkmem_ext_proof_fold(ep, 6u, vpn, vpn, node->prot_mask);
            return KIRA_VKMEM_ERR_INVALID_ARG;
        }
        node->fault_flags |= KIRA_VKMEM_FAULT_WRITE_WATCH_DIRTY;
    }

    kira_vkmem_fault_action_t action = KIRA_VKMEM_FAULT_ACTION_ALLOW;
    if ((node->fault_flags & KIRA_VKMEM_FAULT_DEMAND_ZERO) != 0u) {
        node->fault_flags &= (uint32_t)(~KIRA_VKMEM_FAULT_DEMAND_ZERO);
        action = KIRA_VKMEM_FAULT_ACTION_DEMAND_ZERO;
    }
    kira_vkmem_ext_proof_fold(ep, 8u, vpn, vpn, node->prot_mask);

    out_result->fault_page_vaddr = fault_page_vaddr;
    out_result->private_vaddr = 0u;
    out_result->extent_start_vaddr = node->start_vaddr;
    out_result->extent_size = node->size;
    out_result->fault_flags = node->fault_flags;
    out_result->effective_page_shift = eff_shift;
    out_result->effective_prot = node->prot_mask;
    out_result->action = action;
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_section_release_view
 *   requires:   sec != NULL (live, refcount > 0); if ep != NULL && vaddr != 0,
 *               vaddr must be a valid mapped view extent in ep.
 *   ensures:    releases view extent (if provided) before decrementing refcount;
 *               frees backing buffer (zero-scrubbing first if KIRA_VKMEM_PROT_SECRET)
 *               and section struct strictly when refcount reaches 0.
 *   terminates: O(log N) extent free plus bounded scrub when SECRET and refcount == 0.
 *   effects:    may mutate *ep, decrement sec->refcount, scrub/free backing, and
 *               write *out_freed_backing when non-NULL.
 */
static kira_vkmem_status_t kira_vkmem_section_release_view(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_section_t *sec,
    uint64_t vaddr,
    bool *out_freed_backing) {
    if (out_freed_backing != NULL) {
        *out_freed_backing = false;
    }
    if (sec == NULL || sec->magic != KIRA_VKMEM_SECTION_MAGIC_LIVE ||
        sec->refcount == 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (ep != NULL && vaddr != 0u) {
        kira_vkmem_status_t st = kira_vkmem_extpool_free(ep, vaddr);
        if (st != KIRA_VKMEM_OK) {
            return st;
        }
    }
    sec->refcount -= 1u;
    if (sec->refcount == 0u) {
        if ((sec->prot_mask & KIRA_VKMEM_PROT_SECRET) != 0u &&
            sec->backing.ptr != NULL) {
            uint8_t *raw = (uint8_t *)sec->backing.ptr;
            size_t scrub_len = (size_t)sec->size;
            size_t i = 0u;
            if ((((uintptr_t)raw) & (sizeof(uint64_t) - 1u)) == 0u) {
                volatile uint64_t *p64 = (volatile uint64_t *)raw;
                size_t n64 = scrub_len / sizeof(uint64_t);
                for (size_t j = 0u; j < n64; ++j) {
                    p64[j] = 0u;
                }
                i = n64 * sizeof(uint64_t);
            }
            volatile uint8_t *p8 = (volatile uint8_t *)raw;
            for (; i < scrub_len; ++i) {
                p8[i] = 0u;
            }
        }
        kira_huge_free(&sec->backing);
        sec->magic = KIRA_VKMEM_SECTION_MAGIC_FREED;
        kira_vkmem_checked_free(sec);
        if (out_freed_backing != NULL) {
            *out_freed_backing = true;
        }
    }
    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_extpool_anomaly_i8
 *   requires:   none (fail-closed 127 on NULL, uninitialized, or corrupted pool).
 *   ensures:    returns 0-float INT8 Q7 anomaly score in [0, 126] for valid
 *               pools, or 127 (fail-closed) on invalid/corrupted state.
 *   terminates: bounded by O(N) iterative VPN tree validation.
 *   effects:    none (read-only).
 */
static int8_t kira_vkmem_extpool_anomaly_i8(const kira_vkmem_extpool_t *ep) {
    if (ep == NULL || !ep->initialized) {
        return 127;
    }
    if (ep->vad_hint != NULL && ep->vad_hint->magic != KIRA_VKMEM_EXT_MAGIC_LIVE) {
        return 127;
    }
    uint64_t tree_count = 0u;
    if (ep->active_extents > UINT64_MAX - ep->free_extents ||
        !kira_vkmem_vpn_tree_validate(ep->vpn_root, &tree_count) ||
        tree_count != ep->active_extents + ep->free_extents) {
        return 127;
    }
    if (ep->active_bytes > UINT64_MAX - ep->free_bytes) {
        return 127;
    }
    uint64_t total = ep->active_bytes + ep->free_bytes;
    if (total == 0u) {
        return 127;
    }
    uint32_t score = kira_vkmem_ratio_scaled(ep->active_bytes, total, 126u);
    return (score > 126u) ? (int8_t)126 : (int8_t)score;
}

/*
 * Contract: kira_vkmem_pack_color_node
 *   requires:   none (masks l2_color and numa_node to 4 bits each).
 *   ensures:    returns packed byte with L2 page color in bits [0..3] and
 *               NUMA/VRAM partition ID in bits [4..7].
 *   terminates: O(1) immediate return.
 *   effects:    none (pure).
 */
static inline uint8_t kira_vkmem_pack_color_node(uint8_t l2_color, uint8_t numa_node) {
    return (uint8_t)((l2_color & KIRA_VKMEM_COLOR_MASK) |
                     ((numa_node & KIRA_VKMEM_COLOR_MASK) << KIRA_VKMEM_NODE_SHIFT));
}

/*
 * Contract: kira_vkmem_ext_node_touch
 *   requires:   none (NULL-safe no-op on NULL or non-live node).
 *   ensures:    resets node->gen_age to 0 and records a monotonically advancing
 *               access sequence (saturating at UINT64_MAX) without touching
 *               ep->next_seq or ep->proof_chain_hash.
 *   terminates: O(1) immediate return.
 *   effects:    mutates ep->access_seq, node->gen_age, and node->last_access_seq.
 */
static inline void kira_vkmem_ext_node_touch(
    kira_vkmem_extpool_t *ep,
    kira_vkmem_ext_node_t *node) {
    if (ep == NULL || !ep->initialized ||
        node == NULL || node->magic != KIRA_VKMEM_EXT_MAGIC_LIVE) {
        return;
    }
    if (ep->access_seq < UINT64_MAX) {
        ep->access_seq += 1u;
    }
    node->gen_age = 0u;
    node->last_access_seq = ep->access_seq;
}

/*
 * Contract: kira_vkmem_extpool_age_step
 *   requires:   none (NULL-safe no-op on NULL or uninitialized pool).
 *   ensures:    advances gen_age by 1 (saturating at KIRA_VKMEM_MGLRU_MAX_GEN)
 *               for every live, unpinned free extent in ep->free_buckets[].
 *   terminates: bounded by KIRA_VKMEM_EXT_BUCKETS + total free extents.
 *   effects:    mutates node->gen_age for unpinned free extents only.
 */
static void kira_vkmem_extpool_age_step(kira_vkmem_extpool_t *ep) {
    if (ep == NULL || !ep->initialized) {
        return;
    }
    for (uint32_t b = 0u; b < KIRA_VKMEM_EXT_BUCKETS; ++b) {
        for (kira_vkmem_ext_node_t *cur = ep->free_buckets[b];
             cur != NULL;
             cur = cur->free_next) {
            if (cur->magic != KIRA_VKMEM_EXT_MAGIC_LIVE || cur->in_use) {
                continue;
            }
            if ((cur->prot_mask & KIRA_VKMEM_PROT_SEALED) != 0u) {
                continue;
            }
            if (cur->gen_age < KIRA_VKMEM_MGLRU_MAX_GEN) {
                cur->gen_age += 1u;
            }
        }
    }
}

/*
 * Contract: kira_vkmem_extpool_reclaim_cold
 *   requires:   ep != NULL, ep->initialized, max_gen <= KIRA_VKMEM_MGLRU_MAX_GEN.
 *   ensures:    reclaims only unpinned free extents (!in_use, !SEALED, live magic)
 *               with gen_age >= max_gen without uint64_t overflow, appends
 *               KIRA_VKMEM_PROOF_OP_RECLAIM to the proof chain for each
 *               reclaimed extent, resets gen_age to 0 to prevent double-reclaim,
 *               writes exact reclaimed counts when out_* != NULL, and returns
 *               count (clamped to INT_MAX) or -1 on invalid/corrupt/overflow.
 *   terminates: bounded by KIRA_VKMEM_EXT_BUCKETS + total free extents.
 *   effects:    mutates reclaimed counters, proof ring/chain, and node gen_age.
 */
static int kira_vkmem_extpool_reclaim_cold(
    kira_vkmem_extpool_t *ep,
    uint8_t max_gen,
    uint64_t *out_reclaimed_extents,
    uint64_t *out_reclaimed_bytes) {
    if (out_reclaimed_extents != NULL) {
        *out_reclaimed_extents = 0u;
    }
    if (out_reclaimed_bytes != NULL) {
        *out_reclaimed_bytes = 0u;
    }
    if (ep == NULL || !ep->initialized || max_gen > KIRA_VKMEM_MGLRU_MAX_GEN) {
        return -1;
    }
    uint64_t rec_ext = 0u;
    uint64_t rec_bytes = 0u;
    for (uint32_t b = 0u; b < KIRA_VKMEM_EXT_BUCKETS; ++b) {
        for (kira_vkmem_ext_node_t *cur = ep->free_buckets[b];
             cur != NULL;
             cur = cur->free_next) {
            if (cur->magic != KIRA_VKMEM_EXT_MAGIC_LIVE) {
                return -1;
            }
            if (cur->in_use || (cur->prot_mask & KIRA_VKMEM_PROT_SEALED) != 0u) {
                continue;
            }
            if (cur->gen_age < max_gen) {
                continue;
            }
            if (rec_ext == UINT64_MAX ||
                ep->reclaimed_extents > UINT64_MAX - 1u ||
                cur->size > UINT64_MAX - rec_bytes ||
                cur->size > UINT64_MAX - ep->reclaimed_bytes) {
                return -1;
            }
            rec_ext += 1u;
            rec_bytes += cur->size;
            ep->reclaimed_extents += 1u;
            ep->reclaimed_bytes += cur->size;
            cur->gen_age = 0u;
            cur->last_access_seq = ep->access_seq;
            kira_vkmem_ext_proof_append(
                ep,
                KIRA_VKMEM_PROOF_OP_RECLAIM,
                cur->start_vpn,
                cur->end_vpn,
                cur->site_tag);
        }
    }
    if (out_reclaimed_extents != NULL) {
        *out_reclaimed_extents = rec_ext;
    }
    if (out_reclaimed_bytes != NULL) {
        *out_reclaimed_bytes = rec_bytes;
    }
    return (rec_ext > (uint64_t)2147483647u) ? 2147483647 : (int)rec_ext;
}

/*
 * Contract: kira_vkmem_guard_score_batch_i8
 *   requires:   none (fail-closed 127 on NULL, count == 0, poison, or overflow).
 *   ensures:    computes exact 0-float INT32 dot product of features[0..count-1]
 *               and weights[0..count-1], returning 127 if any input element is
 *               the poison sentinel (127) or if INT32 accumulation would
 *               overflow; otherwise returns result clamped to [0, 126].
 *   terminates: bounded by count loop iterations.
 *   effects:    none (pure).
 */
static int8_t kira_vkmem_guard_score_batch_i8(
    const int8_t *features,
    const int8_t *weights,
    size_t count) {
    if (features == NULL || weights == NULL || count == 0u) {
        return 127;
    }
    int32_t acc = 0;
    for (size_t i = 0u; i < count; ++i) {
        int8_t f = features[i];
        int8_t w = weights[i];
        if (f == 127 || w == 127) {
            return 127;
        }
        int32_t prod = (int32_t)f * (int32_t)w;
        if ((prod > 0 && acc > INT32_MAX - prod) ||
            (prod < 0 && acc < INT32_MIN - prod)) {
            return 127;
        }
        acc += prod;
    }
    if (acc <= 0) {
        return 0;
    }
    if (acc >= 126) {
        return 126;
    }
    return (int8_t)acc;
}

/*
 * Contract: kira_vkmem_extpool_verify_proof_chain
 *   requires:   ep != NULL, ep->initialized.
 *   ensures:    replays ep->proof_ring in chronological order validating
 *               strictly monotonic seq, valid op in [1, 4], start_vpn <= end_vpn,
 *               iterative chain_hash parity with kira_vkmem_ext_proof_append,
 *               and terminal match against ep->next_seq and ep->proof_chain_hash;
 *               returns 0 on valid chain or -1 on any violation.
 *   terminates: bounded by ep->proof_count (<= ep->proof_cap).
 *   effects:    writes *out_verified_count when non-NULL (pure on *ep).
 */
static int kira_vkmem_extpool_verify_proof_chain(
    const kira_vkmem_extpool_t *ep,
    uint64_t *out_verified_count) {
    if (out_verified_count != NULL) {
        *out_verified_count = 0u;
    }
    if (ep == NULL || !ep->initialized) {
        return -1;
    }
    if (ep->proof_count == 0u) {
        if (ep->next_seq != 0u || ep->proof_chain_hash != KIRA_VKMEM_PROOF_SEED_HASH) {
            return -1;
        }
        return 0;
    }
    if (ep->proof_ring == NULL || ep->proof_cap == 0u ||
        ep->proof_count > ep->proof_cap) {
        return -1;
    }
    const bool wrapped = (ep->proof_count == ep->proof_cap && ep->next_seq > ep->proof_cap);
    const size_t oldest = (ep->proof_count == ep->proof_cap) ? (ep->proof_head % ep->proof_cap) : 0u;
    uint64_t prev_seq = 0u;
    uint64_t prev_hash = KIRA_VKMEM_PROOF_SEED_HASH;

    for (size_t i = 0u; i < ep->proof_count; ++i) {
        size_t slot = (oldest + i) % ep->proof_cap;
        const kira_vkmem_proof_rec_t *rec = &ep->proof_ring[slot];
        if (rec->op < 1u || rec->op > KIRA_VKMEM_PROOF_OP_RECLAIM ||
            rec->start_vpn > rec->end_vpn) {
            return -1;
        }
        if (i == 0u) {
            if (rec->seq == 0u) {
                return -1;
            }
            if (!wrapped) {
                uint64_t h = KIRA_VKMEM_PROOF_SEED_HASH;
                h = kira_vkmem_hash_u64_mix(h ^ rec->seq);
                h = kira_vkmem_hash_u64_mix(h ^ ((uint64_t)rec->op << 48u));
                h = kira_vkmem_hash_u64_mix(h ^ rec->start_vpn);
                h = kira_vkmem_hash_u64_mix(h ^ rec->end_vpn);
                h = kira_vkmem_hash_u64_mix(h ^ rec->site_tag);
                if (h != rec->chain_hash || rec->seq != 1u) {
                    return -1;
                }
            }
            prev_seq = rec->seq;
            prev_hash = rec->chain_hash;
        } else {
            if (rec->seq <= prev_seq) {
                return -1;
            }
            uint64_t h = prev_hash;
            h = kira_vkmem_hash_u64_mix(h ^ rec->seq);
            h = kira_vkmem_hash_u64_mix(h ^ ((uint64_t)rec->op << 48u));
            h = kira_vkmem_hash_u64_mix(h ^ rec->start_vpn);
            h = kira_vkmem_hash_u64_mix(h ^ rec->end_vpn);
            h = kira_vkmem_hash_u64_mix(h ^ rec->site_tag);
            if (h != rec->chain_hash) {
                return -1;
            }
            prev_seq = rec->seq;
            prev_hash = h;
        }
    }
    if (prev_seq != ep->next_seq || prev_hash != ep->proof_chain_hash) {
        return -1;
    }
    if (out_verified_count != NULL) {
        *out_verified_count = (uint64_t)ep->proof_count;
    }
    return 0;
}

/*
 * Contract: kira_vkmem_selftest_replay_pass
 *   requires:   pool != NULL, pool->initialized, out_stats != NULL.
 *   ensures:    executes a deterministic 48-step LCG alloc/free sequence,
 *               validates all pool invariants at each step, and writes final
 *               telemetry to *out_stats.
 *   terminates: always (48 fixed iterations + cleanup).
 *   effects:    mutates *pool and writes *out_stats.
 */
static kira_vkmem_status_t kira_vkmem_selftest_replay_pass(
    kira_vkmem_pool_t *pool,
    kira_vkmem_stats_t *out_stats) {
    enum { KIRA_REPLAY_SLOTS = 16, KIRA_REPLAY_STEPS = 48 };
    uint64_t active_ids[KIRA_REPLAY_SLOTS];
    memset(active_ids, 0, sizeof(active_ids));

    uint32_t rng = UINT32_C(0x13572468);
    for (uint32_t step = 0u; step < KIRA_REPLAY_STEPS; ++step) {
        rng = rng * UINT32_C(1664525) + UINT32_C(1013904223);
        uint32_t slot = (rng >> 16) % KIRA_REPLAY_SLOTS;

        if (active_ids[slot] != KIRA_VKMEM_INVALID_ID) {
            if (kira_vkmem_free(pool, active_ids[slot]) != KIRA_VKMEM_OK) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            active_ids[slot] = KIRA_VKMEM_INVALID_ID;
        } else {
            uint32_t kind = (rng >> 8) & 3u;
            uint64_t sz = 0u;
            uint64_t align = 0u;
            kira_vkmem_suballoc_type_t tp =
                ((rng & 1u) == 0u) ? KIRA_VKMEM_TYPE_BUFFER : KIRA_VKMEM_TYPE_IMAGE;

            if (kind == 0u) {
                sz = UINT64_C(4096) * ((uint64_t)((rng >> 20) & 7u) + 1u);
                align = 256u;
            } else if (kind == 1u) {
                sz = UINT64_C(65536);
                align = 4096u;
            } else if (kind == 2u) {
                sz = UINT64_C(5) * 1024u * 1024u; /* 5 MiB multi-hugepage suballocation */
                align = KIRA_VKMEM_HUGEPAGE_ALIGN; /* 2 MiB HugePage alignment */
            } else {
                sz = UINT64_C(2) * 1024u * 1024u + 512u;
                align = 4096u;
            }

            kira_vkmem_alloc_t res;
            kira_vkmem_status_t st = kira_vkmem_alloc(pool, sz, align, tp, &res);
            if (st == KIRA_VKMEM_OK) {
                if ((res.offset & (align - 1u)) != 0u) {
                    return KIRA_VKMEM_ERR_CORRUPTED;
                }
                active_ids[slot] = res.alloc_id;
            } else if (st != KIRA_VKMEM_ERR_OUT_OF_MEMORY) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
        }

        if (kira_vkmem_validate(pool) != KIRA_VKMEM_OK) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    if (kira_vkmem_get_stats(pool, out_stats) != KIRA_VKMEM_OK) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    for (uint32_t i = 0u; i < KIRA_REPLAY_SLOTS; ++i) {
        if (active_ids[i] != KIRA_VKMEM_INVALID_ID) {
            if (kira_vkmem_free(pool, active_ids[i]) != KIRA_VKMEM_OK) {
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
        }
    }
    return kira_vkmem_validate(pool);
}

/*
 * Contract: kira_vkmem_staging_huge_alloc
 *   requires:   out != NULL, requested_bytes > 0.
 *   ensures:    on true, *out satisfies kira_huge_truss_buf_valid(out, requested_bytes)
 *               and is allocated via kira_huge_alloc_tier with KIRA_HUGE_TIER_2M
 *               (MADV_HUGEPAGE) when requested_bytes >= KIRA_HUGEPAGE_SIZE (no
 *               artificial 4 MiB cap); on false, *out is zeroed when out != NULL.
 *   terminates: O(1) overflow check plus kira_huge_alloc_tier.
 *   effects:    allocates an anonymous HugePage-advised mapping (or heap fallback
 *               for < 64 KiB / non-POSIX) owned by caller (release via kira_huge_free).
 */
static bool kira_vkmem_staging_huge_alloc(
    size_t requested_bytes,
    bool zero_init,
    kira_huge_buf_t *out) {
    if (out != NULL) {
        out->ptr = NULL;
        out->mapped_len = 0u;
        out->hugepage_hint = false;
    }
    if (out == NULL || requested_bytes == 0u) {
        return false;
    }
    kira_huge_tier_t min_tier =
        (requested_bytes >= KIRA_HUGEPAGE_SIZE)
            ? KIRA_HUGE_TIER_2M
            : kira_huge_select_tier(requested_bytes);
    size_t tier_align = kira_huge_tier_bytes(min_tier);
    if (tier_align > 0u && requested_bytes > (SIZE_MAX - (tier_align - 1u))) {
        return false;
    }
    if (!kira_huge_alloc_tier(requested_bytes, min_tier, zero_init, out) ||
        !kira_huge_truss_buf_valid(out, requested_bytes)) {
        kira_huge_free(out);
        return false;
    }
    return true;
}

/*
 * Contract: kira_vkmem_slab_rss_guard_i8
 *   requires:   none (fail-closed 127 on NULL/uninitialized/corrupted pool,
 *               zero rss_budget_bytes, or rss_bytes > rss_budget_bytes).
 *   ensures:    returns 0-float INT8 guard score in [0, 126] equal to
 *               max(pressure_q7, rss_q7) when pool invariants and RSS budget hold,
 *               or 127 (fail-closed) otherwise.
 *   terminates: bounded by kira_vkmem_pressure_anomaly_i8(pool).
 *   effects:    none (pure read-only, 0-float, O(1) stack).
 */
static int8_t kira_vkmem_slab_rss_guard_i8(
    const kira_vkmem_pool_t *pool,
    size_t rss_bytes,
    size_t rss_budget_bytes) {
    if (pool == NULL || !pool->initialized ||
        rss_budget_bytes == 0u || rss_bytes > rss_budget_bytes) {
        return 127;
    }
    int8_t pressure_i8 = kira_vkmem_pressure_anomaly_i8(pool);
    if (pressure_i8 < 0 || pressure_i8 >= 127) {
        return 127;
    }
    uint32_t rss_q7 = kira_vkmem_ratio_scaled(
        (uint64_t)rss_bytes, (uint64_t)rss_budget_bytes, 126u);
    uint32_t pressure_q7 = (uint32_t)pressure_i8;
    uint32_t combined = (rss_q7 > pressure_q7) ? rss_q7 : pressure_q7;
    return (combined > 126u) ? (int8_t)126 : (int8_t)combined;
}

/*
 * Contract: kira_vkmem_selftest
 *   requires:   none.
 *   ensures:    returns KIRA_VKMEM_OK iff 2 MiB HugePage arena & alignment,
 *               multi-MiB suballocations, overflow/error guards, bufferImageGranularity
 *               isolation, <= 64 KiB buddy fast path, coalescing, 0-float
 *               Q16.16/bps telemetry, and deterministic replay checks all pass.
 *   terminates: always (fixed deterministic test sequence).
 *   effects:    allocates and frees a temporary 128 MiB pool.
 */
kira_vkmem_status_t kira_vkmem_selftest(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = UINT64_C(128) * 1024u * 1024u, /* 128 MiB */
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL | KIRA_VKMEM_HEAP_HOST_VISIBLE
    };
    kira_vkmem_status_t st = kira_vkmem_pool_init(&pool, &cfg);
    if (st != KIRA_VKMEM_OK) {
        return st;
    }

    /* 1. Verify 2 MiB HugePage metadata arena and multi-MiB 2 MiB-aligned suballocations */
    if (pool.arena_count < 1u || pool.arenas == NULL ||
        !kira_huge_truss_buf_valid(&pool.arenas->buf, KIRA_HUGEPAGE_SIZE)) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_alloc_t h1, h2, h3;
    if (kira_vkmem_alloc(&pool, UINT64_C(6) * 1024u * 1024u, KIRA_VKMEM_HUGEPAGE_ALIGN,
                         KIRA_VKMEM_TYPE_BUFFER, &h1) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, UINT64_C(24) * 1024u * 1024u, KIRA_VKMEM_HUGEPAGE_ALIGN,
                         KIRA_VKMEM_TYPE_BUFFER, &h2) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, UINT64_C(32) * 1024u * 1024u, KIRA_VKMEM_HUGEPAGE_ALIGN,
                         KIRA_VKMEM_TYPE_IMAGE, &h3) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if ((h1.offset & (KIRA_VKMEM_HUGEPAGE_ALIGN - 1u)) != 0u ||
        (h2.offset & (KIRA_VKMEM_HUGEPAGE_ALIGN - 1u)) != 0u ||
        (h3.offset & (KIRA_VKMEM_HUGEPAGE_ALIGN - 1u)) != 0u) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 2. Verify overflow/invalid-input guards preserve pool invariants */
    kira_vkmem_alloc_t bad_alloc;
    if (kira_vkmem_alloc(&pool, 0u, 256u, KIRA_VKMEM_TYPE_BUFFER, &bad_alloc) !=
            KIRA_VKMEM_ERR_INVALID_ARG ||
        kira_vkmem_alloc(&pool, 4096u, 3u, KIRA_VKMEM_TYPE_BUFFER, &bad_alloc) !=
            KIRA_VKMEM_ERR_INVALID_ALIGNMENT ||
        kira_vkmem_alloc(&pool, 4096u, (UINT64_C(1) << 63), KIRA_VKMEM_TYPE_BUFFER,
                         &bad_alloc) != KIRA_VKMEM_ERR_OUT_OF_MEMORY ||
        kira_vkmem_alloc(&pool, UINT64_MAX, 4096u, KIRA_VKMEM_TYPE_BUFFER, &bad_alloc) !=
            KIRA_VKMEM_ERR_OUT_OF_MEMORY ||
        kira_vkmem_find_alloc(&pool, KIRA_VKMEM_INVALID_ID, &bad_alloc) !=
            KIRA_VKMEM_ERR_INVALID_ARG ||
        kira_vkmem_free(&pool, KIRA_VKMEM_INVALID_ID) != KIRA_VKMEM_ERR_INVALID_ARG ||
        kira_vkmem_free(&pool, UINT64_C(0xDEADBEEF)) != KIRA_VKMEM_ERR_NOT_FOUND) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 2b. Verify checked host calloc rejects zero-size/overflow and frees cleanly */
    size_t checked_bytes = 123u;
    if (kira_vkmem_checked_calloc(0u, 16u, &checked_bytes) != NULL || checked_bytes != 0u ||
        kira_vkmem_checked_calloc(16u, 0u, &checked_bytes) != NULL || checked_bytes != 0u ||
        kira_vkmem_checked_calloc(SIZE_MAX, 2u, &checked_bytes) != NULL || checked_bytes != 0u ||
        kira_vkmem_checked_calloc(2u, SIZE_MAX, &checked_bytes) != NULL || checked_bytes != 0u) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t *checked_buf =
        (uint64_t *)kira_vkmem_checked_calloc(4u, sizeof(uint64_t), &checked_bytes);
    if (checked_buf == NULL || checked_bytes != 4u * sizeof(uint64_t) ||
        checked_buf[0] != 0u || checked_buf[3] != 0u) {
        kira_vkmem_checked_free(checked_buf);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_checked_free(checked_buf);
    kira_vkmem_res_table_t zero_cap_tbl = {0};
    if (kira_vkmem_res_table_init(&zero_cap_tbl, &pool, 0u) != KIRA_VKMEM_ERR_INVALID_ARG ||
        zero_cap_tbl.initialized || zero_cap_tbl.arena != NULL) {
        kira_vkmem_res_table_destroy(&zero_cap_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 3. Verify <= 64 KiB buddy fast path, granularity padding, and coalescing */
    kira_vkmem_alloc_t a1, a2, a3;
    if (kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a1) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, 1024u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a2) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, 8192u, 4096u, KIRA_VKMEM_TYPE_IMAGE, &a3) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (a3.offset < ((a2.offset + a2.size - 1u) / 4096u + 1u) * 4096u) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_alloc_t found;
    if (kira_vkmem_find_alloc(&pool, a2.alloc_id, &found) != KIRA_VKMEM_OK ||
        found.offset != a2.offset) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Free a1 and re-allocate 4096 to hit buddy_cache O(1) fast path without crossing types */
    uint32_t ord_4k = kira_vkmem_size_to_order_ceil(4096u);
    if (kira_vkmem_free(&pool, a1.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, a1.alloc_id) != KIRA_VKMEM_ERR_NOT_FOUND ||
        pool.buddy_cache[KIRA_VKMEM_TYPE_BUFFER][ord_4k] == NULL ||
        pool.buddy_cache[KIRA_VKMEM_TYPE_BUFFER][ord_4k] ==
            pool.buddy_cache[KIRA_VKMEM_TYPE_IMAGE][ord_4k] ||
        kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a1) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    if (kira_vkmem_free(&pool, a1.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, a2.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, a3.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, h1.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, h3.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, h2.alloc_id) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_stats_t stats;
    if (kira_vkmem_get_stats(&pool, &stats) != KIRA_VKMEM_OK ||
        stats.buddy_fast_hits == 0u ||
        stats.total_coalesce_ops == 0u ||
        stats.free_block_count != 1u ||
        stats.used_bytes != 0u ||
        stats.utilization_q16 != 0u ||
        stats.utilization_bps != 0u ||
        stats.external_fragmentation_q16 != 0u ||
        stats.external_fragmentation_bps != 0u) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 4. Exact 50% Q16.16 / basis-points telemetry check after pool_reset */
    if (kira_vkmem_pool_reset(&pool) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_alloc_t half_alloc;
    if (kira_vkmem_alloc(&pool, UINT64_C(64) * 1024u * 1024u, KIRA_VKMEM_HUGEPAGE_ALIGN,
                         KIRA_VKMEM_TYPE_BUFFER, &half_alloc) != KIRA_VKMEM_OK ||
        kira_vkmem_get_stats(&pool, &stats) != KIRA_VKMEM_OK ||
        stats.utilization_q16 != (KIRA_VKMEM_Q16_ONE / 2u) ||
        stats.utilization_bps != (KIRA_VKMEM_BPS_ONE / 2u) ||
        stats.external_fragmentation_q16 != 0u ||
        stats.external_fragmentation_bps != 0u) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 5. Deterministic replayable workload across pool_reset */
    kira_vkmem_stats_t replay_a, replay_b;
    if (kira_vkmem_pool_reset(&pool) != KIRA_VKMEM_OK ||
        kira_vkmem_selftest_replay_pass(&pool, &replay_a) != KIRA_VKMEM_OK ||
        kira_vkmem_pool_reset(&pool) != KIRA_VKMEM_OK ||
        kira_vkmem_selftest_replay_pass(&pool, &replay_b) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (replay_a.used_bytes != replay_b.used_bytes ||
        replay_a.free_bytes != replay_b.free_bytes ||
        replay_a.alloc_count != replay_b.alloc_count ||
        replay_a.free_block_count != replay_b.free_block_count ||
        replay_a.utilization_q16 != replay_b.utilization_q16 ||
        replay_a.utilization_bps != replay_b.utilization_bps ||
        replay_a.external_fragmentation_q16 != replay_b.external_fragmentation_q16 ||
        replay_a.external_fragmentation_bps != replay_b.external_fragmentation_bps ||
        replay_a.total_coalesce_ops != replay_b.total_coalesce_ops) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    uint32_t saved_bitmap = pool.free_bitmap;
    pool.free_bitmap = 0u;
    bool fail_closed_bitmap = (kira_vkmem_pressure_anomaly_i8(&pool) == 127);
    pool.free_bitmap = saved_bitmap;
    if (kira_vkmem_pressure_anomaly_i8(NULL) != 127 ||
        !fail_closed_bitmap ||
        kira_vkmem_pressure_anomaly_i8(&pool) >= 64) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 6. Study 149 S9: GPU Residency Table (generation reuse, deferred retire, LRU eviction) */
    if (kira_vkmem_pool_reset(&pool) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_res_table_t res_tbl = {0};
    if (kira_vkmem_res_table_init(&res_tbl, &pool, 4u) != KIRA_VKMEM_OK ||
        res_tbl.arena == NULL ||
        !kira_huge_truss_buf_valid(&res_tbl.arena->buf, KIRA_HUGEPAGE_SIZE)) {
        kira_vkmem_res_table_destroy(&res_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_alloc_t r_pin, r_def, r_lru, r_reuse;
    if (kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &r_pin) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &r_def) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &r_lru) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &r_reuse) != KIRA_VKMEM_OK) {
        kira_vkmem_res_table_destroy(&res_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_res_handle_t h_pin, h_def, h_lru, h_reuse;
    if (kira_vkmem_res_bind(&res_tbl, r_pin.alloc_id, UINT64_C(0x101), true, &h_pin) != KIRA_VKMEM_OK ||
        kira_vkmem_res_bind(&res_tbl, r_def.alloc_id, UINT64_C(0x102), false, &h_def) != KIRA_VKMEM_OK ||
        kira_vkmem_res_bind(&res_tbl, r_lru.alloc_id, UINT64_C(0x103), false, &h_lru) != KIRA_VKMEM_OK) {
        kira_vkmem_res_table_destroy(&res_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Deferred retirement must hold pool allocation until retired_seq >= submit_seq */
    uint32_t reclaimed = 0u;
    if (kira_vkmem_res_submit(&res_tbl, h_def, 10u) != KIRA_VKMEM_OK ||
        kira_vkmem_res_retire_defer(&res_tbl, h_def) != KIRA_VKMEM_OK ||
        kira_vkmem_res_advance_timeline(&res_tbl, 9u, 0, &reclaimed) != KIRA_VKMEM_OK ||
        reclaimed != 0u ||
        kira_vkmem_find_alloc(&pool, r_def.alloc_id, &found) != KIRA_VKMEM_OK ||
        kira_vkmem_res_advance_timeline(&res_tbl, 10u, 0, &reclaimed) != KIRA_VKMEM_OK ||
        reclaimed != 1u ||
        kira_vkmem_find_alloc(&pool, r_def.alloc_id, &found) != KIRA_VKMEM_ERR_NOT_FOUND) {
        kira_vkmem_res_table_destroy(&res_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Slot index reuse advances generation; stale handle h_def must be rejected */
    if (kira_vkmem_res_bind(&res_tbl, r_reuse.alloc_id, UINT64_C(0x104), false, &h_reuse) != KIRA_VKMEM_OK ||
        h_reuse.index != h_def.index ||
        h_reuse.generation == h_def.generation ||
        kira_vkmem_res_submit(&res_tbl, h_def, 11u) != KIRA_VKMEM_ERR_NOT_FOUND ||
        kira_vkmem_res_retire_defer(&res_tbl, h_def) != KIRA_VKMEM_ERR_NOT_FOUND ||
        kira_vkmem_res_submit(&res_tbl, h_reuse, 10u) != KIRA_VKMEM_OK) {
        kira_vkmem_res_table_destroy(&res_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Pressure >= 64 evicts LRU UNPINNED (h_lru first, then h_reuse) while preserving PINNED (h_pin) */
    if (kira_vkmem_res_advance_timeline(&res_tbl, 10u, 64, &reclaimed) != KIRA_VKMEM_OK ||
        reclaimed != 1u ||
        kira_vkmem_find_alloc(&pool, r_lru.alloc_id, &found) != KIRA_VKMEM_ERR_NOT_FOUND ||
        kira_vkmem_res_submit(&res_tbl, h_lru, 11u) != KIRA_VKMEM_ERR_NOT_FOUND ||
        kira_vkmem_find_alloc(&pool, r_reuse.alloc_id, &found) != KIRA_VKMEM_OK ||
        kira_vkmem_find_alloc(&pool, r_pin.alloc_id, &found) != KIRA_VKMEM_OK ||
        kira_vkmem_res_advance_timeline(&res_tbl, 10u, 64, &reclaimed) != KIRA_VKMEM_OK ||
        reclaimed != 1u ||
        kira_vkmem_find_alloc(&pool, r_reuse.alloc_id, &found) != KIRA_VKMEM_ERR_NOT_FOUND ||
        kira_vkmem_res_advance_timeline(&res_tbl, 10u, 127, &reclaimed) != KIRA_VKMEM_OK ||
        reclaimed != 0u ||
        kira_vkmem_find_alloc(&pool, r_pin.alloc_id, &found) != KIRA_VKMEM_OK ||
        kira_vkmem_res_retire_defer(&res_tbl, h_pin) != KIRA_VKMEM_OK ||
        kira_vkmem_res_advance_timeline(&res_tbl, 10u, 0, &reclaimed) != KIRA_VKMEM_OK ||
        reclaimed != 1u) {
        kira_vkmem_res_table_destroy(&res_tbl);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_res_table_destroy(&res_tbl);
    if (res_tbl.initialized) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 7. 2 MiB-aligned multi-MiB extent contract validator (overflow, alignment, sorted disjoint) */
    const kira_vkmem_extent_t ext_ok[3] = {
        { UINT64_C(0x00200000), UINT64_C(6) * 1024u * 1024u },
        { UINT64_C(0x00800000), UINT64_C(24) * 1024u * 1024u },
        { UINT64_C(0x02400000), UINT64_C(32) * 1024u * 1024u }
    };
    const kira_vkmem_extent_t ext_misalign[1] = {
        { UINT64_C(0x00201000), UINT64_C(2) * 1024u * 1024u }
    };
    const kira_vkmem_extent_t ext_bad_size[1] = {
        { UINT64_C(0x00200000), UINT64_C(2) * 1024u * 1024u + 4096u }
    };
    const kira_vkmem_extent_t ext_zero[1] = {
        { UINT64_C(0x00200000), 0u }
    };
    const kira_vkmem_extent_t ext_overflow[1] = {
        { UINT64_C(0xFFFFFFFFFFE00000), UINT64_C(4) * 1024u * 1024u }
    };
    const kira_vkmem_extent_t ext_overlap[2] = {
        { UINT64_C(0x00200000), UINT64_C(6) * 1024u * 1024u },
        { UINT64_C(0x00600000), UINT64_C(4) * 1024u * 1024u }
    };
    if (kira_vkmem_validate_extents_2m(NULL, 0u) != KIRA_VKMEM_OK ||
        kira_vkmem_validate_extents_2m(NULL, 1u) != KIRA_VKMEM_ERR_INVALID_ARG ||
        kira_vkmem_validate_extents_2m(ext_ok, 3u) != KIRA_VKMEM_OK ||
        kira_vkmem_validate_extents_2m(ext_misalign, 1u) != KIRA_VKMEM_ERR_INVALID_ALIGNMENT ||
        kira_vkmem_validate_extents_2m(ext_bad_size, 1u) != KIRA_VKMEM_ERR_INVALID_ALIGNMENT ||
        kira_vkmem_validate_extents_2m(ext_zero, 1u) != KIRA_VKMEM_ERR_INVALID_ARG ||
        kira_vkmem_validate_extents_2m(ext_overflow, 1u) != KIRA_VKMEM_ERR_INVALID_ARG ||
        kira_vkmem_validate_extents_2m(ext_overlap, 2u) != KIRA_VKMEM_ERR_CORRUPTED) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 8. Study 151 Lane 9: zeroed tracking & fail-closed neighbor guards */
    if (kira_vkmem_pool_reset(&pool) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_alloc_t z_a, z_b;
    if (kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &z_a) != KIRA_VKMEM_OK ||
        !kira_vkmem_block_is_zeroed(kira_vkmem_hash_find(&pool, z_a.alloc_id)) ||
        kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &z_b) != KIRA_VKMEM_OK ||
        !kira_vkmem_block_is_zeroed(kira_vkmem_hash_find(&pool, z_b.alloc_id))) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    if (kira_vkmem_free(&pool, z_a.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &z_a) != KIRA_VKMEM_OK ||
        kira_vkmem_block_is_zeroed(kira_vkmem_hash_find(&pool, z_a.alloc_id))) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_block_t *z_b_blk = kira_vkmem_hash_find(&pool, z_b.alloc_id);
    if (z_b_blk == NULL || z_b_blk->prev == NULL) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t saved_used_bytes = pool.used_bytes;
    uint64_t saved_prev_offset = z_b_blk->prev->offset;
    z_b_blk->prev->offset += 1u;
    bool guard_rejected =
        (kira_vkmem_free(&pool, z_b.alloc_id) == KIRA_VKMEM_ERR_CORRUPTED) &&
        (pool.used_bytes == saved_used_bytes);
    z_b_blk->prev->offset = saved_prev_offset;
    if (!guard_rejected ||
        kira_vkmem_free(&pool, z_b.alloc_id) != KIRA_VKMEM_OK ||
        kira_vkmem_free(&pool, z_a.alloc_id) != KIRA_VKMEM_OK) {
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* 9. Unbounded 2 MiB segregated extent pool, VPN iterative AVL range tree,
     *    alloc-site profiling tags, replayable bounds-proof chain, and 0-float INT8 guard */
    kira_vkmem_extpool_t ep_a, ep_b;
    uint64_t base_va = UINT64_C(0x100000000);
    uint64_t ext_total = UINT64_C(128) * 1024u * 1024u;
    if (kira_vkmem_extpool_init(&ep_a, base_va + 4096u, ext_total) != KIRA_VKMEM_ERR_INVALID_ALIGNMENT ||
        kira_vkmem_extpool_init(&ep_a, base_va, ext_total) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_anomaly_i8(NULL) != 127 ||
        kira_vkmem_extpool_anomaly_i8(&ep_a) != 0) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    uint64_t v1 = 0u, v2 = 0u, v3 = 0u;
    const uint64_t tag_tex = UINT64_C(0x5445583030303031);
    const uint64_t tag_buf = UINT64_C(0x4255463030303031);
    if (kira_vkmem_extpool_alloc(&ep_a, UINT64_C(6) * 1024u * 1024u, tag_tex, &v1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_a, UINT64_C(24) * 1024u * 1024u, tag_buf, &v2) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_a, UINT64_C(64) * 1024u * 1024u, tag_tex, &v3) != KIRA_VKMEM_OK ||
        ((v1 | v2 | v3) & (KIRA_VKMEM_HUGEPAGE_ALIGN - 1u)) != 0u ||
        kira_vkmem_extpool_anomaly_i8(&ep_a) >= 127) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    const uint8_t ep_a_shift = kira_vkmem_ext_page_shift(&ep_a);
    kira_vkmem_ext_node_t dup_node = {
        .start_vaddr = v2,
        .size = UINT64_C(2) * 1024u * 1024u,
        .start_vpn = v2 >> ep_a_shift,
        .end_vpn = (v2 + UINT64_C(2) * 1024u * 1024u - 1u) >> ep_a_shift,
        .magic = KIRA_VKMEM_EXT_MAGIC_LIVE
    };
    if (kira_vkmem_vpn_tree_insert(&ep_a.vpn_root, &dup_node)) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_site_stat_t tex_stat;
    if (!kira_vkmem_ext_site_lookup(&ep_a, tag_tex, &tex_stat) ||
        tex_stat.live_bytes != UINT64_C(70) * 1024u * 1024u ||
        tex_stat.peak_bytes != UINT64_C(70) * 1024u * 1024u ||
        tex_stat.alloc_count != 2u || tex_stat.free_count != 0u) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Study 155: vad_hint MRU cache, GUARD/NOACCESS fail-closed, proof_hash */
    uint64_t v2_vpn = v2 >> ep_a_shift;
    uint64_t proof0 = ep_a.proof_hash;
    kira_vkmem_ext_node_t *hit1 = NULL, *hit2 = NULL, *denied = NULL;
    if (kira_vkmem_extpool_lookup_prot(&ep_a, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_R, &hit1) != KIRA_VKMEM_OK ||
        hit1 == NULL || ep_a.vad_hint != hit1 || ep_a.proof_hash == proof0) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t proof1 = ep_a.proof_hash;
    if (kira_vkmem_extpool_lookup_prot(&ep_a, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_W, &hit2) != KIRA_VKMEM_OK ||
        hit2 != hit1 || ep_a.proof_hash == proof1) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t proof2 = ep_a.proof_hash;
    hit1->prot_mask = (uint8_t)(KIRA_VKMEM_PROT_RW | KIRA_VKMEM_PROT_GUARD);
    bool guard_denied =
        (kira_vkmem_extpool_lookup_prot(&ep_a, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_R, &denied) ==
         KIRA_VKMEM_ERR_INVALID_ARG) && (denied == NULL);
    uint64_t proof3 = ep_a.proof_hash;
    hit1->prot_mask = KIRA_VKMEM_PROT_NOACCESS;
    bool noaccess_denied =
        (kira_vkmem_extpool_lookup_prot(&ep_a, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_R, &denied) ==
         KIRA_VKMEM_ERR_INVALID_ARG) && (denied == NULL);
    uint64_t proof_a_final = ep_a.proof_hash;
    hit1->prot_mask = KIRA_VKMEM_PROT_RW;
    if (!guard_denied || !noaccess_denied || proof3 == proof2 || proof_a_final == proof3) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    if (kira_vkmem_extpool_free(&ep_a, v2) != KIRA_VKMEM_OK ||
        ep_a.vad_hint != NULL ||
        kira_vkmem_extpool_free(&ep_a, v2) != KIRA_VKMEM_ERR_NOT_FOUND ||
        kira_vkmem_extpool_free(&ep_a, v1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_free(&ep_a, v3) != KIRA_VKMEM_OK ||
        ep_a.active_extents != 0u || ep_a.free_extents != 1u ||
        ep_a.active_bytes != 0u || ep_a.free_bytes != ext_total ||
        kira_vkmem_extpool_anomaly_i8(&ep_a) != 0) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    if (!kira_vkmem_ext_site_lookup(&ep_a, tag_tex, &tex_stat) ||
        tex_stat.live_bytes != 0u ||
        tex_stat.peak_bytes != UINT64_C(70) * 1024u * 1024u ||
        tex_stat.alloc_count != 2u || tex_stat.free_count != 2u) {
        kira_vkmem_extpool_destroy(&ep_a);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    uint64_t hash_a = ep_a.proof_chain_hash;
    kira_vkmem_extpool_destroy(&ep_a);

    if (kira_vkmem_extpool_init(&ep_b, base_va, ext_total) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_b, UINT64_C(6) * 1024u * 1024u, tag_tex, &v1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_b, UINT64_C(24) * 1024u * 1024u, tag_buf, &v2) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_b, UINT64_C(64) * 1024u * 1024u, tag_tex, &v3) != KIRA_VKMEM_OK) {
        kira_vkmem_extpool_destroy(&ep_b);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    hit1 = NULL;
    hit2 = NULL;
    denied = NULL;
    v2_vpn = v2 >> kira_vkmem_ext_page_shift(&ep_b);
    if (kira_vkmem_extpool_lookup_prot(&ep_b, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_R, &hit1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_lookup_prot(&ep_b, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_W, &hit2) != KIRA_VKMEM_OK) {
        kira_vkmem_extpool_destroy(&ep_b);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    hit1->prot_mask = (uint8_t)(KIRA_VKMEM_PROT_RW | KIRA_VKMEM_PROT_GUARD);
    (void)kira_vkmem_extpool_lookup_prot(&ep_b, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_R, &denied);
    hit1->prot_mask = KIRA_VKMEM_PROT_NOACCESS;
    (void)kira_vkmem_extpool_lookup_prot(&ep_b, v2_vpn, v2_vpn, KIRA_VKMEM_PROT_R, &denied);
    hit1->prot_mask = KIRA_VKMEM_PROT_RW;
    if (ep_b.proof_hash != proof_a_final ||
        kira_vkmem_extpool_free(&ep_b, v2) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_free(&ep_b, v1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_free(&ep_b, v3) != KIRA_VKMEM_OK ||
        ep_b.proof_chain_hash != hash_a ||
        ep_b.proof_count != 6u) {
        kira_vkmem_extpool_destroy(&ep_b);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_extpool_destroy(&ep_b);

    /* 10. Study 156: runtime page_shift, PROT_SEALED fail-closed free, GUARD coalesce block */
    kira_vkmem_extpool_t ep_s;
    if (kira_vkmem_extpool_init(&ep_s, base_va, ext_total) != KIRA_VKMEM_OK ||
        ep_s.page_shift < 12u || ep_s.page_shift > 21u ||
        !kira_vkmem_ext_prot_compatible_for_coalesce(KIRA_VKMEM_PROT_RW, KIRA_VKMEM_PROT_RW) ||
        kira_vkmem_ext_prot_compatible_for_coalesce(KIRA_VKMEM_PROT_SEALED, KIRA_VKMEM_PROT_RW) ||
        kira_vkmem_ext_prot_compatible_for_coalesce(KIRA_VKMEM_PROT_RW, KIRA_VKMEM_PROT_GUARD) ||
        kira_vkmem_ext_prot_compatible_for_coalesce(KIRA_VKMEM_PROT_NOACCESS, KIRA_VKMEM_PROT_RW)) {
        kira_vkmem_extpool_destroy(&ep_s);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t s1 = 0u, g1 = 0u, g2 = 0u;
    if (kira_vkmem_extpool_alloc(&ep_s, UINT64_C(2) * 1024u * 1024u, tag_tex, &s1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_s, UINT64_C(2) * 1024u * 1024u, tag_buf, &g1) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_s, UINT64_C(2) * 1024u * 1024u, tag_buf, &g2) != KIRA_VKMEM_OK) {
        kira_vkmem_extpool_destroy(&ep_s);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t pre_seal_hash = ep_s.proof_chain_hash;
    size_t pre_seal_count = ep_s.proof_count;
    uint64_t pre_seal_active_ext = ep_s.active_extents;
    uint64_t pre_seal_active_bytes = ep_s.active_bytes;
    uint64_t pre_seal_free_ext = ep_s.free_extents;
    uint64_t pre_seal_free_bytes = ep_s.free_bytes;
    if (kira_vkmem_extpool_seal(&ep_s, s1) != KIRA_VKMEM_OK ||
        ep_s.proof_chain_hash == pre_seal_hash ||
        ep_s.proof_count != pre_seal_count + 1u ||
        ep_s.proof_ring[(ep_s.proof_head + ep_s.proof_cap - 1u) % ep_s.proof_cap].op != 3u ||
        kira_vkmem_extpool_free(&ep_s, s1) != KIRA_VKMEM_ERR_INVALID_ARG ||
        ep_s.active_extents != pre_seal_active_ext ||
        ep_s.active_bytes != pre_seal_active_bytes ||
        ep_s.free_extents != pre_seal_free_ext ||
        ep_s.free_bytes != pre_seal_free_bytes ||
        kira_vkmem_extpool_anomaly_i8(&ep_s) >= 127) {
        kira_vkmem_extpool_destroy(&ep_s);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    /* Free g1, mark it GUARD, then free adjacent g2; GUARD must block coalesce */
    if (kira_vkmem_extpool_free(&ep_s, g1) != KIRA_VKMEM_OK) {
        kira_vkmem_extpool_destroy(&ep_s);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t g1_vpn = g1 >> kira_vkmem_ext_page_shift(&ep_s);
    kira_vkmem_ext_node_t *g1_node =
        kira_vkmem_vpn_tree_find_overlap(ep_s.vpn_root, g1_vpn, g1_vpn, NULL);
    if (g1_node == NULL || g1_node->in_use) {
        kira_vkmem_extpool_destroy(&ep_s);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t free_ext_before_g2 = ep_s.free_extents;
    g1_node->prot_mask |= KIRA_VKMEM_PROT_GUARD;
    if (kira_vkmem_extpool_free(&ep_s, g2) != KIRA_VKMEM_OK ||
        ep_s.free_extents != free_ext_before_g2 ||
        g1_node->size != UINT64_C(2) * 1024u * 1024u ||
        (g1_node->prot_mask & KIRA_VKMEM_PROT_GUARD) == 0u ||
        kira_vkmem_extpool_anomaly_i8(&ep_s) >= 127) {
        kira_vkmem_extpool_destroy(&ep_s);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_extpool_destroy(&ep_s);

    /* 11. Refcounted shared sections, WRITECOPY CoW pressure guard, and mTHP tier alignment */
    kira_vkmem_extpool_t ep_c;
    uint64_t c_total = UINT64_C(8) * 1024u * 1024u;
    if (kira_vkmem_extpool_init(&ep_c, base_va, c_total) != KIRA_VKMEM_OK ||
        kira_vkmem_ext_mthp_tier_align(&ep_c, KIRA_MTHP_64K_SIZE) != KIRA_MTHP_64K_SIZE ||
        kira_vkmem_ext_mthp_tier_align(&ep_c, KIRA_MTHP_512K_SIZE) != KIRA_MTHP_512K_SIZE ||
        kira_vkmem_ext_mthp_tier_align(&ep_c, KIRA_MTHP_2M_SIZE) != KIRA_MTHP_2M_SIZE ||
        kira_vkmem_ext_prot_compatible_for_coalesce(KIRA_VKMEM_PROT_WRITECOPY, KIRA_VKMEM_PROT_RW) ||
        kira_vkmem_ext_prot_compatible_for_coalesce(KIRA_VKMEM_PROT_SECRET, KIRA_VKMEM_PROT_RW)) {
        kira_vkmem_extpool_destroy(&ep_c);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t v64 = 0u, v512 = 0u;
    if (kira_vkmem_extpool_alloc(&ep_c, KIRA_MTHP_64K_SIZE, tag_buf, &v64) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_alloc(&ep_c, KIRA_MTHP_512K_SIZE, tag_tex, &v512) != KIRA_VKMEM_OK ||
        (v64 & (KIRA_MTHP_64K_SIZE - 1u)) != 0u ||
        (v512 & (KIRA_MTHP_512K_SIZE - 1u)) != 0u ||
        kira_vkmem_extpool_free(&ep_c, v512) != KIRA_VKMEM_OK ||
        kira_vkmem_extpool_free(&ep_c, v64) != KIRA_VKMEM_OK ||
        ep_c.active_extents != 0u || ep_c.free_bytes != c_total) {
        kira_vkmem_extpool_destroy(&ep_c);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    kira_vkmem_section_t *sec = NULL;
    uint64_t view_va = 0u, priv_va = 0u;
    uint8_t sec_prot = (uint8_t)(KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_WRITECOPY | KIRA_VKMEM_PROT_SECRET);
    if (kira_vkmem_section_create(KIRA_MTHP_64K_SIZE, sec_prot, tag_tex, &sec) != KIRA_VKMEM_OK ||
        sec == NULL || sec->refcount != 1u ||
        kira_vkmem_section_map_view(&ep_c, sec, (uint8_t)(KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_WRITECOPY), &view_va) != KIRA_VKMEM_OK ||
        sec->refcount != 2u ||
        view_va == 0u) {
        if (sec != NULL) {
            (void)kira_vkmem_section_release_view(&ep_c, sec, view_va, NULL);
            if (sec->magic == KIRA_VKMEM_SECTION_MAGIC_LIVE) {
                (void)kira_vkmem_section_release_view(NULL, sec, 0u, NULL);
            }
        }
        kira_vkmem_extpool_destroy(&ep_c);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    /* High memory pressure (INT8 Q7 >= 112) must fail closed without mutating state */
    uint64_t active_before_cow = ep_c.active_extents;
    if (kira_vkmem_ext_break_cow(&ep_c, sec, view_va, (int8_t)112, &priv_va) != KIRA_VKMEM_ERR_OUT_OF_MEMORY ||
        priv_va != 0u || sec->cow_broken || ep_c.active_extents != active_before_cow) {
        (void)kira_vkmem_section_release_view(&ep_c, sec, view_va, NULL);
        (void)kira_vkmem_section_release_view(NULL, sec, 0u, NULL);
        kira_vkmem_extpool_destroy(&ep_c);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    /* Below threshold (111), CoW break allocates a private RW+SECRET extent */
    if (kira_vkmem_ext_break_cow(&ep_c, sec, view_va, (int8_t)111, &priv_va) != KIRA_VKMEM_OK ||
        priv_va == 0u || priv_va == view_va || !sec->cow_broken) {
        if (priv_va != 0u) {
            (void)kira_vkmem_extpool_free(&ep_c, priv_va);
        }
        (void)kira_vkmem_section_release_view(&ep_c, sec, view_va, NULL);
        (void)kira_vkmem_section_release_view(NULL, sec, 0u, NULL);
        kira_vkmem_extpool_destroy(&ep_c);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    const uint8_t c_pshift = kira_vkmem_ext_page_shift(&ep_c);
    kira_vkmem_ext_node_t *priv_node =
        kira_vkmem_vpn_tree_find_overlap(ep_c.vpn_root, priv_va >> c_pshift, priv_va >> c_pshift, NULL);
    bool priv_ok = (priv_node != NULL) &&
                   ((priv_node->prot_mask & KIRA_VKMEM_PROT_WRITECOPY) == 0u) &&
                   ((priv_node->prot_mask & KIRA_VKMEM_PROT_SECRET) != 0u) &&
                   ((priv_node->prot_mask & KIRA_VKMEM_PROT_RW) == KIRA_VKMEM_PROT_RW);
    bool freed_view = true, freed_owner = false;
    if (!priv_ok ||
        kira_vkmem_extpool_free(&ep_c, priv_va) != KIRA_VKMEM_OK ||
        kira_vkmem_section_release_view(&ep_c, sec, view_va, &freed_view) != KIRA_VKMEM_OK ||
        freed_view || sec->refcount != 1u ||
        kira_vkmem_section_release_view(NULL, sec, 0u, &freed_owner) != KIRA_VKMEM_OK ||
        !freed_owner ||
        kira_vkmem_extpool_anomaly_i8(&ep_c) != 0) {
        kira_vkmem_extpool_destroy(&ep_c);
        kira_vkmem_pool_destroy(&pool);
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    kira_vkmem_extpool_destroy(&ep_c);

    /* 12. Parameterized 4 KiB / 16 KiB / 2 MiB page-shift validation & GUARD/SEALED CoW rejection */
    {
        if (!kira_vkmem_page_shift_valid(KIRA_VKMEM_VPN_SHIFT_4K) ||
            !kira_vkmem_page_shift_valid(KIRA_VKMEM_VPN_SHIFT_16K) ||
            !kira_vkmem_page_shift_valid(KIRA_VKMEM_VPN_SHIFT_2M) ||
            kira_vkmem_page_shift_valid(0u) ||
            kira_vkmem_page_shift_valid(11u) ||
            kira_vkmem_page_shift_valid(22u)) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        const uint8_t shifts[3] = {
            KIRA_VKMEM_VPN_SHIFT_4K,
            KIRA_VKMEM_VPN_SHIFT_16K,
            KIRA_VKMEM_VPN_SHIFT_2M
        };
        kira_vkmem_extpool_t ep_p;
        if (kira_vkmem_extpool_init_with_shift(&ep_p, base_va, c_total, 11u) !=
                KIRA_VKMEM_ERR_INVALID_ARG ||
            kira_vkmem_extpool_init_with_shift(&ep_p, base_va, c_total, 22u) !=
                KIRA_VKMEM_ERR_INVALID_ARG ||
            kira_vkmem_extpool_init_with_shift(
                &ep_p, base_va + 4096u, c_total, KIRA_VKMEM_VPN_SHIFT_16K) !=
                KIRA_VKMEM_ERR_INVALID_ALIGNMENT ||
            kira_vkmem_extpool_init_with_shift(
                &ep_p, base_va + 16384u, c_total, KIRA_VKMEM_VPN_SHIFT_2M) !=
                KIRA_VKMEM_ERR_INVALID_ALIGNMENT) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        for (size_t i = 0u; i < 3u; ++i) {
            uint8_t sh = shifts[i];
            if (kira_vkmem_extpool_init_with_shift(&ep_p, base_va, c_total, sh) != KIRA_VKMEM_OK ||
                ep_p.page_shift != sh) {
                kira_vkmem_extpool_destroy(&ep_p);
                kira_vkmem_pool_destroy(&pool);
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            uint64_t p_va = 0u;
            uint64_t p_sz = UINT64_C(1) << sh;
            if (kira_vkmem_extpool_alloc(&ep_p, p_sz, tag_buf, &p_va) != KIRA_VKMEM_OK ||
                !kira_vkmem_ext_vaddr_aligned(&ep_p, p_va) ||
                kira_vkmem_extpool_seal(&ep_p, p_va) != KIRA_VKMEM_OK ||
                kira_vkmem_extpool_free(&ep_p, p_va) != KIRA_VKMEM_ERR_INVALID_ARG ||
                kira_vkmem_extpool_anomaly_i8(&ep_p) >= 127) {
                kira_vkmem_extpool_destroy(&ep_p);
                kira_vkmem_pool_destroy(&pool);
                return KIRA_VKMEM_ERR_CORRUPTED;
            }
            kira_vkmem_extpool_destroy(&ep_p);
        }

        /* Verify WRITECOPY CoW fails closed on GUARD and PROT_SEALED views */
        if (kira_vkmem_extpool_init_with_shift(
                &ep_p, base_va, c_total, KIRA_VKMEM_VPN_SHIFT_16K) != KIRA_VKMEM_OK) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        kira_vkmem_section_t *gsec = NULL;
        uint64_t gview = 0u, gpriv = 0u;
        uint8_t gprot = (uint8_t)(KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_WRITECOPY);
        if (kira_vkmem_section_create(KIRA_MTHP_64K_SIZE, gprot, tag_buf, &gsec) != KIRA_VKMEM_OK ||
            kira_vkmem_section_map_view(&ep_p, gsec, gprot, &gview) != KIRA_VKMEM_OK) {
            if (gsec != NULL) {
                (void)kira_vkmem_section_release_view(&ep_p, gsec, gview, NULL);
                if (gsec->magic == KIRA_VKMEM_SECTION_MAGIC_LIVE) {
                    (void)kira_vkmem_section_release_view(NULL, gsec, 0u, NULL);
                }
            }
            kira_vkmem_extpool_destroy(&ep_p);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        uint64_t gvpn = gview >> kira_vkmem_ext_page_shift(&ep_p);
        kira_vkmem_ext_node_t *gnode =
            kira_vkmem_vpn_tree_find_overlap(ep_p.vpn_root, gvpn, gvpn, NULL);
        if (gnode == NULL) {
            (void)kira_vkmem_section_release_view(&ep_p, gsec, gview, NULL);
            (void)kira_vkmem_section_release_view(NULL, gsec, 0u, NULL);
            kira_vkmem_extpool_destroy(&ep_p);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        gnode->prot_mask |= KIRA_VKMEM_PROT_GUARD;
        bool cow_guard_blocked =
            (kira_vkmem_ext_break_cow(&ep_p, gsec, gview, 0, &gpriv) == KIRA_VKMEM_ERR_INVALID_ARG) &&
            (gpriv == 0u) && !gsec->cow_broken;
        gnode->prot_mask = (uint8_t)(gprot | KIRA_VKMEM_PROT_SEALED);
        bool cow_seal_blocked =
            (kira_vkmem_ext_break_cow(&ep_p, gsec, gview, 0, &gpriv) == KIRA_VKMEM_ERR_INVALID_ARG) &&
            (gpriv == 0u) && !gsec->cow_broken;
        gnode->prot_mask = gprot;
        bool cow_cleanup_ok =
            (kira_vkmem_section_release_view(&ep_p, gsec, gview, NULL) == KIRA_VKMEM_OK) &&
            (kira_vkmem_section_release_view(NULL, gsec, 0u, NULL) == KIRA_VKMEM_OK);
        kira_vkmem_extpool_destroy(&ep_p);
        if (!cow_guard_blocked || !cow_seal_blocked || !cow_cleanup_ok) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    /* 13. Interior-address fault dispatch, mixed node_page_shift (4K/16K/64K/2M),
     *     W^X / GUARD / NOACCESS / SEALED fail-closed checks, and pressure_q7 CoW break */
    {
        if (!kira_vkmem_node_page_shift_allowed(KIRA_VKMEM_VPN_SHIFT_4K) ||
            !kira_vkmem_node_page_shift_allowed(KIRA_VKMEM_VPN_SHIFT_16K) ||
            !kira_vkmem_node_page_shift_allowed(KIRA_VKMEM_VPN_SHIFT_64K) ||
            !kira_vkmem_node_page_shift_allowed(KIRA_VKMEM_VPN_SHIFT_2M) ||
            kira_vkmem_node_page_shift_allowed(11u) ||
            kira_vkmem_node_page_shift_allowed(13u) ||
            kira_vkmem_node_page_shift_allowed(22u)) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        kira_vkmem_extpool_t ep_f;
        uint64_t f_total = UINT64_C(16) * 1024u * 1024u;
        if (kira_vkmem_extpool_init_with_shift(
                &ep_f, base_va, f_total, KIRA_VKMEM_VPN_SHIFT_4K) != KIRA_VKMEM_OK) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        kira_vkmem_section_t *fsec = NULL;
        uint64_t fview = 0u, fpriv = 0u;
        uint8_t fprot = (uint8_t)(KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_WRITECOPY |
                                  KIRA_VKMEM_PROT_SECRET);
        if (kira_vkmem_section_create(UINT64_C(2) * 1024u * 1024u, fprot, tag_tex, &fsec) !=
                KIRA_VKMEM_OK ||
            kira_vkmem_section_map_view(&ep_f, fsec, fprot, &fview) != KIRA_VKMEM_OK) {
            if (fsec != NULL) {
                (void)kira_vkmem_section_release_view(&ep_f, fsec, fview, NULL);
                if (fsec->magic == KIRA_VKMEM_SECTION_MAGIC_LIVE) {
                    (void)kira_vkmem_section_release_view(NULL, fsec, 0u, NULL);
                }
            }
            kira_vkmem_extpool_destroy(&ep_f);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        uint64_t fvpn = fview >> KIRA_VKMEM_VPN_SHIFT_4K;
        kira_vkmem_ext_node_t *fnode =
            kira_vkmem_vpn_tree_find_overlap(ep_f.vpn_root, fvpn, fvpn, NULL);
        if (fnode == NULL) {
            (void)kira_vkmem_section_release_view(&ep_f, fsec, fview, NULL);
            (void)kira_vkmem_section_release_view(NULL, fsec, 0u, NULL);
            kira_vkmem_extpool_destroy(&ep_f);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        fnode->node_page_shift = KIRA_VKMEM_VPN_SHIFT_64K;
        fnode->fault_flags = KIRA_VKMEM_FAULT_DEMAND_ZERO;
        uint64_t interior_va = fview + KIRA_MTHP_64K_SIZE + UINT64_C(0x123);
        kira_vkmem_fault_result_t fr;

        bool read_dz_ok =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_R, 0, &fr) == KIRA_VKMEM_OK) &&
            (fr.action == KIRA_VKMEM_FAULT_ACTION_DEMAND_ZERO) &&
            (fr.effective_page_shift == KIRA_VKMEM_VPN_SHIFT_64K) &&
            (fr.fault_page_vaddr == (fview + KIRA_MTHP_64K_SIZE)) &&
            ((fnode->fault_flags & KIRA_VKMEM_FAULT_DEMAND_ZERO) == 0u);

        bool wx_access_denied =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va,
                 (uint8_t)(KIRA_VKMEM_PROT_W | KIRA_VKMEM_PROT_X), 0, &fr) ==
             KIRA_VKMEM_ERR_INVALID_ARG);

        fnode->prot_mask = (uint8_t)(fprot | KIRA_VKMEM_PROT_GUARD);
        bool guard_fault_denied =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_R, 0, &fr) ==
             KIRA_VKMEM_ERR_INVALID_ARG);

        fnode->prot_mask = KIRA_VKMEM_PROT_NOACCESS;
        bool noaccess_fault_denied =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_R, 0, &fr) ==
             KIRA_VKMEM_ERR_INVALID_ARG);

        fnode->prot_mask = (uint8_t)(fprot | KIRA_VKMEM_PROT_SEALED);
        bool sealed_write_denied =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_W, 0, &fr) ==
             KIRA_VKMEM_ERR_INVALID_ARG);

        fnode->prot_mask = (uint8_t)(KIRA_VKMEM_PROT_R | KIRA_VKMEM_PROT_W | KIRA_VKMEM_PROT_X);
        bool wx_node_denied =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_R, 0, &fr) ==
             KIRA_VKMEM_ERR_INVALID_ARG);

        fnode->prot_mask = fprot;
        bool x_denied =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_X, 0, &fr) ==
             KIRA_VKMEM_ERR_INVALID_ARG);

        uint64_t active_pre = ep_f.active_extents;
        bool cow_pressure_blocked =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_W, (int8_t)112, &fr) ==
             KIRA_VKMEM_ERR_OUT_OF_MEMORY) &&
            !fsec->cow_broken && (ep_f.active_extents == active_pre);

        bool cow_interior_ok =
            (kira_vkmem_ext_handle_fault(
                 &ep_f, fsec, interior_va, KIRA_VKMEM_PROT_W, (int8_t)111, &fr) ==
             KIRA_VKMEM_OK) &&
            (fr.action == KIRA_VKMEM_FAULT_ACTION_COW_BREAK) &&
            (fr.private_vaddr != 0u) && (fr.private_vaddr != fview) &&
            ((fr.effective_prot & KIRA_VKMEM_PROT_WRITECOPY) == 0u) &&
            ((fr.effective_prot & KIRA_VKMEM_PROT_X) == 0u) &&
            ((fr.effective_prot & KIRA_VKMEM_PROT_SECRET) != 0u) &&
            ((fr.effective_prot & KIRA_VKMEM_PROT_RW) == KIRA_VKMEM_PROT_RW) &&
            ((fr.fault_flags & KIRA_VKMEM_FAULT_WRITE_WATCH_DIRTY) != 0u) &&
            fsec->cow_broken;
        fpriv = fr.private_vaddr;

        if (fpriv != 0u) {
            (void)kira_vkmem_extpool_free(&ep_f, fpriv);
        }
        bool f_cleanup =
            (kira_vkmem_section_release_view(&ep_f, fsec, fview, NULL) == KIRA_VKMEM_OK) &&
            (kira_vkmem_section_release_view(NULL, fsec, 0u, NULL) == KIRA_VKMEM_OK) &&
            (kira_vkmem_extpool_anomaly_i8(&ep_f) == 0);
        kira_vkmem_extpool_destroy(&ep_f);
        if (!read_dz_ok || !wx_access_denied || !guard_fault_denied ||
            !noaccess_fault_denied || !sealed_write_denied || !wx_node_denied ||
            !x_denied || !cow_pressure_blocked || !cow_interior_ok || !f_cleanup) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    /* 14. 2 MiB MADV_HUGEPAGE staging helper (no 4 MiB cap) and 0-float INT8 RSS guard */
    {
        kira_huge_buf_t sbuf = {0};
        if (kira_vkmem_staging_huge_alloc(0u, true, &sbuf) ||
            kira_vkmem_staging_huge_alloc(KIRA_HUGEPAGE_SIZE, true, NULL) ||
            sbuf.ptr != NULL) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        const size_t six_mib = (size_t)6u * 1024u * 1024u;
        if (!kira_vkmem_staging_huge_alloc(six_mib, true, &sbuf) ||
            !kira_huge_truss_buf_valid(&sbuf, six_mib)) {
            kira_huge_free(&sbuf);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        kira_huge_free(&sbuf);
        if (sbuf.ptr != NULL) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }

        const size_t budget = (size_t)64u * 1024u * 1024u;
        int8_t low_score = kira_vkmem_slab_rss_guard_i8(&pool, (size_t)4u * 1024u * 1024u, budget);
        int8_t high_score = kira_vkmem_slab_rss_guard_i8(&pool, (size_t)60u * 1024u * 1024u, budget);
        if (kira_vkmem_slab_rss_guard_i8(NULL, 0u, budget) != 127 ||
            kira_vkmem_slab_rss_guard_i8(&pool, 1024u, 0u) != 127 ||
            kira_vkmem_slab_rss_guard_i8(&pool, budget + 1u, budget) != 127 ||
            low_score < 0 || low_score > 126 ||
            high_score < 0 || high_score > 126 ||
            high_score < low_score) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    /* 15. Study 162 Lane 5: color_node, 4-gen MGLRU aging/reclaim, INT8 batch guard, proof replay */
    {
        const uint8_t cn = kira_vkmem_pack_color_node(5u, 2u);
        if ((cn & KIRA_VKMEM_COLOR_MASK) != 5u || (cn >> KIRA_VKMEM_NODE_SHIFT) != 2u) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }

        const int8_t feat_ok[4] = { 10, 5, 2, 1 };
        const int8_t wgt_ok[4]  = { 3, 4, 5, 6 };
        const int8_t feat_neg[2] = { -10, 2 };
        const int8_t wgt_neg[2]  = { 5, 3 };
        const int8_t feat_hi[2]  = { 64, 64 };
        const int8_t wgt_hi[2]   = { 2, 2 };
        const int8_t feat_p[2]   = { 127, 1 };
        if (kira_vkmem_guard_score_batch_i8(NULL, wgt_ok, 4u) != 127 ||
            kira_vkmem_guard_score_batch_i8(feat_ok, NULL, 4u) != 127 ||
            kira_vkmem_guard_score_batch_i8(feat_ok, wgt_ok, 0u) != 127 ||
            kira_vkmem_guard_score_batch_i8(feat_p, wgt_neg, 2u) != 127 ||
            kira_vkmem_guard_score_batch_i8(feat_ok, wgt_ok, 4u) != 66 ||
            kira_vkmem_guard_score_batch_i8(feat_neg, wgt_neg, 2u) != 0 ||
            kira_vkmem_guard_score_batch_i8(feat_hi, wgt_hi, 2u) != 126) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }

        kira_vkmem_extpool_t ep_m;
        const uint64_t m_base = UINT64_C(0x40000000);
        const uint64_t m_size = UINT64_C(32) * 1024u * 1024u;
        uint64_t m_va1 = 0u, m_va2 = 0u, verified = 0u;
        uint64_t rec_ext = 0u, rec_bytes = 0u;
        if (kira_vkmem_extpool_init(&ep_m, m_base, m_size) != KIRA_VKMEM_OK ||
            kira_vkmem_extpool_verify_proof_chain(&ep_m, &verified) != 0 ||
            kira_vkmem_extpool_verify_proof_chain(NULL, NULL) != -1 ||
            kira_vkmem_extpool_reclaim_cold(NULL, 1u, NULL, NULL) != -1 ||
            kira_vkmem_extpool_reclaim_cold(&ep_m, (uint8_t)(KIRA_VKMEM_MGLRU_MAX_GEN + 1u),
                                            NULL, NULL) != -1) {
            kira_vkmem_extpool_destroy(&ep_m);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        ep_m.default_color_node = cn;
        if (kira_vkmem_extpool_alloc(&ep_m, UINT64_C(4) * 1024u * 1024u, UINT64_C(0x162A), &m_va1) != KIRA_VKMEM_OK ||
            kira_vkmem_extpool_alloc(&ep_m, UINT64_C(4) * 1024u * 1024u, UINT64_C(0x162B), &m_va2) != KIRA_VKMEM_OK ||
            kira_vkmem_extpool_seal(&ep_m, m_va1) != KIRA_VKMEM_OK ||
            kira_vkmem_extpool_free(&ep_m, m_va2) != KIRA_VKMEM_OK) {
            kira_vkmem_extpool_destroy(&ep_m);
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        kira_vkmem_ext_node_t *active_node =
            kira_vkmem_vpn_tree_find_overlap(ep_m.vpn_root, m_va1 >> ep_m.page_shift,
                                             m_va1 >> ep_m.page_shift, NULL);
        if (active_node != NULL) {
            active_node->color_node = ep_m.default_color_node;
            kira_vkmem_ext_node_touch(&ep_m, active_node);
        }
        kira_vkmem_extpool_age_step(&ep_m);
        kira_vkmem_extpool_age_step(&ep_m);
        kira_vkmem_extpool_age_step(&ep_m);
        int rc = kira_vkmem_extpool_reclaim_cold(&ep_m, KIRA_VKMEM_MGLRU_MAX_GEN,
                                                 &rec_ext, &rec_bytes);
        bool m_ok = (rc == 1) && (rec_ext == 1u) && (rec_bytes > 0u) &&
                    (active_node != NULL && active_node->gen_age == 0u &&
                     active_node->last_access_seq == 1u && active_node->color_node == cn) &&
                    (kira_vkmem_extpool_reclaim_cold(&ep_m, KIRA_VKMEM_MGLRU_MAX_GEN,
                                                     &rec_ext, &rec_bytes) == 0) &&
                    (kira_vkmem_extpool_verify_proof_chain(&ep_m, &verified) == 0) &&
                    (verified == ep_m.proof_count && verified > 0u);
        if (m_ok && ep_m.proof_ring != NULL && ep_m.proof_count >= 2u) {
            uint64_t saved_hash = ep_m.proof_ring[0].chain_hash;
            ep_m.proof_ring[0].chain_hash ^= UINT64_C(1);
            m_ok = (kira_vkmem_extpool_verify_proof_chain(&ep_m, NULL) == -1);
            ep_m.proof_ring[0].chain_hash = saved_hash;
            uint64_t saved_seq = ep_m.proof_ring[1].seq;
            ep_m.proof_ring[1].seq = ep_m.proof_ring[0].seq;
            m_ok = m_ok && (kira_vkmem_extpool_verify_proof_chain(&ep_m, NULL) == -1);
            ep_m.proof_ring[1].seq = saved_seq;
        }
        kira_vkmem_extpool_destroy(&ep_m);
        if (!m_ok) {
            kira_vkmem_pool_destroy(&pool);
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
    }

    st = kira_vkmem_validate(&pool);
    kira_vkmem_pool_destroy(&pool);
    if (st == KIRA_VKMEM_OK &&
        (kira_vkmem_find_alloc(&pool, half_alloc.alloc_id, &found) != KIRA_VKMEM_ERR_INVALID_ARG ||
         kira_vkmem_free(&pool, half_alloc.alloc_id) != KIRA_VKMEM_ERR_INVALID_ARG ||
         kira_vkmem_alloc(&pool, 4096u, 256u, KIRA_VKMEM_TYPE_BUFFER, &bad_alloc) !=
             KIRA_VKMEM_ERR_INVALID_ARG)) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    return st;
}
