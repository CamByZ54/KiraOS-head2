/*
 * KiraOS v3.1.0 - Vulkan GPU Device-Memory Sub-Allocator Implementation
 *
 * Implements VMA-style best-fit sub-allocation over a contiguous GPU memory
 * block with strict power-of-two alignment, Vulkan `bufferImageGranularity`
 * page-boundary isolation between BUFFER and IMAGE allocations, immediate
 * bidirectional free-block coalescing, 2 MiB MADV_HUGEPAGE backing arenas
 * for pool metadata/staging, and pure integer Q16.16 fixed-point telemetry.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_vk_mem.h"
#include "kira_hugepage.h"

#include <stdlib.h>
#include <string.h>

#define KIRA_VKMEM_Q16_ONE UINT64_C(65536)

typedef struct kira_vkmem_arena {
    kira_huge_buf_t buf;
    size_t capacity;
    size_t used;
    struct kira_vkmem_block *free_list;
} kira_vkmem_arena_t;

struct kira_vkmem_block {
    uint64_t offset;
    uint64_t size;
    uint64_t alloc_id;
    uint64_t alignment;
    uint64_t granularity_padding;
    kira_vkmem_suballoc_type_t type;
    bool in_use;
    bool from_arena;
    kira_vkmem_arena_t *arena;
    struct kira_vkmem_block *prev;
    struct kira_vkmem_block *next;
};

static bool kira_vkmem_is_power_of_two(uint64_t value) {
    return (value != 0u) && ((value & (value - 1u)) == 0u);
}

static bool kira_vkmem_valid_type(kira_vkmem_suballoc_type_t type) {
    return (type == KIRA_VKMEM_TYPE_BUFFER) || (type == KIRA_VKMEM_TYPE_IMAGE);
}

static bool kira_vkmem_types_conflict(
    kira_vkmem_suballoc_type_t a,
    kira_vkmem_suballoc_type_t b) {
    return a != b;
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
 * Contract: kira_vkmem_ratio_q16
 *   requires:   none (handles den == 0 and num >= den safely).
 *   ensures:    returns Q16.16 fixed-point ratio in [0, KIRA_VKMEM_Q16_ONE]
 *               using pure integer arithmetic with zero uint64_t overflow.
 *   terminates: bounded by <= 48 right-shift iterations.
 *   effects:    none (pure).
 */
static uint64_t kira_vkmem_ratio_q16(uint64_t num, uint64_t den) {
    if (den == 0u || num == 0u) {
        return 0u;
    }
    if (num >= den) {
        return KIRA_VKMEM_Q16_ONE;
    }
    uint64_t n = num;
    uint64_t d = den;
    while (d > (UINT64_MAX >> 16u)) {
        n >>= 1u;
        d >>= 1u;
    }
    if (d == 0u) {
        return 0u;
    }
    return (n << 16u) / d;
}

static kira_vkmem_arena_t *kira_vkmem_arena_create(void) {
    kira_vkmem_arena_t *arena = (kira_vkmem_arena_t *)calloc(1u, sizeof(*arena));
    if (arena == NULL) {
        return NULL;
    }
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &arena->buf)) {
        free(arena);
        return NULL;
    }
    size_t backing_bytes =
        (arena->buf.mapped_len > 0u) ? arena->buf.mapped_len : KIRA_HUGEPAGE_SIZE;
    arena->capacity = backing_bytes / sizeof(kira_vkmem_block_t);
    arena->used = 0u;
    arena->free_list = NULL;
    return arena;
}

static void kira_vkmem_arena_destroy(kira_vkmem_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->buf);
    free(arena);
}

static kira_vkmem_block_t *kira_vkmem_block_alloc(kira_vkmem_arena_t *arena) {
    if (arena != NULL) {
        if (arena->free_list != NULL) {
            kira_vkmem_block_t *node = arena->free_list;
            arena->free_list = node->next;
            memset(node, 0, sizeof(*node));
            node->from_arena = true;
            node->arena = arena;
            return node;
        }
        if (arena->used < arena->capacity && arena->buf.ptr != NULL) {
            kira_vkmem_block_t *base = (kira_vkmem_block_t *)arena->buf.ptr;
            kira_vkmem_block_t *node = &base[arena->used++];
            memset(node, 0, sizeof(*node));
            node->from_arena = true;
            node->arena = arena;
            return node;
        }
    }

    kira_vkmem_block_t *heap_node =
        (kira_vkmem_block_t *)calloc(1u, sizeof(*heap_node));
    if (heap_node != NULL) {
        heap_node->from_arena = false;
        heap_node->arena = arena;
    }
    return heap_node;
}

static void kira_vkmem_block_free(kira_vkmem_block_t *node) {
    if (node == NULL) {
        return;
    }
    if (node->from_arena && node->arena != NULL) {
        kira_vkmem_arena_t *arena = node->arena;
        node->next = arena->free_list;
        arena->free_list = node;
        return;
    }
    free(node);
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
    if (block->size > UINT64_MAX - block->offset) {
        return false;
    }

    uint64_t base_aligned = 0u;
    if (!kira_vkmem_align_up(block->offset, alignment, &base_aligned)) {
        return false;
    }

    uint64_t offset = base_aligned;
    uint64_t gran = pool->buffer_image_granularity;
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

static void kira_vkmem_free_block_list(kira_vkmem_pool_t *pool) {
    kira_vkmem_arena_t *arena =
        (pool->head != NULL) ? pool->head->arena : NULL;
    kira_vkmem_block_t *curr = pool->head;
    while (curr != NULL) {
        kira_vkmem_block_t *next = curr->next;
        if (!curr->from_arena) {
            free(curr);
        }
        curr = next;
    }
    pool->head = NULL;
    pool->tail = NULL;
    kira_vkmem_arena_destroy(arena);
}

/*
 * Contract: kira_vkmem_pool_init
 *   requires:   pool != NULL, config != NULL, config->total_size > 0,
 *               config->buffer_image_granularity == 0 or power-of-two.
 *   ensures:    pool is initialized with a single contiguous free block
 *               [0, total_size) and optional 2 MiB MADV_HUGEPAGE backing arena.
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

    kira_vkmem_arena_t *arena = NULL;
    if (config->total_size >= (uint64_t)KIRA_HUGEPAGE_SIZE ||
        (config->heap_flags & KIRA_VKMEM_HEAP_HOST_VISIBLE) != 0u) {
        arena = kira_vkmem_arena_create();
        /* Non-fatal if hugepage arena creation fails; falls back to calloc. */
    }

    kira_vkmem_block_t *initial = kira_vkmem_block_alloc(arena);
    if (initial == NULL) {
        kira_vkmem_arena_destroy(arena);
        return KIRA_VKMEM_ERR_HOST_OOM;
    }

    memset(pool, 0, sizeof(*pool));
    initial->offset = 0u;
    initial->size = config->total_size;
    initial->alloc_id = KIRA_VKMEM_INVALID_ID;
    initial->in_use = false;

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
    pool->initialized = true;

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_pool_reset
 *   requires:   pool != NULL, pool->initialized == true.
 *   ensures:    on KIRA_VKMEM_OK, all prior blocks are released and pool holds
 *               a single free block [0, pool->total_size); on HOST_OOM, pool is
 *               unmodified.
 *   terminates: bounded by current block count.
 *   effects:    resets pool block list and counters.
 */
kira_vkmem_status_t kira_vkmem_pool_reset(kira_vkmem_pool_t *pool) {
    if (pool == NULL || !pool->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    kira_vkmem_arena_t *arena =
        (pool->head != NULL) ? pool->head->arena : NULL;
    kira_vkmem_block_t *initial = kira_vkmem_block_alloc(arena);
    if (initial == NULL) {
        return KIRA_VKMEM_ERR_HOST_OOM;
    }

    kira_vkmem_block_t *curr = pool->head;
    while (curr != NULL) {
        kira_vkmem_block_t *next = curr->next;
        kira_vkmem_block_free(curr);
        curr = next;
    }

    initial->offset = 0u;
    initial->size = pool->total_size;
    initial->alloc_id = KIRA_VKMEM_INVALID_ID;
    initial->in_use = false;
    initial->prev = NULL;
    initial->next = NULL;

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

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_pool_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    all block metadata and hugepage backing arenas are freed and
 *               *pool is zeroed.
 *   terminates: bounded by current block count.
 *   effects:    frees host memory/mappings and zeroes *pool.
 */
void kira_vkmem_pool_destroy(kira_vkmem_pool_t *pool) {
    if (pool == NULL) {
        return;
    }
    kira_vkmem_free_block_list(pool);
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_vkmem_alloc
 *   requires:   pool != NULL, pool->initialized, out_alloc != NULL, size > 0,
 *               alignment is a power-of-two, valid suballoc_type.
 *   ensures:    overflow-safe aligned sub-allocation within pool capacity
 *               with bufferImageGranularity isolation; on error, pool is
 *               unmodified (strong exception safety).
 *   terminates: bounded by block count in pool->head.
 *   effects:    updates pool block list, counters, and *out_alloc on success.
 */
kira_vkmem_status_t kira_vkmem_alloc(
    kira_vkmem_pool_t *pool,
    uint64_t size,
    uint64_t alignment,
    kira_vkmem_suballoc_type_t suballoc_type,
    kira_vkmem_alloc_t *out_alloc) {
    if (pool == NULL || !pool->initialized || out_alloc == NULL || size == 0u) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (!kira_vkmem_valid_type(suballoc_type)) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (!kira_vkmem_is_power_of_two(alignment)) {
        return KIRA_VKMEM_ERR_INVALID_ALIGNMENT;
    }
    if (size > pool->free_bytes || size > pool->total_size ||
        pool->used_bytes > UINT64_MAX - size) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }

    /* Best-fit scan: smallest fitting free block, tie-break on least padding, then lowest offset */
    kira_vkmem_block_t *best_block = NULL;
    uint64_t best_offset = 0u;
    uint64_t best_gran_pad = 0u;
    uint64_t best_total_pad = UINT64_MAX;

    for (kira_vkmem_block_t *curr = pool->head; curr != NULL; curr = curr->next) {
        if (curr->in_use || curr->size < size) {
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

    if (best_block == NULL) {
        return KIRA_VKMEM_ERR_OUT_OF_MEMORY;
    }

    if (best_offset < best_block->offset ||
        best_block->size > UINT64_MAX - best_block->offset ||
        size > UINT64_MAX - best_offset) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t leading_size = best_offset - best_block->offset;
    uint64_t block_end = best_block->offset + best_block->size;
    uint64_t trailing_offset = best_offset + size;
    if (trailing_offset > block_end) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }
    uint64_t trailing_size = block_end - trailing_offset;

    /* Pre-allocate split nodes before mutating the list (strong exception safety) */
    kira_vkmem_arena_t *arena = best_block->arena;
    kira_vkmem_block_t *lead_node = NULL;
    kira_vkmem_block_t *trail_node = NULL;

    if (leading_size > 0u) {
        lead_node = kira_vkmem_block_alloc(arena);
        if (lead_node == NULL) {
            return KIRA_VKMEM_ERR_HOST_OOM;
        }
    }
    if (trailing_size > 0u) {
        trail_node = kira_vkmem_block_alloc(arena);
        if (trail_node == NULL) {
            kira_vkmem_block_free(lead_node);
            return KIRA_VKMEM_ERR_HOST_OOM;
        }
    }

    /* Splice leading free fragment if padding was needed */
    if (lead_node != NULL) {
        lead_node->offset = best_block->offset;
        lead_node->size = leading_size;
        lead_node->alloc_id = KIRA_VKMEM_INVALID_ID;
        lead_node->in_use = false;
        lead_node->prev = best_block->prev;
        lead_node->next = best_block;
        if (best_block->prev != NULL) {
            best_block->prev->next = lead_node;
        } else {
            pool->head = lead_node;
        }
        best_block->prev = lead_node;
        pool->free_block_count += 1u;
    }

    /* Splice trailing free fragment if space remains after allocation */
    if (trail_node != NULL) {
        trail_node->offset = trailing_offset;
        trail_node->size = trailing_size;
        trail_node->alloc_id = KIRA_VKMEM_INVALID_ID;
        trail_node->in_use = false;
        trail_node->prev = best_block;
        trail_node->next = best_block->next;
        if (best_block->next != NULL) {
            best_block->next->prev = trail_node;
        } else {
            pool->tail = trail_node;
        }
        best_block->next = trail_node;
        pool->free_block_count += 1u;
    }

    /* Convert best_block into the active allocation */
    uint64_t alloc_id = pool->next_alloc_id++;
    if (pool->next_alloc_id == KIRA_VKMEM_INVALID_ID) {
        pool->next_alloc_id = 1u;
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
    pool->total_alloc_ops += 1u;
    if (best_gran_pad > 0u) {
        pool->granularity_pad_events += 1u;
        if (pool->granularity_pad_bytes <= UINT64_MAX - best_gran_pad) {
            pool->granularity_pad_bytes += best_gran_pad;
        } else {
            pool->granularity_pad_bytes = UINT64_MAX;
        }
    }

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
 *   ensures:    matching active block is freed and immediately coalesced with
 *               adjacent left/right free blocks without uint64_t overflow.
 *   terminates: bounded by block count in pool->head.
 *   effects:    updates pool block list and counters.
 */
kira_vkmem_status_t kira_vkmem_free(
    kira_vkmem_pool_t *pool,
    uint64_t alloc_id) {
    if (pool == NULL || !pool->initialized || alloc_id == KIRA_VKMEM_INVALID_ID) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    kira_vkmem_block_t *target = NULL;
    for (kira_vkmem_block_t *curr = pool->head; curr != NULL; curr = curr->next) {
        if (curr->in_use && curr->alloc_id == alloc_id) {
            target = curr;
            break;
        }
    }

    if (target == NULL) {
        return KIRA_VKMEM_ERR_NOT_FOUND;
    }

    if (target->size > pool->used_bytes ||
        target->size > UINT64_MAX - pool->free_bytes ||
        pool->alloc_count == 0u) {
        return KIRA_VKMEM_ERR_CORRUPTED;
    }

    /* Mark block free and update counters */
    pool->used_bytes -= target->size;
    pool->free_bytes += target->size;
    pool->alloc_count -= 1u;
    pool->free_block_count += 1u;
    pool->total_free_ops += 1u;

    target->in_use = false;
    target->alloc_id = KIRA_VKMEM_INVALID_ID;
    target->alignment = 0u;
    target->granularity_padding = 0u;

    /* Immediate left-neighbor coalescing */
    if (target->prev != NULL && !target->prev->in_use) {
        kira_vkmem_block_t *left = target->prev;
        if (left->size > UINT64_MAX - target->size) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        left->size += target->size;
        left->next = target->next;
        if (target->next != NULL) {
            target->next->prev = left;
        } else {
            pool->tail = left;
        }
        kira_vkmem_block_free(target);
        target = left;
        pool->free_block_count -= 1u;
        pool->total_coalesce_ops += 1u;
    }

    /* Immediate right-neighbor coalescing */
    if (target->next != NULL && !target->next->in_use) {
        kira_vkmem_block_t *right = target->next;
        if (target->size > UINT64_MAX - right->size) {
            return KIRA_VKMEM_ERR_CORRUPTED;
        }
        target->size += right->size;
        target->next = right->next;
        if (right->next != NULL) {
            right->next->prev = target;
        } else {
            pool->tail = target;
        }
        kira_vkmem_block_free(right);
        pool->free_block_count -= 1u;
        pool->total_coalesce_ops += 1u;
    }

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_find_alloc
 *   requires:   pool != NULL, pool->initialized, out_alloc != NULL,
 *               alloc_id != KIRA_VKMEM_INVALID_ID.
 *   ensures:    on KIRA_VKMEM_OK, *out_alloc describes the active allocation.
 *   terminates: bounded by block count in pool->head.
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

    for (const kira_vkmem_block_t *curr = pool->head; curr != NULL; curr = curr->next) {
        if (curr->in_use && curr->alloc_id == alloc_id) {
            out_alloc->alloc_id = curr->alloc_id;
            out_alloc->offset = curr->offset;
            out_alloc->size = curr->size;
            out_alloc->alignment = curr->alignment;
            out_alloc->granularity_padding = curr->granularity_padding;
            out_alloc->type = curr->type;
            out_alloc->heap_flags = pool->heap_flags;
            return KIRA_VKMEM_OK;
        }
    }

    return KIRA_VKMEM_ERR_NOT_FOUND;
}

/*
 * Contract: kira_vkmem_get_stats
 *   requires:   pool != NULL, pool->initialized, out_stats != NULL.
 *   ensures:    populates *out_stats with exact byte counts and Q16.16
 *               fixed-point-derived utilization_ratio and external_fragmentation
 *               without floating-point division on the computation path.
 *   terminates: bounded by block count in pool->head.
 *   effects:    writes *out_stats.
 */
kira_vkmem_status_t kira_vkmem_get_stats(
    const kira_vkmem_pool_t *pool,
    kira_vkmem_stats_t *out_stats) {
    if (pool == NULL || !pool->initialized || out_stats == NULL) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }

    memset(out_stats, 0, sizeof(*out_stats));

    uint64_t largest_free = 0u;
    uint64_t smallest_free = UINT64_MAX;
    uint64_t observed_free_blocks = 0u;

    for (const kira_vkmem_block_t *curr = pool->head; curr != NULL; curr = curr->next) {
        if (!curr->in_use) {
            observed_free_blocks += 1u;
            if (curr->size > largest_free) {
                largest_free = curr->size;
            }
            if (curr->size < smallest_free) {
                smallest_free = curr->size;
            }
        }
    }

    uint64_t util_q16 = kira_vkmem_ratio_q16(pool->used_bytes, pool->total_size);
    uint64_t frag_q16 = 0u;
    if (pool->free_bytes > 0u) {
        uint64_t largest_ratio_q16 = kira_vkmem_ratio_q16(largest_free, pool->free_bytes);
        frag_q16 = (KIRA_VKMEM_Q16_ONE >= largest_ratio_q16)
                       ? (KIRA_VKMEM_Q16_ONE - largest_ratio_q16)
                       : 0u;
    }

    out_stats->total_size = pool->total_size;
    out_stats->used_bytes = pool->used_bytes;
    out_stats->free_bytes = pool->free_bytes;
    out_stats->alloc_count = pool->alloc_count;
    out_stats->free_block_count = pool->free_block_count;
    out_stats->largest_free_block = largest_free;
    out_stats->smallest_free_block = (observed_free_blocks > 0u) ? smallest_free : 0u;
    out_stats->total_alloc_ops = pool->total_alloc_ops;
    out_stats->total_free_ops = pool->total_free_ops;
    out_stats->total_coalesce_ops = pool->total_coalesce_ops;
    out_stats->granularity_pad_events = pool->granularity_pad_events;
    out_stats->granularity_pad_bytes = pool->granularity_pad_bytes;
    out_stats->utilization_ratio = (double)util_q16 * (1.0 / 65536.0);
    out_stats->external_fragmentation = (double)frag_q16 * (1.0 / 65536.0);

    return KIRA_VKMEM_OK;
}

/*
 * Contract: kira_vkmem_validate
 *   requires:   pool != NULL, pool->initialized.
 *   ensures:    verifies contiguous [0, total_size) coverage, doubly-linked
 *               list symmetry, coalescing invariant, alignment, and
 *               bufferImageGranularity isolation.
 *   terminates: bounded by block count in pool->head.
 *   effects:    none (read-only).
 */
kira_vkmem_status_t kira_vkmem_validate(const kira_vkmem_pool_t *pool) {
    if (pool == NULL || !pool->initialized) {
        return KIRA_VKMEM_ERR_INVALID_ARG;
    }
    if (pool->total_size == 0u ||
        !kira_vkmem_is_power_of_two(pool->buffer_image_granularity)) {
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
        if (curr->prev != prev) {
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
            if (curr->alloc_id == KIRA_VKMEM_INVALID_ID ||
                !kira_vkmem_valid_type(curr->type)) {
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

    return KIRA_VKMEM_OK;
}
