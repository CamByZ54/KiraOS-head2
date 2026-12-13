/*
 * KiraOS — Zero-Fragmentation Bump Arena, Fixed-Size Slab Allocator, and
 * Kira-MemArena-Sandbox Out-of-Band 32-bit VAD & SUD Gate Implementation.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "kira_mem_arena.h"
#include "kira_hugepage.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal Constants & Helpers
 * ========================================================================= */

#define KIRA_ARENA_SLOT_ALIGN        ((size_t)16U)
#define KIRA_ARENA_HEADER_SIZE       ((size_t)8U)
#define KIRA_ARENA_CANARY_SIZE       ((size_t)8U)
#define KIRA_ARENA_SLAB_NONE         ((size_t)-1)

#define KIRA_ARENA_ALLOC_MAGIC       UINT64_C(0xA110C47EDBEEF001)
#define KIRA_ARENA_FREE_MAGIC        UINT64_C(0xF8EE5107CAFEBABE)
#define KIRA_ARENA_CANARY_MAGIC      UINT64_C(0xC4A9A27651AB9E3D)
#define KIRA_ARENA_MIX_CONST         UINT64_C(0x9E3779B97F4A7C15)

#define KIRA_ARENA_POISON_BYTE       ((uint8_t)0xDD)

static uint32_t g_kira_arena_next_id = 1U;

static inline bool kira_arena_is_pow2(size_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static inline size_t kira_arena_align_up_size(size_t value, size_t align) {
    size_t mask = align - 1U;
    if (value > SIZE_MAX - mask) {
        return 0U;
    }
    return (value + mask) & ~mask;
}

static inline uint64_t kira_arena_mix64(uint64_t x) {
    x ^= x >> 30;
    x *= UINT64_C(0xBF58476D1CE4E5B9);
    x ^= x >> 27;
    x *= UINT64_C(0x94D049BB133111EB);
    x ^= x >> 31;
    return x;
}

static inline uint64_t kira_arena_make_alloc_tag(const kira_arena_slab_t *slab,
                                                 size_t idx) {
    return KIRA_ARENA_ALLOC_MAGIC ^
           kira_arena_mix64(slab->salt ^ ((uint64_t)idx * KIRA_ARENA_MIX_CONST));
}

static inline uint64_t kira_arena_make_free_tag(const kira_arena_slab_t *slab,
                                                size_t idx) {
    return KIRA_ARENA_FREE_MAGIC ^
           kira_arena_mix64(slab->salt ^ ((uint64_t)idx * KIRA_ARENA_MIX_CONST));
}

static inline uint64_t kira_arena_make_canary(const kira_arena_slab_t *slab,
                                              size_t idx) {
    return KIRA_ARENA_CANARY_MAGIC ^
           kira_arena_mix64((slab->salt ^ UINT64_C(0x55AA55AA55AA55AA)) ^
                            ((uint64_t)(idx + 1U) * KIRA_ARENA_MIX_CONST));
}

static inline uint64_t kira_arena_read_u64(const uint8_t *p) {
    uint64_t v = 0U;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void kira_arena_write_u64(uint8_t *p, uint64_t v) {
    memcpy(p, &v, sizeof(v));
}

static inline size_t kira_arena_read_size(const uint8_t *p) {
    size_t v = 0U;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline void kira_arena_write_size(uint8_t *p, size_t v) {
    memcpy(p, &v, sizeof(v));
}

static size_t kira_arena_compute_slot_stride(size_t obj_size) {
    if (obj_size == 0U) {
        return 0U;
    }
    /*
     * Slot layout:
     *   [0 .. 7]                    : 64-bit state tag (alloc/free + underflow guard)
     *   [8 .. 8 + payload - 1]      : user payload (or embedded size_t next_free when free)
     *   [8 + obj_size .. +7]        : 64-bit trailing guard canary (exact byte after obj_size)
     * Total stride rounded up to KIRA_ARENA_SLOT_ALIGN (16 bytes).
     */
    if (obj_size > SIZE_MAX - (KIRA_ARENA_HEADER_SIZE + KIRA_ARENA_CANARY_SIZE)) {
        return 0U;
    }
    size_t min_body = obj_size + KIRA_ARENA_CANARY_SIZE;
    if (min_body < sizeof(size_t)) {
        min_body = sizeof(size_t);
    }
    size_t raw_stride = KIRA_ARENA_HEADER_SIZE + min_body;
    return kira_arena_align_up_size(raw_stride, KIRA_ARENA_SLOT_ALIGN);
}

/* =========================================================================
 * Bump Arena Implementation
 * ========================================================================= */

kira_arena_status_t kira_arena_init(kira_arena_t *arena,
                                    void *backing_buf,
                                    size_t capacity) {
    if (arena == NULL || capacity == 0U) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }

    memset(arena, 0, sizeof(*arena));

    if (backing_buf != NULL) {
        arena->base = (uint8_t *)backing_buf;
        arena->owns_buffer = false;
    } else {
        kira_huge_buf_t hb;
        if (!kira_huge_alloc(capacity, false, &hb)) {
            return KIRA_ARENA_ERR_OOM;
        }
        arena->base = (uint8_t *)hb.ptr;
        arena->backing_mmap_len = hb.mapped_len;
        arena->hugepage_advised = hb.hugepage_hint;
        arena->owns_buffer = true;
    }

    arena->capacity = capacity;
    arena->offset = 0U;
    arena->high_watermark = 0U;
    arena->total_allocs = 0U;
    arena->oom_count = 0U;
    arena->generation = 1U;
    arena->reset_count = 0U;
    arena->arena_id = g_kira_arena_next_id++;
    if (arena->arena_id == 0U) {
        arena->arena_id = g_kira_arena_next_id++;
    }
    arena->initialized = true;

    return KIRA_ARENA_OK;
}

void kira_arena_destroy(kira_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    if (arena->initialized && arena->owns_buffer && arena->base != NULL) {
        kira_huge_buf_t hb = { arena->base, arena->backing_mmap_len, arena->hugepage_advised };
        kira_huge_free(&hb);
    }
    memset(arena, 0, sizeof(*arena));
}

void *kira_arena_alloc_aligned(kira_arena_t *arena,
                               size_t size,
                               size_t alignment) {
    if (arena == NULL || !arena->initialized || arena->base == NULL) {
        return NULL;
    }
    if (size == 0U || !kira_arena_is_pow2(alignment)) {
        return NULL;
    }

    uintptr_t base_addr = (uintptr_t)arena->base;
    uintptr_t cur_addr = base_addr + (uintptr_t)arena->offset;
    uintptr_t mask = (uintptr_t)(alignment - 1U);

    if (cur_addr > UINTPTR_MAX - mask) {
        arena->oom_count++;
        return NULL;
    }

    uintptr_t aligned_addr = (cur_addr + mask) & ~mask;
    size_t aligned_offset = (size_t)(aligned_addr - base_addr);

    if (aligned_offset > arena->capacity ||
        size > arena->capacity - aligned_offset) {
        arena->oom_count++;
        return NULL;
    }

    size_t new_offset = aligned_offset + size;
    arena->offset = new_offset;
    if (new_offset > arena->high_watermark) {
        arena->high_watermark = new_offset;
    }
    arena->total_allocs++;

    return (void *)(arena->base + aligned_offset);
}

void *kira_arena_alloc(kira_arena_t *arena, size_t size) {
    return kira_arena_alloc_aligned(arena, size, 8U);
}

void *kira_arena_calloc_aligned(kira_arena_t *arena,
                                size_t count,
                                size_t elem_size,
                                size_t alignment) {
    if (count == 0U || elem_size == 0U) {
        return NULL;
    }
    if (count > SIZE_MAX / elem_size) {
        if (arena != NULL && arena->initialized) {
            arena->oom_count++;
        }
        return NULL;
    }
    size_t total = count * elem_size;
    void *ptr = kira_arena_alloc_aligned(arena, total, alignment);
    if (ptr != NULL) {
        memset(ptr, 0, total);
    }
    return ptr;
}

kira_arena_mark_t kira_arena_mark(const kira_arena_t *arena) {
    kira_arena_mark_t m;
    if (arena == NULL || !arena->initialized) {
        m.offset = 0U;
        m.generation = 0U;
        m.arena_id = 0U;
        return m;
    }
    m.offset = arena->offset;
    m.generation = arena->generation;
    m.arena_id = arena->arena_id;
    return m;
}

kira_arena_status_t kira_arena_rewind(kira_arena_t *arena,
                                      kira_arena_mark_t mark) {
    if (arena == NULL || !arena->initialized) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (mark.arena_id != arena->arena_id ||
        mark.generation != arena->generation ||
        mark.offset > arena->offset) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    arena->offset = mark.offset;
    return KIRA_ARENA_OK;
}

void kira_arena_reset(kira_arena_t *arena) {
    if (arena == NULL || !arena->initialized) {
        return;
    }
    arena->offset = 0U;
    arena->reset_count++;
    arena->generation++;
    if (arena->generation == 0U) {
        arena->generation = 1U;
    }
}

kira_arena_status_t kira_arena_get_stats(const kira_arena_t *arena,
                                         kira_arena_stats_t *out_stats) {
    if (arena == NULL || !arena->initialized || out_stats == NULL) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    out_stats->capacity = arena->capacity;
    out_stats->used = arena->offset;
    out_stats->remaining = arena->capacity - arena->offset;
    out_stats->high_watermark = arena->high_watermark;
    out_stats->total_allocs = arena->total_allocs;
    out_stats->oom_count = arena->oom_count;
    out_stats->reset_count = arena->reset_count;
    out_stats->owns_buffer = arena->owns_buffer;
    return KIRA_ARENA_OK;
}

/* =========================================================================
 * Fixed-Size Slab Pool Implementation
 * ========================================================================= */

size_t kira_arena_slab_required_size(size_t obj_size, size_t slot_count) {
    if (obj_size == 0U || slot_count == 0U) {
        return 0U;
    }
    size_t stride = kira_arena_compute_slot_stride(obj_size);
    if (stride == 0U) {
        return 0U;
    }
    if (slot_count > (SIZE_MAX - KIRA_ARENA_SLOT_ALIGN) / stride) {
        return 0U;
    }
    /* Include up to KIRA_ARENA_SLOT_ALIGN - 1 bytes of alignment headroom. */
    return (slot_count * stride) + (KIRA_ARENA_SLOT_ALIGN - 1U);
}

kira_arena_status_t kira_arena_slab_init(kira_arena_slab_t *slab,
                                         void *backing_buf,
                                         size_t backing_size,
                                         size_t obj_size,
                                         size_t slot_count) {
    if (slab == NULL || obj_size == 0U || slot_count == 0U) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }

    size_t stride = kira_arena_compute_slot_stride(obj_size);
    size_t req_size = kira_arena_slab_required_size(obj_size, slot_count);
    if (stride == 0U || req_size == 0U) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }

    memset(slab, 0, sizeof(*slab));

    uint8_t *raw = NULL;
    size_t actual_size = 0U;
    bool owns = false;

    if (backing_buf != NULL) {
        if (backing_size < req_size) {
            return KIRA_ARENA_ERR_BUFFER_TOO_SMALL;
        }
        raw = (uint8_t *)backing_buf;
        actual_size = backing_size;
        owns = false;
    } else {
        kira_huge_buf_t hb;
        if (!kira_huge_alloc(req_size, false, &hb)) {
            return KIRA_ARENA_ERR_OOM;
        }
        raw = (uint8_t *)hb.ptr;
        slab->backing_mmap_len = hb.mapped_len;
        slab->hugepage_advised = hb.hugepage_hint;
        actual_size = req_size;
        owns = true;
    }

    uintptr_t raw_addr = (uintptr_t)raw;
    uintptr_t align_mask = (uintptr_t)(KIRA_ARENA_SLOT_ALIGN - 1U);
    uintptr_t aligned_addr = (raw_addr + align_mask) & ~align_mask;
    size_t pad = (size_t)(aligned_addr - raw_addr);

    if (pad > actual_size || (actual_size - pad) / stride < slot_count) {
        if (owns) {
            kira_huge_buf_t hb = { raw, slab->backing_mmap_len, slab->hugepage_advised };
            kira_huge_free(&hb);
            slab->backing_mmap_len = 0U;
            slab->hugepage_advised = false;
        }
        return KIRA_ARENA_ERR_BUFFER_TOO_SMALL;
    }

    slab->raw_base = raw;
    slab->slots_base = (uint8_t *)aligned_addr;
    slab->backing_size = actual_size;
    slab->obj_size = obj_size;
    slab->slot_stride = stride;
    slab->slot_count = slot_count;
    slab->owns_buffer = owns;
    slab->salt = kira_arena_mix64((uint64_t)(uintptr_t)slab ^
                                  ((uint64_t)g_kira_arena_next_id++ << 32) ^
                                  ((uint64_t)obj_size * KIRA_ARENA_MIX_CONST));

    /* Build embedded O(1) freelist across all slots. */
    for (size_t i = 0U; i < slot_count; i++) {
        uint8_t *slot = slab->slots_base + (i * stride);
        uint64_t free_tag = kira_arena_make_free_tag(slab, i);
        size_t next_idx = (i + 1U < slot_count) ? (i + 1U) : KIRA_ARENA_SLAB_NONE;

        kira_arena_write_u64(slot, free_tag);
        kira_arena_write_size(slot + KIRA_ARENA_HEADER_SIZE, next_idx);
    }

    slab->free_head = 0U;
    slab->active_allocs = 0U;
    slab->high_watermark = 0U;
    slab->initialized = true;

    return KIRA_ARENA_OK;
}

size_t kira_arena_slab_destroy(kira_arena_slab_t *slab) {
    if (slab == NULL || !slab->initialized) {
        return 0U;
    }
    size_t leaked = slab->active_allocs;
    if (slab->owns_buffer && slab->raw_base != NULL) {
        kira_huge_buf_t hb = { slab->raw_base, slab->backing_mmap_len, slab->hugepage_advised };
        kira_huge_free(&hb);
    }
    memset(slab, 0, sizeof(*slab));
    return leaked;
}

void *kira_arena_slab_alloc(kira_arena_slab_t *slab) {
    if (slab == NULL || !slab->initialized) {
        return NULL;
    }
    if (slab->free_head == KIRA_ARENA_SLAB_NONE) {
        slab->oom_count++;
        return NULL;
    }

    size_t idx = slab->free_head;
    uint8_t *slot = slab->slots_base + (idx * slab->slot_stride);

    /* Pop next free slot in O(1). */
    size_t next_idx = kira_arena_read_size(slot + KIRA_ARENA_HEADER_SIZE);
    slab->free_head = next_idx;

    /* Arm leading state tag and 64-bit trailing guard canary. */
    kira_arena_write_u64(slot, kira_arena_make_alloc_tag(slab, idx));
    uint8_t *payload = slot + KIRA_ARENA_HEADER_SIZE;
    memset(payload, 0, slab->obj_size);
    kira_arena_write_u64(payload + slab->obj_size,
                         kira_arena_make_canary(slab, idx));

    slab->active_allocs++;
    if (slab->active_allocs > slab->high_watermark) {
        slab->high_watermark = slab->active_allocs;
    }
    slab->total_allocs++;

    return (void *)payload;
}

kira_arena_status_t kira_arena_slab_free(kira_arena_slab_t *slab, void *ptr) {
    if (slab == NULL || !slab->initialized) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (ptr == NULL) {
        return KIRA_ARENA_ERR_INVALID_PTR;
    }

    uintptr_t p_addr = (uintptr_t)ptr;
    uintptr_t first_payload = (uintptr_t)(slab->slots_base + KIRA_ARENA_HEADER_SIZE);
    size_t total_span = slab->slot_count * slab->slot_stride;

    if (p_addr < first_payload) {
        return KIRA_ARENA_ERR_INVALID_PTR;
    }
    size_t rel = (size_t)(p_addr - first_payload);
    if (rel >= total_span || (rel % slab->slot_stride) != 0U) {
        return KIRA_ARENA_ERR_INVALID_PTR;
    }

    size_t idx = rel / slab->slot_stride;
    uint8_t *slot = slab->slots_base + (idx * slab->slot_stride);
    uint8_t *payload = slot + KIRA_ARENA_HEADER_SIZE;

    uint64_t cur_tag = kira_arena_read_u64(slot);
    uint64_t expected_free = kira_arena_make_free_tag(slab, idx);
    uint64_t expected_alloc = kira_arena_make_alloc_tag(slab, idx);

    if (cur_tag == expected_free) {
        slab->double_free_count++;
        return KIRA_ARENA_ERR_DOUBLE_FREE;
    }

    bool corrupt = false;
    if (cur_tag != expected_alloc) {
        corrupt = true;
    } else {
        uint64_t cur_canary = kira_arena_read_u64(payload + slab->obj_size);
        uint64_t expected_canary = kira_arena_make_canary(slab, idx);
        if (cur_canary != expected_canary) {
            corrupt = true;
        }
    }

    if (corrupt) {
        slab->canary_violations++;
    }

    /* Poison freed payload, repair state tag, and push onto O(1) freelist. */
    memset(payload, KIRA_ARENA_POISON_BYTE, slab->obj_size);
    kira_arena_write_u64(slot, expected_free);
    kira_arena_write_size(payload, slab->free_head);
    slab->free_head = idx;

    if (slab->active_allocs > 0U) {
        slab->active_allocs--;
    }
    slab->total_frees++;

    return corrupt ? KIRA_ARENA_ERR_CANARY_CORRUPT : KIRA_ARENA_OK;
}

kira_arena_status_t kira_arena_slab_check_canaries(const kira_arena_slab_t *slab,
                                                   size_t *out_corrupt_count) {
    if (slab == NULL || !slab->initialized) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }

    size_t corrupt = 0U;
    for (size_t i = 0U; i < slab->slot_count; i++) {
        const uint8_t *slot = slab->slots_base + (i * slab->slot_stride);
        const uint8_t *payload = slot + KIRA_ARENA_HEADER_SIZE;
        uint64_t tag = kira_arena_read_u64(slot);
        uint64_t alloc_tag = kira_arena_make_alloc_tag(slab, i);
        uint64_t free_tag = kira_arena_make_free_tag(slab, i);

        if (tag == alloc_tag) {
            uint64_t canary = kira_arena_read_u64(payload + slab->obj_size);
            if (canary != kira_arena_make_canary(slab, i)) {
                corrupt++;
            }
        } else if (tag != free_tag) {
            corrupt++;
        }
    }

    if (out_corrupt_count != NULL) {
        *out_corrupt_count = corrupt;
    }

    return (corrupt == 0U) ? KIRA_ARENA_OK : KIRA_ARENA_ERR_CANARY_CORRUPT;
}

size_t kira_arena_slab_active_count(const kira_arena_slab_t *slab) {
    if (slab == NULL || !slab->initialized) {
        return 0U;
    }
    return slab->active_allocs;
}

kira_arena_status_t kira_arena_slab_get_stats(const kira_arena_slab_t *slab,
                                              kira_arena_slab_stats_t *out_stats) {
    if (slab == NULL || !slab->initialized || out_stats == NULL) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    out_stats->obj_size = slab->obj_size;
    out_stats->slot_stride = slab->slot_stride;
    out_stats->slot_count = slab->slot_count;
    out_stats->active_allocs = slab->active_allocs;
    out_stats->free_slots = slab->slot_count - slab->active_allocs;
    out_stats->high_watermark = slab->high_watermark;
    out_stats->total_allocs = slab->total_allocs;
    out_stats->total_frees = slab->total_frees;
    out_stats->oom_count = slab->oom_count;
    out_stats->double_free_count = slab->double_free_count;
    out_stats->canary_violations = slab->canary_violations;
    out_stats->owns_buffer = slab->owns_buffer;
    return KIRA_ARENA_OK;
}

/* =========================================================================
 * Kira-MemArena-Sandbox: Out-of-Band 32-bit VAD Table & SUD Gate
 * ========================================================================= */

static inline bool kira_vad_is_pow2_u64(uint64_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static inline bool kira_vad_is_page_aligned(uint64_t v) {
    return (v & (KIRA_VAD_PAGE_SIZE - 1U)) == 0U;
}

static inline bool kira_vad_tag_valid(kira_vm_tag_t tag) {
    return (tag >= KIRA_VM_TAG_CODE) && (tag <= KIRA_VM_TAG_DOS_LOW);
}

static inline bool kira_vad_align_up_u64(uint64_t value,
                                         uint64_t align,
                                         uint64_t *out) {
    uint64_t mask = align - 1U;
    if (value > UINT64_MAX - mask) {
        return false;
    }
    *out = (value + mask) & ~mask;
    return true;
}

static inline uint64_t kira_vad_align_down_u64(uint64_t value, uint64_t align) {
    return value & ~(align - 1U);
}

static size_t kira_vad_lower_bound(const kira_arena_vad_table_t *table,
                                   uint64_t base) {
    size_t lo = 0U;
    size_t hi = table->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (table->entries[mid].base < base) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return lo;
}

static void kira_vad_insert_at(kira_arena_vad_table_t *table,
                               size_t idx,
                               uint64_t base,
                               uint64_t size,
                               kira_vm_tag_t tag) {
    if (idx < table->count) {
        memmove(&table->entries[idx + 1U],
                &table->entries[idx],
                (table->count - idx) * sizeof(table->entries[0]));
    }
    table->entries[idx].base = base;
    table->entries[idx].size = size;
    table->entries[idx].tag = tag;
    table->count++;
    table->total_reserved_bytes += size;
}

kira_arena_status_t kira_vad_init(kira_arena_vad_table_t *table) {
    if (table == NULL) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    memset(table, 0, sizeof(*table));
    table->aperture_min = KIRA_VAD_APERTURE_MIN;
    table->aperture_max = KIRA_VAD_APERTURE_MAX;
    table->initialized = true;
    return KIRA_ARENA_OK;
}

kira_arena_status_t kira_vad_alloc(kira_arena_vad_table_t *table,
                                   uint64_t size,
                                   uint64_t align,
                                   kira_vm_tag_t tag,
                                   bool top_down,
                                   uint64_t *out_base) {
    if (table == NULL || !table->initialized || out_base == NULL) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (!kira_vad_tag_valid(tag) || size == 0U || !kira_vad_is_page_aligned(size)) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (!kira_vad_is_pow2_u64(align) || align < KIRA_VAD_PAGE_SIZE) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (table->count >= KIRA_VAD_MAX_ENTRIES) {
        return KIRA_ARENA_ERR_TABLE_FULL;
    }
    if (size > table->aperture_max - table->aperture_min) {
        return KIRA_ARENA_ERR_OOM;
    }

    uint64_t chosen_base = 0U;
    size_t insert_idx = 0U;
    bool found = false;

    if (!top_down) {
        /* Deterministic bottom-up scan across sorted free gaps. */
        uint64_t gap_start = table->aperture_min;
        for (size_t i = 0U; i <= table->count; i++) {
            uint64_t gap_end = (i < table->count) ? table->entries[i].base
                                                  : table->aperture_max;
            uint64_t cand = 0U;
            if (kira_vad_align_up_u64(gap_start, align, &cand) &&
                cand <= gap_end &&
                size <= gap_end - cand) {
                chosen_base = cand;
                insert_idx = i;
                found = true;
                break;
            }
            if (i < table->count) {
                gap_start = table->entries[i].base + table->entries[i].size;
            }
        }
    } else {
        /* Deterministic MEM_TOP_DOWN scan from aperture ceiling downward. */
        for (size_t k = table->count + 1U; k > 0U; k--) {
            size_t gap_idx = k - 1U;
            uint64_t gap_start = (gap_idx == 0U)
                                     ? table->aperture_min
                                     : (table->entries[gap_idx - 1U].base +
                                        table->entries[gap_idx - 1U].size);
            uint64_t gap_end = (gap_idx == table->count)
                                   ? table->aperture_max
                                   : table->entries[gap_idx].base;
            if (gap_end >= gap_start && (gap_end - gap_start) >= size) {
                uint64_t max_start = gap_end - size;
                uint64_t cand = kira_vad_align_down_u64(max_start, align);
                if (cand >= gap_start) {
                    chosen_base = cand;
                    insert_idx = gap_idx;
                    found = true;
                    break;
                }
            }
        }
    }

    if (!found) {
        return KIRA_ARENA_ERR_OOM;
    }

    kira_vad_insert_at(table, insert_idx, chosen_base, size, tag);
    *out_base = chosen_base;
    return KIRA_ARENA_OK;
}

kira_arena_status_t kira_vad_reserve_fixed(kira_arena_vad_table_t *table,
                                           uint64_t base,
                                           uint64_t size,
                                           kira_vm_tag_t tag) {
    if (table == NULL || !table->initialized) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (!kira_vad_tag_valid(tag) || size == 0U ||
        !kira_vad_is_page_aligned(base) || !kira_vad_is_page_aligned(size)) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (base < table->aperture_min || base >= table->aperture_max ||
        size > table->aperture_max - base) {
        return KIRA_ARENA_ERR_OUT_OF_RANGE;
    }

    uint64_t end = base + size;
    size_t idx = kira_vad_lower_bound(table, base);

    if (idx > 0U) {
        const kira_vad_entry_t *prev = &table->entries[idx - 1U];
        if (prev->base + prev->size > base) {
            return KIRA_ARENA_ERR_OVERLAP;
        }
    }
    if (idx < table->count) {
        const kira_vad_entry_t *next = &table->entries[idx];
        if (end > next->base) {
            return KIRA_ARENA_ERR_OVERLAP;
        }
    }
    if (table->count >= KIRA_VAD_MAX_ENTRIES) {
        return KIRA_ARENA_ERR_TABLE_FULL;
    }

    kira_vad_insert_at(table, idx, base, size, tag);
    return KIRA_ARENA_OK;
}

kira_arena_status_t kira_vad_free(kira_arena_vad_table_t *table,
                                  uint64_t base) {
    if (table == NULL || !table->initialized) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    size_t idx = kira_vad_lower_bound(table, base);
    if (idx >= table->count || table->entries[idx].base != base) {
        return KIRA_ARENA_ERR_NOT_FOUND;
    }

    table->total_reserved_bytes -= table->entries[idx].size;
    if (idx + 1U < table->count) {
        memmove(&table->entries[idx],
                &table->entries[idx + 1U],
                (table->count - idx - 1U) * sizeof(table->entries[0]));
    }
    table->count--;
    memset(&table->entries[table->count], 0, sizeof(table->entries[0]));
    return KIRA_ARENA_OK;
}

const kira_vad_entry_t *kira_vad_lookup(const kira_arena_vad_table_t *table,
                                        uint64_t addr) {
    if (table == NULL || !table->initialized || table->count == 0U) {
        return NULL;
    }
    if (addr < table->aperture_min || addr >= table->aperture_max) {
        return NULL;
    }

    size_t lo = 0U;
    size_t hi = table->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (table->entries[mid].base <= addr) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    if (lo == 0U) {
        return NULL;
    }
    const kira_vad_entry_t *entry = &table->entries[lo - 1U];
    if ((addr - entry->base) < entry->size) {
        return entry;
    }
    return NULL;
}

kira_arena_status_t kira_sud_gate_init(kira_sud_gate_t *gate,
                                       uint64_t disp_start,
                                       uint64_t disp_end,
                                       uint8_t initial_selector) {
    if (gate == NULL) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (disp_start <= KIRA_SUD_HOST_FLOOR || disp_end <= disp_start) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    if (initial_selector != KIRA_SUD_SELECTOR_ALLOW &&
        initial_selector != KIRA_SUD_SELECTOR_BLOCK) {
        return KIRA_ARENA_ERR_INVALID_ARG;
    }
    gate->disp_start = disp_start;
    gate->disp_end = disp_end;
    gate->selector = initial_selector;
    return KIRA_ARENA_OK;
}

bool kira_sud_gate_is_valid(const kira_sud_gate_t *gate) {
    if (gate == NULL) {
        return false;
    }
    if (gate->disp_start <= KIRA_SUD_HOST_FLOOR ||
        gate->disp_end <= gate->disp_start) {
        return false;
    }
    if (gate->selector != KIRA_SUD_SELECTOR_ALLOW &&
        gate->selector != KIRA_SUD_SELECTOR_BLOCK) {
        return false;
    }
    return true;
}

bool kira_sud_should_intercept(const kira_sud_gate_t *gate, uint64_t pc) {
    if (!kira_sud_gate_is_valid(gate)) {
        return true;
    }
    if (pc >= gate->disp_start && pc < gate->disp_end) {
        return false;
    }
    return (gate->selector == KIRA_SUD_SELECTOR_BLOCK);
}
