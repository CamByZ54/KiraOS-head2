/*
 * KiraOS — Zero-Fragmentation Bump Arena, Fixed-Size Slab Allocator
 * (with 64-bit Canary Guard, Double-Free & Leak Detection), and
 * Kira-MemArena-Sandbox Out-of-Band 32-bit VAD & SUD Gate.
 */

#ifndef KIRA_MEM_ARENA_H
#define KIRA_MEM_ARENA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status & Error Codes
 * ========================================================================= */

typedef enum kira_arena_status {
    KIRA_ARENA_OK                   = 0,
    KIRA_ARENA_ERR_INVALID_ARG      = -1,
    KIRA_ARENA_ERR_OOM              = -2,
    KIRA_ARENA_ERR_INVALID_PTR      = -3,
    KIRA_ARENA_ERR_DOUBLE_FREE      = -4,
    KIRA_ARENA_ERR_CANARY_CORRUPT   = -5,
    KIRA_ARENA_ERR_BUFFER_TOO_SMALL = -6,
    KIRA_ARENA_ERR_OVERLAP          = -7,
    KIRA_ARENA_ERR_OUT_OF_RANGE     = -8,
    KIRA_ARENA_ERR_NOT_FOUND        = -9,
    KIRA_ARENA_ERR_TABLE_FULL       = -10
} kira_arena_status_t;

/* =========================================================================
 * Bump Arena (Zero-Fragmentation Linear Allocator)
 * ========================================================================= */

typedef struct kira_arena_mark {
    size_t   offset;
    uint32_t generation;
    uint32_t arena_id;
} kira_arena_mark_t;

typedef struct kira_arena_stats {
    size_t   capacity;
    size_t   used;
    size_t   remaining;
    size_t   high_watermark;
    uint64_t total_allocs;
    uint64_t oom_count;
    uint32_t reset_count;
    bool     owns_buffer;
} kira_arena_stats_t;

typedef struct kira_arena {
    uint8_t *base;
    size_t   capacity;
    size_t   offset;
    size_t   high_watermark;
    uint64_t total_allocs;
    uint64_t oom_count;
    uint32_t generation;
    uint32_t reset_count;
    uint32_t arena_id;
    size_t   backing_mmap_len;
    bool     hugepage_advised;
    bool     owns_buffer;
    bool     initialized;
} kira_arena_t;

/**
 * Initialize a bump arena.
 *
 * If `backing_buf != NULL`, the arena uses the caller-provided buffer of
 * `capacity` bytes without performing any heap allocation.
 * If `backing_buf == NULL`, the arena allocates `capacity` bytes on the heap
 * and frees it on `kira_arena_destroy()`.
 */
kira_arena_status_t kira_arena_init(kira_arena_t *arena,
                                    void *backing_buf,
                                    size_t capacity);

/**
 * Destroy a bump arena, freeing its backing buffer if heap-allocated.
 */
void kira_arena_destroy(kira_arena_t *arena);

/**
 * Allocate `size` bytes with power-of-two `alignment` (e.g. 8, 16, 64).
 * Returns NULL on invalid arguments, non-power-of-two alignment, size == 0,
 * arithmetic overflow, or out-of-memory (incrementing `oom_count`).
 */
void *kira_arena_alloc_aligned(kira_arena_t *arena,
                               size_t size,
                               size_t alignment);

/**
 * Convenience wrapper allocating `size` bytes with 8-byte alignment.
 */
void *kira_arena_alloc(kira_arena_t *arena, size_t size);

/**
 * Allocate zero-initialized memory for `count * elem_size` bytes with
 * overflow protection and power-of-two `alignment`.
 */
void *kira_arena_calloc_aligned(kira_arena_t *arena,
                                size_t count,
                                size_t elem_size,
                                size_t alignment);

/**
 * Capture a rewind checkpoint for the bump arena.
 */
kira_arena_mark_t kira_arena_mark(const kira_arena_t *arena);

/**
 * Rewind the bump arena back to a previously captured mark.
 * Preserves `high_watermark`. Rejects invalid marks or marks from other arenas.
 */
kira_arena_status_t kira_arena_rewind(kira_arena_t *arena,
                                      kira_arena_mark_t mark);

/**
 * Reset the bump arena offset to 0 (zero-fragmentation reuse).
 * Preserves `high_watermark` and invalidates prior marks.
 */
void kira_arena_reset(kira_arena_t *arena);

/**
 * Query arena usage and high-watermark statistics.
 */
kira_arena_status_t kira_arena_get_stats(const kira_arena_t *arena,
                                         kira_arena_stats_t *out_stats);

/* =========================================================================
 * Fixed-Size Slab Pool (O(1) Embedded Freelist + 64-bit Canary + Leak Detect)
 * ========================================================================= */

typedef struct kira_arena_slab_stats {
    size_t   obj_size;
    size_t   slot_stride;
    size_t   slot_count;
    size_t   active_allocs;
    size_t   free_slots;
    size_t   high_watermark;
    uint64_t total_allocs;
    uint64_t total_frees;
    uint64_t oom_count;
    uint64_t double_free_count;
    uint64_t canary_violations;
    bool     owns_buffer;
} kira_arena_slab_stats_t;

typedef struct kira_arena_slab {
    uint8_t *raw_base;
    uint8_t *slots_base;
    size_t   backing_size;
    size_t   obj_size;
    size_t   slot_stride;
    size_t   slot_count;
    size_t   free_head;
    size_t   active_allocs;
    size_t   high_watermark;
    uint64_t salt;
    uint64_t total_allocs;
    uint64_t total_frees;
    uint64_t oom_count;
    uint64_t double_free_count;
    uint64_t canary_violations;
    size_t   backing_mmap_len;
    bool     hugepage_advised;
    bool     owns_buffer;
    bool     initialized;
} kira_arena_slab_t;

/**
 * Compute the exact backing buffer size (in bytes) required to hold
 * `slot_count` objects of `obj_size` bytes, including per-slot state headers,
 * trailing 64-bit guard canaries, and alignment padding.
 * Returns 0 on invalid arguments or overflow.
 */
size_t kira_arena_slab_required_size(size_t obj_size, size_t slot_count);

/**
 * Initialize a fixed-size slab pool.
 *
 * If `backing_buf != NULL`, uses the caller-provided buffer of `backing_size`
 * bytes (must be >= `kira_arena_slab_required_size(obj_size, slot_count)`).
 * If `backing_buf == NULL`, allocates the required buffer on the heap.
 */
kira_arena_status_t kira_arena_slab_init(kira_arena_slab_t *slab,
                                         void *backing_buf,
                                         size_t backing_size,
                                         size_t obj_size,
                                         size_t slot_count);

/**
 * Destroy a slab pool, freeing its backing buffer if heap-allocated.
 * Returns the number of active allocations that were never freed (leak count).
 */
size_t kira_arena_slab_destroy(kira_arena_slab_t *slab);

/**
 * Allocate one fixed-size object in O(1) time from the embedded freelist.
 * Arms the slot's leading state tag and 64-bit trailing guard canary.
 * Returns NULL when the pool is exhausted (incrementing `oom_count`).
 */
void *kira_arena_slab_alloc(kira_arena_slab_t *slab);

/**
 * Return an object to the slab pool in O(1) time.
 * Detects:
 *  - Out-of-bounds or misaligned pointers (`KIRA_ARENA_ERR_INVALID_PTR`)
 *  - Double frees (`KIRA_ARENA_ERR_DOUBLE_FREE`)
 *  - Leading underflow or trailing 64-bit canary overflow
 *    (`KIRA_ARENA_ERR_CANARY_CORRUPT`)
 */
kira_arena_status_t kira_arena_slab_free(kira_arena_slab_t *slab, void *ptr);

/**
 * Audit every slot in the slab pool for leading tag or trailing 64-bit
 * guard canary corruption.
 *
 * Writes the number of corrupted slots to `*out_corrupt_count` if non-NULL.
 * Returns `KIRA_ARENA_OK` if all slots are intact, or
 * `KIRA_ARENA_ERR_CANARY_CORRUPT` if one or more violations are detected.
 */
kira_arena_status_t kira_arena_slab_check_canaries(const kira_arena_slab_t *slab,
                                                   size_t *out_corrupt_count);

/**
 * Return the current active allocation count (non-zero at teardown = leak).
 */
size_t kira_arena_slab_active_count(const kira_arena_slab_t *slab);

/**
 * Query slab pool statistics including active leak count, double-free count,
 * and canary violation count.
 */
kira_arena_status_t kira_arena_slab_get_stats(const kira_arena_slab_t *slab,
                                              kira_arena_slab_stats_t *out_stats);

/* =========================================================================
 * Kira-MemArena-Sandbox: Out-of-Band 32-bit VAD Table & SUD Selector Gate
 * ========================================================================= */

#define KIRA_VAD_PAGE_SIZE      UINT64_C(0x1000)
#define KIRA_VAD_APERTURE_MIN   UINT64_C(0x00010000)
#define KIRA_VAD_APERTURE_MAX   UINT64_C(0xFFFF0000)
#define KIRA_VAD_MAX_ENTRIES    256U

#define KIRA_SUD_HOST_FLOOR     UINT64_C(0x100000000)
#define KIRA_SUD_SELECTOR_ALLOW ((uint8_t)0U)
#define KIRA_SUD_SELECTOR_BLOCK ((uint8_t)1U)

typedef enum kira_vm_tag {
    KIRA_VM_TAG_CODE     = 1,
    KIRA_VM_TAG_HEAP     = 2,
    KIRA_VM_TAG_STACK    = 3,
    KIRA_VM_TAG_WIN32_PE = 4,
    KIRA_VM_TAG_DOS_LOW  = 5
} kira_vm_tag_t;

typedef struct kira_vad_entry {
    uint64_t      base;
    uint64_t      size;
    kira_vm_tag_t tag;
} kira_vad_entry_t;

/**
 * Caller-owned out-of-band sorted Virtual Address Descriptor (VAD) table
 * governing the 32-bit guest aperture [0x00010000, 0xFFFF0000).
 * Keeps zero metadata inside guest memory and requires zero static .bss.
 */
typedef struct kira_arena_vad_table {
    kira_vad_entry_t entries[KIRA_VAD_MAX_ENTRIES];
    size_t           count;
    uint64_t         aperture_min;
    uint64_t         aperture_max;
    uint64_t         total_reserved_bytes;
    bool             initialized;
} kira_arena_vad_table_t;

/**
 * Initialize a caller-owned VAD table over [0x00010000, 0xFFFF0000).
 */
kira_arena_status_t kira_vad_init(kira_arena_vad_table_t *table);

/**
 * Allocate a non-overlapping, page-aligned region inside the 32-bit guest
 * aperture using deterministic bottom-up or MEM_TOP_DOWN placement.
 *
 * Rejects zero or non-page-aligned sizes, non-power-of-two or sub-page
 * alignments, invalid VM tags, arithmetic overflow, or exhausted space.
 */
kira_arena_status_t kira_vad_alloc(kira_arena_vad_table_t *table,
                                   uint64_t size,
                                   uint64_t align,
                                   kira_vm_tag_t tag,
                                   bool top_down,
                                   uint64_t *out_base);

/**
 * Reserve a fixed guest address range [base, base + size) with
 * MAP_FIXED_NOREPLACE semantics.
 *
 * Rejects zero or non-page-aligned base/size, ranges outside
 * [0x00010000, 0xFFFF0000), arithmetic overflow, or any overlap with an
 * existing VAD entry.
 */
kira_arena_status_t kira_vad_reserve_fixed(kira_arena_vad_table_t *table,
                                           uint64_t base,
                                           uint64_t size,
                                           kira_vm_tag_t tag);

/**
 * Release the VAD entry starting at exact `base`.
 */
kira_arena_status_t kira_vad_free(kira_arena_vad_table_t *table,
                                  uint64_t base);

/**
 * Look up the VAD entry containing `addr` (`base <= addr < base + size`).
 * Returns NULL if `addr` is unmapped or outside the guest aperture.
 */
const kira_vad_entry_t *kira_vad_lookup(const kira_arena_vad_table_t *table,
                                        uint64_t addr);

/**
 * Syscall User Dispatch (SUD) gate state for separating host runtime
 * syscalls from intercepted legacy guest syscalls.
 *
 * The dispatcher exclusion region [disp_start, disp_end) must lie strictly
 * above the 4 GiB guest boundary (0x100000000ULL).
 */
typedef struct kira_sud_gate {
    uint64_t disp_start;
    uint64_t disp_end;
    uint8_t  selector;
} kira_sud_gate_t;

/**
 * Validate and initialize a caller-owned SUD gate.
 */
kira_arena_status_t kira_sud_gate_init(kira_sud_gate_t *gate,
                                       uint64_t disp_start,
                                       uint64_t disp_end,
                                       uint8_t initial_selector);

/**
 * Return true if the SUD gate has a valid host dispatcher exclusion region
 * strictly above 0x100000000ULL and a valid selector byte (ALLOW or BLOCK).
 */
bool kira_sud_gate_is_valid(const kira_sud_gate_t *gate);

/**
 * Evaluate whether a syscall executed at instruction pointer `pc` must be
 * intercepted by the SUD gate.
 *
 * Fails closed (returns true) if `gate` is NULL, its exclusion region is
 * invalid or does not lie strictly above 0x100000000ULL, or `selector` is
 * neither KIRA_SUD_SELECTOR_ALLOW nor KIRA_SUD_SELECTOR_BLOCK.
 */
bool kira_sud_should_intercept(const kira_sud_gate_t *gate, uint64_t pc);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MEM_ARENA_H */
