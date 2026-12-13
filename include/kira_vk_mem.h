/*
 * KiraOS v3.1.0 - Vulkan GPU Device-Memory Sub-Allocator (VMA-style)
 *
 * Production-grade C11 sub-allocator for VkDeviceMemory blocks:
 *   - Configurable memory pool (`kira_vkmem_pool_t`) with total size,
 *     `bufferImageGranularity`, and Vulkan-style heap flags
 *     (`DEVICE_LOCAL`, `HOST_VISIBLE`, `HOST_COHERENT`, `HOST_CACHED`).
 *   - Best-fit free-list allocation with power-of-two alignment enforcement.
 *   - Spec-compliant `bufferImageGranularity` page-boundary protection:
 *     automatically prevents adjacent `BUFFER` (linear) and `IMAGE`
 *     (non-linear / optimal) suballocations from sharing a granularity page.
 *   - Immediate O(1) left+right adjacent free-block coalescing on free,
 *     with double-free and invalid-handle detection.
 *   - Fragmentation, utilization, and granularity-padding telemetry, plus
 *     structural pool-invariant verification.
 */

#ifndef KIRA_VK_MEM_H
#define KIRA_VK_MEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_VKMEM_INVALID_ID ((uint64_t)0u)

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

/* Fragmentation, utilization, and operational telemetry */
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
    double   utilization_ratio;        /* [0.0, 1.0]: used_bytes / total_size */
    double   external_fragmentation;   /* [0.0, 1.0]: 1 - largest_free / free_bytes */
} kira_vkmem_stats_t;

/* Internal doubly-linked block node (opaque to callers) */
typedef struct kira_vkmem_block kira_vkmem_block_t;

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
    kira_vkmem_block_t *head;
    kira_vkmem_block_t *tail;
    bool initialized;
} kira_vkmem_pool_t;

/* Initialize a GPU memory block pool with the given configuration. */
kira_vkmem_status_t kira_vkmem_pool_init(
    kira_vkmem_pool_t *pool,
    const kira_vkmem_pool_config_t *config);

/* Reset all allocations in the pool back to a single contiguous free block. */
kira_vkmem_status_t kira_vkmem_pool_reset(kira_vkmem_pool_t *pool);

/* Destroy the pool and release all internal bookkeeping memory. */
void kira_vkmem_pool_destroy(kira_vkmem_pool_t *pool);

/*
 * Sub-allocate `size` bytes with power-of-two `alignment` using best-fit
 * search and automatic `bufferImageGranularity` page-boundary protection.
 */
kira_vkmem_status_t kira_vkmem_alloc(
    kira_vkmem_pool_t *pool,
    uint64_t size,
    uint64_t alignment,
    kira_vkmem_suballoc_type_t suballoc_type,
    kira_vkmem_alloc_t *out_alloc);

/*
 * Free an existing allocation by `alloc_id` and immediately coalesce any
 * adjacent left and/or right free blocks.
 */
kira_vkmem_status_t kira_vkmem_free(
    kira_vkmem_pool_t *pool,
    uint64_t alloc_id);

/* Look up an active allocation descriptor by `alloc_id`. */
kira_vkmem_status_t kira_vkmem_find_alloc(
    const kira_vkmem_pool_t *pool,
    uint64_t alloc_id,
    kira_vkmem_alloc_t *out_alloc);

/* Collect current fragmentation, utilization, and granularity telemetry. */
kira_vkmem_status_t kira_vkmem_get_stats(
    const kira_vkmem_pool_t *pool,
    kira_vkmem_stats_t *out_stats);

/*
 * Verify all internal pool invariants: contiguous [0, total_size) coverage,
 * doubly-linked symmetry, zero uncoalesced adjacent free blocks, and zero
 * `bufferImageGranularity` page conflicts between adjacent BUFFER/IMAGE blocks.
 */
kira_vkmem_status_t kira_vkmem_validate(const kira_vkmem_pool_t *pool);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VK_MEM_H */
