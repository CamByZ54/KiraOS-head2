/*
 * KiraOS v3.2.0 - Vulkan Bindless Descriptor Pool & Generational Slot Allocator
 *
 * Production-grade C11 descriptor management subsystem for KiraOS gaming:
 *   - Descriptor pool (`kira_vkdesc_pool_t`) with per-type capacity budgets
 *     (`UNIFORM_BUFFER`, `STORAGE_BUFFER`, `COMBINED_IMAGE_SAMPLER`,
 *     `STORAGE_IMAGE`, `ACCEL_STRUCT`) and `max_sets`.
 *   - Set layout validator & allocator (`kira_vkdesc_validate_layout`,
 *     `kira_vkdesc_alloc_set`, `kira_vkdesc_free_set`,
 *     `kira_vkdesc_reset_pool`) enforcing atomic all-or-nothing budget
 *     deduction so partial descriptor leaks cannot occur on exhaustion.
 *   - Bindless generational resource-slot table (`kira_vkdesc_bindless_table_t`)
 *     packing `(generation << 16) | index` 32-bit GPU handles to detect
 *     stale, double-freed, and ABA use-after-free texture/buffer handles
 *     in O(1) time.
 */

#ifndef KIRA_VK_DESC_H
#define KIRA_VK_DESC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Sentinel handles */
#define KIRA_VKDESC_SET_INVALID      ((uint64_t)0u)
#define KIRA_VKDESC_BINDLESS_INVALID ((uint32_t)0u)

/* Maximum bindless slots representable in 16-bit index space */
#define KIRA_VKDESC_BINDLESS_MAX_SLOTS 65535u

/* Status / error codes */
typedef enum {
    KIRA_VKDESC_OK = 0,
    KIRA_VKDESC_ERR_INVALID_ARG = -1,
    KIRA_VKDESC_ERR_INVALID_LAYOUT = -2,
    KIRA_VKDESC_ERR_OUT_OF_POOL_MEMORY = -3,
    KIRA_VKDESC_ERR_MAX_SETS_REACHED = -4,
    KIRA_VKDESC_ERR_FREE_NOT_ALLOWED = -5,
    KIRA_VKDESC_ERR_INVALID_HANDLE = -6,
    KIRA_VKDESC_ERR_STALE_HANDLE = -7,
    KIRA_VKDESC_ERR_TABLE_FULL = -8,
    KIRA_VKDESC_ERR_UNSUPPORTED_FLAGS = -9,
    KIRA_VKDESC_ERR_OVERFLOW = -10,
    KIRA_VKDESC_ERR_HOST_OOM = -11,
    KIRA_VKDESC_ERR_CORRUPTED = -12
} kira_vkdesc_status_t;

/* Supported Vulkan descriptor types */
typedef enum {
    KIRA_VKDESC_TYPE_UNIFORM_BUFFER         = 0,
    KIRA_VKDESC_TYPE_STORAGE_BUFFER         = 1,
    KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER = 2,
    KIRA_VKDESC_TYPE_STORAGE_IMAGE          = 3,
    KIRA_VKDESC_TYPE_ACCEL_STRUCT           = 4,
    KIRA_VKDESC_TYPE_COUNT                  = 5
} kira_vkdesc_type_t;

/* Descriptor pool creation flags (bitmask) */
typedef enum {
    KIRA_VKDESC_POOL_NONE                = 0u,
    KIRA_VKDESC_POOL_FREE_DESCRIPTOR_SET = (1u << 0),
    KIRA_VKDESC_POOL_UPDATE_AFTER_BIND   = (1u << 1)
} kira_vkdesc_pool_flags_t;

/* Descriptor set layout binding flags (bitmask) */
typedef enum {
    KIRA_VKDESC_BINDING_NONE              = 0u,
    KIRA_VKDESC_BINDING_UPDATE_AFTER_BIND = (1u << 0),
    KIRA_VKDESC_BINDING_PARTIALLY_BOUND   = (1u << 1),
    KIRA_VKDESC_BINDING_VARIABLE_COUNT    = (1u << 2)
} kira_vkdesc_binding_flags_t;

/* Shader stage visibility flags (bitmask) */
typedef enum {
    KIRA_VKDESC_STAGE_NONE         = 0u,
    KIRA_VKDESC_STAGE_VERTEX       = (1u << 0),
    KIRA_VKDESC_STAGE_FRAGMENT     = (1u << 1),
    KIRA_VKDESC_STAGE_COMPUTE      = (1u << 2),
    KIRA_VKDESC_STAGE_RAYGEN       = (1u << 3),
    KIRA_VKDESC_STAGE_CLOSEST_HIT  = (1u << 4),
    KIRA_VKDESC_STAGE_ALL_GRAPHICS = (1u << 0) | (1u << 1),
    KIRA_VKDESC_STAGE_ALL          = 0x1Fu
} kira_vkdesc_stage_flags_t;

/* Opaque-style generational handles */
typedef uint64_t kira_vkdesc_set_handle_t;
typedef uint32_t kira_vkdesc_bindless_handle_t;

/* Single descriptor set layout binding */
typedef struct {
    uint32_t           binding;
    kira_vkdesc_type_t type;
    uint32_t           descriptor_count;
    uint32_t           stage_flags;
    uint32_t           binding_flags;
} kira_vkdesc_binding_t;

/* Descriptor set layout description */
typedef struct {
    const kira_vkdesc_binding_t *bindings;
    uint32_t                     binding_count;
    uint32_t                     flags;
} kira_vkdesc_set_layout_t;

/* Descriptor pool configuration */
typedef struct {
    uint32_t max_sets;
    uint32_t capacity[KIRA_VKDESC_TYPE_COUNT];
    uint32_t flags;
} kira_vkdesc_pool_config_t;

/* Read-only snapshot of an allocated descriptor set */
typedef struct {
    kira_vkdesc_set_handle_t handle;
    uint32_t                 counts[KIRA_VKDESC_TYPE_COUNT];
    uint32_t                 total_descriptors;
    uint32_t                 binding_count;
    bool                     update_after_bind;
} kira_vkdesc_set_info_t;

/* Descriptor pool telemetry */
typedef struct {
    uint32_t max_sets;
    uint32_t active_sets;
    uint32_t free_sets;
    uint32_t capacity[KIRA_VKDESC_TYPE_COUNT];
    uint32_t used[KIRA_VKDESC_TYPE_COUNT];
    uint32_t remaining[KIRA_VKDESC_TYPE_COUNT];
    uint64_t total_allocs;
    uint64_t total_frees;
    uint64_t total_resets;
    uint64_t failed_allocs;
    uint32_t pool_epoch;
} kira_vkdesc_pool_stats_t;

/* Internal descriptor set slot record */
typedef struct kira_vkdesc_set_slot kira_vkdesc_set_slot_t;

/* Descriptor pool state */
typedef struct {
    uint32_t                max_sets;
    uint32_t                active_sets;
    uint32_t                flags;
    uint32_t                capacity[KIRA_VKDESC_TYPE_COUNT];
    uint32_t                used[KIRA_VKDESC_TYPE_COUNT];
    uint64_t                total_allocs;
    uint64_t                total_frees;
    uint64_t                total_resets;
    uint64_t                failed_allocs;
    uint32_t                pool_epoch;
    kira_vkdesc_set_slot_t *slots;
    uint32_t               *free_stack;
    kira_huge_buf_t         slots_buf;
    kira_huge_buf_t         free_stack_buf;
    uint32_t                free_top;
    bool                    initialized;
} kira_vkdesc_pool_t;

/* Bindless resource descriptor payload stored in a generational slot */
typedef struct {
    kira_vkdesc_type_t type;
    uint64_t           gpu_resource_id;
    uint64_t           sampler_id;
    uint32_t           flags;
} kira_vkdesc_bindless_entry_t;

/* Bindless table telemetry */
typedef struct {
    uint32_t capacity;
    uint32_t live_slots;
    uint32_t free_slots;
    uint32_t per_type_live[KIRA_VKDESC_TYPE_COUNT];
    uint64_t total_allocs;
    uint64_t total_frees;
    uint64_t total_updates;
    uint64_t total_resets;
    uint64_t stale_checks;
} kira_vkdesc_bindless_stats_t;

/* Internal bindless slot record */
typedef struct kira_vkdesc_bindless_slot kira_vkdesc_bindless_slot_t;

/* Bindless generational slot table */
typedef struct {
    uint32_t                     capacity;
    uint32_t                     live_slots;
    uint32_t                     per_type_live[KIRA_VKDESC_TYPE_COUNT];
    uint64_t                     total_allocs;
    uint64_t                     total_frees;
    uint64_t                     total_updates;
    uint64_t                     total_resets;
    uint64_t                     stale_checks;
    kira_vkdesc_bindless_slot_t *slots;
    uint16_t                    *free_stack;
    kira_huge_buf_t              slots_buf;
    kira_huge_buf_t              free_stack_buf;
    uint32_t                     free_top;
    bool                         initialized;
} kira_vkdesc_bindless_table_t;

/* -------------------------------------------------------------------------
 * Bindless handle packing helpers: (generation << 16) | index
 * Generation 0 is reserved so a valid handle is never 0.
 * ------------------------------------------------------------------------- */

static inline kira_vkdesc_bindless_handle_t kira_vkdesc_bindless_pack(
    uint16_t generation,
    uint16_t index)
{
    return ((uint32_t)generation << 16) | (uint32_t)index;
}

static inline uint16_t kira_vkdesc_bindless_index(
    kira_vkdesc_bindless_handle_t handle)
{
    return (uint16_t)(handle & 0xFFFFu);
}

static inline uint16_t kira_vkdesc_bindless_generation(
    kira_vkdesc_bindless_handle_t handle)
{
    return (uint16_t)((handle >> 16) & 0xFFFFu);
}

/* -------------------------------------------------------------------------
 * Descriptor Pool & Set Layout API
 * ------------------------------------------------------------------------- */

kira_vkdesc_status_t kira_vkdesc_pool_init(
    kira_vkdesc_pool_t *pool,
    const kira_vkdesc_pool_config_t *config);

void kira_vkdesc_pool_destroy(kira_vkdesc_pool_t *pool);

kira_vkdesc_status_t kira_vkdesc_validate_layout(
    const kira_vkdesc_set_layout_t *layout,
    uint32_t out_type_totals[KIRA_VKDESC_TYPE_COUNT]);

kira_vkdesc_status_t kira_vkdesc_alloc_set(
    kira_vkdesc_pool_t *pool,
    const kira_vkdesc_set_layout_t *layout,
    kira_vkdesc_set_handle_t *out_set);

kira_vkdesc_status_t kira_vkdesc_free_set(
    kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set);

kira_vkdesc_status_t kira_vkdesc_reset_pool(kira_vkdesc_pool_t *pool);

bool kira_vkdesc_set_is_valid(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set);

kira_vkdesc_status_t kira_vkdesc_get_set_info(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set,
    kira_vkdesc_set_info_t *out_info);

kira_vkdesc_status_t kira_vkdesc_pool_get_stats(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_pool_stats_t *out_stats);

kira_vkdesc_status_t kira_vkdesc_pool_verify(const kira_vkdesc_pool_t *pool);

/* -------------------------------------------------------------------------
 * Bindless Generational Slot Table API
 * ------------------------------------------------------------------------- */

kira_vkdesc_status_t kira_vkdesc_bindless_init(
    kira_vkdesc_bindless_table_t *table,
    uint32_t capacity);

void kira_vkdesc_bindless_destroy(kira_vkdesc_bindless_table_t *table);

kira_vkdesc_status_t kira_vkdesc_bindless_alloc(
    kira_vkdesc_bindless_table_t *table,
    const kira_vkdesc_bindless_entry_t *entry,
    kira_vkdesc_bindless_handle_t *out_handle);

kira_vkdesc_status_t kira_vkdesc_bindless_free(
    kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle);

bool kira_vkdesc_bindless_is_valid(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle);

kira_vkdesc_status_t kira_vkdesc_bindless_get(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle,
    kira_vkdesc_bindless_entry_t *out_entry);

kira_vkdesc_status_t kira_vkdesc_bindless_update(
    kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle,
    const kira_vkdesc_bindless_entry_t *entry);

kira_vkdesc_status_t kira_vkdesc_bindless_reset(
    kira_vkdesc_bindless_table_t *table);

kira_vkdesc_status_t kira_vkdesc_bindless_get_stats(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_stats_t *out_stats);

kira_vkdesc_status_t kira_vkdesc_bindless_verify(
    const kira_vkdesc_bindless_table_t *table);

/* -------------------------------------------------------------------------
 * Diagnostic string helpers
 * ------------------------------------------------------------------------- */

const char *kira_vkdesc_type_name(kira_vkdesc_type_t type);
const char *kira_vkdesc_status_str(kira_vkdesc_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VK_DESC_H */
