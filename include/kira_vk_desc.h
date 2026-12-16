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

/*
 * Contract: kira_vkdesc_bindless_pack
 *   requires:   none.
 *   ensures:    packs 16-bit generation (upper) and 16-bit index (lower) into 32-bit handle.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vkdesc_bindless_handle_t kira_vkdesc_bindless_pack(
    uint16_t generation,
    uint16_t index)
{
    return ((uint32_t)generation << 16) | (uint32_t)index;
}

/*
 * Contract: kira_vkdesc_bindless_index
 *   requires:   none.
 *   ensures:    extracts lower 16-bit slot index from bindless handle.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint16_t kira_vkdesc_bindless_index(
    kira_vkdesc_bindless_handle_t handle)
{
    return (uint16_t)(handle & 0xFFFFu);
}

/*
 * Contract: kira_vkdesc_bindless_generation
 *   requires:   none.
 *   ensures:    extracts upper 16-bit generation from bindless handle.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint16_t kira_vkdesc_bindless_generation(
    kira_vkdesc_bindless_handle_t handle)
{
    return (uint16_t)((handle >> 16) & 0xFFFFu);
}

/* -------------------------------------------------------------------------
 * Descriptor Pool & Set Layout API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vkdesc_pool_init
 *   requires:   pool != NULL, config != NULL, config->max_sets > 0, total capacity > 0.
 *   ensures:    overflow-checks slot allocation and initializes descriptor pool state;
 *               returns KIRA_VKDESC_OK on success or error without leaking memory.
 *   terminates: always, in O(config->max_sets) steps.
 *   effects:    allocates pool->slots and pool->free_stack and mutates *pool.
 */
kira_vkdesc_status_t kira_vkdesc_pool_init(
    kira_vkdesc_pool_t *pool,
    const kira_vkdesc_pool_config_t *config);

/*
 * Contract: kira_vkdesc_pool_destroy
 *   requires:   none (safe on NULL or zeroed pool).
 *   ensures:    releases pool backing buffers via kira_huge_free and zeroes *pool.
 *   terminates: always (constant-time).
 *   effects:    frees backing memory and mutates *pool.
 */
void kira_vkdesc_pool_destroy(kira_vkdesc_pool_t *pool);

/*
 * Contract: kira_vkdesc_validate_layout
 *   requires:   layout != NULL, layout->bindings != NULL, layout->binding_count > 0.
 *   ensures:    verifies binding uniqueness, valid types/stages/flags, variable-count
 *               placement, and overflow-free per-type descriptor sums.
 *   terminates: always, in O(binding_count^2) steps.
 *   effects:    writes out_type_totals if non-NULL; no pool mutation.
 */
kira_vkdesc_status_t kira_vkdesc_validate_layout(
    const kira_vkdesc_set_layout_t *layout,
    uint32_t out_type_totals[KIRA_VKDESC_TYPE_COUNT]);

/*
 * Contract: kira_vkdesc_alloc_set
 *   requires:   pool != NULL && pool->initialized && layout != NULL && out_set != NULL.
 *   ensures:    atomically checks capacity and overflow before mutating pool state;
 *               returns generational set handle on KIRA_VKDESC_OK.
 *   terminates: always, in O(binding_count^2) steps.
 *   effects:    mutates *pool and *out_set.
 */
kira_vkdesc_status_t kira_vkdesc_alloc_set(
    kira_vkdesc_pool_t *pool,
    const kira_vkdesc_set_layout_t *layout,
    kira_vkdesc_set_handle_t *out_set);

/*
 * Contract: kira_vkdesc_free_set
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    validates handle generation/bounds and FREE_DESCRIPTOR_SET flag,
 *               returns descriptor counts, and bumps slot generation to prevent UAF.
 *   terminates: always (constant-time).
 *   effects:    mutates *pool on KIRA_VKDESC_OK.
 */
kira_vkdesc_status_t kira_vkdesc_free_set(
    kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set);

/*
 * Contract: kira_vkdesc_reset_pool
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    frees all sets, bumps slot generations, and restores per-type capacities.
 *   terminates: always, in O(max_sets) steps.
 *   effects:    resets pool allocations, free stack, and increments total_resets.
 */
kira_vkdesc_status_t kira_vkdesc_reset_pool(kira_vkdesc_pool_t *pool);

/*
 * Contract: kira_vkdesc_set_is_valid
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    returns true iff handle index is in-bounds, live, and generation matches.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vkdesc_set_is_valid(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set);

/*
 * Contract: kira_vkdesc_get_set_info
 *   requires:   pool != NULL && pool->initialized && out_info != NULL.
 *   ensures:    copies set descriptor counts and flags to *out_info on valid handle.
 *   terminates: always (constant-time).
 *   effects:    writes *out_info on KIRA_VKDESC_OK.
 */
kira_vkdesc_status_t kira_vkdesc_get_set_info(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set,
    kira_vkdesc_set_info_t *out_info);

/*
 * Contract: kira_vkdesc_pool_get_stats
 *   requires:   pool != NULL && pool->initialized && out_stats != NULL.
 *   ensures:    writes current pool capacity, usage, and counters to *out_stats.
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats.
 */
kira_vkdesc_status_t kira_vkdesc_pool_get_stats(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_pool_stats_t *out_stats);

/*
 * Contract: kira_vkdesc_pool_verify
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    verifies pool invariants (used <= capacity, active_sets + free_top == max_sets,
 *               per-type sums, and duplicate-free free stack); returns CORRUPTED on violation.
 *   terminates: always, in O(max_sets) steps.
 *   effects:    allocates/frees temporary bitmap if max_sets > 4096; read-only on pool.
 */
kira_vkdesc_status_t kira_vkdesc_pool_verify(const kira_vkdesc_pool_t *pool);

/* -------------------------------------------------------------------------
 * Bindless Generational Slot Table API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vkdesc_bindless_init
 *   requires:   table != NULL, 1 <= capacity <= KIRA_VKDESC_BINDLESS_MAX_SLOTS.
 *   ensures:    allocates and initializes generational bindless slot table.
 *   terminates: always, in O(capacity) steps.
 *   effects:    allocates table->slots and table->free_stack and mutates *table.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_init(
    kira_vkdesc_bindless_table_t *table,
    uint32_t capacity);

/*
 * Contract: kira_vkdesc_bindless_destroy
 *   requires:   none (safe on NULL or zeroed table).
 *   ensures:    releases bindless backing buffers via kira_huge_free and zeroes *table.
 *   terminates: always (constant-time).
 *   effects:    frees backing memory and mutates *table.
 */
void kira_vkdesc_bindless_destroy(kira_vkdesc_bindless_table_t *table);

/*
 * Contract: kira_vkdesc_bindless_alloc
 *   requires:   table != NULL && table->initialized && entry != NULL && out_handle != NULL.
 *   ensures:    allocates free slot if available and returns (generation << 16) | idx;
 *               returns CORRUPTED if free_stack index is out of bounds.
 *   terminates: always (constant-time).
 *   effects:    mutates *table and *out_handle.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_alloc(
    kira_vkdesc_bindless_table_t *table,
    const kira_vkdesc_bindless_entry_t *entry,
    kira_vkdesc_bindless_handle_t *out_handle);

/*
 * Contract: kira_vkdesc_bindless_free
 *   requires:   table != NULL && table->initialized.
 *   ensures:    rejects invalid or stale handles; frees slot and advances generation.
 *   terminates: always (constant-time).
 *   effects:    mutates *table.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_free(
    kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle);

/*
 * Contract: kira_vkdesc_bindless_is_valid
 *   requires:   table != NULL && table->initialized.
 *   ensures:    returns true iff bindless handle index is in-bounds, occupied, and gen matches.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vkdesc_bindless_is_valid(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle);

/*
 * Contract: kira_vkdesc_bindless_get
 *   requires:   table != NULL && table->initialized && out_entry != NULL.
 *   ensures:    copies entry to *out_entry for valid handle or returns STALE_HANDLE.
 *   terminates: always (constant-time).
 *   effects:    writes *out_entry on KIRA_VKDESC_OK.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_get(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle,
    kira_vkdesc_bindless_entry_t *out_entry);

/*
 * Contract: kira_vkdesc_bindless_update
 *   requires:   table != NULL && table->initialized && entry != NULL with valid type and resource_id.
 *   ensures:    updates live slot entry and per-type counters without underflow.
 *   terminates: always (constant-time).
 *   effects:    mutates slot entry, per_type_live, and total_updates.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_update(
    kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle,
    const kira_vkdesc_bindless_entry_t *entry);

/*
 * Contract: kira_vkdesc_bindless_reset
 *   requires:   table != NULL && table->initialized.
 *   ensures:    clears all live bindless slots, bumps generations, and restores free stack.
 *   terminates: always, in O(capacity) steps.
 *   effects:    mutates *table.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_reset(
    kira_vkdesc_bindless_table_t *table);

/*
 * Contract: kira_vkdesc_bindless_get_stats
 *   requires:   table != NULL && table->initialized && out_stats != NULL.
 *   ensures:    writes bindless capacity, live counts, and operation counters to *out_stats.
 *   terminates: always (constant-time).
 *   effects:    writes *out_stats.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_get_stats(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_stats_t *out_stats);

/*
 * Contract: kira_vkdesc_bindless_verify
 *   requires:   table != NULL && table->initialized.
 *   ensures:    verifies bindless invariants (live_slots + free_top == capacity, per-type
 *               counts, and duplicate-free free stack); returns CORRUPTED on violation.
 *   terminates: always, in O(capacity) steps.
 *   effects:    allocates/frees temporary bitmap if capacity > 4096; read-only on table.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_verify(
    const kira_vkdesc_bindless_table_t *table);

/* -------------------------------------------------------------------------
 * Diagnostic string helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vkdesc_type_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated descriptor type name.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vkdesc_type_name(kira_vkdesc_type_t type);

/*
 * Contract: kira_vkdesc_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated status diagnostic string.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vkdesc_status_str(kira_vkdesc_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VK_DESC_H */
