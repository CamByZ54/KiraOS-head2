/*
 * KiraOS v3.2.0 - Vulkan Bindless Descriptor Pool & Generational Slot Allocator
 *
 * Implementation of:
 *   1. Per-type Vulkan descriptor pool with atomic all-or-nothing layout
 *      budget deduction, set-level free (when enabled), and O(N) pool reset.
 *   2. Bindless generational resource-slot table packing
 *      `(generation << 16) | index` handles for O(1) allocation, free,
 *      in-place update-after-bind, and stale/use-after-free detection.
 */

#include "kira_vk_desc.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal types & helper routines
 * ------------------------------------------------------------------------- */

struct kira_vkdesc_set_slot {
    uint32_t generation;
    uint32_t counts[KIRA_VKDESC_TYPE_COUNT];
    uint32_t total_descriptors;
    uint32_t binding_count;
    bool     occupied;
    bool     update_after_bind;
};

struct kira_vkdesc_bindless_slot {
    uint16_t                     generation;
    bool                         occupied;
    kira_vkdesc_bindless_entry_t entry;
};

/*
 * Contract: kira_vkdesc_set_pack
 *   requires:   none.
 *   ensures:    packs 32-bit generation (upper) and 32-bit index (lower) into 64-bit handle.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline kira_vkdesc_set_handle_t kira_vkdesc_set_pack(
    uint32_t generation,
    uint32_t index)
{
    return ((uint64_t)generation << 32) | (uint64_t)index;
}

/*
 * Contract: kira_vkdesc_set_index
 *   requires:   none.
 *   ensures:    extracts lower 32-bit slot index from handle.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkdesc_set_index(kira_vkdesc_set_handle_t handle)
{
    return (uint32_t)(handle & 0xFFFFFFFFu);
}

/*
 * Contract: kira_vkdesc_set_generation
 *   requires:   none.
 *   ensures:    extracts upper 32-bit generation from handle.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkdesc_set_generation(
    kira_vkdesc_set_handle_t handle)
{
    return (uint32_t)((handle >> 32) & 0xFFFFFFFFu);
}

/*
 * Contract: kira_vkdesc_next_gen32
 *   requires:   none.
 *   ensures:    advances 32-bit generation counter, wrapping past 0 to 1.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkdesc_next_gen32(uint32_t gen)
{
    return (gen == UINT32_MAX) ? 1u : (gen + 1u);
}

/*
 * Contract: kira_vkdesc_next_gen16
 *   requires:   none.
 *   ensures:    advances 16-bit generation counter, wrapping past 0 to 1.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint16_t kira_vkdesc_next_gen16(uint16_t gen)
{
    return (gen == UINT16_MAX) ? 1u : (uint16_t)(gen + 1u);
}

/*
 * Contract: kira_vkdesc_type_valid
 *   requires:   none.
 *   ensures:    returns true iff type is within [0, KIRA_VKDESC_TYPE_COUNT).
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline bool kira_vkdesc_type_valid(kira_vkdesc_type_t type)
{
    return (type >= KIRA_VKDESC_TYPE_UNIFORM_BUFFER) &&
           (type < KIRA_VKDESC_TYPE_COUNT);
}

/* -------------------------------------------------------------------------
 * Descriptor Pool & Set Layout Implementation
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vkdesc_pool_init
 *   requires:   pool != NULL, config != NULL, config->max_sets > 0, total capacity > 0.
 *   ensures:    overflow-checks slot allocation and initializes descriptor pool state;
 *               returns KIRA_VKDESC_OK on success or error without leaking memory.
 *   terminates: always, in O(config->max_sets) time.
 *   effects:    allocates pool->slots and pool->free_stack and mutates *pool.
 */
kira_vkdesc_status_t kira_vkdesc_pool_init(
    kira_vkdesc_pool_t *pool,
    const kira_vkdesc_pool_config_t *config)
{
    if (!pool || !config) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (config->max_sets == 0u) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    const uint32_t known_pool_flags =
        KIRA_VKDESC_POOL_FREE_DESCRIPTOR_SET |
        KIRA_VKDESC_POOL_UPDATE_AFTER_BIND;
    if ((config->flags & ~known_pool_flags) != 0u) {
        return KIRA_VKDESC_ERR_UNSUPPORTED_FLAGS;
    }

    uint64_t total_capacity = 0u;
    for (uint32_t i = 0u; i < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++i) {
        total_capacity += (uint64_t)config->capacity[i];
    }
    if (total_capacity == 0u) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    size_t max_sets_sz = (size_t)config->max_sets;
    if (max_sets_sz > SIZE_MAX / sizeof(kira_vkdesc_set_slot_t) ||
        max_sets_sz > SIZE_MAX / sizeof(uint32_t)) {
        return KIRA_VKDESC_ERR_OVERFLOW;
    }

    memset(pool, 0, sizeof(*pool));

    size_t slots_bytes = max_sets_sz * sizeof(kira_vkdesc_set_slot_t);
    if (!kira_huge_alloc(slots_bytes, true, &pool->slots_buf) ||
        !kira_huge_truss_buf_valid(&pool->slots_buf, slots_bytes)) {
        kira_huge_free(&pool->slots_buf);
        return KIRA_VKDESC_ERR_HOST_OOM;
    }
    pool->slots = (kira_vkdesc_set_slot_t *)pool->slots_buf.ptr;

    size_t stack_bytes = max_sets_sz * sizeof(uint32_t);
    if (!kira_huge_alloc(stack_bytes, true, &pool->free_stack_buf) ||
        !kira_huge_truss_buf_valid(&pool->free_stack_buf, stack_bytes)) {
        kira_huge_free(&pool->free_stack_buf);
        kira_huge_free(&pool->slots_buf);
        pool->slots = NULL;
        return KIRA_VKDESC_ERR_HOST_OOM;
    }
    pool->free_stack = (uint32_t *)pool->free_stack_buf.ptr;

    pool->max_sets = config->max_sets;
    pool->flags = config->flags;
    pool->pool_epoch = 1u;
    for (uint32_t i = 0u; i < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++i) {
        pool->capacity[i] = config->capacity[i];
        pool->used[i] = 0u;
    }

    /* Populate free stack so slot 0 is allocated first. */
    for (uint32_t i = 0u; i < config->max_sets; ++i) {
        pool->slots[i].generation = 1u;
        pool->slots[i].occupied = false;
        pool->free_stack[i] = config->max_sets - 1u - i;
    }
    pool->free_top = config->max_sets;
    pool->initialized = true;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_pool_destroy
 *   requires:   none (safe on NULL or zeroed pool).
 *   ensures:    releases pool slot/free-stack backing memory and zeroes *pool.
 *   terminates: always (constant-time).
 *   effects:    frees backing buffers via kira_huge_free and mutates *pool.
 */
void kira_vkdesc_pool_destroy(kira_vkdesc_pool_t *pool)
{
    if (!pool) {
        return;
    }
    kira_huge_free(&pool->slots_buf);
    kira_huge_free(&pool->free_stack_buf);
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_vkdesc_hash_u32
 *   requires:   none.
 *   ensures:    returns 32-bit avalanche mix of x for open-addressed probing.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t kira_vkdesc_hash_u32(uint32_t x)
{
    x ^= x >> 16u;
    x *= 0x7FEB352Du;
    x ^= x >> 15u;
    x *= 0x846CA68Bu;
    x ^= x >> 16u;
    return x;
}

/*
 * Contract: kira_vkdesc_validate_layout
 *   requires:   layout != NULL, layout->bindings != NULL, layout->binding_count > 0.
 *   ensures:    verifies binding uniqueness, valid types/stages/flags, variable-count
 *               placement, and overflow-free per-type descriptor sums.
 *   terminates: always, in O(binding_count) expected time (bitset for bindings < 4096,
 *               open-addressed hash-set fallback for bindings >= 4096).
 *   effects:    writes out_type_totals if non-NULL; may transiently allocate and free
 *               a hash buffer via kira_huge_alloc when binding_count > 128 and any
 *               binding >= 4096; no pool mutation.
 */
kira_vkdesc_status_t kira_vkdesc_validate_layout(
    const kira_vkdesc_set_layout_t *layout,
    uint32_t out_type_totals[KIRA_VKDESC_TYPE_COUNT])
{
    if (out_type_totals) {
        memset(out_type_totals, 0, sizeof(uint32_t) * KIRA_VKDESC_TYPE_COUNT);
    }
    if (!layout || !layout->bindings || layout->binding_count == 0u) {
        return KIRA_VKDESC_ERR_INVALID_LAYOUT;
    }

    const uint32_t known_binding_flags =
        KIRA_VKDESC_BINDING_UPDATE_AFTER_BIND |
        KIRA_VKDESC_BINDING_PARTIALLY_BOUND |
        KIRA_VKDESC_BINDING_VARIABLE_COUNT;
    const uint32_t known_stages = KIRA_VKDESC_STAGE_ALL;

    uint32_t totals[KIRA_VKDESC_TYPE_COUNT];
    memset(totals, 0, sizeof(totals));

    /* O(B) duplicate-binding tracking:
     * - Fast path: 4096-bit stack bitset (512 B) covers bindings 0..4095.
     * - Fallback for bindings >= 4096: open-addressed hash set using stack
     *   storage (256 slots, ~1 KiB) for binding_count <= 128, or lazy
     *   kira_huge_alloc for larger layouts. Total stack frame < 2 KiB. */
    uint64_t seen_bits[64];
    memset(seen_bits, 0, sizeof(seen_bits));

    uint32_t stack_ht_keys[256];
    uint64_t stack_ht_used[4];
    bool stack_ht_inited = false;

    kira_huge_buf_t ht_buf;
    memset(&ht_buf, 0, sizeof(ht_buf));
    uint32_t *ht_keys = NULL;
    uint64_t *ht_used_bits = NULL;
    uint32_t ht_cap = 0u;

    uint32_t max_binding_num = 0u;
    bool has_variable_count = false;
    uint32_t variable_count_binding = 0u;
    uint32_t grand_total = 0u;
    kira_vkdesc_status_t st = KIRA_VKDESC_OK;

    for (uint32_t i = 0u; i < layout->binding_count; ++i) {
        const kira_vkdesc_binding_t *b = &layout->bindings[i];

        if (!kira_vkdesc_type_valid(b->type)) {
            st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
            goto cleanup;
        }
        if (b->descriptor_count == 0u) {
            st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
            goto cleanup;
        }
        if (b->stage_flags == 0u || (b->stage_flags & ~known_stages) != 0u) {
            st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
            goto cleanup;
        }
        if ((b->binding_flags & ~known_binding_flags) != 0u) {
            st = KIRA_VKDESC_ERR_UNSUPPORTED_FLAGS;
            goto cleanup;
        }

        /* Duplicate binding number check in O(1) expected time */
        if (b->binding < 4096u) {
            uint32_t word = b->binding >> 6u;
            uint64_t bit = (uint64_t)1u << (b->binding & 63u);
            if ((seen_bits[word] & bit) != 0u) {
                st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
                goto cleanup;
            }
            seen_bits[word] |= bit;
        } else {
            if (!ht_keys) {
                if (layout->binding_count <= 128u) {
                    if (!stack_ht_inited) {
                        memset(stack_ht_used, 0, sizeof(stack_ht_used));
                        stack_ht_inited = true;
                    }
                    ht_keys = stack_ht_keys;
                    ht_used_bits = stack_ht_used;
                    ht_cap = 256u;
                } else {
                    if (layout->binding_count > (UINT32_MAX / 4u)) {
                        st = KIRA_VKDESC_ERR_OVERFLOW;
                        goto cleanup;
                    }
                    uint32_t need = layout->binding_count * 2u;
                    uint32_t cap = 256u;
                    while (cap < need) {
                        cap <<= 1u;
                    }
                    size_t cap_sz = (size_t)cap;
                    if (cap_sz > SIZE_MAX / sizeof(uint32_t) ||
                        (cap_sz / 64u) > SIZE_MAX / sizeof(uint64_t)) {
                        st = KIRA_VKDESC_ERR_OVERFLOW;
                        goto cleanup;
                    }
                    size_t keys_bytes = cap_sz * sizeof(uint32_t);
                    size_t bits_bytes = (cap_sz / 64u) * sizeof(uint64_t);
                    if (keys_bytes > SIZE_MAX - bits_bytes) {
                        st = KIRA_VKDESC_ERR_OVERFLOW;
                        goto cleanup;
                    }
                    size_t total_bytes = keys_bytes + bits_bytes;
                    if (!kira_huge_alloc(total_bytes, true, &ht_buf) ||
                        !kira_huge_truss_buf_valid(&ht_buf, total_bytes)) {
                        kira_huge_free(&ht_buf);
                        st = KIRA_VKDESC_ERR_HOST_OOM;
                        goto cleanup;
                    }
                    ht_keys = (uint32_t *)ht_buf.ptr;
                    ht_used_bits = (uint64_t *)((uint8_t *)ht_buf.ptr + keys_bytes);
                    memset(ht_used_bits, 0, bits_bytes);
                    ht_cap = cap;
                }
            }

            uint32_t mask = ht_cap - 1u;
            uint32_t idx = kira_vkdesc_hash_u32(b->binding) & mask;
            for (;;) {
                uint32_t u_word = idx >> 6u;
                uint64_t u_bit = (uint64_t)1u << (idx & 63u);
                if ((ht_used_bits[u_word] & u_bit) == 0u) {
                    ht_used_bits[u_word] |= u_bit;
                    ht_keys[idx] = b->binding;
                    break;
                }
                if (ht_keys[idx] == b->binding) {
                    st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
                    goto cleanup;
                }
                idx = (idx + 1u) & mask;
            }
        }

        if (b->binding > max_binding_num) {
            max_binding_num = b->binding;
        }

        if ((b->binding_flags & KIRA_VKDESC_BINDING_VARIABLE_COUNT) != 0u) {
            if (has_variable_count) {
                /* Vulkan spec: at most one VARIABLE_DESCRIPTOR_COUNT binding */
                st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
                goto cleanup;
            }
            has_variable_count = true;
            variable_count_binding = b->binding;
        }

        /* Checked addition per descriptor type and across all bindings */
        if (b->descriptor_count > UINT32_MAX - totals[b->type] ||
            b->descriptor_count > UINT32_MAX - grand_total) {
            st = KIRA_VKDESC_ERR_OVERFLOW;
            goto cleanup;
        }
        totals[b->type] += b->descriptor_count;
        grand_total += b->descriptor_count;
    }

    /* Vulkan spec: VARIABLE_DESCRIPTOR_COUNT must be the highest binding */
    if (has_variable_count && variable_count_binding != max_binding_num) {
        st = KIRA_VKDESC_ERR_INVALID_LAYOUT;
        goto cleanup;
    }

    if (out_type_totals) {
        memcpy(out_type_totals, totals, sizeof(totals));
    }

cleanup:
    if (ht_buf.ptr) {
        kira_huge_free(&ht_buf);
    }
    return st;
}

/*
 * Contract: kira_vkdesc_alloc_set
 *   requires:   pool != NULL && pool->initialized && layout != NULL && out_set != NULL.
 *   ensures:    atomically checks capacity and overflow before mutating pool state;
 *               returns generational set handle on KIRA_VKDESC_OK.
 *   terminates: always, in O(binding_count) expected time.
 *   effects:    mutates *pool and *out_set.
 */
kira_vkdesc_status_t kira_vkdesc_alloc_set(
    kira_vkdesc_pool_t *pool,
    const kira_vkdesc_set_layout_t *layout,
    kira_vkdesc_set_handle_t *out_set)
{
    if (!pool || !pool->initialized || !pool->slots || !pool->free_stack ||
        !layout || !out_set) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }
    *out_set = KIRA_VKDESC_SET_INVALID;

    uint32_t required[KIRA_VKDESC_TYPE_COUNT];
    kira_vkdesc_status_t st = kira_vkdesc_validate_layout(layout, required);
    if (st != KIRA_VKDESC_OK) {
        pool->failed_allocs++;
        return st;
    }

    /* Check UPDATE_AFTER_BIND compatibility */
    bool needs_uab = false;
    for (uint32_t i = 0u; i < layout->binding_count; ++i) {
        if ((layout->bindings[i].binding_flags &
             KIRA_VKDESC_BINDING_UPDATE_AFTER_BIND) != 0u) {
            needs_uab = true;
            break;
        }
    }
    if (needs_uab &&
        (pool->flags & KIRA_VKDESC_POOL_UPDATE_AFTER_BIND) == 0u) {
        pool->failed_allocs++;
        return KIRA_VKDESC_ERR_UNSUPPORTED_FLAGS;
    }

    /* Phase 1: Atomic pre-flight check (sets + all descriptor types).
     * Zero pool state is mutated until every requirement is verified. */
    if (pool->active_sets >= pool->max_sets || pool->free_top == 0u) {
        pool->failed_allocs++;
        return KIRA_VKDESC_ERR_MAX_SETS_REACHED;
    }

    uint32_t total_descs = 0u;
    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        if (pool->used[t] > pool->capacity[t]) {
            pool->failed_allocs++;
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        uint32_t remaining = pool->capacity[t] - pool->used[t];
        if (required[t] > remaining) {
            pool->failed_allocs++;
            return KIRA_VKDESC_ERR_OUT_OF_POOL_MEMORY;
        }
        if (required[t] > UINT32_MAX - pool->used[t] ||
            required[t] > UINT32_MAX - total_descs) {
            pool->failed_allocs++;
            return KIRA_VKDESC_ERR_OVERFLOW;
        }
        total_descs += required[t];
    }

    /* Phase 2: Commit deduction and claim slot atomically. */
    uint32_t slot_idx = pool->free_stack[pool->free_top - 1u];
    if (slot_idx >= pool->max_sets) {
        pool->failed_allocs++;
        return KIRA_VKDESC_ERR_CORRUPTED;
    }
    pool->free_top--;
    kira_vkdesc_set_slot_t *slot = &pool->slots[slot_idx];

    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        pool->used[t] += required[t];
        slot->counts[t] = required[t];
    }

    slot->total_descriptors = total_descs;
    slot->binding_count = layout->binding_count;
    slot->update_after_bind = needs_uab;
    slot->occupied = true;

    pool->active_sets++;
    pool->total_allocs++;

    *out_set = kira_vkdesc_set_pack(slot->generation, slot_idx);
    return KIRA_VKDESC_OK;
}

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
    kira_vkdesc_set_handle_t set)
{
    if (!pool || !pool->initialized || !pool->slots || !pool->free_stack) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if ((pool->flags & KIRA_VKDESC_POOL_FREE_DESCRIPTOR_SET) == 0u) {
        return KIRA_VKDESC_ERR_FREE_NOT_ALLOWED;
    }

    if (set == KIRA_VKDESC_SET_INVALID) {
        return KIRA_VKDESC_ERR_INVALID_HANDLE;
    }

    uint32_t idx = kira_vkdesc_set_index(set);
    uint32_t gen = kira_vkdesc_set_generation(set);
    if (gen == 0u || idx >= pool->max_sets) {
        return KIRA_VKDESC_ERR_INVALID_HANDLE;
    }

    kira_vkdesc_set_slot_t *slot = &pool->slots[idx];
    if (!slot->occupied || slot->generation != gen) {
        return KIRA_VKDESC_ERR_STALE_HANDLE;
    }

    if (pool->free_top >= pool->max_sets || pool->active_sets == 0u) {
        return KIRA_VKDESC_ERR_CORRUPTED;
    }
    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        if (slot->counts[t] > pool->used[t]) {
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
    }

    /* Return all descriptors to the pool */
    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        pool->used[t] -= slot->counts[t];
        slot->counts[t] = 0u;
    }

    slot->total_descriptors = 0u;
    slot->binding_count = 0u;
    slot->update_after_bind = false;
    slot->occupied = false;
    slot->generation = kira_vkdesc_next_gen32(slot->generation);

    pool->free_stack[pool->free_top++] = idx;
    pool->active_sets--;
    pool->total_frees++;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_reset_pool
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    frees all sets, bumps slot generations, and restores per-type capacities.
 *   terminates: always, in O(max_sets) steps.
 *   effects:    resets pool allocations, free stack, and increments total_resets.
 */
kira_vkdesc_status_t kira_vkdesc_reset_pool(kira_vkdesc_pool_t *pool)
{
    if (!pool || !pool->initialized || !pool->slots || !pool->free_stack) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    for (uint32_t i = 0u; i < pool->max_sets; ++i) {
        kira_vkdesc_set_slot_t *slot = &pool->slots[i];
        if (slot->occupied) {
            slot->occupied = false;
            slot->total_descriptors = 0u;
            slot->binding_count = 0u;
            slot->update_after_bind = false;
            memset(slot->counts, 0, sizeof(slot->counts));
            slot->generation = kira_vkdesc_next_gen32(slot->generation);
        }
        pool->free_stack[i] = pool->max_sets - 1u - i;
    }

    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        pool->used[t] = 0u;
    }

    pool->active_sets = 0u;
    pool->free_top = pool->max_sets;
    pool->pool_epoch = kira_vkdesc_next_gen32(pool->pool_epoch);
    pool->total_resets++;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_set_is_valid
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    returns true iff handle index is in-bounds, live, and generation matches.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vkdesc_set_is_valid(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set)
{
    if (!pool || !pool->initialized || !pool->slots ||
        set == KIRA_VKDESC_SET_INVALID) {
        return false;
    }
    uint32_t idx = kira_vkdesc_set_index(set);
    uint32_t gen = kira_vkdesc_set_generation(set);
    if (gen == 0u || idx >= pool->max_sets) {
        return false;
    }
    const kira_vkdesc_set_slot_t *slot = &pool->slots[idx];
    return slot->occupied && (slot->generation == gen);
}

/*
 * Contract: kira_vkdesc_get_set_info
 *   requires:   pool != NULL && pool->initialized && out_info != NULL.
 *   ensures:    populates *out_info for valid handle or returns STALE_HANDLE.
 *   terminates: always (constant-time).
 *   effects:    writes *out_info on OK.
 */
kira_vkdesc_status_t kira_vkdesc_get_set_info(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_set_handle_t set,
    kira_vkdesc_set_info_t *out_info)
{
    if (out_info) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (!pool || !pool->initialized || !out_info) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }
    if (!kira_vkdesc_set_is_valid(pool, set)) {
        return KIRA_VKDESC_ERR_STALE_HANDLE;
    }

    uint32_t idx = kira_vkdesc_set_index(set);
    const kira_vkdesc_set_slot_t *slot = &pool->slots[idx];

    memset(out_info, 0, sizeof(*out_info));
    out_info->handle = set;
    memcpy(out_info->counts, slot->counts, sizeof(slot->counts));
    out_info->total_descriptors = slot->total_descriptors;
    out_info->binding_count = slot->binding_count;
    out_info->update_after_bind = slot->update_after_bind;
    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_pool_get_stats
 *   requires:   pool != NULL && pool->initialized && out_stats != NULL.
 *   ensures:    writes current pool statistics and per-type remaining counts.
 *   terminates: always, in O(KIRA_VKDESC_TYPE_COUNT) steps.
 *   effects:    writes *out_stats.
 */
kira_vkdesc_status_t kira_vkdesc_pool_get_stats(
    const kira_vkdesc_pool_t *pool,
    kira_vkdesc_pool_stats_t *out_stats)
{
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!pool || !pool->initialized || !out_stats) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }
    out_stats->max_sets = pool->max_sets;
    out_stats->active_sets = pool->active_sets;
    out_stats->free_sets = (pool->active_sets <= pool->max_sets)
                               ? (pool->max_sets - pool->active_sets)
                               : 0u;
    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        out_stats->capacity[t] = pool->capacity[t];
        out_stats->used[t] = pool->used[t];
        out_stats->remaining[t] = (pool->used[t] <= pool->capacity[t])
                                      ? (pool->capacity[t] - pool->used[t])
                                      : 0u;
    }
    out_stats->total_allocs = pool->total_allocs;
    out_stats->total_frees = pool->total_frees;
    out_stats->total_resets = pool->total_resets;
    out_stats->failed_allocs = pool->failed_allocs;
    out_stats->pool_epoch = pool->pool_epoch;
    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_pool_verify
 *   requires:   pool != NULL && pool->initialized.
 *   ensures:    returns OK iff live_sets, free_stack, and per-type budgets are consistent.
 *   terminates: always, in O(max_sets) steps.
 *   effects:    none (pure).
 */
kira_vkdesc_status_t kira_vkdesc_pool_verify(const kira_vkdesc_pool_t *pool)
{
    if (!pool || !pool->initialized || !pool->slots || !pool->free_stack) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (pool->active_sets > pool->max_sets ||
        pool->free_top > pool->max_sets ||
        pool->free_top != pool->max_sets - pool->active_sets) {
        return KIRA_VKDESC_ERR_CORRUPTED;
    }

    uint32_t live_count = 0u;
    uint32_t sum_counts[KIRA_VKDESC_TYPE_COUNT];
    memset(sum_counts, 0, sizeof(sum_counts));

    for (uint32_t i = 0u; i < pool->max_sets; ++i) {
        const kira_vkdesc_set_slot_t *slot = &pool->slots[i];
        if (slot->generation == 0u) {
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        if (slot->occupied) {
            live_count++;
            uint32_t slot_total = 0u;
            for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
                if (slot->counts[t] > UINT32_MAX - sum_counts[t] ||
                    slot->counts[t] > UINT32_MAX - slot_total) {
                    return KIRA_VKDESC_ERR_CORRUPTED;
                }
                sum_counts[t] += slot->counts[t];
                slot_total += slot->counts[t];
            }
            if (slot_total != slot->total_descriptors) {
                return KIRA_VKDESC_ERR_CORRUPTED;
            }
        }
    }

    if (live_count != pool->active_sets) {
        return KIRA_VKDESC_ERR_CORRUPTED;
    }

    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        if (pool->used[t] > pool->capacity[t] ||
            pool->used[t] != sum_counts[t]) {
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
    }

    /* Verify every free-stack entry points to a distinct, unoccupied slot */
    uint8_t stack_bits[512];
    kira_huge_buf_t seen_buf = { 0 };
    uint8_t *seen_bits = stack_bits;
    size_t seen_bytes = ((size_t)pool->max_sets + 7u) / 8u;
    if (seen_bytes <= sizeof(stack_bits)) {
        memset(stack_bits, 0, seen_bytes);
    } else {
        if (!kira_huge_alloc(seen_bytes, true, &seen_buf) ||
            !kira_huge_truss_buf_valid(&seen_buf, seen_bytes)) {
            kira_huge_free(&seen_buf);
            return KIRA_VKDESC_ERR_HOST_OOM;
        }
        seen_bits = (uint8_t *)seen_buf.ptr;
    }
    for (uint32_t i = 0u; i < pool->free_top; ++i) {
        uint32_t idx = pool->free_stack[i];
        if (idx >= pool->max_sets || pool->slots[idx].occupied) {
            kira_huge_free(&seen_buf);
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        uint8_t mask = (uint8_t)(1u << (idx & 7u));
        if ((seen_bits[idx >> 3u] & mask) != 0u) {
            kira_huge_free(&seen_buf);
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        seen_bits[idx >> 3u] |= mask;
    }
    kira_huge_free(&seen_buf);

    return KIRA_VKDESC_OK;
}

/* -------------------------------------------------------------------------
 * Bindless Generational Slot Table Implementation
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vkdesc_bindless_init
 *   requires:   table != NULL, 1 <= capacity <= KIRA_VKDESC_BINDLESS_MAX_SLOTS.
 *   ensures:    allocates and initializes generational bindless slot table.
 *   terminates: always, in O(capacity) time.
 *   effects:    allocates table->slots and table->free_stack and mutates *table.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_init(
    kira_vkdesc_bindless_table_t *table,
    uint32_t capacity)
{
    if (!table || capacity == 0u ||
        capacity > KIRA_VKDESC_BINDLESS_MAX_SLOTS) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    size_t cap_sz = (size_t)capacity;
    if (cap_sz > SIZE_MAX / sizeof(kira_vkdesc_bindless_slot_t) ||
        cap_sz > SIZE_MAX / sizeof(uint16_t)) {
        return KIRA_VKDESC_ERR_OVERFLOW;
    }

    memset(table, 0, sizeof(*table));

    size_t slots_bytes = cap_sz * sizeof(kira_vkdesc_bindless_slot_t);
    if (!kira_huge_alloc(slots_bytes, true, &table->slots_buf) ||
        !kira_huge_truss_buf_valid(&table->slots_buf, slots_bytes)) {
        kira_huge_free(&table->slots_buf);
        return KIRA_VKDESC_ERR_HOST_OOM;
    }
    table->slots = (kira_vkdesc_bindless_slot_t *)table->slots_buf.ptr;

    size_t stack_bytes = cap_sz * sizeof(uint16_t);
    if (!kira_huge_alloc(stack_bytes, false, &table->free_stack_buf) ||
        !kira_huge_truss_buf_valid(&table->free_stack_buf, stack_bytes)) {
        kira_huge_free(&table->free_stack_buf);
        kira_huge_free(&table->slots_buf);
        table->slots = NULL;
        return KIRA_VKDESC_ERR_HOST_OOM;
    }
    table->free_stack = (uint16_t *)table->free_stack_buf.ptr;

    table->capacity = capacity;
    for (uint32_t i = 0u; i < capacity; ++i) {
        table->slots[i].generation = 1u;
        table->slots[i].occupied = false;
        table->free_stack[i] = (uint16_t)(capacity - 1u - i);
    }
    table->free_top = capacity;
    table->initialized = true;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_bindless_destroy
 *   requires:   none (safe on NULL or zeroed table).
 *   ensures:    releases bindless slot/free-stack backing memory and zeroes *table.
 *   terminates: always (constant-time).
 *   effects:    frees backing buffers via kira_huge_free and mutates *table.
 */
void kira_vkdesc_bindless_destroy(kira_vkdesc_bindless_table_t *table)
{
    if (!table) {
        return;
    }
    kira_huge_free(&table->slots_buf);
    kira_huge_free(&table->free_stack_buf);
    memset(table, 0, sizeof(*table));
}

/*
 * Contract: kira_vkdesc_bindless_alloc
 *   requires:   table != NULL && table->initialized && entry != NULL && out_handle != NULL.
 *   ensures:    allocates free slot if available and returns (generation << 16) | idx.
 *   terminates: always (constant-time).
 *   effects:    mutates *table and *out_handle.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_alloc(
    kira_vkdesc_bindless_table_t *table,
    const kira_vkdesc_bindless_entry_t *entry,
    kira_vkdesc_bindless_handle_t *out_handle)
{
    if (!table || !table->initialized || !table->slots || !table->free_stack ||
        !entry || !out_handle) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }
    *out_handle = KIRA_VKDESC_BINDLESS_INVALID;

    if (!kira_vkdesc_type_valid(entry->type) || entry->gpu_resource_id == 0u) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (table->free_top == 0u || table->live_slots >= table->capacity) {
        return KIRA_VKDESC_ERR_TABLE_FULL;
    }

    uint16_t idx = table->free_stack[--table->free_top];
    if ((uint32_t)idx >= table->capacity) {
        table->free_top++;
        return KIRA_VKDESC_ERR_CORRUPTED;
    }
    kira_vkdesc_bindless_slot_t *slot = &table->slots[idx];

    slot->entry = *entry;
    slot->occupied = true;

    table->live_slots++;
    table->per_type_live[entry->type]++;
    table->total_allocs++;

    *out_handle = kira_vkdesc_bindless_pack(slot->generation, idx);
    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_bindless_free
 *   requires:   table != NULL && table->initialized.
 *   ensures:    rejects invalid or stale handles; frees slot and advances generation.
 *   terminates: always (constant-time).
 *   effects:    mutates *table.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_free(
    kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle)
{
    if (!table || !table->initialized || !table->slots || !table->free_stack) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (handle == KIRA_VKDESC_BINDLESS_INVALID) {
        table->stale_checks++;
        return KIRA_VKDESC_ERR_INVALID_HANDLE;
    }

    uint16_t idx = kira_vkdesc_bindless_index(handle);
    uint16_t gen = kira_vkdesc_bindless_generation(handle);
    if (gen == 0u || (uint32_t)idx >= table->capacity) {
        table->stale_checks++;
        return KIRA_VKDESC_ERR_INVALID_HANDLE;
    }

    kira_vkdesc_bindless_slot_t *slot = &table->slots[idx];
    if (!slot->occupied || slot->generation != gen) {
        table->stale_checks++;
        return KIRA_VKDESC_ERR_STALE_HANDLE;
    }

    kira_vkdesc_type_t prev_type = slot->entry.type;
    if (table->free_top >= table->capacity || table->live_slots == 0u ||
        !kira_vkdesc_type_valid(prev_type) ||
        table->per_type_live[prev_type] == 0u) {
        return KIRA_VKDESC_ERR_CORRUPTED;
    }
    memset(&slot->entry, 0, sizeof(slot->entry));
    slot->occupied = false;
    slot->generation = kira_vkdesc_next_gen16(slot->generation);

    table->free_stack[table->free_top++] = idx;
    table->live_slots--;
    table->per_type_live[prev_type]--;
    table->total_frees++;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_bindless_is_valid
 *   requires:   table != NULL && table->initialized.
 *   ensures:    returns true iff bindless handle index is in-bounds, occupied, and gen matches.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
bool kira_vkdesc_bindless_is_valid(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle)
{
    if (!table || !table->initialized || !table->slots ||
        handle == KIRA_VKDESC_BINDLESS_INVALID) {
        return false;
    }

    uint16_t idx = kira_vkdesc_bindless_index(handle);
    uint16_t gen = kira_vkdesc_bindless_generation(handle);
    if (gen == 0u || (uint32_t)idx >= table->capacity) {
        return false;
    }

    const kira_vkdesc_bindless_slot_t *slot = &table->slots[idx];
    return slot->occupied && (slot->generation == gen);
}

/*
 * Contract: kira_vkdesc_bindless_get
 *   requires:   table != NULL && table->initialized && out_entry != NULL.
 *   ensures:    copies entry to *out_entry for valid handle or returns STALE_HANDLE.
 *   terminates: always (constant-time).
 *   effects:    writes *out_entry on OK.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_get(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_handle_t handle,
    kira_vkdesc_bindless_entry_t *out_entry)
{
    if (out_entry) {
        memset(out_entry, 0, sizeof(*out_entry));
    }
    if (!table || !table->initialized || !out_entry) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (!kira_vkdesc_bindless_is_valid(table, handle)) {
        return KIRA_VKDESC_ERR_STALE_HANDLE;
    }

    uint16_t idx = kira_vkdesc_bindless_index(handle);
    *out_entry = table->slots[idx].entry;
    return KIRA_VKDESC_OK;
}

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
    const kira_vkdesc_bindless_entry_t *entry)
{
    if (!table || !table->initialized || !entry) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (!kira_vkdesc_type_valid(entry->type) || entry->gpu_resource_id == 0u) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (!kira_vkdesc_bindless_is_valid(table, handle)) {
        table->stale_checks++;
        return KIRA_VKDESC_ERR_STALE_HANDLE;
    }

    uint16_t idx = kira_vkdesc_bindless_index(handle);
    kira_vkdesc_bindless_slot_t *slot = &table->slots[idx];

    if (slot->entry.type != entry->type) {
        if (!kira_vkdesc_type_valid(slot->entry.type) ||
            table->per_type_live[slot->entry.type] == 0u) {
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        table->per_type_live[slot->entry.type]--;
        table->per_type_live[entry->type]++;
    }
    slot->entry = *entry;
    table->total_updates++;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_bindless_reset
 *   requires:   table != NULL && table->initialized.
 *   ensures:    clears all live bindless slots, bumps generations, and rebuilds free stack.
 *   terminates: always, in O(capacity) steps.
 *   effects:    mutates table slots, free stack, and increments total_resets.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_reset(
    kira_vkdesc_bindless_table_t *table)
{
    if (!table || !table->initialized || !table->slots || !table->free_stack ||
        table->capacity == 0u || table->capacity > KIRA_VKDESC_BINDLESS_MAX_SLOTS) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    for (uint32_t i = 0u; i < table->capacity; ++i) {
        kira_vkdesc_bindless_slot_t *slot = &table->slots[i];
        if (slot->occupied) {
            slot->occupied = false;
            memset(&slot->entry, 0, sizeof(slot->entry));
            slot->generation = kira_vkdesc_next_gen16(slot->generation);
        }
        table->free_stack[i] = (uint16_t)(table->capacity - 1u - i);
    }

    table->live_slots = 0u;
    memset(table->per_type_live, 0, sizeof(table->per_type_live));
    table->free_top = table->capacity;
    table->total_resets++;

    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_bindless_get_stats
 *   requires:   table != NULL && table->initialized && out_stats != NULL.
 *   ensures:    writes current bindless table statistics.
 *   terminates: always, in O(KIRA_VKDESC_TYPE_COUNT) steps.
 *   effects:    writes *out_stats.
 */
kira_vkdesc_status_t kira_vkdesc_bindless_get_stats(
    const kira_vkdesc_bindless_table_t *table,
    kira_vkdesc_bindless_stats_t *out_stats)
{
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!table || !table->initialized || !out_stats) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }
    out_stats->capacity = table->capacity;
    out_stats->live_slots = table->live_slots;
    out_stats->free_slots = (table->live_slots <= table->capacity)
                                ? (table->capacity - table->live_slots)
                                : 0u;
    memcpy(out_stats->per_type_live, table->per_type_live,
           sizeof(table->per_type_live));
    out_stats->total_allocs = table->total_allocs;
    out_stats->total_frees = table->total_frees;
    out_stats->total_updates = table->total_updates;
    out_stats->total_resets = table->total_resets;
    out_stats->stale_checks = table->stale_checks;
    return KIRA_VKDESC_OK;
}

/*
 * Contract: kira_vkdesc_bindless_verify
 *   requires:   table != NULL && table->initialized.
 *   ensures:    returns OK iff live_slots, free_stack, and per_type_live invariants hold.
 *   terminates: always, in O(capacity) steps.
 *   effects:    none (pure).
 */
kira_vkdesc_status_t kira_vkdesc_bindless_verify(
    const kira_vkdesc_bindless_table_t *table)
{
    if (!table || !table->initialized || !table->slots || !table->free_stack) {
        return KIRA_VKDESC_ERR_INVALID_ARG;
    }

    if (table->live_slots > table->capacity ||
        table->free_top > table->capacity ||
        table->free_top != table->capacity - table->live_slots) {
        return KIRA_VKDESC_ERR_CORRUPTED;
    }

    uint32_t live_count = 0u;
    uint32_t type_counts[KIRA_VKDESC_TYPE_COUNT];
    memset(type_counts, 0, sizeof(type_counts));

    for (uint32_t i = 0u; i < table->capacity; ++i) {
        const kira_vkdesc_bindless_slot_t *slot = &table->slots[i];
        if (slot->generation == 0u) {
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        if (slot->occupied) {
            if (!kira_vkdesc_type_valid(slot->entry.type) ||
                slot->entry.gpu_resource_id == 0u) {
                return KIRA_VKDESC_ERR_CORRUPTED;
            }
            live_count++;
            type_counts[slot->entry.type]++;
        }
    }

    if (live_count != table->live_slots) {
        return KIRA_VKDESC_ERR_CORRUPTED;
    }

    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        if (type_counts[t] != table->per_type_live[t]) {
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
    }

    uint8_t stack_bits[512];
    kira_huge_buf_t seen_buf = { 0 };
    uint8_t *seen_bits = stack_bits;
    size_t seen_bytes = ((size_t)table->capacity + 7u) / 8u;
    if (seen_bytes <= sizeof(stack_bits)) {
        memset(stack_bits, 0, seen_bytes);
    } else {
        if (!kira_huge_alloc(seen_bytes, true, &seen_buf) ||
            !kira_huge_truss_buf_valid(&seen_buf, seen_bytes)) {
            kira_huge_free(&seen_buf);
            return KIRA_VKDESC_ERR_HOST_OOM;
        }
        seen_bits = (uint8_t *)seen_buf.ptr;
    }
    for (uint32_t i = 0u; i < table->free_top; ++i) {
        uint16_t idx = table->free_stack[i];
        if ((uint32_t)idx >= table->capacity || table->slots[idx].occupied) {
            kira_huge_free(&seen_buf);
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        uint8_t mask = (uint8_t)(1u << (idx & 7u));
        if ((seen_bits[idx >> 3u] & mask) != 0u) {
            kira_huge_free(&seen_buf);
            return KIRA_VKDESC_ERR_CORRUPTED;
        }
        seen_bits[idx >> 3u] |= mask;
    }
    kira_huge_free(&seen_buf);

    return KIRA_VKDESC_OK;
}

/* -------------------------------------------------------------------------
 * Diagnostic string helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_vkdesc_type_name
 *   requires:   none.
 *   ensures:    returns static NUL-terminated descriptor type name or "UNKNOWN".
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vkdesc_type_name(kira_vkdesc_type_t type)
{
    switch (type) {
    case KIRA_VKDESC_TYPE_UNIFORM_BUFFER:
        return "UNIFORM_BUFFER";
    case KIRA_VKDESC_TYPE_STORAGE_BUFFER:
        return "STORAGE_BUFFER";
    case KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER:
        return "COMBINED_IMAGE_SAMPLER";
    case KIRA_VKDESC_TYPE_STORAGE_IMAGE:
        return "STORAGE_IMAGE";
    case KIRA_VKDESC_TYPE_ACCEL_STRUCT:
        return "ACCEL_STRUCT";
    default:
        return "UNKNOWN";
    }
}

/*
 * Contract: kira_vkdesc_status_str
 *   requires:   none.
 *   ensures:    returns static NUL-terminated status string or "ERR_UNKNOWN".
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_vkdesc_status_str(kira_vkdesc_status_t status)
{
    switch (status) {
    case KIRA_VKDESC_OK:
        return "OK";
    case KIRA_VKDESC_ERR_INVALID_ARG:
        return "ERR_INVALID_ARG";
    case KIRA_VKDESC_ERR_INVALID_LAYOUT:
        return "ERR_INVALID_LAYOUT";
    case KIRA_VKDESC_ERR_OUT_OF_POOL_MEMORY:
        return "ERR_OUT_OF_POOL_MEMORY";
    case KIRA_VKDESC_ERR_MAX_SETS_REACHED:
        return "ERR_MAX_SETS_REACHED";
    case KIRA_VKDESC_ERR_FREE_NOT_ALLOWED:
        return "ERR_FREE_NOT_ALLOWED";
    case KIRA_VKDESC_ERR_INVALID_HANDLE:
        return "ERR_INVALID_HANDLE";
    case KIRA_VKDESC_ERR_STALE_HANDLE:
        return "ERR_STALE_HANDLE";
    case KIRA_VKDESC_ERR_TABLE_FULL:
        return "ERR_TABLE_FULL";
    case KIRA_VKDESC_ERR_UNSUPPORTED_FLAGS:
        return "ERR_UNSUPPORTED_FLAGS";
    case KIRA_VKDESC_ERR_OVERFLOW:
        return "ERR_OVERFLOW";
    case KIRA_VKDESC_ERR_HOST_OOM:
        return "ERR_HOST_OOM";
    case KIRA_VKDESC_ERR_CORRUPTED:
        return "ERR_CORRUPTED";
    default:
        return "ERR_UNKNOWN";
    }
}
