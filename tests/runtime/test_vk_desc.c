/*
 * KiraOS v3.2.0 - Unit & Stress Tests for Vulkan Bindless Descriptor Pool
 *                 and Generational Resource-Slot Allocator (`kira_vk_desc`)
 */

#include "kira_vk_desc.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_layout_validation(void)
{
    uint32_t totals[KIRA_VKDESC_TYPE_COUNT];

    /* Valid multi-type PBR + raytracing set layout */
    const kira_vkdesc_binding_t valid_bindings[] = {
        {0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 2u,
         KIRA_VKDESC_STAGE_ALL_GRAPHICS, KIRA_VKDESC_BINDING_NONE},
        {1u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, 4u,
         KIRA_VKDESC_STAGE_COMPUTE | KIRA_VKDESC_STAGE_FRAGMENT,
         KIRA_VKDESC_BINDING_NONE},
        {2u, KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER, 8u,
         KIRA_VKDESC_STAGE_FRAGMENT, KIRA_VKDESC_BINDING_PARTIALLY_BOUND},
        {3u, KIRA_VKDESC_TYPE_STORAGE_IMAGE, 1u,
         KIRA_VKDESC_STAGE_COMPUTE, KIRA_VKDESC_BINDING_NONE},
        {4u, KIRA_VKDESC_TYPE_ACCEL_STRUCT, 1u,
         KIRA_VKDESC_STAGE_RAYGEN | KIRA_VKDESC_STAGE_CLOSEST_HIT,
         KIRA_VKDESC_BINDING_NONE},
        {5u, KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER, 16u,
         KIRA_VKDESC_STAGE_FRAGMENT,
         KIRA_VKDESC_BINDING_UPDATE_AFTER_BIND |
             KIRA_VKDESC_BINDING_VARIABLE_COUNT}
    };
    const kira_vkdesc_set_layout_t valid_layout = {
        valid_bindings,
        (uint32_t)(sizeof(valid_bindings) / sizeof(valid_bindings[0])),
        0u
    };

    assert(kira_vkdesc_validate_layout(&valid_layout, totals) == KIRA_VKDESC_OK);
    assert(totals[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] == 2u);
    assert(totals[KIRA_VKDESC_TYPE_STORAGE_BUFFER] == 4u);
    assert(totals[KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER] == 24u);
    assert(totals[KIRA_VKDESC_TYPE_STORAGE_IMAGE] == 1u);
    assert(totals[KIRA_VKDESC_TYPE_ACCEL_STRUCT] == 1u);

    /* Reject duplicate binding numbers */
    const kira_vkdesc_binding_t dup_bindings[] = {
        {2u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 1u, KIRA_VKDESC_STAGE_VERTEX, 0u},
        {2u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, 1u, KIRA_VKDESC_STAGE_FRAGMENT, 0u}
    };
    const kira_vkdesc_set_layout_t dup_layout = {dup_bindings, 2u, 0u};
    assert(kira_vkdesc_validate_layout(&dup_layout, NULL) ==
           KIRA_VKDESC_ERR_INVALID_LAYOUT);

    /* Reject zero descriptor_count */
    const kira_vkdesc_binding_t zero_count[] = {
        {0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 0u, KIRA_VKDESC_STAGE_VERTEX, 0u}
    };
    const kira_vkdesc_set_layout_t zero_layout = {zero_count, 1u, 0u};
    assert(kira_vkdesc_validate_layout(&zero_layout, NULL) ==
           KIRA_VKDESC_ERR_INVALID_LAYOUT);

    /* Reject VARIABLE_COUNT when not on the highest binding number */
    const kira_vkdesc_binding_t bad_var[] = {
        {0u, KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER, 8u,
         KIRA_VKDESC_STAGE_FRAGMENT, KIRA_VKDESC_BINDING_VARIABLE_COUNT},
        {1u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 1u,
         KIRA_VKDESC_STAGE_VERTEX, 0u}
    };
    const kira_vkdesc_set_layout_t bad_var_layout = {bad_var, 2u, 0u};
    assert(kira_vkdesc_validate_layout(&bad_var_layout, NULL) ==
           KIRA_VKDESC_ERR_INVALID_LAYOUT);

    /* Reject overflow when summing descriptor counts */
    const kira_vkdesc_binding_t ovf_bindings[] = {
        {0u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, UINT32_MAX,
         KIRA_VKDESC_STAGE_COMPUTE, 0u},
        {1u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, 1u,
         KIRA_VKDESC_STAGE_COMPUTE, 0u}
    };
    const kira_vkdesc_set_layout_t ovf_layout = {ovf_bindings, 2u, 0u};
    assert(kira_vkdesc_validate_layout(&ovf_layout, NULL) ==
           KIRA_VKDESC_ERR_OVERFLOW);
}

static void test_pool_atomic_budget_and_no_leak(void)
{
    kira_vkdesc_pool_t pool;
    kira_vkdesc_pool_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_sets = 4u;
    cfg.capacity[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] = 4u;
    cfg.capacity[KIRA_VKDESC_TYPE_STORAGE_BUFFER] = 4u;
    cfg.capacity[KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER] = 8u;
    cfg.capacity[KIRA_VKDESC_TYPE_STORAGE_IMAGE] = 2u;
    cfg.capacity[KIRA_VKDESC_TYPE_ACCEL_STRUCT] = 1u; /* Tightest bottleneck */
    cfg.flags = KIRA_VKDESC_POOL_FREE_DESCRIPTOR_SET |
                KIRA_VKDESC_POOL_UPDATE_AFTER_BIND;

    assert(kira_vkdesc_pool_init(&pool, &cfg) == KIRA_VKDESC_OK);

    /* Layout consuming all 5 descriptor types */
    const kira_vkdesc_binding_t rt_bindings[] = {
        {0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 2u, KIRA_VKDESC_STAGE_VERTEX, 0u},
        {1u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, 2u, KIRA_VKDESC_STAGE_COMPUTE, 0u},
        {2u, KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER, 3u,
         KIRA_VKDESC_STAGE_FRAGMENT, KIRA_VKDESC_BINDING_UPDATE_AFTER_BIND},
        {3u, KIRA_VKDESC_TYPE_STORAGE_IMAGE, 1u, KIRA_VKDESC_STAGE_COMPUTE, 0u},
        {4u, KIRA_VKDESC_TYPE_ACCEL_STRUCT, 1u, KIRA_VKDESC_STAGE_RAYGEN, 0u}
    };
    const kira_vkdesc_set_layout_t rt_layout = {rt_bindings, 5u, 0u};

    kira_vkdesc_set_handle_t s1 = KIRA_VKDESC_SET_INVALID;
    assert(kira_vkdesc_alloc_set(&pool, &rt_layout, &s1) == KIRA_VKDESC_OK);
    assert(s1 != KIRA_VKDESC_SET_INVALID);
    assert(kira_vkdesc_set_is_valid(&pool, s1));

    kira_vkdesc_pool_stats_t before_fail;
    assert(kira_vkdesc_pool_get_stats(&pool, &before_fail) == KIRA_VKDESC_OK);
    assert(before_fail.active_sets == 1u);
    assert(before_fail.used[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] == 2u);
    assert(before_fail.used[KIRA_VKDESC_TYPE_STORAGE_BUFFER] == 2u);
    assert(before_fail.used[KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER] == 3u);
    assert(before_fail.used[KIRA_VKDESC_TYPE_STORAGE_IMAGE] == 1u);
    assert(before_fail.used[KIRA_VKDESC_TYPE_ACCEL_STRUCT] == 1u);

    /* Second allocation has room for UBO/SSBO/SAMPLER/STORAGE_IMAGE,
     * but ACCEL_STRUCT is exhausted (last type checked!).
     * Must fail atomically with ZERO partial deduction. */
    kira_vkdesc_set_handle_t s2 = KIRA_VKDESC_SET_INVALID;
    assert(kira_vkdesc_alloc_set(&pool, &rt_layout, &s2) ==
           KIRA_VKDESC_ERR_OUT_OF_POOL_MEMORY);
    assert(s2 == KIRA_VKDESC_SET_INVALID);

    kira_vkdesc_pool_stats_t after_fail;
    assert(kira_vkdesc_pool_get_stats(&pool, &after_fail) == KIRA_VKDESC_OK);
    assert(after_fail.active_sets == before_fail.active_sets);
    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        assert(after_fail.used[t] == before_fail.used[t]);
        assert(after_fail.remaining[t] == before_fail.remaining[t]);
    }
    assert(after_fail.failed_allocs == 1u);
    assert(kira_vkdesc_pool_verify(&pool) == KIRA_VKDESC_OK);

    /* Verify set info snapshot */
    kira_vkdesc_set_info_t info;
    assert(kira_vkdesc_get_set_info(&pool, s1, &info) == KIRA_VKDESC_OK);
    assert(info.total_descriptors == 9u);
    assert(info.binding_count == 5u);
    assert(info.update_after_bind == true);

    /* Free s1, verify double-free is caught, and re-allocate succeeds */
    assert(kira_vkdesc_free_set(&pool, s1) == KIRA_VKDESC_OK);
    assert(!kira_vkdesc_set_is_valid(&pool, s1));
    assert(kira_vkdesc_free_set(&pool, s1) == KIRA_VKDESC_ERR_STALE_HANDLE);

    kira_vkdesc_set_handle_t s3 = KIRA_VKDESC_SET_INVALID;
    assert(kira_vkdesc_alloc_set(&pool, &rt_layout, &s3) == KIRA_VKDESC_OK);
    assert(s3 != s1); /* Same slot, bumped generation */
    assert(!kira_vkdesc_set_is_valid(&pool, s1));
    assert(kira_vkdesc_set_is_valid(&pool, s3));
    assert(kira_vkdesc_pool_verify(&pool) == KIRA_VKDESC_OK);

    /* Pool reset invalidates live set and restores full budgets */
    assert(kira_vkdesc_reset_pool(&pool) == KIRA_VKDESC_OK);
    assert(!kira_vkdesc_set_is_valid(&pool, s3));
    assert(kira_vkdesc_free_set(&pool, s3) == KIRA_VKDESC_ERR_STALE_HANDLE);

    kira_vkdesc_pool_stats_t after_reset;
    assert(kira_vkdesc_pool_get_stats(&pool, &after_reset) == KIRA_VKDESC_OK);
    assert(after_reset.active_sets == 0u);
    assert(after_reset.total_resets == 1u);
    for (uint32_t t = 0u; t < (uint32_t)KIRA_VKDESC_TYPE_COUNT; ++t) {
        assert(after_reset.used[t] == 0u);
        assert(after_reset.remaining[t] == cfg.capacity[t]);
    }
    assert(kira_vkdesc_pool_verify(&pool) == KIRA_VKDESC_OK);

    kira_vkdesc_pool_destroy(&pool);
}

static void test_pool_flags_and_max_sets(void)
{
    kira_vkdesc_pool_t pool;
    kira_vkdesc_pool_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_sets = 2u;
    cfg.capacity[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] = 16u;
    cfg.flags = KIRA_VKDESC_POOL_NONE; /* No FREE_DESCRIPTOR_SET, no UAB */

    assert(kira_vkdesc_pool_init(&pool, &cfg) == KIRA_VKDESC_OK);

    const kira_vkdesc_binding_t uab_b = {
        0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 1u,
        KIRA_VKDESC_STAGE_VERTEX, KIRA_VKDESC_BINDING_UPDATE_AFTER_BIND
    };
    const kira_vkdesc_set_layout_t uab_layout = {&uab_b, 1u, 0u};
    kira_vkdesc_set_handle_t h = KIRA_VKDESC_SET_INVALID;
    assert(kira_vkdesc_alloc_set(&pool, &uab_layout, &h) ==
           KIRA_VKDESC_ERR_UNSUPPORTED_FLAGS);

    const kira_vkdesc_binding_t basic_b = {
        0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 2u, KIRA_VKDESC_STAGE_VERTEX, 0u
    };
    const kira_vkdesc_set_layout_t basic_layout = {&basic_b, 1u, 0u};

    kira_vkdesc_set_handle_t s1 = 0u, s2 = 0u, s3 = 0u;
    assert(kira_vkdesc_alloc_set(&pool, &basic_layout, &s1) == KIRA_VKDESC_OK);
    assert(kira_vkdesc_alloc_set(&pool, &basic_layout, &s2) == KIRA_VKDESC_OK);
    assert(kira_vkdesc_alloc_set(&pool, &basic_layout, &s3) ==
           KIRA_VKDESC_ERR_MAX_SETS_REACHED);

    /* Free must be rejected when FREE_DESCRIPTOR_SET flag is unset */
    assert(kira_vkdesc_free_set(&pool, s1) == KIRA_VKDESC_ERR_FREE_NOT_ALLOWED);
    assert(kira_vkdesc_set_is_valid(&pool, s1));

    /* Reset is always allowed */
    assert(kira_vkdesc_reset_pool(&pool) == KIRA_VKDESC_OK);
    assert(!kira_vkdesc_set_is_valid(&pool, s1));
    assert(!kira_vkdesc_set_is_valid(&pool, s2));
    assert(kira_vkdesc_pool_verify(&pool) == KIRA_VKDESC_OK);

    kira_vkdesc_pool_destroy(&pool);
}

static void test_bindless_generational_handles_and_aba(void)
{
    kira_vkdesc_bindless_table_t table;
    assert(kira_vkdesc_bindless_init(&table, 8u) == KIRA_VKDESC_OK);

    kira_vkdesc_bindless_entry_t tex_a = {
        KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER,
        0x1000A001ULL,
        0x50000001ULL,
        0u
    };
    kira_vkdesc_bindless_handle_t h1 = KIRA_VKDESC_BINDLESS_INVALID;
    assert(kira_vkdesc_bindless_alloc(&table, &tex_a, &h1) == KIRA_VKDESC_OK);

    /* Verify (generation << 16) | index packing */
    assert(kira_vkdesc_bindless_index(h1) == 0u);
    assert(kira_vkdesc_bindless_generation(h1) == 1u);
    assert(h1 == ((1u << 16) | 0u));
    assert(kira_vkdesc_bindless_is_valid(&table, h1));

    /* Read back entry */
    kira_vkdesc_bindless_entry_t fetched;
    assert(kira_vkdesc_bindless_get(&table, h1, &fetched) == KIRA_VKDESC_OK);
    assert(fetched.gpu_resource_id == 0x1000A001ULL);
    assert(fetched.sampler_id == 0x50000001ULL);

    /* Update-after-bind in place preserves handle validity */
    kira_vkdesc_bindless_entry_t tex_a_mip = {
        KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER,
        0x1000A002ULL,
        0x50000001ULL,
        1u
    };
    assert(kira_vkdesc_bindless_update(&table, h1, &tex_a_mip) ==
           KIRA_VKDESC_OK);
    assert(kira_vkdesc_bindless_get(&table, h1, &fetched) == KIRA_VKDESC_OK);
    assert(fetched.gpu_resource_id == 0x1000A002ULL);

    /* Free h1: immediate use-after-free & double-free detection */
    assert(kira_vkdesc_bindless_free(&table, h1) == KIRA_VKDESC_OK);
    assert(!kira_vkdesc_bindless_is_valid(&table, h1));
    assert(kira_vkdesc_bindless_free(&table, h1) ==
           KIRA_VKDESC_ERR_STALE_HANDLE);
    assert(kira_vkdesc_bindless_get(&table, h1, &fetched) ==
           KIRA_VKDESC_ERR_STALE_HANDLE);

    /* ABA test: re-allocating immediately reuses index 0 with generation 2 */
    kira_vkdesc_bindless_entry_t tex_b = {
        KIRA_VKDESC_TYPE_STORAGE_IMAGE,
        0x2000B001ULL,
        0ULL,
        0u
    };
    kira_vkdesc_bindless_handle_t h2 = KIRA_VKDESC_BINDLESS_INVALID;
    assert(kira_vkdesc_bindless_alloc(&table, &tex_b, &h2) == KIRA_VKDESC_OK);
    assert(kira_vkdesc_bindless_index(h2) == 0u);
    assert(kira_vkdesc_bindless_generation(h2) == 2u);
    assert(h2 == ((2u << 16) | 0u));

    /* Old handle h1 MUST remain invalid even though slot 0 is occupied again */
    assert(!kira_vkdesc_bindless_is_valid(&table, h1));
    assert(kira_vkdesc_bindless_is_valid(&table, h2));
    assert(kira_vkdesc_bindless_free(&table, h1) ==
           KIRA_VKDESC_ERR_STALE_HANDLE);
    assert(kira_vkdesc_bindless_update(&table, h1, &tex_a) ==
           KIRA_VKDESC_ERR_STALE_HANDLE);

    /* Forged handles (zero, generation 0, out-of-range index) rejected */
    assert(!kira_vkdesc_bindless_is_valid(&table, KIRA_VKDESC_BINDLESS_INVALID));
    assert(!kira_vkdesc_bindless_is_valid(&table, kira_vkdesc_bindless_pack(0u, 0u)));
    assert(!kira_vkdesc_bindless_is_valid(&table, kira_vkdesc_bindless_pack(1u, 99u)));

    assert(kira_vkdesc_bindless_verify(&table) == KIRA_VKDESC_OK);
    kira_vkdesc_bindless_destroy(&table);
}

static void test_bindless_exhaustion_wraparound_and_reset(void)
{
    kira_vkdesc_bindless_table_t table;
    assert(kira_vkdesc_bindless_init(&table, 1u) == KIRA_VKDESC_OK);

    /* Verify generation wraparound 65535 -> 1 (skipping 0) on single slot */
    kira_vkdesc_bindless_entry_t entry = {
        KIRA_VKDESC_TYPE_COMBINED_IMAGE_SAMPLER,
        0xDEAD0001ULL,
        0xBEEF0001ULL,
        0u
    };
    kira_vkdesc_bindless_handle_t prev = KIRA_VKDESC_BINDLESS_INVALID;
    for (uint32_t iter = 0u; iter < 65540u; ++iter) {
        kira_vkdesc_bindless_handle_t h = KIRA_VKDESC_BINDLESS_INVALID;
        assert(kira_vkdesc_bindless_alloc(&table, &entry, &h) == KIRA_VKDESC_OK);
        assert(h != KIRA_VKDESC_BINDLESS_INVALID);
        assert(kira_vkdesc_bindless_generation(h) != 0u);
        assert(kira_vkdesc_bindless_index(h) == 0u);
        if (iter == 65534u) {
            assert(kira_vkdesc_bindless_generation(h) == 65535u);
        } else if (iter == 65535u) {
            assert(kira_vkdesc_bindless_generation(h) == 1u);
        }

        /* Table is full while slot 0 is occupied */
        kira_vkdesc_bindless_handle_t extra = KIRA_VKDESC_BINDLESS_INVALID;
        assert(kira_vkdesc_bindless_alloc(&table, &entry, &extra) ==
               KIRA_VKDESC_ERR_TABLE_FULL);

        assert(kira_vkdesc_bindless_free(&table, h) == KIRA_VKDESC_OK);
        prev = h;
    }
    assert(!kira_vkdesc_bindless_is_valid(&table, prev));

    /* Allocate once more and verify reset invalidates it */
    kira_vkdesc_bindless_handle_t live = KIRA_VKDESC_BINDLESS_INVALID;
    assert(kira_vkdesc_bindless_alloc(&table, &entry, &live) == KIRA_VKDESC_OK);
    assert(kira_vkdesc_bindless_is_valid(&table, live));
    assert(kira_vkdesc_bindless_reset(&table) == KIRA_VKDESC_OK);
    assert(!kira_vkdesc_bindless_is_valid(&table, live));

    kira_vkdesc_bindless_stats_t st;
    assert(kira_vkdesc_bindless_get_stats(&table, &st) == KIRA_VKDESC_OK);
    assert(st.live_slots == 0u);
    assert(st.free_slots == 1u);
    assert(st.total_allocs == 65541u);
    assert(st.total_frees == 65540u);
    assert(st.total_resets == 1u);
    assert(kira_vkdesc_bindless_verify(&table) == KIRA_VKDESC_OK);

    kira_vkdesc_bindless_destroy(&table);
}

static void test_adversarial_desc_bounds_and_overflow(void)
{
    /* Cross-type uint32_t grand-total wraparound in layout validation */
    const kira_vkdesc_binding_t cross_ovf[] = {
        {0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, UINT32_MAX,
         KIRA_VKDESC_STAGE_VERTEX, 0u},
        {1u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, 1u,
         KIRA_VKDESC_STAGE_COMPUTE, 0u}
    };
    const kira_vkdesc_set_layout_t cross_ovf_layout = {cross_ovf, 2u, 0u};
    assert(kira_vkdesc_validate_layout(&cross_ovf_layout, NULL) ==
           KIRA_VKDESC_ERR_OVERFLOW);

    /* Non-adjacent duplicate binding index rejected */
    const kira_vkdesc_binding_t nonadj_dup[] = {
        {5u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 1u, KIRA_VKDESC_STAGE_VERTEX, 0u},
        {1u, KIRA_VKDESC_TYPE_STORAGE_BUFFER, 1u, KIRA_VKDESC_STAGE_COMPUTE, 0u},
        {5u, KIRA_VKDESC_TYPE_STORAGE_IMAGE, 1u, KIRA_VKDESC_STAGE_COMPUTE, 0u}
    };
    const kira_vkdesc_set_layout_t nonadj_layout = {nonadj_dup, 3u, 0u};
    assert(kira_vkdesc_validate_layout(&nonadj_layout, NULL) ==
           KIRA_VKDESC_ERR_INVALID_LAYOUT);

    /* Null & uninitialized pool/table argument validation */
    kira_vkdesc_pool_t zero_pool;
    memset(&zero_pool, 0, sizeof(zero_pool));
    kira_vkdesc_set_handle_t sh = KIRA_VKDESC_SET_INVALID;
    assert(kira_vkdesc_alloc_set(NULL, &nonadj_layout, &sh) ==
           KIRA_VKDESC_ERR_INVALID_ARG);
    assert(kira_vkdesc_alloc_set(&zero_pool, &nonadj_layout, &sh) ==
           KIRA_VKDESC_ERR_INVALID_ARG);
    assert(kira_vkdesc_free_set(&zero_pool, 1u) == KIRA_VKDESC_ERR_INVALID_ARG);
    assert(!kira_vkdesc_set_is_valid(&zero_pool, 1u));

    /* Corrupted pool used > capacity must not underflow into huge remaining */
    kira_vkdesc_pool_t pool;
    kira_vkdesc_pool_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_sets = 2u;
    cfg.capacity[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] = 4u;
    assert(kira_vkdesc_pool_init(&pool, &cfg) == KIRA_VKDESC_OK);

    pool.used[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] = 10u; /* simulate corruption */
    const kira_vkdesc_binding_t ok_b = {
        0u, KIRA_VKDESC_TYPE_UNIFORM_BUFFER, 1u, KIRA_VKDESC_STAGE_VERTEX, 0u
    };
    const kira_vkdesc_set_layout_t ok_layout = {&ok_b, 1u, 0u};
    assert(kira_vkdesc_alloc_set(&pool, &ok_layout, &sh) ==
           KIRA_VKDESC_ERR_CORRUPTED);
    assert(kira_vkdesc_pool_verify(&pool) == KIRA_VKDESC_ERR_CORRUPTED);

    kira_vkdesc_pool_stats_t pst;
    assert(kira_vkdesc_pool_get_stats(&pool, &pst) == KIRA_VKDESC_OK);
    assert(pst.remaining[KIRA_VKDESC_TYPE_UNIFORM_BUFFER] == 0u);
    kira_vkdesc_pool_destroy(&pool);
}

int main(void)
{
    test_layout_validation();
    test_pool_atomic_budget_and_no_leak();
    test_pool_flags_and_max_sets();
    test_bindless_generational_handles_and_aba();
    test_bindless_exhaustion_wraparound_and_reset();
    test_adversarial_desc_bounds_and_overflow();

    assert(strcmp(kira_vkdesc_type_name(KIRA_VKDESC_TYPE_ACCEL_STRUCT),
                  "ACCEL_STRUCT") == 0);
    assert(strcmp(kira_vkdesc_status_str(KIRA_VKDESC_OK), "OK") == 0);

    printf("PASS: test_vk_desc (6 suites: layout validation, atomic pool "
           "budgets, flags/max_sets, bindless generational ABA, 16-bit gen "
           "wraparound & reset, adversarial bounds/overflow)\n");
    return 0;
}
