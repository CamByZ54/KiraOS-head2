#define _POSIX_C_SOURCE 200809L

#include "kira_shader.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TEST_INDEX_PATH "./build/kira_shader_test.idx"
#define TEST_SYMLINK_PATH "./build/kira_shader_test_link.idx"

static double dabs(double x) {
    return (x < 0.0) ? -x : x;
}

static kira_shader_entry_t make_entry(uint64_t hash,
                                      uint32_t vendor_id,
                                      uint32_t driver_ver,
                                      const char *tag,
                                      kira_shader_api_t api,
                                      uint32_t stages,
                                      uint64_t offset,
                                      uint32_t size,
                                      const char *label) {
    kira_shader_entry_t e;
    memset(&e, 0, sizeof(e));
    kira_shader_make_key(&e.key, hash, vendor_id, driver_ver, tag);
    e.api = api;
    e.stage_mask = stages;
    e.blob_offset = offset;
    e.blob_size = size;
    e.blob_crc32 = kira_shader_crc32(label, strlen(label));
    e.created_epoch = 1796550000ULL;
    snprintf(e.label, sizeof(e.label), "%s", label);
    return e;
}

static void test_hash_and_key_isolation(void) {
    const char *spirv_a = "SPIRV_VERTEX_MAIN_V1";
    const char *spirv_b = "SPIRV_VERTEX_MAIN_V2";

    uint64_t ha = kira_shader_hash_fnv1a64(spirv_a, strlen(spirv_a));
    uint64_t hb = kira_shader_hash_fnv1a64(spirv_b, strlen(spirv_b));
    assert(ha != hb);
    assert(ha == kira_shader_hash_fnv1a64(spirv_a, strlen(spirv_a)));

    kira_shader_cache_t cache;
    assert(kira_shader_cache_init(&cache, 16u, 0u) == 0);

    /* Same 64-bit pipeline hash across two different GPU vendor/driver tags
     * must be stored as distinct entries without collision. */
    kira_shader_entry_t amd = make_entry(
        ha, 0x1002u, 240300u, "amd-radv-24.3.0",
        KIRA_SHADER_API_VULKAN,
        KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_FRAGMENT,
        0u, 4096u, "cyber_city_pbr_amd");
    kira_shader_entry_t nv = make_entry(
        ha, 0x10DEu, 56577u, "nvidia-565.77",
        KIRA_SHADER_API_DXVK_D3D11,
        KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_FRAGMENT,
        4096u, 6144u, "cyber_city_pbr_nvidia");

    assert(kira_shader_cache_put(&cache, &amd) == 0);
    assert(kira_shader_cache_put(&cache, &nv) == 0);

    kira_shader_entry_t out;
    assert(kira_shader_cache_get(&cache, &amd.key, &out) == 1);
    assert(out.blob_size == 4096u);
    assert(strcmp(out.label, "cyber_city_pbr_amd") == 0);
    assert(strcmp(kira_shader_api_str(out.api), "Vulkan") == 0);

    assert(kira_shader_cache_get(&cache, &nv.key, &out) == 1);
    assert(out.blob_size == 6144u);
    assert(strcmp(out.label, "cyber_city_pbr_nvidia") == 0);
    assert(strcmp(kira_shader_api_str(out.api), "DXVK-D3D11") == 0);

    /* Different driver version with same hash & vendor must miss. */
    kira_shader_key_t wrong_ver;
    kira_shader_make_key(&wrong_ver, ha, 0x1002u, 240400u, "amd-radv-24.3.0");
    assert(kira_shader_cache_get(&cache, &wrong_ver, &out) == 0);

    kira_shader_stats_t st;
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.count == 2u);
    assert(st.lookups == 3u);
    assert(st.hits == 2u);
    assert(st.misses == 1u);
    assert(st.total_blob_bytes == 10240u);

    kira_shader_cache_destroy(&cache);
}

static void test_lru_capacity_eviction(void) {
    kira_shader_cache_t cache;
    assert(kira_shader_cache_init(&cache, 3u, 0u) == 0);

    kira_shader_entry_t e1 = make_entry(
        0x1001ULL, 0x1002u, 240300u, "radv-24.3",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 0u, 1024u, "p1");
    kira_shader_entry_t e2 = make_entry(
        0x1002ULL, 0x1002u, 240300u, "radv-24.3",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 1024u, 2048u, "p2");
    kira_shader_entry_t e3 = make_entry(
        0x1003ULL, 0x1002u, 240300u, "radv-24.3",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 3072u, 3072u, "p3");
    kira_shader_entry_t e4 = make_entry(
        0x1004ULL, 0x1002u, 240300u, "radv-24.3",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 6144u, 4096u, "p4");

    assert(kira_shader_cache_put(&cache, &e1) == 0);
    assert(kira_shader_cache_put(&cache, &e2) == 0);
    assert(kira_shader_cache_put(&cache, &e3) == 0);

    /* Touch e1 so LRU order becomes: MRU [e1, e3, e2] LRU. */
    kira_shader_entry_t out;
    assert(kira_shader_cache_get(&cache, &e1.key, &out) == 1);
    assert(out.hit_count == 1u);

    /* Peek e2 must NOT promote e2. */
    assert(kira_shader_cache_peek(&cache, &e2.key, &out) == 1);

    /* Inserting e4 must evict e2 (the least recently used entry). */
    assert(kira_shader_cache_put(&cache, &e4) == 0);

    assert(kira_shader_cache_peek(&cache, &e2.key, NULL) == 0);
    assert(kira_shader_cache_peek(&cache, &e1.key, NULL) == 1);
    assert(kira_shader_cache_peek(&cache, &e3.key, NULL) == 1);
    assert(kira_shader_cache_peek(&cache, &e4.key, NULL) == 1);

    kira_shader_stats_t st;
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.count == 3u);
    assert(st.evictions == 1u);
    assert(st.total_blob_bytes == (1024u + 3072u + 4096u));

    kira_shader_cache_destroy(&cache);
}

static void test_byte_budget_and_update(void) {
    kira_shader_cache_t cache;
    assert(kira_shader_cache_init(&cache, 16u, 8192u) == 0);

    kira_shader_entry_t a = make_entry(
        0xA1ULL, 0x8086u, 240200u, "intel-anv-24.2",
        KIRA_SHADER_API_VKD3D_D3D12, KIRA_SHADER_STAGE_MESH, 0u, 3000u, "mesh_a");
    kira_shader_entry_t b = make_entry(
        0xA2ULL, 0x8086u, 240200u, "intel-anv-24.2",
        KIRA_SHADER_API_VKD3D_D3D12, KIRA_SHADER_STAGE_MESH, 3000u, 3000u, "mesh_b");
    kira_shader_entry_t c = make_entry(
        0xA3ULL, 0x8086u, 240200u, "intel-anv-24.2",
        KIRA_SHADER_API_VKD3D_D3D12, KIRA_SHADER_STAGE_MESH, 6000u, 4000u, "mesh_c");
    kira_shader_entry_t huge = make_entry(
        0xA4ULL, 0x8086u, 240200u, "intel-anv-24.2",
        KIRA_SHADER_API_VKD3D_D3D12, KIRA_SHADER_STAGE_MESH, 0u, 9000u, "too_big");

    assert(kira_shader_cache_put(&cache, &a) == 0);
    assert(kira_shader_cache_put(&cache, &b) == 0);
    /* Inserting c (4000 bytes) pushes total to 10000 > 8192 -> evicts a. */
    assert(kira_shader_cache_put(&cache, &c) == 0);
    assert(kira_shader_cache_peek(&cache, &a.key, NULL) == 0);
    assert(kira_shader_cache_peek(&cache, &b.key, NULL) == 1);
    assert(kira_shader_cache_peek(&cache, &c.key, NULL) == 1);

    /* Entry exceeding max_bytes must be rejected cleanly. */
    assert(kira_shader_cache_put(&cache, &huge) == -2);

    /* Update existing entry b in-place. */
    b.blob_size = 3500u;
    snprintf(b.label, sizeof(b.label), "mesh_b_recompiled");
    assert(kira_shader_cache_put(&cache, &b) == 0);

    kira_shader_entry_t out;
    assert(kira_shader_cache_peek(&cache, &b.key, &out) == 1);
    assert(out.blob_size == 3500u);
    assert(strcmp(out.label, "mesh_b_recompiled") == 0);

    kira_shader_stats_t st;
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.updates == 1u);
    assert(st.evictions == 1u);
    assert(st.total_blob_bytes == 7500u);

    kira_shader_cache_destroy(&cache);
}

static void test_driver_invalidation_and_remove(void) {
    kira_shader_cache_t cache;
    assert(kira_shader_cache_init(&cache, 16u, 0u) == 0);

    kira_shader_entry_t e1 = make_entry(
        1ULL, 0x1002u, 240200u, "amd-radv-24.2",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_VERTEX, 0u, 512u, "old1");
    kira_shader_entry_t e2 = make_entry(
        2ULL, 0x1002u, 240200u, "amd-radv-24.2",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_FRAGMENT, 512u, 512u, "old2");
    kira_shader_entry_t e3 = make_entry(
        3ULL, 0x1002u, 240300u, "amd-radv-24.3",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 1024u, 1024u, "new1");
    kira_shader_entry_t e4 = make_entry(
        4ULL, 0x10DEu, 56577u, "nvidia-565.77",
        KIRA_SHADER_API_DXVK_D3D9, KIRA_SHADER_STAGE_FRAGMENT, 2048u, 768u, "nv1");

    assert(kira_shader_cache_put(&cache, &e1) == 0);
    assert(kira_shader_cache_put(&cache, &e2) == 0);
    assert(kira_shader_cache_put(&cache, &e3) == 0);
    assert(kira_shader_cache_put(&cache, &e4) == 0);

    size_t purged = kira_shader_cache_invalidate_driver(&cache, 0x1002u, "amd-radv-24.2");
    assert(purged == 2u);
    assert(kira_shader_cache_peek(&cache, &e1.key, NULL) == 0);
    assert(kira_shader_cache_peek(&cache, &e2.key, NULL) == 0);
    assert(kira_shader_cache_peek(&cache, &e3.key, NULL) == 1);
    assert(kira_shader_cache_peek(&cache, &e4.key, NULL) == 1);

    assert(kira_shader_cache_remove(&cache, &e4.key) == 1);
    assert(kira_shader_cache_remove(&cache, &e4.key) == 0);

    kira_shader_stats_t st;
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.count == 1u);
    assert(st.invalidations == 3u);
    assert(st.total_blob_bytes == 1024u);

    kira_shader_cache_destroy(&cache);
}

static void test_binary_persistence_and_corruption(void) {
    remove(TEST_INDEX_PATH);

    kira_shader_cache_t src;
    assert(kira_shader_cache_init(&src, 4u, 65536u) == 0);

    kira_shader_entry_t e1 = make_entry(
        0xCAFE0001ULL, 0x1002u, 240301u, "amd-radv-24.3.1",
        KIRA_SHADER_API_DXVK_D3D11,
        KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_FRAGMENT,
        0u, 2048u, "dxvk_shadow_pass");
    kira_shader_entry_t e2 = make_entry(
        0xCAFE0002ULL, 0x1002u, 240301u, "amd-radv-24.3.1",
        KIRA_SHADER_API_DXVK_D3D11,
        KIRA_SHADER_STAGE_COMPUTE,
        2048u, 4096u, "dxvk_ssao_compute");
    kira_shader_entry_t e3 = make_entry(
        0xCAFE0003ULL, 0x10DEu, 56577u, "nvidia-565.77",
        KIRA_SHADER_API_VULKAN,
        KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_GEOMETRY,
        6144u, 1536u, "vk_particle_geo");

    assert(kira_shader_cache_put(&src, &e1) == 0);
    assert(kira_shader_cache_put(&src, &e2) == 0);
    assert(kira_shader_cache_put(&src, &e3) == 0);

    /* Promote e1 to MRU; LRU order is now MRU [e1, e3, e2] LRU. */
    assert(kira_shader_cache_get(&src, &e1.key, NULL) == 1);
    /* Record a miss too so hit rate is 0.5. */
    kira_shader_key_t missing;
    kira_shader_make_key(&missing, 0xDEADULL, 0x1002u, 1u, "none");
    assert(kira_shader_cache_get(&src, &missing, NULL) == 0);
    assert(dabs(kira_shader_cache_hit_rate(&src) - 0.5) < 1e-9);

    assert(kira_shader_cache_save(&src, TEST_INDEX_PATH) == 0);

    /* Reload into a fresh cache and verify entries, stats, and LRU order. */
    kira_shader_cache_t dst;
    memset(&dst, 0, sizeof(dst));
    assert(kira_shader_cache_load(&dst, TEST_INDEX_PATH) == 0);

    kira_shader_stats_t st;
    kira_shader_cache_get_stats(&dst, &st);
    assert(st.capacity == 4u);
    assert(st.max_bytes == 65536u);
    assert(st.count == 3u);
    assert(st.hits == 1u);
    assert(st.misses == 1u);
    assert(st.lookups == 2u);
    assert(st.total_blob_bytes == (2048u + 4096u + 1536u));

    kira_shader_entry_t check;
    assert(kira_shader_cache_peek(&dst, &e1.key, &check) == 1);
    assert(check.hit_count == 1u);
    assert(strcmp(check.label, "dxvk_shadow_pass") == 0);
    assert(check.blob_crc32 == e1.blob_crc32);

    /* Fill remaining 1 slot, then add 1 more -> must evict e2 (proving LRU order
     * was preserved identically across binary save/load!). */
    kira_shader_entry_t e4 = make_entry(
        0xCAFE0004ULL, 0x1002u, 240301u, "amd-radv-24.3.1",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 8000u, 1024u, "extra1");
    kira_shader_entry_t e5 = make_entry(
        0xCAFE0005ULL, 0x1002u, 240301u, "amd-radv-24.3.1",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 9024u, 1024u, "extra2");
    assert(kira_shader_cache_put(&dst, &e4) == 0);
    assert(kira_shader_cache_put(&dst, &e5) == 0);
    assert(kira_shader_cache_peek(&dst, &e2.key, NULL) == 0);
    assert(kira_shader_cache_peek(&dst, &e1.key, NULL) == 1);

    /* Corrupt a payload byte in TEST_INDEX_PATH and verify CRC32 rejects it
     * without destroying the live dst cache. */
    FILE *fp = fopen(TEST_INDEX_PATH, "r+b");
    assert(fp != NULL);
    assert(fseek(fp, 80L, SEEK_SET) == 0);
    int ch = fgetc(fp);
    assert(ch != EOF);
    assert(fseek(fp, 80L, SEEK_SET) == 0);
    assert(fputc(ch ^ 0x5A, fp) != EOF);
    fclose(fp);

    assert(kira_shader_cache_load(&dst, TEST_INDEX_PATH) == -9);
    assert(kira_shader_cache_peek(&dst, &e1.key, NULL) == 1);

    kira_shader_cache_destroy(&src);
    kira_shader_cache_destroy(&dst);
    assert(remove(TEST_INDEX_PATH) == 0);
}

static void test_stress_rehash_and_eviction(void) {
    kira_shader_cache_t cache;
    assert(kira_shader_cache_init(&cache, 64u, 0u) == 0);

    for (uint64_t i = 0; i < 500u; ++i) {
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "pipeline_%llu", (unsigned long long)i);
        uint64_t h = kira_shader_hash_fnv1a64(&i, sizeof(i));
        kira_shader_entry_t e = make_entry(
            h, 0x1002u, 240300u, "amd-radv-24.3.0",
            KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE,
            i * 256u, 256u, lbl);
        assert(kira_shader_cache_put(&cache, &e) == 0);
    }

    kira_shader_stats_t st;
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.count == 64u);
    assert(st.inserts == 500u);
    assert(st.evictions == 436u);
    assert(st.total_blob_bytes == 64u * 256u);

    /* Most recent 64 entries must be present; oldest must be evicted. */
    uint64_t old_i = 0u;
    kira_shader_key_t old_k;
    kira_shader_make_key(&old_k, kira_shader_hash_fnv1a64(&old_i, sizeof(old_i)),
                         0x1002u, 240300u, "amd-radv-24.3.0");
    assert(kira_shader_cache_peek(&cache, &old_k, NULL) == 0);

    uint64_t new_i = 499u;
    kira_shader_key_t new_k;
    kira_shader_make_key(&new_k, kira_shader_hash_fnv1a64(&new_i, sizeof(new_i)),
                         0x1002u, 240300u, "amd-radv-24.3.0");
    assert(kira_shader_cache_get(&cache, &new_k, NULL) == 1);

    kira_shader_cache_clear(&cache);
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.count == 0u);
    assert(st.total_blob_bytes == 0u);

    kira_shader_cache_destroy(&cache);
}

static void test_adversarial_keys_and_paths(void) {
    kira_shader_cache_t cache;
    assert(kira_shader_cache_init(&cache, 8u, 0u) == 0);

    /* Reject "../" traversal, leading '-', and control chars in driver_tag keys */
    kira_shader_entry_t bad_trav = make_entry(
        0xBEEF1ULL, 0x1002u, 1u, "../etc/passwd",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_VERTEX, 0u, 256u, "bad1");
    kira_shader_entry_t bad_dash = make_entry(
        0xBEEF2ULL, 0x1002u, 1u, "-radv-flag",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_VERTEX, 0u, 256u, "bad2");
    kira_shader_entry_t bad_ctrl = make_entry(
        0xBEEF3ULL, 0x1002u, 1u, "radv\n24.3",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_VERTEX, 0u, 256u, "bad3");

    assert(kira_shader_cache_put(&cache, &bad_trav) == -1);
    assert(kira_shader_cache_put(&cache, &bad_dash) == -1);
    assert(kira_shader_cache_put(&cache, &bad_ctrl) == -1);
    assert(kira_shader_cache_get(&cache, &bad_trav.key, NULL) == -1);
    assert(kira_shader_cache_peek(&cache, &bad_dash.key, NULL) == -1);
    assert(kira_shader_cache_remove(&cache, &bad_ctrl.key) == -1);

    /* Reject "../", leading '-', and control chars in persistence paths */
    assert(kira_shader_cache_save(&cache, "../escape.idx") == -1);
    assert(kira_shader_cache_save(&cache, "-flag.idx") == -1);
    assert(kira_shader_cache_save(&cache, "./build/bad\n.idx") == -1);
    assert(kira_shader_cache_load(&cache, "../escape.idx") == -1);
    assert(kira_shader_cache_load(&cache, "-flag.idx") == -1);
    assert(kira_shader_cache_load(&cache, "./build/bad\t.idx") == -1);

    /* Reject symlink target via O_NOFOLLOW on save and load */
    remove(TEST_INDEX_PATH);
    remove(TEST_SYMLINK_PATH);
    assert(kira_shader_cache_save(&cache, TEST_INDEX_PATH) == 0);
    assert(symlink("kira_shader_test.idx", TEST_SYMLINK_PATH) == 0);
    assert(kira_shader_cache_save(&cache, TEST_SYMLINK_PATH) < 0);
    assert(kira_shader_cache_load(&cache, TEST_SYMLINK_PATH) < 0);
    assert(remove(TEST_SYMLINK_PATH) == 0);
    assert(remove(TEST_INDEX_PATH) == 0);

    kira_shader_cache_destroy(&cache);
}

static void put_u64_le_test(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
    p[4] = (uint8_t)((v >> 32) & 0xffu);
    p[5] = (uint8_t)((v >> 40) & 0xffu);
    p[6] = (uint8_t)((v >> 48) & 0xffu);
    p[7] = (uint8_t)((v >> 56) & 0xffu);
}

static void test_replay_policy_and_clamping(void) {
    /* RFC-W20-T3-B: validate policy bounds. */
    assert(kira_shader_replay_policy_validate(NULL) < 0);

    kira_shader_replay_policy_t valid_max = {
        .cgroup_memory_max = KIRA_SHADER_REPLAY_MAX_BYTES,
        .worker_timeout_ms = 60000U,
        .max_workers = 16U,
        .prefer_gpl_dxvk = true
    };
    assert(kira_shader_replay_policy_validate(&valid_max) == 0);

    kira_shader_replay_policy_t valid_small = {
        .cgroup_memory_max = 512ULL * 1024ULL * 1024ULL,
        .worker_timeout_ms = 5000U,
        .max_workers = 4U,
        .prefer_gpl_dxvk = false
    };
    assert(kira_shader_replay_policy_validate(&valid_small) == 0);

    /* Reject > 2 GiB and == 0 cgroup memory caps. */
    kira_shader_replay_policy_t bad_mem_over = valid_max;
    bad_mem_over.cgroup_memory_max = KIRA_SHADER_REPLAY_MAX_BYTES + 1ULL;
    assert(kira_shader_replay_policy_validate(&bad_mem_over) < 0);

    kira_shader_replay_policy_t bad_mem_zero = valid_max;
    bad_mem_zero.cgroup_memory_max = 0ULL;
    assert(kira_shader_replay_policy_validate(&bad_mem_zero) < 0);

    /* Reject timeout_ms == 0 and timeout_ms > 60000U. */
    kira_shader_replay_policy_t bad_to_zero = valid_max;
    bad_to_zero.worker_timeout_ms = 0U;
    assert(kira_shader_replay_policy_validate(&bad_to_zero) < 0);

    kira_shader_replay_policy_t bad_to_over = valid_max;
    bad_to_over.worker_timeout_ms = 60001U;
    assert(kira_shader_replay_policy_validate(&bad_to_over) < 0);

    /* Reject max_workers == 0 and max_workers > 16U. */
    kira_shader_replay_policy_t bad_wk_zero = valid_max;
    bad_wk_zero.max_workers = 0U;
    assert(kira_shader_replay_policy_validate(&bad_wk_zero) < 0);

    kira_shader_replay_policy_t bad_wk_over = valid_max;
    bad_wk_over.max_workers = 17U;
    assert(kira_shader_replay_policy_validate(&bad_wk_over) < 0);

    /* Verify kira_shader_cache_init() clamps 0 and > 2 GiB to 2 GiB. */
    kira_shader_cache_t cache;
    kira_shader_stats_t st;
    assert(kira_shader_cache_init(&cache, 8u, 0ULL) == 0);
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.max_bytes == KIRA_SHADER_REPLAY_MAX_BYTES);
    kira_shader_cache_destroy(&cache);

    assert(kira_shader_cache_init(&cache, 8u, KIRA_SHADER_REPLAY_MAX_BYTES + 4096ULL) == 0);
    kira_shader_cache_get_stats(&cache, &st);
    assert(st.max_bytes == KIRA_SHADER_REPLAY_MAX_BYTES);
    kira_shader_cache_destroy(&cache);

    /* Verify kira_shader_cache_load() clamps untrusted on-disk max_bytes
     * when patched to 0 or > 2 GiB. */
    remove(TEST_INDEX_PATH);
    kira_shader_cache_t src;
    assert(kira_shader_cache_init(&src, 4u, 65536ULL) == 0);
    kira_shader_entry_t e1 = make_entry(
        0xD15C0001ULL, 0x1002u, 240301u, "amd-radv-24.3.1",
        KIRA_SHADER_API_VULKAN, KIRA_SHADER_STAGE_COMPUTE, 0u, 1024u, "clamp_test");
    assert(kira_shader_cache_put(&src, &e1) == 0);
    assert(kira_shader_cache_save(&src, TEST_INDEX_PATH) == 0);
    kira_shader_cache_destroy(&src);

    /* Patch on-disk header max_bytes (offset 16) to 0ULL. */
    uint8_t raw8[8];
    put_u64_le_test(raw8, 0ULL);
    FILE *fp = fopen(TEST_INDEX_PATH, "r+b");
    assert(fp != NULL);
    assert(fseek(fp, 16L, SEEK_SET) == 0);
    assert(fwrite(raw8, 1u, sizeof(raw8), fp) == sizeof(raw8));
    fclose(fp);

    kira_shader_cache_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    assert(kira_shader_cache_load(&loaded, TEST_INDEX_PATH) == 0);
    kira_shader_cache_get_stats(&loaded, &st);
    assert(st.max_bytes == KIRA_SHADER_REPLAY_MAX_BYTES);
    assert(st.count == 1u);
    kira_shader_cache_destroy(&loaded);

    /* Patch on-disk header max_bytes (offset 16) to 8 GiB (> 2 GiB). */
    put_u64_le_test(raw8, 8ULL * 1024ULL * 1024ULL * 1024ULL);
    fp = fopen(TEST_INDEX_PATH, "r+b");
    assert(fp != NULL);
    assert(fseek(fp, 16L, SEEK_SET) == 0);
    assert(fwrite(raw8, 1u, sizeof(raw8), fp) == sizeof(raw8));
    fclose(fp);

    memset(&loaded, 0, sizeof(loaded));
    assert(kira_shader_cache_load(&loaded, TEST_INDEX_PATH) == 0);
    kira_shader_cache_get_stats(&loaded, &st);
    assert(st.max_bytes == KIRA_SHADER_REPLAY_MAX_BYTES);
    assert(st.count == 1u);
    kira_shader_cache_destroy(&loaded);

    assert(remove(TEST_INDEX_PATH) == 0);
}

static void test_spirv_header_validation(void) {
    /* Valid minimal 20-byte SPIR-V header (little-endian magic 0x07230203). */
    uint8_t valid20[20];
    memset(valid20, 0, sizeof(valid20));
    valid20[0] = 0x03u;
    valid20[1] = 0x02u;
    valid20[2] = 0x23u;
    valid20[3] = 0x07u;
    assert(kira_shader_validate_spirv_hdr(valid20, sizeof(valid20)) == 0);

    /* Valid 28-byte SPIR-V module (multiple of 4, >= 20). */
    uint8_t valid28[28];
    memset(valid28, 0, sizeof(valid28));
    memcpy(valid28, valid20, 4u);
    assert(kira_shader_validate_spirv_hdr(valid28, sizeof(valid28)) == 0);

    /* Reject NULL buffer. */
    assert(kira_shader_validate_spirv_hdr(NULL, 20u) < 0);

    /* Reject truncated (< 20 bytes) even with valid magic. */
    assert(kira_shader_validate_spirv_hdr(valid20, 0u) < 0);
    assert(kira_shader_validate_spirv_hdr(valid20, 4u) < 0);
    assert(kira_shader_validate_spirv_hdr(valid20, 16u) < 0);
    assert(kira_shader_validate_spirv_hdr(valid20, 19u) < 0);

    /* Reject non-4-byte-aligned lengths >= 20. */
    uint8_t unaligned[24];
    memset(unaligned, 0, sizeof(unaligned));
    memcpy(unaligned, valid20, 4u);
    assert(kira_shader_validate_spirv_hdr(unaligned, 21u) < 0);
    assert(kira_shader_validate_spirv_hdr(unaligned, 22u) < 0);
    assert(kira_shader_validate_spirv_hdr(unaligned, 23u) < 0);
    assert(kira_shader_validate_spirv_hdr(unaligned, 24u) == 0);

    /* Reject big-endian or corrupted magic bytes. */
    uint8_t bad_be[20];
    memset(bad_be, 0, sizeof(bad_be));
    bad_be[0] = 0x07u;
    bad_be[1] = 0x23u;
    bad_be[2] = 0x02u;
    bad_be[3] = 0x03u;
    assert(kira_shader_validate_spirv_hdr(bad_be, sizeof(bad_be)) < 0);

    uint8_t bad_zero[20];
    memset(bad_zero, 0, sizeof(bad_zero));
    assert(kira_shader_validate_spirv_hdr(bad_zero, sizeof(bad_zero)) < 0);
}

static void test_bytes_to_evict_cap_and_overflow(void) {
    assert(KIRA_SHADER_MAX_CACHE_BYTES == (2ULL * 1024ULL * 1024ULL * 1024ULL));

    /* Fits within explicit cap without eviction. */
    assert(kira_shader_bytes_to_evict(1000ULL, 500ULL, 2000ULL) == 0ULL);
    assert(kira_shader_bytes_to_evict(1000ULL, 1000ULL, 2000ULL) == 0ULL);

    /* Exceeds explicit cap -> exact eviction delta. */
    assert(kira_shader_bytes_to_evict(1500ULL, 800ULL, 2000ULL) == 300ULL);
    assert(kira_shader_bytes_to_evict(2500ULL, 500ULL, 2000ULL) == 1000ULL);

    /* cap_bytes == 0 and cap_bytes > 2 GiB clamp to KIRA_SHADER_MAX_CACHE_BYTES. */
    uint64_t near_2g = KIRA_SHADER_MAX_CACHE_BYTES - 1024ULL;
    assert(kira_shader_bytes_to_evict(near_2g, 1024ULL, 0ULL) == 0ULL);
    assert(kira_shader_bytes_to_evict(near_2g, 4096ULL, 0ULL) == 3072ULL);
    assert(kira_shader_bytes_to_evict(near_2g, 4096ULL,
                                      8ULL * 1024ULL * 1024ULL * 1024ULL) == 3072ULL);

    /* Overflow-safe calculations near UINT64_MAX. */
    uint64_t one_g = 1024ULL * 1024ULL * 1024ULL;
    assert(kira_shader_bytes_to_evict(one_g, UINT64_MAX,
                                      KIRA_SHADER_MAX_CACHE_BYTES) == (UINT64_MAX - one_g));
    assert(kira_shader_bytes_to_evict(UINT64_MAX, 1000ULL,
                                      KIRA_SHADER_MAX_CACHE_BYTES) ==
           (UINT64_MAX - KIRA_SHADER_MAX_CACHE_BYTES + 1000ULL));
    assert(kira_shader_bytes_to_evict(UINT64_MAX, UINT64_MAX,
                                      KIRA_SHADER_MAX_CACHE_BYTES) == UINT64_MAX);
}

int main(void) {
    test_hash_and_key_isolation();
    test_lru_capacity_eviction();
    test_byte_budget_and_update();
    test_driver_invalidation_and_remove();
    test_binary_persistence_and_corruption();
    test_stress_rehash_and_eviction();
    test_adversarial_keys_and_paths();
    test_replay_policy_and_clamping();
    test_spirv_header_validation();
    test_bytes_to_evict_cap_and_overflow();

    printf("test_shader: ALL TESTS PASSED\n");
    return 0;
}
