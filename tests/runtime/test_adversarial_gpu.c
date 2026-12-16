#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kira_shader.h"
#include "kira_shader_spirv.h"
#include "kira_vk_desc.h"
#include "kira_vk_mem.h"
#include "kira_vk_sync2.h"
#include "kira_vulkan_pipeline.h"

extern kira_vkpipe_status_t kira_vkpipe_selftest_layer3(void);

#define TEST_ASSERT(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            abort();                                                          \
        }                                                                     \
    } while (0)

static uint64_t prng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * UINT64_C(2685821657736338717);
}

static void write_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/* =========================================================================
 * 1. kira_shader adversarial tests (path traversal, forged index, overflow)
 * ========================================================================= */
static void test_adversarial_shader(void) {
    kira_shader_cache_t cache;
    TEST_ASSERT(kira_shader_cache_init(&cache, 16u, 4096u) == 0);

    kira_shader_entry_t e;
    memset(&e, 0, sizeof(e));
    kira_shader_make_key(&e.key, UINT64_C(0x1122334455667788), 0x1002u, 1u, "radv");
    e.api = KIRA_SHADER_API_VULKAN;
    e.stage_mask = 0x10u;
    e.blob_size = 512u;
    e.blob_crc32 = 0x12345678u;
    TEST_ASSERT(kira_shader_cache_put(&cache, &e) == 0);

    /* Path traversal and unsafe path rejection */
    const char *bad_paths[] = {
        NULL,
        "",
        "..",
        "../evil.bin",
        "/tmp/../evil.bin",
        "/tmp/foo/../../evil.bin",
        "-rf",
        "/tmp/bad\npath.bin",
        "/tmp/bad\x01path.bin",
    };
    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        TEST_ASSERT(kira_shader_cache_save(&cache, bad_paths[i]) < 0);
        TEST_ASSERT(kira_shader_cache_load(&cache, bad_paths[i]) < 0);
    }

    /* Symlink rejection on save/load */
    const char *real_path = "/tmp/kira_adv_shader_real.bin";
    const char *link_path = "/tmp/kira_adv_shader_link.bin";
    (void)unlink(link_path);
    (void)unlink(real_path);
    TEST_ASSERT(kira_shader_cache_save(&cache, real_path) == 0);
    if (symlink(real_path, link_path) == 0) {
        TEST_ASSERT(kira_shader_cache_save(&cache, link_path) < 0);
        TEST_ASSERT(kira_shader_cache_load(&cache, link_path) < 0);
        (void)unlink(link_path);
    }

    /* Forged duplicate-key index payload (384-byte record stride) with valid CRC32 */
    FILE *fp = fopen(real_path, "rb");
    TEST_ASSERT(fp != NULL);
    uint8_t idx_buf[64u + 384u * 2u];
    size_t nread = fread(idx_buf, 1u, 64u + 384u, fp);
    fclose(fp);
    TEST_ASSERT(nread == 64u + 384u);

    /* Duplicate entry 0 -> entry 1, set entry_cnt = 2, recompute CRC32 */
    memcpy(idx_buf + 64u + 384u, idx_buf + 64u, 384u);
    write_le32(idx_buf + 12u, 2u);
    uint32_t forged_crc = kira_shader_crc32(idx_buf + 64u, 384u * 2u);
    write_le32(idx_buf + 56u, forged_crc);

    const char *forged_path = "/tmp/kira_adv_shader_forged.bin";
    fp = fopen(forged_path, "wb");
    TEST_ASSERT(fp != NULL);
    TEST_ASSERT(fwrite(idx_buf, 1u, sizeof(idx_buf), fp) == sizeof(idx_buf));
    fclose(fp);

    kira_shader_cache_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    TEST_ASSERT(kira_shader_cache_load(&loaded, forged_path) < 0);
    TEST_ASSERT(!loaded.initialized);

    /* Valid-CRC 1-entry KSHD with invalid api enum (99) must be rejected */
    write_le32(idx_buf + 12u, 1u);
    write_le32(idx_buf + 64u + 16u, 99u);
    forged_crc = kira_shader_crc32(idx_buf + 64u, 384u);
    write_le32(idx_buf + 56u, forged_crc);
    fp = fopen(forged_path, "wb");
    TEST_ASSERT(fp != NULL);
    TEST_ASSERT(fwrite(idx_buf, 1u, 64u + 384u, fp) == 64u + 384u);
    fclose(fp);
    TEST_ASSERT(kira_shader_cache_load(&loaded, forged_path) < 0);
    TEST_ASSERT(!loaded.initialized);

    /* Valid-CRC 1-entry KSHD with ".." in driver_tag must be rejected */
    write_le32(idx_buf + 64u + 16u, (uint32_t)KIRA_SHADER_API_VULKAN);
    idx_buf[64u + 64u] = '.';
    idx_buf[64u + 65u] = '.';
    idx_buf[64u + 66u] = '\0';
    forged_crc = kira_shader_crc32(idx_buf + 64u, 384u);
    write_le32(idx_buf + 56u, forged_crc);
    fp = fopen(forged_path, "wb");
    TEST_ASSERT(fp != NULL);
    TEST_ASSERT(fwrite(idx_buf, 1u, 64u + 384u, fp) == 64u + 384u);
    fclose(fp);
    TEST_ASSERT(kira_shader_cache_load(&loaded, forged_path) < 0);
    TEST_ASSERT(!loaded.initialized);

    /* Truncated index file */
    fp = fopen(forged_path, "wb");
    TEST_ASSERT(fp != NULL);
    TEST_ASSERT(fwrite(idx_buf, 1u, 32u, fp) == 32u);
    fclose(fp);
    TEST_ASSERT(kira_shader_cache_load(&loaded, forged_path) < 0);

    (void)unlink(real_path);
    (void)unlink(forged_path);

    /* SPIR-V header validation edge cases */
    uint8_t spv_hdr[20] = {0};
    TEST_ASSERT(kira_shader_validate_spirv_hdr(NULL, 20u) < 0);
    TEST_ASSERT(kira_shader_validate_spirv_hdr(spv_hdr, 16u) < 0);
    TEST_ASSERT(kira_shader_validate_spirv_hdr(spv_hdr, 21u) < 0);
    TEST_ASSERT(kira_shader_validate_spirv_hdr(spv_hdr, 20u) < 0);
    write_le32(spv_hdr, 0x07230203u);
    TEST_ASSERT(kira_shader_validate_spirv_hdr(spv_hdr, 20u) == 0);

    /* Overflow-safe eviction byte calculation */
    uint64_t ev = kira_shader_bytes_to_evict(UINT64_MAX, UINT64_MAX, 4096u);
    TEST_ASSERT(ev == UINT64_MAX);
    TEST_ASSERT(kira_shader_bytes_to_evict(2048u, 1024u, 4096u) == 0u);
    TEST_ASSERT(kira_shader_bytes_to_evict(3500u, 1000u, 4096u) == 404u);

    TEST_ASSERT(kira_shader_w32_selftest() == 0);
    kira_shader_cache_destroy(&cache);
    printf("[PASS] test_adversarial_shader\n");
}

/* =========================================================================
 * 2. kira_shader_spirv adversarial & deterministic fuzz tests
 * ========================================================================= */
static void test_adversarial_spirv(void) {
    kira_spv_module_t mod;

    /* Truncated / unaligned / bad magic / zero bound / non-zero schema */
    uint8_t short_bytes[21] = {0x03, 0x02, 0x23, 0x07};
    TEST_ASSERT(kira_spv_parse_bytes(short_bytes, 16u, &mod) == KIRA_SPV_ERR_TOO_SMALL);
    TEST_ASSERT(kira_spv_parse_bytes(short_bytes, 21u, &mod) == KIRA_SPV_ERR_UNALIGNED);

    uint32_t bad_hdr[5] = {0xDEADBEEFu, 0x00010500u, 0u, 10u, 0u};
    TEST_ASSERT(kira_spv_parse_words(bad_hdr, 5u, &mod) == KIRA_SPV_ERR_BAD_MAGIC);

    bad_hdr[0] = KIRA_SPV_MAGIC;
    bad_hdr[3] = 0u; /* bound == 0 */
    TEST_ASSERT(kira_spv_parse_words(bad_hdr, 5u, &mod) == KIRA_SPV_ERR_BAD_ID);

    bad_hdr[3] = 10u;
    bad_hdr[4] = 1u; /* non-zero schema */
    TEST_ASSERT(kira_spv_parse_words(bad_hdr, 5u, &mod) == KIRA_SPV_ERR_BAD_SCHEMA);

    /* Zero word count & truncated instruction */
    uint32_t bad_wc0[6] = {KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u, 0x00000011u};
    TEST_ASSERT(kira_spv_parse_words(bad_wc0, 6u, &mod) == KIRA_SPV_ERR_BAD_WORD_COUNT);

    uint32_t trunc_inst[6] = {KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u, (4u << 16) | 17u};
    TEST_ASSERT(kira_spv_parse_words(trunc_inst, 6u, &mod) == KIRA_SPV_ERR_TRUNCATED);

    /* Unterminated string in OpEntryPoint (no NUL byte) */
    uint32_t bad_ep[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u,
        (4u << 16) | KIRA_SPV_OP_ENTRY_POINT,
        5u, /* GLCompute */
        1u, /* entry_id */
        0x41414141u /* "AAAA" without NUL */
    };
    TEST_ASSERT(kira_spv_parse_words(bad_ep, 9u, &mod) == KIRA_SPV_ERR_MALFORMED_STRING);

    /* Out-of-bound ID in OpEntryPoint */
    uint32_t bad_id[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u,
        (4u << 16) | KIRA_SPV_OP_ENTRY_POINT,
        5u,
        10u, /* >= bound (10) */
        0x006e6961u /* "ain\0" */
    };
    TEST_ASSERT(kira_spv_parse_words(bad_id, 9u, &mod) == KIRA_SPV_ERR_BAD_ID);

    /* Duplicate OpMemoryModel must be rejected */
    uint32_t dup_mm[11] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u,
        (3u << 16) | KIRA_SPV_OP_MEMORY_MODEL, KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
        (3u << 16) | KIRA_SPV_OP_MEMORY_MODEL, KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450
    };
    TEST_ASSERT(kira_spv_parse_words(dup_mm, 11u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);

    /* Empty OpEntryPoint name ("\0\0\0\0") must be rejected */
    uint32_t empty_ep[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u,
        (4u << 16) | KIRA_SPV_OP_ENTRY_POINT,
        5u,
        1u,
        0x00000000u
    };
    TEST_ASSERT(kira_spv_parse_words(empty_ep, 9u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);

    /* Malformed OpDecorate operand count (wc == 2 < 3) must be rejected */
    uint32_t bad_dec[7] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 10u, 0u,
        (2u << 16) | KIRA_SPV_OP_DECORATE,
        1u
    };
    TEST_ASSERT(kira_spv_parse_words(bad_dec, 7u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);

    /* No 4 MiB cap: UINT32_MAX bound is accepted */
    uint32_t huge_bound[5] = {KIRA_SPV_MAGIC, 0x00010500u, 0u, UINT32_MAX, 0u};
    TEST_ASSERT(kira_spv_parse_words(huge_bound, 5u, &mod) == KIRA_SPV_OK);
    TEST_ASSERT(mod.header.bound == UINT32_MAX);

    /* Build a valid SPIR-V shader, stream via pipe(), and fuzz mutations */
    uint32_t spv_buf[64];
    kira_spv_builder_t b;
    TEST_ASSERT(kira_spv_builder_init(&b, spv_buf, 64u, 1u, 5u, 0x4B495241u) == KIRA_SPV_OK);
    uint32_t fn_id = kira_spv_builder_alloc_id(&b);
    TEST_ASSERT(fn_id == 1u);
    TEST_ASSERT(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_SHADER) == KIRA_SPV_OK);
    TEST_ASSERT(kira_spv_builder_emit_entry_point(&b, 5u, fn_id, "main_cs", NULL, 0u) == KIRA_SPV_OK);
    uint32_t ls[3] = {8u, 8u, 1u};
    TEST_ASSERT(kira_spv_builder_emit_execution_mode(&b, fn_id, 17u, ls, 3u) == KIRA_SPV_OK);
    TEST_ASSERT(kira_spv_builder_emit_decorate(&b, fn_id, 33u, true, 0u) == KIRA_SPV_OK);
    size_t word_cnt = 0u;
    TEST_ASSERT(kira_spv_builder_finalize(&b, &word_cnt) == KIRA_SPV_OK);

    int pipefd[2];
    TEST_ASSERT(pipe(pipefd) == 0);
    size_t byte_cnt = word_cnt * sizeof(uint32_t);
    TEST_ASSERT((size_t)write(pipefd[1], spv_buf, byte_cnt) == byte_cnt);
    close(pipefd[1]);
    TEST_ASSERT(kira_spv_parse_fd(pipefd[0], NULL, NULL, &mod) == KIRA_SPV_OK);
    close(pipefd[0]);
    TEST_ASSERT(kira_spv_has_capability(&mod, KIRA_SPV_CAP_SHADER));
    TEST_ASSERT(kira_spv_find_entry_point(&mod, "main_cs") != NULL);

    /* Deterministic byte-mutation fuzz loop (seed 0x5A17C0DECAFEBABE) */
    uint64_t seed = UINT64_C(0x5A17C0DECAFEBABE);
    uint8_t fuzz_bytes[256];
    for (int iter = 0; iter < 500; ++iter) {
        memcpy(fuzz_bytes, spv_buf, byte_cnt);
        size_t flen = (size_t)(prng_next(&seed) % (byte_cnt + 1u));
        size_t flips = 1u + (size_t)(prng_next(&seed) % 4u);
        for (size_t f = 0; f < flips && flen > 0u; ++f) {
            size_t pos = (size_t)(prng_next(&seed) % flen);
            fuzz_bytes[pos] ^= (uint8_t)(1u + (prng_next(&seed) % 255u));
        }
        kira_spv_status_t st = kira_spv_parse_bytes(fuzz_bytes, flen, &mod);
        TEST_ASSERT(st == KIRA_SPV_OK || st < 0);
    }

    TEST_ASSERT(kira_shader_spirv_layer3_selftest() == 0);
    printf("[PASS] test_adversarial_spirv\n");
}

/* =========================================================================
 * 3. kira_vk_desc adversarial & fuzz tests
 * ========================================================================= */
static void test_adversarial_vk_desc(void) {
    uint32_t totals[KIRA_VKDESC_TYPE_COUNT];

    /* Descriptor count overflow in layout validation */
    kira_vkdesc_binding_t ovf_bindings[2] = {
        { .binding = 0u, .type = KIRA_VKDESC_TYPE_UNIFORM_BUFFER, .descriptor_count = UINT32_MAX, .stage_flags = 1u, .binding_flags = 0u },
        { .binding = 1u, .type = KIRA_VKDESC_TYPE_UNIFORM_BUFFER, .descriptor_count = 1u, .stage_flags = 1u, .binding_flags = 0u },
    };
    kira_vkdesc_set_layout_t ovf_layout = {
        .bindings = ovf_bindings,
        .binding_count = 2u,
        .flags = 0u
    };
    TEST_ASSERT(kira_vkdesc_validate_layout(&ovf_layout, totals) == KIRA_VKDESC_ERR_OVERFLOW);

    /* Duplicate binding rejection */
    ovf_bindings[0].descriptor_count = 1u;
    ovf_bindings[1].binding = 0u;
    TEST_ASSERT(kira_vkdesc_validate_layout(&ovf_layout, totals) == KIRA_VKDESC_ERR_INVALID_LAYOUT);

    /* Variable-count flag on non-highest binding */
    ovf_bindings[1].binding = 1u;
    ovf_bindings[0].binding_flags = KIRA_VKDESC_BINDING_VARIABLE_COUNT;
    TEST_ASSERT(kira_vkdesc_validate_layout(&ovf_layout, totals) == KIRA_VKDESC_ERR_INVALID_LAYOUT);

    /* Pool exhaustion & ABA stale handle rejection */
    kira_vkdesc_pool_t *pool = (kira_vkdesc_pool_t *)calloc(1u, sizeof(*pool));
    TEST_ASSERT(pool != NULL);

    kira_vkdesc_pool_config_t pcfg = {
        .max_sets = 2u,
        .capacity = { 2u, 0u, 4u, 0u, 0u },
        .flags = KIRA_VKDESC_POOL_FREE_DESCRIPTOR_SET
    };
    TEST_ASSERT(kira_vkdesc_pool_init(pool, &pcfg) == KIRA_VKDESC_OK);

    kira_vkdesc_binding_t b0 = {
        .binding = 0u, .type = KIRA_VKDESC_TYPE_UNIFORM_BUFFER,
        .descriptor_count = 2u, .stage_flags = 1u, .binding_flags = 0u
    };
    kira_vkdesc_set_layout_t l0 = { .bindings = &b0, .binding_count = 1u, .flags = 0u };

    kira_vkdesc_set_handle_t h1 = 0u;
    kira_vkdesc_set_handle_t h2 = 0u;
    TEST_ASSERT(kira_vkdesc_alloc_set(pool, &l0, &h1) == KIRA_VKDESC_OK);
    TEST_ASSERT(kira_vkdesc_alloc_set(pool, &l0, &h2) == KIRA_VKDESC_ERR_OUT_OF_POOL_MEMORY);
    TEST_ASSERT(kira_vkdesc_free_set(pool, h1) == KIRA_VKDESC_OK);
    TEST_ASSERT(!kira_vkdesc_set_is_valid(pool, h1));
    TEST_ASSERT(kira_vkdesc_free_set(pool, h1) == KIRA_VKDESC_ERR_STALE_HANDLE);
    TEST_ASSERT(kira_vkdesc_pool_verify(pool) == KIRA_VKDESC_OK);
    kira_vkdesc_pool_destroy(pool);
    free(pool);

    /* Bindless deterministic PRNG fuzzing */
    kira_vkdesc_bindless_table_t *tbl = (kira_vkdesc_bindless_table_t *)calloc(1u, sizeof(*tbl));
    TEST_ASSERT(tbl != NULL);
    TEST_ASSERT(kira_vkdesc_bindless_init(tbl, 64u) == KIRA_VKDESC_OK);

    kira_vkdesc_bindless_handle_t handles[64];
    for (size_t i = 0; i < 64u; ++i) {
        handles[i] = 0u;
    }

    uint64_t seed = UINT64_C(0xDECAF0123456789A);
    for (int step = 0; step < 600; ++step) {
        size_t slot = (size_t)(prng_next(&seed) % 64u);
        uint32_t op = (uint32_t)(prng_next(&seed) % 3u);
        kira_vkdesc_bindless_entry_t ent = {
            .type = (kira_vkdesc_type_t)(prng_next(&seed) % KIRA_VKDESC_TYPE_COUNT),
            .gpu_resource_id = (uint64_t)(step + 1),
            .sampler_id = 0u,
            .flags = 0u
        };
        if (op == 0u && handles[slot] == 0u) {
            TEST_ASSERT(kira_vkdesc_bindless_alloc(tbl, &ent, &handles[slot]) == KIRA_VKDESC_OK);
        } else if (op == 1u && handles[slot] != 0u) {
            TEST_ASSERT(kira_vkdesc_bindless_update(tbl, handles[slot], &ent) == KIRA_VKDESC_OK);
        } else if (op == 2u && handles[slot] != 0u) {
            TEST_ASSERT(kira_vkdesc_bindless_free(tbl, handles[slot]) == KIRA_VKDESC_OK);
            TEST_ASSERT(!kira_vkdesc_bindless_is_valid(tbl, handles[slot]));
            handles[slot] = 0u;
        }
    }
    TEST_ASSERT(kira_vkdesc_bindless_verify(tbl) == KIRA_VKDESC_OK);

    /* Corrupted free_stack index must be rejected cleanly without OOB write */
    if (tbl->free_top > 0u) {
        int32_t saved_idx = tbl->free_stack[tbl->free_top - 1u];
        kira_vkdesc_bindless_entry_t corrupt_ent = {
            .type = KIRA_VKDESC_TYPE_UNIFORM_BUFFER,
            .gpu_resource_id = 999u,
            .sampler_id = 0u,
            .flags = 0u
        };
        kira_vkdesc_bindless_handle_t bad_h = 0u;
        tbl->free_stack[tbl->free_top - 1u] = (int32_t)tbl->capacity;
        TEST_ASSERT(kira_vkdesc_bindless_alloc(tbl, &corrupt_ent, &bad_h) == KIRA_VKDESC_ERR_CORRUPTED);
        tbl->free_stack[tbl->free_top - 1u] = -1;
        TEST_ASSERT(kira_vkdesc_bindless_alloc(tbl, &corrupt_ent, &bad_h) == KIRA_VKDESC_ERR_CORRUPTED);
        tbl->free_stack[tbl->free_top - 1u] = saved_idx;
        TEST_ASSERT(kira_vkdesc_bindless_verify(tbl) == KIRA_VKDESC_OK);
    }

    kira_vkdesc_bindless_destroy(tbl);
    free(tbl);
    printf("[PASS] test_adversarial_vk_desc\n");
}

/* =========================================================================
 * 4. kira_vk_mem adversarial tests (overflow, granularity, double free)
 * ========================================================================= */
static void test_adversarial_vk_mem(void) {
    kira_vkmem_pool_t pool;
    kira_vkmem_pool_config_t cfg = {
        .total_size = UINT64_C(1024) * 1024u,
        .buffer_image_granularity = 4096u,
        .heap_flags = KIRA_VKMEM_HEAP_DEVICE_LOCAL
    };
    TEST_ASSERT(kira_vkmem_pool_init(&pool, &cfg) == KIRA_VKMEM_OK);

    kira_vkmem_alloc_t a1, a2;
    /* Non-power-of-two alignment & size overflow */
    TEST_ASSERT(kira_vkmem_alloc(&pool, 256u, 3u, KIRA_VKMEM_TYPE_BUFFER, &a1) == KIRA_VKMEM_ERR_INVALID_ALIGNMENT);
    TEST_ASSERT(kira_vkmem_alloc(&pool, UINT64_MAX, 4096u, KIRA_VKMEM_TYPE_BUFFER, &a1) == KIRA_VKMEM_ERR_OUT_OF_MEMORY);

    /* bufferImageGranularity isolation */
    TEST_ASSERT(kira_vkmem_alloc(&pool, 512u, 256u, KIRA_VKMEM_TYPE_BUFFER, &a1) == KIRA_VKMEM_OK);
    TEST_ASSERT(kira_vkmem_alloc(&pool, 512u, 256u, KIRA_VKMEM_TYPE_IMAGE, &a2) == KIRA_VKMEM_OK);
    TEST_ASSERT((a1.offset / 4096u) != (a2.offset / 4096u));

    /* Double free */
    TEST_ASSERT(kira_vkmem_free(&pool, a1.alloc_id) == KIRA_VKMEM_OK);
    TEST_ASSERT(kira_vkmem_free(&pool, a1.alloc_id) == KIRA_VKMEM_ERR_NOT_FOUND);
    TEST_ASSERT(kira_vkmem_free(&pool, a2.alloc_id) == KIRA_VKMEM_OK);

    TEST_ASSERT(kira_vkmem_validate(&pool) == KIRA_VKMEM_OK);
    kira_vkmem_pool_destroy(&pool);

    TEST_ASSERT(kira_vkmem_selftest() == KIRA_VKMEM_OK);
    printf("[PASS] test_adversarial_vk_mem\n");
}

/* =========================================================================
 * 5. kira_vk_sync2 adversarial tests (cycles, poison, tampered schedule)
 * ========================================================================= */
static void test_adversarial_vk_sync2(void) {
    kira_vksync_sem_pool_t *sem_pool = (kira_vksync_sem_pool_t *)calloc(1u, sizeof(*sem_pool));
    kira_vksync_schedule_t *sched = (kira_vksync_schedule_t *)calloc(1u, sizeof(*sched));
    TEST_ASSERT(sem_pool != NULL && sched != NULL);
    kira_vksync_sem_pool_init(sem_pool);

    uint32_t sid = 0u;
    TEST_ASSERT(kira_vksync_sem_create(sem_pool, 10u, "tl", &sid) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_sem_signal(sem_pool, sid, 9u) == KIRA_VKSYNC_ERR_NON_MONOTONIC);
    TEST_ASSERT(kira_vksync_sem_poison(sem_pool, sid, -5) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_sem_signal(sem_pool, sid, 11u) == KIRA_VKSYNC_ERR_POISONED);

    /* Invalid stage for queue */
    TEST_ASSERT(!kira_vksync_stage_valid_for_queue(
        KIRA_VKSYNC_QUEUE_TRANSFER, KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER));

    /* Cycle detection & out-of-range barrier validation in schedule_execute */
    kira_vksync_graph_arena_t arena;
    TEST_ASSERT(kira_vksync_graph_arena_create(&arena) == KIRA_VKSYNC_OK);
    kira_vksync_graph_t *g = kira_vksync_graph_arena_ptr(&arena);

    uint32_t p0 = 0u, p1 = 0u;
    TEST_ASSERT(kira_vksync_graph_add_pass(g, "p0", KIRA_VKSYNC_QUEUE_GRAPHICS, &p0) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_add_pass(g, "p1", KIRA_VKSYNC_QUEUE_GRAPHICS, &p1) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_add_dependency(g, p0, p1) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_add_dependency(g, p1, p0) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_compile(g, sem_pool, sched) == KIRA_VKSYNC_ERR_CYCLE_DEADLOCK);

    /* Build acyclic graph, compile, tamper digest & barrier pass ID */
    kira_vksync_graph_arena_reset(&arena);
    g = kira_vksync_graph_arena_ptr(&arena);
    uint32_t res_id = 0u;
    TEST_ASSERT(kira_vksync_graph_add_resource(
        g, "rt", KIRA_VKSYNC_RES_IMAGE, KIRA_VKSYNC_LAYOUT_UNDEFINED,
        KIRA_VKSYNC_QUEUE_GRAPHICS, &res_id) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_add_pass(g, "p0", KIRA_VKSYNC_QUEUE_GRAPHICS, &p0) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_add_pass(g, "p1", KIRA_VKSYNC_QUEUE_GRAPHICS, &p1) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_pass_use_resource(
        g, p0, res_id, KIRA_VKSYNC_USAGE_WRITE,
        KIRA_VKSYNC_STAGE2_COLOR_ATTACHMENT_OUTPUT,
        KIRA_VKSYNC_ACCESS2_COLOR_ATTACHMENT_WRITE,
        KIRA_VKSYNC_LAYOUT_COLOR_ATTACHMENT) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_graph_pass_use_resource(
        g, p1, res_id, KIRA_VKSYNC_USAGE_READ,
        KIRA_VKSYNC_STAGE2_FRAGMENT_SHADER,
        KIRA_VKSYNC_ACCESS2_SHADER_READ,
        KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY) == KIRA_VKSYNC_OK);

    TEST_ASSERT(kira_vksync_graph_compile(g, sem_pool, sched) == KIRA_VKSYNC_OK);
    TEST_ASSERT(kira_vksync_schedule_verify_digest(sched));

    sched->schedule_sha256[0] ^= 0xFFu;
    TEST_ASSERT(!kira_vksync_schedule_verify_digest(sched));

    if (sched->barrier_count > 0u) {
        sched->barriers[0].dst_pass = 999u;
        TEST_ASSERT(kira_vksync_schedule_execute(g, sched, sem_pool) == KIRA_VKSYNC_ERR_NOT_FOUND);
    }

    kira_vksync_graph_arena_destroy(&arena);
    free(sched);
    free(sem_pool);

    TEST_ASSERT(kira_vksync_selftest_layer3() == KIRA_VKSYNC_OK);
    printf("[PASS] test_adversarial_vk_sync2\n");
}

/* =========================================================================
 * 6. kira_vulkan_pipeline adversarial & fuzz tests
 * ========================================================================= */
static void test_adversarial_vulkan_pipeline(void) {
    static const uint8_t uuid_a[KIRA_VKPIPE_UUID_SIZE] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
    };
    static const uint8_t uuid_b[KIRA_VKPIPE_UUID_SIZE] = {
        16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1
    };

    /* FNV-1a helper continuity */
    uint64_t h_full = kira_vkpipe_fnv1a64("kira-gpu", 8u);
    uint64_t h_part = kira_vkpipe_fnv1a64("kira", 4u);
    h_part = kira_vkpipe_fnv1a64_update(h_part, "-gpu", 4u);
    TEST_ASSERT(h_full == h_part);

    /* Truncated & malformed Khronos headers */
    uint8_t raw_hdr[KIRA_VKPIPE_HEADER_SIZE];
    TEST_ASSERT(kira_vkpipe_hdr_build(raw_hdr, 0x1002u, 0x744Cu, uuid_a) == KIRA_VKPIPE_OK);

    kira_vkpipe_header_t parsed;
    TEST_ASSERT(kira_vkpipe_hdr_parse(raw_hdr, 16u, &parsed) == KIRA_VKPIPE_ERR_TRUNCATED);

    uint8_t bad_hdr[KIRA_VKPIPE_HEADER_SIZE];
    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    write_le32(bad_hdr + 0u, 16u); /* wrong header_size */
    TEST_ASSERT(kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed) == KIRA_VKPIPE_ERR_BAD_HEADER_SIZE);

    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    write_le32(bad_hdr + 4u, 2u); /* wrong header_version */
    TEST_ASSERT(kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed) == KIRA_VKPIPE_ERR_BAD_HEADER_VER);

    memcpy(bad_hdr, raw_hdr, sizeof(bad_hdr));
    memset(bad_hdr + 16u, 0, KIRA_VKPIPE_UUID_SIZE); /* zero UUID */
    TEST_ASSERT(kira_vkpipe_hdr_parse(bad_hdr, sizeof(bad_hdr), &parsed) == KIRA_VKPIPE_OK);
    TEST_ASSERT(!kira_vkpipe_hdr_matches_gpu(&parsed, 0x1002u, 0x744Cu, uuid_a));

    /* Serialize, tamper HMAC / blob, GPU mismatch, and deterministic fuzzing */
    kira_vkpipe_cache_t c_src, c_dst;
    TEST_ASSERT(kira_vkpipe_init(&c_src, 0x1002u, 0x744Cu, uuid_a, 16u, 4096u) == KIRA_VKPIPE_OK);
    TEST_ASSERT(kira_vkpipe_init(&c_dst, 0x1002u, 0x744Cu, uuid_b, 16u, 4096u) == KIRA_VKPIPE_OK);

    const uint8_t blob1[32] = {0xAA, 0xBB, 0xCC, 0xDD};
    uint64_t k1 = kira_vkpipe_make_key(blob1, sizeof(blob1), KIRA_VKPIPE_STAGE_COMPUTE, 42u);
    TEST_ASSERT(kira_vkpipe_put(&c_src, k1, KIRA_VKPIPE_STAGE_COMPUTE, blob1, sizeof(blob1)) == KIRA_VKPIPE_OK);

    uint8_t wire[512];
    size_t written = 0u;
    TEST_ASSERT(kira_vkpipe_serialize(&c_src, wire, sizeof(wire), &written) == KIRA_VKPIPE_OK);
    TEST_ASSERT(written > KIRA_VKPIPE_HEADER_SIZE);

    /* GPU mismatch */
    size_t loaded = 0u;
    TEST_ASSERT(kira_vkpipe_deserialize(&c_dst, wire, written, true, &loaded) == KIRA_VKPIPE_ERR_GPU_MISMATCH);

    /* Tamper HMAC byte */
    uint8_t tampered[512];
    memcpy(tampered, wire, written);
    tampered[KIRA_VKPIPE_HEADER_SIZE + 20u] ^= 0x01u;
    TEST_ASSERT(kira_vkpipe_deserialize(&c_dst, tampered, written, false, &loaded) == KIRA_VKPIPE_ERR_CHECKSUM);

    /* Deterministic byte-mutation fuzz loop on serialized pipeline cache */
    uint64_t seed = UINT64_C(0xF00DCAFE12345678);
    for (int iter = 0; iter < 300; ++iter) {
        memcpy(tampered, wire, written);
        size_t flen = (size_t)(prng_next(&seed) % (written + 1u));
        if (flen > 0u) {
            size_t pos = (size_t)(prng_next(&seed) % flen);
            tampered[pos] ^= (uint8_t)(1u + (prng_next(&seed) % 255u));
        }
        kira_vkpipe_status_t st = kira_vkpipe_deserialize(&c_dst, tampered, flen, false, &loaded);
        TEST_ASSERT(st == KIRA_VKPIPE_OK || st < 0);
    }

    kira_vkpipe_destroy(&c_src);
    kira_vkpipe_destroy(&c_dst);

    TEST_ASSERT(kira_vkpipe_selftest_layer3() == KIRA_VKPIPE_OK);
    printf("[PASS] test_adversarial_vulkan_pipeline\n");
}

int main(void) {
    test_adversarial_shader();
    test_adversarial_spirv();
    test_adversarial_vk_desc();
    test_adversarial_vk_mem();
    test_adversarial_vk_sync2();
    test_adversarial_vulkan_pipeline();
    printf("ALL ADVERSARIAL GPU TESTS PASSED\n");
    return 0;
}
