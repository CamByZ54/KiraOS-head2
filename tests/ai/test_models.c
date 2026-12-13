#define _POSIX_C_SOURCE 200809L

#include "kira_models.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_MIB (1024ULL * 1024ULL)

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
    p[4] = (uint8_t)((v >> 32) & 0xffu);
    p[5] = (uint8_t)((v >> 40) & 0xffu);
    p[6] = (uint8_t)((v >> 48) & 0xffu);
    p[7] = (uint8_t)((v >> 56) & 0xffu);
}

static int create_synthetic_gguf(const char *path,
                                 const char magic[4],
                                 uint32_t version,
                                 uint64_t tensor_count,
                                 uint64_t kv_count,
                                 uint64_t logical_size_bytes) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }

    uint8_t hdr[KIRA_GGUF_HEADER_SIZE];
    memcpy(hdr, magic, 4u);
    write_u32_le(hdr + 4u, version);
    write_u64_le(hdr + 8u, tensor_count);
    write_u64_le(hdr + 16u, kv_count);

    size_t nw = fwrite(hdr, 1u, sizeof(hdr), fp);
    if (nw != sizeof(hdr)) {
        fclose(fp);
        return -2;
    }
    fflush(fp);

    if (logical_size_bytes > sizeof(hdr)) {
        if (ftruncate(fileno(fp), (off_t)logical_size_bytes) != 0) {
            fclose(fp);
            return -3;
        }
    }

    fclose(fp);
    return 0;
}

static int create_truncated_file(const char *path, const uint8_t *bytes, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }
    if (len > 0u && fwrite(bytes, 1u, len, fp) != len) {
        fclose(fp);
        return -2;
    }
    fclose(fp);
    return 0;
}

static void test_quant_inference(void) {
    assert(kira_models_infer_quant("qwen2.5-7b-instruct-Q4_K_M.gguf") == KIRA_QUANT_Q4_K_M);
    assert(kira_models_infer_quant("/models/gemma-2-9b-q5_k_m.gguf") == KIRA_QUANT_Q5_K_M);
    assert(kira_models_infer_quant("llama-3.2-3b-Q8_0.gguf") == KIRA_QUANT_Q8_0);
    assert(kira_models_infer_quant("phi-3-mini-F16.gguf") == KIRA_QUANT_F16);
    assert(kira_models_infer_quant("mistral-7b-fp16.gguf") == KIRA_QUANT_F16);
    assert(kira_models_infer_quant("custom-model.gguf") == KIRA_QUANT_UNKNOWN);
    assert(kira_models_infer_quant(NULL) == KIRA_QUANT_UNKNOWN);

    assert(strcmp(kira_models_quant_str(KIRA_QUANT_Q4_K_M), "Q4_K_M") == 0);
    assert(strcmp(kira_models_quant_str(KIRA_QUANT_Q5_K_M), "Q5_K_M") == 0);
    assert(strcmp(kira_models_quant_str(KIRA_QUANT_Q8_0), "Q8_0") == 0);
    assert(strcmp(kira_models_quant_str(KIRA_QUANT_F16), "F16") == 0);
    assert(strcmp(kira_models_quant_str(KIRA_QUANT_UNKNOWN), "UNKNOWN") == 0);

    assert(kira_models_quant_bpw(KIRA_QUANT_Q4_K_M) < kira_models_quant_bpw(KIRA_QUANT_Q5_K_M));
    assert(kira_models_quant_bpw(KIRA_QUANT_Q5_K_M) < kira_models_quant_bpw(KIRA_QUANT_Q8_0));
    assert(kira_models_quant_bpw(KIRA_QUANT_Q8_0) < kira_models_quant_bpw(KIRA_QUANT_F16));
}

static void test_header_validation(void) {
    uint8_t buf[KIRA_GGUF_HEADER_SIZE];
    kira_gguf_header_t hdr;

    /* Valid v3 header */
    memcpy(buf, "GGUF", 4u);
    write_u32_le(buf + 4u, 3u);
    write_u64_le(buf + 8u, 291ULL);
    write_u64_le(buf + 16u, 34ULL);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) == 0);
    assert(hdr.version == 3u);
    assert(hdr.tensor_count == 291ULL);
    assert(hdr.kv_count == 34ULL);

    /* Valid v2 header */
    write_u32_le(buf + 4u, 2u);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) == 0);
    assert(hdr.version == 2u);

    /* Valid at exact upper bounds */
    write_u32_le(buf + 4u, 3u);
    write_u64_le(buf + 8u, KIRA_MODELS_MAX_GGUF_TENSORS);
    write_u64_le(buf + 16u, KIRA_MODELS_MAX_GGUF_KV);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) == 0);
    assert(hdr.tensor_count == KIRA_MODELS_MAX_GGUF_TENSORS);
    assert(hdr.kv_count == KIRA_MODELS_MAX_GGUF_KV);

    /* Excessive tensor_count rejected */
    write_u64_le(buf + 8u, KIRA_MODELS_MAX_GGUF_TENSORS + 1ULL);
    write_u64_le(buf + 16u, 34ULL);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);
    write_u64_le(buf + 8u, UINT64_MAX);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);

    /* Excessive kv_count rejected */
    write_u64_le(buf + 8u, 291ULL);
    write_u64_le(buf + 16u, KIRA_MODELS_MAX_GGUF_KV + 1ULL);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);
    write_u64_le(buf + 16u, UINT64_MAX);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);

    /* Reset kv_count for remaining checks */
    write_u64_le(buf + 16u, 34ULL);

    /* Invalid version v1 & v4 */
    write_u32_le(buf + 4u, 1u);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);
    write_u32_le(buf + 4u, 4u);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);

    /* Invalid zero tensor_count */
    write_u32_le(buf + 4u, 3u);
    write_u64_le(buf + 8u, 0ULL);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);

    /* Invalid magic */
    memcpy(buf, "BAD!", 4u);
    write_u64_le(buf + 8u, 128ULL);
    assert(kira_models_parse_gguf_header(buf, sizeof(buf), &hdr) != 0);

    /* Truncated buffer */
    assert(kira_models_parse_gguf_header(buf, 12u, &hdr) != 0);
    assert(kira_models_parse_gguf_header(NULL, sizeof(buf), &hdr) != 0);
}

static void test_memory_estimation(void) {
    kira_mem_estimate_t est_4k;
    kira_mem_estimate_t est_8k;

    /* ~4200 MiB Q4_K_M (~7B params) at 4096 vs 8192 context */
    assert(kira_models_estimate_memory(4200ULL * KIRA_MIB, KIRA_QUANT_Q4_K_M, 4096u, 291ULL, &est_4k) == 0);
    assert(kira_models_estimate_memory(4200ULL * KIRA_MIB, KIRA_QUANT_Q4_K_M, 8192u, 291ULL, &est_8k) == 0);

    assert(est_4k.weights_mb == 4200ULL);
    assert(est_4k.kv_cache_mb > 300ULL && est_4k.kv_cache_mb < 600ULL);
    assert(est_8k.kv_cache_mb >= est_4k.kv_cache_mb * 2ULL - 2ULL);
    assert(est_4k.total_ram_mb == est_4k.weights_mb + est_4k.kv_cache_mb + est_4k.runtime_overhead_mb);
    assert(est_4k.vram_full_offload_mb < est_4k.total_ram_mb);
    assert(est_4k.vram_full_offload_mb > est_4k.weights_mb);

    /* Invalid arguments */
    assert(kira_models_estimate_memory(0ULL, KIRA_QUANT_Q4_K_M, 4096u, 100ULL, &est_4k) != 0);
    assert(kira_models_estimate_memory(1024ULL, KIRA_QUANT_Q4_K_M, 4096u, 100ULL, NULL) != 0);

    /* RFC-W17-T4-A: UINT64_MAX inputs must never wrap around to bypass RAM/VRAM selection */
    kira_mem_estimate_t est_max;
    uint64_t expected_max_weights = (UINT64_MAX / KIRA_MIB) + 1ULL;
    assert(kira_models_estimate_memory(UINT64_MAX, KIRA_QUANT_Q4_K_M, 4096u, 291ULL, &est_max) == 0);
    assert(est_max.weights_mb == expected_max_weights);
    assert(est_max.total_ram_mb >= est_max.weights_mb);
    assert(est_max.vram_full_offload_mb >= est_max.weights_mb);

    assert(kira_models_estimate_memory(UINT64_MAX, KIRA_QUANT_Q4_K_M, UINT32_MAX, UINT64_MAX, &est_max) == 0);
    assert(est_max.weights_mb == expected_max_weights);
    assert(est_max.total_ram_mb >= est_max.weights_mb);
    assert(est_max.total_ram_mb >= est_max.kv_cache_mb);
    assert(est_max.vram_full_offload_mb >= est_max.weights_mb);
    assert(est_max.vram_full_offload_mb >= est_max.kv_cache_mb);

    /* Tiny file with UINT64_MAX tensor_count & UINT32_MAX ctx_len must saturate tensor_hint */
    kira_mem_estimate_t est_hint_sat;
    assert(kira_models_estimate_memory(100ULL, KIRA_QUANT_Q4_K_M, UINT32_MAX, UINT64_MAX, &est_hint_sat) == 0);
    assert(est_hint_sat.kv_cache_mb == UINT64_MAX);
    assert(est_hint_sat.total_ram_mb == UINT64_MAX);
    assert(est_hint_sat.vram_full_offload_mb == UINT64_MAX);

    /* Ensure saturated model cannot bypass normal RAM/VRAM budgets */
    kira_model_registry_t reg;
    kira_models_init(&reg, 4096u);
    reg.count = 1u;
    snprintf(reg.models[0].name, sizeof(reg.models[0].name), "%s", "overflow-test.gguf");
    reg.models[0].mem = est_max;
    reg.models[0].valid = true;
    assert(kira_models_select_best(&reg, 65536ULL) == NULL);
    assert(kira_models_select_best_vram(&reg, 65536ULL, 24576ULL) == NULL);
}

static void test_mmap_extent_and_mlock_validation(void) {
    /* Valid extents and exact boundaries */
    assert(kira_models_validate_mmap_extent(4096ULL, 0ULL, 4096ULL, 4096ULL, 4096ULL) == 0);
    assert(kira_models_validate_mmap_extent(16ULL * KIRA_MIB, 4096ULL, 8ULL * KIRA_MIB, 8ULL * KIRA_MIB, 16ULL * KIRA_MIB) == 0);
    assert(kira_models_validate_mmap_extent(1024ULL, 512ULL, 512ULL, 0ULL, 0ULL) == 0);
    assert(kira_models_validate_mmap_extent(UINT64_MAX, 0ULL, UINT64_MAX, 1024ULL, 2048ULL) == 0);

    /* Zero-length tensor rejected */
    assert(kira_models_validate_mmap_extent(4096ULL, 0ULL, 0ULL, 0ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(4096ULL, 4096ULL, 0ULL, 0ULL, 4096ULL) < 0);

    /* Integer wraparound (UINT64_MAX) rejected */
    assert(kira_models_validate_mmap_extent(UINT64_MAX, UINT64_MAX, 1ULL, 0ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(UINT64_MAX, 1ULL, UINT64_MAX, 0ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(UINT64_MAX, UINT64_MAX, UINT64_MAX, 0ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(4096ULL, UINT64_MAX - 63ULL, 64ULL, 64ULL, 4096ULL) < 0);

    /* Truncated file / OOB extent rejected (blocks SIGBUS) */
    assert(kira_models_validate_mmap_extent(0ULL, 0ULL, 1ULL, 0ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(4096ULL, 0ULL, 4097ULL, 4096ULL, 8192ULL) < 0);
    assert(kira_models_validate_mmap_extent(4096ULL, 4096ULL, 1ULL, 0ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(1024ULL, 512ULL, 513ULL, 512ULL, 4096ULL) < 0);

    /* mlock budget overflow rejected */
    assert(kira_models_validate_mmap_extent(4096ULL, 0ULL, 4096ULL, 4097ULL, 4096ULL) < 0);
    assert(kira_models_validate_mmap_extent(4096ULL, 0ULL, 1024ULL, 1ULL, 0ULL) < 0);
    assert(kira_models_validate_mmap_extent(4096ULL, 0ULL, 1024ULL, UINT64_MAX, UINT64_MAX - 1ULL) < 0);
}

static void test_scan_and_selection(void) {
    char tmp_dir[] = "/tmp/kira_models_test_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    /* Paths for synthetic valid, invalid, and non-GGUF files */
    const char *files[] = {
        "tiny-1b-Q4_K_M.gguf",      /* Valid v2, ~650 MiB */
        "small-3b-Q8_0.gguf",       /* Valid v3, ~3200 MiB */
        "medium-7b-Q4_K_M.gguf",    /* Valid v3, ~4300 MiB */
        "medium-7b-Q5_K_M.gguf",    /* Valid v3, ~5100 MiB */
        "large-7b-F16.gguf",        /* Valid v3, ~14000 MiB */
        "bad-magic.gguf",           /* Invalid magic */
        "bad-version-v1.gguf",      /* Invalid version 1 */
        "bad-zero-tensors.gguf",    /* Invalid tensor_count == 0 */
        "bad-truncated.gguf",       /* Truncated < 24 bytes */
        "readme.txt"                /* Non-GGUF ignored */
    };
    const size_t nfiles = sizeof(files) / sizeof(files[0]);
    char full_paths[10][512];

    for (size_t i = 0u; i < nfiles; ++i) {
        int n = snprintf(full_paths[i], sizeof(full_paths[i]), "%s/%s", tmp_dir, files[i]);
        assert(n > 0 && (size_t)n < sizeof(full_paths[i]));
    }

    assert(create_synthetic_gguf(full_paths[0], "GGUF", 2u, 140ULL, 22ULL,  650ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(full_paths[1], "GGUF", 3u, 220ULL, 28ULL, 3200ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(full_paths[2], "GGUF", 3u, 291ULL, 34ULL, 4300ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(full_paths[3], "GGUF", 3u, 291ULL, 34ULL, 5100ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(full_paths[4], "GGUF", 3u, 291ULL, 34ULL, 14000ULL * KIRA_MIB) == 0);

    /* Invalid .gguf files */
    assert(create_synthetic_gguf(full_paths[5], "NOPE", 3u, 100ULL, 10ULL, 100ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(full_paths[6], "GGUF", 1u, 100ULL, 10ULL, 100ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(full_paths[7], "GGUF", 3u,   0ULL, 10ULL, 100ULL * KIRA_MIB) == 0);
    const uint8_t trunc[10] = { 'G', 'G', 'U', 'F', 3, 0, 0, 0, 1, 0 };
    assert(create_truncated_file(full_paths[8], trunc, sizeof(trunc)) == 0);

    /* Non-GGUF file */
    const uint8_t note[] = "not a model";
    assert(create_truncated_file(full_paths[9], note, sizeof(note) - 1u) == 0);

    /* Scan directory */
    kira_model_registry_t reg;
    kira_models_init(&reg, 4096u);

    int added = kira_models_scan_dir(&reg, tmp_dir);
    assert(added == 5);
    assert(reg.count == 5u);
    assert(reg.scanned_files == 9u);
    assert(reg.rejected_files == 4u);

    /* Verify parsed fields on individual models */
    const kira_model_info_t *tiny = kira_models_find_by_name(&reg, "tiny-1b-Q4_K_M.gguf");
    assert(tiny != NULL);
    assert(tiny->gguf_version == 2u);
    assert(tiny->tensor_count == 140ULL);
    assert(tiny->kv_count == 22ULL);
    assert(tiny->quant == KIRA_QUANT_Q4_K_M);

    const kira_model_info_t *med_q5 = kira_models_find_by_name(&reg, "medium-7b-Q5_K_M.gguf");
    assert(med_q5 != NULL);
    assert(med_q5->gguf_version == 3u);
    assert(med_q5->quant == KIRA_QUANT_Q5_K_M);

    const kira_model_info_t *large_f16 = kira_models_find_by_name(&reg, "large-7b-F16.gguf");
    assert(large_f16 != NULL);
    assert(large_f16->quant == KIRA_QUANT_F16);

    /* Selection tests across RAM budgets */
    /* 1. Too little RAM: nothing fits */
    assert(kira_models_select_best(&reg, 256ULL) == NULL);

    /* 2. Tight 2 GB budget: only tiny-1b-Q4_K_M fits */
    const kira_model_info_t *sel_2g = kira_models_select_best(&reg, 2048ULL);
    assert(sel_2g != NULL);
    assert(strcmp(sel_2g->name, "tiny-1b-Q4_K_M.gguf") == 0);

    /* 3. 4.5 GB budget: small-3b-Q8_0 (~3850 MB) fits, 7B models (~5300+ MB) do not */
    const kira_model_info_t *sel_45g = kira_models_select_best(&reg, 4500ULL);
    assert(sel_45g != NULL);
    assert(strcmp(sel_45g->name, "small-3b-Q8_0.gguf") == 0);

    /* 4. 5.6 GB budget: medium-7b-Q4_K_M (~5350 MB) fits, Q5_K_M (~6250 MB) does not */
    const kira_model_info_t *sel_56g = kira_models_select_best(&reg, 5600ULL);
    assert(sel_56g != NULL);
    assert(strcmp(sel_56g->name, "medium-7b-Q4_K_M.gguf") == 0);

    /* 5. 8 GB budget: medium-7b-Q5_K_M fits and beats Q4_K_M on quality */
    const kira_model_info_t *sel_8g = kira_models_select_best(&reg, 8192ULL);
    assert(sel_8g != NULL);
    assert(strcmp(sel_8g->name, "medium-7b-Q5_K_M.gguf") == 0);

    /* 6. 24 GB budget: large-7b-F16 fits and beats Q5_K_M on quantization quality */
    const kira_model_info_t *sel_24g = kira_models_select_best(&reg, 24576ULL);
    assert(sel_24g != NULL);
    assert(strcmp(sel_24g->name, "large-7b-F16.gguf") == 0);

    /* 7. Dual RAM + VRAM budget: 24 GB RAM but 6 GB VRAM -> picks medium-7b-Q5_K_M */
    const kira_model_info_t *sel_vram = kira_models_select_best_vram(&reg, 24576ULL, 6144ULL);
    assert(sel_vram != NULL);
    assert(strcmp(sel_vram->name, "medium-7b-Q5_K_M.gguf") == 0);

    /* Cleanup all synthetic files and temporary directory */
    for (size_t i = 0u; i < nfiles; ++i) {
        assert(unlink(full_paths[i]) == 0);
    }
    assert(rmdir(tmp_dir) == 0);
}

static void test_symlink_fifo_and_ctrl_rejection(void) {
    char tmp_dir[] = "/tmp/kira_models_sec_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    char valid_path[512];
    char symlink_path[512];
    char fifo_path[512];
    char ctrl_path[512];
    char excess_path[512];

    assert(snprintf(valid_path, sizeof(valid_path), "%s/real-valid-Q4_K_M.gguf", tmp_dir) > 0);
    assert(snprintf(symlink_path, sizeof(symlink_path), "%s/symlink-model-Q4_K_M.gguf", tmp_dir) > 0);
    assert(snprintf(fifo_path, sizeof(fifo_path), "%s/fifo-model-Q4_K_M.gguf", tmp_dir) > 0);
    assert(snprintf(ctrl_path, sizeof(ctrl_path), "%s/ctrl\x07model-Q4_K_M.gguf", tmp_dir) > 0);
    assert(snprintf(excess_path, sizeof(excess_path), "%s/excess-tensors-Q4_K_M.gguf", tmp_dir) > 0);

    assert(create_synthetic_gguf(valid_path, "GGUF", 3u, 140ULL, 22ULL, 650ULL * KIRA_MIB) == 0);
    assert(symlink(valid_path, symlink_path) == 0);
    assert(mkfifo(fifo_path, 0600) == 0);
    assert(create_synthetic_gguf(ctrl_path, "GGUF", 3u, 140ULL, 22ULL, 650ULL * KIRA_MIB) == 0);
    assert(create_synthetic_gguf(excess_path, "GGUF", 3u, KIRA_MODELS_MAX_GGUF_TENSORS + 1ULL, 22ULL, 650ULL * KIRA_MIB) == 0);

    /* Direct inspect_file checks */
    kira_model_info_t info;
    assert(kira_models_inspect_file(valid_path, 4096u, &info) == 0);
    assert(info.valid);
    assert(kira_models_inspect_file(symlink_path, 4096u, &info) != 0);
    assert(!info.valid);
    assert(kira_models_inspect_file(fifo_path, 4096u, &info) != 0);
    assert(!info.valid);
    assert(kira_models_inspect_file(ctrl_path, 4096u, &info) != 0);
    assert(!info.valid);
    assert(kira_models_inspect_file(excess_path, 4096u, &info) != 0);
    assert(!info.valid);

    /* Directory scan checks */
    kira_model_registry_t reg;
    kira_models_init(&reg, 4096u);
    int added = kira_models_scan_dir(&reg, tmp_dir);
    assert(added == 1);
    assert(reg.count == 1u);
    assert(reg.scanned_files == 5u);
    assert(reg.rejected_files == 4u);
    assert(kira_models_find_by_name(&reg, "real-valid-Q4_K_M.gguf") != NULL);
    assert(kira_models_find_by_name(&reg, "symlink-model-Q4_K_M.gguf") == NULL);
    assert(kira_models_find_by_name(&reg, "fifo-model-Q4_K_M.gguf") == NULL);
    assert(kira_models_find_by_name(&reg, "excess-tensors-Q4_K_M.gguf") == NULL);

    /* Cleanup */
    assert(unlink(symlink_path) == 0);
    assert(unlink(fifo_path) == 0);
    assert(unlink(ctrl_path) == 0);
    assert(unlink(excess_path) == 0);
    assert(unlink(valid_path) == 0);
    assert(rmdir(tmp_dir) == 0);
}

int main(void) {
    test_quant_inference();
    test_header_validation();
    test_memory_estimation();
    test_mmap_extent_and_mlock_validation();
    test_scan_and_selection();
    test_symlink_fifo_and_ctrl_rejection();

    printf("[test_models] ALL TESTS PASSED (quant, GGUF v2/v3 header, RAM/VRAM estimator, mmap/mlock extent validator, dir scan, model selection, symlink/FIFO/ctrl/overflow hardening)\n");
    return 0;
}
