#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_gguf.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static int test_roundtrip_v3(void) {
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);

    /* Populate realistic KiraAI local LLM metadata across all key types */
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "llama") == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.name", "KiraAI-Mini-3B-Q4_0") == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&src, "llama.context_length", 8192U) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&src, "llama.embedding_length", 3072U) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_i32(&src, "llama.rope.dimension_count", 128) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_f32(&src, "llama.attention.layer_norm_rms_epsilon", 1e-5f) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_bool(&src, "tokenizer.ggml.add_bos_token", true) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_bool(&src, "tokenizer.ggml.add_eos_token", false) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u64(&src, "kira.model.param_count", 3212749824ULL) == KIRA_GGUF_OK);

    const char *tokens[4] = { "<unk>", "<s>", "</s>", "KiraOS" };
    assert(kira_gguf_add_kv_array(&src, "tokenizer.ggml.tokens",
                                  KIRA_GGUF_TYPE_STRING, tokens, 4) == KIRA_GGUF_OK);

    const float scores[4] = { -1.0f, 0.0f, 0.0f, 42.5f };
    assert(kira_gguf_add_kv_array(&src, "tokenizer.ggml.scores",
                                  KIRA_GGUF_TYPE_FLOAT32, scores, 4) == KIRA_GGUF_OK);

    const uint32_t tok_types[4] = { 2U, 3U, 3U, 1U };
    assert(kira_gguf_add_kv_array(&src, "tokenizer.ggml.token_type",
                                  KIRA_GGUF_TYPE_UINT32, tok_types, 4) == KIRA_GGUF_OK);

    /* Add tensor info table entries with varied ranks, types, and offsets */
    const uint64_t dims_emb[2] = { 3072ULL, 32000ULL };
    const uint64_t dims_norm[1] = { 3072ULL };
    const uint64_t dims_q[2] = { 3072ULL, 3072ULL };
    const uint64_t dims_conv[4] = { 16ULL, 16ULL, 3ULL, 64ULL };

    assert(kira_gguf_add_tensor(&src, "token_embd.weight", 2, dims_emb,
                                KIRA_GGUF_GGML_TYPE_Q4_0, 0ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&src, "blk.0.attn_norm.weight", 1, dims_norm,
                                KIRA_GGUF_GGML_TYPE_F32, 55296000ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&src, "blk.0.attn_q.weight", 2, dims_q,
                                KIRA_GGUF_GGML_TYPE_Q8_0, 55308288ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&src, "vision.patch_proj.weight", 4, dims_conv,
                                KIRA_GGUF_GGML_TYPE_F16, 65341440ULL) == KIRA_GGUF_OK);

    /* Query exact serialized byte size (alignment-padded to 32 bytes by default) */
    size_t req_size = 0;
    assert(kira_gguf_serialize(&src, NULL, 0, &req_size) == KIRA_GGUF_OK);
    assert(req_size > 24U);
    assert((req_size % KIRA_GGUF_DEFAULT_ALIGNMENT) == 0U);
    assert(req_size == (size_t)kira_gguf_calc_data_offset(&src));

    /* Reject undersized buffer */
    uint8_t tiny[16];
    size_t written = 0;
    assert(kira_gguf_serialize(&src, tiny, sizeof(tiny), &written) == KIRA_GGUF_ERR_BUFFER_TOO_SMALL);

    /* Serialize into exact buffer */
    uint8_t *buf = (uint8_t *)malloc(req_size);
    assert(buf != NULL);
    assert(kira_gguf_serialize(&src, buf, req_size, &written) == KIRA_GGUF_OK);
    assert(written == req_size);

    /* Verify raw little-endian magic bytes "GGUF" and version 3 */
    assert(buf[0] == 'G' && buf[1] == 'G' && buf[2] == 'U' && buf[3] == 'F');
    assert(buf[4] == 3U && buf[5] == 0U && buf[6] == 0U && buf[7] == 0U);

    /* Parse back */
    kira_gguf_file_t dst;
    assert(kira_gguf_parse(buf, written, &dst) == KIRA_GGUF_OK);
    assert(dst.version == KIRA_GGUF_VERSION_V3);
    assert(dst.kv_count == src.kv_count);
    assert(dst.tensor_count == src.tensor_count);
    assert(dst.alignment == KIRA_GGUF_DEFAULT_ALIGNMENT);
    assert(dst.data_offset == (uint64_t)written);
    assert(kira_gguf_calc_data_offset(&dst) == (uint64_t)written);

    /* Verify KV metadata values */
    const kira_gguf_kv_t *kv = kira_gguf_find_kv(&dst, "general.architecture");
    assert(kv && kv->type == KIRA_GGUF_TYPE_STRING && strcmp(kv->val.str.data, "llama") == 0);

    kv = kira_gguf_find_kv(&dst, "general.name");
    assert(kv && kv->type == KIRA_GGUF_TYPE_STRING && strcmp(kv->val.str.data, "KiraAI-Mini-3B-Q4_0") == 0);

    kv = kira_gguf_find_kv(&dst, "llama.context_length");
    assert(kv && kv->type == KIRA_GGUF_TYPE_UINT32 && kv->val.u32 == 8192U);

    kv = kira_gguf_find_kv(&dst, "llama.rope.dimension_count");
    assert(kv && kv->type == KIRA_GGUF_TYPE_INT32 && kv->val.i32 == 128);

    kv = kira_gguf_find_kv(&dst, "llama.attention.layer_norm_rms_epsilon");
    assert(kv && kv->type == KIRA_GGUF_TYPE_FLOAT32 && fabsf(kv->val.f32 - 1e-5f) < 1e-9f);

    kv = kira_gguf_find_kv(&dst, "tokenizer.ggml.add_bos_token");
    assert(kv && kv->type == KIRA_GGUF_TYPE_BOOL && kv->val.b == true);

    kv = kira_gguf_find_kv(&dst, "tokenizer.ggml.add_eos_token");
    assert(kv && kv->type == KIRA_GGUF_TYPE_BOOL && kv->val.b == false);

    kv = kira_gguf_find_kv(&dst, "kira.model.param_count");
    assert(kv && kv->type == KIRA_GGUF_TYPE_UINT64 && kv->val.u64 == 3212749824ULL);

    kv = kira_gguf_find_kv(&dst, "tokenizer.ggml.tokens");
    assert(kv && kv->type == KIRA_GGUF_TYPE_ARRAY);
    assert(kv->val.arr.elem_type == KIRA_GGUF_TYPE_STRING && kv->val.arr.len == 4U);
    assert(strcmp(kv->val.arr.data.str[0].data, "<unk>") == 0);
    assert(strcmp(kv->val.arr.data.str[3].data, "KiraOS") == 0);

    kv = kira_gguf_find_kv(&dst, "tokenizer.ggml.scores");
    assert(kv && kv->type == KIRA_GGUF_TYPE_ARRAY);
    assert(kv->val.arr.elem_type == KIRA_GGUF_TYPE_FLOAT32 && kv->val.arr.len == 4U);
    assert(fabsf(kv->val.arr.data.f32[0] - (-1.0f)) < 1e-6f);
    assert(fabsf(kv->val.arr.data.f32[3] - 42.5f) < 1e-6f);

    kv = kira_gguf_find_kv(&dst, "tokenizer.ggml.token_type");
    assert(kv && kv->type == KIRA_GGUF_TYPE_ARRAY);
    assert(kv->val.arr.elem_type == KIRA_GGUF_TYPE_UINT32 && kv->val.arr.len == 4U);
    assert(kv->val.arr.data.u32[0] == 2U && kv->val.arr.data.u32[3] == 1U);

    assert(kira_gguf_find_kv(&dst, "does.not.exist") == NULL);

    /* Verify tensor info table */
    const kira_gguf_tensor_info_t *t = kira_gguf_find_tensor(&dst, "token_embd.weight");
    assert(t && t->n_dims == 2U && t->dims[0] == 3072ULL && t->dims[1] == 32000ULL);
    assert(t->type == KIRA_GGUF_GGML_TYPE_Q4_0 && t->offset == 0ULL);

    t = kira_gguf_find_tensor(&dst, "blk.0.attn_norm.weight");
    assert(t && t->n_dims == 1U && t->dims[0] == 3072ULL);
    assert(t->type == KIRA_GGUF_GGML_TYPE_F32 && t->offset == 55296000ULL);

    t = kira_gguf_find_tensor(&dst, "blk.0.attn_q.weight");
    assert(t && t->n_dims == 2U && t->dims[0] == 3072ULL && t->dims[1] == 3072ULL);
    assert(t->type == KIRA_GGUF_GGML_TYPE_Q8_0 && t->offset == 55308288ULL);

    t = kira_gguf_find_tensor(&dst, "vision.patch_proj.weight");
    assert(t && t->n_dims == 4U && t->dims[0] == 16ULL && t->dims[1] == 16ULL &&
           t->dims[2] == 3ULL && t->dims[3] == 64ULL);
    assert(t->type == KIRA_GGUF_GGML_TYPE_F16 && t->offset == 65341440ULL);

    assert(kira_gguf_find_tensor(&dst, "nonexistent.tensor") == NULL);

    /* Verify binary idempotence: re-serializing parsed struct produces identical bytes */
    uint8_t *buf2 = (uint8_t *)malloc(req_size);
    assert(buf2 != NULL);
    size_t written2 = 0;
    assert(kira_gguf_serialize(&dst, buf2, req_size, &written2) == KIRA_GGUF_OK);
    assert(written2 == written);
    assert(memcmp(buf, buf2, written) == 0);

    free(buf2);
    free(buf);
    kira_gguf_free(&dst);
    kira_gguf_free(&src);
    return 1;
}

static int test_custom_alignment_and_v2(void) {
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V2) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&src, "general.alignment", 64U) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "gemma") == KIRA_GGUF_OK);

    const uint64_t dims[1] = { 256ULL };
    assert(kira_gguf_add_tensor(&src, "output_norm.weight", 1, dims,
                                KIRA_GGUF_GGML_TYPE_BF16, 0ULL) == KIRA_GGUF_OK);

    size_t sz = 0;
    assert(kira_gguf_serialize(&src, NULL, 0, &sz) == KIRA_GGUF_OK);
    assert((sz % 64U) == 0U);
    assert(sz == (size_t)kira_gguf_calc_data_offset(&src));

    uint8_t *buf = (uint8_t *)malloc(sz);
    assert(buf != NULL);
    size_t written = 0;
    assert(kira_gguf_serialize(&src, buf, sz, &written) == KIRA_GGUF_OK);

    kira_gguf_file_t dst;
    assert(kira_gguf_parse(buf, written, &dst) == KIRA_GGUF_OK);
    assert(dst.version == KIRA_GGUF_VERSION_V2);
    assert(dst.alignment == 64U);
    assert(dst.data_offset == (uint64_t)sz);
    assert((dst.data_offset % 64U) == 0U);

    const kira_gguf_tensor_info_t *t = kira_gguf_find_tensor(&dst, "output_norm.weight");
    assert(t && t->type == KIRA_GGUF_GGML_TYPE_BF16);

    free(buf);
    kira_gguf_free(&dst);
    kira_gguf_free(&src);
    return 1;
}

static int test_error_handling(void) {
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "llama") == KIRA_GGUF_OK);
    const uint64_t dims[2] = { 64ULL, 64ULL };
    assert(kira_gguf_add_tensor(&src, "w", 2, dims, KIRA_GGUF_GGML_TYPE_F32, 0ULL) == KIRA_GGUF_OK);

    size_t sz = 0;
    assert(kira_gguf_serialize(&src, NULL, 0, &sz) == KIRA_GGUF_OK);
    uint8_t *buf = (uint8_t *)malloc(sz);
    assert(buf != NULL);
    size_t written = 0;
    assert(kira_gguf_serialize(&src, buf, sz, &written) == KIRA_GGUF_OK);

    kira_gguf_file_t out;

    /* 1. Corrupted magic */
    uint8_t *bad = (uint8_t *)malloc(sz);
    assert(bad != NULL);
    memcpy(bad, buf, sz);
    bad[0] = 'X';
    assert(kira_gguf_parse(bad, sz, &out) == KIRA_GGUF_ERR_MAGIC);

    /* 2. Unsupported version (v1 and v99) */
    memcpy(bad, buf, sz);
    bad[4] = 1U;
    assert(kira_gguf_parse(bad, sz, &out) == KIRA_GGUF_ERR_VERSION);
    bad[4] = 99U;
    assert(kira_gguf_parse(bad, sz, &out) == KIRA_GGUF_ERR_VERSION);

    /* 3. Truncated buffers at every byte before unpadded header_size */
    assert(kira_gguf_parse(buf, 0, &out) == KIRA_GGUF_ERR_TRUNCATED);
    assert(kira_gguf_parse(buf, 3, &out) == KIRA_GGUF_ERR_TRUNCATED);
    assert(kira_gguf_parse(buf, 23, &out) == KIRA_GGUF_ERR_TRUNCATED);
    for (size_t cut = 24U; cut < (size_t)src.header_size; cut++) {
        int rc = kira_gguf_parse(buf, cut, &out);
        assert(rc == KIRA_GGUF_ERR_TRUNCATED);
    }

    /* 4. Non-power-of-2 general.alignment rejected */
    kira_gguf_file_t bad_align;
    assert(kira_gguf_init(&bad_align, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&bad_align, "general.alignment", 24U) == KIRA_GGUF_OK);
    size_t asz = 0;
    assert(kira_gguf_serialize(&bad_align, NULL, 0, &asz) == KIRA_GGUF_OK);
    uint8_t *abuf = (uint8_t *)malloc(asz);
    assert(abuf != NULL);
    size_t aw = 0;
    assert(kira_gguf_serialize(&bad_align, abuf, asz, &aw) == KIRA_GGUF_OK);
    assert(kira_gguf_parse(abuf, aw, &out) == KIRA_GGUF_ERR_ALIGNMENT);
    free(abuf);
    kira_gguf_free(&bad_align);

    /* 5. NULL args rejected */
    assert(kira_gguf_parse(NULL, 10, &out) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_parse(buf, sz, NULL) == KIRA_GGUF_ERR_ARGS);

    free(bad);
    free(buf);
    kira_gguf_free(&src);
    return 1;
}

static int write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int write_temp_gguf_file(const kira_gguf_file_t *src,
                                size_t payload_len,
                                uint8_t payload_fill,
                                char *path_out,
                                size_t *total_size_out) {
    size_t hdr_sz = 0;
    if (kira_gguf_serialize(src, NULL, 0, &hdr_sz) != KIRA_GGUF_OK) {
        return -1;
    }
    uint8_t *hdr = (uint8_t *)malloc(hdr_sz);
    if (!hdr) return -1;
    size_t written = 0;
    if (kira_gguf_serialize(src, hdr, hdr_sz, &written) != KIRA_GGUF_OK || written != hdr_sz) {
        free(hdr);
        return -1;
    }

    int fd = mkstemp(path_out);
    if (fd < 0) {
        free(hdr);
        return -1;
    }
    int ok = (write_all_fd(fd, hdr, hdr_sz) == 0);
    free(hdr);

    if (ok && payload_len > 0U) {
        uint8_t *payload = (uint8_t *)malloc(payload_len);
        if (!payload) {
            close(fd);
            unlink(path_out);
            return -1;
        }
        memset(payload, payload_fill, payload_len);
        ok = (write_all_fd(fd, payload, payload_len) == 0);
        free(payload);
    }

    close(fd);
    if (!ok) {
        unlink(path_out);
        return -1;
    }
    if (total_size_out) {
        *total_size_out = hdr_sz + payload_len;
    }
    return 0;
}

static int test_mmap_v2_and_v3(void) {
    /* Synthetic GGUF v2 file with 64-byte alignment and multi-page tensor payload */
    kira_gguf_file_t v2;
    assert(kira_gguf_init(&v2, KIRA_GGUF_VERSION_V2) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&v2, "general.alignment", 64U) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&v2, "general.architecture", "gemma") == KIRA_GGUF_OK);
    const uint64_t dims_v2[2] = { 128ULL, 64ULL };
    assert(kira_gguf_add_tensor(&v2, "blk.0.attn_q.weight", 2, dims_v2,
                                KIRA_GGUF_GGML_TYPE_F16, 0ULL) == KIRA_GGUF_OK);

    char path_v2[] = "/tmp/kira_test_gguf_v2_XXXXXX";
    size_t total_v2 = 0;
    assert(write_temp_gguf_file(&v2, 8192U, 0x5AU, path_v2, &total_v2) == 0);

    kira_gguf_mmap_t m2;
    assert(kira_gguf_open_mmap(path_v2, &m2) == KIRA_GGUF_OK);
    assert(m2.fd >= 0);
    assert(m2.map_base != NULL);
    assert(m2.map_size == total_v2);
    assert(m2.meta.version == KIRA_GGUF_VERSION_V2);
    assert(m2.meta.alignment == 64U);
    assert(m2.meta.data_offset == total_v2 - 8192U);

    const kira_gguf_kv_t *kv = kira_gguf_find_kv(&m2.meta, "general.architecture");
    assert(kv && kv->type == KIRA_GGUF_TYPE_STRING && strcmp(kv->val.str.data, "gemma") == 0);
    const kira_gguf_tensor_info_t *t = kira_gguf_find_tensor(&m2.meta, "blk.0.attn_q.weight");
    assert(t && t->type == KIRA_GGUF_GGML_TYPE_F16 && t->dims[0] == 128ULL && t->dims[1] == 64ULL);

    /* Verify mapped tensor payload bytes */
    assert(m2.map_base[m2.meta.data_offset] == 0x5AU);
    assert(m2.map_base[m2.map_size - 1U] == 0x5AU);

    /* Test madvise modes on unaligned and full ranges */
    assert(kira_gguf_advise_range(&m2, m2.meta.data_offset, 8192U,
                                  KIRA_GGUF_ADVISE_SEQUENTIAL) == KIRA_GGUF_OK);
    assert(kira_gguf_advise_range(&m2, m2.meta.data_offset + 17U, 4096U,
                                  KIRA_GGUF_ADVISE_WILLNEED) == KIRA_GGUF_OK);
    assert(kira_gguf_advise_range(&m2, m2.meta.data_offset + 100U, 2048U,
                                  KIRA_GGUF_ADVISE_DONTNEED) == KIRA_GGUF_OK);
    /* Zero-length range is a valid no-op */
    assert(kira_gguf_advise_range(&m2, m2.meta.data_offset, 0U,
                                  KIRA_GGUF_ADVISE_SEQUENTIAL) == KIRA_GGUF_OK);

    /* Invalid advise_range calls */
    assert(kira_gguf_advise_range(NULL, 0U, 16U, KIRA_GGUF_ADVISE_SEQUENTIAL) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_advise_range(&m2, 0U, 16U, (kira_gguf_advise_mode_t)99) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_advise_range(&m2, m2.map_size + 1U, 1U,
                                  KIRA_GGUF_ADVISE_WILLNEED) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_advise_range(&m2, m2.meta.data_offset, 9000U,
                                  KIRA_GGUF_ADVISE_WILLNEED) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_advise_range(&m2, UINT64_MAX - 8U, 16U,
                                  KIRA_GGUF_ADVISE_DONTNEED) == KIRA_GGUF_ERR_OVERFLOW);

    kira_gguf_close_mmap(&m2);
    assert(m2.fd == -1 && m2.map_base == NULL && m2.map_size == 0U);
    /* Double-close must be a safe no-op */
    kira_gguf_close_mmap(&m2);
    kira_gguf_close_mmap(NULL);

    unlink(path_v2);
    kira_gguf_free(&v2);

    /* Synthetic GGUF v3 file with default 32-byte alignment and multi-page tensor payload */
    kira_gguf_file_t v3;
    assert(kira_gguf_init(&v3, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&v3, "general.architecture", "llama") == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&v3, "llama.context_length", 4096U) == KIRA_GGUF_OK);
    const uint64_t dims_v3[1] = { 1024ULL };
    assert(kira_gguf_add_tensor(&v3, "token_embd.weight", 1, dims_v3,
                                KIRA_GGUF_GGML_TYPE_Q4_0, 0ULL) == KIRA_GGUF_OK);

    char path_v3[] = "/tmp/kira_test_gguf_v3_XXXXXX";
    size_t total_v3 = 0;
    assert(write_temp_gguf_file(&v3, 12288U, 0xA5U, path_v3, &total_v3) == 0);

    kira_gguf_mmap_t m3;
    assert(kira_gguf_open_mmap(path_v3, &m3) == KIRA_GGUF_OK);
    assert(m3.fd >= 0 && m3.map_base != NULL && m3.map_size == total_v3);
    assert(m3.meta.version == KIRA_GGUF_VERSION_V3);
    assert(m3.meta.alignment == KIRA_GGUF_DEFAULT_ALIGNMENT);
    assert(m3.map_base[m3.meta.data_offset] == 0xA5U);

    assert(kira_gguf_advise_range(&m3, 0U, m3.map_size,
                                  KIRA_GGUF_ADVISE_SEQUENTIAL) == KIRA_GGUF_OK);
    assert(kira_gguf_advise_range(&m3, m3.meta.data_offset, 12288U,
                                  KIRA_GGUF_ADVISE_WILLNEED) == KIRA_GGUF_OK);
    assert(kira_gguf_advise_range(&m3, m3.meta.data_offset, 12288U,
                                  KIRA_GGUF_ADVISE_DONTNEED) == KIRA_GGUF_OK);

    kira_gguf_close_mmap(&m3);
    unlink(path_v3);
    kira_gguf_free(&v3);
    return 1;
}

static int test_mmap_rejects_symlink_and_non_regular(void) {
    kira_gguf_mmap_t m;

    /* 1. Invalid arguments */
    assert(kira_gguf_open_mmap(NULL, &m) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_open_mmap("", &m) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_open_mmap("/tmp/nonexistent_kira_gguf_file", NULL) == KIRA_GGUF_ERR_ARGS);

    /* 2. Symlink to a valid GGUF file must be rejected (O_NOFOLLOW) */
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "llama") == KIRA_GGUF_OK);
    char real_path[] = "/tmp/kira_test_gguf_real_XXXXXX";
    assert(write_temp_gguf_file(&src, 64U, 0x11U, real_path, NULL) == 0);

    char sym_path[128];
    snprintf(sym_path, sizeof(sym_path), "%s.lnk", real_path);
    unlink(sym_path);
    assert(symlink(real_path, sym_path) == 0);

    assert(kira_gguf_open_mmap(sym_path, &m) == KIRA_GGUF_ERR_IO);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U);

    unlink(sym_path);
    unlink(real_path);
    kira_gguf_free(&src);

    /* 3. Directory (non-regular) must be rejected */
    assert(kira_gguf_open_mmap("/tmp", &m) == KIRA_GGUF_ERR_NOT_REGULAR);
    assert(m.fd == -1 && m.map_base == NULL);

    /* 4. Character device (non-regular) must be rejected */
    assert(kira_gguf_open_mmap("/dev/null", &m) == KIRA_GGUF_ERR_NOT_REGULAR);
    assert(m.fd == -1 && m.map_base == NULL);

    /* 5. FIFO / named pipe (non-regular, must not block thanks to O_NONBLOCK) */
    char fifo_path[128];
    snprintf(fifo_path, sizeof(fifo_path), "/tmp/kira_test_gguf_fifo_%ld", (long)getpid());
    unlink(fifo_path);
    assert(mkfifo(fifo_path, 0600) == 0);
    assert(kira_gguf_open_mmap(fifo_path, &m) == KIRA_GGUF_ERR_NOT_REGULAR);
    assert(m.fd == -1 && m.map_base == NULL);
    unlink(fifo_path);

    /* 6. Regular file smaller than 24 bytes must be rejected */
    char short_path[] = "/tmp/kira_test_gguf_short_XXXXXX";
    int sfd = mkstemp(short_path);
    assert(sfd >= 0);
    const uint8_t tiny[10] = { 'G', 'G', 'U', 'F', 3, 0, 0, 0, 0, 0 };
    assert(write_all_fd(sfd, tiny, sizeof(tiny)) == 0);
    close(sfd);
    assert(kira_gguf_open_mmap(short_path, &m) == KIRA_GGUF_ERR_TRUNCATED);
    assert(m.fd == -1 && m.map_base == NULL);
    unlink(short_path);

    /* 7. Regular file >= 24 bytes with bad magic must fail cleanly */
    char bad_path[] = "/tmp/kira_test_gguf_bad_XXXXXX";
    int bfd = mkstemp(bad_path);
    assert(bfd >= 0);
    uint8_t bad_bytes[32];
    memset(bad_bytes, 0, sizeof(bad_bytes));
    bad_bytes[0] = 'B'; bad_bytes[1] = 'A'; bad_bytes[2] = 'D'; bad_bytes[3] = '!';
    assert(write_all_fd(bfd, bad_bytes, sizeof(bad_bytes)) == 0);
    close(bfd);
    assert(kira_gguf_open_mmap(bad_path, &m) == KIRA_GGUF_ERR_MAGIC);
    assert(m.fd == -1 && m.map_base == NULL);
    unlink(bad_path);

    return 1;
}

static int test_open_mmap_fd(void) {
    /* 1. Valid temp GGUF FD (>64 KiB to exercise header window capping) */
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "llama") == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&src, "llama.context_length", 8192U) == KIRA_GGUF_OK);
    const uint64_t dims[2] = { 256ULL, 128ULL };
    assert(kira_gguf_add_tensor(&src, "blk.0.attn_k.weight", 2, dims,
                                KIRA_GGUF_GGML_TYPE_Q4_0, 0ULL) == KIRA_GGUF_OK);

    char path[] = "/tmp/kira_test_gguf_fd_XXXXXX";
    size_t total_sz = 0;
    assert(write_temp_gguf_file(&src, 70000U, 0x3CU, path, &total_sz) == 0);

    int caller_fd = open(path, O_RDONLY | O_CLOEXEC);
    assert(caller_fd >= 0);

    kira_gguf_mmap_t m;
    assert(kira_gguf_open_mmap_fd(caller_fd, &m) == KIRA_GGUF_OK);
    assert(m.fd >= 0 && m.fd != caller_fd);
    assert((fcntl(m.fd, F_GETFD) & FD_CLOEXEC) != 0);
    assert(m.map_base != NULL && m.map_size == total_sz);
    assert(m.meta.version == KIRA_GGUF_VERSION_V3);
    assert(m.meta.data_offset == total_sz - 70000U);

    const kira_gguf_kv_t *kv = kira_gguf_find_kv(&m.meta, "general.architecture");
    assert(kv && kv->type == KIRA_GGUF_TYPE_STRING && strcmp(kv->val.str.data, "llama") == 0);
    const kira_gguf_tensor_info_t *t = kira_gguf_find_tensor(&m.meta, "blk.0.attn_k.weight");
    assert(t && t->type == KIRA_GGUF_GGML_TYPE_Q4_0 && t->dims[0] == 256ULL && t->dims[1] == 128ULL);
    assert(m.map_base[m.meta.data_offset] == 0x3CU);
    assert(m.map_base[m.map_size - 1U] == 0x3CU);

    /* Closing mapped handle must leave caller_fd valid and owned by caller */
    kira_gguf_close_mmap(&m);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U);

    struct stat st;
    assert(fstat(caller_fd, &st) == 0);
    assert((size_t)st.st_size == total_sz);

    /* Re-open via caller_fd, close caller_fd early, and verify mapping remains usable */
    assert(kira_gguf_open_mmap_fd(caller_fd, &m) == KIRA_GGUF_OK);
    assert(close(caller_fd) == 0);
    assert(m.map_base[m.meta.data_offset] == 0x3CU);
    assert(kira_gguf_advise_range(&m, m.meta.data_offset, 4096U,
                                  KIRA_GGUF_ADVISE_WILLNEED) == KIRA_GGUF_OK);
    kira_gguf_close_mmap(&m);

    unlink(path);
    kira_gguf_free(&src);

    /* 2. Reject invalid arguments */
    assert(kira_gguf_open_mmap_fd(-1, &m) == KIRA_GGUF_ERR_ARGS);
    assert(m.fd == -1 && m.map_base == NULL);
    assert(kira_gguf_open_mmap_fd(0, NULL) == KIRA_GGUF_ERR_ARGS);

    /* 3. Reject pipe / non-regular FD cleanly */
    int pfd[2] = { -1, -1 };
    assert(pipe(pfd) == 0);
    assert(kira_gguf_open_mmap_fd(pfd[0], &m) == KIRA_GGUF_ERR_NOT_REGULAR);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U);
    assert(kira_gguf_open_mmap_fd(pfd[1], &m) == KIRA_GGUF_ERR_NOT_REGULAR);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U);
    close(pfd[0]);
    close(pfd[1]);

    /* 4. Reject truncated regular FD (< 24 bytes) */
    char short_path[] = "/tmp/kira_test_gguf_fd_short_XXXXXX";
    int sfd = mkstemp(short_path);
    assert(sfd >= 0);
    const uint8_t tiny[10] = { 'G', 'G', 'U', 'F', 3, 0, 0, 0, 0, 0 };
    assert(write_all_fd(sfd, tiny, sizeof(tiny)) == 0);
    assert(kira_gguf_open_mmap_fd(sfd, &m) == KIRA_GGUF_ERR_TRUNCATED);
    assert(m.fd == -1 && m.map_base == NULL);
    close(sfd);
    unlink(short_path);

    /* 5. Reject regular FD >= 24 bytes with bad magic */
    char bad_path[] = "/tmp/kira_test_gguf_fd_bad_XXXXXX";
    int bfd = mkstemp(bad_path);
    assert(bfd >= 0);
    uint8_t bad_bytes[32];
    memset(bad_bytes, 0, sizeof(bad_bytes));
    bad_bytes[0] = 'N'; bad_bytes[1] = 'O'; bad_bytes[2] = 'P'; bad_bytes[3] = 'E';
    assert(write_all_fd(bfd, bad_bytes, sizeof(bad_bytes)) == 0);
    assert(kira_gguf_open_mmap_fd(bfd, &m) == KIRA_GGUF_ERR_MAGIC);
    assert(m.fd == -1 && m.map_base == NULL);
    close(bfd);
    unlink(bad_path);

    return 1;
}

static int test_open_mmap_fd_sigbus_safe(void) {
    /* RFC-W15-T4-A: verify SIGBUS-safe pread() fallback for unsealed FDs */
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "qwen2") == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&src, "qwen2.context_length", 16384U) == KIRA_GGUF_OK);
    const uint64_t dims[2] = { 64ULL, 32ULL };
    assert(kira_gguf_add_tensor(&src, "blk.0.attn_v.weight", 2, dims,
                                KIRA_GGUF_GGML_TYPE_Q8_0, 0ULL) == KIRA_GGUF_OK);

    size_t hdr_sz = 0;
    assert(kira_gguf_serialize(&src, NULL, 0, &hdr_sz) == KIRA_GGUF_OK);
    assert(hdr_sz > 48U);
    uint8_t *hdr_buf = (uint8_t *)malloc(hdr_sz);
    assert(hdr_buf != NULL);
    size_t written = 0;
    assert(kira_gguf_serialize(&src, hdr_buf, hdr_sz, &written) == KIRA_GGUF_OK);
    assert(written == hdr_sz);

    /* 1. Unsealed temp FD parses safely via pread() heap fallback and survives truncation */
    char path[] = "/tmp/kira_test_gguf_unsealed_XXXXXX";
    size_t total_sz = 0;
    assert(write_temp_gguf_file(&src, 4096U, 0x7EU, path, &total_sz) == 0);

    int rw_fd = open(path, O_RDWR | O_CLOEXEC);
    assert(rw_fd >= 0);

    kira_gguf_mmap_t m;
    assert(kira_gguf_open_mmap_fd(rw_fd, &m) == KIRA_GGUF_OK);
    assert(m.is_mmap == false);
    assert(m.map_base != NULL && m.map_size == total_sz);
    const kira_gguf_kv_t *kv = kira_gguf_find_kv(&m.meta, "general.architecture");
    assert(kv && kv->type == KIRA_GGUF_TYPE_STRING && strcmp(kv->val.str.data, "qwen2") == 0);
    const kira_gguf_tensor_info_t *t = kira_gguf_find_tensor(&m.meta, "blk.0.attn_v.weight");
    assert(t && t->type == KIRA_GGUF_GGML_TYPE_Q8_0 && t->dims[0] == 64ULL && t->dims[1] == 32ULL);

    /* Truncating the underlying unsealed file to 0 must NOT cause SIGBUS when reading map_base */
    assert(ftruncate(rw_fd, 0) == 0);
    assert(m.map_base[m.meta.data_offset] == 0x7EU);
    assert(m.map_base[m.map_size - 1U] == 0x7EU);

    /* advise_range on heap-backed handle must be a safe no-op that preserves buffer contents */
    assert(kira_gguf_advise_range(&m, m.meta.data_offset, 4096U,
                                  KIRA_GGUF_ADVISE_DONTNEED) == KIRA_GGUF_OK);
    assert(m.map_base[m.meta.data_offset] == 0x7EU);

    kira_gguf_close_mmap(&m);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U && m.is_mmap == false);
    close(rw_fd);
    unlink(path);

    /* 2. Truncated unsealed FD (>= 24 bytes, cut mid-KV) rejected cleanly without crash */
    char trunc_path[] = "/tmp/kira_test_gguf_trunc_XXXXXX";
    int tfd = mkstemp(trunc_path);
    assert(tfd >= 0);
    size_t cut_len = (hdr_sz > 40U) ? 40U : 24U;
    assert(write_all_fd(tfd, hdr_buf, cut_len) == 0);
    assert(kira_gguf_open_mmap_fd(tfd, &m) == KIRA_GGUF_ERR_TRUNCATED);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U && m.is_mmap == false);
    close(tfd);
    unlink(trunc_path);

    /* 3. Corrupt unsealed FD (invalid GGUF version) rejected cleanly without crash */
    char corrupt_path[] = "/tmp/kira_test_gguf_corrupt_XXXXXX";
    int cfd = mkstemp(corrupt_path);
    assert(cfd >= 0);
    uint8_t *corrupt_buf = (uint8_t *)malloc(hdr_sz);
    assert(corrupt_buf != NULL);
    memcpy(corrupt_buf, hdr_buf, hdr_sz);
    corrupt_buf[4] = 99U; /* Unsupported version */
    assert(write_all_fd(cfd, corrupt_buf, hdr_sz) == 0);
    assert(kira_gguf_open_mmap_fd(cfd, &m) == KIRA_GGUF_ERR_VERSION);
    assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U && m.is_mmap == false);
    free(corrupt_buf);
    close(cfd);
    unlink(corrupt_path);

    /* 4. memfd sealing behavior: unsealed uses pread() fallback, F_SEAL_SHRINK uses mmap() */
#if defined(MFD_ALLOW_SEALING) && defined(F_ADD_SEALS) && defined(F_SEAL_SHRINK)
    int mfd = memfd_create("kira_gguf_seal_test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd >= 0) {
        assert(write_all_fd(mfd, hdr_buf, hdr_sz) == 0);
        uint8_t pad_byte[128];
        memset(pad_byte, 0xCC, sizeof(pad_byte));
        assert(write_all_fd(mfd, pad_byte, sizeof(pad_byte)) == 0);

        /* Before F_SEAL_SHRINK -> must use heap pread() fallback */
        assert(kira_gguf_open_mmap_fd(mfd, &m) == KIRA_GGUF_OK);
        assert(m.is_mmap == false);
        assert(m.map_size == hdr_sz + sizeof(pad_byte));
        assert(m.map_base[m.meta.data_offset] == 0xCC);
        kira_gguf_close_mmap(&m);

        /* After F_SEAL_SHRINK (and <= KIRA_GGUF_MAX_MMAP_BYTES) -> must use mmap() */
        assert(fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
        assert(kira_gguf_open_mmap_fd(mfd, &m) == KIRA_GGUF_OK);
        assert(m.is_mmap == true);
        assert(m.map_size == hdr_sz + sizeof(pad_byte));
        assert(m.map_base[m.meta.data_offset] == 0xCC);
        assert(kira_gguf_advise_range(&m, 0U, m.map_size,
                                      KIRA_GGUF_ADVISE_SEQUENTIAL) == KIRA_GGUF_OK);
        kira_gguf_close_mmap(&m);
        assert(m.fd == -1 && m.map_base == NULL && m.map_size == 0U && m.is_mmap == false);
        close(mfd);
    }
#endif

    free(hdr_buf);
    kira_gguf_free(&src);
    return 1;
}

static int test_tensor_histogram_and_i2_s_gate(void) {
    /* RFC-W20-T4-A P2: Fail-closed tensor histogram & ternary I2_S gate */
    kira_gguf_tensor_hist_t hist;

    /* 1. Invalid arguments */
    assert(kira_gguf_validate_histogram(NULL, &hist) == KIRA_GGUF_ERR_ARGS);

    kira_gguf_file_t empty_f;
    assert(kira_gguf_init(&empty_f, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_validate_histogram(&empty_f, NULL) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_validate_histogram(&empty_f, &hist) == KIRA_GGUF_OK);
    assert(hist.total_tensors == 0U && hist.has_i2_s == false && hist.unsupported_mask == 0ULL);
    kira_gguf_free(&empty_f);

    /* 2. Valid Q4_K / F16 model passes histogram validation with exact counts */
    kira_gguf_file_t q4k_src;
    assert(kira_gguf_init(&q4k_src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&q4k_src, "general.architecture", "llama") == KIRA_GGUF_OK);
    const uint64_t dims2[2] = { 1024ULL, 1024ULL };
    const uint64_t dims1[1] = { 1024ULL };
    assert(kira_gguf_add_tensor(&q4k_src, "blk.0.attn_q.weight", 2, dims2,
                                KIRA_GGUF_GGML_TYPE_Q4_K, 0ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&q4k_src, "blk.0.attn_k.weight", 2, dims2,
                                KIRA_GGUF_GGML_TYPE_Q4_K, 589824ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&q4k_src, "blk.0.attn_norm.weight", 1, dims1,
                                KIRA_GGUF_GGML_TYPE_F16, 1179648ULL) == KIRA_GGUF_OK);

    size_t sz = 0;
    assert(kira_gguf_serialize(&q4k_src, NULL, 0, &sz) == KIRA_GGUF_OK);
    uint8_t *buf = (uint8_t *)malloc(sz);
    assert(buf != NULL);
    size_t written = 0;
    assert(kira_gguf_serialize(&q4k_src, buf, sz, &written) == KIRA_GGUF_OK);

    kira_gguf_file_t q4k_dst;
    assert(kira_gguf_parse(buf, written, &q4k_dst) == KIRA_GGUF_OK);
    assert(kira_gguf_validate_histogram(&q4k_dst, &hist) == KIRA_GGUF_OK);
    assert(hist.total_tensors == 3U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_Q4_K] == 2U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_F16] == 1U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_I2_S] == 0U);
    assert(hist.has_i2_s == false);
    assert(hist.unsupported_mask == 0ULL);

    free(buf);
    kira_gguf_free(&q4k_dst);
    kira_gguf_free(&q4k_src);

    /* 3. Ternary BitNet I2_S model roundtrips and flags has_i2_s */
    assert((uint32_t)KIRA_GGUF_GGML_TYPE_I2_S == 36U);
    assert(strcmp(kira_gguf_ggml_type_name(KIRA_GGUF_GGML_TYPE_I2_S), "I2_S") == 0);

    kira_gguf_file_t i2s_src;
    assert(kira_gguf_init(&i2s_src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&i2s_src, "general.architecture", "bitnet") == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&i2s_src, "blk.0.ffn_gate.weight", 2, dims2,
                                KIRA_GGUF_GGML_TYPE_I2_S, 0ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&i2s_src, "blk.0.ffn_down.weight", 2, dims2,
                                KIRA_GGUF_GGML_TYPE_I2_S, 262144ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&i2s_src, "blk.0.ffn_norm.weight", 1, dims1,
                                KIRA_GGUF_GGML_TYPE_F16, 524288ULL) == KIRA_GGUF_OK);

    size_t i2s_sz = 0;
    assert(kira_gguf_serialize(&i2s_src, NULL, 0, &i2s_sz) == KIRA_GGUF_OK);
    uint8_t *i2s_buf = (uint8_t *)malloc(i2s_sz);
    assert(i2s_buf != NULL);
    size_t i2s_written = 0;
    assert(kira_gguf_serialize(&i2s_src, i2s_buf, i2s_sz, &i2s_written) == KIRA_GGUF_OK);

    kira_gguf_file_t i2s_dst;
    assert(kira_gguf_parse(i2s_buf, i2s_written, &i2s_dst) == KIRA_GGUF_OK);
    assert(kira_gguf_validate_histogram(&i2s_dst, &hist) == KIRA_GGUF_OK);
    assert(hist.total_tensors == 3U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_I2_S] == 2U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_F16] == 1U);
    assert(hist.has_i2_s == true);
    assert(hist.unsupported_mask == 0ULL);

    /* 4. Unknown / unsupported tensor types fail closed with unsupported_mask populated */
    i2s_dst.tensors[1].type = (kira_gguf_ggml_type_t)35; /* Unknown < 40 */
    assert(kira_gguf_validate_histogram(&i2s_dst, &hist) == KIRA_GGUF_ERR_TYPE);
    assert(hist.total_tensors == 3U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_I2_S] == 1U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_F16] == 1U);
    assert(hist.has_i2_s == true);
    assert(hist.unsupported_mask == (1ULL << 35));

    /* Out-of-range unknown tensor type (>= 63) sets bit 63 sentinel and fails closed */
    i2s_dst.tensors[2].type = (kira_gguf_ggml_type_t)99;
    assert(kira_gguf_validate_histogram(&i2s_dst, &hist) == KIRA_GGUF_ERR_TYPE);
    assert(hist.unsupported_mask == ((1ULL << 35) | (1ULL << 63)));

    /* Unallocated enum gap (type 4) also fails closed */
    i2s_dst.tensors[0].type = (kira_gguf_ggml_type_t)4;
    i2s_dst.tensors[1].type = KIRA_GGUF_GGML_TYPE_Q4_K;
    i2s_dst.tensors[2].type = KIRA_GGUF_GGML_TYPE_F16;
    assert(kira_gguf_validate_histogram(&i2s_dst, &hist) == KIRA_GGUF_ERR_TYPE);
    assert(hist.unsupported_mask == (1ULL << 4));
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_Q4_K] == 1U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_F16] == 1U);
    assert(hist.has_i2_s == false);

    /* 5. Wire-level unknown tensor type fails closed in kira_gguf_parse() */
    /* Locate the serialized type field (36 = 0x24,0x00,0x00,0x00) followed by offset 0 (8 zero bytes) */
    bool patched = false;
    for (size_t off = 24U; off + 12U <= i2s_written; off++) {
        if (i2s_buf[off] == 36U && i2s_buf[off + 1] == 0U &&
            i2s_buf[off + 2] == 0U && i2s_buf[off + 3] == 0U &&
            i2s_buf[off + 4] == 0U && i2s_buf[off + 5] == 0U &&
            i2s_buf[off + 6] == 0U && i2s_buf[off + 7] == 0U &&
            i2s_buf[off + 8] == 0U && i2s_buf[off + 9] == 0U &&
            i2s_buf[off + 10] == 0U && i2s_buf[off + 11] == 0U) {
            i2s_buf[off] = 35U;
            patched = true;
            break;
        }
    }
    assert(patched == true);
    kira_gguf_file_t bad_dst;
    assert(kira_gguf_parse(i2s_buf, i2s_written, &bad_dst) == KIRA_GGUF_ERR_TYPE);

    free(i2s_buf);
    kira_gguf_free(&i2s_dst);
    kira_gguf_free(&i2s_src);
    return 1;
}

static int test_mxfp4_a1_gate(void) {
    /* Study 34 A1 Gate: KIRA_GGUF_TYPE_MXFP4 = 39, E8M0 NaN poison, overflow-safe bounds */
    assert((uint32_t)KIRA_GGUF_TYPE_MXFP4 == 39U);
    assert((uint32_t)KIRA_GGUF_GGML_TYPE_MXFP4 == 39U);
    assert(strcmp(kira_gguf_ggml_type_name(KIRA_GGUF_TYPE_MXFP4), "MXFP4") == 0);

    /* 1. Histogram validator accepts KIRA_GGUF_TYPE_MXFP4 = 39 via roundtrip */
    kira_gguf_file_t src;
    assert(kira_gguf_init(&src, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_str(&src, "general.architecture", "llama") == KIRA_GGUF_OK);
    const uint64_t dims2[2] = { 4096ULL, 1024ULL };
    const uint64_t dims1[1] = { 4096ULL };
    assert(kira_gguf_add_tensor(&src, "blk.0.ffn_gate.weight", 2, dims2,
                                KIRA_GGUF_TYPE_MXFP4, 0ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&src, "blk.0.ffn_up.weight", 2, dims2,
                                KIRA_GGUF_TYPE_MXFP4, 2228224ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&src, "blk.0.ffn_norm.weight", 1, dims1,
                                KIRA_GGUF_GGML_TYPE_F16, 4456448ULL) == KIRA_GGUF_OK);

    size_t sz = 0;
    assert(kira_gguf_serialize(&src, NULL, 0, &sz) == KIRA_GGUF_OK);
    uint8_t *buf = (uint8_t *)malloc(sz);
    assert(buf != NULL);
    size_t written = 0;
    assert(kira_gguf_serialize(&src, buf, sz, &written) == KIRA_GGUF_OK);

    kira_gguf_file_t dst;
    assert(kira_gguf_parse(buf, written, &dst) == KIRA_GGUF_OK);

    kira_gguf_tensor_hist_t hist;
    assert(kira_gguf_validate_histogram(&dst, &hist) == KIRA_GGUF_OK);
    assert(hist.total_tensors == 3U);
    assert(hist.counts[KIRA_GGUF_TYPE_MXFP4] == 2U);
    assert(hist.counts[KIRA_GGUF_GGML_TYPE_F16] == 1U);
    assert(hist.has_i2_s == false);
    assert(hist.unsupported_mask == 0ULL);

    /* Adjacent unallocated enum value 38 must still fail closed */
    dst.tensors[0].type = (kira_gguf_ggml_type_t)38;
    assert(kira_gguf_validate_histogram(&dst, &hist) == KIRA_GGUF_ERR_TYPE);
    assert(hist.unsupported_mask == (1ULL << 38));
    assert(hist.counts[KIRA_GGUF_TYPE_MXFP4] == 1U);

    free(buf);
    kira_gguf_free(&dst);
    kira_gguf_free(&src);

    /* 2. E8M0 scale validation: 0x00..0xFE valid, 0xFF NaN scale poison rejected */
    for (uint32_t s = 0U; s <= 0xFEU; s++) {
        assert(kira_gguf_mxfp4_block_valid((uint8_t)s) == true);
    }
    assert(kira_gguf_mxfp4_block_valid(0xFFU) == false);

    /* 3. MXFP4 tensor dimension, overflow, and file bounds validation */
    /* Exact fit: 1 block (32 elems = 17 bytes) at offset 64 */
    assert(kira_gguf_validate_mxfp4_tensor(32ULL, 1ULL, 64ULL, 81ULL) == KIRA_GGUF_OK);
    /* Realistic 4096x1024 tensor: (4096/32)*17*1024 = 2228224 bytes */
    assert(kira_gguf_validate_mxfp4_tensor(4096ULL, 1024ULL, 1024ULL, 1024ULL + 2228224ULL) == KIRA_GGUF_OK);
    /* Extra trailing bytes in file are allowed */
    assert(kira_gguf_validate_mxfp4_tensor(4096ULL, 1024ULL, 1024ULL, 1024ULL + 2228224ULL + 4096ULL) == KIRA_GGUF_OK);

    /* Invalid ne0 / rows */
    assert(kira_gguf_validate_mxfp4_tensor(0ULL, 1ULL, 0ULL, 1024ULL) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_validate_mxfp4_tensor(32ULL, 0ULL, 0ULL, 1024ULL) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_validate_mxfp4_tensor(1ULL, 1ULL, 0ULL, 1024ULL) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_validate_mxfp4_tensor(31ULL, 1ULL, 0ULL, 1024ULL) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_validate_mxfp4_tensor(33ULL, 1ULL, 0ULL, 1024ULL) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_validate_mxfp4_tensor(63ULL, 2ULL, 0ULL, 1024ULL) == KIRA_GGUF_ERR_DIMS);

    /* Truncated file bounds (short by 1 byte or offset beyond file_size) */
    assert(kira_gguf_validate_mxfp4_tensor(32ULL, 1ULL, 64ULL, 80ULL) == KIRA_GGUF_ERR_TRUNCATED);
    assert(kira_gguf_validate_mxfp4_tensor(4096ULL, 1024ULL, 1024ULL, 1024ULL + 2228223ULL) == KIRA_GGUF_ERR_TRUNCATED);
    assert(kira_gguf_validate_mxfp4_tensor(32ULL, 1ULL, 1000ULL, 500ULL) == KIRA_GGUF_ERR_TRUNCATED);

    /* Overflow in (ne0 / 32) * 17 * rows */
    assert(kira_gguf_validate_mxfp4_tensor(32ULL, (UINT64_MAX / 17ULL) + 1ULL, 0ULL, UINT64_MAX) == KIRA_GGUF_ERR_OVERFLOW);
    assert(kira_gguf_validate_mxfp4_tensor(1ULL << 40, 1ULL << 30, 0ULL, UINT64_MAX) == KIRA_GGUF_ERR_OVERFLOW);

    /* Overflow in file_offset + nbytes */
    assert(kira_gguf_validate_mxfp4_tensor(32ULL, 1ULL, UINT64_MAX - 10ULL, UINT64_MAX) == KIRA_GGUF_ERR_OVERFLOW);
    assert(kira_gguf_validate_mxfp4_tensor(64ULL, 2ULL, UINT64_MAX - 67ULL, UINT64_MAX) == KIRA_GGUF_ERR_OVERFLOW);

    return 1;
}

static void put_le32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_le64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
    dst[4] = (uint8_t)((v >> 32) & 0xFFU);
    dst[5] = (uint8_t)((v >> 40) & 0xFFU);
    dst[6] = (uint8_t)((v >> 48) & 0xFFU);
    dst[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static int test_adversarial_hardening_w22(void) {
    /* 1. Macro contract checks */
    assert(KIRA_GGUF_MAX_TENSORS == 65536ULL);
    assert(KIRA_GGUF_MAX_KV == 65536ULL);

    /* 2. kira_gguf_validate_header_bounds() positive & boundary checks */
    assert(kira_gguf_validate_header_bounds(2U, 0ULL, 0ULL, 24ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_validate_header_bounds(3U, 128ULL, 64ULL, 4096ULL) == KIRA_GGUF_OK);
    assert(kira_gguf_validate_header_bounds(3U, KIRA_GGUF_MAX_TENSORS, KIRA_GGUF_MAX_KV, 24ULL) == KIRA_GGUF_OK);

    /* Reject file_size < 24 */
    assert(kira_gguf_validate_header_bounds(3U, 0ULL, 0ULL, 0ULL) == KIRA_GGUF_ERR_TRUNCATED);
    assert(kira_gguf_validate_header_bounds(3U, 0ULL, 0ULL, 1ULL) == KIRA_GGUF_ERR_TRUNCATED);
    assert(kira_gguf_validate_header_bounds(3U, 0ULL, 0ULL, 23ULL) == KIRA_GGUF_ERR_TRUNCATED);

    /* Reject unsupported versions */
    assert(kira_gguf_validate_header_bounds(0U, 0ULL, 0ULL, 64ULL) == KIRA_GGUF_ERR_VERSION);
    assert(kira_gguf_validate_header_bounds(1U, 0ULL, 0ULL, 64ULL) == KIRA_GGUF_ERR_VERSION);
    assert(kira_gguf_validate_header_bounds(4U, 0ULL, 0ULL, 64ULL) == KIRA_GGUF_ERR_VERSION);
    assert(kira_gguf_validate_header_bounds(UINT32_MAX, 0ULL, 0ULL, 64ULL) == KIRA_GGUF_ERR_VERSION);

    /* Reject tensor_count / kv_count above safety caps */
    assert(kira_gguf_validate_header_bounds(3U, KIRA_GGUF_MAX_TENSORS + 1ULL, 0ULL, 64ULL) == KIRA_GGUF_ERR_LIMIT);
    assert(kira_gguf_validate_header_bounds(3U, UINT64_MAX, 0ULL, 64ULL) == KIRA_GGUF_ERR_LIMIT);
    assert(kira_gguf_validate_header_bounds(3U, 0ULL, KIRA_GGUF_MAX_KV + 1ULL, 64ULL) == KIRA_GGUF_ERR_LIMIT);
    assert(kira_gguf_validate_header_bounds(3U, 0ULL, UINT64_MAX, 64ULL) == KIRA_GGUF_ERR_LIMIT);

    /* 3. kira_gguf_checked_tensor_bytes() valid & adversarial checks */
    uint64_t bytes = 12345ULL;
    const uint64_t d1[1] = { 4096ULL };
    const uint64_t d2[2] = { 3072ULL, 32000ULL };
    const uint64_t d4[4] = { 16ULL, 16ULL, 3ULL, 64ULL };
    const uint64_t d_max[1] = { UINT64_MAX };

    assert(kira_gguf_checked_tensor_bytes(d1, 1U, 4U, &bytes) == KIRA_GGUF_OK && bytes == 16384ULL);
    assert(kira_gguf_checked_tensor_bytes(d2, 2U, 2U, &bytes) == KIRA_GGUF_OK && bytes == 196608000ULL);
    assert(kira_gguf_checked_tensor_bytes(d4, 4U, 4U, &bytes) == KIRA_GGUF_OK && bytes == 196608ULL);
    assert(kira_gguf_checked_tensor_bytes(d_max, 1U, 1U, &bytes) == KIRA_GGUF_OK && bytes == UINT64_MAX);

    /* Invalid args */
    assert(kira_gguf_checked_tensor_bytes(NULL, 1U, 4U, &bytes) == KIRA_GGUF_ERR_ARGS && bytes == 0ULL);
    assert(kira_gguf_checked_tensor_bytes(d1, 1U, 4U, NULL) == KIRA_GGUF_ERR_ARGS);
    assert(kira_gguf_checked_tensor_bytes(d1, 1U, 0U, &bytes) == KIRA_GGUF_ERR_ARGS && bytes == 0ULL);

    /* Invalid n_dims (0, > 4) */
    assert(kira_gguf_checked_tensor_bytes(d1, 0U, 4U, &bytes) == KIRA_GGUF_ERR_DIMS && bytes == 0ULL);
    const uint64_t d5[5] = { 2ULL, 2ULL, 2ULL, 2ULL, 2ULL };
    assert(kira_gguf_checked_tensor_bytes(d5, 5U, 4U, &bytes) == KIRA_GGUF_ERR_DIMS && bytes == 0ULL);
    assert(kira_gguf_checked_tensor_bytes(d5, UINT32_MAX, 4U, &bytes) == KIRA_GGUF_ERR_DIMS && bytes == 0ULL);

    /* Zero dimension in any axis rejected */
    const uint64_t dz0[1] = { 0ULL };
    const uint64_t dz1[2] = { 64ULL, 0ULL };
    const uint64_t dz2[4] = { 4ULL, 8ULL, 0ULL, 16ULL };
    assert(kira_gguf_checked_tensor_bytes(dz0, 1U, 4U, &bytes) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_checked_tensor_bytes(dz1, 2U, 4U, &bytes) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_checked_tensor_bytes(dz2, 4U, 4U, &bytes) == KIRA_GGUF_ERR_DIMS);

    /* Overflow in dimension product and elem_bytes multiplication */
    const uint64_t ov2[2] = { 1ULL << 32, 1ULL << 32 };
    const uint64_t ov3[3] = { 1ULL << 22, 1ULL << 22, 1ULL << 22 };
    const uint64_t ov_elem[1] = { (UINT64_MAX / 2ULL) + 1ULL };
    assert(kira_gguf_checked_tensor_bytes(ov2, 2U, 1U, &bytes) == KIRA_GGUF_ERR_OVERFLOW && bytes == 0ULL);
    assert(kira_gguf_checked_tensor_bytes(ov3, 3U, 1U, &bytes) == KIRA_GGUF_ERR_OVERFLOW && bytes == 0ULL);
    assert(kira_gguf_checked_tensor_bytes(ov_elem, 1U, 2U, &bytes) == KIRA_GGUF_ERR_OVERFLOW && bytes == 0ULL);
    assert(kira_gguf_checked_tensor_bytes(d_max, 1U, 2U, &bytes) == KIRA_GGUF_ERR_OVERFLOW && bytes == 0ULL);

    /* 4. Wire-level header allocation bomb & count limit defense in kira_gguf_parse() */
    uint8_t bomb[24];
    kira_gguf_file_t parsed;
    put_le32(bomb + 0, KIRA_GGUF_MAGIC);
    put_le32(bomb + 4, KIRA_GGUF_VERSION_V3);
    put_le64(bomb + 8, KIRA_GGUF_MAX_TENSORS);
    put_le64(bomb + 16, 0ULL);
    assert(kira_gguf_parse(bomb, sizeof(bomb), &parsed) == KIRA_GGUF_ERR_TRUNCATED);

    put_le64(bomb + 8, 0ULL);
    put_le64(bomb + 16, KIRA_GGUF_MAX_KV);
    assert(kira_gguf_parse(bomb, sizeof(bomb), &parsed) == KIRA_GGUF_ERR_TRUNCATED);

    put_le64(bomb + 8, KIRA_GGUF_MAX_TENSORS + 1ULL);
    put_le64(bomb + 16, 0ULL);
    assert(kira_gguf_parse(bomb, sizeof(bomb), &parsed) == KIRA_GGUF_ERR_LIMIT);

    put_le64(bomb + 8, 0ULL);
    put_le64(bomb + 16, KIRA_GGUF_MAX_KV + 1ULL);
    assert(kira_gguf_parse(bomb, sizeof(bomb), &parsed) == KIRA_GGUF_ERR_LIMIT);

    /* 5. Wire-level zero-dim and overflowing-dim tensor rejection in kira_gguf_parse() */
    uint8_t wire[128];
    memset(wire, 0, sizeof(wire));
    size_t pos = 0U;
    put_le32(wire + pos, KIRA_GGUF_MAGIC); pos += 4U;
    put_le32(wire + pos, KIRA_GGUF_VERSION_V3); pos += 4U;
    put_le64(wire + pos, 1ULL); pos += 8U; /* tensor_count = 1 */
    put_le64(wire + pos, 0ULL); pos += 8U; /* kv_count = 0 */
    put_le64(wire + pos, 1ULL); pos += 8U; /* name len = 1 */
    wire[pos++] = 't';
    put_le32(wire + pos, 2U); pos += 4U;   /* n_dims = 2 */
    size_t dims_off = pos;
    put_le64(wire + pos, 64ULL); pos += 8U;
    put_le64(wire + pos, 0ULL); pos += 8U; /* zero dim! */
    put_le32(wire + pos, (uint32_t)KIRA_GGUF_GGML_TYPE_F32); pos += 4U;
    put_le64(wire + pos, 0ULL); pos += 8U; /* offset */
    assert(kira_gguf_parse(wire, pos, &parsed) == KIRA_GGUF_ERR_DIMS);

    /* Patch dims to overflow UINT64_MAX: (1<<40) * (1<<30) */
    put_le64(wire + dims_off, 1ULL << 40);
    put_le64(wire + dims_off + 8U, 1ULL << 30);
    assert(kira_gguf_parse(wire, pos, &parsed) == KIRA_GGUF_ERR_OVERFLOW);

    /* 6. Huge power-of-two alignment (2 GiB), zero alignment, and smuggled duplicate alignment */
    kira_gguf_file_t huge_align;
    assert(kira_gguf_init(&huge_align, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&huge_align, "general.alignment", 0x80000000U) == KIRA_GGUF_OK);
    assert(kira_gguf_get_alignment(&huge_align) == KIRA_GGUF_DEFAULT_ALIGNMENT);
    size_t hsz = 0;
    assert(kira_gguf_serialize(&huge_align, NULL, 0, &hsz) == KIRA_GGUF_OK);
    uint8_t *hbuf = (uint8_t *)malloc(hsz);
    assert(hbuf != NULL);
    size_t hw = 0;
    assert(kira_gguf_serialize(&huge_align, hbuf, hsz, &hw) == KIRA_GGUF_OK);
    assert(kira_gguf_parse(hbuf, hw, &parsed) == KIRA_GGUF_ERR_ALIGNMENT);
    free(hbuf);
    kira_gguf_free(&huge_align);

    kira_gguf_file_t zero_align;
    assert(kira_gguf_init(&zero_align, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&zero_align, "general.alignment", 0U) == KIRA_GGUF_OK);
    size_t zsz = 0;
    assert(kira_gguf_serialize(&zero_align, NULL, 0, &zsz) == KIRA_GGUF_OK);
    uint8_t *zbuf = (uint8_t *)malloc(zsz);
    assert(zbuf != NULL);
    size_t zw = 0;
    assert(kira_gguf_serialize(&zero_align, zbuf, zsz, &zw) == KIRA_GGUF_OK);
    assert(kira_gguf_parse(zbuf, zw, &parsed) == KIRA_GGUF_ERR_ALIGNMENT);
    free(zbuf);
    kira_gguf_free(&zero_align);

    kira_gguf_file_t dup_align;
    assert(kira_gguf_init(&dup_align, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&dup_align, "general.alignment", 32U) == KIRA_GGUF_OK);
    assert(kira_gguf_add_kv_u32(&dup_align, "general.alignment", 0x80000000U) == KIRA_GGUF_OK);
    size_t dsz = 0;
    assert(kira_gguf_serialize(&dup_align, NULL, 0, &dsz) == KIRA_GGUF_OK);
    uint8_t *dbuf = (uint8_t *)malloc(dsz);
    assert(dbuf != NULL);
    size_t dw = 0;
    assert(kira_gguf_serialize(&dup_align, dbuf, dsz, &dw) == KIRA_GGUF_OK);
    assert(kira_gguf_parse(dbuf, dw, &parsed) == KIRA_GGUF_ERR_ALIGNMENT);
    free(dbuf);
    kira_gguf_free(&dup_align);

    /* 7. Builder kira_gguf_add_tensor() rejects zero and overflowing dims */
    kira_gguf_file_t bld;
    assert(kira_gguf_init(&bld, KIRA_GGUF_VERSION_V3) == KIRA_GGUF_OK);
    assert(kira_gguf_add_tensor(&bld, "zero", 2U, dz1, KIRA_GGUF_GGML_TYPE_F32, 0ULL) == KIRA_GGUF_ERR_DIMS);
    assert(kira_gguf_add_tensor(&bld, "ovf", 2U, ov2, KIRA_GGUF_GGML_TYPE_F32, 0ULL) == KIRA_GGUF_ERR_OVERFLOW);
    kira_gguf_free(&bld);

    return 1;
}

static int test_shard_win_h2(void) {
    /* AI Cycle 8 H2: Multi-shard sliding-window GGUF loader (unblocks 64 MiB cap) */
    const uint64_t mib = 1024ULL * 1024ULL;
    const uint64_t total_2gib = 2048ULL * mib;
    const uint64_t total_4gib = 4096ULL * mib;

    assert(KIRA_GGUF_MAX_SHARDS == 8U);
    assert(KIRA_GGUF_WIN_MIN_BYTES == 64ULL * mib);
    assert(KIRA_GGUF_WIN_MAX_BYTES == 128ULL * mib);

    kira_gguf_shard_win_t w;

    /* 1. Invalid init arguments rejected with -EINVAL */
    assert(kira_gguf_shard_win_init(NULL, total_2gib, 2U, 4096ULL) == -EINVAL);
    assert(kira_gguf_shard_win_init(&w, 0ULL, 2U, 4096ULL) == -EINVAL);
    assert(kira_gguf_shard_win_init(&w, total_2gib, 0U, 4096ULL) == -EINVAL);
    assert(kira_gguf_shard_win_init(&w, total_2gib, KIRA_GGUF_MAX_SHARDS + 1U, 4096ULL) == -EINVAL);

    /* 2. Low-RAM (<= 4096 MiB) selects 64 MiB window + low_ram_madvise */
    assert(kira_gguf_shard_win_init(&w, total_2gib, 4U, 4096ULL) == 0);
    assert(w.total_bytes == total_2gib);
    assert(w.window_bytes == KIRA_GGUF_WIN_MIN_BYTES);
    assert(w.active_offset == 0ULL);
    assert(w.shard_count == 4U);
    assert(w.active_shard == 0U);
    assert(w.low_ram_madvise == true);
    assert(w.pread_fallback == false);
    assert(w.evict_count == 0U);

    /* Access within initial 64 MiB window causes no eviction */
    bool need_pread = true;
    assert(kira_gguf_shard_win_slide(&w, 0ULL, 32ULL * mib, &need_pread) == 0);
    assert(need_pread == false);
    assert(w.evict_count == 0U);
    assert(w.active_offset == 0ULL);
    assert(w.active_shard == 0U);

    /* Slide into shard 1 (700 MiB) triggers eviction */
    assert(kira_gguf_shard_win_slide(&w, 700ULL * mib, 16ULL * mib, &need_pread) == 0);
    assert(need_pread == false);
    assert(w.evict_count == 1U);
    assert(w.active_shard == 1U);
    assert(w.active_offset <= 700ULL * mib);
    assert(716ULL * mib <= w.active_offset + w.window_bytes);

    /* Second access within the same slid window does NOT evict */
    assert(kira_gguf_shard_win_slide(&w, 716ULL * mib, 8ULL * mib, &need_pread) == 0);
    assert(need_pread == false);
    assert(w.evict_count == 1U);

    /* Slide to tail of 2 GiB model clamps window cleanly at EOF */
    assert(kira_gguf_shard_win_slide(&w, total_2gib - 8ULL * mib, 8ULL * mib, &need_pread) == 0);
    assert(need_pread == false);
    assert(w.evict_count == 2U);
    assert(w.active_shard == 3U);
    assert(w.active_offset == total_2gib - KIRA_GGUF_WIN_MIN_BYTES);

    /* Oversized tensor (> 64 MiB window) activates pread_fallback */
    assert(kira_gguf_shard_win_slide(&w, 512ULL * mib, 80ULL * mib, &need_pread) == 0);
    assert(need_pread == true);
    assert(w.pread_fallback == true);

    /* NULL out_need_pread is handled safely */
    assert(kira_gguf_shard_win_slide(&w, 512ULL * mib, 80ULL * mib, NULL) == 0);

    /* Overflow and out-of-bounds rejected with -ERANGE */
    assert(kira_gguf_shard_win_slide(&w, UINT64_MAX - 8ULL, 32ULL, &need_pread) == -ERANGE);
    assert(kira_gguf_shard_win_slide(&w, total_2gib, 1ULL, &need_pread) == -ERANGE);
    assert(kira_gguf_shard_win_slide(&w, total_2gib - 4ULL, 8ULL, &need_pread) == -ERANGE);
    assert(kira_gguf_shard_win_slide(NULL, 0ULL, 16ULL, &need_pread) == -EINVAL);

    /* 3. High-RAM (> 4096 MiB) selects 128 MiB window, low_ram_madvise = false, supports 4 GiB / 8 shards */
    assert(kira_gguf_shard_win_init(&w, total_4gib, KIRA_GGUF_MAX_SHARDS, 16384ULL) == 0);
    assert(w.window_bytes == KIRA_GGUF_WIN_MAX_BYTES);
    assert(w.low_ram_madvise == false);
    assert(w.shard_count == 8U);

    /* 96 MiB tensor fits inside 128 MiB window without pread fallback */
    assert(kira_gguf_shard_win_slide(&w, 1024ULL * mib, 96ULL * mib, &need_pread) == 0);
    assert(need_pread == false);
    assert(w.pread_fallback == false);
    assert(w.evict_count == 1U);
    assert(w.active_shard == 2U);

    /* 160 MiB tensor exceeds 128 MiB window -> pread fallback */
    assert(kira_gguf_shard_win_slide(&w, 2048ULL * mib, 160ULL * mib, &need_pread) == 0);
    assert(need_pread == true);
    assert(w.pread_fallback == true);

    /* 4. Built-in selftest passes */
    assert(kira_gguf_shard_win_selftest() == 0);

    return 1;
}

static int test_zc_hardened_w29(void) {
    /* RFC-W29-T4 I2: Hardened zero-copy GGUF context, monotonic spans & UTF-8 vocab slices */
    assert(sizeof(kira_gguf_vocab_slice_t) == 16U);

    /* 1. Monotonic non-overlapping span validator (O(1) space, zero heap) */
    assert(kira_gguf_zc_validate_spans_monotonic(NULL, NULL, 0U, 0ULL) == 0);
    assert(kira_gguf_zc_validate_spans_monotonic(NULL, NULL, 1U, 1024ULL) == -EINVAL);

    const uint64_t ok_off[4] = { 0ULL, 64ULL, 192ULL, 512ULL };
    const uint64_t ok_sz[4]  = { 64ULL, 64ULL, 320ULL, 512ULL };
    assert(kira_gguf_zc_validate_spans_monotonic(ok_off, ok_sz, 4U, 1024ULL) == 0);
    assert(kira_gguf_zc_validate_spans_monotonic(ok_off, ok_sz, 4U, 1023ULL) == -EINVAL);

    /* Overlapping spans rejected with -EINVAL */
    const uint64_t ovl_off[2] = { 0ULL, 63ULL };
    const uint64_t ovl_sz[2]  = { 64ULL, 64ULL };
    assert(kira_gguf_zc_validate_spans_monotonic(ovl_off, ovl_sz, 2U, 1024ULL) == -EINVAL);

    /* Unsorted / backward offsets rejected with -EINVAL */
    const uint64_t back_off[3] = { 0ULL, 256ULL, 128ULL };
    const uint64_t back_sz[3]  = { 64ULL, 64ULL, 64ULL };
    assert(kira_gguf_zc_validate_spans_monotonic(back_off, back_sz, 3U, 1024ULL) == -EINVAL);

    /* Zero-length backward offset also rejected */
    const uint64_t zback_off[2] = { 128ULL, 64ULL };
    const uint64_t zback_sz[2]  = { 0ULL, 32ULL };
    assert(kira_gguf_zc_validate_spans_monotonic(zback_off, zback_sz, 2U, 1024ULL) == -EINVAL);

    /* uint64_t addition overflow rejected with -EINVAL */
    const uint64_t ovf_off[1] = { UINT64_MAX - 8ULL };
    const uint64_t ovf_sz[1]  = { 16ULL };
    assert(kira_gguf_zc_validate_spans_monotonic(ovf_off, ovf_sz, 1U, UINT64_MAX) == -EINVAL);

    /* 2. kira_gguf_zc_open_fd argument & file_size bounds validation */
    kira_gguf_zc_ctx_t ctx;
    assert(kira_gguf_zc_open_fd(0, 64U, NULL) == -EINVAL);
    assert(kira_gguf_zc_open_fd(-1, 64U, &ctx) == -EINVAL);
    assert(ctx.fd == -1 && ctx.mmap_sealed == false && ctx.map_base == NULL);

    /* 3. Regular unsealed file -> pread() anti-SIGBUS mode + streaming UTF-8 validation (>1 KiB) */
    char tmp_path[] = "/tmp/kira_test_gguf_zc_XXXXXX";
    int rfd = mkstemp(tmp_path);
    assert(rfd >= 0);

    /* Build a >1500B payload with multi-byte UTF-8 straddling the 1024B chunk boundary */
    uint8_t big_buf[1600];
    size_t pos = 0U;
    while (pos + 3U <= 1500U) {
        /* Devanagari 'क' = E0 A4 95 (3 bytes; 1500 is divisible by 3, straddles 1024!) */
        big_buf[pos++] = 0xE0U;
        big_buf[pos++] = 0xA4U;
        big_buf[pos++] = 0x95U;
    }
    /* Append invalid UTF-8 sequences: overlong 2-byte NUL (C0 80) and surrogate (ED A0 80) */
    size_t bad_overlong_off = pos;
    big_buf[pos++] = 0xC0U;
    big_buf[pos++] = 0x80U;
    size_t bad_surrogate_off = pos;
    big_buf[pos++] = 0xEDU;
    big_buf[pos++] = 0xA0U;
    big_buf[pos++] = 0x80U;
    assert(write_all_fd(rfd, big_buf, pos) == 0);

    assert(kira_gguf_zc_open_fd(rfd, 0U, &ctx) == -EINVAL);
    assert(kira_gguf_zc_open_fd(rfd, (size_t)((1ULL << 36) + 1ULL), &ctx) == -EINVAL);

    /* Open regular file: no memfd seals -> must stay in pread() anti-SIGBUS mode */
    assert(kira_gguf_zc_open_fd(rfd, pos, &ctx) == 0);
    assert(ctx.fd >= 0 && ctx.mmap_sealed == false && ctx.map_base == NULL && ctx.file_size == pos);

    const kira_gguf_vocab_slice_t s_empty = { 0ULL, 0U, 0U };
    const kira_gguf_vocab_slice_t s_big_ok = { 0ULL, 1500U, 0U };
    const kira_gguf_vocab_slice_t s_overlong = { (uint64_t)bad_overlong_off, 2U, 0U };
    const kira_gguf_vocab_slice_t s_surrogate = { (uint64_t)bad_surrogate_off, 3U, 0U };
    const kira_gguf_vocab_slice_t s_trunc_utf8 = { 0ULL, 2U, 0U };
    const kira_gguf_vocab_slice_t s_oob = { (uint64_t)pos - 2U, 4U, 0U };
    const kira_gguf_vocab_slice_t s_ovf = { UINT64_MAX - 2ULL, 8U, 0U };

    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_empty) == 0);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_big_ok) == 0);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_overlong) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_surrogate) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_trunc_utf8) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_oob) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_ovf) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(NULL, &s_big_ok) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, NULL) == -EINVAL);

    /* Concurrent truncation of unsealed file returns -EIO cleanly instead of SIGBUS */
    assert(ftruncate(rfd, 16) == 0);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_big_ok) == -EIO);

    kira_gguf_zc_close(&ctx);
    assert(ctx.fd == -1 && ctx.mmap_sealed == false && ctx.map_base == NULL && ctx.file_size == 0U);
    kira_gguf_zc_close(&ctx); /* Safe double-close */
    kira_gguf_zc_close(NULL);
    close(rfd);
    unlink(tmp_path);

    /* 4. memfd seal gate: requires BOTH F_SEAL_SHRINK and F_SEAL_WRITE for mmap */
#if defined(MFD_ALLOW_SEALING) && defined(F_ADD_SEALS) && defined(F_SEAL_SHRINK) && defined(F_SEAL_WRITE)
    int mfd = memfd_create("kira_gguf_zc_test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    assert(mfd >= 0);
    assert(write_all_fd(mfd, big_buf, pos) == 0);

    /* Unsealed -> pread mode */
    assert(kira_gguf_zc_open_fd(mfd, pos, &ctx) == 0);
    assert(ctx.mmap_sealed == false && ctx.map_base == NULL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_big_ok) == 0);
    kira_gguf_zc_close(&ctx);

    /* Only F_SEAL_SHRINK -> still pread mode */
    assert(fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0);
    assert(kira_gguf_zc_open_fd(mfd, pos, &ctx) == 0);
    assert(ctx.mmap_sealed == false && ctx.map_base == NULL);
    kira_gguf_zc_close(&ctx);

    /* F_SEAL_SHRINK | F_SEAL_WRITE -> sealed zero-copy mmap mode */
    assert(fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    assert(kira_gguf_zc_open_fd(mfd, pos, &ctx) == 0);
    assert(ctx.mmap_sealed == true && ctx.map_base != NULL && ctx.file_size == pos);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_big_ok) == 0);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_overlong) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_surrogate) == -EINVAL);
    assert(kira_gguf_zc_validate_vocab_slice(&ctx, &s_oob) == -EINVAL);
    kira_gguf_zc_close(&ctx);
    assert(ctx.fd == -1 && ctx.mmap_sealed == false && ctx.map_base == NULL);
    close(mfd);
#endif

    /* 5. Built-in W29 selftest */
    assert(kira_gguf_zc_w29_selftest() == 0);
    return 1;
}

int main(void) {
    assert(test_roundtrip_v3());
    assert(test_custom_alignment_and_v2());
    assert(test_error_handling());
    assert(test_mmap_v2_and_v3());
    assert(test_mmap_rejects_symlink_and_non_regular());
    assert(test_open_mmap_fd());
    assert(test_open_mmap_fd_sigbus_safe());
    assert(test_tensor_histogram_and_i2_s_gate());
    assert(test_mxfp4_a1_gate());
    assert(test_adversarial_hardening_w22());
    assert(test_shard_win_h2());
    assert(test_zc_hardened_w29());

    printf("PASS: test_gguf (v3 roundtrip, v2/64B alignment, all KV & tensor types, corruption/truncation rejection, RFC-W11 mmap/madvise loader, RFC-W14 open_mmap_fd, RFC-W15-T4-A SIGBUS-safe pread fallback, RFC-W20-T4-A P2 tensor histogram & I2_S gate, Study 34 A1 MXFP4 gate, Wave 22 P0/P1 adversarial hardening)\n");
    return 0;
}
