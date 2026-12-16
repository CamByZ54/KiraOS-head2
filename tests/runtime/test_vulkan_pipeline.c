/*
 * KiraOS v2.8.0 - Unit Tests for Vulkan Pipeline Cache Header & LRU Pipeline Store
 */

#include "kira_vulkan_pipeline.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t GPU_UUID_A[KIRA_VKPIPE_UUID_SIZE] = {
    0x10, 0x22, 0x34, 0x46, 0x58, 0x6A, 0x7C, 0x8E,
    0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07
};

static const uint8_t GPU_UUID_B[KIRA_VKPIPE_UUID_SIZE] = {
    0x10, 0x22, 0x34, 0x46, 0x58, 0x6A, 0x7C, 0x8E,
    0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0xFF
};

static void test_khronos_header_codec_and_gpu_match(void) {
    uint8_t raw[KIRA_VKPIPE_HEADER_SIZE];
    assert(kira_vkpipe_hdr_build(raw, 0x10DEu, 0x2684u, GPU_UUID_A) == KIRA_VKPIPE_OK);

    /* Verify exact little-endian wire layout per Khronos spec */
    assert(raw[0] == 32u && raw[1] == 0u && raw[2] == 0u && raw[3] == 0u);
    assert(raw[4] == 1u  && raw[5] == 0u && raw[6] == 0u && raw[7] == 0u);
    assert(raw[8] == 0xDEu && raw[9] == 0x10u && raw[10] == 0u && raw[11] == 0u);
    assert(raw[12] == 0x84u && raw[13] == 0x26u && raw[14] == 0u && raw[15] == 0u);
    assert(memcmp(raw + 16u, GPU_UUID_A, KIRA_VKPIPE_UUID_SIZE) == 0);

    kira_vkpipe_header_t hdr;
    assert(kira_vkpipe_hdr_parse(raw, sizeof(raw), &hdr) == KIRA_VKPIPE_OK);
    assert(hdr.header_size == 32u);
    assert(hdr.header_version == 1u);
    assert(hdr.vendor_id == 0x10DEu);
    assert(hdr.device_id == 0x2684u);
    assert(memcmp(hdr.pipeline_cache_uuid, GPU_UUID_A, KIRA_VKPIPE_UUID_SIZE) == 0);

    /* Compatibility check */
    assert(kira_vkpipe_hdr_matches_gpu(&hdr, 0x10DEu, 0x2684u, GPU_UUID_A) == true);
    assert(kira_vkpipe_hdr_matches_gpu(&hdr, 0x1002u, 0x2684u, GPU_UUID_A) == false);
    assert(kira_vkpipe_hdr_matches_gpu(&hdr, 0x10DEu, 0x2704u, GPU_UUID_A) == false);
    assert(kira_vkpipe_hdr_matches_gpu(&hdr, 0x10DEu, 0x2684u, GPU_UUID_B) == false);

    /* Negative header validation tests */
    assert(kira_vkpipe_hdr_parse(raw, 31u, &hdr) == KIRA_VKPIPE_ERR_TRUNCATED);

    uint8_t bad_size[KIRA_VKPIPE_HEADER_SIZE];
    memcpy(bad_size, raw, sizeof(raw));
    bad_size[0] = 28u;
    assert(kira_vkpipe_hdr_parse(bad_size, sizeof(bad_size), &hdr) == KIRA_VKPIPE_ERR_BAD_HEADER_SIZE);

    uint8_t bad_ver[KIRA_VKPIPE_HEADER_SIZE];
    memcpy(bad_ver, raw, sizeof(raw));
    bad_ver[4] = 2u;
    assert(kira_vkpipe_hdr_parse(bad_ver, sizeof(bad_ver), &hdr) == KIRA_VKPIPE_ERR_BAD_HEADER_VER);
}

static void test_fnv1a64_and_lru_byte_budget(void) {
    /* Standard FNV-1a 64-bit test vectors */
    assert(kira_vkpipe_fnv1a64("", 0u) == 0xcbf29ce484222325ULL);
    assert(kira_vkpipe_fnv1a64("foobar", 6u) == 0x85944171f73967e8ULL);

    kira_vkpipe_cache_t cache;
    /* Cap at 4 entries and 64 bytes total */
    assert(kira_vkpipe_init(&cache, 0x1002u, 0x744Cu, GPU_UUID_A, 4u, 64u) == KIRA_VKPIPE_OK);

    uint8_t blob1[24];
    uint8_t blob2[24];
    uint8_t blob3[24];
    uint8_t blob_oversize[65];
    memset(blob1, 0x11, sizeof(blob1));
    memset(blob2, 0x22, sizeof(blob2));
    memset(blob3, 0x33, sizeof(blob3));
    memset(blob_oversize, 0x99, sizeof(blob_oversize));

    uint64_t k1 = kira_vkpipe_make_key("vs_pbr", 6u, KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_FRAGMENT, 0xAAA1ULL);
    uint64_t k2 = kira_vkpipe_make_key("cs_cull", 7u, KIRA_VKPIPE_STAGE_COMPUTE, 0xBBB2ULL);
    uint64_t k3 = kira_vkpipe_make_key("rt_gi", 5u, KIRA_VKPIPE_STAGE_RAYGEN, 0xCCC3ULL);
    assert(k1 != k2 && k2 != k3 && k1 != k3);

    /* Oversized blob must fail without mutating cache */
    assert(kira_vkpipe_put(&cache, k1, KIRA_VKPIPE_STAGE_COMPUTE, blob_oversize, sizeof(blob_oversize)) ==
           KIRA_VKPIPE_ERR_TOO_LARGE);

    /* Insert k1 (24B) and k2 (24B) => 48B used */
    assert(kira_vkpipe_put(&cache, k1, KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_FRAGMENT, blob1, sizeof(blob1)) ==
           KIRA_VKPIPE_OK);
    assert(kira_vkpipe_put(&cache, k2, KIRA_VKPIPE_STAGE_COMPUTE, blob2, sizeof(blob2)) ==
           KIRA_VKPIPE_OK);

    /* Access k1 so k1 becomes MRU and k2 becomes LRU */
    uint8_t out[32];
    size_t out_sz = 0u;
    uint32_t out_stage = 0u;
    assert(kira_vkpipe_get(&cache, k1, out, sizeof(out), &out_sz, &out_stage) == KIRA_VKPIPE_OK);
    assert(out_sz == sizeof(blob1));
    assert(out_stage == (KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_FRAGMENT));
    assert(memcmp(out, blob1, sizeof(blob1)) == 0);

    /* Buffer-too-small query returns exact needed size */
    out_sz = 0u;
    assert(kira_vkpipe_get(&cache, k1, out, 8u, &out_sz, NULL) == KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL);
    assert(out_sz == sizeof(blob1));

    /* Insert k3 (24B): 48 + 24 = 72 > 64 => must evict LRU (k2), keeping k1 and k3 */
    assert(kira_vkpipe_put(&cache, k3, KIRA_VKPIPE_STAGE_RAYGEN, blob3, sizeof(blob3)) ==
           KIRA_VKPIPE_OK);
    assert(kira_vkpipe_contains(&cache, k1) == true);
    assert(kira_vkpipe_contains(&cache, k2) == false);
    assert(kira_vkpipe_contains(&cache, k3) == true);

    /* Verify miss counter on evicted k2 */
    assert(kira_vkpipe_get(&cache, k2, out, sizeof(out), &out_sz, NULL) == KIRA_VKPIPE_ERR_NOT_FOUND);

    kira_vkpipe_stats_t st;
    kira_vkpipe_get_stats(&cache, &st);
    assert(st.hits == 1u);
    assert(st.misses == 1u);
    assert(st.puts == 3u);
    assert(st.evictions == 1u);
    assert(st.entry_count == 2u);
    assert(st.used_bytes == 48u);

    /* Update existing key k1 in place with larger 40B blob (40 + 24 = 64B fits) */
    uint8_t blob1_v2[40];
    memset(blob1_v2, 0x44, sizeof(blob1_v2));
    assert(kira_vkpipe_put(&cache, k1, KIRA_VKPIPE_STAGE_MESH, blob1_v2, sizeof(blob1_v2)) ==
           KIRA_VKPIPE_OK);
    kira_vkpipe_get_stats(&cache, &st);
    assert(st.updates == 1u);
    assert(st.entry_count == 2u);
    assert(st.used_bytes == 64u);

    kira_vkpipe_destroy(&cache);
}

static void test_serialize_deserialize_and_tamper_detection(void) {
    kira_vkpipe_cache_t src;
    assert(kira_vkpipe_init(&src, 0x8086u, 0x56A0u, GPU_UUID_A, 16u, 4096u) == KIRA_VKPIPE_OK);

    const char *p1 = "SPIRV_COMPILED_ISA_SHADOW_PASS_001";
    const char *p2 = "SPIRV_COMPILED_ISA_GBUFFER_PASS_002";
    const char *p3 = "SPIRV_COMPILED_ISA_VOLUMETRIC_FOG_003";

    uint64_t k1 = kira_vkpipe_fnv1a64("shadow", 6u);
    uint64_t k2 = kira_vkpipe_fnv1a64("gbuffer", 7u);
    uint64_t k3 = kira_vkpipe_fnv1a64("volfog", 6u);

    assert(kira_vkpipe_put(&src, k1, KIRA_VKPIPE_STAGE_VERTEX, p1, strlen(p1)) == KIRA_VKPIPE_OK);
    assert(kira_vkpipe_put(&src, k2, KIRA_VKPIPE_STAGE_FRAGMENT, p2, strlen(p2)) == KIRA_VKPIPE_OK);
    assert(kira_vkpipe_put(&src, k3, KIRA_VKPIPE_STAGE_COMPUTE, p3, strlen(p3)) == KIRA_VKPIPE_OK);

    /* Touch k1 so LRU order is k2 (oldest) -> k3 -> k1 (newest) */
    char tmp[64];
    size_t sz = 0u;
    assert(kira_vkpipe_get(&src, k1, tmp, sizeof(tmp), &sz, NULL) == KIRA_VKPIPE_OK);

    size_t needed = kira_vkpipe_serialized_size(&src);
    assert(needed > KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE);

    uint8_t *buf = (uint8_t *)malloc(needed);
    assert(buf != NULL);

    size_t written = 0u;
    assert(kira_vkpipe_serialize(&src, buf, needed - 1u, &written) == KIRA_VKPIPE_ERR_BUFFER_TOO_SMALL);
    assert(written == needed);
    assert(kira_vkpipe_serialize(&src, buf, needed, &written) == KIRA_VKPIPE_OK);
    assert(written == needed);

    /* Verify leading 32 bytes are a valid Khronos VK_PIPELINE_CACHE_HEADER_VERSION_ONE */
    kira_vkpipe_header_t hdr;
    assert(kira_vkpipe_hdr_parse(buf, written, &hdr) == KIRA_VKPIPE_OK);
    assert(kira_vkpipe_hdr_matches_gpu(&hdr, 0x8086u, 0x56A0u, GPU_UUID_A) == true);

    /* Deserialize into matching GPU cache */
    kira_vkpipe_cache_t dst;
    assert(kira_vkpipe_init(&dst, 0x8086u, 0x56A0u, GPU_UUID_A, 16u, 4096u) == KIRA_VKPIPE_OK);
    size_t loaded = 0u;
    assert(kira_vkpipe_deserialize(&dst, buf, written, true, &loaded) == KIRA_VKPIPE_OK);
    assert(loaded == 3u);

    /* Confirm preserved LRU order: head is k1, tail is k2 */
    assert(dst.lru_head != NULL && dst.lru_head->key == k1);
    assert(dst.lru_tail != NULL && dst.lru_tail->key == k2);

    uint32_t stage = 0u;
    assert(kira_vkpipe_get(&dst, k3, tmp, sizeof(tmp), &sz, &stage) == KIRA_VKPIPE_OK);
    assert(sz == strlen(p3) && stage == KIRA_VKPIPE_STAGE_COMPUTE);
    assert(memcmp(tmp, p3, sz) == 0);

    /* Mismatched GPU cache must reject when require_gpu_match == true */
    kira_vkpipe_cache_t other_gpu;
    assert(kira_vkpipe_init(&other_gpu, 0x8086u, 0x56A0u, GPU_UUID_B, 16u, 4096u) == KIRA_VKPIPE_OK);
    assert(kira_vkpipe_deserialize(&other_gpu, buf, written, true, &loaded) == KIRA_VKPIPE_ERR_GPU_MISMATCH);
    assert(loaded == 0u);

    /* Bit-flip tamper detection */
    buf[written - 1u] ^= 0x01u;
    assert(kira_vkpipe_deserialize(&dst, buf, written, true, &loaded) == KIRA_VKPIPE_ERR_CHECKSUM);
    buf[written - 1u] ^= 0x01u;

    /* Truncation detection */
    assert(kira_vkpipe_deserialize(&dst, buf, written - 4u, true, &loaded) == KIRA_VKPIPE_ERR_CHECKSUM);

    free(buf);
    kira_vkpipe_destroy(&other_gpu);
    kira_vkpipe_destroy(&dst);
    kira_vkpipe_destroy(&src);
}

static void write_le32_test(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_le64_test(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8u; ++i) {
        p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void test_adversarial_pipeline_validation(void) {
    kira_vkpipe_cache_t cache;
    assert(kira_vkpipe_init(&cache, 0x10DEu, 0x2684u, GPU_UUID_A, 8u, 1024u) == KIRA_VKPIPE_OK);

    const uint8_t sample[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    /* Reject zero-size blob */
    assert(kira_vkpipe_put(&cache, 0x11ULL, KIRA_VKPIPE_STAGE_COMPUTE, sample, 0u) ==
           KIRA_VKPIPE_ERR_INVALID_ARG);

    /* Reject zero, unknown, or mutually exclusive stage masks */
    assert(kira_vkpipe_put(&cache, 0x12ULL, 0u, sample, sizeof(sample)) ==
           KIRA_VKPIPE_ERR_INVALID_ARG);
    assert(kira_vkpipe_put(&cache, 0x13ULL, 0x80000000u, sample, sizeof(sample)) ==
           KIRA_VKPIPE_ERR_INVALID_ARG);
    assert(kira_vkpipe_put(&cache, 0x14ULL, KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_COMPUTE,
                           sample, sizeof(sample)) == KIRA_VKPIPE_ERR_INVALID_ARG);
    assert(kira_vkpipe_put(&cache, 0x15ULL, KIRA_VKPIPE_STAGE_FRAGMENT | KIRA_VKPIPE_STAGE_RAYGEN,
                           sample, sizeof(sample)) == KIRA_VKPIPE_ERR_INVALID_ARG);
    assert(kira_vkpipe_put(&cache, 0x16ULL, KIRA_VKPIPE_STAGE_VERTEX | KIRA_VKPIPE_STAGE_MESH,
                           sample, sizeof(sample)) == KIRA_VKPIPE_ERR_INVALID_ARG);

    /* Craft serialized payload with duplicate keys and valid checksums -> must reject */
    const size_t rec_sz = KIRA_VKPIPE_RECORD_HDR_SIZE + sizeof(sample);
    const size_t total_sz = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE + 2u * rec_sz;
    uint8_t *crafted = (uint8_t *)calloc(1u, total_sz);
    assert(crafted != NULL);
    assert(kira_vkpipe_hdr_build(crafted, 0x10DEu, 0x2684u, GPU_UUID_A) == KIRA_VKPIPE_OK);

    uint64_t bhash = kira_vkpipe_fnv1a64(sample, sizeof(sample));
    size_t off = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE;
    for (int r = 0; r < 2; ++r) {
        write_le64_test(crafted + off + 0u, 0xDEADBEEFULL); /* duplicate key */
        write_le32_test(crafted + off + 8u, KIRA_VKPIPE_STAGE_COMPUTE);
        write_le32_test(crafted + off + 12u, (uint32_t)sizeof(sample));
        write_le64_test(crafted + off + 16u, bhash);
        memcpy(crafted + off + KIRA_VKPIPE_RECORD_HDR_SIZE, sample, sizeof(sample));
        off += rec_sz;
    }

    uint64_t cs = kira_vkpipe_fnv1a64(
        crafted + KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE,
        2u * rec_sz);
    uint8_t *phdr = crafted + KIRA_VKPIPE_HEADER_SIZE;
    write_le32_test(phdr + 0u, KIRA_VKPIPE_BLOB_MAGIC);
    write_le32_test(phdr + 4u, KIRA_VKPIPE_BLOB_FORMAT_VER);
    write_le32_test(phdr + 8u, 2u);
    write_le32_test(phdr + 12u, 0u);
    write_le64_test(phdr + 16u, cs);

    /* Legacy V1 FNV-1a checksum must be rejected by HMAC-SHA256 verification */
    size_t loaded = 0u;
    assert(kira_vkpipe_deserialize(&cache, crafted, total_sz, true, &loaded) ==
           KIRA_VKPIPE_ERR_CHECKSUM);
    assert(loaded == 0u);

    /* Populate valid per-blob SHA-256 tags and HMAC-SHA256 -> duplicate keys still reject */
    uint8_t blob_digest[32];
    kira_vkpipe_blob_sha256(sample, sizeof(sample), blob_digest);
    off = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE;
    for (int r = 0; r < 2; ++r) {
        memcpy(crafted + off + 16u, blob_digest, sizeof(uint64_t));
        off += rec_sz;
    }
    uint8_t mac[32];
    off = KIRA_VKPIPE_HEADER_SIZE + KIRA_VKPIPE_PAYLOAD_HDR_SIZE;
    kira_vkpipe_compute_hmac256(crafted, KIRA_VKPIPE_HEADER_SIZE, crafted + off, 2u * rec_sz, mac);
    memcpy(phdr + 16u, mac, sizeof(uint64_t));

    assert(kira_vkpipe_deserialize(&cache, crafted, total_sz, true, &loaded) ==
           KIRA_VKPIPE_ERR_CORRUPT_DATA);
    assert(loaded == 0u);

    /* Craft serialized payload with conflicting stage mask -> must reject */
    write_le64_test(crafted + off + rec_sz + 0u, 0xCAFEBABEULL); /* distinct key */
    write_le32_test(crafted + off + 8u, KIRA_VKPIPE_STAGE_COMPUTE | KIRA_VKPIPE_STAGE_VERTEX);
    kira_vkpipe_compute_hmac256(crafted, KIRA_VKPIPE_HEADER_SIZE, crafted + off, 2u * rec_sz, mac);
    memcpy(phdr + 16u, mac, sizeof(uint64_t));
    assert(kira_vkpipe_deserialize(&cache, crafted, total_sz, true, &loaded) ==
           KIRA_VKPIPE_ERR_CORRUPT_DATA);

    /* Craft serialized payload with forged huge entry_count -> must reject as truncated */
    write_le32_test(phdr + 8u, UINT32_MAX);
    assert(kira_vkpipe_deserialize(&cache, crafted, total_sz, true, &loaded) ==
           KIRA_VKPIPE_ERR_TRUNCATED);

    /* Valid V2 256-bit HMAC-SHA256 slab store roundtrip */
    kira_vkpipe_slab_store_t v2_src, v2_dst;
    assert(kira_vkpipe_slab_init(&v2_src, 0x10DEu, 0x2684u, GPU_UUID_A, 8u, 4096u) == KIRA_VKPIPE_OK);
    assert(kira_vkpipe_slab_init(&v2_dst, 0x10DEu, 0x2684u, GPU_UUID_A, 8u, 4096u) == KIRA_VKPIPE_OK);
    uint8_t k256[32];
    kira_vkpipe_make_key256("v2_shader", 9u, KIRA_VKPIPE_STAGE_COMPUTE, 0x123456789ABCDEF0ULL, k256);
    assert(kira_vkpipe_slab_put(&v2_src, k256, KIRA_VKPIPE_STAGE_COMPUTE, sample, sizeof(sample)) ==
           KIRA_VKPIPE_OK);
    size_t v2_needed = kira_vkpipe_slab_serialized_size(&v2_src);
    uint8_t *v2_buf = (uint8_t *)malloc(v2_needed);
    assert(v2_buf != NULL);
    size_t v2_written = 0u;
    assert(kira_vkpipe_slab_serialize(&v2_src, v2_buf, v2_needed, &v2_written) == KIRA_VKPIPE_OK);
    assert(v2_written == v2_needed);
    size_t v2_loaded = 0u;
    assert(kira_vkpipe_slab_deserialize(&v2_dst, v2_buf, v2_written, true, &v2_loaded) ==
           KIRA_VKPIPE_OK);
    assert(v2_loaded == 1u);
    uint8_t v2_out[16];
    size_t v2_out_sz = 0u;
    uint32_t v2_stage = 0u;
    assert(kira_vkpipe_slab_get(&v2_dst, k256, v2_out, sizeof(v2_out), &v2_out_sz, &v2_stage) ==
           KIRA_VKPIPE_OK);
    assert(v2_out_sz == sizeof(sample) && v2_stage == KIRA_VKPIPE_STAGE_COMPUTE);
    assert(memcmp(v2_out, sample, sizeof(sample)) == 0);
    free(v2_buf);
    kira_vkpipe_slab_destroy(&v2_dst);
    kira_vkpipe_slab_destroy(&v2_src);

    free(crafted);
    kira_vkpipe_destroy(&cache);
}

int main(void) {
    test_khronos_header_codec_and_gpu_match();
    test_fnv1a64_and_lru_byte_budget();
    test_serialize_deserialize_and_tamper_detection();
    test_adversarial_pipeline_validation();

    printf("PASS: test_vulkan_pipeline (Khronos 32B header, GPU match, FNV-1a64 LRU store, serialize/deserialize, adversarial)\n");
    return 0;
}
