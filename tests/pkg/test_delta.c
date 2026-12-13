/*
 * KiraOS v1.9.0 Binary Delta Patch Encoder & Applier Test Suite
 */

#include "kira_delta.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static void write_u32_le_test(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

/* Recompute patch_crc32 on a handcrafted/mutated patch to test deep validators */
static void recompute_patch_crc(uint8_t *patch, size_t patch_len) {
    uint32_t crc = 0xFFFFFFFFU;
    /* Update over header[0..27] then payload[32..patch_len-1] */
    for (size_t i = 0U; i < 28U; ++i) {
        crc ^= (uint32_t)patch[i];
        for (unsigned int b = 0U; b < 8U; ++b) {
            uint32_t m = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & m);
        }
    }
    for (size_t i = KIRA_DELTA_HEADER_SIZE; i < patch_len; ++i) {
        crc ^= (uint32_t)patch[i];
        for (unsigned int b = 0U; b < 8U; ++b) {
            uint32_t m = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0xEDB88320U & m);
        }
    }
    write_u32_le_test(patch + 28U, ~crc);
}

/* Deterministic PRNG for realistic binary firmware fixtures */
static void fill_prng(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t s = seed;
    for (size_t i = 0U; i < len; ++i) {
        s ^= s << 13U;
        s ^= s >> 17U;
        s ^= s << 5U;
        buf[i] = (uint8_t)(s & 0xFFU);
    }
}

/* 1. Standard IEEE 802.3 CRC32 test vectors */
static void test_crc32_vectors(void) {
    const uint8_t vec[] = "123456789";
    check_cond("CRC32 of empty buffer is 0x00000000",
               kira_delta_crc32(NULL, 0U) == 0x00000000U);
    check_cond("CRC32 of '123456789' matches IEEE 802.3 0xCBF43926",
               kira_delta_crc32(vec, 9U) == 0xCBF43926U);
}

/* 2. Edge cases: empty->empty, empty->nonempty, nonempty->empty, identical */
static void test_edge_cases(void) {
    uint8_t patch[256];
    uint8_t out[256];
    kira_delta_header_t hdr;
    kira_delta_stats_t stats;

    /* Empty -> Empty */
    ptrdiff_t plen = kira_delta_diff(NULL, 0U, NULL, 0U, patch, sizeof(patch));
    check_cond("Diff empty->empty succeeds (33 bytes: header + END)",
               plen == (ptrdiff_t)(KIRA_DELTA_HEADER_SIZE + 1U));
    ptrdiff_t out_len = kira_delta_apply(NULL, 0U, patch, (size_t)plen, NULL, 0U);
    check_cond("Apply empty->empty reconstructs 0 bytes", out_len == 0);

    /* Empty -> Non-empty */
    const uint8_t fresh[] = "KiraOS-v1.9.0-fresh-image-payload";
    size_t fresh_len = sizeof(fresh) - 1U;
    plen = kira_delta_diff(NULL, 0U, fresh, fresh_len, patch, sizeof(patch));
    check_cond("Diff empty->nonempty succeeds", plen > (ptrdiff_t)KIRA_DELTA_HEADER_SIZE);
    out_len = kira_delta_apply(NULL, 0U, patch, (size_t)plen, out, sizeof(out));
    check_cond("Apply empty->nonempty exact reconstruction",
               out_len == (ptrdiff_t)fresh_len && memcmp(out, fresh, fresh_len) == 0);

    /* Non-empty -> Empty */
    plen = kira_delta_diff(fresh, fresh_len, NULL, 0U, patch, sizeof(patch));
    check_cond("Diff nonempty->empty succeeds (33 bytes)",
               plen == (ptrdiff_t)(KIRA_DELTA_HEADER_SIZE + 1U));
    out_len = kira_delta_apply(fresh, fresh_len, patch, (size_t)plen, NULL, 0U);
    check_cond("Apply nonempty->empty reconstructs 0 bytes", out_len == 0);

    /* Identical 4 KiB firmware image -> single COPY op */
    uint8_t img[4096];
    uint8_t recon[4096];
    fill_prng(img, sizeof(img), 0x12345678U);
    plen = kira_delta_diff(img, sizeof(img), img, sizeof(img), patch, sizeof(patch));
    check_cond("Diff identical 4 KiB image compresses to < 48 bytes",
               plen > (ptrdiff_t)KIRA_DELTA_HEADER_SIZE && plen < 48);
    check_cond("Inspect identical patch reports 1 COPY op, 0 LITERAL ops",
               kira_delta_inspect(patch, (size_t)plen, &hdr, &stats) == KIRA_DELTA_OK &&
               stats.copy_ops == 1U && stats.copy_bytes == sizeof(img) &&
               stats.literal_ops == 0U && stats.literal_bytes == 0U);
    out_len = kira_delta_apply(img, sizeof(img), patch, (size_t)plen, recon, sizeof(recon));
    check_cond("Apply identical 4 KiB image exact byte-for-byte match",
               out_len == (ptrdiff_t)sizeof(img) && memcmp(recon, img, sizeof(img)) == 0);
}

/* 3. Realistic OTA firmware updates: in-place edits, insertions, deletions, block moves */
static void test_ota_firmware_scenarios(void) {
    static uint8_t old_fw[16384];
    static uint8_t new_fw[18000];
    static uint8_t patch[20000];
    static uint8_t recon[18000];

    fill_prng(old_fw, sizeof(old_fw), 0xA5A51900U);

    /* Scenario A: In-place scattered edits (3 small patches inside 16 KiB image) */
    memcpy(new_fw, old_fw, sizeof(old_fw));
    for (size_t i = 0U; i < 16U; ++i) {
        new_fw[512U + i]   ^= 0xFFU;
        new_fw[4096U + i]  += 0x37U;
        new_fw[12000U + i]  = (uint8_t)(i * 11U);
    }

    ptrdiff_t plen = kira_delta_diff(old_fw, sizeof(old_fw), new_fw, sizeof(old_fw),
                                     patch, sizeof(patch));
    kira_delta_stats_t stats;
    check_cond("In-place edits delta patch is tiny (< 256 bytes for 16 KiB)",
               plen > 0 && plen < 256);
    check_cond("Inspect in-place patch confirms both COPY and LITERAL ops",
               kira_delta_inspect(patch, (size_t)plen, NULL, &stats) == KIRA_DELTA_OK &&
               stats.copy_ops >= 3U && stats.literal_ops >= 3U &&
               stats.copy_bytes + stats.literal_bytes == sizeof(old_fw));
    check_cond("Pre-flight verify succeeds for matching old_fw",
               kira_delta_verify(old_fw, sizeof(old_fw), patch, (size_t)plen) == KIRA_DELTA_OK);

    ptrdiff_t out_len = kira_delta_apply(old_fw, sizeof(old_fw), patch, (size_t)plen,
                                         recon, sizeof(recon));
    check_cond("In-place edits exact byte-for-byte reconstruction",
               out_len == (ptrdiff_t)sizeof(old_fw) &&
               memcmp(recon, new_fw, sizeof(old_fw)) == 0);

    /* Scenario B: Insertion in middle + deletion near end + swapped 2 KiB blocks */
    size_t pos = 0U;
    /* Swapped block 2 first (from old[8192..10239]) */
    memcpy(new_fw + pos, old_fw + 8192U, 2048U);
    pos += 2048U;
    /* Insert 128 new bytes */
    fill_prng(new_fw + pos, 128U, 0xCAFEBABEU);
    pos += 128U;
    /* Copy old[0..8191] */
    memcpy(new_fw + pos, old_fw, 8192U);
    pos += 8192U;
    /* Skip 512 bytes (deletion) and copy old[10752..16383] */
    memcpy(new_fw + pos, old_fw + 10752U, sizeof(old_fw) - 10752U);
    pos += sizeof(old_fw) - 10752U;

    plen = kira_delta_diff(old_fw, sizeof(old_fw), new_fw, pos, patch, sizeof(patch));
    check_cond("Block-move + insert + delete patch compresses strongly (< 300 bytes)",
               plen > 0 && plen < 300);
    out_len = kira_delta_apply(old_fw, sizeof(old_fw), patch, (size_t)plen, recon, sizeof(recon));
    check_cond("Block-move + insert + delete exact byte-for-byte reconstruction",
               out_len == (ptrdiff_t)pos && memcmp(recon, new_fw, pos) == 0);

    /* Scenario C: Completely unrelated target image (all literals) */
    uint8_t unrel[1024];
    fill_prng(unrel, sizeof(unrel), 0xDEADBEEFU);
    plen = kira_delta_diff(old_fw, 1024U, unrel, sizeof(unrel), patch, sizeof(patch));
    check_cond("Unrelated image diff succeeds", plen > (ptrdiff_t)sizeof(unrel));
    out_len = kira_delta_apply(old_fw, 1024U, patch, (size_t)plen, recon, sizeof(recon));
    check_cond("Unrelated image exact reconstruction",
               out_len == (ptrdiff_t)sizeof(unrel) && memcmp(recon, unrel, sizeof(unrel)) == 0);
}

/* 4. Corruption detection & rejection tests */
static void test_corruption_and_rejection(void) {
    uint8_t old_buf[512];
    uint8_t new_buf[512];
    uint8_t patch[1024];
    uint8_t bad[1024];
    uint8_t out[512];

    fill_prng(old_buf, sizeof(old_buf), 0x11112222U);
    memcpy(new_buf, old_buf, sizeof(old_buf));
    new_buf[100] ^= 0x5AU;
    new_buf[250] ^= 0xA5U;

    ptrdiff_t plen = kira_delta_diff(old_buf, sizeof(old_buf), new_buf, sizeof(new_buf),
                                     patch, sizeof(patch));
    check_cond("Baseline diff for corruption tests succeeded", plen > (ptrdiff_t)KIRA_DELTA_HEADER_SIZE);

    /* 4a. Bad magic */
    memcpy(bad, patch, (size_t)plen);
    bad[0] = 'X';
    check_cond("Reject corrupted magic bytes",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_MAGIC);

    /* 4b. Unsupported version & non-zero flags */
    memcpy(bad, patch, (size_t)plen);
    bad[4] = 99U;
    check_cond("Reject unsupported format version",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_VERSION);

    memcpy(bad, patch, (size_t)plen);
    bad[6] = 1U;
    check_cond("Reject non-zero reserved flags",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_VERSION);

    /* 4c. Truncated header and truncated payload */
    check_cond("Reject truncated header (< 32 bytes)",
               kira_delta_apply(old_buf, sizeof(old_buf), patch, 16U, out, sizeof(out)) ==
               KIRA_DELTA_ERR_TRUNCATED);
    check_cond("Reject truncated payload (missing last byte)",
               kira_delta_apply(old_buf, sizeof(old_buf), patch, (size_t)plen - 1U, out, sizeof(out)) ==
               KIRA_DELTA_ERR_TRUNCATED);

    /* 4d. Trailing garbage appended after valid patch */
    memcpy(bad, patch, (size_t)plen);
    bad[plen] = 0x00U;
    check_cond("Reject trailing garbage bytes",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen + 1U, out, sizeof(out)) ==
               KIRA_DELTA_ERR_CORRUPT);

    /* 4e. Single-bit flip in payload caught by patch CRC32 */
    memcpy(bad, patch, (size_t)plen);
    bad[KIRA_DELTA_HEADER_SIZE + 1U] ^= 0x01U;
    check_cond("Reject single-bit flip in opcode payload (PATCH_CRC)",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_PATCH_CRC);

    /* 4f. Single-bit flip in header target CRC32 caught by patch CRC32 */
    memcpy(bad, patch, (size_t)plen);
    bad[20] ^= 0x80U;
    check_cond("Reject single-bit flip in header new_crc32 (PATCH_CRC)",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_PATCH_CRC);

    /* 4g. Wrong source image (same length, 1-bit modified) */
    uint8_t wrong_old[512];
    memcpy(wrong_old, old_buf, sizeof(old_buf));
    wrong_old[0] ^= 0x01U;
    check_cond("Reject wrong source image (CRC32 mismatch)",
               kira_delta_apply(wrong_old, sizeof(wrong_old), patch, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_SRC_MISMATCH);
    check_cond("Reject wrong source image length",
               kira_delta_apply(old_buf, sizeof(old_buf) - 1U, patch, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_SRC_MISMATCH);

    /* 4h. Forged patch_crc32 with corrupted target CRC32 -> caught by DST_CRC */
    memcpy(bad, patch, (size_t)plen);
    bad[20] ^= 0x01U; /* corrupt new_crc32 */
    recompute_patch_crc(bad, (size_t)plen);
    check_cond("Reject forged patch with mismatched target CRC32 (DST_CRC)",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_DST_CRC);

    /* 4i. Forged patch_crc32 with unknown opcode 0x7F -> caught by CORRUPT */
    memcpy(bad, patch, (size_t)plen);
    bad[KIRA_DELTA_HEADER_SIZE] = 0x7FU;
    recompute_patch_crc(bad, (size_t)plen);
    check_cond("Reject forged patch with unknown opcode (CORRUPT)",
               kira_delta_apply(old_buf, sizeof(old_buf), bad, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_CORRUPT);

    /* 4j. Forged patch_crc32 with out-of-bounds COPY offset -> caught by CORRUPT */
    uint8_t oob_patch[64];
    memcpy(oob_patch, patch, KIRA_DELTA_HEADER_SIZE);
    size_t op_pos = KIRA_DELTA_HEADER_SIZE;
    oob_patch[op_pos++] = KIRA_DELTA_OP_COPY;
    oob_patch[op_pos++] = 0x80U; /* offset = 512 (ULEB128: 0x80, 0x04) */
    oob_patch[op_pos++] = 0x04U;
    oob_patch[op_pos++] = 0x04U; /* len = 4 -> 512 + 4 > 512! */
    oob_patch[op_pos++] = KIRA_DELTA_OP_END;
    write_u32_le_test(oob_patch + 24U, (uint32_t)(op_pos - KIRA_DELTA_HEADER_SIZE));
    recompute_patch_crc(oob_patch, op_pos);
    check_cond("Reject forged patch with out-of-bounds COPY range (CORRUPT)",
               kira_delta_apply(old_buf, sizeof(old_buf), oob_patch, op_pos, out, sizeof(out)) ==
               KIRA_DELTA_ERR_CORRUPT);
}

/* 5. API argument validation, buffer sizing, and strerror */
static void test_api_validation(void) {
    uint8_t a[64];
    uint8_t b[64];
    uint8_t patch[128];
    uint8_t out[64];
    fill_prng(a, sizeof(a), 1U);
    fill_prng(b, sizeof(b), 2U);

    check_cond("Diff rejects NULL patch buffer",
               kira_delta_diff(a, sizeof(a), b, sizeof(b), NULL, sizeof(patch)) == KIRA_DELTA_ERR_ARGS);
    check_cond("Diff rejects NULL old_buf with non-zero old_len",
               kira_delta_diff(NULL, 10U, b, sizeof(b), patch, sizeof(patch)) == KIRA_DELTA_ERR_ARGS);
    check_cond("Diff rejects too-small patch_cap",
               kira_delta_diff(a, sizeof(a), b, sizeof(b), patch, 16U) == KIRA_DELTA_ERR_BUFSIZE);

    ptrdiff_t plen = kira_delta_diff(a, sizeof(a), b, sizeof(b), patch, sizeof(patch));
    check_cond("Apply rejects too-small out_cap",
               plen > 0 &&
               kira_delta_apply(a, sizeof(a), patch, (size_t)plen, out, sizeof(b) - 1U) ==
               KIRA_DELTA_ERR_BUFSIZE);
    check_cond("Apply rejects NULL patch_buf",
               kira_delta_apply(a, sizeof(a), NULL, (size_t)plen, out, sizeof(out)) ==
               KIRA_DELTA_ERR_ARGS);
    check_cond("strerror returns non-empty strings for all error codes",
               strcmp(kira_delta_strerror(KIRA_DELTA_OK), "OK") == 0 &&
               strlen(kira_delta_strerror(KIRA_DELTA_ERR_DST_CRC)) > 0U &&
               strlen(kira_delta_strerror(-999)) > 0U);
}

int main(void) {
    printf("=== KiraOS v1.9.0 Binary Delta Patch Encoder & Applier Test Suite ===\n");
    test_crc32_vectors();
    test_edge_cases();
    test_ota_firmware_scenarios();
    test_corruption_and_rejection();
    test_api_validation();

    printf("\nSummary: %d/%d tests passed (%d failed)\n",
           g_tests_run - g_tests_failed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
