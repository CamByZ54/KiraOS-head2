/*
 * KiraOS v0.1.0-alpha — N53 Kira-RelocCAS Unit Test Suite (RFC-W28-T1)
 * Pure C11 tests covering bijective x86-64 E8/E9 BCJ, 64 KiB frame delta
 * encode/apply, 4 KiB-leaf SHA-256 Merkle verification, anti-rollback epoch
 * floor enforcement, tamper/corruption/bomb rejection, and selftest.
 */

#include "kira_reloccas.h"
#include "kira_crypto.h"
#include "kira_lz4.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static void wr32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void fill_prng(uint8_t *buf, size_t len, uint32_t seed)
{
    uint32_t s = seed;
    for (size_t i = 0U; i < len; ++i) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        buf[i] = (uint8_t)(s & 0xFFU);
    }
}

/* Emit a realistic synthetic x86-64 code image with E8 CALL / E9 JMP sites */
static void build_synthetic_x86_frame(uint8_t *buf, size_t len, uint32_t seed,
                                      size_t func_off, size_t func_len,
                                      uint32_t helper_addr)
{
    fill_prng(buf, len, seed);

    /* Sprinkle CALL (0xE8) and JMP (0xE9) instructions outside the function */
    for (size_t pos = 0U; pos + 16U <= len; pos += 64U) {
        if (pos + 5U > func_off && pos < func_off + func_len) {
            continue;
        }
        buf[pos] = ((pos / 64U) & 1U) ? 0xE9U : 0xE8U;
        uint32_t rel = helper_addr - (uint32_t)(pos + 5U);
        wr32_le(buf + pos + 1U, rel);
    }

    /* Populate the target function with deterministic x86-64 prologue/body/calls */
    for (size_t i = 0U; i < func_len; ++i) {
        buf[func_off + i] = (uint8_t)((i * 73U + 0x41U) & 0xFFU);
    }
    for (size_t i = 8U; i + 5U <= func_len; i += 48U) {
        size_t pos = func_off + i;
        buf[pos] = ((i / 48U) & 1U) ? 0xE9U : 0xE8U;
        uint32_t target_addr = helper_addr + (uint32_t)((i / 48U) & 3U) * 32U;
        uint32_t rel = target_addr - (uint32_t)(pos + 5U);
        wr32_le(buf + pos + 1U, rel);
    }
}

/* -------------------------------------------------------------------------
 * Test 1: Bijective E8/E9 BCJ roundtrip on synthetic x86-64 + random bytes
 * ------------------------------------------------------------------------- */
static void test_bcj_x86_bijective(void)
{
    uint8_t orig[4096];
    uint8_t work[4096];

    fill_prng(orig, sizeof(orig), 0xC0FFEE42U);

    /* Place explicit E8/E9 opcodes including edge offsets and nested E8/E9 bytes */
    orig[0] = 0xE8U;
    wr32_le(orig + 1U, 0x00001234U);
    orig[5] = 0xE9U;
    orig[6] = 0xE8U;
    orig[7] = 0xE9U;
    orig[8] = 0x00U;
    orig[9] = 0xFFU;
    for (size_t pos = 32U; pos + 5U <= sizeof(orig); pos += 53U) {
        orig[pos] = ((pos & 1U) != 0U) ? 0xE8U : 0xE9U;
        uint32_t target = 0x00402000U + (uint32_t)(pos & 0xFFU);
        wr32_le(orig + pos + 1U, target - (uint32_t)(0x00401000U + pos + 5U));
    }
    /* Exact tail boundary: last valid 5-byte slot and trailing <5-byte opcode */
    orig[sizeof(orig) - 5U] = 0xE8U;
    wr32_le(orig + sizeof(orig) - 4U, 0xFFFFFF80U);

    static const uint32_t base_vaddrs[] = {
        0x00000000U,
        0x00401000U,
        0xFFFFF800U /* exercises 32-bit unsigned wrap-around */
    };

    for (size_t b = 0U; b < sizeof(base_vaddrs) / sizeof(base_vaddrs[0]); ++b) {
        memcpy(work, orig, sizeof(orig));
        kira_rcas_bcj_x86_encode(work, sizeof(work), base_vaddrs[b]);
        CHECK(memcmp(work, orig, sizeof(orig)) != 0,
              "BCJ encode mutates E8/E9 displacements");
        kira_rcas_bcj_x86_decode(work, sizeof(work), base_vaddrs[b]);
        CHECK(memcmp(work, orig, sizeof(orig)) == 0,
              "BCJ encode+decode restores exact byte-for-byte identity");
    }

    /* Trailing E8/E9 with fewer than 4 displacement bytes must remain untouched */
    uint8_t tiny[4] = { 0xE8U, 0x11U, 0x22U, 0x33U };
    uint8_t tiny_ref[4] = { 0xE8U, 0x11U, 0x22U, 0x33U };
    kira_rcas_bcj_x86_encode(tiny, sizeof(tiny), 0x1000U);
    CHECK(memcmp(tiny, tiny_ref, sizeof(tiny)) == 0,
          "BCJ encode ignores buffer shorter than 5 bytes");
    kira_rcas_bcj_x86_decode(tiny, sizeof(tiny), 0x1000U);
    CHECK(memcmp(tiny, tiny_ref, sizeof(tiny)) == 0,
          "BCJ decode ignores buffer shorter than 5 bytes");

    /* NULL / zero-length calls must be safe no-ops */
    kira_rcas_bcj_x86_encode(NULL, 16U, 0U);
    kira_rcas_bcj_x86_decode(NULL, 16U, 0U);
    kira_rcas_bcj_x86_encode(tiny, 0U, 0U);
    kira_rcas_bcj_x86_decode(tiny, 0U, 0U);
    CHECK(1, "BCJ NULL and zero-length calls do not crash");
}

/* -------------------------------------------------------------------------
 * Test 2: Full 64 KiB frame delta encode + apply with BCJ & 16-byte shift
 * ------------------------------------------------------------------------- */
static void test_full_64k_frame_shifted_function(void)
{
    static uint8_t base[KIRA_RCAS_FRAME_SZ];
    static uint8_t target[KIRA_RCAS_FRAME_SZ];
    static uint8_t recovered[KIRA_RCAS_FRAME_SZ];
    static uint8_t delta[KIRA_RCAS_FRAME_SZ + 4096U];

    const size_t func_off   = 8192U;
    const size_t func_len   = 4096U;
    const size_t shift      = 16U;
    const uint32_t helper   = 0x00001000U;

    build_synthetic_x86_frame(base, sizeof(base), 0x1A2B3C4DU,
                              func_off, func_len, helper);
    memcpy(target, base, sizeof(base));

    /* Insert 16-byte NOP sled before the function and shift function by +16 bytes */
    memset(target + func_off, 0x90, shift);
    memmove(target + func_off + shift, base + func_off, func_len);

    /* Re-anchor E8/E9 relative displacements inside the shifted function */
    for (size_t i = 8U; i + 5U <= func_len; i += 48U) {
        size_t pos = func_off + shift + i;
        target[pos] = ((i / 48U) & 1U) ? 0xE9U : 0xE8U;
        uint32_t target_addr = helper + (uint32_t)((i / 48U) & 3U) * 32U;
        uint32_t rel = target_addr - (uint32_t)(pos + 5U);
        wr32_le(target + pos + 1U, rel);
    }

    kira_rcas_frame_hdr_t hdr;
    int rc = kira_rcas_encode_frame(base, sizeof(base),
                                    target, sizeof(target),
                                    100ULL, true,
                                    &hdr, delta, sizeof(delta));
    CHECK(rc == 0, "64 KiB frame encode with enable_bcj=true succeeds");
    CHECK(hdr.magic == KIRA_RCAS_MAGIC, "encoded header has KIRA_RCAS_MAGIC");
    CHECK((hdr.flags & KIRA_RCAS_FLAG_BCJ_X86) != 0U,
          "encoded header sets KIRA_RCAS_FLAG_BCJ_X86");
    CHECK(hdr.target_size == KIRA_RCAS_FRAME_SZ,
          "encoded header records full 64 KiB target_size");
    CHECK(hdr.target_epoch == 100ULL,
          "encoded header records target_epoch");
    CHECK(hdr.delta_lz4_len > 0U && hdr.delta_lz4_len < (KIRA_RCAS_FRAME_SZ / 4U),
          "64 KiB shifted-function delta is dramatically smaller than 64 KiB (<16 KiB)");

    memset(recovered, 0xAA, sizeof(recovered));
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               100ULL,
                               recovered, sizeof(recovered));
    CHECK(rc == 0, "64 KiB frame apply succeeds");
    CHECK(memcmp(recovered, target, sizeof(target)) == 0,
          "64 KiB reconstructed output is byte-identical to target");

    /* Also verify enable_bcj = false roundtrip on the same 64 KiB frame */
    kira_rcas_frame_hdr_t hdr_nobcj;
    rc = kira_rcas_encode_frame(base, sizeof(base),
                                target, sizeof(target),
                                101ULL, false,
                                &hdr_nobcj, delta, sizeof(delta));
    CHECK(rc == 0 && (hdr_nobcj.flags & KIRA_RCAS_FLAG_BCJ_X86) == 0U,
          "64 KiB frame encode with enable_bcj=false succeeds");
    memset(recovered, 0x55, sizeof(recovered));
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr_nobcj, delta, hdr_nobcj.delta_lz4_len,
                               100ULL,
                               recovered, sizeof(recovered));
    CHECK(rc == 0 && memcmp(recovered, target, sizeof(target)) == 0,
          "64 KiB frame apply with enable_bcj=false is byte-identical");
}

/* -------------------------------------------------------------------------
 * Test 3, 4, 5, 6: Tampered base, tampered target_merkle, rollback/downgrade,
 *                  and corrupt/oversized delta or bad magic rejection
 * ------------------------------------------------------------------------- */
static void test_security_and_error_rejections(void)
{
    static uint8_t base[KIRA_RCAS_FRAME_SZ];
    static uint8_t target[KIRA_RCAS_FRAME_SZ];
    static uint8_t recovered[KIRA_RCAS_FRAME_SZ];
    static uint8_t delta[KIRA_RCAS_FRAME_SZ + 4096U];

    build_synthetic_x86_frame(base, sizeof(base), 0x55AA1122U,
                              4096U, 4096U, 0x00000800U);
    memcpy(target, base, sizeof(base));
    /* Modify a 4 KiB region so delta stays well within 64x expansion cap */
    for (size_t i = 0U; i < 4096U; ++i) {
        target[16384U + i] ^= (uint8_t)((i * 29U + 7U) & 0xFFU);
    }

    kira_rcas_frame_hdr_t hdr;
    int rc = kira_rcas_encode_frame(base, sizeof(base),
                                    target, sizeof(target),
                                    250ULL, true,
                                    &hdr, delta, sizeof(delta));
    CHECK(rc == 0, "baseline frame encode for security tests succeeds");

    /* Baseline apply must succeed */
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc == 0 && memcmp(recovered, target, sizeof(target)) == 0,
          "baseline frame apply succeeds at exact epoch floor");

    /* --- Test 3: Tampered base -> rejected (base_sha256 mismatch) --- */
    base[0] ^= 0x01U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "tampered base byte 0 rejected (base_sha256 mismatch)");
    base[0] ^= 0x01U;

    base[sizeof(base) - 1U] ^= 0x80U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "tampered base last byte rejected (base_sha256 mismatch)");
    base[sizeof(base) - 1U] ^= 0x80U;

    rc = kira_rcas_apply_frame(base, sizeof(base) - 1U,
                               &hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "truncated base_len rejected (base_sha256 mismatch)");

    /* --- Test 4: Tampered target_merkle -> rejected --- */
    kira_rcas_frame_hdr_t bad_merkle = hdr;
    bad_merkle.target_merkle[0] ^= 0x01U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_merkle, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "tampered target_merkle[0] rejected");

    bad_merkle = hdr;
    bad_merkle.target_merkle[31] ^= 0x80U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_merkle, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "tampered target_merkle[31] rejected");

    /* Direct Merkle 4 KiB tree properties */
    uint8_t root_empty[32], sha_empty[32], root_a[32], root_b[32];
    kira_rcas_merkle_4k(NULL, 0U, root_empty);
    kira_sha256((const uint8_t *)"", 0U, sha_empty);
    CHECK(memcmp(root_empty, sha_empty, 32U) == 0,
          "merkle_4k(empty) equals SHA-256(\"\")");

    kira_rcas_merkle_4k(target, sizeof(target), root_a);
    CHECK(memcmp(root_a, hdr.target_merkle, 32U) == 0,
          "merkle_4k matches header target_merkle");
    target[4096U * 7U + 13U] ^= 0x04U;
    kira_rcas_merkle_4k(target, sizeof(target), root_b);
    target[4096U * 7U + 13U] ^= 0x04U;
    CHECK(memcmp(root_a, root_b, 32U) != 0,
          "merkle_4k detects single-bit flip in interior 4 KiB leaf");

    /* --- Test 5: Rollback / downgrade (target_epoch < min_epoch_floor) --- */
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               251ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "rollback rejected when target_epoch < min_epoch_floor (250 < 251)");

    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               UINT64_MAX,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "rollback rejected when min_epoch_floor == UINT64_MAX");

    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               0ULL,
                               recovered, sizeof(recovered));
    CHECK(rc == 0, "apply succeeds when target_epoch > min_epoch_floor");

    /* --- Test 6: Corrupt / oversized delta or bad magic -> rejected cleanly --- */
    kira_rcas_frame_hdr_t bad_hdr = hdr;
    bad_hdr.magic = 0xDEADBEEFU;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "bad magic (0xDEADBEEF) rejected");

    bad_hdr = hdr;
    bad_hdr.magic = 0U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "zero magic rejected");

    bad_hdr = hdr;
    bad_hdr.version = 99U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "unsupported header version rejected");

    bad_hdr = hdr;
    bad_hdr.flags = 0x8000U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "unknown header flag bit rejected");

    bad_hdr = hdr;
    bad_hdr.target_size = KIRA_RCAS_FRAME_SZ + 1U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "oversized target_size (> 64 KiB) rejected");

    bad_hdr = hdr;
    bad_hdr.target_size = 0U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &bad_hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "zero target_size rejected");

    /* Insufficient output buffer capacity */
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, hdr.target_size - 1U);
    CHECK(rc != 0, "insufficient out_cap rejected");

    /* Truncated and oversized delta_len mismatch */
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len - 1U,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "truncated delta_len rejected");

    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, hdr.delta_lz4_len + 1U,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "oversized delta_len rejected");

    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, delta, 0U,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "zero delta_len rejected");

    /* Corrupt LZ4 stream bytes */
    static uint8_t corrupt_delta[KIRA_RCAS_FRAME_SZ + 4096U];
    memcpy(corrupt_delta, delta, hdr.delta_lz4_len);
    corrupt_delta[0] ^= 0xFFU;
    corrupt_delta[hdr.delta_lz4_len / 2U] ^= 0xA5U;
    rc = kira_rcas_apply_frame(base, sizeof(base),
                               &hdr, corrupt_delta, hdr.delta_lz4_len,
                               250ULL,
                               recovered, sizeof(recovered));
    CHECK(rc != 0, "corrupted LZ4 delta payload rejected");

    /* Delta-bomb (>64x expansion) rejection */
    static uint8_t zero_frame[KIRA_RCAS_FRAME_SZ];
    static uint8_t bomb_out[KIRA_RCAS_FRAME_SZ];
    memset(zero_frame, 0, sizeof(zero_frame));
    kira_rcas_frame_hdr_t bomb_hdr;
    rc = kira_rcas_encode_frame(zero_frame, sizeof(zero_frame),
                                zero_frame, sizeof(zero_frame),
                                1ULL, false,
                                &bomb_hdr, delta, sizeof(delta));
    CHECK(rc == 0, "all-zero 64 KiB frame encodes for delta-bomb test");
    rc = kira_rcas_apply_frame(zero_frame, sizeof(zero_frame),
                               &bomb_hdr, delta, bomb_hdr.delta_lz4_len,
                               1ULL,
                               bomb_out, sizeof(bomb_out));
    CHECK(rc == KIRA_LZ4_ERR_BOMB,
          "delta-bomb (>64x expansion) rejected with KIRA_LZ4_ERR_BOMB");

    /* Invalid argument / NULL guards */
    CHECK(kira_rcas_encode_frame(NULL, 16U, target, 16U, 1ULL, true,
                                 &hdr, delta, sizeof(delta)) != 0,
          "encode rejects NULL base with non-zero base_len");
    CHECK(kira_rcas_encode_frame(base, sizeof(base), NULL, 16U, 1ULL, true,
                                 &hdr, delta, sizeof(delta)) != 0,
          "encode rejects NULL target");
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, 0U, 1ULL, true,
                                 &hdr, delta, sizeof(delta)) != 0,
          "encode rejects zero target_len");
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, KIRA_RCAS_FRAME_SZ + 1U,
                                 1ULL, true, &hdr, delta, sizeof(delta)) != 0,
          "encode rejects oversized target_len (> 64 KiB)");
    CHECK(kira_rcas_apply_frame(base, sizeof(base), NULL, delta, 16U, 0ULL,
                                recovered, sizeof(recovered)) != 0,
          "apply rejects NULL hdr");
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &hdr, NULL, hdr.delta_lz4_len,
                                0ULL, recovered, sizeof(recovered)) != 0,
          "apply rejects NULL delta");
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &hdr, delta, hdr.delta_lz4_len,
                                0ULL, NULL, sizeof(recovered)) != 0,
          "apply rejects NULL out_target");
}

/* -------------------------------------------------------------------------
 * Test 7: Built-in module selftest
 * ------------------------------------------------------------------------- */
static void test_selftest(void)
{
    CHECK(kira_rcas_selftest() == 0, "kira_rcas_selftest() == 0");
}

int main(void)
{
    test_bcj_x86_bijective();
    test_full_64k_frame_shifted_function();
    test_security_and_error_rejections();
    test_selftest();

    printf("test_reloccas: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
