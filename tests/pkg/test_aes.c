/*
 * KiraOS v1.4.0 FIPS 197 AES-128 & NIST SP 800-38A CTR Self-Contained Test Suite
 */

#include "kira_aes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_bytes(const char *label,
                        const uint8_t *actual,
                        const uint8_t *expected,
                        size_t len) {
    g_tests_run++;
    if (memcmp(actual, expected, len) != 0) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n  expected: ", label);
        for (size_t i = 0; i < len; i++) {
            fprintf(stderr, "%02x", expected[i]);
        }
        fprintf(stderr, "\n  actual:   ");
        for (size_t i = 0; i < len; i++) {
            fprintf(stderr, "%02x", actual[i]);
        }
        fprintf(stderr, "\n");
    } else {
        printf("[PASS] %s\n", label);
    }
}

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* Official NIST FIPS 197 Appendix B: Cipher Example (AES-128) */
static void test_fips197_appendix_b(void) {
    const uint8_t key[16] = {
        0x2bU, 0x7eU, 0x15U, 0x16U, 0x28U, 0xaeU, 0xd2U, 0xa6U,
        0xabU, 0xf7U, 0x15U, 0x88U, 0x09U, 0xcfU, 0x4fU, 0x3cU
    };
    const uint8_t pt[16] = {
        0x32U, 0x43U, 0xf6U, 0xa8U, 0x88U, 0x5aU, 0x30U, 0x8dU,
        0x31U, 0x31U, 0x98U, 0xa2U, 0xe0U, 0x37U, 0x07U, 0x34U
    };
    const uint8_t expected_ct[16] = {
        0x39U, 0x25U, 0x84U, 0x1dU, 0x02U, 0xdcU, 0x09U, 0xfbU,
        0xdcU, 0x11U, 0x85U, 0x97U, 0x19U, 0x6aU, 0x0bU, 0x32U
    };

    kira_aes128_ctx_t ctx;
    uint8_t ct[16];
    uint8_t dec[16];

    check_cond("FIPS 197 Appendix B init", kira_aes128_init(&ctx, key) == KIRA_AES_OK);
    check_cond("FIPS 197 Appendix B encrypt rc", kira_aes128_encrypt_block(&ctx, pt, ct) == KIRA_AES_OK);
    check_bytes("FIPS 197 Appendix B encrypt CT", ct, expected_ct, 16U);

    check_cond("FIPS 197 Appendix B decrypt rc", kira_aes128_decrypt_block(&ctx, ct, dec) == KIRA_AES_OK);
    check_bytes("FIPS 197 Appendix B decrypt PT", dec, pt, 16U);

    /* In-place encryption and decryption */
    memcpy(ct, pt, 16U);
    check_cond("FIPS 197 Appendix B in-place encrypt rc", kira_aes128_encrypt_block(&ctx, ct, ct) == KIRA_AES_OK);
    check_bytes("FIPS 197 Appendix B in-place encrypt CT", ct, expected_ct, 16U);
    check_cond("FIPS 197 Appendix B in-place decrypt rc", kira_aes128_decrypt_block(&ctx, ct, ct) == KIRA_AES_OK);
    check_bytes("FIPS 197 Appendix B in-place decrypt PT", ct, pt, 16U);

    kira_aes128_clear(&ctx);
}

/* Official NIST FIPS 197 Appendix C.1: AES-128 Example Vector */
static void test_fips197_appendix_c1(void) {
    const uint8_t key[16] = {
        0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U,
        0x08U, 0x09U, 0x0aU, 0x0bU, 0x0cU, 0x0dU, 0x0eU, 0x0fU
    };
    const uint8_t pt[16] = {
        0x00U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U, 0x77U,
        0x88U, 0x99U, 0xaaU, 0xbbU, 0xccU, 0xddU, 0xeeU, 0xffU
    };
    const uint8_t expected_ct[16] = {
        0x69U, 0xc4U, 0xe0U, 0xd8U, 0x6aU, 0x7bU, 0x04U, 0x30U,
        0xd8U, 0xcdU, 0xb7U, 0x80U, 0x70U, 0xb4U, 0xc5U, 0x5aU
    };

    kira_aes128_ctx_t ctx;
    uint8_t ct[16];
    uint8_t dec[16];

    check_cond("FIPS 197 Appendix C.1 init", kira_aes128_init(&ctx, key) == KIRA_AES_OK);
    check_cond("FIPS 197 Appendix C.1 encrypt rc", kira_aes128_encrypt_block(&ctx, pt, ct) == KIRA_AES_OK);
    check_bytes("FIPS 197 Appendix C.1 encrypt CT", ct, expected_ct, 16U);

    check_cond("FIPS 197 Appendix C.1 decrypt rc", kira_aes128_decrypt_block(&ctx, ct, dec) == KIRA_AES_OK);
    check_bytes("FIPS 197 Appendix C.1 decrypt PT", dec, pt, 16U);

    kira_aes128_clear(&ctx);
}

/* Official NIST SP 800-38A F.5.1 / F.5.2: CTR-AES128 64-byte Vector */
static void test_nist_sp800_38a_ctr(void) {
    const uint8_t key[16] = {
        0x2bU, 0x7eU, 0x15U, 0x16U, 0x28U, 0xaeU, 0xd2U, 0xa6U,
        0xabU, 0xf7U, 0x15U, 0x88U, 0x09U, 0xcfU, 0x4fU, 0x3cU
    };
    const uint8_t iv[16] = {
        0xf0U, 0xf1U, 0xf2U, 0xf3U, 0xf4U, 0xf5U, 0xf6U, 0xf7U,
        0xf8U, 0xf9U, 0xfaU, 0xfbU, 0xfcU, 0xfdU, 0xfeU, 0xffU
    };
    const uint8_t pt[64] = {
        0x6bU, 0xc1U, 0xbeU, 0xe2U, 0x2eU, 0x40U, 0x9fU, 0x96U,
        0xe9U, 0x3dU, 0x7eU, 0x11U, 0x73U, 0x93U, 0x17U, 0x2aU,
        0xaeU, 0x2dU, 0x8aU, 0x57U, 0x1eU, 0x03U, 0xacU, 0x9cU,
        0x9eU, 0xb7U, 0x6fU, 0xacU, 0x45U, 0xafU, 0x8eU, 0x51U,
        0x30U, 0xc8U, 0x1cU, 0x46U, 0xa3U, 0x5cU, 0xe4U, 0x11U,
        0xe5U, 0xfbU, 0xc1U, 0x19U, 0x1aU, 0x0aU, 0x52U, 0xefU,
        0xf6U, 0x9fU, 0x24U, 0x45U, 0xdfU, 0x4fU, 0x9bU, 0x17U,
        0xadU, 0x2bU, 0x41U, 0x7bU, 0xe6U, 0x6cU, 0x37U, 0x10U
    };
    const uint8_t expected_ct[64] = {
        0x87U, 0x4dU, 0x61U, 0x91U, 0xb6U, 0x20U, 0xe3U, 0x26U,
        0x1bU, 0xefU, 0x68U, 0x64U, 0x99U, 0x0dU, 0xb6U, 0xceU,
        0x98U, 0x06U, 0xf6U, 0x6bU, 0x79U, 0x70U, 0xfdU, 0xffU,
        0x86U, 0x17U, 0x18U, 0x7bU, 0xb9U, 0xffU, 0xfdU, 0xffU,
        0x5aU, 0xe4U, 0xdfU, 0x3eU, 0xdbU, 0xd5U, 0xd3U, 0x5eU,
        0x5bU, 0x4fU, 0x09U, 0x02U, 0x0dU, 0xb0U, 0x3eU, 0xabU,
        0x1eU, 0x03U, 0x1dU, 0xdaU, 0x2fU, 0xbeU, 0x03U, 0xd1U,
        0x79U, 0x21U, 0x70U, 0xa0U, 0xf3U, 0x00U, 0x9cU, 0xeeU
    };

    kira_aes128_ctx_t ctx;
    uint8_t ct[64];
    uint8_t dec[64];

    check_cond("NIST SP 800-38A CTR init", kira_aes128_init(&ctx, key) == KIRA_AES_OK);
    check_cond("NIST SP 800-38A CTR encrypt rc", kira_aes128_ctr_xcrypt(&ctx, iv, pt, ct, sizeof(pt)) == KIRA_AES_OK);
    check_bytes("NIST SP 800-38A CTR encrypt CT", ct, expected_ct, sizeof(expected_ct));

    check_cond("NIST SP 800-38A CTR decrypt rc", kira_aes128_ctr_xcrypt(&ctx, iv, ct, dec, sizeof(ct)) == KIRA_AES_OK);
    check_bytes("NIST SP 800-38A CTR decrypt PT", dec, pt, sizeof(pt));

    /* Streaming chunked CTR with uneven chunk sizes must match one-shot CTR */
    kira_aes128_ctr_ctx_t sctx;
    uint8_t stream_ct[64];
    const size_t chunks[] = { 1U, 5U, 10U, 17U, 3U, 28U };
    size_t off = 0U;

    check_cond("NIST SP 800-38A streaming CTR init", kira_aes128_ctr_init(&sctx, key, iv) == KIRA_AES_OK);
    for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        check_cond("NIST SP 800-38A streaming CTR update",
                   kira_aes128_ctr_update(&sctx, pt + off, stream_ct + off, chunks[i]) == KIRA_AES_OK);
        off += chunks[i];
    }
    check_bytes("NIST SP 800-38A streaming CTR CT", stream_ct, expected_ct, sizeof(expected_ct));

    kira_aes128_ctr_clear(&sctx);
    kira_aes128_clear(&ctx);
}

/* Arbitrary-length CTR round-trip, in-place operation, and 128-bit counter wraparound */
static void test_ctr_arbitrary_lengths_and_wrap(void) {
    const uint8_t key[16] = {
        0x10U, 0x32U, 0x54U, 0x76U, 0x98U, 0xbaU, 0xdcU, 0xfeU,
        0x01U, 0x23U, 0x45U, 0x67U, 0x89U, 0xabU, 0xcdU, 0xefU
    };
    const uint8_t wrap_iv[16] = {
        0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU,
        0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU
    };
    const uint8_t zero_iv[16] = { 0U };

    kira_aes128_ctx_t ctx;
    check_cond("Arbitrary CTR init", kira_aes128_init(&ctx, key) == KIRA_AES_OK);

    /* Zero-length call with NULL buffers */
    check_cond("CTR len=0 NULL buffers", kira_aes128_ctr_xcrypt(&ctx, wrap_iv, NULL, NULL, 0U) == KIRA_AES_OK);

    const size_t lengths[] = { 1U, 7U, 15U, 16U, 17U, 31U, 33U, 63U, 100U, 257U };
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        size_t len = lengths[i];
        uint8_t pt[257];
        uint8_t buf[257];
        for (size_t j = 0; j < len; j++) {
            pt[j] = (uint8_t)((j * 37U + i * 13U) & 0xffU);
        }
        memcpy(buf, pt, len);

        /* In-place encrypt then in-place decrypt */
        check_cond("CTR arbitrary in-place encrypt", kira_aes128_ctr_xcrypt(&ctx, wrap_iv, buf, buf, len) == KIRA_AES_OK);
        check_cond("CTR arbitrary in-place decrypt", kira_aes128_ctr_xcrypt(&ctx, wrap_iv, buf, buf, len) == KIRA_AES_OK);
        check_bytes("CTR arbitrary roundtrip match", buf, pt, len);
    }

    /* Verify 128-bit counter wraparound from 0xff..ff to 0x00..00 on block 1 */
    uint8_t zeros[32] = { 0U };
    uint8_t ks_wrap[32];
    uint8_t ks_block0[16];
    uint8_t ks_block1[16];
    check_cond("CTR wraparound xcrypt", kira_aes128_ctr_xcrypt(&ctx, wrap_iv, zeros, ks_wrap, 32U) == KIRA_AES_OK);
    check_cond("CTR wraparound block 0 direct", kira_aes128_encrypt_block(&ctx, wrap_iv, ks_block0) == KIRA_AES_OK);
    check_cond("CTR wraparound block 1 direct", kira_aes128_encrypt_block(&ctx, zero_iv, ks_block1) == KIRA_AES_OK);
    check_bytes("CTR wraparound block 0 match", ks_wrap, ks_block0, 16U);
    check_bytes("CTR wraparound block 1 match (wrapped to 0)", ks_wrap + 16U, ks_block1, 16U);

    kira_aes128_clear(&ctx);
}

/* Error handling and secure key wiping */
static void test_error_handling_and_clear(void) {
    kira_aes128_ctx_t ctx;
    kira_aes128_ctr_ctx_t sctx;
    uint8_t buf[16] = { 0U };
    uint8_t key[16];
    memset(key, 0x5aU, sizeof(key));

    check_cond("init NULL ctx", kira_aes128_init(NULL, key) == KIRA_AES_ERR_ARGS);
    check_cond("init NULL key", kira_aes128_init(&ctx, NULL) == KIRA_AES_ERR_ARGS);
    check_cond("encrypt NULL ctx", kira_aes128_encrypt_block(NULL, buf, buf) == KIRA_AES_ERR_ARGS);
    check_cond("encrypt NULL in", kira_aes128_encrypt_block(&ctx, NULL, buf) == KIRA_AES_ERR_ARGS);
    check_cond("encrypt NULL out", kira_aes128_encrypt_block(&ctx, buf, NULL) == KIRA_AES_ERR_ARGS);
    check_cond("decrypt NULL ctx", kira_aes128_decrypt_block(NULL, buf, buf) == KIRA_AES_ERR_ARGS);
    check_cond("ctr NULL ctx", kira_aes128_ctr_xcrypt(NULL, buf, buf, buf, 16U) == KIRA_AES_ERR_ARGS);
    check_cond("ctr NULL iv", kira_aes128_ctr_xcrypt(&ctx, NULL, buf, buf, 16U) == KIRA_AES_ERR_ARGS);
    check_cond("ctr NULL in len>0", kira_aes128_ctr_xcrypt(&ctx, buf, NULL, buf, 16U) == KIRA_AES_ERR_ARGS);
    check_cond("ctr NULL out len>0", kira_aes128_ctr_xcrypt(&ctx, buf, buf, NULL, 16U) == KIRA_AES_ERR_ARGS);
    check_cond("ctr_init NULL args", kira_aes128_ctr_init(NULL, key, buf) == KIRA_AES_ERR_ARGS);
    check_cond("ctr_update NULL ctx", kira_aes128_ctr_update(NULL, buf, buf, 16U) == KIRA_AES_ERR_ARGS);

    /* Verify clear zeroes the entire round key schedule */
    check_cond("init before clear", kira_aes128_init(&ctx, key) == KIRA_AES_OK);
    kira_aes128_clear(&ctx);
    uint8_t all_zero[KIRA_AES128_EXP_KEY_SIZE] = { 0U };
    check_bytes("kira_aes128_clear zeroes key schedule", ctx.round_keys, all_zero, sizeof(all_zero));

    check_cond("ctr_init before clear", kira_aes128_ctr_init(&sctx, key, key) == KIRA_AES_OK);
    kira_aes128_ctr_clear(&sctx);
    check_bytes("kira_aes128_ctr_clear zeroes aes schedule", sctx.aes.round_keys, all_zero, sizeof(all_zero));
}

int main(void) {
    printf("=== KiraOS v1.4.0 AES-128 Block & CTR Engine Test Suite ===\n");

    test_fips197_appendix_b();
    test_fips197_appendix_c1();
    test_nist_sp800_38a_ctr();
    test_ctr_arbitrary_lengths_and_wrap();
    test_error_handling_and_clear();

    printf("=== Summary: %d/%d checks passed ===\n",
           g_tests_run - g_tests_failed, g_tests_run);

    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
