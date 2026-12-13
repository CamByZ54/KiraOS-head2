/*
 * KiraOS v1.9.0 PBKDF2-HMAC-SHA256 Key Derivation Engine Test Suite
 * Standalone C11 verification against official RFC 2898 / RFC 6070 / RFC 7914
 * PBKDF2-HMAC-SHA256 test vectors, multi-block derivation, edge cases, and
 * security helpers.
 */

#include "kira_kdf.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

static void bytes_to_hex(const uint8_t *buf, size_t len, char *hex_out) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0U; i < len; ++i) {
        hex_out[i * 2U]      = HEX[(buf[i] >> 4) & 0x0fU];
        hex_out[i * 2U + 1U] = HEX[buf[i] & 0x0fU];
    }
    hex_out[len * 2U] = '\0';
}

static void check_vector(const char *name,
                         const uint8_t *pass,
                         size_t pass_len,
                         const uint8_t *salt,
                         size_t salt_len,
                         uint32_t iterations,
                         size_t dk_len,
                         const char *expected_hex) {
    g_tests_run++;
    uint8_t out[128];
    char actual_hex[257];

    if (dk_len > sizeof(out)) {
        fprintf(stderr, "[FAIL] %s: test buffer too small\n", name);
        g_tests_failed++;
        return;
    }

    int rc = kira_pbkdf2_hmac_sha256(pass, pass_len, salt, salt_len,
                                     iterations, out, dk_len);
    if (rc != KIRA_KDF_OK) {
        fprintf(stderr, "[FAIL] %s: unexpected rc=%d\n", name, rc);
        g_tests_failed++;
        return;
    }

    bytes_to_hex(out, dk_len, actual_hex);
    if (strcmp(actual_hex, expected_hex) != 0) {
        fprintf(stderr, "[FAIL] %s:\n  expected: %s\n  actual:   %s\n",
                name, expected_hex, actual_hex);
        g_tests_failed++;
        return;
    }
    printf("[PASS] %s\n", name);
}

static void test_official_vectors(void) {
    /* Vector 1: P="password", S="salt", c=1, dkLen=32 */
    check_vector(
        "RFC PBKDF2-HMAC-SHA256 c=1 dkLen=32",
        (const uint8_t *)"password", 8U,
        (const uint8_t *)"salt", 4U,
        1U, 32U,
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );

    /* Vector 2: P="password", S="salt", c=2, dkLen=32 */
    check_vector(
        "RFC PBKDF2-HMAC-SHA256 c=2 dkLen=32",
        (const uint8_t *)"password", 8U,
        (const uint8_t *)"salt", 4U,
        2U, 32U,
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );

    /* Vector 3: P="password", S="salt", c=4096, dkLen=32 */
    check_vector(
        "RFC PBKDF2-HMAC-SHA256 c=4096 dkLen=32",
        (const uint8_t *)"password", 8U,
        (const uint8_t *)"salt", 4U,
        4096U, 32U,
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );

    /* Vector 4: Multi-block dkLen=40 (spans 2 SHA-256 blocks) */
    check_vector(
        "RFC PBKDF2-HMAC-SHA256 multi-block c=4096 dkLen=40",
        (const uint8_t *)"passwordPASSWORDpassword", 24U,
        (const uint8_t *)"saltSALTsaltSALTsaltSALTsaltSALTsalt", 36U,
        4096U, 40U,
        "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1"
        "c635518c7dac47e9"
    );

    /* Vector 5: Embedded NUL bytes in password and salt, sub-block dkLen=16 */
    static const uint8_t nul_pass[9] = { 'p','a','s','s','\0','w','o','r','d' };
    static const uint8_t nul_salt[5] = { 's','a','\0','l','t' };
    check_vector(
        "RFC PBKDF2-HMAC-SHA256 embedded NULs c=4096 dkLen=16",
        nul_pass, sizeof(nul_pass),
        nul_salt, sizeof(nul_salt),
        4096U, 16U,
        "89b69d0516f829893c696226650a8687"
    );
}

static void test_multiblock_and_long_inputs(void) {
    /* Verify prefix consistency across dkLen = 1, 31, 32, 33, 64, 65, 96 */
    g_tests_run++;
    uint8_t full96[96];
    int rc = kira_pbkdf2_hmac_sha256(
        (const uint8_t *)"password", 8U,
        (const uint8_t *)"salt", 4U,
        2U, full96, sizeof(full96)
    );
    if (rc != KIRA_KDF_OK) {
        fprintf(stderr, "[FAIL] multi-block prefix consistency: rc=%d\n", rc);
        g_tests_failed++;
        return;
    }

    static const size_t lengths[] = { 1U, 16U, 31U, 32U, 33U, 40U, 64U, 65U, 95U };
    for (size_t i = 0U; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        uint8_t partial[96];
        rc = kira_pbkdf2_hmac_sha256(
            (const uint8_t *)"password", 8U,
            (const uint8_t *)"salt", 4U,
            2U, partial, lengths[i]
        );
        if (rc != KIRA_KDF_OK || !kira_kdf_consttime_eq(partial, full96, lengths[i])) {
            fprintf(stderr, "[FAIL] prefix mismatch for dkLen=%zu\n", lengths[i]);
            g_tests_failed++;
            return;
        }
    }
    printf("[PASS] Multi-block prefix consistency (dkLen 1..96)\n");

    /* Long password (> 64 bytes) and long salt (> 64 bytes) */
    g_tests_run++;
    uint8_t long_pass[80];
    uint8_t long_salt[80];
    memset(long_pass, 'A', sizeof(long_pass));
    memset(long_salt, 'B', sizeof(long_salt));

    uint8_t dk_a[40];
    uint8_t dk_b[40];
    int rc1 = kira_pbkdf2_hmac_sha256(long_pass, sizeof(long_pass),
                                      long_salt, sizeof(long_salt),
                                      10U, dk_a, sizeof(dk_a));
    int rc2 = kira_pbkdf2_hmac_sha256(long_pass, sizeof(long_pass),
                                      long_salt, sizeof(long_salt),
                                      10U, dk_b, sizeof(dk_b));
    if (rc1 != KIRA_KDF_OK || rc2 != KIRA_KDF_OK ||
        !kira_kdf_consttime_eq(dk_a, dk_b, sizeof(dk_a))) {
        fprintf(stderr, "[FAIL] long password/salt (>64B) derivation failed\n");
        g_tests_failed++;
        return;
    }
    printf("[PASS] Long password & salt (>64B HMAC key hashing path)\n");

    /* Empty password and empty salt (both "" and NULL with len 0) */
    g_tests_run++;
    uint8_t dk_empty1[32];
    uint8_t dk_empty2[32];
    rc1 = kira_pbkdf2_hmac_sha256((const uint8_t *)"", 0U,
                                  (const uint8_t *)"", 0U,
                                  1U, dk_empty1, sizeof(dk_empty1));
    rc2 = kira_pbkdf2_hmac_sha256(NULL, 0U, NULL, 0U,
                                  1U, dk_empty2, sizeof(dk_empty2));
    if (rc1 != KIRA_KDF_OK || rc2 != KIRA_KDF_OK ||
        !kira_kdf_consttime_eq(dk_empty1, dk_empty2, sizeof(dk_empty1))) {
        fprintf(stderr, "[FAIL] empty password/salt consistency\n");
        g_tests_failed++;
        return;
    }
    printf("[PASS] Empty password & salt (NULL vs empty string)\n");
}

static void test_error_handling_and_helpers(void) {
    uint8_t out[32];

    g_tests_run++;
    int ok = 1;
    if (kira_pbkdf2_hmac_sha256((const uint8_t *)"p", 1U,
                                (const uint8_t *)"s", 1U,
                                0U, out, 32U) != KIRA_KDF_ERR_ITERATIONS) {
        ok = 0;
    }
    if (kira_pbkdf2_hmac_sha256((const uint8_t *)"p", 1U,
                                (const uint8_t *)"s", 1U,
                                1U, out, 0U) != KIRA_KDF_ERR_OUT_LEN) {
        ok = 0;
    }
    if (kira_pbkdf2_hmac_sha256((const uint8_t *)"p", 1U,
                                (const uint8_t *)"s", 1U,
                                1U, NULL, 32U) != KIRA_KDF_ERR_ARGS) {
        ok = 0;
    }
    if (kira_pbkdf2_hmac_sha256(NULL, 4U,
                                (const uint8_t *)"s", 1U,
                                1U, out, 32U) != KIRA_KDF_ERR_ARGS) {
        ok = 0;
    }
    if (kira_pbkdf2_hmac_sha256((const uint8_t *)"p", 1U,
                                NULL, 4U,
                                1U, out, 32U) != KIRA_KDF_ERR_ARGS) {
        ok = 0;
    }
    if (!ok) {
        fprintf(stderr, "[FAIL] argument validation error codes\n");
        g_tests_failed++;
    } else {
        printf("[PASS] Argument validation & error codes\n");
    }

    /* Constant-time equality and secure zero */
    g_tests_run++;
    uint8_t buf1[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t buf2[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t buf3[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,17 };
    uint8_t zero[16] = { 0 };

    if (kira_kdf_consttime_eq(buf1, buf2, 16U) != 1 ||
        kira_kdf_consttime_eq(buf1, buf3, 16U) != 0 ||
        kira_kdf_consttime_eq(NULL, buf2, 16U) != 0 ||
        kira_kdf_consttime_eq(NULL, NULL, 0U) != 1) {
        fprintf(stderr, "[FAIL] kira_kdf_consttime_eq\n");
        g_tests_failed++;
        return;
    }

    kira_kdf_secure_zero(buf1, sizeof(buf1));
    if (kira_kdf_consttime_eq(buf1, zero, sizeof(buf1)) != 1) {
        fprintf(stderr, "[FAIL] kira_kdf_secure_zero\n");
        g_tests_failed++;
        return;
    }
    printf("[PASS] Constant-time compare & secure zeroization\n");
}

int main(void) {
    printf("=== KiraOS v1.9.0 PBKDF2-HMAC-SHA256 KDF Test Suite ===\n");
    test_official_vectors();
    test_multiblock_and_long_inputs();
    test_error_handling_and_helpers();

    printf("=== Summary: %d/%d tests passed ===\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
