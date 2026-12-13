/*
 * KiraOS v0.5.0 Cryptographic Verification Test Suite
 * Validates FIPS 180-4 SHA-256 against official NIST test vectors,
 * RFC 2104 HMAC-SHA256 against official RFC 4231 test vectors,
 * constant-time comparison, and .kira bundle sign/verify round-trips.
 */

#include "kira_crypto.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

static void check_hex_match(const char *test_name,
                            const uint8_t digest[KIRA_SHA256_DIGEST_SIZE],
                            const char *expected_hex) {
    char actual_hex[KIRA_SHA256_HEX_SIZE];
    kira_sha256_hex(digest, actual_hex);
    if (strcmp(actual_hex, expected_hex) == 0) {
        printf("[PASS] %s\n", test_name);
        g_passed++;
    } else {
        fprintf(stderr, "[FAIL] %s\n  expected: %s\n  actual:   %s\n",
                test_name, expected_hex, actual_hex);
        g_failed++;
    }
}

static void check_cond(const char *test_name, int cond) {
    if (cond) {
        printf("[PASS] %s\n", test_name);
        g_passed++;
    } else {
        fprintf(stderr, "[FAIL] %s\n", test_name);
        g_failed++;
    }
}

static void test_nist_sha256_vectors(void) {
    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];

    /* NIST Vector 1: empty string "" */
    kira_sha256((const uint8_t *)"", 0U, digest);
    check_hex_match("NIST SHA-256 Vector 1 (empty string)",
                    digest,
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    /* NIST Vector 2: "abc" */
    kira_sha256((const uint8_t *)"abc", 3U, digest);
    check_hex_match("NIST SHA-256 Vector 2 (\"abc\")",
                    digest,
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    /* NIST Vector 3: 448-bit message (tests 2-block padding boundary) */
    const char *vec3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kira_sha256((const uint8_t *)vec3, strlen(vec3), digest);
    check_hex_match("NIST SHA-256 Vector 3 (448-bit 2-block boundary)",
                    digest,
                    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* Streaming chunked update test on NIST Vector 3 (byte-by-byte and irregular chunks) */
    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    size_t vec3_len = strlen(vec3);
    for (size_t i = 0; i < vec3_len; i++) {
        kira_sha256_update(&ctx, (const uint8_t *)(vec3 + i), 1U);
    }
    kira_sha256_final(&ctx, digest);
    check_hex_match("NIST SHA-256 Vector 3 (streaming 1-byte chunks)",
                    digest,
                    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    /* NIST Vector 4: 1,000,000 repetitions of 'a' */
    uint8_t a_chunk[1000];
    memset(a_chunk, 'a', sizeof(a_chunk));
    kira_sha256_init(&ctx);
    for (int i = 0; i < 1000; i++) {
        kira_sha256_update(&ctx, a_chunk, sizeof(a_chunk));
    }
    kira_sha256_final(&ctx, digest);
    check_hex_match("NIST SHA-256 Vector 4 (1,000,000 x 'a')",
                    digest,
                    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

static void test_rfc4231_hmac_sha256_vectors(void) {
    uint8_t mac[KIRA_SHA256_DIGEST_SIZE];

    /* RFC 4231 Test Case 1 */
    uint8_t key1[20];
    memset(key1, 0x0b, sizeof(key1));
    const char *data1 = "Hi There";
    kira_hmac_sha256(key1, sizeof(key1), (const uint8_t *)data1, strlen(data1), mac);
    check_hex_match("RFC 4231 HMAC-SHA256 Test Case 1",
                    mac,
                    "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    /* RFC 4231 Test Case 2 */
    const char *key2 = "Jefe";
    const char *data2 = "what do ya want for nothing?";
    kira_hmac_sha256((const uint8_t *)key2, strlen(key2),
                     (const uint8_t *)data2, strlen(data2), mac);
    check_hex_match("RFC 4231 HMAC-SHA256 Test Case 2",
                    mac,
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    /* RFC 4231 Test Case 3 */
    uint8_t key3[20];
    uint8_t data3[50];
    memset(key3, 0xaa, sizeof(key3));
    memset(data3, 0xdd, sizeof(data3));
    kira_hmac_sha256(key3, sizeof(key3), data3, sizeof(data3), mac);
    check_hex_match("RFC 4231 HMAC-SHA256 Test Case 3",
                    mac,
                    "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");

    /* RFC 4231 Test Case 4 */
    const uint8_t key4[25] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x19
    };
    uint8_t data4[50];
    memset(data4, 0xcd, sizeof(data4));
    kira_hmac_sha256(key4, sizeof(key4), data4, sizeof(data4), mac);
    check_hex_match("RFC 4231 HMAC-SHA256 Test Case 4",
                    mac,
                    "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");

    /* RFC 4231 Test Case 6 (Key > 64-byte block size) */
    uint8_t key6[131];
    memset(key6, 0xaa, sizeof(key6));
    const char *data6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    kira_hmac_sha256(key6, sizeof(key6), (const uint8_t *)data6, strlen(data6), mac);
    check_hex_match("RFC 4231 HMAC-SHA256 Test Case 6 (131-byte key)",
                    mac,
                    "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    /* RFC 4231 Test Case 7 (Key > 64 bytes and Data > 64 bytes) */
    const char *data7 =
        "This is a test using a larger than block-size key and a larger "
        "than block-size data. The key needs to be hashed before being "
        "used by the HMAC algorithm.";
    kira_hmac_sha256(key6, sizeof(key6), (const uint8_t *)data7, strlen(data7), mac);
    check_hex_match("RFC 4231 HMAC-SHA256 Test Case 7 (131-byte key, 152-byte data)",
                    mac,
                    "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}

static void test_constant_time_and_bundle_verify(void) {
    uint8_t a[32];
    uint8_t b[32];
    for (size_t i = 0; i < sizeof(a); i++) {
        a[i] = (uint8_t)(i * 7U + 3U);
        b[i] = a[i];
    }

    check_cond("kira_ct_memcmp equal buffers", kira_ct_memcmp(a, b, sizeof(a)) == 0);
    check_cond("kira_ct_memcmp zero-length", kira_ct_memcmp(a, b, 0U) == 0);

    b[0] ^= 0x01U;
    check_cond("kira_ct_memcmp first-byte mismatch", kira_ct_memcmp(a, b, sizeof(a)) != 0);
    b[0] = a[0];

    b[15] ^= 0x80U;
    check_cond("kira_ct_memcmp mid-byte mismatch", kira_ct_memcmp(a, b, sizeof(a)) != 0);
    b[15] = a[15];

    b[31] ^= 0x01U;
    check_cond("kira_ct_memcmp last-byte mismatch", kira_ct_memcmp(a, b, sizeof(a)) != 0);

    /* Simulated .kira bundle HMAC-SHA256 signing & tamper verification */
    const char *signing_key = "kiraos-v0.5.0-release-signing-key";
    uint8_t bundle_payload[] = "KIRA\x01\x00\x00\x00org.kiraos.terminal\x00payload-bytes-v0.5.0";
    uint8_t sig[KIRA_SHA256_DIGEST_SIZE];

    kira_hmac_sha256((const uint8_t *)signing_key, strlen(signing_key),
                     bundle_payload, sizeof(bundle_payload), sig);

    check_cond(".kira bundle valid signature verify",
               kira_hmac_sha256_verify((const uint8_t *)signing_key, strlen(signing_key),
                                       bundle_payload, sizeof(bundle_payload), sig) == 0);

    /* Flip 1 bit in bundle payload -> verification must fail */
    bundle_payload[sizeof(bundle_payload) - 2U] ^= 0x01U;
    check_cond(".kira bundle tampered payload rejected",
               kira_hmac_sha256_verify((const uint8_t *)signing_key, strlen(signing_key),
                                       bundle_payload, sizeof(bundle_payload), sig) != 0);
    bundle_payload[sizeof(bundle_payload) - 2U] ^= 0x01U;

    /* Flip 1 bit in signature -> verification must fail */
    sig[KIRA_SHA256_DIGEST_SIZE - 1U] ^= 0x01U;
    check_cond(".kira bundle tampered signature rejected",
               kira_hmac_sha256_verify((const uint8_t *)signing_key, strlen(signing_key),
                                       bundle_payload, sizeof(bundle_payload), sig) != 0);
}

int main(void) {
    printf("=== KiraOS v0.5.0 Crypto Verification Suite ===\n");
    test_nist_sha256_vectors();
    test_rfc4231_hmac_sha256_vectors();
    test_constant_time_and_bundle_verify();
    printf("=== Results: %d passed, %d failed ===\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
