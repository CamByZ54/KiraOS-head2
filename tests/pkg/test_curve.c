#include "kira_curve.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_run = 0;
static int tests_failed = 0;

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static void hex_to_bytes(uint8_t out[32], const char *hex) {
    for (size_t i = 0; i < 32U; i++) {
        int hi = hex_nibble(hex[2U * i]);
        int lo = hex_nibble(hex[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "FATAL: invalid hex string in test vector\n");
            exit(1);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void print_hex(const uint8_t buf[32]) {
    for (size_t i = 0; i < 32U; i++) {
        printf("%02x", buf[i]);
    }
}

static void check_bytes(const char *name,
                        const uint8_t actual[32],
                        const uint8_t expected[32]) {
    tests_run++;
    if (kira_curve_ct_memcmp(actual, expected, 32U) != 0) {
        tests_failed++;
        printf("[FAIL] %s\n", name);
        printf("  expected: ");
        print_hex(expected);
        printf("\n  actual:   ");
        print_hex(actual);
        printf("\n");
    } else {
        printf("[PASS] %s\n", name);
    }
}

static void check_cond(const char *name, int cond) {
    tests_run++;
    if (!cond) {
        tests_failed++;
        printf("[FAIL] %s\n", name);
    } else {
        printf("[PASS] %s\n", name);
    }
}

/* Official RFC 7748 Section 5.2 scalar multiplication test vectors */
static void test_rfc7748_section_5_2_vectors(void) {
    uint8_t scalar[32], u[32], expected[32], out[32];
    int rc;

    /* Vector 1 */
    hex_to_bytes(scalar,   "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    hex_to_bytes(u,        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    hex_to_bytes(expected, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
    rc = kira_x25519(out, scalar, u);
    check_cond("RFC 7748 5.2 Vector 1 rc == OK", rc == KIRA_X25519_OK);
    check_bytes("RFC 7748 5.2 Vector 1 output", out, expected);

    /* Vector 2 */
    hex_to_bytes(scalar,   "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    hex_to_bytes(u,        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    hex_to_bytes(expected, "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
    rc = kira_x25519(out, scalar, u);
    check_cond("RFC 7748 5.2 Vector 2 rc == OK", rc == KIRA_X25519_OK);
    check_bytes("RFC 7748 5.2 Vector 2 output", out, expected);

    /* Iterated test vector: start with k = u = 9, 1 and 1,000 iterations */
    uint8_t k[32], cur_u[32], next_k[32];
    memcpy(k, KIRA_X25519_BASEPOINT, 32U);
    memcpy(cur_u, KIRA_X25519_BASEPOINT, 32U);

    hex_to_bytes(expected, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
    rc = kira_x25519(next_k, k, cur_u);
    memcpy(cur_u, k, 32U);
    memcpy(k, next_k, 32U);
    check_cond("RFC 7748 5.2 Iterated (1) rc == OK", rc == KIRA_X25519_OK);
    check_bytes("RFC 7748 5.2 Iterated (1) output", k, expected);

    for (int iter = 1; iter < 1000; iter++) {
        rc = kira_x25519(next_k, k, cur_u);
        if (rc != KIRA_X25519_OK) {
            break;
        }
        memcpy(cur_u, k, 32U);
        memcpy(k, next_k, 32U);
    }
    hex_to_bytes(expected, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    check_cond("RFC 7748 5.2 Iterated (1,000) rc == OK", rc == KIRA_X25519_OK);
    check_bytes("RFC 7748 5.2 Iterated (1,000) output", k, expected);
}

/* Official RFC 7748 Section 6.1 Diffie-Hellman Alice/Bob shared secret test */
static void test_rfc7748_section_6_1_dh(void) {
    uint8_t alice_priv[32], alice_pub[32], alice_pub_exp[32];
    uint8_t bob_priv[32], bob_pub[32], bob_pub_exp[32];
    uint8_t shared_alice[32], shared_bob[32], shared_exp[32];

    hex_to_bytes(alice_priv,    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    hex_to_bytes(alice_pub_exp, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    hex_to_bytes(bob_priv,      "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    hex_to_bytes(bob_pub_exp,   "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    hex_to_bytes(shared_exp,    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    int rc1 = kira_x25519_public_key(alice_pub, alice_priv);
    int rc2 = kira_x25519_public_key(bob_pub, bob_priv);
    check_cond("RFC 7748 6.1 Alice public key rc == OK", rc1 == KIRA_X25519_OK);
    check_cond("RFC 7748 6.1 Bob public key rc == OK", rc2 == KIRA_X25519_OK);
    check_bytes("RFC 7748 6.1 Alice public key", alice_pub, alice_pub_exp);
    check_bytes("RFC 7748 6.1 Bob public key", bob_pub, bob_pub_exp);

    int rc3 = kira_x25519(shared_alice, alice_priv, bob_pub);
    int rc4 = kira_x25519(shared_bob, bob_priv, alice_pub);
    check_cond("RFC 7748 6.1 Alice shared secret rc == OK", rc3 == KIRA_X25519_OK);
    check_cond("RFC 7748 6.1 Bob shared secret rc == OK", rc4 == KIRA_X25519_OK);
    check_bytes("RFC 7748 6.1 Alice shared secret", shared_alice, shared_exp);
    check_bytes("RFC 7748 6.1 Bob shared secret", shared_bob, shared_exp);
    check_bytes("RFC 7748 6.1 Alice == Bob shared secret", shared_alice, shared_bob);
}

/* Edge cases: MSB masking, non-canonical u >= p, low-order points, clamping, NULL args */
static void test_edge_cases(void) {
    uint8_t alice_priv[32], bob_pub[32], bob_pub_msb[32];
    uint8_t out_a[32], out_b[32], zero[32];
    memset(zero, 0, sizeof(zero));

    hex_to_bytes(alice_priv, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    hex_to_bytes(bob_pub,    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

    /* 1. MSB of u_coord[31] MUST be ignored per RFC 7748 Section 5 */
    memcpy(bob_pub_msb, bob_pub, 32U);
    bob_pub_msb[31] |= 0x80U;
    check_cond("MSB masked u_coord rc == OK",
               kira_x25519(out_a, alice_priv, bob_pub) == KIRA_X25519_OK &&
               kira_x25519(out_b, alice_priv, bob_pub_msb) == KIRA_X25519_OK);
    check_bytes("MSB masked u_coord produces identical output", out_b, out_a);

    /* 2. Low-order points (0, 1, p-1, and non-canonical p = 2^255 - 19) -> all-zero + ERR_LOW_ORDER */
    static const char *low_order_hex[] = {
        "0000000000000000000000000000000000000000000000000000000000000000", /* 0 */
        "0100000000000000000000000000000000000000000000000000000000000000", /* 1 */
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", /* order 8 */
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157", /* order 8 */
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", /* p - 1 */
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", /* p (non-canonical 0) */
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"  /* p + 1 (non-canonical 1) */
    };
    for (size_t i = 0; i < sizeof(low_order_hex) / sizeof(low_order_hex[0]); i++) {
        uint8_t pt[32];
        hex_to_bytes(pt, low_order_hex[i]);
        int rc = kira_x25519(out_a, alice_priv, pt);
        check_cond("Low-order point returns KIRA_X25519_ERR_LOW_ORDER",
                   rc == KIRA_X25519_ERR_LOW_ORDER);
        check_cond("Low-order point output is all-zero",
                   kira_x25519_is_zero(out_a) == 1 &&
                   kira_curve_ct_memcmp(out_a, zero, 32U) == 0);
    }

    /* 3. Scalar clamping helper */
    uint8_t raw_scalar[32];
    memset(raw_scalar, 0xFF, sizeof(raw_scalar));
    kira_x25519_clamp_scalar(raw_scalar);
    check_cond("Scalar clamping clears bits 0..2, clears bit 255, sets bit 254",
               (raw_scalar[0] & 0x07U) == 0U &&
               (raw_scalar[31] & 0x80U) == 0U &&
               (raw_scalar[31] & 0x40U) == 0x40U);

    /* 4. NULL argument safety */
    check_cond("NULL out returns ERR_ARGS",
               kira_x25519(NULL, alice_priv, bob_pub) == KIRA_X25519_ERR_ARGS);
    check_cond("NULL scalar returns ERR_ARGS",
               kira_x25519(out_a, NULL, bob_pub) == KIRA_X25519_ERR_ARGS);
    check_cond("NULL u_coord returns ERR_ARGS",
               kira_x25519(out_a, alice_priv, NULL) == KIRA_X25519_ERR_ARGS);
    check_cond("Public key NULL args returns ERR_ARGS",
               kira_x25519_public_key(NULL, alice_priv) == KIRA_X25519_ERR_ARGS &&
               kira_x25519_public_key(out_a, NULL) == KIRA_X25519_ERR_ARGS);

    /* 5. Secure zero */
    uint8_t secret[32];
    memset(secret, 0xA5, sizeof(secret));
    kira_curve_secure_zero(secret, sizeof(secret));
    check_cond("kira_curve_secure_zero wipes buffer", kira_x25519_is_zero(secret) == 1);
}

int main(void) {
    printf("=== KiraOS v1.0.0 RFC 7748 X25519 Test Suite ===\n");
    test_rfc7748_section_5_2_vectors();
    test_rfc7748_section_6_1_dh();
    test_edge_cases();
    printf("================================================\n");
    printf("Results: %d/%d passed, %d failed\n",
           tests_run - tests_failed, tests_run, tests_failed);
    return tests_failed == 0 ? 0 : 1;
}
