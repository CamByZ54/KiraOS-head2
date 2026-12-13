/*
 * KiraOS v2.0.0 RFC 8439 ChaCha20-Poly1305 AEAD Cipher Test Suite
 * Standalone C11 verification against official RFC 8439 test vectors
 * (Sections 2.3.2, 2.4.2, 2.5.2, 2.8.2), edge cases, in-place operation,
 * streaming Poly1305, constant-time tag verification, and tamper rejection.
 */

#include "kira_aead.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

static void bytes_to_hex(const uint8_t *buf, size_t len, char *hex_out) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0U; i < len; ++i) {
        hex_out[i * 2U]      = HEX[(buf[i] >> 4) & 0x0FU];
        hex_out[i * 2U + 1U] = HEX[buf[i] & 0x0FU];
    }
    hex_out[len * 2U] = '\0';
}

static int is_all_zero(const uint8_t *buf, size_t len) {
    for (size_t i = 0U; i < len; ++i) {
        if (buf[i] != 0U) {
            return 0;
        }
    }
    return 1;
}

static void check_bytes(const char *name,
                        const uint8_t *actual,
                        const uint8_t *expected,
                        size_t len) {
    g_tests_run++;
    if (memcmp(actual, expected, len) != 0) {
        char act_hex[513];
        char exp_hex[513];
        size_t show = len < 256U ? len : 256U;
        bytes_to_hex(actual, show, act_hex);
        bytes_to_hex(expected, show, exp_hex);
        fprintf(stderr, "[FAIL] %s:\n  expected: %s\n  actual:   %s\n",
                name, exp_hex, act_hex);
        g_tests_failed++;
        return;
    }
    printf("[PASS] %s\n", name);
}

static void check_cond(const char *name, int cond) {
    g_tests_run++;
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", name);
        g_tests_failed++;
        return;
    }
    printf("[PASS] %s\n", name);
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.3.2: ChaCha20 Block Function Test Vector                */
/* -------------------------------------------------------------------------- */
static void test_rfc8439_sec232_chacha20_block(void) {
    static const uint8_t key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t nonce[12] = {
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t expected[64] = {
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15,
        0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
        0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03,
        0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e,
        0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09,
        0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2,
        0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
        0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e
    };

    uint8_t out[64];
    kira_chacha20_block(key, 1U, nonce, out);
    check_bytes("RFC 8439 Section 2.3.2 ChaCha20 block", out, expected, 64U);
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.4.2: ChaCha20 Encryption Test Vector                    */
/* -------------------------------------------------------------------------- */
static void test_rfc8439_sec242_chacha20_encrypt(void) {
    static const uint8_t key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const uint8_t nonce[12] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
    };
    static const char plaintext[] =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, sunscreen would be it.";
    static const uint8_t expected_ct[114] = {
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
        0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
        0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
        0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
        0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
        0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
        0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
        0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
        0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
        0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
        0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
        0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
        0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
        0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
        0x87, 0x4d
    };

    const size_t pt_len = sizeof(plaintext) - 1U;
    uint8_t ct[114];
    uint8_t dec[114];

    check_cond("RFC 8439 Section 2.4.2 plaintext length == 114", pt_len == 114U);
    int rc = kira_chacha20_xor(key, 1U, nonce, (const uint8_t *)plaintext, ct, pt_len);
    check_cond("RFC 8439 Section 2.4.2 encrypt rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.4.2 ciphertext", ct, expected_ct, 114U);

    rc = kira_chacha20_xor(key, 1U, nonce, ct, dec, pt_len);
    check_cond("RFC 8439 Section 2.4.2 decrypt rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.4.2 round-trip", dec, (const uint8_t *)plaintext, 114U);
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.5.2: Poly1305 MAC Test Vector                           */
/* -------------------------------------------------------------------------- */
static void test_rfc8439_sec252_poly1305(void) {
    static const uint8_t key[32] = {
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33,
        0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd,
        0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b
    };
    static const char msg[] = "Cryptographic Forum Research Group";
    static const uint8_t expected_tag[16] = {
        0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6,
        0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9
    };

    uint8_t tag[16];
    int rc = kira_poly1305_mac(key, (const uint8_t *)msg, sizeof(msg) - 1U, tag);
    check_cond("RFC 8439 Section 2.5.2 Poly1305 one-shot rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.5.2 Poly1305 tag", tag, expected_tag, 16U);

    /* Streaming update with unaligned chunk sizes (1, 5, 11, remainder) */
    kira_poly1305_ctx_t ctx;
    kira_poly1305_init(&ctx, key);
    const uint8_t *p = (const uint8_t *)msg;
    kira_poly1305_update(&ctx, p, 1U);
    kira_poly1305_update(&ctx, p + 1, 5U);
    kira_poly1305_update(&ctx, p + 6, 11U);
    kira_poly1305_update(&ctx, p + 17, (sizeof(msg) - 1U) - 17U);
    kira_poly1305_final(&ctx, tag);
    check_bytes("RFC 8439 Section 2.5.2 Poly1305 streaming tag", tag, expected_tag, 16U);
    check_cond("RFC 8439 Section 2.5.2 Poly1305 ctx zeroized after final",
               is_all_zero((const uint8_t *)&ctx, sizeof(ctx)));
}

/* -------------------------------------------------------------------------- */
/* RFC 8439 Section 2.8.2: Official AEAD_CHACHA20_POLY1305 Test Vector        */
/* -------------------------------------------------------------------------- */
static void test_rfc8439_sec282_aead(void) {
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    };
    static const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    static const char plaintext[] =
        "Ladies and Gentlemen of the class of '99: "
        "If I could offer you only one tip for the future, sunscreen would be it.";
    static const uint8_t expected_ct[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb,
        0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
        0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
        0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
        0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12,
        0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
        0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
        0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
        0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94,
        0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d,
        0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
        0x61, 0x16
    };
    static const uint8_t expected_tag[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };

    const size_t pt_len = sizeof(plaintext) - 1U;
    uint8_t ct[114];
    uint8_t tag[16];
    uint8_t dec[114];

    int rc = kira_aead_seal(key, nonce, aad, sizeof(aad),
                            (const uint8_t *)plaintext, pt_len, ct, tag);
    check_cond("RFC 8439 Section 2.8.2 AEAD seal rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.8.2 AEAD ciphertext", ct, expected_ct, 114U);
    check_bytes("RFC 8439 Section 2.8.2 AEAD tag (1ae10b59...)", tag, expected_tag, 16U);

    rc = kira_aead_open(key, nonce, aad, sizeof(aad), ct, pt_len, tag, dec);
    check_cond("RFC 8439 Section 2.8.2 AEAD open rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.8.2 AEAD decrypted plaintext",
                dec, (const uint8_t *)plaintext, pt_len);

    /* Verify in-place seal and in-place open produce identical results */
    uint8_t inplace_buf[114];
    uint8_t inplace_tag[16];
    memcpy(inplace_buf, plaintext, pt_len);
    rc = kira_aead_seal(key, nonce, aad, sizeof(aad),
                        inplace_buf, pt_len, inplace_buf, inplace_tag);
    check_cond("RFC 8439 Section 2.8.2 in-place seal rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.8.2 in-place ciphertext", inplace_buf, expected_ct, 114U);
    check_bytes("RFC 8439 Section 2.8.2 in-place tag", inplace_tag, expected_tag, 16U);

    rc = kira_aead_open(key, nonce, aad, sizeof(aad),
                        inplace_buf, pt_len, inplace_tag, inplace_buf);
    check_cond("RFC 8439 Section 2.8.2 in-place open rc == OK", rc == KIRA_AEAD_OK);
    check_bytes("RFC 8439 Section 2.8.2 in-place plaintext",
                inplace_buf, (const uint8_t *)plaintext, pt_len);
}

/* -------------------------------------------------------------------------- */
/* Tamper rejection & authentication failure tests                            */
/* -------------------------------------------------------------------------- */
static void test_tamper_rejection(void) {
    uint8_t key[32];
    uint8_t nonce[12];
    for (size_t i = 0U; i < sizeof(key); ++i) {
        key[i] = (uint8_t)(0xA0U + i);
    }
    for (size_t i = 0U; i < sizeof(nonce); ++i) {
        nonce[i] = (uint8_t)(0x10U + i);
    }

    const uint8_t aad[] = "kiraos-v2.0.0-header";
    const uint8_t pt[]  = "Authenticated payload for KiraOS v2.0.0 AEAD cipher verification.";
    const size_t aad_len = sizeof(aad) - 1U;
    const size_t pt_len  = sizeof(pt) - 1U;

    uint8_t ct[128];
    uint8_t tag[16];
    uint8_t out[128];

    int rc = kira_aead_seal(key, nonce, aad, aad_len, pt, pt_len, ct, tag);
    check_cond("Tamper suite baseline seal rc == OK", rc == KIRA_AEAD_OK);

    /* 1. Single-bit flip in ciphertext (out-of-place) */
    uint8_t bad_ct[128];
    memcpy(bad_ct, ct, pt_len);
    bad_ct[pt_len / 2U] ^= 0x01U;
    memset(out, 0xCC, pt_len);
    rc = kira_aead_open(key, nonce, aad, aad_len, bad_ct, pt_len, tag, out);
    check_cond("Tamper: ciphertext bit flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: out-of-place plaintext zeroed on ciphertext tamper",
               is_all_zero(out, pt_len));

    /* 2. Single-bit flip in AAD */
    uint8_t bad_aad[64];
    memcpy(bad_aad, aad, aad_len);
    bad_aad[0] ^= 0x80U;
    memset(out, 0x55, pt_len);
    rc = kira_aead_open(key, nonce, bad_aad, aad_len, ct, pt_len, tag, out);
    check_cond("Tamper: AAD bit flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: plaintext zeroed on AAD tamper",
               is_all_zero(out, pt_len));

    /* 3. Single-bit flip in tag (out-of-place) */
    uint8_t bad_tag[16];
    memcpy(bad_tag, tag, 16U);
    bad_tag[15] ^= 0x01U;
    memset(out, 0xAA, pt_len);
    rc = kira_aead_open(key, nonce, aad, aad_len, ct, pt_len, bad_tag, out);
    check_cond("Tamper: tag bit flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: plaintext zeroed on tag tamper",
               is_all_zero(out, pt_len));

    /* 4. Exhaustive 1-bit flip across all 128 tag bits */
    int all_tag_bits_ok = 1;
    for (size_t byte_idx = 0U; byte_idx < 16U; ++byte_idx) {
        for (unsigned int bit = 0U; bit < 8U; ++bit) {
            memcpy(bad_tag, tag, 16U);
            bad_tag[byte_idx] ^= (uint8_t)(1U << bit);
            memset(out, 0xEE, pt_len);
            if (kira_aead_open(key, nonce, aad, aad_len, ct, pt_len, bad_tag, out)
                    != KIRA_AEAD_ERR_AUTH ||
                !is_all_zero(out, pt_len)) {
                all_tag_bits_ok = 0;
                break;
            }
        }
        if (!all_tag_bits_ok) {
            break;
        }
    }
    check_cond("Tamper: all 128 1-bit tag flips fail and zero plaintext",
               all_tag_bits_ok);

    /* 5. In-place decryption with 1-bit tampered tag & ciphertext wipes buffer */
    uint8_t inplace[128];
    memcpy(inplace, ct, pt_len);
    memcpy(bad_tag, tag, 16U);
    bad_tag[0] ^= 0x01U;
    rc = kira_aead_open(key, nonce, aad, aad_len, inplace, pt_len, bad_tag, inplace);
    check_cond("Tamper: in-place 1-bit tag flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: in-place buffer zeroed on tag tamper",
               is_all_zero(inplace, pt_len));

    memcpy(inplace, ct, pt_len);
    inplace[0] ^= 0x01U;
    rc = kira_aead_open(key, nonce, aad, aad_len, inplace, pt_len, tag, inplace);
    check_cond("Tamper: in-place 1-bit ciphertext flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: in-place buffer zeroed on ciphertext tamper",
               is_all_zero(inplace, pt_len));

    /* 6. Single-bit flip in nonce */
    uint8_t bad_nonce[12];
    memcpy(bad_nonce, nonce, 12U);
    bad_nonce[11] ^= 0x04U;
    memset(out, 0x33, pt_len);
    rc = kira_aead_open(key, bad_nonce, aad, aad_len, ct, pt_len, tag, out);
    check_cond("Tamper: nonce bit flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: plaintext zeroed on nonce tamper",
               is_all_zero(out, pt_len));

    /* 7. Single-bit flip in key */
    uint8_t bad_key[32];
    memcpy(bad_key, key, 32U);
    bad_key[0] ^= 0x01U;
    memset(out, 0x77, pt_len);
    rc = kira_aead_open(bad_key, nonce, aad, aad_len, ct, pt_len, tag, out);
    check_cond("Tamper: key bit flip rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: plaintext zeroed on key tamper",
               is_all_zero(out, pt_len));

    /* 8. Truncated ciphertext */
    memset(out, 0x99, pt_len);
    rc = kira_aead_open(key, nonce, aad, aad_len, ct, pt_len - 1U, tag, out);
    check_cond("Tamper: truncated ciphertext rejected", rc == KIRA_AEAD_ERR_AUTH);
    check_cond("Tamper: plaintext zeroed on truncated ciphertext",
               is_all_zero(out, pt_len - 1U));
}

/* -------------------------------------------------------------------------- */
/* Edge cases, empty inputs, block boundaries, and security helpers           */
/* -------------------------------------------------------------------------- */
static void test_edge_cases_and_helpers(void) {
    uint8_t key[32] = {0};
    uint8_t nonce[12] = {0};
    uint8_t tag[16];

    /* Empty plaintext & empty AAD (NULL pointers permitted when len == 0) */
    int rc = kira_aead_seal(key, nonce, NULL, 0U, NULL, 0U, NULL, tag);
    check_cond("Edge: empty PT + empty AAD seal rc == OK", rc == KIRA_AEAD_OK);
    rc = kira_aead_open(key, nonce, NULL, 0U, NULL, 0U, tag, NULL);
    check_cond("Edge: empty PT + empty AAD open rc == OK", rc == KIRA_AEAD_OK);

    /* Empty plaintext + non-empty AAD */
    const uint8_t aad16[16] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };
    rc = kira_aead_seal(key, nonce, aad16, sizeof(aad16), NULL, 0U, NULL, tag);
    check_cond("Edge: empty PT + 16B AAD seal rc == OK", rc == KIRA_AEAD_OK);
    rc = kira_aead_open(key, nonce, aad16, sizeof(aad16), NULL, 0U, tag, NULL);
    check_cond("Edge: empty PT + 16B AAD open rc == OK", rc == KIRA_AEAD_OK);

    /* Exact multi-block sizes: 16, 64, 128, 255 bytes with empty AAD */
    const size_t sizes[] = {1U, 15U, 16U, 17U, 63U, 64U, 65U, 128U, 255U};
    uint8_t pt[256];
    uint8_t ct[256];
    uint8_t dec[256];
    for (size_t i = 0U; i < sizeof(pt); ++i) {
        pt[i] = (uint8_t)(i * 37U + 11U);
    }

    int all_sizes_ok = 1;
    for (size_t s = 0U; s < sizeof(sizes) / sizeof(sizes[0]); ++s) {
        size_t n = sizes[s];
        if (kira_aead_seal(key, nonce, NULL, 0U, pt, n, ct, tag) != KIRA_AEAD_OK) {
            all_sizes_ok = 0;
            break;
        }
        if (kira_aead_open(key, nonce, NULL, 0U, ct, n, tag, dec) != KIRA_AEAD_OK) {
            all_sizes_ok = 0;
            break;
        }
        if (memcmp(pt, dec, n) != 0) {
            all_sizes_ok = 0;
            break;
        }
    }
    check_cond("Edge: boundary lengths (1..255B) round-trip", all_sizes_ok);

    /* Argument validation */
    check_cond("Args: NULL key rejected",
               kira_aead_seal(NULL, nonce, NULL, 0U, NULL, 0U, NULL, tag) == KIRA_AEAD_ERR_ARGS);
    check_cond("Args: NULL nonce rejected",
               kira_aead_seal(key, NULL, NULL, 0U, NULL, 0U, NULL, tag) == KIRA_AEAD_ERR_ARGS);
    check_cond("Args: NULL tag rejected",
               kira_aead_seal(key, nonce, NULL, 0U, NULL, 0U, NULL, NULL) == KIRA_AEAD_ERR_ARGS);
    check_cond("Args: NULL aad with aad_len > 0 rejected",
               kira_aead_seal(key, nonce, NULL, 4U, NULL, 0U, NULL, tag) == KIRA_AEAD_ERR_ARGS);
    check_cond("Args: NULL pt with pt_len > 0 rejected",
               kira_aead_seal(key, nonce, NULL, 0U, NULL, 4U, ct, tag) == KIRA_AEAD_ERR_ARGS);

    /* Constant-time equality & secure zero */
    uint8_t a[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t b[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    check_cond("Helper: consttime_eq equal", kira_aead_consttime_eq(a, b, 16U) == 1);
    b[15] ^= 0x01U;
    check_cond("Helper: consttime_eq unequal", kira_aead_consttime_eq(a, b, 16U) == 0);
    check_cond("Helper: consttime_eq zero length", kira_aead_consttime_eq(NULL, NULL, 0U) == 1);
    check_cond("Helper: consttime_eq NULL with len > 0", kira_aead_consttime_eq(a, NULL, 4U) == 0);

    kira_aead_memzero(NULL, 16U);
    kira_aead_memzero(b, 0U);
    kira_aead_memzero(b, sizeof(b));
    check_cond("Helper: memzero clears buffer", is_all_zero(b, sizeof(b)));

    kira_aead_secure_zero(a, sizeof(a));
    check_cond("Helper: secure_zero clears buffer", is_all_zero(a, sizeof(a)));
}

int main(void) {
    printf("=== KiraOS v2.0.0 RFC 8439 ChaCha20-Poly1305 AEAD Test Suite ===\n");

    test_rfc8439_sec232_chacha20_block();
    test_rfc8439_sec242_chacha20_encrypt();
    test_rfc8439_sec252_poly1305();
    test_rfc8439_sec282_aead();
    test_tamper_rejection();
    test_edge_cases_and_helpers();

    printf("=== Results: %d/%d passed ===\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
