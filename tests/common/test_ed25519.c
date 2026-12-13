#include "kira_ed25519.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_val(hex[2 * i]);
        int lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "FAIL: invalid hex string\n");
            exit(1);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void assert_bytes_eq(const char *label, const uint8_t *got,
                            const uint8_t *expected, size_t len) {
    if (memcmp(got, expected, len) != 0) {
        fprintf(stderr, "FAIL: %s mismatch\n  got: ", label);
        for (size_t i = 0; i < len; i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n  exp: ");
        for (size_t i = 0; i < len; i++) fprintf(stderr, "%02x", expected[i]);
        fprintf(stderr, "\n");
        exit(1);
    }
}

static void test_sha512_vectors(void) {
    uint8_t digest[64];
    uint8_t expected[64];

    /* SHA-512("") */
    hex_to_bytes(
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        expected, 64);
    kira_ed25519_sha512((const uint8_t *)"", 0, digest);
    assert_bytes_eq("SHA-512(empty)", digest, expected, 64);

    /* SHA-512(NULL, 0) */
    memset(digest, 0, sizeof(digest));
    kira_ed25519_sha512(NULL, 0, digest);
    assert_bytes_eq("SHA-512(NULL, 0)", digest, expected, 64);

    /* SHA-512("abc") */
    hex_to_bytes(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        expected, 64);
    kira_ed25519_sha512((const uint8_t *)"abc", 3, digest);
    assert_bytes_eq("SHA-512(\"abc\")", digest, expected, 64);

    /* SHA-512 multi-block (NIST 2-block vector: 112 bytes) */
    const char *nist_2blk =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    hex_to_bytes(
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        expected, 64);
    kira_ed25519_sha512((const uint8_t *)nist_2blk, strlen(nist_2blk), digest);
    assert_bytes_eq("SHA-512(NIST 2-block)", digest, expected, 64);
}

static void test_rfc8032_vector1(void) {
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    uint8_t seed[32], exp_pk[32], exp_sig[64];
    uint8_t pk[32], sig[64];

    hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", exp_pk, 32);
    hex_to_bytes(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        exp_sig, 64);

    kira_ed25519_derive_public(seed, pk);
    assert_bytes_eq("RFC 8032 TV1 pk", pk, exp_pk, 32);

    kira_ed25519_sign(seed, pk, (const uint8_t *)"", 0, sig);
    assert_bytes_eq("RFC 8032 TV1 sig", sig, exp_sig, 64);

    if (kira_ed25519_verify(pk, (const uint8_t *)"", 0, sig) != 1) {
        fprintf(stderr, "FAIL: RFC 8032 TV1 verify failed\n");
        exit(1);
    }

    /* Tamper tests on TV1 */
    uint8_t bad_sig[64];
    memcpy(bad_sig, sig, 64);
    bad_sig[0] ^= 0x01;
    if (kira_ed25519_verify(pk, (const uint8_t *)"", 0, bad_sig) != 0) {
        fprintf(stderr, "FAIL: TV1 tampered sig[0] accepted\n");
        exit(1);
    }

    memcpy(bad_sig, sig, 64);
    bad_sig[63] ^= 0x01;
    if (kira_ed25519_verify(pk, (const uint8_t *)"", 0, bad_sig) != 0) {
        fprintf(stderr, "FAIL: TV1 tampered sig[63] accepted\n");
        exit(1);
    }

    uint8_t bad_pk[32];
    memcpy(bad_pk, pk, 32);
    bad_pk[15] ^= 0x80;
    if (kira_ed25519_verify(bad_pk, (const uint8_t *)"", 0, sig) != 0) {
        fprintf(stderr, "FAIL: TV1 tampered pk accepted\n");
        exit(1);
    }

    const uint8_t non_empty[1] = {0x00};
    if (kira_ed25519_verify(pk, non_empty, 1, sig) != 0) {
        fprintf(stderr, "FAIL: TV1 non-empty msg accepted\n");
        exit(1);
    }
}

static void test_rfc8032_vector2(void) {
    /* RFC 8032 Section 7.1 TEST 2 (1-byte 0x72 message) */
    uint8_t seed[32], exp_pk[32], exp_sig[64];
    uint8_t pk[32], sig[64];
    const uint8_t msg[1] = {0x72};

    hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", seed, 32);
    hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", exp_pk, 32);
    hex_to_bytes(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        exp_sig, 64);

    kira_ed25519_derive_public(seed, pk);
    assert_bytes_eq("RFC 8032 TV2 pk", pk, exp_pk, 32);

    kira_ed25519_sign(seed, pk, msg, 1, sig);
    assert_bytes_eq("RFC 8032 TV2 sig", sig, exp_sig, 64);

    if (kira_ed25519_verify(pk, msg, 1, sig) != 1) {
        fprintf(stderr, "FAIL: RFC 8032 TV2 verify failed\n");
        exit(1);
    }

    /* Tamper message bit */
    const uint8_t bad_msg[1] = {0x73};
    if (kira_ed25519_verify(pk, bad_msg, 1, sig) != 0) {
        fprintf(stderr, "FAIL: TV2 tampered msg accepted\n");
        exit(1);
    }

    /* Tamper signature R and S halves */
    uint8_t bad_sig[64];
    memcpy(bad_sig, sig, 64);
    bad_sig[31] ^= 0x04;
    if (kira_ed25519_verify(pk, msg, 1, bad_sig) != 0) {
        fprintf(stderr, "FAIL: TV2 tampered R accepted\n");
        exit(1);
    }

    memcpy(bad_sig, sig, 64);
    bad_sig[32] ^= 0x01;
    if (kira_ed25519_verify(pk, msg, 1, bad_sig) != 0) {
        fprintf(stderr, "FAIL: TV2 tampered S accepted\n");
        exit(1);
    }

    /* Tamper public key */
    uint8_t bad_pk[32];
    memcpy(bad_pk, pk, 32);
    bad_pk[0] ^= 0x01;
    if (kira_ed25519_verify(bad_pk, msg, 1, sig) != 0) {
        fprintf(stderr, "FAIL: TV2 tampered pk accepted\n");
        exit(1);
    }
}

static void test_ota_package_and_malleability(void) {
    /* Simulate signing a KiraOS v2.1.0 .kira OTA package manifest */
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(0xA5 ^ (i * 13));
    }
    uint8_t pk[32], sig[64];
    kira_ed25519_derive_public(seed, pk);

    const char *manifest =
        "kira-pkg-v2.1.0|name=kira-kernel|ver=2.1.0-rc1|"
        "sha512=8e959b75dae313da8cf4f72814fc143f|arch=x86_64|channel=stable";
    size_t mlen = strlen(manifest);

    kira_ed25519_sign(seed, pk, (const uint8_t *)manifest, mlen, sig);
    if (kira_ed25519_verify(pk, (const uint8_t *)manifest, mlen, sig) != 1) {
        fprintf(stderr, "FAIL: OTA manifest verify failed\n");
        exit(1);
    }

    /* Reject non-canonical S == L */
    uint8_t non_canon_sig[64];
    memcpy(non_canon_sig, sig, 64);
    static const uint8_t sc_L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    memcpy(non_canon_sig + 32, sc_L, 32);
    if (kira_ed25519_verify(pk, (const uint8_t *)manifest, mlen, non_canon_sig) != 0) {
        fprintf(stderr, "FAIL: non-canonical S == L accepted\n");
        exit(1);
    }

    /* Reject S + L malleability */
    uint8_t malleable_sig[64];
    memcpy(malleable_sig, sig, 64);
    uint16_t carry = 0;
    for (int i = 0; i < 32; i++) {
        uint16_t sum = (uint16_t)malleable_sig[32 + i] + (uint16_t)sc_L[i] + carry;
        malleable_sig[32 + i] = (uint8_t)(sum & 0xffU);
        carry = sum >> 8;
    }
    if (kira_ed25519_verify(pk, (const uint8_t *)manifest, mlen, malleable_sig) != 0) {
        fprintf(stderr, "FAIL: malleable S + L accepted\n");
        exit(1);
    }

    /* Reject non-canonical y == p in pk */
    uint8_t bad_pk[32];
    memset(bad_pk, 0xff, 32);
    bad_pk[0]  = 0xed;
    bad_pk[31] = 0x7f;
    if (kira_ed25519_verify(bad_pk, (const uint8_t *)manifest, mlen, sig) != 0) {
        fprintf(stderr, "FAIL: non-canonical y == p public key accepted\n");
        exit(1);
    }
}


static void test_zero_pubkey_non_canonical_and_memzero(void) {
    /* 1. All-zero 32-byte public key rejection */
    uint8_t zero_pk[32];
    memset(zero_pk, 0, sizeof(zero_pk));

    uint8_t zero_sig[64];
    memset(zero_sig, 0, sizeof(zero_sig));
    if (kira_ed25519_verify(zero_pk, (const uint8_t *)"kiraos", 6, zero_sig) != 0) {
        fprintf(stderr, "FAIL: all-zero pk with all-zero sig accepted\n");
        exit(1);
    }

    /* Small-order forgery attempt: pk = {0} (order 4), R = identity {1,0,..}, S = 0.
     * Without explicit all-zero pk rejection, any message where k % 4 == 0 satisfies
     * [0]B == identity + [k]A and would verify! Test 0..255 single-byte messages. */
    uint8_t forged_sig[64];
    memset(forged_sig, 0, sizeof(forged_sig));
    forged_sig[0] = 0x01U; /* canonical encoding of identity point (0, 1) */
    for (int m = 0; m < 256; m++) {
        uint8_t msg_byte = (uint8_t)m;
        if (kira_ed25519_verify(zero_pk, &msg_byte, 1, forged_sig) != 0) {
            fprintf(stderr, "FAIL: all-zero pk small-order forgery accepted (msg=0x%02x)\n", m);
            exit(1);
        }
    }

    /* 2. Non-canonical S >= L rejection (RFC 8032 Section 5.1.7) */
    static const uint8_t sc_L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    uint8_t seed[32], pk[32], sig[64];
    for (int i = 0; i < 32; i++) {
        seed[i] = (uint8_t)(0x3Cu ^ (uint8_t)(i * 7));
    }
    const uint8_t msg[] = "rfc8032-canonical-s-check";
    size_t mlen = sizeof(msg) - 1U;
    kira_ed25519_derive_public(seed, pk);
    kira_ed25519_sign(seed, pk, msg, mlen, sig);
    if (kira_ed25519_verify(pk, msg, mlen, sig) != 1) {
        fprintf(stderr, "FAIL: baseline valid signature rejected\n");
        exit(1);
    }

    /* S == L */
    uint8_t bad_sig[64];
    memcpy(bad_sig, sig, 64);
    memcpy(bad_sig + 32, sc_L, 32);
    if (kira_ed25519_verify(pk, msg, mlen, bad_sig) != 0) {
        fprintf(stderr, "FAIL: non-canonical S == L accepted\n");
        exit(1);
    }

    /* S == L + 1 */
    memcpy(bad_sig, sig, 64);
    memcpy(bad_sig + 32, sc_L, 32);
    bad_sig[32] = (uint8_t)(bad_sig[32] + 1U); /* 0xed + 1 = 0xee, no carry */
    if (kira_ed25519_verify(pk, msg, mlen, bad_sig) != 0) {
        fprintf(stderr, "FAIL: non-canonical S == L + 1 accepted\n");
        exit(1);
    }

    /* S == 0xff..ff (> L) */
    memcpy(bad_sig, sig, 64);
    memset(bad_sig + 32, 0xff, 32);
    if (kira_ed25519_verify(pk, msg, mlen, bad_sig) != 0) {
        fprintf(stderr, "FAIL: non-canonical S == 0xff..ff accepted\n");
        exit(1);
    }

    /* 3. Volatile secret wipe via kira_ed25519_memzero() */
    uint8_t secret[64];
    for (size_t i = 0; i < sizeof(secret); i++) {
        secret[i] = (uint8_t)(0xA5u ^ (uint8_t)i);
    }

    /* Zero-length wipe must leave buffer intact */
    kira_ed25519_memzero(secret, 0);
    if (secret[0] != 0xA5u || secret[63] != (uint8_t)(0xA5u ^ 63u)) {
        fprintf(stderr, "FAIL: kira_ed25519_memzero(buf, 0) modified buffer\n");
        exit(1);
    }

    /* NULL pointer safety */
    kira_ed25519_memzero(NULL, 0);
    kira_ed25519_memzero(NULL, 32);

    /* Full wipe verified via volatile read */
    kira_ed25519_memzero(secret, sizeof(secret));
    volatile const uint8_t *vp = (volatile const uint8_t *)secret;
    for (size_t i = 0; i < sizeof(secret); i++) {
        if (vp[i] != 0U) {
            fprintf(stderr, "FAIL: kira_ed25519_memzero left non-zero byte at %zu\n", i);
            exit(1);
        }
    }
}

int main(void) {
    test_sha512_vectors();
    test_rfc8032_vector1();
    test_rfc8032_vector2();
    test_ota_package_and_malleability();
    test_zero_pubkey_non_canonical_and_memzero();

    printf("PASS: test_ed25519 (SHA-512 + RFC 8032 TV1/TV2 + OTA + zero-key/S>=L/memzero checks)\n");
    return 0;
}
