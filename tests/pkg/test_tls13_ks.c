#include "kira_tls13_ks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t max_len) {
    size_t hex_len = strlen(hex);
    if ((hex_len % 2u) != 0u || (hex_len / 2u) > max_len) {
        fprintf(stderr, "FAIL: invalid hex vector length\n");
        exit(1);
    }
    for (size_t i = 0; i < hex_len / 2u; ++i) {
        int hi = hex_nibble(hex[2u * i]);
        int lo = hex_nibble(hex[2u * i + 1u]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "FAIL: invalid hex character\n");
            exit(1);
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return hex_len / 2u;
}

static void assert_bytes_eq(const char *name,
                            const uint8_t *got,
                            const char *expected_hex,
                            size_t len) {
    uint8_t expected[128];
    size_t exp_len = hex_to_bytes(expected_hex, expected, sizeof(expected));
    if (exp_len != len || memcmp(got, expected, len) != 0) {
        fprintf(stderr, "FAIL: %s mismatch\n  got:      ", name);
        for (size_t i = 0; i < len; ++i) {
            fprintf(stderr, "%02x", got[i]);
        }
        fprintf(stderr, "\n  expected: %s\n", expected_hex);
        exit(1);
    }
}

static void test_rfc5869_case1(void) {
    /* RFC 5869 Appendix A.1: Basic test case with SHA-256 */
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    uint8_t prk[KIRA_TLS13_HASH_LEN];
    uint8_t okm[42];

    hex_to_bytes("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, sizeof(ikm));
    hex_to_bytes("000102030405060708090a0b0c", salt, sizeof(salt));
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));

    if (kira_tls13_hkdf_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk) != 0) {
        fprintf(stderr, "FAIL: hkdf_extract returned error\n");
        exit(1);
    }
    assert_bytes_eq("RFC 5869 A.1 PRK", prk,
                    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                    sizeof(prk));

    if (kira_tls13_hkdf_expand(prk, sizeof(prk), info, sizeof(info),
                               okm, sizeof(okm)) != 0) {
        fprintf(stderr, "FAIL: hkdf_expand returned error\n");
        exit(1);
    }
    assert_bytes_eq("RFC 5869 A.1 OKM", okm,
                    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                    "34007208d5b887185865",
                    sizeof(okm));
}

static void test_rfc8448_section3(void) {
    /* RFC 8448 Section 3: Simple 1-RTT Handshake */
    uint8_t zero_ikm[KIRA_TLS13_HASH_LEN];
    memset(zero_ikm, 0, sizeof(zero_ikm));

    /* 1. Early Secret = HKDF-Extract(0, 0) */
    uint8_t early_secret[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_hkdf_extract(NULL, 0, zero_ikm, sizeof(zero_ikm), early_secret) != 0) {
        fprintf(stderr, "FAIL: early_secret extract failed\n");
        exit(1);
    }
    assert_bytes_eq("RFC 8448 Sec 3 Early Secret", early_secret,
                    "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a",
                    sizeof(early_secret));

    uint8_t early_secret_helper[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_early_secret(NULL, 0, early_secret_helper) != 0 ||
        memcmp(early_secret, early_secret_helper, KIRA_TLS13_HASH_LEN) != 0) {
        fprintf(stderr, "FAIL: early_secret helper mismatch\n");
        exit(1);
    }

    /* 2. Derived Secret = Derive-Secret(early_secret, "derived", "") */
    uint8_t derived_secret[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_derive_secret(early_secret, "derived", NULL, 0, derived_secret) != 0) {
        fprintf(stderr, "FAIL: derive_secret(\"derived\") failed\n");
        exit(1);
    }
    assert_bytes_eq("RFC 8448 Sec 3 Derived Secret", derived_secret,
                    "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba",
                    sizeof(derived_secret));

    /* 3. Handshake Secret = HKDF-Extract(derived_secret, (EC)DHE) from RFC 8448 Sec 3 */
    uint8_t ecdhe[32];
    hex_to_bytes("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d",
                 ecdhe, sizeof(ecdhe));
    uint8_t handshake_secret[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_handshake_secret(early_secret, ecdhe, sizeof(ecdhe),
                                    handshake_secret) != 0) {
        fprintf(stderr, "FAIL: handshake_secret failed\n");
        exit(1);
    }
    assert_bytes_eq("RFC 8448 Sec 3 Handshake Secret", handshake_secret,
                    "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac",
                    sizeof(handshake_secret));

    /* 4. Server Handshake Traffic Key/IV from RFC 8448 Sec 3 */
    uint8_t server_hs_traffic_secret[KIRA_TLS13_HASH_LEN];
    hex_to_bytes("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
                 server_hs_traffic_secret, sizeof(server_hs_traffic_secret));

    uint8_t key[16];
    uint8_t iv[12];
    if (kira_tls13_derive_traffic_keys(server_hs_traffic_secret,
                                       sizeof(key), sizeof(iv),
                                       key, iv) != 0) {
        fprintf(stderr, "FAIL: derive_traffic_keys failed\n");
        exit(1);
    }
    assert_bytes_eq("RFC 8448 Sec 3 Server HS Write Key", key,
                    "3fce516009c21727d0f2e4e86ee403bc",
                    sizeof(key));
    assert_bytes_eq("RFC 8448 Sec 3 Server HS Write IV", iv,
                    "5d313eb2671276ee13000b30",
                    sizeof(iv));

    /* 5. Server Finished Key from RFC 8448 Sec 3 */
    uint8_t server_finished_key[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_finished_key(server_hs_traffic_secret, server_finished_key) != 0) {
        fprintf(stderr, "FAIL: finished_key failed\n");
        exit(1);
    }
    assert_bytes_eq("RFC 8448 Sec 3 Server Finished Key", server_finished_key,
                    "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",
                    sizeof(server_finished_key));

    /* 6. Master Secret from RFC 8448 Sec 3 */
    uint8_t master_secret[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_master_secret(handshake_secret, master_secret) != 0) {
        fprintf(stderr, "FAIL: master_secret failed\n");
        exit(1);
    }
    assert_bytes_eq("RFC 8448 Sec 3 Master Secret", master_secret,
                    "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
                    sizeof(master_secret));
}

static void test_error_handling(void) {
    uint8_t secret[KIRA_TLS13_HASH_LEN];
    uint8_t out[32];
    memset(secret, 0x42, sizeof(secret));

    if (kira_tls13_hkdf_expand_label(secret, "", NULL, 0, out, sizeof(out)) == 0) {
        fprintf(stderr, "FAIL: empty label should fail\n");
        exit(1);
    }
    if (kira_tls13_hkdf_expand_label(secret, "key", NULL, 1, out, sizeof(out)) == 0) {
        fprintf(stderr, "FAIL: NULL context with non-zero len should fail\n");
        exit(1);
    }
    if (kira_tls13_hkdf_expand_label(secret, "key", out, 256, out, sizeof(out)) == 0) {
        fprintf(stderr, "FAIL: context > 255 bytes should fail\n");
        exit(1);
    }
    if (kira_tls13_derive_traffic_keys(secret, 0, 12, out, out) == 0) {
        fprintf(stderr, "FAIL: zero key_len should fail\n");
        exit(1);
    }
    if (kira_tls13_hkdf_expand(secret, 16, NULL, 0, out, sizeof(out)) == 0) {
        fprintf(stderr, "FAIL: short PRK should fail\n");
        exit(1);
    }
    if (kira_tls13_finished_mac(NULL, secret, out) == 0 ||
        kira_tls13_finished_mac(secret, NULL, out) == 0 ||
        kira_tls13_finished_mac(secret, secret, NULL) == 0) {
        fprintf(stderr, "FAIL: finished_mac NULL arg should fail\n");
        exit(1);
    }
    if (kira_tls13_finished_verify(NULL, secret, out) == 0 ||
        kira_tls13_finished_verify(secret, NULL, out) == 0 ||
        kira_tls13_finished_verify(secret, secret, NULL) == 0) {
        fprintf(stderr, "FAIL: finished_verify NULL arg should fail\n");
        exit(1);
    }
}

static void test_ks_zeroize(void) {
    kira_tls13_ks_t ks;
    memset(&ks, 0xA5, sizeof(ks));

    /* Populate real derived secrets into the struct as well */
    uint8_t ecdhe[32];
    hex_to_bytes("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d",
                 ecdhe, sizeof(ecdhe));
    if (kira_tls13_early_secret(NULL, 0, ks.early_secret) != 0 ||
        kira_tls13_handshake_secret(ks.early_secret, ecdhe, sizeof(ecdhe),
                                    ks.handshake_secret) != 0 ||
        kira_tls13_master_secret(ks.handshake_secret, ks.master_secret) != 0 ||
        kira_tls13_finished_key(ks.handshake_secret, ks.server_finished_key) != 0) {
        fprintf(stderr, "FAIL: populating kira_tls13_ks_t failed\n");
        exit(1);
    }
    kira_tls13_sha256_init(&ks.transcript);
    kira_tls13_sha256_update(&ks.transcript, ecdhe, sizeof(ecdhe));

    /* NULL call must be a safe no-op */
    kira_tls13_ks_zeroize(NULL);

    /* Zeroize and verify every single byte of the struct is 0x00 */
    kira_tls13_ks_zeroize(&ks);
    const volatile uint8_t *raw = (const volatile uint8_t *)&ks;
    for (size_t i = 0; i < sizeof(ks); ++i) {
        if (raw[i] != 0u) {
            fprintf(stderr, "FAIL: kira_tls13_ks_zeroize left non-zero byte 0x%02x at offset %zu\n",
                    (unsigned)raw[i], i);
            exit(1);
        }
    }
}

static void test_finished_verify_and_tamper(void) {
    uint8_t server_finished_key[KIRA_TLS13_HASH_LEN];
    uint8_t transcript_hash[KIRA_TLS13_HASH_LEN];
    uint8_t verify_data[KIRA_TLS13_HASH_LEN];
    uint8_t tampered[KIRA_TLS13_HASH_LEN];

    /* RFC 8448 Section 3 Server Finished Key */
    hex_to_bytes("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8",
                 server_finished_key, sizeof(server_finished_key));
    /* Deterministic handshake transcript hash */
    static const uint8_t handshake_msgs[] = "kiraos-tls13-handshake-transcript";
    kira_tls13_sha256(handshake_msgs, sizeof(handshake_msgs) - 1u, transcript_hash);

    if (kira_tls13_finished_mac(server_finished_key, transcript_hash, verify_data) != 0) {
        fprintf(stderr, "FAIL: finished_mac failed\n");
        exit(1);
    }
    if (kira_tls13_finished_verify(server_finished_key, transcript_hash, verify_data) != 0) {
        fprintf(stderr, "FAIL: valid Finished verify_data rejected\n");
        exit(1);
    }

    /* Verify every single 1-bit flip across all 256 bits is rejected */
    for (size_t byte_idx = 0; byte_idx < KIRA_TLS13_HASH_LEN; ++byte_idx) {
        for (unsigned bit = 0; bit < 8u; ++bit) {
            memcpy(tampered, verify_data, sizeof(tampered));
            tampered[byte_idx] ^= (uint8_t)(1u << bit);
            if (kira_tls13_finished_verify(server_finished_key, transcript_hash, tampered) == 0) {
                fprintf(stderr,
                        "FAIL: 1-bit tampered Finished MAC accepted at byte %zu bit %u\n",
                        byte_idx, bit);
                exit(1);
            }
        }
    }
}

static void test_w18_zeroize_and_ct_verify_regression(void) {
    kira_tls13_ks_t ks;
    memset(&ks, 0x5Au, sizeof(ks));

    uint8_t shared[KIRA_TLS13_HASH_LEN];
    memset(shared, 0x3Cu, sizeof(shared));
    if (kira_tls13_early_secret(NULL, 0u, ks.early_secret) != 0 ||
        kira_tls13_handshake_secret(ks.early_secret, shared, sizeof(shared),
                                    ks.handshake_secret) != 0 ||
        kira_tls13_master_secret(ks.handshake_secret, ks.master_secret) != 0 ||
        kira_tls13_derive_secret(ks.handshake_secret, "c hs traffic",
                                 shared, sizeof(shared),
                                 ks.client_hs_traffic_secret) != 0 ||
        kira_tls13_derive_secret(ks.handshake_secret, "s hs traffic",
                                 shared, sizeof(shared),
                                 ks.server_hs_traffic_secret) != 0 ||
        kira_tls13_derive_secret(ks.master_secret, "c ap traffic",
                                 shared, sizeof(shared),
                                 ks.client_app_traffic_secret) != 0 ||
        kira_tls13_derive_secret(ks.master_secret, "s ap traffic",
                                 shared, sizeof(shared),
                                 ks.server_app_traffic_secret) != 0 ||
        kira_tls13_finished_key(ks.client_hs_traffic_secret,
                                ks.client_finished_key) != 0 ||
        kira_tls13_finished_key(ks.server_hs_traffic_secret,
                                ks.server_finished_key) != 0) {
        fprintf(stderr, "FAIL: full key schedule population failed\n");
        exit(1);
    }

    uint8_t transcript_hash[KIRA_TLS13_HASH_LEN];
    uint8_t mac[KIRA_TLS13_HASH_LEN];
    uint8_t bad_mac[KIRA_TLS13_HASH_LEN];
    kira_tls13_sha256(shared, sizeof(shared), transcript_hash);
    if (kira_tls13_finished_mac(ks.client_finished_key, transcript_hash, mac) != 0 ||
        kira_tls13_finished_verify(ks.client_finished_key, transcript_hash, mac) != 0) {
        fprintf(stderr, "FAIL: client finished_verify valid MAC failed\n");
        exit(1);
    }

    /* Boundary byte diffs (first byte, last byte, all-zero, all-0xFF) */
    memset(bad_mac, 0x00, sizeof(bad_mac));
    if (kira_tls13_finished_verify(ks.client_finished_key, transcript_hash, bad_mac) == 0) {
        fprintf(stderr, "FAIL: all-zero Finished MAC accepted\n");
        exit(1);
    }
    memset(bad_mac, 0xFF, sizeof(bad_mac));
    if (kira_tls13_finished_verify(ks.client_finished_key, transcript_hash, bad_mac) == 0) {
        fprintf(stderr, "FAIL: all-0xFF Finished MAC accepted\n");
        exit(1);
    }
    memcpy(bad_mac, mac, sizeof(bad_mac));
    bad_mac[0] ^= 0x80u;
    if (kira_tls13_finished_verify(ks.client_finished_key, transcript_hash, bad_mac) == 0) {
        fprintf(stderr, "FAIL: first-byte diff Finished MAC accepted\n");
        exit(1);
    }
    memcpy(bad_mac, mac, sizeof(bad_mac));
    bad_mac[KIRA_TLS13_HASH_LEN - 1u] ^= 0x01u;
    if (kira_tls13_finished_verify(ks.client_finished_key, transcript_hash, bad_mac) == 0) {
        fprintf(stderr, "FAIL: last-byte diff Finished MAC accepted\n");
        exit(1);
    }

    /* Traffic secret update produces distinct secret */
    uint8_t next_app[KIRA_TLS13_HASH_LEN];
    if (kira_tls13_update_traffic_secret(ks.client_app_traffic_secret, next_app) != 0 ||
        memcmp(next_app, ks.client_app_traffic_secret, KIRA_TLS13_HASH_LEN) == 0) {
        fprintf(stderr, "FAIL: traffic secret update failed or unchanged\n");
        exit(1);
    }

    /* Full struct zeroization with compiler barrier under -O2 */
    kira_tls13_ks_zeroize(&ks);
    const volatile uint8_t *raw = (const volatile uint8_t *)&ks;
    for (size_t i = 0; i < sizeof(ks); ++i) {
        if (raw[i] != 0u) {
            fprintf(stderr, "FAIL: w18 full ks_zeroize left non-zero byte at %zu\n", i);
            exit(1);
        }
    }
}

int main(void) {
    test_rfc5869_case1();
    test_rfc8448_section3();
    test_error_handling();
    test_ks_zeroize();
    test_finished_verify_and_tamper();
    test_w18_zeroize_and_ct_verify_regression();
    printf("PASS: test_tls13_ks (RFC 5869 A.1 + RFC 8448 Sec 3 + ks_zeroize + Finished CT verify/256-bit tamper + W18 regressions verified)\n");
    return 0;
}
