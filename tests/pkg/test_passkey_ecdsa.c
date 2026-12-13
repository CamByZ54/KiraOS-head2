#include "kira_passkey_ecdsa.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                          \
        }                                                                      \
    } while (0)

/* NIST P-256 curve order N */
static const uint8_t k_n[32] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0xBCu, 0xE6u, 0xFAu, 0xADu, 0xA7u, 0x17u, 0x9Eu, 0x84u,
    0xF3u, 0xB9u, 0xCAu, 0xC2u, 0xFCu, 0x63u, 0x25u, 0x51u
};

/* NIST P-256 field prime p */
static const uint8_t k_p[32] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x00u, 0x01u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
};

/* NIST P-256 generator G = (Gx, Gy) */
static const uint8_t k_gx[32] = {
    0x6Bu, 0x17u, 0xD1u, 0xF2u, 0xE1u, 0x2Cu, 0x42u, 0x47u,
    0xF8u, 0xBCu, 0xE6u, 0xE5u, 0x63u, 0xA4u, 0x40u, 0xF2u,
    0x77u, 0x03u, 0x7Du, 0x81u, 0x2Du, 0xEBu, 0x33u, 0xA0u,
    0xF4u, 0xA1u, 0x39u, 0x45u, 0xD8u, 0x98u, 0xC2u, 0x96u
};

static const uint8_t k_gy[32] = {
    0x4Fu, 0xE3u, 0x42u, 0xE2u, 0xFEu, 0x1Au, 0x7Fu, 0x9Bu,
    0x8Eu, 0xE7u, 0xEBu, 0x4Au, 0x7Cu, 0x0Fu, 0x9Eu, 0x16u,
    0x2Bu, 0xCEu, 0x33u, 0x57u, 0x6Bu, 0x31u, 0x5Eu, 0xCEu,
    0xCBu, 0xB6u, 0x40u, 0x68u, 0x37u, 0xBFu, 0x51u, 0xF5u
};

static int test_der_roundtrips(void) {
    /* 1. Minimal signature: r = 1, s = 1 (8 bytes DER) */
    uint8_t raw_min[64];
    memset(raw_min, 0, sizeof(raw_min));
    raw_min[31] = 0x01u;
    raw_min[63] = 0x01u;

    uint8_t der[KIRA_PKECDSA_DER_MAX_LEN];
    size_t der_len = 0;
    CHECK(kira_pkecdsa_raw64_to_der(raw_min, der, sizeof(der), &der_len) == KIRA_PKECDSA_OK);
    CHECK(der_len == KIRA_PKECDSA_DER_MIN_LEN);

    const uint8_t expected_min[8] = {0x30u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u};
    CHECK(memcmp(der, expected_min, sizeof(expected_min)) == 0);

    uint8_t decoded[64];
    CHECK(kira_pkecdsa_der_to_raw64(der, der_len, decoded) == KIRA_PKECDSA_OK);
    CHECK(memcmp(decoded, raw_min, 64u) == 0);

    /* 2. Maximal signature: r = N - 1, s = N - 1 (72 bytes DER, both need 0x00 sign pad) */
    uint8_t raw_max[64];
    memcpy(raw_max, k_n, 32u);
    raw_max[31] -= 1u;
    memcpy(raw_max + 32u, k_n, 32u);
    raw_max[63] -= 1u;

    CHECK(kira_pkecdsa_raw64_to_der(raw_max, der, sizeof(der), &der_len) == KIRA_PKECDSA_OK);
    CHECK(der_len == KIRA_PKECDSA_DER_MAX_LEN);
    CHECK(der[0] == 0x30u && der[1] == 70u);
    CHECK(der[2] == 0x02u && der[3] == 33u && der[4] == 0x00u && der[5] == 0xFFu);
    CHECK(der[37] == 0x02u && der[38] == 33u && der[39] == 0x00u && der[40] == 0xFFu);

    CHECK(kira_pkecdsa_der_to_raw64(der, der_len, decoded) == KIRA_PKECDSA_OK);
    CHECK(memcmp(decoded, raw_max, 64u) == 0);

    /* 3. Mixed lengths: 16-byte r (MSB=0x80 -> padded to 17) & 32-byte s (MSB=0x7F -> unpadded) */
    uint8_t raw_mix[64];
    memset(raw_mix, 0, sizeof(raw_mix));
    raw_mix[16] = 0x80u;
    raw_mix[31] = 0xAAu;
    raw_mix[32] = 0x7Fu;
    raw_mix[63] = 0x55u;

    CHECK(kira_pkecdsa_raw64_to_der(raw_mix, der, sizeof(der), &der_len) == KIRA_PKECDSA_OK);
    CHECK(der_len == (2u + (2u + 17u) + (2u + 32u)));
    CHECK(kira_pkecdsa_der_to_raw64(der, der_len, decoded) == KIRA_PKECDSA_OK);
    CHECK(memcmp(decoded, raw_mix, 64u) == 0);

    /* 4. Buffer too small reports exact required size */
    size_t req_len = 0;
    CHECK(kira_pkecdsa_raw64_to_der(raw_max, der, 71u, &req_len) == KIRA_PKECDSA_ERR_BUFFER_TOO_SMALL);
    CHECK(req_len == 72u);

    return 0;
}

static int test_der_strict_rejections(void) {
    uint8_t out[64];
    memset(out, 0xA5, sizeof(out));

    /* Null arguments */
    CHECK(kira_pkecdsa_der_to_raw64(NULL, 8u, out) == KIRA_PKECDSA_ERR_INVALID_ARG);
    const uint8_t valid_min[8] = {0x30u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(valid_min, 8u, NULL) == KIRA_PKECDSA_ERR_INVALID_ARG);

    /* Truncated inputs */
    CHECK(kira_pkecdsa_der_to_raw64(valid_min, 0u, out) == KIRA_PKECDSA_ERR_TRUNCATED);
    CHECK(kira_pkecdsa_der_to_raw64(valid_min, 1u, out) == KIRA_PKECDSA_ERR_TRUNCATED);
    CHECK(kira_pkecdsa_der_to_raw64(valid_min, 7u, out) == KIRA_PKECDSA_ERR_TRUNCATED);

    /* Bad outer / inner tags */
    const uint8_t bad_seq_tag[8] = {0x31u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(bad_seq_tag, sizeof(bad_seq_tag), out) == KIRA_PKECDSA_ERR_BAD_TAG);

    const uint8_t bad_int_tag[8] = {0x30u, 0x06u, 0x03u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(bad_int_tag, sizeof(bad_int_tag), out) == KIRA_PKECDSA_ERR_BAD_TAG);

    /* Non-minimal outer length (long form 0x81 0x06) and indefinite length (0x80) */
    const uint8_t long_seq_len[9] = {0x30u, 0x81u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(long_seq_len, sizeof(long_seq_len), out) == KIRA_PKECDSA_ERR_NON_MINIMAL_LEN);

    const uint8_t indef_seq_len[10] = {0x30u, 0x80u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u, 0x00u, 0x00u};
    CHECK(kira_pkecdsa_der_to_raw64(indef_seq_len, sizeof(indef_seq_len), out) == KIRA_PKECDSA_ERR_NON_MINIMAL_LEN);

    /* Non-minimal inner INTEGER length (0x81 0x01) */
    const uint8_t long_int_len[9] = {0x30u, 0x07u, 0x02u, 0x81u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(long_int_len, sizeof(long_int_len), out) == KIRA_PKECDSA_ERR_NON_MINIMAL_LEN);

    /* Zero-length INTEGER */
    const uint8_t empty_int[7] = {0x30u, 0x05u, 0x02u, 0x00u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(empty_int, sizeof(empty_int), out) == KIRA_PKECDSA_ERR_BAD_INTEGER);

    /* Missing leading 0x00 on high-bit-set integer (negative DER integer) */
    const uint8_t neg_r[8] = {0x30u, 0x06u, 0x02u, 0x01u, 0x80u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(neg_r, sizeof(neg_r), out) == KIRA_PKECDSA_ERR_BAD_INTEGER);

    const uint8_t neg_s[8] = {0x30u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0xFFu};
    CHECK(kira_pkecdsa_der_to_raw64(neg_s, sizeof(neg_s), out) == KIRA_PKECDSA_ERR_BAD_INTEGER);

    /* Unnecessary leading zero (0x00 followed by byte with MSB == 0) */
    const uint8_t extra_zero_r[9] = {0x30u, 0x07u, 0x02u, 0x02u, 0x00u, 0x7Fu, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(extra_zero_r, sizeof(extra_zero_r), out) == KIRA_PKECDSA_ERR_BAD_INTEGER);

    const uint8_t double_zero[9] = {0x30u, 0x07u, 0x02u, 0x02u, 0x00u, 0x00u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(double_zero, sizeof(double_zero), out) == KIRA_PKECDSA_ERR_BAD_INTEGER);

    /* Zero r or zero s */
    const uint8_t zero_r[8] = {0x30u, 0x06u, 0x02u, 0x01u, 0x00u, 0x02u, 0x01u, 0x01u};
    CHECK(kira_pkecdsa_der_to_raw64(zero_r, sizeof(zero_r), out) == KIRA_PKECDSA_ERR_SCALAR_ZERO);

    const uint8_t zero_s[8] = {0x30u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x00u};
    CHECK(kira_pkecdsa_der_to_raw64(zero_s, sizeof(zero_s), out) == KIRA_PKECDSA_ERR_SCALAR_ZERO);

    /* r == N and s == N in DER */
    uint8_t der_r_eq_n[40];
    der_r_eq_n[0] = 0x30u;
    der_r_eq_n[1] = 38u;
    der_r_eq_n[2] = 0x02u;
    der_r_eq_n[3] = 33u;
    der_r_eq_n[4] = 0x00u;
    memcpy(der_r_eq_n + 5u, k_n, 32u);
    der_r_eq_n[37] = 0x02u;
    der_r_eq_n[38] = 1u;
    der_r_eq_n[39] = 0x01u;
    CHECK(kira_pkecdsa_der_to_raw64(der_r_eq_n, sizeof(der_r_eq_n), out) == KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE);

    /* 33 significant bytes (value >= 2^256 > N) */
    uint8_t der_33_sig[40];
    der_33_sig[0] = 0x30u;
    der_33_sig[1] = 38u;
    der_33_sig[2] = 0x02u;
    der_33_sig[3] = 33u;
    der_33_sig[4] = 0x01u;
    memset(der_33_sig + 5u, 0x00u, 32u);
    der_33_sig[37] = 0x02u;
    der_33_sig[38] = 1u;
    der_33_sig[39] = 0x01u;
    CHECK(kira_pkecdsa_der_to_raw64(der_33_sig, sizeof(der_33_sig), out) == KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE);

    /* Trailing byte after outer SEQUENCE */
    const uint8_t trailing_after[9] = {0x30u, 0x06u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u, 0x00u};
    CHECK(kira_pkecdsa_der_to_raw64(trailing_after, sizeof(trailing_after), out) == KIRA_PKECDSA_ERR_TRAILING_DATA);

    /* Extra element inside outer SEQUENCE */
    const uint8_t trailing_inside[11] = {
        0x30u, 0x09u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u, 0x02u, 0x01u, 0x01u
    };
    CHECK(kira_pkecdsa_der_to_raw64(trailing_inside, sizeof(trailing_inside), out) == KIRA_PKECDSA_ERR_TRAILING_DATA);

    /* Verify failed decode calls did not clobber out buffer */
    for (size_t i = 0; i < 64u; ++i) {
        CHECK(out[i] == 0xA5u);
    }

    /* Encoder rejects zero and >= N scalars */
    uint8_t bad_raw[64];
    uint8_t der[KIRA_PKECDSA_DER_MAX_LEN];
    size_t der_len = 0;

    memset(bad_raw, 0, sizeof(bad_raw));
    bad_raw[63] = 0x01u;
    CHECK(kira_pkecdsa_raw64_to_der(bad_raw, der, sizeof(der), &der_len) == KIRA_PKECDSA_ERR_SCALAR_ZERO);

    memset(bad_raw, 0, sizeof(bad_raw));
    bad_raw[31] = 0x01u;
    memcpy(bad_raw + 32u, k_n, 32u);
    CHECK(kira_pkecdsa_raw64_to_der(bad_raw, der, sizeof(der), &der_len) == KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE);

    return 0;
}

static int test_low_s_normalization(void) {
    uint8_t raw[64];
    memset(raw, 0, sizeof(raw));
    raw[31] = 0x05u;
    memcpy(raw + 32u, k_n, 32u);
    raw[63] -= 1u; /* s = N - 1 (high-S) */

    CHECK(!kira_pkecdsa_is_low_s(raw));
    bool was_high = false;
    CHECK(kira_pkecdsa_normalize_low_s(raw, &was_high) == KIRA_PKECDSA_OK);
    CHECK(was_high);
    CHECK(kira_pkecdsa_is_low_s(raw));

    /* N - (N - 1) == 1 */
    for (size_t i = 32u; i < 63u; ++i) {
        CHECK(raw[i] == 0x00u);
    }
    CHECK(raw[63] == 0x01u);

    /* Calling again leaves low-S unchanged */
    CHECK(kira_pkecdsa_normalize_low_s(raw, &was_high) == KIRA_PKECDSA_OK);
    CHECK(!was_high);
    return 0;
}

static int test_cose_key_validation(void) {
    /* Valid ES256 (EC2 / P-256) with NIST generator G */
    kira_pkecdsa_cose_key_t es256 = {
        .kty = KIRA_PKECDSA_COSE_KTY_EC2,
        .alg = KIRA_PKECDSA_COSE_ALG_ES256,
        .crv = KIRA_PKECDSA_COSE_CRV_P256,
        .x = k_gx,
        .x_len = 32u,
        .y = k_gy,
        .y_len = 32u
    };
    CHECK(kira_pkecdsa_validate_cose_key(&es256) == KIRA_PKECDSA_OK);
    CHECK(kira_pkecdsa_p256_point_on_curve(k_gx, k_gy));

    uint8_t uncomp[KIRA_PKECDSA_UNCOMPRESSED_PUBKEY_LEN];
    CHECK(kira_pkecdsa_cose_key_to_uncompressed_p256(&es256, uncomp) == KIRA_PKECDSA_OK);
    CHECK(uncomp[0] == 0x04u);
    CHECK(memcmp(uncomp + 1u, k_gx, 32u) == 0);
    CHECK(memcmp(uncomp + 33u, k_gy, 32u) == 0);

    /* Off-curve point rejected by point_on_curve, validate_cose_key, and uncompressed exporter (RFC-W17-T1-B) */
    uint8_t bad_gy[32];
    memcpy(bad_gy, k_gy, 32u);
    bad_gy[31] ^= 0x01u;
    CHECK(!kira_pkecdsa_p256_point_on_curve(k_gx, bad_gy));
    kira_pkecdsa_cose_key_t off_curve = es256;
    off_curve.y = bad_gy;
    CHECK(kira_pkecdsa_validate_cose_key(&off_curve) == KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE);
    CHECK(kira_pkecdsa_cose_key_to_uncompressed_p256(&off_curve, uncomp) == KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE);

    uint8_t one_coord[32];
    memset(one_coord, 0, sizeof(one_coord));
    one_coord[31] = 0x01u;
    kira_pkecdsa_cose_key_t off_curve_11 = es256;
    off_curve_11.x = one_coord;
    off_curve_11.y = one_coord;
    CHECK(kira_pkecdsa_validate_cose_key(&off_curve_11) == KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE);

    /* Invalid ES256 descriptor cases */
    kira_pkecdsa_cose_key_t bad = es256;
    bad.kty = KIRA_PKECDSA_COSE_KTY_OKP;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    bad = es256;
    bad.crv = KIRA_PKECDSA_COSE_CRV_ED25519;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    bad = es256;
    bad.x_len = 31u;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    bad = es256;
    bad.y = NULL;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    bad = es256;
    bad.x = k_p; /* x == p (out of field range) */
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    /* Valid EdDSA (OKP / Ed25519) */
    uint8_t ed_pub[32];
    for (size_t i = 0; i < 32u; ++i) {
        ed_pub[i] = (uint8_t)(0x10u + i);
    }
    kira_pkecdsa_cose_key_t eddsa = {
        .kty = KIRA_PKECDSA_COSE_KTY_OKP,
        .alg = KIRA_PKECDSA_COSE_ALG_EDDSA,
        .crv = KIRA_PKECDSA_COSE_CRV_ED25519,
        .x = ed_pub,
        .x_len = 32u,
        .y = NULL,
        .y_len = 0u
    };
    CHECK(kira_pkecdsa_validate_cose_key(&eddsa) == KIRA_PKECDSA_OK);

    /* Invalid EdDSA descriptor cases */
    bad = eddsa;
    bad.kty = KIRA_PKECDSA_COSE_KTY_EC2;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    bad = eddsa;
    bad.crv = KIRA_PKECDSA_COSE_CRV_P256;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    bad = eddsa;
    bad.y = k_gy;
    bad.y_len = 32u;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    uint8_t zeros[32];
    memset(zeros, 0, sizeof(zeros));
    bad = eddsa;
    bad.x = zeros;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_INVALID_COSE_KEY);

    /* Unsupported COSE algorithm (e.g. RS256 = -257) */
    bad = es256;
    bad.alg = -257;
    CHECK(kira_pkecdsa_validate_cose_key(&bad) == KIRA_PKECDSA_ERR_UNSUPPORTED_COSE_ALG);
    CHECK(kira_pkecdsa_validate_cose_key(NULL) == KIRA_PKECDSA_ERR_INVALID_ARG);
    CHECK(kira_pkecdsa_strerror(KIRA_PKECDSA_OK) != NULL);

    return 0;
}

int main(void) {
    if (test_der_roundtrips() != 0) {
        return 1;
    }
    if (test_der_strict_rejections() != 0) {
        return 1;
    }
    if (test_low_s_normalization() != 0) {
        return 1;
    }
    if (test_cose_key_validation() != 0) {
        return 1;
    }

    printf("PASS: test_passkey_ecdsa (%d checks passed)\n", g_checks);
    return 0;
}
