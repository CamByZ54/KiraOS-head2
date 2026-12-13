#include "kira_passkey_ecdsa.h"

#include <string.h>

/* ASN.1 DER universal tags */
#define KIRA_PKECDSA_TAG_INTEGER  0x02u
#define KIRA_PKECDSA_TAG_SEQUENCE 0x30u

/*
 * NIST P-256 (secp256r1) curve order N:
 *   0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
 */
static const uint8_t k_p256_n[KIRA_PKECDSA_SCALAR_LEN] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0xBCu, 0xE6u, 0xFAu, 0xADu, 0xA7u, 0x17u, 0x9Eu, 0x84u,
    0xF3u, 0xB9u, 0xCAu, 0xC2u, 0xFCu, 0x63u, 0x25u, 0x51u
};

/*
 * floor(N / 2):
 *   0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8
 */
static const uint8_t k_p256_half_n[KIRA_PKECDSA_SCALAR_LEN] = {
    0x7Fu, 0xFFu, 0xFFu, 0xFFu, 0x80u, 0x00u, 0x00u, 0x00u,
    0x7Fu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0xDEu, 0x73u, 0x7Du, 0x56u, 0xD3u, 0x8Bu, 0xCFu, 0x42u,
    0x79u, 0xDCu, 0xE5u, 0x61u, 0x7Eu, 0x31u, 0x92u, 0xA8u
};

/*
 * NIST P-256 (secp256r1) field prime p:
 *   0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
 */
static const uint8_t k_p256_p[KIRA_PKECDSA_SCALAR_LEN] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x00u, 0x01u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
};

/*
 * NIST P-256 (secp256r1) curve parameter b:
 *   0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
 */
static const uint8_t k_p256_b[KIRA_PKECDSA_SCALAR_LEN] = {
    0x5Au, 0xC6u, 0x35u, 0xD8u, 0xAAu, 0x3Au, 0x93u, 0xE7u,
    0xB3u, 0xEBu, 0xBDu, 0x55u, 0x76u, 0x98u, 0x86u, 0xBCu,
    0x65u, 0x1Du, 0x06u, 0xB0u, 0xCCu, 0x53u, 0xB0u, 0xF6u,
    0x3Bu, 0xCEu, 0x3Cu, 0x3Eu, 0x27u, 0xD2u, 0x60u, 0x4Bu
};

static bool bytes_are_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0u;
    for (size_t i = 0; i < len; ++i) {
        acc |= buf[i];
    }
    return acc == 0u;
}

static int cmp_be256(const uint8_t a[32], const uint8_t b[32]) {
    for (size_t i = 0; i < 32u; ++i) {
        if (a[i] < b[i]) {
            return -1;
        }
        if (a[i] > b[i]) {
            return 1;
        }
    }
    return 0;
}

/* Computes out = a - b (mod 2^256), returning borrow (0 or 1). */
static uint32_t sub_be256(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint32_t borrow = 0u;
    for (int i = 31; i >= 0; --i) {
        uint32_t ai = (uint32_t)a[i];
        uint32_t bi = (uint32_t)b[i] + borrow;
        if (ai < bi) {
            out[i] = (uint8_t)(256u + ai - bi);
            borrow = 1u;
        } else {
            out[i] = (uint8_t)(ai - bi);
            borrow = 0u;
        }
    }
    return borrow;
}

/* Computes out = a + b (mod 2^256), returning carry (0 or 1). */
static uint32_t add_be256(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint32_t carry = 0u;
    for (int i = 31; i >= 0; --i) {
        uint32_t sum = (uint32_t)a[i] + (uint32_t)b[i] + carry;
        out[i] = (uint8_t)(sum & 0xFFu);
        carry = sum >> 8u;
    }
    return carry;
}

/* Field arithmetic over F_p for NIST P-256 (inputs must be < p) */
static void fp_add(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint8_t sum[32];
    uint32_t carry = add_be256(a, b, sum);
    if (carry != 0u || cmp_be256(sum, k_p256_p) >= 0) {
        (void)sub_be256(sum, k_p256_p, out);
    } else {
        memcpy(out, sum, 32u);
    }
}

static void fp_sub(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint8_t diff[32];
    uint32_t borrow = sub_be256(a, b, diff);
    if (borrow != 0u) {
        (void)add_be256(diff, k_p256_p, out);
    } else {
        memcpy(out, diff, 32u);
    }
}

static void fp_mul(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) {
    uint8_t res[32];
    memset(res, 0, sizeof(res));

    for (size_t byte_idx = 0; byte_idx < 32u; ++byte_idx) {
        uint8_t cur = b[byte_idx];
        for (int bit = 7; bit >= 0; --bit) {
            fp_add(res, res, res);
            if (((cur >> (unsigned)bit) & 1u) != 0u) {
                fp_add(res, a, res);
            }
        }
    }
    memcpy(out, res, 32u);
}

const char *kira_pkecdsa_strerror(kira_pkecdsa_err_t err) {
    switch (err) {
    case KIRA_PKECDSA_OK:
        return "ok";
    case KIRA_PKECDSA_ERR_INVALID_ARG:
        return "invalid argument";
    case KIRA_PKECDSA_ERR_BUFFER_TOO_SMALL:
        return "output buffer too small";
    case KIRA_PKECDSA_ERR_TRUNCATED:
        return "truncated ASN.1 DER input";
    case KIRA_PKECDSA_ERR_BAD_TAG:
        return "unexpected ASN.1 DER tag";
    case KIRA_PKECDSA_ERR_NON_MINIMAL_LEN:
        return "non-minimal or indefinite ASN.1 DER length";
    case KIRA_PKECDSA_ERR_BAD_INTEGER:
        return "non-canonical or negative ASN.1 DER INTEGER";
    case KIRA_PKECDSA_ERR_SCALAR_ZERO:
        return "ECDSA signature scalar is zero";
    case KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE:
        return "ECDSA signature scalar is >= curve order N";
    case KIRA_PKECDSA_ERR_TRAILING_DATA:
        return "unexpected trailing bytes in ASN.1 DER signature";
    case KIRA_PKECDSA_ERR_UNSUPPORTED_COSE_ALG:
        return "unsupported COSE algorithm";
    case KIRA_PKECDSA_ERR_INVALID_COSE_KEY:
        return "invalid WebAuthn COSE_Key parameters";
    case KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE:
        return "P-256 public key point is not on curve";
    default:
        return "unknown error";
    }
}

bool kira_pkecdsa_scalar_is_valid(const uint8_t scalar[KIRA_PKECDSA_SCALAR_LEN]) {
    if (scalar == NULL) {
        return false;
    }
    if (bytes_are_zero(scalar, KIRA_PKECDSA_SCALAR_LEN)) {
        return false;
    }
    return cmp_be256(scalar, k_p256_n) < 0;
}

bool kira_pkecdsa_is_low_s(const uint8_t raw[KIRA_PKECDSA_RAW_SIG_LEN]) {
    if (raw == NULL) {
        return false;
    }
    const uint8_t *s = raw + KIRA_PKECDSA_SCALAR_LEN;
    if (bytes_are_zero(s, KIRA_PKECDSA_SCALAR_LEN)) {
        return false;
    }
    return cmp_be256(s, k_p256_half_n) <= 0;
}

kira_pkecdsa_err_t kira_pkecdsa_normalize_low_s(
    uint8_t raw[KIRA_PKECDSA_RAW_SIG_LEN],
    bool *was_high_s) {
    if (raw == NULL) {
        return KIRA_PKECDSA_ERR_INVALID_ARG;
    }

    const uint8_t *r = raw;
    uint8_t *s = raw + KIRA_PKECDSA_SCALAR_LEN;

    if (bytes_are_zero(r, KIRA_PKECDSA_SCALAR_LEN) ||
        bytes_are_zero(s, KIRA_PKECDSA_SCALAR_LEN)) {
        return KIRA_PKECDSA_ERR_SCALAR_ZERO;
    }
    if (cmp_be256(r, k_p256_n) >= 0 || cmp_be256(s, k_p256_n) >= 0) {
        return KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE;
    }

    if (cmp_be256(s, k_p256_half_n) > 0) {
        uint8_t flipped[KIRA_PKECDSA_SCALAR_LEN];
        (void)sub_be256(k_p256_n, s, flipped);
        memcpy(s, flipped, KIRA_PKECDSA_SCALAR_LEN);
        if (was_high_s != NULL) {
            *was_high_s = true;
        }
    } else if (was_high_s != NULL) {
        *was_high_s = false;
    }

    return KIRA_PKECDSA_OK;
}

static kira_pkecdsa_err_t parse_der_p256_int(
    const uint8_t *buf,
    size_t seq_end,
    size_t *pos_io,
    uint8_t scalar_out[KIRA_PKECDSA_SCALAR_LEN]) {
    size_t pos = *pos_io;

    if (seq_end - pos < 2u) {
        return KIRA_PKECDSA_ERR_TRUNCATED;
    }
    if (buf[pos] != KIRA_PKECDSA_TAG_INTEGER) {
        return KIRA_PKECDSA_ERR_BAD_TAG;
    }
    pos++;

    uint8_t len_byte = buf[pos++];
    /* P-256 DER integers are at most 33 bytes, so short-form length is mandatory */
    if ((len_byte & 0x80u) != 0u) {
        return KIRA_PKECDSA_ERR_NON_MINIMAL_LEN;
    }

    size_t int_len = (size_t)len_byte;
    if (int_len == 0u) {
        return KIRA_PKECDSA_ERR_BAD_INTEGER;
    }
    if (int_len > seq_end - pos) {
        return KIRA_PKECDSA_ERR_TRUNCATED;
    }

    const uint8_t *val = buf + pos;
    pos += int_len;

    /* Reject negative two's complement integers (high bit set without leading 0x00) */
    if ((val[0] & 0x80u) != 0u) {
        return KIRA_PKECDSA_ERR_BAD_INTEGER;
    }

    /* Reject unnecessary leading 0x00 (only allowed when next byte has high bit set) */
    if (int_len > 1u && val[0] == 0x00u && (val[1] & 0x80u) == 0u) {
        return KIRA_PKECDSA_ERR_BAD_INTEGER;
    }

    /* Canonical encoding of zero is a single 0x00 byte */
    if (int_len == 1u && val[0] == 0x00u) {
        return KIRA_PKECDSA_ERR_SCALAR_ZERO;
    }

    /* Strip mandatory positive-sign padding byte if present */
    if (val[0] == 0x00u) {
        val++;
        int_len--;
    }

    /* More than 32 significant bytes implies value >= 2^256 > N */
    if (int_len > KIRA_PKECDSA_SCALAR_LEN) {
        return KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE;
    }

    memset(scalar_out, 0, KIRA_PKECDSA_SCALAR_LEN);
    memcpy(scalar_out + (KIRA_PKECDSA_SCALAR_LEN - int_len), val, int_len);

    if (cmp_be256(scalar_out, k_p256_n) >= 0) {
        return KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE;
    }

    *pos_io = pos;
    return KIRA_PKECDSA_OK;
}

kira_pkecdsa_err_t kira_pkecdsa_der_to_raw64(
    const uint8_t *der,
    size_t der_len,
    uint8_t raw_out[KIRA_PKECDSA_RAW_SIG_LEN]) {
    if (der == NULL || raw_out == NULL) {
        return KIRA_PKECDSA_ERR_INVALID_ARG;
    }
    if (der_len < 2u) {
        return KIRA_PKECDSA_ERR_TRUNCATED;
    }
    if (der[0] != KIRA_PKECDSA_TAG_SEQUENCE) {
        return KIRA_PKECDSA_ERR_BAD_TAG;
    }

    uint8_t seq_len_byte = der[1];
    /* Maximum valid P-256 SEQUENCE payload is 70 bytes (<= 127), short-form required */
    if ((seq_len_byte & 0x80u) != 0u) {
        return KIRA_PKECDSA_ERR_NON_MINIMAL_LEN;
    }

    size_t seq_len = (size_t)seq_len_byte;
    if (seq_len > der_len - 2u) {
        return KIRA_PKECDSA_ERR_TRUNCATED;
    }
    if (seq_len < der_len - 2u) {
        return KIRA_PKECDSA_ERR_TRAILING_DATA;
    }

    size_t pos = 2u;
    size_t seq_end = 2u + seq_len;
    uint8_t tmp_raw[KIRA_PKECDSA_RAW_SIG_LEN];

    kira_pkecdsa_err_t err = parse_der_p256_int(der, seq_end, &pos, tmp_raw);
    if (err != KIRA_PKECDSA_OK) {
        return err;
    }

    err = parse_der_p256_int(
        der, seq_end, &pos, tmp_raw + KIRA_PKECDSA_SCALAR_LEN);
    if (err != KIRA_PKECDSA_OK) {
        return err;
    }

    if (pos != seq_end) {
        return KIRA_PKECDSA_ERR_TRAILING_DATA;
    }

    memcpy(raw_out, tmp_raw, KIRA_PKECDSA_RAW_SIG_LEN);
    return KIRA_PKECDSA_OK;
}

static size_t measure_der_int(
    const uint8_t scalar[KIRA_PKECDSA_SCALAR_LEN],
    size_t *first_nz_out,
    bool *pad_zero_out) {
    size_t start = 0u;
    while (start < KIRA_PKECDSA_SCALAR_LEN && scalar[start] == 0x00u) {
        start++;
    }
    size_t mag_len = KIRA_PKECDSA_SCALAR_LEN - start;
    bool pad_zero = (scalar[start] & 0x80u) != 0u;
    *first_nz_out = start;
    *pad_zero_out = pad_zero;
    return mag_len + (pad_zero ? 1u : 0u);
}

kira_pkecdsa_err_t kira_pkecdsa_raw64_to_der(
    const uint8_t raw[KIRA_PKECDSA_RAW_SIG_LEN],
    uint8_t *der_out,
    size_t der_cap,
    size_t *der_len_out) {
    if (raw == NULL || der_out == NULL || der_len_out == NULL) {
        return KIRA_PKECDSA_ERR_INVALID_ARG;
    }

    const uint8_t *r = raw;
    const uint8_t *s = raw + KIRA_PKECDSA_SCALAR_LEN;

    if (bytes_are_zero(r, KIRA_PKECDSA_SCALAR_LEN) ||
        bytes_are_zero(s, KIRA_PKECDSA_SCALAR_LEN)) {
        return KIRA_PKECDSA_ERR_SCALAR_ZERO;
    }
    if (cmp_be256(r, k_p256_n) >= 0 || cmp_be256(s, k_p256_n) >= 0) {
        return KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE;
    }

    size_t r_start = 0u, s_start = 0u;
    bool r_pad = false, s_pad = false;
    size_t r_int_len = measure_der_int(r, &r_start, &r_pad);
    size_t s_int_len = measure_der_int(s, &s_start, &s_pad);

    size_t seq_len = (2u + r_int_len) + (2u + s_int_len);
    size_t total_len = 2u + seq_len;

    *der_len_out = total_len;
    if (der_cap < total_len) {
        return KIRA_PKECDSA_ERR_BUFFER_TOO_SMALL;
    }

    size_t pos = 0u;
    der_out[pos++] = KIRA_PKECDSA_TAG_SEQUENCE;
    der_out[pos++] = (uint8_t)seq_len;

    der_out[pos++] = KIRA_PKECDSA_TAG_INTEGER;
    der_out[pos++] = (uint8_t)r_int_len;
    if (r_pad) {
        der_out[pos++] = 0x00u;
    }
    size_t r_mag_len = KIRA_PKECDSA_SCALAR_LEN - r_start;
    memcpy(der_out + pos, r + r_start, r_mag_len);
    pos += r_mag_len;

    der_out[pos++] = KIRA_PKECDSA_TAG_INTEGER;
    der_out[pos++] = (uint8_t)s_int_len;
    if (s_pad) {
        der_out[pos++] = 0x00u;
    }
    size_t s_mag_len = KIRA_PKECDSA_SCALAR_LEN - s_start;
    memcpy(der_out + pos, s + s_start, s_mag_len);
    pos += s_mag_len;

    *der_len_out = pos;
    return KIRA_PKECDSA_OK;
}

bool kira_pkecdsa_p256_point_on_curve(
    const uint8_t x[KIRA_PKECDSA_SCALAR_LEN],
    const uint8_t y[KIRA_PKECDSA_SCALAR_LEN]) {
    if (x == NULL || y == NULL) {
        return false;
    }
    if (cmp_be256(x, k_p256_p) >= 0 || cmp_be256(y, k_p256_p) >= 0) {
        return false;
    }

    /* Check y^2 == x^3 - 3x + b (mod p) */
    uint8_t lhs[32], x2[32], x3[32], three_x[32], rhs[32];
    fp_mul(y, y, lhs);
    fp_mul(x, x, x2);
    fp_mul(x2, x, x3);

    fp_add(x, x, three_x);
    fp_add(three_x, x, three_x);

    fp_sub(x3, three_x, rhs);
    fp_add(rhs, k_p256_b, rhs);

    return memcmp(lhs, rhs, 32u) == 0;
}

kira_pkecdsa_err_t kira_pkecdsa_validate_cose_key(
    const kira_pkecdsa_cose_key_t *key) {
    if (key == NULL) {
        return KIRA_PKECDSA_ERR_INVALID_ARG;
    }

    switch (key->alg) {
    case KIRA_PKECDSA_COSE_ALG_ES256:
        if (key->kty != KIRA_PKECDSA_COSE_KTY_EC2 ||
            key->crv != KIRA_PKECDSA_COSE_CRV_P256) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        if (key->x == NULL || key->x_len != KIRA_PKECDSA_SCALAR_LEN ||
            key->y == NULL || key->y_len != KIRA_PKECDSA_SCALAR_LEN) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        if (cmp_be256(key->x, k_p256_p) >= 0 ||
            cmp_be256(key->y, k_p256_p) >= 0) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        if (bytes_are_zero(key->x, KIRA_PKECDSA_SCALAR_LEN) &&
            bytes_are_zero(key->y, KIRA_PKECDSA_SCALAR_LEN)) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        if (!kira_pkecdsa_p256_point_on_curve(key->x, key->y)) {
            return KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE;
        }
        return KIRA_PKECDSA_OK;

    case KIRA_PKECDSA_COSE_ALG_EDDSA:
        if (key->kty != KIRA_PKECDSA_COSE_KTY_OKP ||
            key->crv != KIRA_PKECDSA_COSE_CRV_ED25519) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        if (key->x == NULL || key->x_len != KIRA_PKECDSA_SCALAR_LEN) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        /* OKP keys MUST NOT specify a y coordinate */
        if (key->y != NULL || key->y_len != 0u) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        if (bytes_are_zero(key->x, KIRA_PKECDSA_SCALAR_LEN)) {
            return KIRA_PKECDSA_ERR_INVALID_COSE_KEY;
        }
        return KIRA_PKECDSA_OK;

    default:
        return KIRA_PKECDSA_ERR_UNSUPPORTED_COSE_ALG;
    }
}

kira_pkecdsa_err_t kira_pkecdsa_cose_key_to_uncompressed_p256(
    const kira_pkecdsa_cose_key_t *key,
    uint8_t out[KIRA_PKECDSA_UNCOMPRESSED_PUBKEY_LEN]) {
    if (key == NULL || out == NULL) {
        return KIRA_PKECDSA_ERR_INVALID_ARG;
    }
    if (key->alg != KIRA_PKECDSA_COSE_ALG_ES256) {
        return KIRA_PKECDSA_ERR_UNSUPPORTED_COSE_ALG;
    }
    kira_pkecdsa_err_t err = kira_pkecdsa_validate_cose_key(key);
    if (err != KIRA_PKECDSA_OK) {
        return err;
    }
    if (!kira_pkecdsa_p256_point_on_curve(key->x, key->y)) {
        return KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE;
    }

    out[0] = 0x04u;
    memcpy(out + 1u, key->x, KIRA_PKECDSA_SCALAR_LEN);
    memcpy(out + 1u + KIRA_PKECDSA_SCALAR_LEN, key->y, KIRA_PKECDSA_SCALAR_LEN);
    return KIRA_PKECDSA_OK;
}
