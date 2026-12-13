#ifndef KIRA_PASSKEY_ECDSA_H
#define KIRA_PASSKEY_ECDSA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v3.0.0 — Strict Canonical ASN.1 DER ECDSA P-256 Signature Codec
 * & WebAuthn COSE_Key Validator for Hardware Passkeys.
 *
 * All public symbols are prefixed with kira_pkecdsa_ / KIRA_PKECDSA_ to
 * avoid collisions with kira_fido2_cbor, kira_x509, and kira_ed25519.
 */

/* ECDSA P-256 & WebAuthn key/signature sizes */
#define KIRA_PKECDSA_SCALAR_LEN              32u
#define KIRA_PKECDSA_RAW_SIG_LEN             64u
#define KIRA_PKECDSA_DER_MIN_LEN              8u
#define KIRA_PKECDSA_DER_MAX_LEN             72u
#define KIRA_PKECDSA_UNCOMPRESSED_PUBKEY_LEN 65u

/* IANA COSE Key Type (kty, label 1) */
#define KIRA_PKECDSA_COSE_KTY_OKP             1
#define KIRA_PKECDSA_COSE_KTY_EC2             2

/* IANA COSE Algorithms (alg, label 3) */
#define KIRA_PKECDSA_COSE_ALG_ES256          (-7)
#define KIRA_PKECDSA_COSE_ALG_EDDSA          (-8)

/* IANA COSE Elliptic Curves (crv, label -1) */
#define KIRA_PKECDSA_COSE_CRV_P256            1
#define KIRA_PKECDSA_COSE_CRV_ED25519         6

/* Error codes */
typedef enum {
    KIRA_PKECDSA_OK                       =   0,
    KIRA_PKECDSA_ERR_INVALID_ARG          =  -1,
    KIRA_PKECDSA_ERR_BUFFER_TOO_SMALL     =  -2,
    KIRA_PKECDSA_ERR_TRUNCATED            =  -3,
    KIRA_PKECDSA_ERR_BAD_TAG              =  -4,
    KIRA_PKECDSA_ERR_NON_MINIMAL_LEN      =  -5,
    KIRA_PKECDSA_ERR_BAD_INTEGER          =  -6,
    KIRA_PKECDSA_ERR_SCALAR_ZERO          =  -7,
    KIRA_PKECDSA_ERR_SCALAR_OUT_OF_RANGE  =  -8,
    KIRA_PKECDSA_ERR_TRAILING_DATA        =  -9,
    KIRA_PKECDSA_ERR_UNSUPPORTED_COSE_ALG = -10,
    KIRA_PKECDSA_ERR_INVALID_COSE_KEY     = -11,
    KIRA_PKECDSA_ERR_POINT_NOT_ON_CURVE   = -12
} kira_pkecdsa_err_t;

/* WebAuthn COSE_Key descriptor for ES256 (EC2/P-256) and EdDSA (OKP/Ed25519) */
typedef struct {
    int64_t        kty;   /* 2 = EC2 (ES256), 1 = OKP (EdDSA) */
    int64_t        alg;   /* -7 = ES256, -8 = EdDSA */
    int64_t        crv;   /* 1 = P-256, 6 = Ed25519 */
    const uint8_t *x;     /* 32-byte coordinate / public key */
    size_t         x_len;
    const uint8_t *y;     /* 32-byte y coordinate for ES256; NULL for EdDSA */
    size_t         y_len; /* 32 for ES256; 0 for EdDSA */
} kira_pkecdsa_cose_key_t;

/* Human-readable error description */
const char *kira_pkecdsa_strerror(kira_pkecdsa_err_t err);

/* Scalar range validation: 1 <= scalar < N (secp256r1 curve order) */
bool kira_pkecdsa_scalar_is_valid(
    const uint8_t scalar[KIRA_PKECDSA_SCALAR_LEN]);

/* Low-S malleability helpers (1 <= s <= floor(N / 2)) */
bool kira_pkecdsa_is_low_s(
    const uint8_t raw[KIRA_PKECDSA_RAW_SIG_LEN]);

kira_pkecdsa_err_t kira_pkecdsa_normalize_low_s(
    uint8_t raw[KIRA_PKECDSA_RAW_SIG_LEN],
    bool *was_high_s);

/*
 * Strict canonical ASN.1 DER ECDSA P-256 signature decoder:
 *   SEQUENCE { INTEGER r, INTEGER s } -> raw64 (r[32] || s[32]).
 *
 * Strictly rejects:
 *   - non-minimal / long-form / indefinite DER lengths
 *   - missing leading 0x00 on high-bit-set integers (negative integers)
 *   - unnecessary leading 0x00 bytes
 *   - zero r or s
 *   - r >= N or s >= N (secp256r1 curve order)
 *   - trailing bytes inside SEQUENCE or after SEQUENCE
 */
kira_pkecdsa_err_t kira_pkecdsa_der_to_raw64(
    const uint8_t *der,
    size_t der_len,
    uint8_t raw_out[KIRA_PKECDSA_RAW_SIG_LEN]);

/*
 * Strict canonical ASN.1 DER ECDSA P-256 signature encoder:
 *   raw64 (r[32] || s[32]) -> SEQUENCE { INTEGER r, INTEGER s }.
 *
 * Rejects zero or >= N components. Writes required length to *der_len_out
 * even when returning KIRA_PKECDSA_ERR_BUFFER_TOO_SMALL.
 */
kira_pkecdsa_err_t kira_pkecdsa_raw64_to_der(
    const uint8_t raw[KIRA_PKECDSA_RAW_SIG_LEN],
    uint8_t *der_out,
    size_t der_cap,
    size_t *der_len_out);

/*
 * NIST P-256 (secp256r1) affine point validation:
 *   verifies x < p, y < p, and y^2 == x^3 - 3x + b (mod p).
 */
bool kira_pkecdsa_p256_point_on_curve(
    const uint8_t x[KIRA_PKECDSA_SCALAR_LEN],
    const uint8_t y[KIRA_PKECDSA_SCALAR_LEN]);

/*
 * WebAuthn COSE_Key descriptor validator:
 *   - ES256: alg=-7, kty=2 (EC2), crv=1 (P-256), 32-byte x & y (< p, non-zero)
 *   - EdDSA: alg=-8, kty=1 (OKP), crv=6 (Ed25519), 32-byte x (non-zero), no y
 */
kira_pkecdsa_err_t kira_pkecdsa_validate_cose_key(
    const kira_pkecdsa_cose_key_t *key);

/*
 * Converts a validated ES256 COSE_Key (with on-curve P-256 point check)
 * into a 65-byte SEC1 uncompressed public key (0x04 || x[32] || y[32]).
 */
kira_pkecdsa_err_t kira_pkecdsa_cose_key_to_uncompressed_p256(
    const kira_pkecdsa_cose_key_t *key,
    uint8_t out[KIRA_PKECDSA_UNCOMPRESSED_PUBKEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PASSKEY_ECDSA_H */
