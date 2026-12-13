#ifndef KIRA_ACME_JWS_H
#define KIRA_ACME_JWS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_JWS_SHA256_LEN          32u
#define KIRA_JWS_ED25519_PUBKEY_LEN  32u
#define KIRA_JWS_THUMBPRINT_B64U_LEN 43u
#define KIRA_JWS_OKP_JWK_CANON_LEN   79u

typedef enum {
    KIRA_JWS_OK                   =  0,
    KIRA_JWS_ERR_INVALID_ARG      = -1,
    KIRA_JWS_ERR_BUFFER_TOO_SMALL = -2,
    KIRA_JWS_ERR_INVALID_B64U     = -3,
    KIRA_JWS_ERR_INVALID_FORMAT   = -4
} kira_jws_err_t;

typedef struct {
    /* Exact slices within the input compact JWS/JWT token (not NUL-terminated) */
    const char *signing_input;
    size_t      signing_input_len;

    const char *header_b64u;
    size_t      header_b64u_len;
    const char *payload_b64u;
    size_t      payload_b64u_len;
    const char *sig_b64u;
    size_t      sig_b64u_len;

    /* Caller-supplied output buffers (caller sets *_cap; parser sets *_len) */
    uint8_t    *header;
    size_t      header_cap;
    size_t      header_len;

    uint8_t    *payload;
    size_t      payload_cap;
    size_t      payload_len;

    uint8_t    *signature;
    size_t      signature_cap;
    size_t      signature_len;
} kira_jws_compact_t;

const char *kira_jws_err_str(int err);

/* Self-contained FIPS 180-4 SHA-256 */
void kira_jws_sha256(const uint8_t *data, size_t len,
                     uint8_t out[KIRA_JWS_SHA256_LEN]);

/* RFC 4648 Section 5 padding-free Base64url codec (strict decoder) */
size_t kira_jws_b64u_encoded_len(size_t raw_len);
size_t kira_jws_b64u_decoded_max_len(size_t b64u_len);

int kira_jws_b64u_encode(const uint8_t *in, size_t in_len,
                         char *out, size_t out_cap, size_t *out_len);

int kira_jws_b64u_decode(const char *in, size_t in_len,
                         uint8_t *out, size_t out_cap, size_t *out_len);

/* RFC 7638 Canonical OKP/Ed25519 JWK & SHA-256 Thumbprint */
int kira_jws_okp_ed25519_jwk_canonical(
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *out, size_t out_cap, size_t *out_len);

int kira_jws_jwk_thumbprint_raw(
    const char *canonical_jwk, size_t jwk_len,
    uint8_t digest_out[KIRA_JWS_SHA256_LEN]);

int kira_jws_jwk_thumbprint_b64u(
    const char *canonical_jwk, size_t jwk_len,
    char *out, size_t out_cap, size_t *out_len);

int kira_jws_okp_ed25519_thumbprint(
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *thumbprint_b64u_out, size_t out_cap, size_t *out_len);

/* RFC 8555 Section 8.1 ACME Key Authorization & DNS-01 Challenge Digest */
int kira_jws_acme_key_authorization(
    const char *token, size_t token_len,
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *out, size_t out_cap, size_t *out_len);

int kira_jws_acme_dns01_value(
    const char *token, size_t token_len,
    const uint8_t pubkey[KIRA_JWS_ED25519_PUBKEY_LEN],
    char *out, size_t out_cap, size_t *out_len);

/* RFC 7515 / RFC 8555 Compact JWS/JWT Envelope Codec */
int kira_jws_signing_input(
    const uint8_t *header, size_t header_len,
    const uint8_t *payload, size_t payload_len,
    char *out, size_t out_cap, size_t *out_len);

int kira_jws_compact_serialize(
    const uint8_t *header, size_t header_len,
    const uint8_t *payload, size_t payload_len,
    const uint8_t *signature, size_t sig_len,
    char *out, size_t out_cap, size_t *out_len);

int kira_jws_compact_parse(
    const char *token, size_t token_len,
    kira_jws_compact_t *parsed);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ACME_JWS_H */
