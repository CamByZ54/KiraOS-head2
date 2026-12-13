#ifndef KIRA_FIDO2_CBOR_H
#define KIRA_FIDO2_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v2.7.0 — RFC 8949 CBOR Codec & FIDO2/WebAuthn CTAP2 AuthenticatorData Parser
 *
 * All public symbols are prefixed with kira_cbor_ / KIRA_CBOR_ to avoid
 * namespace collisions with kira_auth and kira_vault.
 */

/* Error codes */
typedef enum {
    KIRA_CBOR_OK = 0,
    KIRA_CBOR_ERR_INVALID_ARG = -1,
    KIRA_CBOR_ERR_BUFFER_TOO_SMALL = -2,
    KIRA_CBOR_ERR_TRUNCATED = -3,
    KIRA_CBOR_ERR_TYPE_MISMATCH = -4,
    KIRA_CBOR_ERR_NON_CANONICAL = -5,
    KIRA_CBOR_ERR_INDEFINITE = -6,
    KIRA_CBOR_ERR_MALFORMED = -7,
    KIRA_CBOR_ERR_OVERFLOW = -8,
    KIRA_CBOR_ERR_INVALID_UTF8 = -9,
    KIRA_CBOR_ERR_DEPTH_EXCEEDED = -10,
    KIRA_CBOR_ERR_TRAILING_DATA = -11
} kira_cbor_err_t;

/* RFC 8949 Major Types (high 3 bits of initial byte) */
typedef enum {
    KIRA_CBOR_MAJOR_UINT = 0,   /* Unsigned integer (0 .. 2^64-1) */
    KIRA_CBOR_MAJOR_NINT = 1,   /* Negative integer (-1 - n) */
    KIRA_CBOR_MAJOR_BSTR = 2,   /* Byte string */
    KIRA_CBOR_MAJOR_TSTR = 3,   /* UTF-8 text string */
    KIRA_CBOR_MAJOR_ARRAY = 4,  /* Array of data items */
    KIRA_CBOR_MAJOR_MAP = 5,    /* Map of key/value pairs */
    KIRA_CBOR_MAJOR_TAG = 6,    /* Semantic tag (reserved/skip-supported) */
    KIRA_CBOR_MAJOR_SIMPLE = 7  /* Simple values (bool/null) */
} kira_cbor_major_t;

/* RFC 8949 Major Type 7 simple values */
#define KIRA_CBOR_SIMPLE_FALSE     20u
#define KIRA_CBOR_SIMPLE_TRUE      21u
#define KIRA_CBOR_SIMPLE_NULL      22u
#define KIRA_CBOR_SIMPLE_UNDEFINED 23u

/* Maximum container nesting depth for recursive/iterative skip */
#define KIRA_CBOR_MAX_DEPTH        32u

/* WebAuthn / FIDO2 AuthenticatorData constants & flag bitmasks */
#define KIRA_CBOR_AUTHDATA_MIN_LEN 37u
#define KIRA_CBOR_RP_ID_HASH_LEN   32u
#define KIRA_CBOR_AAGUID_LEN       16u

#define KIRA_CBOR_AUTHDATA_FLAG_UP 0x01u /* User Present */
#define KIRA_CBOR_AUTHDATA_FLAG_UV 0x04u /* User Verified */
#define KIRA_CBOR_AUTHDATA_FLAG_BE 0x08u /* Backup Eligibility */
#define KIRA_CBOR_AUTHDATA_FLAG_BS 0x10u /* Backup State */
#define KIRA_CBOR_AUTHDATA_FLAG_AT 0x40u /* Attested Credential Data included */
#define KIRA_CBOR_AUTHDATA_FLAG_ED 0x80u /* Extension Data included */

/* CBOR streaming encoder (canonical shortest-length RFC 8949 Section 4.2.1) */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
} kira_cbor_writer_t;

/* CBOR streaming decoder with strict bounds & canonical checking */
typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    bool strict_canonical;
} kira_cbor_reader_t;

/* Parsed WebAuthn/FIDO2 CTAP2 AuthenticatorData */
typedef struct {
    uint8_t rp_id_hash[KIRA_CBOR_RP_ID_HASH_LEN];
    uint8_t flags;
    uint32_t sign_count;

    bool has_attested_cred;
    uint8_t aaguid[KIRA_CBOR_AAGUID_LEN];
    uint16_t cred_id_len;
    const uint8_t *cred_id;      /* Points into original authData buffer */
    const uint8_t *cose_key;     /* Optional CBOR-encoded COSE_Key map */
    size_t cose_key_len;

    bool has_extensions;
    const uint8_t *extensions;   /* Optional CBOR-encoded extensions map */
    size_t extensions_len;
} kira_cbor_authdata_t;

/* Parsed COSE_Key summary for ES256 (EC2/P-256) and EdDSA (OKP/Ed25519) */
typedef struct {
    int64_t kty;  /* 1 = OKP, 2 = EC2 */
    int64_t alg;  /* -7 = ES256, -8 = EdDSA */
    int64_t crv;  /* 1 = P-256, 6 = Ed25519 */
    const uint8_t *x;
    size_t x_len;
    const uint8_t *y;
    size_t y_len;
} kira_cbor_cose_key_t;

/* Error description helper */
const char *kira_cbor_strerror(kira_cbor_err_t err);

/* UTF-8 validation helper (RFC 3629) */
bool kira_cbor_validate_utf8(const uint8_t *data, size_t len);

/* Writer lifecycle */
kira_cbor_err_t kira_cbor_writer_init(kira_cbor_writer_t *w, uint8_t *buf, size_t cap);
size_t kira_cbor_writer_len(const kira_cbor_writer_t *w);
size_t kira_cbor_writer_remaining(const kira_cbor_writer_t *w);

/* RFC 8949 canonical encoding */
kira_cbor_err_t kira_cbor_encode_uint(kira_cbor_writer_t *w, uint64_t val);
kira_cbor_err_t kira_cbor_encode_nint(kira_cbor_writer_t *w, uint64_t mag);
kira_cbor_err_t kira_cbor_encode_int(kira_cbor_writer_t *w, int64_t val);
kira_cbor_err_t kira_cbor_encode_bstr(kira_cbor_writer_t *w, const uint8_t *data, size_t len);
kira_cbor_err_t kira_cbor_encode_tstr(kira_cbor_writer_t *w, const char *str, size_t len);
kira_cbor_err_t kira_cbor_encode_cstr(kira_cbor_writer_t *w, const char *str);
kira_cbor_err_t kira_cbor_encode_array_header(kira_cbor_writer_t *w, uint64_t count);
kira_cbor_err_t kira_cbor_encode_map_header(kira_cbor_writer_t *w, uint64_t pairs);
kira_cbor_err_t kira_cbor_encode_bool(kira_cbor_writer_t *w, bool val);
kira_cbor_err_t kira_cbor_encode_null(kira_cbor_writer_t *w);

/* Reader lifecycle */
kira_cbor_err_t kira_cbor_reader_init(kira_cbor_reader_t *r, const uint8_t *buf, size_t len);
size_t kira_cbor_reader_remaining(const kira_cbor_reader_t *r);
kira_cbor_err_t kira_cbor_peek_major(const kira_cbor_reader_t *r, kira_cbor_major_t *out_major);

/* RFC 8949 strict decoding */
kira_cbor_err_t kira_cbor_decode_uint(kira_cbor_reader_t *r, uint64_t *out_val);
kira_cbor_err_t kira_cbor_decode_nint(kira_cbor_reader_t *r, uint64_t *out_mag);
kira_cbor_err_t kira_cbor_decode_int(kira_cbor_reader_t *r, int64_t *out_val);
kira_cbor_err_t kira_cbor_decode_bstr(kira_cbor_reader_t *r, const uint8_t **out_ptr, size_t *out_len);
kira_cbor_err_t kira_cbor_decode_tstr(kira_cbor_reader_t *r, const char **out_ptr, size_t *out_len);
kira_cbor_err_t kira_cbor_decode_array_header(kira_cbor_reader_t *r, uint64_t *out_count);
kira_cbor_err_t kira_cbor_decode_map_header(kira_cbor_reader_t *r, uint64_t *out_pairs);
kira_cbor_err_t kira_cbor_decode_bool(kira_cbor_reader_t *r, bool *out_val);
kira_cbor_err_t kira_cbor_decode_null(kira_cbor_reader_t *r);
kira_cbor_err_t kira_cbor_skip_value(kira_cbor_reader_t *r);

/* WebAuthn / FIDO2 CTAP2 AuthenticatorData & COSE_Key parsers */
kira_cbor_err_t kira_cbor_parse_authdata(const uint8_t *buf, size_t len, kira_cbor_authdata_t *out);
kira_cbor_err_t kira_cbor_parse_cose_key(const uint8_t *buf, size_t len, kira_cbor_cose_key_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FIDO2_CBOR_H */
