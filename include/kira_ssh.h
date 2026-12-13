#ifndef KIRA_SSH_H
#define KIRA_SSH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_SSH_VERSION              "1.3.0"
#define KIRA_SSH_SHA256_DIGEST_SIZE   32U
#define KIRA_SSH_FINGERPRINT_LEN      50U   /* "SHA256:" (7) + 43 unpadded base64 chars */
#define KIRA_SSH_FINGERPRINT_BUF_SIZE 64U
#define KIRA_SSH_MAX_BLOB_SIZE        2560U /* Supports up to 16384-bit RSA + wire headers */
#define KIRA_SSH_MAX_OPTIONS_LEN      256U
#define KIRA_SSH_MAX_COMMENT_LEN      256U
#define KIRA_SSH_MAX_LINE_LEN         4096U
#define KIRA_SSH_MAX_KEYS             64U

#define KIRA_SSH_ED25519_PUBKEY_LEN   32U
#define KIRA_SSH_ECDSA_P256_POINT_LEN 65U
#define KIRA_SSH_RSA_MIN_BITS         1024U
#define KIRA_SSH_RSA_MAX_BITS         16384U

typedef enum {
    KIRA_SSH_OK              =  0,
    KIRA_SSH_ERR_INVAL       = -1,
    KIRA_SSH_ERR_FORMAT      = -2,
    KIRA_SSH_ERR_UNSUPPORTED = -3,
    KIRA_SSH_ERR_BASE64      = -4,
    KIRA_SSH_ERR_BLOB        = -5,
    KIRA_SSH_ERR_BUFFER      = -6,
    KIRA_SSH_ERR_OVERFLOW    = -7,
    KIRA_SSH_ERR_DUPLICATE   = -8,
    KIRA_SSH_ERR_EMPTY       = -9,
    KIRA_SSH_ERR_IO          = -10
} kira_ssh_err_t;

typedef enum {
    KIRA_SSH_KEY_UNKNOWN    = 0,
    KIRA_SSH_KEY_ED25519    = 1, /* ssh-ed25519 */
    KIRA_SSH_KEY_ECDSA_P256 = 2, /* ecdsa-sha2-nistp256 */
    KIRA_SSH_KEY_RSA        = 3  /* ssh-rsa */
} kira_ssh_key_type_t;

typedef struct {
    kira_ssh_key_type_t type;
    uint32_t            bits;

    uint8_t             blob[KIRA_SSH_MAX_BLOB_SIZE];
    size_t              blob_len;

    uint8_t             sha256[KIRA_SSH_SHA256_DIGEST_SIZE];
    char                fingerprint[KIRA_SSH_FINGERPRINT_BUF_SIZE];

    char                options[KIRA_SSH_MAX_OPTIONS_LEN];
    char                comment[KIRA_SSH_MAX_COMMENT_LEN];

    /* Wire-decoded key material metadata */
    union {
        struct {
            uint8_t pubkey[KIRA_SSH_ED25519_PUBKEY_LEN];
        } ed25519;
        struct {
            uint8_t point[KIRA_SSH_ECDSA_P256_POINT_LEN];
        } ecdsa_p256;
        struct {
            size_t e_offset;
            size_t e_len;
            size_t n_offset;
            size_t n_len;
        } rsa;
    } material;
} kira_ssh_key_t;

typedef struct {
    kira_ssh_key_t keys[KIRA_SSH_MAX_KEYS];
    size_t         count;
    size_t         lines_parsed;
    size_t         lines_skipped;
    size_t         lines_invalid;
} kira_ssh_keystore_t;

/* Diagnostics */
const char *kira_ssh_key_type_name(kira_ssh_key_type_t type);
const char *kira_ssh_err_str(kira_ssh_err_t err);

/* Embedded crypto / encoding primitives (self-contained, FIPS 180-4 & RFC 4648) */
void kira_ssh_sha256(const uint8_t *data, size_t len,
                     uint8_t out_digest[KIRA_SSH_SHA256_DIGEST_SIZE]);

kira_ssh_err_t kira_ssh_base64_encode(const uint8_t *in, size_t in_len,
                                      char *out, size_t out_size,
                                      bool pad, size_t *out_len);

kira_ssh_err_t kira_ssh_base64_decode(const char *in, size_t in_len,
                                      uint8_t *out, size_t out_size,
                                      size_t *out_len);

/* Fingerprint computation: formats "SHA256:<unpadded-base64>" */
kira_ssh_err_t kira_ssh_compute_fingerprint(const uint8_t *blob, size_t blob_len,
                                            char *out_fp, size_t out_fp_size);

/* Single-line OpenSSH authorized_keys parser & canonical formatter */
kira_ssh_err_t kira_ssh_parse_key_line(const char *line, kira_ssh_key_t *out_key);

kira_ssh_err_t kira_ssh_format_key_line(const kira_ssh_key_t *key,
                                        char *out, size_t out_size,
                                        size_t *out_len);

/* Keystore management, multi-line/file loading, and constant-time matching */
void kira_ssh_keystore_init(kira_ssh_keystore_t *store);

kira_ssh_err_t kira_ssh_keystore_add(kira_ssh_keystore_t *store,
                                     const kira_ssh_key_t *key);

kira_ssh_err_t kira_ssh_parse_authorized_keys(const char *text, size_t text_len,
                                              kira_ssh_keystore_t *store);

kira_ssh_err_t kira_ssh_parse_authorized_keys_file(const char *path,
                                                   kira_ssh_keystore_t *store);

bool kira_ssh_key_equals(const kira_ssh_key_t *a, const kira_ssh_key_t *b);

const kira_ssh_key_t *kira_ssh_keystore_find_by_blob(const kira_ssh_keystore_t *store,
                                                     const uint8_t *blob,
                                                     size_t blob_len);

const kira_ssh_key_t *kira_ssh_keystore_find_by_fingerprint(const kira_ssh_keystore_t *store,
                                                            const char *fingerprint);

const kira_ssh_key_t *kira_ssh_keystore_find_by_line(const kira_ssh_keystore_t *store,
                                                     const char *key_line);

bool kira_ssh_keystore_authorize_blob(const kira_ssh_keystore_t *store,
                                      const uint8_t *blob, size_t blob_len);

bool kira_ssh_keystore_authorize_line(const kira_ssh_keystore_t *store,
                                      const char *key_line);

#endif /* KIRA_SSH_H */
