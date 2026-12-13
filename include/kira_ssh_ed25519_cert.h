#ifndef KIRA_SSH_ED25519_CERT_H
#define KIRA_SSH_ED25519_CERT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.2.0 OpenSSH ssh-ed25519-cert-v01@openssh.com Binary Certificate
 * Parser, Wire Encoder, Principal Matcher & Validity-Window Policy Verifier.
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements OpenSSH PROTOCOL.certkeys wire format:
 *   string    "ssh-ed25519-cert-v01@openssh.com"
 *   string    nonce
 *   string    pk                     (32-byte Ed25519 public key)
 *   uint64    serial
 *   uint32    type                   (USER = 1, HOST = 2)
 *   string    key id
 *   string    valid principals       (packed sequence of SSH strings)
 *   uint64    valid after            (Unix timestamp, seconds)
 *   uint64    valid before           (Unix timestamp, seconds)
 *   string    critical options       (packed lexically-sorted (name, data) pairs)
 *   string    extensions             (packed lexically-sorted (name, data) pairs)
 *   string    reserved
 *   string    signature key          (CA public key blob)
 *   string    signature              (SSH signature envelope: alg + blob)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Version & protocol constants */
#define KIRA_SSHCERT_VERSION_MAJOR       3U
#define KIRA_SSHCERT_VERSION_MINOR       2U
#define KIRA_SSHCERT_VERSION_PATCH       0U

#define KIRA_SSHCERT_KEY_TYPE            "ssh-ed25519-cert-v01@openssh.com"
#define KIRA_SSHCERT_ED25519_PK_LEN      32U
#define KIRA_SSHCERT_ED25519_SIG_LEN     64U

#define KIRA_SSHCERT_TYPE_USER           1U
#define KIRA_SSHCERT_TYPE_HOST           2U

#define KIRA_SSHCERT_VALID_FOREVER       UINT64_MAX

/* Bounded storage limits (stack-friendly, deterministic, no heap allocation) */
#define KIRA_SSHCERT_MAX_NONCE_LEN       64U
#define KIRA_SSHCERT_MAX_KEY_ID_LEN      256U
#define KIRA_SSHCERT_MAX_PRINCIPALS      32U
#define KIRA_SSHCERT_MAX_PRINCIPAL_LEN   128U
#define KIRA_SSHCERT_MAX_OPTIONS         16U
#define KIRA_SSHCERT_MAX_OPT_NAME_LEN    64U
#define KIRA_SSHCERT_MAX_OPT_DATA_LEN    256U
#define KIRA_SSHCERT_MAX_RESERVED_LEN    64U
#define KIRA_SSHCERT_MAX_KEY_TYPE_LEN    64U
#define KIRA_SSHCERT_MAX_SIGKEY_LEN      512U
#define KIRA_SSHCERT_MAX_SIG_LEN         512U

typedef enum kira_sshcert_err {
    KIRA_SSHCERT_OK                          =   0,
    KIRA_SSHCERT_ERR_INVALID_ARG             =  -1,
    KIRA_SSHCERT_ERR_BUFFER_TOO_SMALL        =  -2,
    KIRA_SSHCERT_ERR_TRUNCATED               =  -3,
    KIRA_SSHCERT_ERR_TRAILING_DATA           =  -4,
    KIRA_SSHCERT_ERR_BAD_KEY_TYPE            =  -5,
    KIRA_SSHCERT_ERR_BAD_PUBKEY_LEN          =  -6,
    KIRA_SSHCERT_ERR_BAD_CERT_TYPE           =  -7,
    KIRA_SSHCERT_ERR_MALFORMED               =  -8,
    KIRA_SSHCERT_ERR_UNSORTED_MAP            =  -9,
    KIRA_SSHCERT_ERR_DUPLICATE_KEY           = -10,
    KIRA_SSHCERT_ERR_CAPACITY_EXCEEDED       = -11,
    KIRA_SSHCERT_ERR_TYPE_MISMATCH           = -12,
    KIRA_SSHCERT_ERR_NOT_YET_VALID           = -13,
    KIRA_SSHCERT_ERR_EXPIRED                 = -14,
    KIRA_SSHCERT_ERR_INVALID_WINDOW          = -15,
    KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH      = -16,
    KIRA_SSHCERT_ERR_NO_PRINCIPALS           = -17,
    KIRA_SSHCERT_ERR_UNKNOWN_CRITICAL_OPTION = -18
} kira_sshcert_err_t;

/* Key-value entry for critical_options and extensions maps */
typedef struct kira_sshcert_kv {
    char     name[KIRA_SSHCERT_MAX_OPT_NAME_LEN];
    uint8_t  data[KIRA_SSHCERT_MAX_OPT_DATA_LEN];
    size_t   data_len;
} kira_sshcert_kv_t;

/* Parsed OpenSSH ssh-ed25519-cert-v01@openssh.com certificate */
typedef struct kira_sshcert {
    uint8_t           nonce[KIRA_SSHCERT_MAX_NONCE_LEN];
    size_t            nonce_len;

    uint8_t           pubkey[KIRA_SSHCERT_ED25519_PK_LEN];
    uint64_t          serial;
    uint32_t          cert_type;

    char              key_id[KIRA_SSHCERT_MAX_KEY_ID_LEN];

    char              principals[KIRA_SSHCERT_MAX_PRINCIPALS][KIRA_SSHCERT_MAX_PRINCIPAL_LEN];
    size_t            principal_count;

    uint64_t          valid_after;
    uint64_t          valid_before;

    kira_sshcert_kv_t critical_options[KIRA_SSHCERT_MAX_OPTIONS];
    size_t            critical_option_count;

    kira_sshcert_kv_t extensions[KIRA_SSHCERT_MAX_OPTIONS];
    size_t            extension_count;

    uint8_t           reserved[KIRA_SSHCERT_MAX_RESERVED_LEN];
    size_t            reserved_len;

    uint8_t           signature_key[KIRA_SSHCERT_MAX_SIGKEY_LEN];
    size_t            signature_key_len;
    char              ca_key_type[KIRA_SSHCERT_MAX_KEY_TYPE_LEN];
    bool              ca_is_ed25519;
    uint8_t           ca_ed25519_pubkey[KIRA_SSHCERT_ED25519_PK_LEN];

    uint8_t           signature[KIRA_SSHCERT_MAX_SIG_LEN];
    size_t            signature_len;
    char              sig_alg[KIRA_SSHCERT_MAX_KEY_TYPE_LEN];
    uint8_t           sig_blob[KIRA_SSHCERT_MAX_SIG_LEN];
    size_t            sig_blob_len;

    /* Byte length of the signed TBS prefix (everything before the signature string) */
    size_t            signed_len;
} kira_sshcert_t;

/* Return human-readable string for an error code. */
const char *kira_sshcert_err_str(kira_sshcert_err_t err);

/* Zero-initialize a certificate structure. */
void kira_sshcert_init(kira_sshcert_t *cert);

/*
 * Strictly parse an OpenSSH ssh-ed25519-cert-v01@openssh.com binary wire blob.
 * Validates key type, nonce, 32-byte Ed25519 public key, certificate type,
 * packed principal list, lexically-ordered critical options & extensions maps
 * (no duplicates, no trailing bytes), CA signature key, and signature envelope.
 */
kira_sshcert_err_t kira_sshcert_parse(
    const uint8_t *wire,
    size_t wire_len,
    kira_sshcert_t *out);

/*
 * Encode a kira_sshcert_t into OpenSSH PROTOCOL.certkeys binary wire format.
 * Validates certificate fields and writes the canonical wire representation.
 */
kira_sshcert_err_t kira_sshcert_encode(
    const kira_sshcert_t *cert,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

/*
 * Verify certificate policy constraints:
 *   1. Certificate type matches expected_type (USER=1 or HOST=2).
 *   2. Validity window is well-formed (valid_after <= valid_before) and active:
 *      valid_after <= now_unix_sec <= valid_before.
 *   3. Exact principal membership in valid_principals (non-empty list & match).
 *   4. Rejects any unknown critical options (unknown extensions are ignored).
 */
kira_sshcert_err_t kira_sshcert_verify_policy(
    const kira_sshcert_t *cert,
    uint32_t expected_type,
    const char *principal,
    uint64_t now_unix_sec);

/* Return true if principal exactly matches an entry in cert->principals. */
bool kira_sshcert_has_principal(const kira_sshcert_t *cert, const char *principal);

/* Return true if name is a recognized OpenSSH critical option for cert_type. */
bool kira_sshcert_is_known_critical_option(uint32_t cert_type, const char *name);

/* Look up a critical option or extension by exact name (NULL if absent). */
const kira_sshcert_kv_t *kira_sshcert_find_critical_option(
    const kira_sshcert_t *cert,
    const char *name);
const kira_sshcert_kv_t *kira_sshcert_find_extension(
    const kira_sshcert_t *cert,
    const char *name);

/*
 * Encode / decode an inner SSH string payload for string-valued critical
 * options (such as "force-command" and "source-address").
 */
kira_sshcert_err_t kira_sshcert_encode_option_string(
    const char *str,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

kira_sshcert_err_t kira_sshcert_decode_option_string(
    const kira_sshcert_kv_t *opt,
    char *out,
    size_t out_cap);

/*
 * Helper to build a canonical SSH Ed25519 public key blob ("ssh-ed25519" + pk32)
 * for use as cert->signature_key, and a canonical SSH signature envelope
 * (sig_alg + sig_blob) for use as cert->signature.
 */
kira_sshcert_err_t kira_sshcert_build_ed25519_sigkey(
    const uint8_t ca_pubkey[KIRA_SSHCERT_ED25519_PK_LEN],
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

kira_sshcert_err_t kira_sshcert_build_signature_blob(
    const char *sig_alg,
    const uint8_t *sig_bytes,
    size_t sig_bytes_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SSH_ED25519_CERT_H */
