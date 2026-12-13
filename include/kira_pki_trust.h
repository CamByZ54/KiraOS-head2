#ifndef KIRA_PKI_TRUST_H
#define KIRA_PKI_TRUST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS Hybrid Post-Quantum PKI Trust Verifier
 *
 * Clean-room C11 implementation with 0 B static .bss and zero heap allocation.
 * All mutable verification state and working arenas are caller-owned; all
 * algorithm dispatch tables and OID metadata live in immutable .rodata.
 */

/* Structural limits */
#define KIRA_PKI_MAX_DER_DEPTH      16U
#define KIRA_PKI_MAX_CHAIN_DEPTH    8U
#define KIRA_PKI_MAX_CERT_BYTES     65536U
#define KIRA_PKI_MAX_EXTENSIONS     32U

/* ASN.1 DER tag constants */
#define KIRA_PKI_TAG_BOOLEAN            0x01U
#define KIRA_PKI_TAG_INTEGER            0x02U
#define KIRA_PKI_TAG_BIT_STRING         0x03U
#define KIRA_PKI_TAG_OCTET_STRING       0x04U
#define KIRA_PKI_TAG_NULL               0x05U
#define KIRA_PKI_TAG_OID                0x06U
#define KIRA_PKI_TAG_UTF8_STRING        0x0CU
#define KIRA_PKI_TAG_PRINTABLE_STRING   0x13U
#define KIRA_PKI_TAG_IA5_STRING         0x16U
#define KIRA_PKI_TAG_UTC_TIME           0x17U
#define KIRA_PKI_TAG_GENERALIZED_TIME   0x18U
#define KIRA_PKI_TAG_SEQUENCE           0x30U
#define KIRA_PKI_TAG_SET                0x31U
#define KIRA_PKI_TAG_CTX_0              0xA0U
#define KIRA_PKI_TAG_CTX_1              0xA1U
#define KIRA_PKI_TAG_CTX_2              0xA2U
#define KIRA_PKI_TAG_CTX_3              0xA3U

/* X.509 KeyUsage bitmask (RFC 5280 Section 4.2.1.3) */
#define KIRA_PKI_KU_DIGITAL_SIGNATURE   (1U << 0)
#define KIRA_PKI_KU_CONTENT_COMMITMENT  (1U << 1)
#define KIRA_PKI_KU_KEY_ENCIPHERMENT    (1U << 2)
#define KIRA_PKI_KU_DATA_ENCIPHERMENT   (1U << 3)
#define KIRA_PKI_KU_KEY_AGREEMENT       (1U << 4)
#define KIRA_PKI_KU_KEY_CERT_SIGN       (1U << 5)
#define KIRA_PKI_KU_CRL_SIGN            (1U << 6)
#define KIRA_PKI_KU_ENCIPHER_ONLY       (1U << 7)
#define KIRA_PKI_KU_DECIPHER_ONLY       (1U << 8)

/* Trust domain flags */
#define KIRA_PKI_DOMAIN_ANY             0x00000000U
#define KIRA_PKI_DOMAIN_OS_IMAGE        (1U << 0)
#define KIRA_PKI_DOMAIN_KMOD            (1U << 1)
#define KIRA_PKI_DOMAIN_OTA_UPDATE      (1U << 2)
#define KIRA_PKI_DOMAIN_IPC_SERVICE     (1U << 3)
#define KIRA_PKI_DOMAIN_TLS             (1U << 4)

/* Status and error codes */
typedef enum kira_pki_err {
    KIRA_PKI_OK = 0,
    KIRA_PKI_ERR_ARGS = -1,
    KIRA_PKI_ERR_DER_TRUNCATED = -2,
    KIRA_PKI_ERR_DER_INDEFINITE_LEN = -3,
    KIRA_PKI_ERR_DER_NON_CANONICAL = -4,
    KIRA_PKI_ERR_DER_TRAILING = -5,
    KIRA_PKI_ERR_DER_DEPTH_EXCEEDED = -6,
    KIRA_PKI_ERR_DER_TAG_MISMATCH = -7,
    KIRA_PKI_ERR_DER_BAD_STRING = -8,
    KIRA_PKI_ERR_DER_BAD_TIME = -9,
    KIRA_PKI_ERR_CERT_VERSION = -10,
    KIRA_PKI_ERR_CERT_STRUCTURE = -11,
    KIRA_PKI_ERR_CERT_DUP_EXT = -12,
    KIRA_PKI_ERR_CERT_UNKNOWN_CRIT_EXT = -13,
    KIRA_PKI_ERR_ALG_UNSUPPORTED = -14,
    KIRA_PKI_ERR_ALG_MISMATCH = -15,
    KIRA_PKI_ERR_NO_CRYPTO_BACKEND = -16,
    KIRA_PKI_ERR_SCRATCH_TOO_SMALL = -17,
    KIRA_PKI_ERR_CHAIN_TOO_DEEP = -18,
    KIRA_PKI_ERR_UNTRUSTED_ROOT = -19,
    KIRA_PKI_ERR_ISSUER_MISMATCH = -20,
    KIRA_PKI_ERR_NOT_A_CA = -21,
    KIRA_PKI_ERR_KEY_USAGE = -22,
    KIRA_PKI_ERR_PATH_LEN_EXCEEDED = -23,
    KIRA_PKI_ERR_CERT_NOT_YET_VALID = -24,
    KIRA_PKI_ERR_CERT_EXPIRED = -25,
    KIRA_PKI_ERR_CERT_REVOKED = -26,
    KIRA_PKI_ERR_POLICY_PQC_REQUIRED = -27,
    KIRA_PKI_ERR_SIG_INVALID = -28,
    KIRA_PKI_ERR_HYBRID_PARTIAL_FAIL = -29,
    KIRA_PKI_ERR_SELFTEST_FAILED = -30
} kira_pki_err_t;

/* Closed algorithm registry identifiers */
typedef enum kira_pki_alg_id {
    KIRA_PKI_ALG_UNKNOWN = 0,
    KIRA_PKI_ALG_ED25519 = 1,
    KIRA_PKI_ALG_ECDSA_P256 = 2,
    KIRA_PKI_ALG_ML_DSA_65 = 3,
    KIRA_PKI_ALG_ML_DSA_87 = 4,
    KIRA_PKI_ALG_SLH_DSA_SHA2_128S = 5,
    KIRA_PKI_ALG_HYBRID_ED25519_ML65 = 6,
    KIRA_PKI_ALG_HYBRID_P256_ML65 = 7,
    KIRA_PKI_ALG_HYBRID_ED25519_ML87 = 8
} kira_pki_alg_id_t;

/* Immutable zero-copy byte slice */
typedef struct kira_pki_slice {
    const uint8_t *ptr;
    size_t         len;
} kira_pki_slice_t;

/* Canonical DER TLV descriptor */
typedef struct kira_pki_der_tlv {
    uint8_t          tag;
    bool             constructed;
    kira_pki_slice_t value;
    kira_pki_slice_t raw;
} kira_pki_der_tlv_t;

/* Zero-copy parsed X.509v3 certificate view */
typedef struct kira_pki_cert_view {
    uint8_t           version;
    kira_pki_slice_t  cert_raw;
    kira_pki_slice_t  tbs_raw;
    kira_pki_slice_t  serial_raw;
    kira_pki_slice_t  issuer_raw;
    kira_pki_slice_t  subject_raw;
    kira_pki_slice_t  pubkey_raw;
    kira_pki_slice_t  signature_raw;
    kira_pki_alg_id_t sig_alg_id;
    kira_pki_alg_id_t pubkey_alg_id;
    int64_t           not_before_unix;
    int64_t           not_after_unix;
    bool              has_basic_constraints;
    bool              is_ca;
    bool              has_path_len;
    uint8_t           path_len_constraint;
    bool              has_key_usage;
    uint16_t          key_usage_bits;
} kira_pki_cert_view_t;

/* Forward declarations for algorithm dispatch */
struct kira_pki_alg_ops;
struct kira_pki_scratch;

/* Caller-supplied primitive signature verification callback */
typedef int (*kira_pki_verify_primitive_fn_t)(kira_pki_alg_id_t alg,
                                              const uint8_t *pubkey,
                                              size_t pubkey_len,
                                              const uint8_t *msg,
                                              size_t msg_len,
                                              const uint8_t *sig,
                                              size_t sig_len,
                                              uint8_t *scratch_buf,
                                              size_t scratch_len,
                                              void *user_ctx);

typedef struct kira_pki_crypto_ops {
    kira_pki_verify_primitive_fn_t verify_primitive;
    void                          *user_ctx;
} kira_pki_crypto_ops_t;

/* Closed .rodata algorithm descriptor & dispatch entry */
typedef struct kira_pki_alg_ops {
    kira_pki_alg_id_t alg_id;
    const char       *name;
    const uint8_t    *oid_der;
    size_t            oid_der_len;
    bool              is_pqc;
    bool              is_hybrid;
    kira_pki_alg_id_t classical_alg;
    kira_pki_alg_id_t pqc_alg;
    size_t            min_pubkey_len;
    size_t            min_sig_len;
    size_t            scratch_required;
    int (*verify)(const struct kira_pki_alg_ops *self,
                  const kira_pki_crypto_ops_t *crypto,
                  kira_pki_slice_t pubkey,
                  kira_pki_slice_t msg,
                  kira_pki_slice_t sig,
                  struct kira_pki_scratch *scratch);
} kira_pki_alg_ops_t;

/* Immutable trust anchor descriptor */
typedef struct kira_pki_trust_anchor {
    kira_pki_slice_t cert_der;
    uint32_t         domain_flags;
} kira_pki_trust_anchor_t;

/* Immutable revocation entry (serial + optional issuer DER match) */
typedef struct kira_pki_revocation_entry {
    kira_pki_slice_t issuer_der;
    kira_pki_slice_t serial_raw;
    int64_t          revoked_at_unix;
} kira_pki_revocation_entry_t;

typedef bool (*kira_pki_revocation_cb_t)(const kira_pki_cert_view_t *cert,
                                         int64_t now_unix,
                                         void *user_ctx);

/* Immutable revocation filter */
typedef struct kira_pki_revocation_filter {
    const kira_pki_revocation_entry_t *entries;
    size_t                             entry_count;
    kira_pki_revocation_cb_t           check_cb;
    void                              *user_ctx;
} kira_pki_revocation_filter_t;

/* Immutable trust store (never mutated during verification) */
typedef struct kira_pki_trust_store {
    const kira_pki_trust_anchor_t      *anchors;
    size_t                              anchor_count;
    const kira_pki_revocation_filter_t *revocation;
} kira_pki_trust_store_t;

/* Caller-owned scratchpad & bump arena (reset per chain link) */
typedef struct kira_pki_scratch {
    kira_pki_cert_view_t parsed_chain[KIRA_PKI_MAX_CHAIN_DEPTH];
    kira_pki_cert_view_t anchor_view;
    size_t               chain_len;
    uint8_t             *arena_buf;
    size_t               arena_cap;
    size_t               arena_used;
    size_t               arena_high_water;
} kira_pki_scratch_t;

/* Verification policy options */
typedef struct kira_pki_verify_opts {
    int64_t                      now_unix;
    uint32_t                     required_domain;
    bool                         require_pqc_or_hybrid;
    bool                         require_hybrid;
    uint8_t                      max_chain_depth;
    const kira_pki_crypto_ops_t *crypto;
} kira_pki_verify_opts_t;

/* Verification diagnostic result */
typedef struct kira_pki_verify_result {
    int               status;
    size_t            verified_depth;
    size_t            failing_cert_index;
    kira_pki_alg_id_t leaf_alg;
    bool              all_pqc_or_hybrid;
    size_t            arena_high_water;
} kira_pki_verify_result_t;

/* Scratchpad lifecycle */
int  kira_pki_scratch_init(kira_pki_scratch_t *scratch,
                           uint8_t *arena_buf,
                           size_t arena_cap);
void kira_pki_scratch_reset_arena(kira_pki_scratch_t *scratch);
uint8_t *kira_pki_scratch_alloc(kira_pki_scratch_t *scratch,
                                size_t bytes,
                                size_t align);

/* Strict canonical DER TLV parser */
int kira_pki_der_read_tlv(const uint8_t *buf,
                          size_t buf_len,
                          size_t *offset,
                          kira_pki_der_tlv_t *out);

int kira_pki_der_validate_tree(const uint8_t *buf,
                               size_t buf_len,
                               uint8_t max_depth);

/* Closed .rodata algorithm lookup */
const kira_pki_alg_ops_t *kira_pki_alg_lookup_id(kira_pki_alg_id_t alg_id);
const kira_pki_alg_ops_t *kira_pki_alg_lookup_oid(const uint8_t *oid_der,
                                                  size_t oid_len);
const char *kira_pki_alg_name(kira_pki_alg_id_t alg_id);

/* Zero-copy X.509v3 certificate parser */
int kira_pki_parse_cert(const uint8_t *der,
                        size_t der_len,
                        kira_pki_cert_view_t *out);

/* Chain verification against immutable trust store */
int kira_pki_verify_chain(const kira_pki_trust_store_t *store,
                          const kira_pki_slice_t *chain_der,
                          size_t chain_len,
                          const kira_pki_verify_opts_t *opts,
                          kira_pki_scratch_t *scratch,
                          kira_pki_verify_result_t *out_result);

/* Human-readable error string */
const char *kira_pki_strerror(int err);

/* Built-in self-test (returns 0 on pass, negative error on failure) */
int kira_pki_trust_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PKI_TRUST_H */
