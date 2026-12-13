#ifndef KIRA_TRUST_CHAIN_H
#define KIRA_TRUST_CHAIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N159 Kira-TrustChain & N171 ChromeOS vboot-style TPM 2.0 Anti-Rollback Guard
 *
 * Clean-Room Cross-OS Root-of-Trust certificate pin chain verifier,
 * revocation epoch & SPKI pin revocation enforcement, and monotonic
 * TPM 2.0 NV security-version anti-rollback counter guard for kira-pkg & kira-ctl.
 *
 * Pure ISO C11, zero external dependencies, 0 B static .bss (caller-owned
 * kira_trust_store_t), constant-time 32-byte digest comparison, strict chain
 * depth cap (<= 6), and zero heap allocations.
 */

#define KIRA_TRUST_DIGEST_SIZE       32u
#define KIRA_TRUST_SIG_SIZE          64u
#define KIRA_TRUST_MAX_CHAIN_DEPTH    6u
#define KIRA_TRUST_MAX_ROOT_PINS     16u
#define KIRA_TRUST_MAX_REVOKED_PINS  32u
#define KIRA_TRUST_SUBJECT_MAX       48u

#define KIRA_TRUST_CERT_MAGIC        0x4354524Bu /* "KRTC" little-endian */
#define KIRA_TRUST_CERT_VERSION      1u
#define KIRA_TRUST_NV_MAGIC          0x564E544Bu /* "KTNV" little-endian */
#define KIRA_TRUST_NV_INDEX_DEFAULT  0x01400402u

/* Canonical domain-separated certificate transcript length in bytes:
 * "KiraCertV1"(10) + ver(1) + origin(1) + path_len(1) + roles(2) +
 * rev_epoch(4) + sec_ver(8) + not_before(8) + not_after(8) +
 * subject(48) + pubkey(32) + issuer_pin(32) = 155 bytes. */
#define KIRA_TRUST_TRANSCRIPT_LEN    155u

/* Pack/unpack 64-bit monotonic security version:
 * upper 32 bits = OS/kernel security version, lower 32 bits = pkg/ctl security version. */
#define KIRA_TRUST_VER_PACK(os_ver, pkg_ver) \
    ((((uint64_t)(os_ver) & 0xFFFFFFFFULL) << 32) | ((uint64_t)(pkg_ver) & 0xFFFFFFFFULL))
#define KIRA_TRUST_VER_OS(v)  ((uint32_t)(((uint64_t)(v) >> 32) & 0xFFFFFFFFULL))
#define KIRA_TRUST_VER_PKG(v) ((uint32_t)((uint64_t)(v) & 0xFFFFFFFFULL))

/* ---- Cross-OS Root-of-Trust Origin Identifier ---- */
typedef enum {
    KIRA_TRUST_ORIGIN_KIRAOS   = 0u,
    KIRA_TRUST_ORIGIN_LINUX    = 1u,
    KIRA_TRUST_ORIGIN_CHROMEOS = 2u,
    KIRA_TRUST_ORIGIN_MACOS    = 3u,
    KIRA_TRUST_ORIGIN_WINDOWS  = 4u,
    KIRA_TRUST_ORIGIN_ANDROID  = 5u
} kira_trust_origin_t;

/* ---- Certificate Role / Key-Usage Bitmask ---- */
typedef enum {
    KIRA_TRUST_ROLE_NONE         = 0x0000u,
    KIRA_TRUST_ROLE_ROOT_CA      = 0x0001u,
    KIRA_TRUST_ROLE_INTERMEDIATE = 0x0002u,
    KIRA_TRUST_ROLE_PKG_SIGNER   = 0x0004u,
    KIRA_TRUST_ROLE_CTL_SIGNER   = 0x0008u,
    KIRA_TRUST_ROLE_CROSS_OS     = 0x0010u
} kira_trust_role_t;

/* ---- Verification & Anti-Rollback Error Codes ---- */
typedef enum {
    KIRA_TRUST_OK                  =   0,
    KIRA_TRUST_ERR_INVALID_ARG     =  -1,
    KIRA_TRUST_ERR_CHAIN_EMPTY     =  -2,
    KIRA_TRUST_ERR_CHAIN_TOO_DEEP  =  -3,
    KIRA_TRUST_ERR_BAD_MAGIC       =  -4,
    KIRA_TRUST_ERR_BAD_VERSION     =  -5,
    KIRA_TRUST_ERR_MALFORMED       =  -6,
    KIRA_TRUST_ERR_NOT_YET_VALID   =  -7,
    KIRA_TRUST_ERR_EXPIRED         =  -8,
    KIRA_TRUST_ERR_REVOKED_EPOCH   =  -9,
    KIRA_TRUST_ERR_REVOKED_PIN     = -10,
    KIRA_TRUST_ERR_UNTRUSTED_ROOT  = -11,
    KIRA_TRUST_ERR_PIN_MISMATCH    = -12,
    KIRA_TRUST_ERR_SIG_INVALID     = -13,
    KIRA_TRUST_ERR_ROLE_VIOLATION  = -14,
    KIRA_TRUST_ERR_ROLLBACK        = -15,
    KIRA_TRUST_ERR_NV_LOCKED       = -16,
    KIRA_TRUST_ERR_STORE_FULL      = -17,
    KIRA_TRUST_ERR_LOOP_DETECTED   = -18
} kira_trust_err_t;

/* Signature verifier callback matching kira_ed25519_verify(): 1=valid, 0=invalid. */
typedef int (*kira_trust_verify_fn)(const uint8_t pk[KIRA_TRUST_DIGEST_SIZE],
                                    const uint8_t *msg,
                                    size_t msg_len,
                                    const uint8_t sig[KIRA_TRUST_SIG_SIZE]);

/* ---- N171 ChromeOS vboot-style TPM 2.0 Monotonic NV Counter Guard (56 B) ---- */
typedef struct {
    uint32_t magic;
    uint32_t nv_index;
    uint64_t nv_min_ver;
    uint32_t write_count;
    uint8_t  write_locked;
    uint8_t  _pad[3];
    uint8_t  state_mac[KIRA_TRUST_DIGEST_SIZE];
} kira_trust_nv_counter_t;

_Static_assert(sizeof(kira_trust_nv_counter_t) == 56u,
               "kira_trust_nv_counter_t must be exactly 56 bytes");

/* ---- Clean-Room Cross-OS Certificate Node (216 B, stack-safe) ---- */
typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  origin_os;
    uint8_t  path_len_limit;
    uint8_t  _pad0;
    uint16_t roles;
    uint16_t _pad1;
    uint32_t revocation_epoch;
    uint64_t security_version;
    uint64_t not_before_unix;
    uint64_t not_after_unix;
    char     subject[KIRA_TRUST_SUBJECT_MAX];
    uint8_t  pubkey[KIRA_TRUST_DIGEST_SIZE];
    uint8_t  issuer_pin[KIRA_TRUST_DIGEST_SIZE];
    uint8_t  signature[KIRA_TRUST_SIG_SIZE];
} kira_trust_cert_t;

_Static_assert(sizeof(kira_trust_cert_t) == 216u,
               "kira_trust_cert_t must be exactly 216 bytes");

/* ---- Caller-Owned Trust Store (0 B static .bss) ---- */
typedef struct {
    uint32_t                min_revocation_epoch;
    uint32_t                root_pin_count;
    uint32_t                revoked_pin_count;
    uint32_t                _pad;
    uint8_t                 root_pins[KIRA_TRUST_MAX_ROOT_PINS][KIRA_TRUST_DIGEST_SIZE];
    uint8_t                 revoked_pins[KIRA_TRUST_MAX_REVOKED_PINS][KIRA_TRUST_DIGEST_SIZE];
    kira_trust_nv_counter_t nv_counter;
    kira_trust_verify_fn    verify_sig; /* NULL selects built-in SHA-256 transcript verifier */
} kira_trust_store_t;

/* ---- Structured Verification Verdict ---- */
typedef struct {
    int32_t  err_code;
    uint32_t verified_depth;
    int32_t  failed_index;
    uint32_t min_chain_epoch;
    uint64_t leaf_security_version;
    uint8_t  leaf_spki_pin[KIRA_TRUST_DIGEST_SIZE];
    uint8_t  root_spki_pin[KIRA_TRUST_DIGEST_SIZE];
} kira_trust_verdict_t;

/* ---- Core Cryptographic & Constant-Time Primitives ---- */

/* Self-contained FIPS 180-4 SHA-256 helper. */
void kira_trust_sha256(const uint8_t *data, size_t len,
                       uint8_t out_digest[KIRA_TRUST_DIGEST_SIZE]);

/* Constant-time 32-byte digest comparison (no early exit): returns 1 if equal, 0 otherwise. */
int kira_trust_ct_digest_eq(const uint8_t a[KIRA_TRUST_DIGEST_SIZE],
                            const uint8_t b[KIRA_TRUST_DIGEST_SIZE]);

/* Compute domain-separated SHA-256 SPKI pin ("KiraSPKI-V1" || pubkey[32]). */
int kira_trust_compute_spki_pin(const uint8_t pubkey[KIRA_TRUST_DIGEST_SIZE],
                                uint8_t out_pin[KIRA_TRUST_DIGEST_SIZE]);

/* Serialize canonical 155-byte little-endian certificate signing transcript. */
int kira_trust_build_transcript(const kira_trust_cert_t *cert,
                                uint8_t out_msg[KIRA_TRUST_TRANSCRIPT_LEN]);

/* Built-in deterministic SHA-256 transcript signer/verifier (used when verify_sig == NULL). */
int kira_trust_builtin_sign(const uint8_t issuer_pk[KIRA_TRUST_DIGEST_SIZE],
                            const uint8_t *msg,
                            size_t msg_len,
                            uint8_t out_sig[KIRA_TRUST_SIG_SIZE]);

int kira_trust_builtin_verify(const uint8_t issuer_pk[KIRA_TRUST_DIGEST_SIZE],
                              const uint8_t *msg,
                              size_t msg_len,
                              const uint8_t sig[KIRA_TRUST_SIG_SIZE]);

/* ---- N171 Monotonic Anti-Rollback TPM 2.0 NV Counter Guard ---- */

int kira_trust_nv_init(kira_trust_nv_counter_t *nv,
                       uint32_t nv_index,
                       uint64_t initial_min_ver);

int kira_trust_nv_verify_integrity(const kira_trust_nv_counter_t *nv);

/* Strict monotonic check: returns KIRA_TRUST_ERR_ROLLBACK if candidate_ver < nv_min_ver. */
int kira_trust_nv_check(const kira_trust_nv_counter_t *nv, uint64_t candidate_ver);

/* Monotonically advance NV floor; rejects downgrade or writes after NV WriteLock. */
int kira_trust_nv_advance(kira_trust_nv_counter_t *nv, uint64_t new_ver);

/* Assert TPM2_NV_WriteLock for the remainder of the boot cycle. */
int kira_trust_nv_lock(kira_trust_nv_counter_t *nv);

/* ---- Caller-Owned Trust Store Management ---- */

int kira_trust_store_init(kira_trust_store_t *store,
                          uint32_t min_revocation_epoch,
                          uint32_t nv_index,
                          uint64_t nv_min_ver,
                          kira_trust_verify_fn verify_sig);

int kira_trust_store_add_root_pin(kira_trust_store_t *store,
                                  const uint8_t pin[KIRA_TRUST_DIGEST_SIZE]);

int kira_trust_store_revoke_pin(kira_trust_store_t *store,
                                const uint8_t pin[KIRA_TRUST_DIGEST_SIZE]);

/* Monotonically advance minimum revocation epoch; rejects epoch downgrade. */
int kira_trust_store_advance_epoch(kira_trust_store_t *store, uint32_t new_min_epoch);

/* ---- Certificate Pin Chain Verifier (chain[0] = leaf .. chain[len-1] = root) ---- */

int kira_trust_verify_chain(const kira_trust_store_t *store,
                            const kira_trust_cert_t *chain,
                            size_t chain_len,
                            uint16_t required_leaf_role,
                            uint64_t now_unix,
                            kira_trust_verdict_t *out_verdict);

/* Verify chain and optionally advance the NV anti-rollback floor to leaf security_version. */
int kira_trust_verify_and_promote(kira_trust_store_t *store,
                                  const kira_trust_cert_t *chain,
                                  size_t chain_len,
                                  uint16_t required_leaf_role,
                                  uint64_t now_unix,
                                  bool promote_nv,
                                  kira_trust_verdict_t *out_verdict);

/* Self-contained deterministic self-test entrypoint (returns 0 on pass). */
int kira_trust_chain_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TRUST_CHAIN_H */
