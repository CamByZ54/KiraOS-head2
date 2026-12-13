#ifndef KIRA_PROV_GATE_H
#define KIRA_PROV_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_crypto.h"
#include "kira_ed25519.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N145 Kira-ProvGate: macOS/iOS Code-Signing, Provisioning Profile,
 * CDHash SHA-256 Pinning, SIP Entitlement Gate, and fs-verity Provenance
 * Fail-Closed Execution Gate for kira-pkg / kira-init.
 *
 * Pure ISO C11, zero static .bss globals, zero heap allocations,
 * all structs compact and stack-safe (<= 256 B).
 */

#define KIRA_PROV_XATTR_NAME             "security.kira.prov"
#define KIRA_PROV_MAGIC                  0x5652504Bu /* "KPRV" little-endian */
#define KIRA_PROV_PROFILE_MAGIC          0x4650524Bu /* "KRPF" little-endian */
#define KIRA_PROV_GATE_VERSION           1u

#define KIRA_PROV_SHA256_LEN             KIRA_SHA256_DIGEST_SIZE       /* 32 B */
#define KIRA_PROV_PK_LEN                 KIRA_ED25519_PUBLIC_KEY_SIZE  /* 32 B */
#define KIRA_PROV_SIG_LEN                KIRA_ED25519_SIGNATURE_SIZE   /* 64 B */

/* RFC N145 112-byte signed security.kira.prov xattr record */
#define KIRA_PROV_RECORD_SIZE            112u /* 16 B hdr + 32 B sha256 + 64 B sig */
#define KIRA_PROV_TRANSCRIPT_LEN         54u  /* "KiraProvV1"(10) + 12 B + 32 B sha256 */

/* Canonical binary provisioning profile envelope */
#define KIRA_PROV_TEAM_ID_MAX            16u
#define KIRA_PROV_BUNDLE_ID_MAX          64u
#define KIRA_PROV_PROFILE_WIRE_SIZE      216u /* 152 B signed payload + 64 B Ed25519 sig */
#define KIRA_PROV_PROFILE_TRANSCRIPT_LEN 158u /* "KiraProfV1"(10) + 148 B payload[4..151] */

/* ---- Trust States (5-state fail-closed lattice) ---- */
typedef enum {
    KIRA_PROV_REVOKED      = 0u,
    KIRA_PROV_QUARANTINED  = 1u,
    KIRA_PROV_DEV_LOCAL    = 2u,
    KIRA_PROV_PKG_VERIFIED = 3u,
    KIRA_PROV_SEALED_SYS   = 4u
} kira_prov_state_t;

/* ---- Execution / Code-Signing Flags ---- */
typedef enum {
    KIRA_PROV_FLAG_NONE               = 0x0000u,
    KIRA_PROV_FLAG_INTERPRETER        = 0x0001u, /* Requires AT_EXECVE_CHECK */
    KIRA_PROV_FLAG_SANDBOX_REQ        = 0x0002u, /* Must run under kira-sandbox */
    KIRA_PROV_FLAG_HARDENED_RUNTIME   = 0x0004u, /* Hardened runtime enforced */
    KIRA_PROV_FLAG_LIBRARY_VALIDATION = 0x0008u  /* Strict library validation */
} kira_prov_flags_t;

/* ---- Gate Error / Verdict Codes ---- */
typedef enum {
    KIRA_PROV_OK                  =   0,
    KIRA_PROV_ERR_INVALID_ARG     =  -1,
    KIRA_PROV_ERR_TRUNCATED       =  -2,
    KIRA_PROV_ERR_BAD_MAGIC       =  -3,
    KIRA_PROV_ERR_BAD_VERSION     =  -4,
    KIRA_PROV_ERR_MALFORMED       =  -5,
    KIRA_PROV_ERR_REVOKED         =  -6,
    KIRA_PROV_ERR_QUARANTINED     =  -7,
    KIRA_PROV_ERR_EPOCH_ROLLBACK  =  -8,
    KIRA_PROV_ERR_NOT_YET_VALID   =  -9,
    KIRA_PROV_ERR_EXPIRED         = -10,
    KIRA_PROV_ERR_CDHASH_MISMATCH = -11,
    KIRA_PROV_ERR_SIG_INVALID     = -12,
    KIRA_PROV_ERR_SIP_ENTITLEMENT = -13,
    KIRA_PROV_ERR_DEV_DISALLOWED  = -14,
    KIRA_PROV_ERR_FSVERITY_FAIL   = -15
} kira_prov_err_t;

/* ---- 64-Bit SIP & Code-Signing Entitlement Bitmask ---- */
/* Standard sandbox-compatible entitlements (bits 0..7) */
#define KIRA_ENT_APP_SANDBOX                (1ULL << 0)
#define KIRA_ENT_NETWORK_CLIENT             (1ULL << 1)
#define KIRA_ENT_NETWORK_SERVER             (1ULL << 2)
#define KIRA_ENT_FILES_USER_SELECTED        (1ULL << 3)
#define KIRA_ENT_DEVICE_AUDIO_INPUT         (1ULL << 4)
#define KIRA_ENT_DEVICE_CAMERA              (1ULL << 5)
#define KIRA_ENT_HARDENED_RUNTIME           (1ULL << 6)
#define KIRA_ENT_KEYCHAIN_ACCESS            (1ULL << 7)

/* Restricted / dangerous SIP & CS entitlements (bits 16..24) */
#define KIRA_ENT_GET_TASK_ALLOW             (1ULL << 16) /* get-task-allow */
#define KIRA_ENT_CS_ALLOW_UNSIGNED_EXEC_MEM (1ULL << 17) /* cs.allow-unsigned-executable-memory */
#define KIRA_ENT_CS_ALLOW_JIT               (1ULL << 18) /* cs.allow-jit */
#define KIRA_ENT_CS_DISABLE_LIB_VALIDATION  (1ULL << 19) /* cs.disable-library-validation */
#define KIRA_ENT_CS_ALLOW_DYLD_ENV_VARS     (1ULL << 20) /* cs.allow-dyld-environment-variables */
#define KIRA_ENT_PRIVATE_NO_SANDBOX         (1ULL << 21) /* private.security.no-sandbox */
#define KIRA_ENT_PRIVATE_CONTAINER_BYPASS   (1ULL << 22) /* private.security.container-required=false */
#define KIRA_ENT_SIP_ROOTLESS_BYPASS        (1ULL << 23) /* rootless.install / SIP bypass */
#define KIRA_ENT_TASK_FOR_PID               (1ULL << 24) /* task_for_pid-allow */

#define KIRA_ENT_SAFE_MASK \
    (KIRA_ENT_APP_SANDBOX | KIRA_ENT_NETWORK_CLIENT | KIRA_ENT_NETWORK_SERVER | \
     KIRA_ENT_FILES_USER_SELECTED | KIRA_ENT_DEVICE_AUDIO_INPUT |               \
     KIRA_ENT_DEVICE_CAMERA | KIRA_ENT_HARDENED_RUNTIME | KIRA_ENT_KEYCHAIN_ACCESS)

#define KIRA_ENT_SIP_FORBIDDEN_MASK \
    (KIRA_ENT_GET_TASK_ALLOW | KIRA_ENT_CS_ALLOW_UNSIGNED_EXEC_MEM |            \
     KIRA_ENT_CS_ALLOW_JIT | KIRA_ENT_CS_DISABLE_LIB_VALIDATION |               \
     KIRA_ENT_CS_ALLOW_DYLD_ENV_VARS | KIRA_ENT_PRIVATE_NO_SANDBOX |            \
     KIRA_ENT_PRIVATE_CONTAINER_BYPASS | KIRA_ENT_SIP_ROOTLESS_BYPASS |         \
     KIRA_ENT_TASK_FOR_PID)

#define KIRA_ENT_KNOWN_MASK (KIRA_ENT_SAFE_MASK | KIRA_ENT_SIP_FORBIDDEN_MASK)

/* Matches kira_ed25519_verify() in include/kira_ed25519.h verbatim (1=valid, 0=invalid). */
typedef int (*kira_prov_verify_fn)(const uint8_t pk[32],
                                   const uint8_t *msg,
                                   size_t msg_len,
                                   const uint8_t sig[64]);

/* ---- Compact Provenance Xattr Record (112 B, stack-safe) ---- */
typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  state;
    uint16_t flags;
    uint32_t policy_epoch;
    uint32_t origin_id;
    uint8_t  fsverity_sha256[KIRA_PROV_SHA256_LEN];
    uint8_t  ed25519_sig[KIRA_PROV_SIG_LEN];
} kira_prov_record_t;

_Static_assert(sizeof(kira_prov_record_t) == KIRA_PROV_RECORD_SIZE,
               "kira_prov_record_t must be exactly 112 bytes");

/* ---- Compact Provisioning Profile Struct (216 B, stack-safe) ---- */
typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  trust_state;
    uint16_t flags;
    uint32_t policy_epoch;
    uint32_t origin_id;
    uint64_t not_before_unix;
    uint64_t expires_unix;
    uint64_t entitlement_mask;
    char     team_id[KIRA_PROV_TEAM_ID_MAX];
    char     bundle_id[KIRA_PROV_BUNDLE_ID_MAX];
    uint8_t  cdhash_sha256[KIRA_PROV_SHA256_LEN];
    uint8_t  ed25519_sig[KIRA_PROV_SIG_LEN];
} kira_prov_profile_t;

_Static_assert(sizeof(kira_prov_profile_t) == KIRA_PROV_PROFILE_WIRE_SIZE,
               "kira_prov_profile_t must be exactly 216 bytes");

/* ---- Gate Policy Configuration (<= 136 B, stack-safe) ---- */
typedef struct {
    uint32_t            min_policy_epoch;
    uint8_t             allow_dev_local;
    uint8_t             require_sandbox_for_dev;
    uint8_t             allow_unknown_entitlements;
    uint8_t             _pad;
    uint64_t            forbidden_entitlement_mask;
    uint64_t            dev_allowed_entitlement_mask;
    uint8_t             sys_root_pk[KIRA_PROV_PK_LEN];
    uint8_t             pkg_root_pk[KIRA_PROV_PK_LEN];
    uint8_t             dev_local_pk[KIRA_PROV_PK_LEN];
    kira_prov_verify_fn verify_ed25519; /* NULL defaults to kira_ed25519_verify */
} kira_prov_policy_t;

/* ---- Gate Evaluation Verdict (24 B, stack-safe) ---- */
typedef struct {
    int32_t  err_code;            /* KIRA_PROV_OK (0) = ALLOW, negative kira_prov_err_t = DENY */
    uint32_t origin_id;
    uint64_t denied_entitlements; /* Forbidden/unknown entitlement bits triggering denial */
    uint16_t flags;
    uint8_t  state;
    uint8_t  _pad[5];
} kira_prov_verdict_t;

_Static_assert(sizeof(kira_prov_verdict_t) == 24u,
               "kira_prov_verdict_t must be exactly 24 bytes");

/* Initialize a strict fail-closed SIP & provisioning policy (0 B BSS). */
void kira_prov_policy_init_strict(kira_prov_policy_t *pol);

/* Map a canonical macOS/iOS entitlement key string to its 64-bit bitmask bit. */
int kira_prov_entitlement_from_key(const char *key, uint64_t *out_bit);

/* Validate an entitlement bitmask against SIP forbidden & unknown bit policy. */
kira_prov_err_t kira_prov_check_entitlements(uint64_t entitlement_mask,
                                             kira_prov_state_t state,
                                             const kira_prov_policy_t *pol,
                                             uint64_t *out_denied_mask);

/* Compute SHA-256 CDHash over a Code Directory blob using kira_sha256(). */
int kira_prov_compute_cdhash(const uint8_t *code_dir,
                             size_t code_dir_len,
                             uint8_t out_cdhash[KIRA_PROV_SHA256_LEN]);

/* Constant-time 32-byte CDHash comparison: returns 1 if equal, 0 otherwise. */
int kira_prov_cdhash_equal(const uint8_t expected[KIRA_PROV_SHA256_LEN],
                           const uint8_t measured[KIRA_PROV_SHA256_LEN]);

/* Build canonical 158-byte domain-separated provisioning profile transcript. */
int kira_prov_profile_build_transcript(const kira_prov_profile_t *prof,
                                       uint8_t out_msg[KIRA_PROV_PROFILE_TRANSCRIPT_LEN]);

/* Serialize a provisioning profile into canonical 216-byte little-endian wire format. */
int kira_prov_profile_encode(const kira_prov_profile_t *prof,
                             uint8_t out_raw[KIRA_PROV_PROFILE_WIRE_SIZE]);

/* Parse and structurally validate a raw binary provisioning profile. */
kira_prov_err_t kira_prov_profile_parse(const uint8_t *raw,
                                        size_t raw_len,
                                        kira_prov_profile_t *out_prof);

/* Full fail-closed provisioning profile gate (parse + state + epoch + time + SIP + CDHash + Ed25519). */
kira_prov_verdict_t kira_prov_gate_verify_profile(const uint8_t *raw,
                                                  size_t raw_len,
                                                  const uint8_t measured_cdhash[KIRA_PROV_SHA256_LEN],
                                                  uint64_t now_unix,
                                                  const kira_prov_policy_t *pol);

/* Serialize an RFC N145 112-byte little-endian security.kira.prov xattr record. */
int kira_prov_record_encode(const kira_prov_record_t *rec,
                            uint8_t out_raw[KIRA_PROV_RECORD_SIZE]);

/* Build the 54-byte canonical domain-separated transcript ("KiraProvV1" || ...). */
int kira_prov_record_build_transcript(const kira_prov_record_t *rec,
                                      const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN],
                                      uint8_t out_msg[KIRA_PROV_TRANSCRIPT_LEN]);

/* Offline/unit-testable gate for 112-byte security.kira.prov xattr + measured SHA-256. */
kira_prov_verdict_t kira_prov_gate_eval_record(const uint8_t *raw,
                                               size_t raw_len,
                                               const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN],
                                               const kira_prov_policy_t *pol);

/* Live Linux fd gate (fstat + FS_IOC_MEASURE_VERITY + fgetxattr -> eval_record). */
kira_prov_verdict_t kira_prov_gate_check_fd(int fd, const kira_prov_policy_t *pol);

/* Self-contained deterministic self-test entrypoint (returns 0 on pass). */
int kira_prov_gate_selftest(void);

/* ---- N200 Kira-AppCertSign: Multi-OS Binary Format & Cert Policy Gate ---- */

typedef enum {
    KIRA_FMT_UNKNOWN = 0u,
    KIRA_FMT_ELF     = 1u,
    KIRA_FMT_PE      = 2u,
    KIRA_FMT_MACHO   = 3u,
    KIRA_FMT_APK     = 4u
} kira_w47_bin_fmt_t;

typedef struct {
    uint8_t  pinned_fp[KIRA_PROV_SHA256_LEN];
    uint32_t min_revocation_epoch;
    uint32_t _pad;
    uint64_t not_before_s;
    uint64_t not_after_s;
} kira_w47_cert_policy_t;

_Static_assert(sizeof(kira_w47_cert_policy_t) == 56u,
               "kira_w47_cert_policy_t must be exactly 56 bytes");

/* Detect executable/package container format from leading magic bytes. */
kira_w47_bin_fmt_t kira_w47_detect_bin_fmt(const uint8_t *hdr, size_t len);

/*
 * Fail-closed unified multi-OS certificate policy & revocation-epoch gate.
 * Returns KIRA_PROV_OK (0) on acceptance, or negative kira_prov_err_t on denial.
 */
int kira_w47_verify_appcert(const kira_w47_cert_policy_t *pol,
                            const uint8_t presented_fp[32],
                            uint32_t presented_epoch,
                            uint64_t now_s);

/* Deterministic in-memory self-test for N200 Kira-AppCertSign (returns 0 on pass). */
int kira_w47_appcert_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROV_GATE_H */
