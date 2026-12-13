#ifndef KIRA_ANDROID_KEYSTORE_H
#define KIRA_ANDROID_KEYSTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Android KeyMint / Keystore2 Hardware-Backed Key
 * Authorization & Attestation Policy Enforcer for Waydroid
 *
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 *
 * Implements:
 *   - Hardware-backed key registry (kira_aks_store_t) strictly scoped by
 *     (uid, alias) to enforce Android UID isolation and prevent cross-app
 *     key access.
 *   - KeyMint authorization attributes: purpose bitmask (SIGN, VERIFY,
 *     ENCRYPT, DECRYPT, WRAP_KEY), security level (SOFTWARE,
 *     TRUSTED_ENVIRONMENT, STRONGBOX), biometric/PIN auth recency timeout,
 *     monotonic per-boot usage counter, and active/origination time windows.
 *   - Policy evaluator (kira_aks_authorize_op) enforcing UID isolation,
 *     revocation, device lock state, purpose match, time bounds, user
 *     authentication recency, and atomic per-boot usage decrement.
 *   - Hardware-bound KeyMint attestation record generation (RFC 2104
 *     HMAC-SHA256 bound) and attestation policy verification (security level,
 *     verified boot, patch level, challenge binding, and tamper detection).
 *   - CSPRNG root key provisioning via getrandom(2) (/dev/urandom fallback),
 *     deterministic seeded init for testing, and volatile memory zeroization.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_AKS_MAX_KEYS           128U
#define KIRA_AKS_MAX_ALIAS_LEN      64U
#define KIRA_AKS_MAX_CHALLENGE_LEN  64U
#define KIRA_AKS_DIGEST_LEN         32U

/* KeyMint purpose bitmask */
#define KIRA_AKS_PURPOSE_SIGN       (1U << 0)
#define KIRA_AKS_PURPOSE_VERIFY     (1U << 1)
#define KIRA_AKS_PURPOSE_ENCRYPT    (1U << 2)
#define KIRA_AKS_PURPOSE_DECRYPT    (1U << 3)
#define KIRA_AKS_PURPOSE_WRAP_KEY   (1U << 4)
#define KIRA_AKS_PURPOSE_ALL        (KIRA_AKS_PURPOSE_SIGN | \
                                     KIRA_AKS_PURPOSE_VERIFY | \
                                     KIRA_AKS_PURPOSE_ENCRYPT | \
                                     KIRA_AKS_PURPOSE_DECRYPT | \
                                     KIRA_AKS_PURPOSE_WRAP_KEY)

typedef enum {
    KIRA_AKS_OK              =  0,
    KIRA_AKS_ERR_INVAL       = -1,
    KIRA_AKS_ERR_FULL        = -2,
    KIRA_AKS_ERR_EXISTS      = -3,
    KIRA_AKS_ERR_NOT_FOUND   = -4,
    KIRA_AKS_ERR_DENIED      = -5,
    KIRA_AKS_ERR_ATTEST_FAIL = -6
} kira_aks_status_t;

typedef enum {
    KIRA_AKS_SEC_SOFTWARE            = 0,
    KIRA_AKS_SEC_TRUSTED_ENVIRONMENT = 1,
    KIRA_AKS_SEC_STRONGBOX           = 2
} kira_aks_security_level_t;

typedef enum {
    KIRA_AKS_ALG_AES  = 0,
    KIRA_AKS_ALG_EC   = 1,
    KIRA_AKS_ALG_RSA  = 2,
    KIRA_AKS_ALG_HMAC = 3
} kira_aks_algorithm_t;

typedef enum {
    KIRA_AKS_BOOT_VERIFIED    = 0,
    KIRA_AKS_BOOT_SELF_SIGNED = 1,
    KIRA_AKS_BOOT_UNVERIFIED  = 2,
    KIRA_AKS_BOOT_FAILED      = 3
} kira_aks_boot_state_t;

typedef enum {
    KIRA_AKS_DENY_NONE              = 0,
    KIRA_AKS_DENY_INVALID_ARGS      = 1,
    KIRA_AKS_DENY_KEY_NOT_FOUND     = 2,
    KIRA_AKS_DENY_UID_ISOLATION     = 3,
    KIRA_AKS_DENY_KEY_REVOKED       = 4,
    KIRA_AKS_DENY_DEVICE_LOCKED     = 5,
    KIRA_AKS_DENY_PURPOSE_MISMATCH  = 6,
    KIRA_AKS_DENY_NOT_YET_ACTIVE    = 7,
    KIRA_AKS_DENY_EXPIRED           = 8,
    KIRA_AKS_DENY_AUTH_REQUIRED     = 9,
    KIRA_AKS_DENY_AUTH_EXPIRED      = 10,
    KIRA_AKS_DENY_MAX_USES_EXCEEDED = 11
} kira_aks_deny_reason_t;

/* KeyMint key authorization attributes */
typedef struct {
    uint32_t                  purpose_mask;
    kira_aks_security_level_t security_level;
    kira_aks_algorithm_t      algorithm;
    uint16_t                  key_size_bits;
    bool                      auth_required;
    bool                      unlocked_device_required;
    bool                      rollback_resistant;
    uint32_t                  auth_timeout_sec;      /* 0 = per-op fresh auth when auth_required */
    uint32_t                  max_uses_per_boot;     /* 0 = unlimited uses per boot */
    uint64_t                  active_not_before_sec; /* 0 = immediately active */
    uint64_t                  origination_expire_sec;/* 0 = no expiration */
} kira_aks_auth_attrs_t;

/* Registry slot representing a hardware-backed key scoped by (uid, alias) */
typedef struct {
    bool                  in_use;
    bool                  revoked;
    uint32_t              uid;
    char                  alias[KIRA_AKS_MAX_ALIAS_LEN];
    uint64_t              key_handle;
    uint64_t              created_at_sec;
    kira_aks_auth_attrs_t attrs;
    uint32_t              remaining_uses_this_boot;
    uint64_t              total_uses;
    uint64_t              last_used_sec;
    uint8_t               key_blob_digest[KIRA_AKS_DIGEST_LEN];
} kira_aks_key_entry_t;

/* Result of a policy authorization evaluation */
typedef struct {
    bool                      allowed;
    kira_aks_deny_reason_t    reason;
    kira_aks_security_level_t security_level;
    uint64_t                  key_handle;
    uint32_t                  remaining_uses; /* valid when has_use_limit is true */
    bool                      has_use_limit;
    uint64_t                  auth_age_sec;
} kira_aks_decision_t;

/* Hardware-bound KeyMint attestation record */
typedef struct {
    uint32_t                  uid;
    char                      alias[KIRA_AKS_MAX_ALIAS_LEN];
    uint64_t                  key_handle;
    kira_aks_security_level_t keymint_security_level;
    kira_aks_security_level_t attestation_security_level;
    kira_aks_boot_state_t     verified_boot_state;
    bool                      boot_device_locked;
    uint32_t                  os_version;
    uint32_t                  os_patchlevel;
    uint32_t                  boot_generation;
    uint64_t                  issued_at_sec;
    kira_aks_auth_attrs_t     attrs;
    uint8_t                   challenge[KIRA_AKS_MAX_CHALLENGE_LEN];
    size_t                    challenge_len;
    uint8_t                   attestation_digest[KIRA_AKS_DIGEST_LEN];
} kira_aks_attestation_t;

/* Attestation verification policy */
typedef struct {
    kira_aks_security_level_t min_security_level;
    bool                      require_verified_boot;
    bool                      require_boot_locked;
    bool                      require_rollback_resistance;
    uint32_t                  min_os_version;
    uint32_t                  min_os_patchlevel;
    uint32_t                  required_purpose_mask;
} kira_aks_attest_policy_t;

/* Keystore2 / KeyMint registry instance */
typedef struct {
    kira_aks_key_entry_t  keys[KIRA_AKS_MAX_KEYS];
    size_t                key_count;
    uint64_t              next_handle;
    uint32_t              boot_generation;
    bool                  device_locked;
    kira_aks_boot_state_t verified_boot_state;
    bool                  boot_device_locked;
    uint32_t              os_version;
    uint32_t              os_patchlevel;
    uint8_t               root_attest_key[KIRA_AKS_DIGEST_LEN];
    uint64_t              auth_allow_count;
    uint64_t              auth_deny_count;
} kira_aks_store_t;

/* ---- Store lifecycle & platform state ---- */

void kira_aks_zeroize(void *buf, size_t len);

void kira_aks_store_init(kira_aks_store_t *store);

kira_aks_status_t kira_aks_store_init_with_seed(kira_aks_store_t *store,
                                                const uint8_t seed[KIRA_AKS_DIGEST_LEN]);

void kira_aks_store_destroy(kira_aks_store_t *store);

kira_aks_status_t kira_aks_configure_platform(kira_aks_store_t *store,
                                              kira_aks_boot_state_t boot_state,
                                              bool boot_device_locked,
                                              uint32_t os_version,
                                              uint32_t os_patchlevel);

void kira_aks_set_device_locked(kira_aks_store_t *store, bool locked);

/* Simulates a Waydroid / KiraOS reboot: increments boot_generation and
 * restores remaining_uses_this_boot to max_uses_per_boot for all active keys. */
void kira_aks_on_boot_reset(kira_aks_store_t *store);

/* ---- Key registry CRUD (strictly scoped by (uid, alias)) ---- */

kira_aks_status_t kira_aks_register_key(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        const kira_aks_auth_attrs_t *attrs,
                                        uint64_t now_sec,
                                        kira_aks_key_entry_t *out_entry);

kira_aks_status_t kira_aks_get_key(const kira_aks_store_t *store,
                                   uint32_t uid,
                                   const char *alias,
                                   kira_aks_key_entry_t *out_entry);

kira_aks_status_t kira_aks_revoke_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias);

kira_aks_status_t kira_aks_delete_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias);

size_t kira_aks_delete_all_for_uid(kira_aks_store_t *store, uint32_t uid);

size_t kira_aks_count_for_uid(const kira_aks_store_t *store, uint32_t uid);

/* ---- Policy evaluator ---- */

kira_aks_status_t kira_aks_authorize_op(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        uint32_t purpose,
                                        uint64_t now_sec,
                                        uint64_t last_user_auth_sec,
                                        kira_aks_decision_t *decision);

/* ---- Attestation generation & policy verification ---- */

kira_aks_status_t kira_aks_generate_attestation(const kira_aks_store_t *store,
                                                uint32_t uid,
                                                const char *alias,
                                                const uint8_t *challenge,
                                                size_t challenge_len,
                                                uint64_t now_sec,
                                                kira_aks_attestation_t *out_attest);

kira_aks_status_t kira_aks_verify_attestation(const kira_aks_store_t *store,
                                              const kira_aks_attestation_t *attest,
                                              const uint8_t *expected_challenge,
                                              size_t expected_challenge_len,
                                              const kira_aks_attest_policy_t *policy);

/* ---- Human-readable helpers ---- */

const char *kira_aks_security_level_str(kira_aks_security_level_t level);
const char *kira_aks_deny_reason_str(kira_aks_deny_reason_t reason);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_KEYSTORE_H */
