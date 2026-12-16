#ifndef KIRA_ANDROID_KEYSTORE_H
#define KIRA_ANDROID_KEYSTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS v0.1.0-alpha Android KeyMint / Keystore2 Hardware-Backed Key
 * Authorization, Isolation & Attestation Enforcer for Waydroid
 *
 * Pure ISO C11, 100% self-contained, zero external libraries, zero .bss.
 *
 * Implements:
 *   - Hardware-backed key registry (kira_aks_store_t) and 2 MiB MADV_HUGEPAGE
 *     arena-backed vault (kira_aks_vault_t) with unbounded capacity (no 4 MiB cap),
 *     strictly scoped by (domain, uid, namespace_id, alias) to enforce Android
 *     Keystore2 UID and SELinux namespace isolation.
 *   - Explicit key slot lifecycle state machine (EMPTY -> ACTIVE <-> SUSPENDED ->
 *     REVOKED -> ZEROIZED) with non-elidable explicit_bzero/volatile zeroization.
 *   - KeyMint authorization attributes: purpose bitmask (SIGN, VERIFY, ENCRYPT,
 *     DECRYPT, WRAP_KEY), security level (SOFTWARE, TRUSTED_ENVIRONMENT,
 *     STRONGBOX), biometric/PIN auth recency timeout, monotonic per-boot usage
 *     counter, active/origination time windows, and anti-rollback epoch checks.
 *   - Bounds-checked sealed key blobs and DER-validated hardware attestation
 *     certificate chains bound to a 2-tier RFC 2104 HMAC-SHA256 root chain.
 *   - Hugepage-backed circular audit log for all vault key & policy events.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_AKS_MAX_KEYS             128U
#define KIRA_AKS_MAX_ALIAS_LEN        64U
#define KIRA_AKS_MAX_CHALLENGE_LEN    64U
#define KIRA_AKS_DIGEST_LEN           32U
#define KIRA_AKS_NONCE_LEN            16U
#define KIRA_AKS_MAX_SEALED_KEY_LEN   64U
#define KIRA_AKS_MAX_CERT_CHAIN_DEPTH 4U
#define KIRA_AKS_MAX_CERT_LEN         256U
#define KIRA_AKS_KEY_BLOB_MAGIC       0x4B414B42U
#define KIRA_AKS_KEY_BLOB_VERSION     1U
#define KIRA_AKS_CERT_BLOB_MAGIC      0x4B414343U
#define KIRA_AKS_VAULT_DEFAULT_KEYS   4096U
#define KIRA_AKS_VAULT_DEFAULT_ATT    1024U
#define KIRA_AKS_VAULT_DEFAULT_AUDIT  4096U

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
    KIRA_AKS_ERR_ATTEST_FAIL = -6,
    KIRA_AKS_ERR_ROLLBACK    = -7,
    KIRA_AKS_ERR_BAD_STATE   = -8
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

/* Android Keystore2 KeyDescriptor Domain */
typedef enum {
    KIRA_AKS_DOMAIN_APP     = 0,
    KIRA_AKS_DOMAIN_GRANT   = 1,
    KIRA_AKS_DOMAIN_SELINUX = 2,
    KIRA_AKS_DOMAIN_KEY_ID  = 3
} kira_aks_key_domain_t;

/* Explicit key slot lifecycle state */
typedef enum {
    KIRA_AKS_SLOT_EMPTY     = 0,
    KIRA_AKS_SLOT_ACTIVE    = 1,
    KIRA_AKS_SLOT_SUSPENDED = 2,
    KIRA_AKS_SLOT_REVOKED   = 3,
    KIRA_AKS_SLOT_ZEROIZED  = 4
} kira_aks_slot_state_t;

typedef enum {
    KIRA_AKS_DENY_NONE                = 0,
    KIRA_AKS_DENY_INVALID_ARGS        = 1,
    KIRA_AKS_DENY_KEY_NOT_FOUND       = 2,
    KIRA_AKS_DENY_UID_ISOLATION       = 3,
    KIRA_AKS_DENY_KEY_REVOKED         = 4,
    KIRA_AKS_DENY_DEVICE_LOCKED       = 5,
    KIRA_AKS_DENY_PURPOSE_MISMATCH    = 6,
    KIRA_AKS_DENY_NOT_YET_ACTIVE      = 7,
    KIRA_AKS_DENY_EXPIRED             = 8,
    KIRA_AKS_DENY_AUTH_REQUIRED       = 9,
    KIRA_AKS_DENY_AUTH_EXPIRED        = 10,
    KIRA_AKS_DENY_MAX_USES_EXCEEDED   = 11,
    KIRA_AKS_DENY_BLOB_TAMPERED       = 12,
    KIRA_AKS_DENY_NAMESPACE_ISOLATION = 13,
    KIRA_AKS_DENY_KEY_SUSPENDED       = 14,
    KIRA_AKS_DENY_ROLLBACK_DETECTED   = 15
} kira_aks_deny_reason_t;

typedef enum {
    KIRA_AKS_AUDIT_REGISTER   = 1,
    KIRA_AKS_AUDIT_AUTHORIZE  = 2,
    KIRA_AKS_AUDIT_REVOKE     = 3,
    KIRA_AKS_AUDIT_DELETE     = 4,
    KIRA_AKS_AUDIT_SUSPEND    = 5,
    KIRA_AKS_AUDIT_RESUME     = 6,
    KIRA_AKS_AUDIT_ATTEST     = 7,
    KIRA_AKS_AUDIT_EPOCH_STEP = 8
} kira_aks_audit_op_t;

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

/* Registry slot representing a hardware-backed key scoped by (domain, uid, namespace_id, alias) */
typedef struct {
    bool                  in_use;
    bool                  revoked;
    kira_aks_slot_state_t slot_state;
    kira_aks_key_domain_t domain;
    uint32_t              uid;
    int64_t               namespace_id;
    char                  alias[KIRA_AKS_MAX_ALIAS_LEN];
    uint64_t              key_handle;
    uint64_t              created_at_sec;
    uint32_t              created_epoch;
    uint32_t              min_allowed_epoch;
    kira_aks_auth_attrs_t attrs;
    uint32_t              remaining_uses_this_boot;
    uint64_t              total_uses;
    uint64_t              last_used_sec;
    uint16_t              sealed_key_len;
    uint8_t               sealed_key_nonce[KIRA_AKS_NONCE_LEN];
    uint8_t               sealed_key_blob[KIRA_AKS_MAX_SEALED_KEY_LEN];
    uint8_t               key_blob_digest[KIRA_AKS_DIGEST_LEN];
} kira_aks_key_entry_t;

/* Bounds-checked hardware-sealed key blob for persistence / binder IPC */
typedef struct {
    uint32_t                  magic;
    uint32_t                  version;
    kira_aks_key_domain_t     domain;
    uint32_t                  uid;
    int64_t                   namespace_id;
    char                      alias[KIRA_AKS_MAX_ALIAS_LEN];
    uint64_t                  key_handle;
    uint32_t                  epoch;
    uint32_t                  min_allowed_epoch;
    kira_aks_auth_attrs_t     attrs;
    uint16_t                  sealed_key_len;
    uint8_t                   nonce[KIRA_AKS_NONCE_LEN];
    uint8_t                   sealed_key[KIRA_AKS_MAX_SEALED_KEY_LEN];
    uint8_t                   mac[KIRA_AKS_DIGEST_LEN];
} kira_aks_sealed_blob_t;

/* Single bounds-checked DER certificate entry */
typedef struct {
    uint16_t der_len;
    uint8_t  der_bytes[KIRA_AKS_MAX_CERT_LEN];
    uint8_t  cert_mac[KIRA_AKS_DIGEST_LEN];
} kira_aks_cert_entry_t;

/* Hardware-backed KeyMint attestation certificate chain */
typedef struct {
    uint32_t              magic;
    uint32_t              uid;
    kira_aks_key_domain_t domain;
    int64_t               namespace_id;
    uint64_t              key_handle;
    uint32_t              anti_rollback_epoch;
    uint32_t              cert_count;
    kira_aks_cert_entry_t certs[KIRA_AKS_MAX_CERT_CHAIN_DEPTH];
    uint8_t               chain_digest[KIRA_AKS_DIGEST_LEN];
} kira_aks_cert_chain_t;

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
    kira_aks_key_domain_t     domain;
    uint32_t                  uid;
    int64_t                   namespace_id;
    char                      alias[KIRA_AKS_MAX_ALIAS_LEN];
    uint64_t                  key_handle;
    kira_aks_security_level_t keymint_security_level;
    kira_aks_security_level_t attestation_security_level;
    kira_aks_boot_state_t     verified_boot_state;
    bool                      boot_device_locked;
    uint32_t                  os_version;
    uint32_t                  os_patchlevel;
    uint32_t                  boot_generation;
    uint32_t                  anti_rollback_epoch;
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
    uint32_t                  min_epoch;
} kira_aks_attest_policy_t;

/* Audit event entry stored in the 2 MiB MADV_HUGEPAGE vault ring buffer */
typedef struct {
    uint64_t               seq;
    uint64_t               timestamp_sec;
    kira_aks_audit_op_t    op;
    kira_aks_key_domain_t  domain;
    uint32_t               uid;
    int64_t                namespace_id;
    uint64_t               key_handle;
    uint32_t               epoch;
    bool                   allowed;
    kira_aks_deny_reason_t deny_reason;
} kira_aks_audit_entry_t;

/* Keystore2 / KeyMint registry instance (fixed-slot inline storage) */
typedef struct {
    kira_aks_key_entry_t  keys[KIRA_AKS_MAX_KEYS];
    size_t                key_count;
    uint64_t              next_handle;
    uint32_t              boot_generation;
    uint32_t              anti_rollback_epoch;
    bool                  deterministic_seed;
    bool                  device_locked;
    kira_aks_boot_state_t verified_boot_state;
    bool                  boot_device_locked;
    uint32_t              os_version;
    uint32_t              os_patchlevel;
    uint8_t               root_attest_key[KIRA_AKS_DIGEST_LEN];
    uint64_t              auth_allow_count;
    uint64_t              auth_deny_count;
} kira_aks_store_t;

/* Keystore2 / KeyMint 2 MiB MADV_HUGEPAGE arena-backed vault (unbounded capacity) */
typedef struct {
    kira_huge_buf_t         arena;
    size_t                  arena_bytes;
    kira_aks_key_entry_t   *keys;
    size_t                  key_capacity;
    size_t                  key_count;
    kira_aks_attestation_t *attestations;
    size_t                  attest_capacity;
    size_t                  attest_count;
    kira_aks_audit_entry_t *audit_log;
    size_t                  audit_capacity;
    size_t                  audit_count;
    size_t                  audit_head;
    uint64_t                audit_seq;
    uint64_t                next_handle;
    uint32_t                boot_generation;
    uint32_t                anti_rollback_epoch;
    bool                    deterministic_seed;
    bool                    device_locked;
    kira_aks_boot_state_t   verified_boot_state;
    bool                    boot_device_locked;
    uint32_t                os_version;
    uint32_t                os_patchlevel;
    uint8_t                 root_attest_key[KIRA_AKS_DIGEST_LEN];
    uint64_t                auth_allow_count;
    uint64_t                auth_deny_count;
} kira_aks_vault_t;

/* 0-float INT8 anomaly guard threshold (scores >= threshold indicate elevated risk) */
#define KIRA_AKS_ANOMALY_THRESHOLD_I8 ((int8_t)32)

/* Compile-time stack frame guards: ensure no keystore type reaches >= 64 KiB */
_Static_assert(sizeof(kira_aks_auth_attrs_t)  < 65536U, "kira_aks_auth_attrs_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_key_entry_t)   < 65536U, "kira_aks_key_entry_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_sealed_blob_t) < 65536U, "kira_aks_sealed_blob_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_cert_entry_t)  < 65536U, "kira_aks_cert_entry_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_cert_chain_t)  < 65536U, "kira_aks_cert_chain_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_decision_t)    < 65536U, "kira_aks_decision_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_attestation_t) < 65536U, "kira_aks_attestation_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_attest_policy_t) < 65536U, "kira_aks_attest_policy_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_audit_entry_t) < 65536U, "kira_aks_audit_entry_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_store_t)       < 65536U, "kira_aks_store_t >= 64 KiB");
_Static_assert(sizeof(kira_aks_vault_t)       < 65536U, "kira_aks_vault_t >= 64 KiB");

/* ---- Store lifecycle & platform state ---- */

/*
 * Non-elidable zeroization of sensitive memory via explicit_bzero + volatile barrier.
 * requires:   buf != NULL implies [buf, buf + len) is writable.
 * ensures:    every byte in [buf, buf + len) is set to 0 when buf != NULL && len > 0.
 * terminates: O(len)
 * effects:    writes zeros to [buf, buf + len).
 */
void kira_aks_memzero(void *buf, size_t len);

/*
 * Alias for kira_aks_memzero: non-elidable zeroization of sensitive memory.
 * requires:   buf != NULL implies [buf, buf + len) is writable.
 * ensures:    every byte in [buf, buf + len) is set to 0 when buf != NULL && len > 0.
 * terminates: O(len)
 * effects:    writes zeros to [buf, buf + len).
 */
void kira_aks_zeroize(void *buf, size_t len);

/*
 * Initialize keystore with CSPRNG-derived root attestation key.
 * requires:   store != NULL (no-op if NULL).
 * ensures:    store is zeroized, platform defaults set, root_attest_key populated.
 * terminates: O(sizeof(*store))
 * effects:    reads OS entropy and initializes *store.
 */
void kira_aks_store_init(kira_aks_store_t *store);

/*
 * Initialize keystore deterministically with a caller-supplied 32-byte root seed.
 * requires:   store != NULL, seed != NULL.
 * ensures:    returns KIRA_AKS_OK and initializes *store with seed, or KIRA_AKS_ERR_INVAL.
 * terminates: O(sizeof(*store))
 * effects:    writes *store.
 */
kira_aks_status_t kira_aks_store_init_with_seed(kira_aks_store_t *store,
                                                const uint8_t seed[KIRA_AKS_DIGEST_LEN]);

/*
 * Securely wipe all key slots and root attestation key in *store.
 * requires:   none (safe no-op if store == NULL).
 * ensures:    all bytes of *store are zeroized.
 * terminates: O(sizeof(*store))
 * effects:    zeroizes *store.
 */
void kira_aks_store_destroy(kira_aks_store_t *store);

/*
 * Configure verified boot state, bootloader lock, OS version, and patchlevel.
 * Rejects OS version or patchlevel downgrade below current anti-rollback floor.
 * requires:   store != NULL, boot_state is a valid kira_aks_boot_state_t.
 * ensures:    returns KIRA_AKS_OK on update, KIRA_AKS_ERR_ROLLBACK on downgrade,
 *             or KIRA_AKS_ERR_INVAL.
 * terminates: O(1)
 * effects:    updates platform metadata fields in *store.
 */
kira_aks_status_t kira_aks_configure_platform(kira_aks_store_t *store,
                                              kira_aks_boot_state_t boot_state,
                                              bool boot_device_locked,
                                              uint32_t os_version,
                                              uint32_t os_patchlevel);

/*
 * Monotonically advance the anti-rollback security epoch on *store.
 * requires:   store != NULL, new_epoch >= store->anti_rollback_epoch.
 * ensures:    returns KIRA_AKS_OK with anti_rollback_epoch updated, or
 *             KIRA_AKS_ERR_ROLLBACK if new_epoch < store->anti_rollback_epoch.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates store->anti_rollback_epoch and rollback-resistant slot floors.
 */
kira_aks_status_t kira_aks_advance_epoch(kira_aks_store_t *store, uint32_t new_epoch);

/*
 * Update runtime screen/device lock state.
 * requires:   none (safe no-op if store == NULL).
 * ensures:    store->device_locked == locked when store != NULL.
 * terminates: O(1)
 * effects:    updates store->device_locked.
 */
void kira_aks_set_device_locked(kira_aks_store_t *store, bool locked);

/*
 * Simulate reboot: increment boot_generation and restore per-boot usage counters.
 * requires:   none (safe no-op if store == NULL).
 * ensures:    boot_generation incremented and remaining_uses_this_boot reset for active slots.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates boot_generation and key slot counters in *store.
 */
void kira_aks_on_boot_reset(kira_aks_store_t *store);

/* ---- Key registry CRUD (scoped by (uid, alias) and (domain, uid, namespace_id, alias)) ---- */

/*
 * Register a new hardware-backed key scoped to (uid, alias) with key-blob MAC.
 * requires:   store != NULL, valid alias, valid attrs.
 * ensures:    new slot initialized with sealed key material and HMAC-SHA256 MAC.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates *store and optionally *out_entry.
 */
kira_aks_status_t kira_aks_register_key(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        const kira_aks_auth_attrs_t *attrs,
                                        uint64_t now_sec,
                                        kira_aks_key_entry_t *out_entry);

/*
 * Register a new hardware-backed key scoped to (domain, uid, namespace_id, alias).
 * requires:   store != NULL, valid domain, valid alias, valid attrs.
 * ensures:    new slot initialized with namespace isolation and sealed key material.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates *store and optionally *out_entry.
 */
kira_aks_status_t kira_aks_register_key_ns(kira_aks_store_t *store,
                                           kira_aks_key_domain_t domain,
                                           uint32_t uid,
                                           int64_t namespace_id,
                                           const char *alias,
                                           const kira_aks_auth_attrs_t *attrs,
                                           uint64_t now_sec,
                                           kira_aks_key_entry_t *out_entry);

/*
 * Fetch a key entry scoped to (uid, alias) after verifying its key-blob MAC.
 * requires:   store != NULL, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK with *out_entry iff found and MAC-valid.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_get_key(const kira_aks_store_t *store,
                                   uint32_t uid,
                                   const char *alias,
                                   kira_aks_key_entry_t *out_entry);

/*
 * Fetch a key entry scoped to (domain, uid, namespace_id, alias) after MAC check.
 * requires:   store != NULL, valid domain, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK with *out_entry iff found and MAC-valid.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_get_key_ns(const kira_aks_store_t *store,
                                      kira_aks_key_domain_t domain,
                                      uint32_t uid,
                                      int64_t namespace_id,
                                      const char *alias,
                                      kira_aks_key_entry_t *out_entry);

/*
 * Temporarily suspend an active key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    ACTIVE slot transitions to SUSPENDED; REVOKED returns KIRA_AKS_ERR_BAD_STATE.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    mutates slot_state on matching slot.
 */
kira_aks_status_t kira_aks_suspend_key(kira_aks_store_t *store,
                                       uint32_t uid,
                                       const char *alias);

/*
 * Resume a suspended key scoped to (uid, alias) back to ACTIVE.
 * requires:   store != NULL, valid alias.
 * ensures:    SUSPENDED slot transitions to ACTIVE; REVOKED returns KIRA_AKS_ERR_BAD_STATE.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    mutates slot_state on matching slot.
 */
kira_aks_status_t kira_aks_resume_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias);

/*
 * Permanently revoke a key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    slot marked REVOKED iff found.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    sets revoked = true and slot_state = KIRA_AKS_SLOT_REVOKED.
 */
kira_aks_status_t kira_aks_revoke_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias);

/*
 * Zeroize and delete a key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    matching slot zeroized and key_count decremented iff found.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    zeroizes matching slot and updates store->key_count.
 */
kira_aks_status_t kira_aks_delete_key(kira_aks_store_t *store,
                                      uint32_t uid,
                                      const char *alias);

/*
 * Zeroize and delete all keys belonging to uid.
 * requires:   none (returns 0 if store == NULL).
 * ensures:    all slots with slot.uid == uid zeroized; returns count removed.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    zeroizes matching slots and updates store->key_count.
 */
size_t kira_aks_delete_all_for_uid(kira_aks_store_t *store, uint32_t uid);

/*
 * Count active keys belonging to uid.
 * requires:   none (returns 0 if store == NULL).
 * ensures:    returns exact count of in-use slots matching uid.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    none (read-only).
 */
size_t kira_aks_count_for_uid(const kira_aks_store_t *store, uint32_t uid);

/* ---- Policy evaluator ---- */

/*
 * Evaluate KeyMint authorization policy for (uid, alias, purpose) at now_sec.
 * requires:   store != NULL, valid alias, single-bit purpose, decision != NULL.
 * ensures:    verifies UID/namespace isolation, key-blob MAC, lifecycle state,
 *             anti-rollback epoch, lock state, purpose, time window, auth recency,
 *             and per-boot usage limit.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates usage/audit counters in *store and populates *decision.
 */
kira_aks_status_t kira_aks_authorize_op(kira_aks_store_t *store,
                                        uint32_t uid,
                                        const char *alias,
                                        uint32_t purpose,
                                        uint64_t now_sec,
                                        uint64_t last_user_auth_sec,
                                        kira_aks_decision_t *decision);

/*
 * Evaluate KeyMint authorization policy for (domain, uid, namespace_id, alias, purpose).
 * requires:   store != NULL, valid domain, valid alias, single-bit purpose, decision != NULL.
 * ensures:    verifies UID+namespace isolation and all KeyMint policy gates.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    updates usage/audit counters in *store and populates *decision.
 */
kira_aks_status_t kira_aks_authorize_op_ns(kira_aks_store_t *store,
                                           kira_aks_key_domain_t domain,
                                           uint32_t uid,
                                           int64_t namespace_id,
                                           const char *alias,
                                           uint32_t purpose,
                                           uint64_t now_sec,
                                           uint64_t last_user_auth_sec,
                                           kira_aks_decision_t *decision);

/* ---- Sealed Key Blobs & Hardware Attestation Certificate Chains ---- */

/*
 * Export a bounds-checked hardware-sealed key blob for (uid, alias).
 * requires:   store != NULL, valid alias, out_blob != NULL.
 * ensures:    verifies slot MAC and exports bounded kira_aks_sealed_blob_t with HMAC tag.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_blob on success.
 */
kira_aks_status_t kira_aks_export_key_blob(const kira_aks_store_t *store,
                                           uint32_t uid,
                                           const char *alias,
                                           kira_aks_sealed_blob_t *out_blob);

/*
 * Verify a sealed key blob's magic, version, bounds, anti-rollback epoch, and MAC.
 * requires:   store != NULL, blob != NULL.
 * ensures:    returns KIRA_AKS_OK iff all structural bounds, epoch, and MAC checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_key_blob(const kira_aks_store_t *store,
                                           const kira_aks_sealed_blob_t *blob);

/*
 * Generate a hardware-bound 2-tier KeyMint attestation record for (uid, alias).
 * requires:   store != NULL, valid alias, out_attest != NULL,
 *             challenge_len <= KIRA_AKS_MAX_CHALLENGE_LEN.
 * ensures:    verifies key-blob MAC and populates *out_attest with HMAC-SHA256 chain digest.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    writes *out_attest.
 */
kira_aks_status_t kira_aks_generate_attestation(const kira_aks_store_t *store,
                                                uint32_t uid,
                                                const char *alias,
                                                const uint8_t *challenge,
                                                size_t challenge_len,
                                                uint64_t now_sec,
                                                kira_aks_attestation_t *out_attest);

/*
 * Verify a KeyMint attestation record's 2-tier MAC chain, challenge, epoch, and policy.
 * requires:   store != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, epoch, and policy checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_attestation(const kira_aks_store_t *store,
                                              const kira_aks_attestation_t *attest,
                                              const uint8_t *expected_challenge,
                                              size_t expected_challenge_len,
                                              const kira_aks_attest_policy_t *policy);

/*
 * Build a bounds-checked, DER-framed hardware attestation certificate chain from *attest.
 * requires:   store != NULL, attest != NULL, out_chain != NULL.
 * ensures:    populates 3-cert chain (leaf, intermediate, hardware root) with MAC tags.
 * terminates: O(1)
 * effects:    writes *out_chain.
 */
kira_aks_status_t kira_aks_build_cert_chain(const kira_aks_store_t *store,
                                            const kira_aks_attestation_t *attest,
                                            kira_aks_cert_chain_t *out_chain);

/*
 * Verify a hardware attestation certificate chain's bounds, DER framing, MACs, and epoch.
 * requires:   store != NULL, chain != NULL.
 * ensures:    returns KIRA_AKS_OK iff depth, DER bounds, epoch, and all MACs validate.
 * terminates: O(KIRA_AKS_MAX_CERT_CHAIN_DEPTH)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_cert_chain(const kira_aks_store_t *store,
                                             const kira_aks_cert_chain_t *chain,
                                             uint32_t expected_uid,
                                             uint64_t expected_key_handle);

/* ---- 2 MiB MADV_HUGEPAGE Arena-Backed Vault API ---- */

/*
 * Initialize a 2 MiB MADV_HUGEPAGE vault with CSPRNG root key.
 * requires:   vault != NULL.
 * ensures:    allocates >= 2 MiB arena via kira_huge_alloc (no 4 MiB cap) and seeds key.
 * terminates: O(1) + arena allocation
 * effects:    maps anonymous hugepage arena and initializes *vault.
 */
kira_aks_status_t kira_aks_vault_init(kira_aks_vault_t *vault,
                                      size_t min_key_capacity,
                                      size_t min_attest_capacity);

/*
 * Initialize a 2 MiB MADV_HUGEPAGE vault deterministically with a 32-byte seed.
 * requires:   vault != NULL, seed != NULL.
 * ensures:    allocates >= 2 MiB arena via kira_huge_alloc (no 4 MiB cap) and copies seed.
 * terminates: O(1) + arena allocation
 * effects:    maps anonymous hugepage arena and initializes *vault.
 */
kira_aks_status_t kira_aks_vault_init_with_seed(kira_aks_vault_t *vault,
                                                size_t min_key_capacity,
                                                size_t min_attest_capacity,
                                                const uint8_t seed[KIRA_AKS_DIGEST_LEN]);

/*
 * Securely wipe the entire 2 MiB MADV_HUGEPAGE vault arena with explicit_bzero and unmap.
 * requires:   none (safe no-op if vault == NULL).
 * ensures:    arena contents and *vault metadata zeroized, arena unmapped.
 * terminates: O(arena_bytes)
 * effects:    zeroizes and unmaps vault->arena, zeroizes *vault.
 */
void kira_aks_vault_destroy(kira_aks_vault_t *vault);

/*
 * Configure platform boot/OS metadata on a vault (enforces anti-rollback floor).
 * requires:   vault != NULL, boot_state valid.
 * ensures:    returns KIRA_AKS_OK on update, KIRA_AKS_ERR_ROLLBACK on downgrade,
 *             or KIRA_AKS_ERR_INVAL.
 * terminates: O(1)
 * effects:    updates *vault platform fields.
 */
kira_aks_status_t kira_aks_vault_configure_platform(kira_aks_vault_t *vault,
                                                    kira_aks_boot_state_t boot_state,
                                                    bool boot_device_locked,
                                                    uint32_t os_version,
                                                    uint32_t os_patchlevel);

/*
 * Monotonically advance the anti-rollback security epoch on a vault.
 * requires:   vault != NULL, new_epoch >= vault->anti_rollback_epoch.
 * ensures:    returns KIRA_AKS_OK with anti_rollback_epoch updated and audit logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->anti_rollback_epoch, rollback-resistant slots, and audit_log.
 */
kira_aks_status_t kira_aks_vault_advance_epoch(kira_aks_vault_t *vault, uint32_t new_epoch);

/*
 * Update runtime device lock state on a vault.
 * requires:   none (safe no-op if vault == NULL).
 * ensures:    vault->device_locked == locked when vault != NULL.
 * terminates: O(1)
 * effects:    updates vault->device_locked.
 */
void kira_aks_vault_set_device_locked(kira_aks_vault_t *vault, bool locked);

/*
 * Simulate reboot on a vault: increment boot_generation and restore per-boot uses.
 * requires:   none (safe no-op if vault == NULL).
 * ensures:    boot_generation incremented and remaining_uses_this_boot reset.
 * terminates: O(vault->key_capacity)
 * effects:    updates *vault.
 */
void kira_aks_vault_on_boot_reset(kira_aks_vault_t *vault);

/*
 * Register a key in the 2 MiB MADV_HUGEPAGE vault scoped to (uid, alias).
 * requires:   vault != NULL, valid alias, valid attrs.
 * ensures:    slot populated with key-blob MAC and audit entry logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->keys, vault->audit_log, and optionally *out_entry.
 */
kira_aks_status_t kira_aks_vault_register_key(kira_aks_vault_t *vault,
                                              uint32_t uid,
                                              const char *alias,
                                              const kira_aks_auth_attrs_t *attrs,
                                              uint64_t now_sec,
                                              kira_aks_key_entry_t *out_entry);

/*
 * Register a key in the vault scoped to (domain, uid, namespace_id, alias).
 * requires:   vault != NULL, valid domain, valid alias, valid attrs.
 * ensures:    slot populated with namespace isolation, MAC, and audit entry.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->keys, vault->audit_log, and optionally *out_entry.
 */
kira_aks_status_t kira_aks_vault_register_key_ns(kira_aks_vault_t *vault,
                                                 kira_aks_key_domain_t domain,
                                                 uint32_t uid,
                                                 int64_t namespace_id,
                                                 const char *alias,
                                                 const kira_aks_auth_attrs_t *attrs,
                                                 uint64_t now_sec,
                                                 kira_aks_key_entry_t *out_entry);

/*
 * Fetch a key from the vault after verifying its key-blob MAC.
 * requires:   vault != NULL, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK iff found and MAC-valid.
 * terminates: O(vault->key_capacity)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_vault_get_key(const kira_aks_vault_t *vault,
                                         uint32_t uid,
                                         const char *alias,
                                         kira_aks_key_entry_t *out_entry);

/*
 * Fetch a key from the vault scoped to (domain, uid, namespace_id, alias).
 * requires:   vault != NULL, valid domain, valid alias, out_entry != NULL.
 * ensures:    returns KIRA_AKS_OK iff found and MAC-valid.
 * terminates: O(vault->key_capacity)
 * effects:    writes *out_entry on success.
 */
kira_aks_status_t kira_aks_vault_get_key_ns(const kira_aks_vault_t *vault,
                                            kira_aks_key_domain_t domain,
                                            uint32_t uid,
                                            int64_t namespace_id,
                                            const char *alias,
                                            kira_aks_key_entry_t *out_entry);

/*
 * Suspend an active key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    ACTIVE slot transitions to SUSPENDED and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_suspend_key(kira_aks_vault_t *vault,
                                             uint32_t uid,
                                             const char *alias);

/*
 * Resume a suspended key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    SUSPENDED slot transitions to ACTIVE and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_resume_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias);

/*
 * Permanently revoke a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot marked revoked iff found and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot in vault->keys and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_revoke_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias);

/*
 * Zeroize and delete a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot zeroized, key_count decremented, and audit event logged.
 * terminates: O(vault->key_capacity)
 * effects:    zeroizes slot and updates vault->key_count and vault->audit_log.
 */
kira_aks_status_t kira_aks_vault_delete_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias);

/*
 * Zeroize and delete all keys for uid in the vault.
 * requires:   none (returns 0 if vault == NULL).
 * ensures:    all slots matching uid zeroized; returns count removed.
 * terminates: O(vault->key_capacity)
 * effects:    zeroizes matching slots and updates vault->key_count.
 */
size_t kira_aks_vault_delete_all_for_uid(kira_aks_vault_t *vault, uint32_t uid);

/*
 * Count active keys for uid in the vault.
 * requires:   none (returns 0 if vault == NULL).
 * ensures:    returns count of active slots matching uid.
 * terminates: O(vault->key_capacity)
 * effects:    none (read-only).
 */
size_t kira_aks_vault_count_for_uid(const kira_aks_vault_t *vault, uint32_t uid);

/*
 * Evaluate KeyMint authorization policy for a vault key.
 * requires:   vault != NULL, valid alias, single-bit purpose, decision != NULL.
 * ensures:    enforces UID/namespace isolation, blob MAC, lifecycle state,
 *             anti-rollback epoch, lock, purpose, time, auth, usage; logs audit.
 * terminates: O(vault->key_capacity)
 * effects:    updates usage/audit counters, audit_log, and populates *decision.
 */
kira_aks_status_t kira_aks_vault_authorize_op(kira_aks_vault_t *vault,
                                              uint32_t uid,
                                              const char *alias,
                                              uint32_t purpose,
                                              uint64_t now_sec,
                                              uint64_t last_user_auth_sec,
                                              kira_aks_decision_t *decision);

/*
 * Evaluate KeyMint authorization policy for a vault key scoped to (domain, uid, namespace_id, alias).
 * requires:   vault != NULL, valid domain, valid alias, single-bit purpose, decision != NULL.
 * ensures:    enforces UID+namespace isolation and all KeyMint policy gates; logs audit.
 * terminates: O(vault->key_capacity)
 * effects:    updates usage/audit counters, audit_log, and populates *decision.
 */
kira_aks_status_t kira_aks_vault_authorize_op_ns(kira_aks_vault_t *vault,
                                                 kira_aks_key_domain_t domain,
                                                 uint32_t uid,
                                                 int64_t namespace_id,
                                                 const char *alias,
                                                 uint32_t purpose,
                                                 uint64_t now_sec,
                                                 uint64_t last_user_auth_sec,
                                                 kira_aks_decision_t *decision);

/*
 * Export a bounds-checked sealed key blob from a vault.
 * requires:   vault != NULL, valid alias, out_blob != NULL.
 * ensures:    verifies slot MAC and writes bounded *out_blob.
 * terminates: O(vault->key_capacity)
 * effects:    writes *out_blob.
 */
kira_aks_status_t kira_aks_vault_export_key_blob(const kira_aks_vault_t *vault,
                                                 uint32_t uid,
                                                 const char *alias,
                                                 kira_aks_sealed_blob_t *out_blob);

/*
 * Verify a sealed key blob against a vault's root key and anti-rollback epoch.
 * requires:   vault != NULL, blob != NULL.
 * ensures:    returns KIRA_AKS_OK iff bounds, epoch, and MAC checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_key_blob(const kira_aks_vault_t *vault,
                                                 const kira_aks_sealed_blob_t *blob);

/*
 * Generate and archive a hardware-bound attestation record in the vault's attestation log.
 * requires:   vault != NULL, valid alias, out_attest != NULL.
 * ensures:    verifies key-blob MAC, generates 2-tier chain attestation, and appends to vault log.
 * terminates: O(vault->key_capacity)
 * effects:    appends to vault->attestations, vault->audit_log, and writes *out_attest.
 */
kira_aks_status_t kira_aks_vault_generate_attestation(kira_aks_vault_t *vault,
                                                      uint32_t uid,
                                                      const char *alias,
                                                      const uint8_t *challenge,
                                                      size_t challenge_len,
                                                      uint64_t now_sec,
                                                      kira_aks_attestation_t *out_attest);

/*
 * Verify a KeyMint attestation record against a vault's hardware attestation chain and policy.
 * requires:   vault != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, epoch, and policy checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_attestation(const kira_aks_vault_t *vault,
                                                    const kira_aks_attestation_t *attest,
                                                    const uint8_t *expected_challenge,
                                                    size_t expected_challenge_len,
                                                    const kira_aks_attest_policy_t *policy);

/*
 * Build a bounds-checked DER-framed attestation certificate chain using vault's root key.
 * requires:   vault != NULL, attest != NULL, out_chain != NULL.
 * ensures:    populates 3-cert chain with DER bounds and HMAC-SHA256 signatures.
 * terminates: O(1)
 * effects:    writes *out_chain.
 */
kira_aks_status_t kira_aks_vault_build_cert_chain(const kira_aks_vault_t *vault,
                                                  const kira_aks_attestation_t *attest,
                                                  kira_aks_cert_chain_t *out_chain);

/*
 * Verify a hardware attestation certificate chain against a vault's root key and epoch.
 * requires:   vault != NULL, chain != NULL.
 * ensures:    returns KIRA_AKS_OK iff depth, DER bounds, epoch, and MACs pass.
 * terminates: O(KIRA_AKS_MAX_CERT_CHAIN_DEPTH)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_cert_chain(const kira_aks_vault_t *vault,
                                                   const kira_aks_cert_chain_t *chain,
                                                   uint32_t expected_uid,
                                                   uint64_t expected_key_handle);

/*
 * Return number of valid audit entries currently held in the vault's hugepage ring buffer.
 * requires:   none (returns 0 if vault == NULL).
 * ensures:    returns count <= vault->audit_capacity.
 * terminates: O(1)
 * effects:    none (read-only).
 */
size_t kira_aks_vault_get_audit_count(const kira_aks_vault_t *vault);

/*
 * Read an audit entry by chronological index (0 = oldest retained, count-1 = newest).
 * requires:   vault != NULL, out_entry != NULL, index < kira_aks_vault_get_audit_count(vault).
 * ensures:    writes *out_entry and returns KIRA_AKS_OK, or KIRA_AKS_ERR_INVAL / KIRA_AKS_ERR_NOT_FOUND.
 * terminates: O(1)
 * effects:    writes *out_entry.
 */
kira_aks_status_t kira_aks_vault_read_audit_entry(const kira_aks_vault_t *vault,
                                                  size_t index,
                                                  kira_aks_audit_entry_t *out_entry);

/* ---- 0-float INT8 KeyMint / Keystore anomaly guard ---- */

/*
 * 0-float deterministic INT8 anomaly guard for a fixed store operation request.
 * Evaluates UID/namespace isolation, key-blob MAC integrity, slot lifecycle state,
 * anti-rollback epoch, verified boot/lock posture, purpose, time window, auth recency,
 * per-boot usage remaining, and store deny/allow ratio using pure integer arithmetic.
 * requires:   none (fail-closed 127 on NULL/invalid store, domain, alias, or purpose).
 * ensures:    returns clamped INT8 score in [0, 127]; 0 for a clean, hardware-backed,
 *             authorized request; 127 on invalid args, corrupted state, or MAC tampering.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    none (read-only, 0 floating-point operations).
 */
int8_t kira_aks_score_anomaly_i8(const kira_aks_store_t *store,
                                 kira_aks_key_domain_t domain,
                                 uint32_t uid,
                                 int64_t namespace_id,
                                 const char *alias,
                                 uint32_t purpose,
                                 uint64_t now_sec,
                                 uint64_t last_user_auth_sec);

/*
 * 0-float deterministic INT8 anomaly guard for a 2 MiB MADV_HUGEPAGE vault request.
 * requires:   none (fail-closed 127 on NULL/invalid vault, corrupted arena, or invalid args).
 * ensures:    returns clamped INT8 score in [0, 127]; 0 for a clean, hardware-backed,
 *             authorized request; 127 on invalid args, corrupted arena, or MAC tampering.
 * terminates: O(vault->key_capacity)
 * effects:    none (read-only, 0 floating-point operations).
 */
int8_t kira_aks_vault_score_anomaly_i8(const kira_aks_vault_t *vault,
                                       kira_aks_key_domain_t domain,
                                       uint32_t uid,
                                       int64_t namespace_id,
                                       const char *alias,
                                       uint32_t purpose,
                                       uint64_t now_sec,
                                       uint64_t last_user_auth_sec);

/* ---- Human-readable helpers & selftest ---- */

/*
 * Convert security level enum to static string.
 * requires:   none
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1)
 * effects:    none (pure).
 */
const char *kira_aks_security_level_str(kira_aks_security_level_t level);

/*
 * Convert deny reason enum to static string.
 * requires:   none
 * ensures:    returns non-NULL static string literal.
 * terminates: O(1)
 * effects:    none (pure).
 */
const char *kira_aks_deny_reason_str(kira_aks_deny_reason_t reason);

/*
 * Run comprehensive built-in selftest (store, vault 2 MiB+ hugepages, isolation,
 * lifecycle, sealed blobs, DER cert chains, anti-rollback epoch, and zeroization).
 * requires:   none
 * ensures:    returns true iff all self-test assertions pass.
 * terminates: bounded
 * effects:    allocates and tears down temporary hugepage arenas.
 */
bool kira_aks_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_KEYSTORE_H */
