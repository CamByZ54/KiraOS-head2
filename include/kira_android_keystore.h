#ifndef KIRA_ANDROID_KEYSTORE_H
#define KIRA_ANDROID_KEYSTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS v0.1.0-alpha Android KeyMint / Keystore2 Hardware-Backed Key
 * Authorization & Attestation Policy Enforcer for Waydroid
 *
 * Pure ISO C11, 100% self-contained, zero external libraries, zero .bss.
 *
 * Implements:
 *   - Hardware-backed key registry (kira_aks_store_t) and 2 MiB MADV_HUGEPAGE
 *     arena-backed vault (kira_aks_vault_t) strictly scoped by (uid, alias) to
 *     enforce Android UID isolation and prevent cross-app key access.
 *   - KeyMint authorization attributes: purpose bitmask (SIGN, VERIFY,
 *     ENCRYPT, DECRYPT, WRAP_KEY), security level (SOFTWARE,
 *     TRUSTED_ENVIRONMENT, STRONGBOX), biometric/PIN auth recency timeout,
 *     monotonic per-boot usage counter, and active/origination time windows.
 *   - Policy evaluator enforcing UID isolation, key-blob MAC integrity,
 *     revocation, device lock state, purpose match, time bounds, user
 *     authentication recency, and atomic per-boot usage decrement.
 *   - Hardware-bound KeyMint 2-tier attestation chain generation (RFC 2104
 *     HMAC-SHA256) and constant-time MAC/challenge verification.
 *   - CSPRNG root key provisioning via getrandom(2) (/dev/urandom fallback),
 *     deterministic seeded init for testing, and explicit_bzero teardown.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_AKS_MAX_KEYS           128U
#define KIRA_AKS_MAX_ALIAS_LEN      64U
#define KIRA_AKS_MAX_CHALLENGE_LEN  64U
#define KIRA_AKS_DIGEST_LEN         32U
#define KIRA_AKS_VAULT_DEFAULT_KEYS 4096U
#define KIRA_AKS_VAULT_DEFAULT_ATT  1024U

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
    KIRA_AKS_DENY_MAX_USES_EXCEEDED = 11,
    KIRA_AKS_DENY_BLOB_TAMPERED     = 12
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

/* Keystore2 / KeyMint registry instance (fixed-slot inline storage) */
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
    uint64_t                next_handle;
    uint32_t                boot_generation;
    bool                    device_locked;
    kira_aks_boot_state_t   verified_boot_state;
    bool                    boot_device_locked;
    uint32_t                os_version;
    uint32_t                os_patchlevel;
    uint8_t                 root_attest_key[KIRA_AKS_DIGEST_LEN];
    uint64_t                auth_allow_count;
    uint64_t                auth_deny_count;
} kira_aks_vault_t;

/* ---- Store lifecycle & platform state ---- */

/*
 * Non-elidable zeroization of sensitive memory via explicit_bzero + volatile barrier.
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
 * requires:   store != NULL, boot_state is a valid kira_aks_boot_state_t.
 * ensures:    returns KIRA_AKS_OK on update, or KIRA_AKS_ERR_INVAL.
 * terminates: O(1)
 * effects:    updates platform metadata fields in *store.
 */
kira_aks_status_t kira_aks_configure_platform(kira_aks_store_t *store,
                                              kira_aks_boot_state_t boot_state,
                                              bool boot_device_locked,
                                              uint32_t os_version,
                                              uint32_t os_patchlevel);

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

/* ---- Key registry CRUD (strictly scoped by (uid, alias)) ---- */

/*
 * Register a new hardware-backed key scoped to (uid, alias) with key-blob MAC.
 * requires:   store != NULL, valid alias, valid attrs.
 * ensures:    new slot initialized with HMAC-SHA256 key_blob_digest or error returned.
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
 * Permanently revoke a key scoped to (uid, alias).
 * requires:   store != NULL, valid alias.
 * ensures:    slot marked revoked iff found.
 * terminates: O(KIRA_AKS_MAX_KEYS)
 * effects:    sets revoked = true on matching slot.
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
 * ensures:    verifies UID isolation, key-blob MAC, revocation, lock state,
 *             purpose, time window, auth recency, and per-boot usage limit.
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

/* ---- Attestation generation & policy verification ---- */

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
 * Verify a KeyMint attestation record's 2-tier MAC chain, challenge, and policy.
 * requires:   store != NULL, attest != NULL, policy != NULL.
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, and all policy checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_verify_attestation(const kira_aks_store_t *store,
                                              const kira_aks_attestation_t *attest,
                                              const uint8_t *expected_challenge,
                                              size_t expected_challenge_len,
                                              const kira_aks_attest_policy_t *policy);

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
 * Configure platform boot/OS metadata on a vault.
 * requires:   vault != NULL, boot_state valid.
 * ensures:    returns KIRA_AKS_OK on update, or KIRA_AKS_ERR_INVAL.
 * terminates: O(1)
 * effects:    updates *vault platform fields.
 */
kira_aks_status_t kira_aks_vault_configure_platform(kira_aks_vault_t *vault,
                                                    kira_aks_boot_state_t boot_state,
                                                    bool boot_device_locked,
                                                    uint32_t os_version,
                                                    uint32_t os_patchlevel);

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
 * ensures:    slot populated with key-blob MAC or error returned.
 * terminates: O(vault->key_capacity)
 * effects:    updates vault->keys and optionally *out_entry.
 */
kira_aks_status_t kira_aks_vault_register_key(kira_aks_vault_t *vault,
                                              uint32_t uid,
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
 * Permanently revoke a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot marked revoked iff found.
 * terminates: O(vault->key_capacity)
 * effects:    updates matching slot in vault->keys.
 */
kira_aks_status_t kira_aks_vault_revoke_key(kira_aks_vault_t *vault,
                                            uint32_t uid,
                                            const char *alias);

/*
 * Zeroize and delete a key in the vault.
 * requires:   vault != NULL, valid alias.
 * ensures:    matching slot zeroized and key_count decremented iff found.
 * terminates: O(vault->key_capacity)
 * effects:    zeroizes slot and updates vault->key_count.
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
 * ensures:    enforces UID isolation, blob MAC, revocation, lock, purpose, time, auth, usage.
 * terminates: O(vault->key_capacity)
 * effects:    updates usage/audit counters in *vault and populates *decision.
 */
kira_aks_status_t kira_aks_vault_authorize_op(kira_aks_vault_t *vault,
                                              uint32_t uid,
                                              const char *alias,
                                              uint32_t purpose,
                                              uint64_t now_sec,
                                              uint64_t last_user_auth_sec,
                                              kira_aks_decision_t *decision);

/*
 * Generate and archive a hardware-bound attestation record in the vault's attestation log.
 * requires:   vault != NULL, valid alias, out_attest != NULL.
 * ensures:    verifies key-blob MAC, generates 2-tier chain attestation, and appends to vault log if space.
 * terminates: O(vault->key_capacity)
 * effects:    appends to vault->attestations and writes *out_attest.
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
 * ensures:    returns KIRA_AKS_OK iff constant-time MAC, challenge, and policy checks pass.
 * terminates: O(1)
 * effects:    none (read-only).
 */
kira_aks_status_t kira_aks_vault_verify_attestation(const kira_aks_vault_t *vault,
                                                    const kira_aks_attestation_t *attest,
                                                    const uint8_t *expected_challenge,
                                                    size_t expected_challenge_len,
                                                    const kira_aks_attest_policy_t *policy);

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
 * Run comprehensive built-in selftest (store, vault 2 MiB+ hugepages, MAC & chain hardening).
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
