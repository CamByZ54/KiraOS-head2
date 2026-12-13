#ifndef KIRA_KEYSEAL_H
#define KIRA_KEYSEAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N128 Kira-KeySeal: Unified per-user + per-app secret sealing envelope
 * (inspired by NT LSA/DPAPI, macOS Keychain access groups, and Linux keyctl).
 * Domain-separated SHA-256 key derivation + MAC-then-verify + volatile wipe.
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_KEYSEAL_MAGIC       0x4B534C31u /* "KSL1" */
#define KIRA_KEYSEAL_MAX_SECRET  128u
#define KIRA_KEYSEAL_SALT_LEN    16u
#define KIRA_KEYSEAL_TAG_LEN     32u

typedef enum {
    KIRA_KEYSEAL_OK = 0,
    KIRA_KEYSEAL_ERR_INVALID = -1,
    KIRA_KEYSEAL_ERR_BAD_MAGIC = -2,
    KIRA_KEYSEAL_ERR_AUTH_FAIL = -3,
    KIRA_KEYSEAL_ERR_SCOPE_DENY = -4
} kira_keyseal_err_t;

typedef struct {
    uint32_t magic;
    uint32_t uid;
    uint32_t app_hash;
    uint16_t secret_len;
    uint16_t flags;
    uint8_t  salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t  ciphertext[KIRA_KEYSEAL_MAX_SECRET];
    uint8_t  mac_tag[KIRA_KEYSEAL_TAG_LEN];
} kira_keyseal_blob_t;

void kira_keyseal_memzero(void *ptr, size_t len);
uint32_t kira_keyseal_hash_app_id(const char *app_id);

kira_keyseal_err_t kira_keyseal_seal(const uint8_t master_key[32],
                                     uint32_t uid,
                                     const char *app_id,
                                     const uint8_t salt[KIRA_KEYSEAL_SALT_LEN],
                                     const uint8_t *plaintext,
                                     size_t plaintext_len,
                                     kira_keyseal_blob_t *out_blob);

kira_keyseal_err_t kira_keyseal_unseal(const uint8_t master_key[32],
                                       uint32_t caller_uid,
                                       const char *caller_app_id,
                                       const kira_keyseal_blob_t *blob,
                                       uint8_t *out_plain,
                                       size_t out_cap,
                                       size_t *out_len);

int kira_keyseal_selftest(void);

/*
 * Kira-CredBroker: Zero-raw-secret scoped credential broker
 * (inspired by NT LSA/SSPI, macOS Security.framework Keychain, and Linux keyctl/FIDO2).
 * Caller-owned bounded handle table, opaque scoped handles, monotonic lease expiry,
 * anti-replay generation/nonce binding, constant-time MAC verification, and volatile wipe.
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_CREDBROKER_MAX_SLOTS        32u
#define KIRA_CREDBROKER_MAX_SECRET       KIRA_KEYSEAL_MAX_SECRET
#define KIRA_CREDBROKER_NONCE_LEN        16u
#define KIRA_CREDBROKER_ASSERTION_LEN    32u
#define KIRA_CREDBROKER_REPLAY_WINDOW    16u
#define KIRA_CREDBROKER_HANDLE_TAG_LEN   16u
#define KIRA_CREDBROKER_MAX_TTL_MS       (86400000ULL * 7ULL)

/* Scope bitmask flags bound to each opaque credential handle */
#define KIRA_CRED_SCOPE_SIGN             (1u << 0)
#define KIRA_CRED_SCOPE_AUTH             (1u << 1)
#define KIRA_CRED_SCOPE_VERIFY           (1u << 2)
#define KIRA_CRED_SCOPE_PASSKEY          (1u << 3)
#define KIRA_CRED_SCOPE_SSPI             (1u << 4)
#define KIRA_CRED_SCOPE_ALL              0x0000001Fu

/* Credential policy flags */
#define KIRA_CRED_FLAG_NONE              0u
#define KIRA_CRED_FLAG_REQUIRE_PRESENCE  (1u << 0)
#define KIRA_CRED_FLAG_SINGLE_USE        (1u << 1)

typedef enum {
    KIRA_KEK_TIER_NONE       = 0,
    KIRA_KEK_TIER_PASSPHRASE = 1,
    KIRA_KEK_TIER_FIDO2_HMAC = 2,
    KIRA_KEK_TIER_TPM2_PCR   = 3
} kira_credbroker_kek_tier_t;

typedef enum {
    KIRA_CREDBROKER_OK                   =  0,
    KIRA_CREDBROKER_ERR_INVALID          = -1,
    KIRA_CREDBROKER_ERR_LOCKED           = -2,
    KIRA_CREDBROKER_ERR_FULL             = -3,
    KIRA_CREDBROKER_ERR_NOT_FOUND        = -4,
    KIRA_CREDBROKER_ERR_SCOPE_DENY       = -5,
    KIRA_CREDBROKER_ERR_EXPIRED          = -6,
    KIRA_CREDBROKER_ERR_REVOKED          = -7,
    KIRA_CREDBROKER_ERR_REPLAY           = -8,
    KIRA_CREDBROKER_ERR_AUTH_FAIL        = -9,
    KIRA_CREDBROKER_ERR_CONSENT_REQUIRED = -10,
    KIRA_CREDBROKER_ERR_KEK_TIER_LOW     = -11,
    KIRA_CREDBROKER_ERR_CLOCK_SKEW       = -12
} kira_credbroker_err_t;

typedef struct {
    uint32_t    uid;
    uint32_t    pid;
    const char *app_id;
} kira_cred_caller_t;

typedef struct {
    uint32_t slot_index;
    uint32_t generation;
    uint32_t scope_mask;
    uint32_t reserved;
    uint64_t expiry_ms;
    uint8_t  handle_mac[KIRA_CREDBROKER_HANDLE_TAG_LEN];
} kira_cred_handle_t;

typedef struct {
    uint32_t slot_index;
    uint32_t generation;
    uint32_t scope_used;
    uint32_t nonce_seq;
    uint64_t issued_at_ms;
    uint8_t  challenge_nonce[KIRA_CREDBROKER_NONCE_LEN];
    uint8_t  tag[KIRA_CREDBROKER_ASSERTION_LEN];
} kira_cred_assertion_t;

typedef struct {
    bool     active;
    bool     revoked;
    uint8_t  min_kek_tier;
    uint8_t  reserved;
    uint32_t generation;
    uint32_t uid;
    uint32_t pid;
    uint32_t app_hash;
    uint32_t domain_hash;
    uint32_t scope_mask;
    uint32_t policy_flags;
    uint64_t issued_at_ms;
    uint64_t expiry_ms;
    uint32_t next_nonce_seq;
    uint32_t replay_head;
    uint32_t replay_count;
    uint32_t replay_seqs[KIRA_CREDBROKER_REPLAY_WINDOW];
    uint8_t  replay_nonces[KIRA_CREDBROKER_REPLAY_WINDOW][KIRA_CREDBROKER_NONCE_LEN];
    kira_keyseal_blob_t sealed_secret;
} kira_credbroker_slot_t;

typedef struct {
    bool     initialized;
    bool     locked;
    uint8_t  kek_tier;
    uint8_t  reserved;
    uint32_t active_count;
    uint32_t next_generation;
    uint64_t last_now_ms;
    uint8_t  vault_key[32];
    uint8_t  handle_mac_key[32];
    kira_credbroker_slot_t slots[KIRA_CREDBROKER_MAX_SLOTS];
} kira_credbroker_t;

kira_credbroker_err_t kira_credbroker_init(kira_credbroker_t *broker,
                                           const uint8_t master_key[32],
                                           kira_credbroker_kek_tier_t kek_tier,
                                           uint64_t now_ms);

void kira_credbroker_lock(kira_credbroker_t *broker);
void kira_credbroker_destroy(kira_credbroker_t *broker);

kira_credbroker_err_t kira_credbroker_issue(kira_credbroker_t *broker,
                                            const kira_cred_caller_t *caller,
                                            const char *domain,
                                            uint32_t scope_mask,
                                            uint32_t policy_flags,
                                            kira_credbroker_kek_tier_t min_kek_tier,
                                            uint64_t now_ms,
                                            uint64_t ttl_ms,
                                            const uint8_t salt[KIRA_KEYSEAL_SALT_LEN],
                                            const uint8_t *secret,
                                            size_t secret_len,
                                            kira_cred_handle_t *out_handle);

kira_credbroker_err_t kira_credbroker_sign_assertion(
    kira_credbroker_t *broker,
    const kira_cred_caller_t *caller,
    const char *domain,
    const kira_cred_handle_t *handle,
    uint32_t required_scope,
    bool user_present,
    uint64_t now_ms,
    const uint8_t challenge_nonce[KIRA_CREDBROKER_NONCE_LEN],
    const uint8_t *payload,
    size_t payload_len,
    kira_cred_assertion_t *out_assertion);

kira_credbroker_err_t kira_credbroker_verify_assertion(
    kira_credbroker_t *broker,
    const kira_cred_caller_t *caller,
    const char *domain,
    const kira_cred_handle_t *handle,
    uint64_t now_ms,
    const uint8_t *payload,
    size_t payload_len,
    const kira_cred_assertion_t *assertion);

kira_credbroker_err_t kira_credbroker_revoke(kira_credbroker_t *broker,
                                             const kira_cred_caller_t *caller,
                                             const kira_cred_handle_t *handle);

uint32_t kira_credbroker_revoke_app(kira_credbroker_t *broker,
                                    uint32_t uid,
                                    const char *app_id);

uint32_t kira_credbroker_sweep_expired(kira_credbroker_t *broker,
                                       uint64_t now_ms);

int kira_credbroker_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_KEYSEAL_H */
