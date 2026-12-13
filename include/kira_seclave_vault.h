#ifndef KIRA_SECLAVE_VAULT_H
#define KIRA_SECLAVE_VAULT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SECLAVE_MAX_KEYS         16u
#define KIRA_SECLAVE_MAX_FAILS        5u
#define KIRA_SECLAVE_KEY_LEN          32u
#define KIRA_SECLAVE_LABEL_MAX        32u
#define KIRA_SECLAVE_MAGIC            0x4B534556u /* "KSEV" */
#define KIRA_SECLAVE_BASE_BACKOFF_MS  5000ULL
#define KIRA_SECLAVE_MAX_BACKOFF_MS   3600000ULL
#define KIRA_SECLAVE_MAX_LEASE_TTL_MS 3600000ULL

/* SecAccessControl / StrongBox accessibility classes */
typedef enum kira_seclave_access_policy {
    KIRA_SECLAVE_WHEN_UNLOCKED        = 1u,
    KIRA_SECLAVE_AFTER_FIRST_UNLOCK   = 2u,
    KIRA_SECLAVE_BIOMETRY_CURRENT_SET = 3u
} kira_seclave_access_policy_t;

/* Device lock state machine */
typedef enum kira_seclave_lock_state {
    LOCKED_BEFORE_FIRST_UNLOCK = 0u,
    LOCKED_AFTER_FIRST_UNLOCK  = 1u,
    UNLOCKED                   = 2u
} kira_seclave_lock_state_t;

/* Negative error codes (0 = success) */
typedef enum kira_seclave_err {
    KIRA_SECLAVE_OK                =  0,
    KIRA_SECLAVE_ERR_INVAL         = -1,
    KIRA_SECLAVE_ERR_UNINIT        = -2,
    KIRA_SECLAVE_ERR_FULL          = -3,
    KIRA_SECLAVE_ERR_NOT_FOUND     = -4,
    KIRA_SECLAVE_ERR_LOCKED        = -5,
    KIRA_SECLAVE_ERR_LEASE_EXPIRED = -6,
    KIRA_SECLAVE_ERR_LOCKED_OUT    = -7,
    KIRA_SECLAVE_ERR_ROLLBACK      = -8,
    KIRA_SECLAVE_ERR_BIO_FAIL      = -9
} kira_seclave_err_t;

typedef struct kira_seclave_key_slot {
    uint32_t handle;
    uint32_t access_policy;
    uint64_t created_epoch;
    uint8_t  in_use;
    uint8_t  reserved[7];
    char     label[KIRA_SECLAVE_LABEL_MAX];
    uint8_t  key_mat[KIRA_SECLAVE_KEY_LEN];
} kira_seclave_key_slot_t;

typedef struct kira_seclave_vault {
    uint32_t magic;
    uint32_t lock_state;
    uint32_t key_count;
    uint32_t next_handle;
    uint32_t consecutive_fails;
    uint32_t bio_set_generation;
    uint64_t boot_epoch;
    uint64_t last_mono_ms;
    uint64_t bio_lease_expiry_ms;
    uint64_t lockout_until_ms;
    uint8_t  has_unlocked_once;
    uint8_t  bio_lease_active;
    uint8_t  reserved[6];
    kira_seclave_key_slot_t slots[KIRA_SECLAVE_MAX_KEYS];
} kira_seclave_vault_t;

int kira_seclave_vault_init(kira_seclave_vault_t *v, uint64_t boot_epoch);

int kira_seclave_vault_create_key(kira_seclave_vault_t *v,
                                  const char *label,
                                  uint32_t access_policy,
                                  const uint8_t key_mat[32],
                                  uint32_t *out_handle);

int kira_seclave_vault_set_lock_state(kira_seclave_vault_t *v,
                                      uint32_t lock_state,
                                      uint64_t now_ms);

int kira_seclave_vault_auth_bio(kira_seclave_vault_t *v,
                                int success,
                                uint64_t now_ms,
                                uint64_t lease_ttl_ms);

int kira_seclave_vault_access_key(const kira_seclave_vault_t *v,
                                  uint32_t handle,
                                  uint64_t now_ms,
                                  uint8_t out_key[32]);

int kira_seclave_vault_zeroize(kira_seclave_vault_t *v);

int kira_seclave_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

int kira_seclave_vault_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SECLAVE_VAULT_H */
