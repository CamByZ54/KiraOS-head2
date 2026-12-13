#ifndef KIRA_VAULT_H
#define KIRA_VAULT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Self-Contained Authenticated Credential Vault
 * Pure C11, zero external library dependencies.
 *
 * Security design:
 *  - Key Derivation: PBKDF2-HMAC-SHA256 (RFC 2898) with 128-bit random salt
 *    deriving independent 256-bit encryption and 256-bit MAC keys.
 *  - Encryption: RFC 8439 ChaCha20 stream cipher with per-entry 96-bit nonces.
 *  - Authentication: Encrypt-then-MAC using RFC 2104 HMAC-SHA256 binding
 *    domain separator, secret name (AAD), length, nonce, and ciphertext.
 *  - Tamper Rejection: Constant-time MAC verification before any decryption.
 *  - Secure Zeroization: Non-optimizable memory wipe of key material on lock
 *    and full structure wipe on destroy.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_VAULT_VERSION          1U
#define KIRA_VAULT_MAX_ENTRIES      64U
#define KIRA_VAULT_MAX_NAME_LEN     64U   /* Includes NUL terminator */
#define KIRA_VAULT_MAX_SECRET_LEN   1024U /* Max secret payload bytes */
#define KIRA_VAULT_KEY_SIZE         32U   /* 256-bit key */
#define KIRA_VAULT_SALT_SIZE        16U   /* 128-bit KDF salt */
#define KIRA_VAULT_NONCE_SIZE       12U   /* 96-bit ChaCha20 nonce */
#define KIRA_VAULT_TAG_SIZE         32U   /* 256-bit HMAC-SHA256 tag */
#define KIRA_VAULT_DEFAULT_KDF_ITER 10000U
#define KIRA_VAULT_MAX_KDF_ITER     2000000U

typedef enum {
    KIRA_VAULT_OK                   = 0,
    KIRA_VAULT_ERR_INVALID          = -1,
    KIRA_VAULT_ERR_LOCKED           = -2,
    KIRA_VAULT_ERR_AUTH             = -3,
    KIRA_VAULT_ERR_TAMPERED         = -4,
    KIRA_VAULT_ERR_NOT_FOUND        = -5,
    KIRA_VAULT_ERR_FULL             = -6,
    KIRA_VAULT_ERR_BUFFER_TOO_SMALL = -7,
    KIRA_VAULT_ERR_IO               = -8,
    KIRA_VAULT_ERR_FORMAT           = -9,
    KIRA_VAULT_ERR_ENTROPY          = -10
} kira_vault_status_t;

typedef struct {
    bool     in_use;
    char     name[KIRA_VAULT_MAX_NAME_LEN];
    size_t   secret_len;
    uint8_t  nonce[KIRA_VAULT_NONCE_SIZE];
    uint8_t  ciphertext[KIRA_VAULT_MAX_SECRET_LEN];
    uint8_t  mac_tag[KIRA_VAULT_TAG_SIZE];
} kira_vault_entry_t;

typedef struct {
    uint32_t           version;
    uint32_t           kdf_iterations;
    bool               unlocked;
    uint8_t            salt[KIRA_VAULT_SALT_SIZE];
    uint8_t            auth_verifier[KIRA_VAULT_TAG_SIZE];
    uint8_t            enc_key[KIRA_VAULT_KEY_SIZE];
    uint8_t            mac_key[KIRA_VAULT_KEY_SIZE];
    uint64_t           nonce_counter;
    size_t             entry_count;
    kira_vault_entry_t entries[KIRA_VAULT_MAX_ENTRIES];
} kira_vault_t;

/* Human-readable status string */
const char *kira_vault_strerror(kira_vault_status_t status);

/* Cryptographic utility primitives exposed for testing and verification */
void kira_vault_memzero(void *ptr, size_t len);
void kira_vault_secure_zero(void *buf, size_t len);
int  kira_vault_harden_process(void);
int  kira_vault_ct_memcmp(const void *a, const void *b, size_t len);
void kira_vault_chacha20_xor(const uint8_t key[KIRA_VAULT_KEY_SIZE],
                             const uint8_t nonce[KIRA_VAULT_NONCE_SIZE],
                             uint32_t counter,
                             const uint8_t *in,
                             uint8_t *out,
                             size_t len);

/* Vault lifecycle */
kira_vault_status_t kira_vault_init(kira_vault_t *vault,
                                    const char *passphrase,
                                    size_t pass_len,
                                    uint32_t kdf_iterations);

kira_vault_status_t kira_vault_lock(kira_vault_t *vault);

kira_vault_status_t kira_vault_unlock(kira_vault_t *vault,
                                      const char *passphrase,
                                      size_t pass_len);

bool kira_vault_is_unlocked(const kira_vault_t *vault);

kira_vault_status_t kira_vault_change_passphrase(kira_vault_t *vault,
                                                 const char *old_pass,
                                                 size_t old_len,
                                                 const char *new_pass,
                                                 size_t new_len);

void kira_vault_destroy(kira_vault_t *vault);

/* Secret CRUD operations (all require unlocked vault) */
kira_vault_status_t kira_vault_put(kira_vault_t *vault,
                                   const char *name,
                                   const uint8_t *secret,
                                   size_t secret_len);

kira_vault_status_t kira_vault_get(const kira_vault_t *vault,
                                   const char *name,
                                   uint8_t *out_buf,
                                   size_t out_cap,
                                   size_t *out_len);

kira_vault_status_t kira_vault_del(kira_vault_t *vault, const char *name);

kira_vault_status_t kira_vault_list(const kira_vault_t *vault,
                                    char (*out_names)[KIRA_VAULT_MAX_NAME_LEN],
                                    size_t max_names,
                                    size_t *out_count);

size_t kira_vault_count(const kira_vault_t *vault);

/* Authenticated binary serialization / persistence */
kira_vault_status_t kira_vault_serialize(const kira_vault_t *vault,
                                         uint8_t *out_buf,
                                         size_t out_cap,
                                         size_t *out_len);

kira_vault_status_t kira_vault_deserialize(kira_vault_t *vault,
                                           const uint8_t *blob,
                                           size_t blob_len,
                                           const char *passphrase,
                                           size_t pass_len);

kira_vault_status_t kira_vault_save_file(const kira_vault_t *vault,
                                         const char *path);

kira_vault_status_t kira_vault_load_file(kira_vault_t *vault,
                                         const char *path,
                                         const char *passphrase,
                                         size_t pass_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VAULT_H */
