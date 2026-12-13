#ifndef KIRA_MACH_CAP_H
#define KIRA_MACH_CAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N152 Kira-MachCap: Darwin/Mach-Inspired Capability Ports & Secure-Enclave
 * Vault Boundary for kira-init / kira-ctl.
 *
 * Clean-room ISO C11 implementation:
 *   - Unforgeable 128-bit HMAC-SHA256-authenticated capability port descriptors
 *   - Stack-safe bounded port-right table (<= 4 KiB)
 *   - Monotonic generation-tagged revocation (prevents slot-reuse ABA)
 *   - Strict SEND_ONCE auto-revocation on first valid use
 *   - Cross-OS sandbox profile flags (Linux/Windows/Android/macOS/iOS)
 *   - SIP (System Integrity Protection) delegation boundary enforcement
 *   - Secure-Enclave-style key derivation and Encrypt-then-MAC vault sealing
 *   - Zero static .bss globals, zero heap allocations
 */

#define KIRA_MACH_CAP_MAGIC           0x4B4D4350u /* "KMCP" */
#define KIRA_MACH_VAULT_MAGIC         0x4B4D5653u /* "KMVS" */
#define KIRA_MACH_CAP_TOKEN_LEN       16u         /* 128-bit unforgeable token */
#define KIRA_MACH_CAP_KEY_LEN         32u         /* 256-bit enclave root key */
#define KIRA_MACH_CAP_MAX_PORTS       64u         /* Bounded stack-safe table */
#define KIRA_MACH_VAULT_NONCE_LEN     16u
#define KIRA_MACH_VAULT_MAX_PAYLOAD   128u

/* Mach-style port capability rights bitmask */
#define KIRA_MACH_RIGHT_SEND          (1u << 0)
#define KIRA_MACH_RIGHT_RECEIVE       (1u << 1)
#define KIRA_MACH_RIGHT_SEND_ONCE     (1u << 2)
#define KIRA_MACH_RIGHT_VAULT_SEAL    (1u << 3)
#define KIRA_MACH_RIGHT_SIP_GUARDED   (1u << 4)
#define KIRA_MACH_RIGHT_ALL           (KIRA_MACH_RIGHT_SEND |       \
                                       KIRA_MACH_RIGHT_RECEIVE |    \
                                       KIRA_MACH_RIGHT_SEND_ONCE |  \
                                       KIRA_MACH_RIGHT_VAULT_SEAL | \
                                       KIRA_MACH_RIGHT_SIP_GUARDED)

/* Cross-OS sandbox profile flags */
#define KIRA_MACH_SANDBOX_NONE        0u
#define KIRA_MACH_SANDBOX_LINUX       (1u << 0) /* Linux seccomp/Landlock/ns */
#define KIRA_MACH_SANDBOX_WINDOWS     (1u << 1) /* Windows AppContainer/Job */
#define KIRA_MACH_SANDBOX_ANDROID     (1u << 2) /* Android SELinux/BinderBox */
#define KIRA_MACH_SANDBOX_MACOS       (1u << 3) /* macOS Seatbelt/Sandbox */
#define KIRA_MACH_SANDBOX_IOS         (1u << 4) /* iOS Container/DataProt */
#define KIRA_MACH_SANDBOX_OS_MASK     (KIRA_MACH_SANDBOX_LINUX |   \
                                       KIRA_MACH_SANDBOX_WINDOWS | \
                                       KIRA_MACH_SANDBOX_ANDROID | \
                                       KIRA_MACH_SANDBOX_MACOS |   \
                                       KIRA_MACH_SANDBOX_IOS)
#define KIRA_MACH_SANDBOX_SIP_SYSTEM  (1u << 8) /* SIP-trusted system domain */
#define KIRA_MACH_SANDBOX_STRICT      (1u << 9) /* Non-delegatable enclave */

typedef enum {
    KIRA_MACH_CAP_OK               = 0,
    KIRA_MACH_CAP_ERR_INVALID      = -1,
    KIRA_MACH_CAP_ERR_TABLE_FULL   = -2,
    KIRA_MACH_CAP_ERR_FORGED       = -3,
    KIRA_MACH_CAP_ERR_REVOKED      = -4,
    KIRA_MACH_CAP_ERR_STALE_GEN    = -5,
    KIRA_MACH_CAP_ERR_NO_RIGHTS    = -6,
    KIRA_MACH_CAP_ERR_SIP_DENIED   = -7,
    KIRA_MACH_CAP_ERR_SANDBOX_DENY = -8,
    KIRA_MACH_CAP_ERR_AUTH_FAIL    = -9,
    KIRA_MACH_CAP_ERR_BUFFER_SMALL = -10
} kira_mach_cap_err_t;

/* Unforgeable 128-bit Mach-style capability port descriptor (32 bytes) */
typedef struct {
    uint16_t slot;
    uint16_t rights;
    uint32_t generation;
    uint32_t owner_uid;
    uint32_t sandbox_flags;
    uint8_t  token[KIRA_MACH_CAP_TOKEN_LEN];
} kira_mach_cap_desc_t;

/* Internal port-right table slot (32 bytes) */
typedef struct {
    uint32_t generation;
    uint32_t owner_uid;
    uint32_t sandbox_flags;
    uint16_t rights;
    uint8_t  active;
    uint8_t  burned;
    uint8_t  token[KIRA_MACH_CAP_TOKEN_LEN];
} kira_mach_cap_entry_t;

/* Bounded stack-safe port-right table (2096 bytes <= 4 KiB) */
typedef struct {
    uint32_t              magic;
    uint32_t              next_generation;
    uint32_t              active_count;
    uint32_t              sip_enforced;
    uint8_t               enclave_secret[KIRA_MACH_CAP_KEY_LEN];
    kira_mach_cap_entry_t entries[KIRA_MACH_CAP_MAX_PORTS];
} kira_mach_cap_table_t;

/* Secure-Enclave-style authenticated vault envelope */
typedef struct {
    uint32_t magic;
    uint16_t slot;
    uint16_t payload_len;
    uint32_t generation;
    uint32_t owner_uid;
    uint32_t sandbox_flags;
    uint8_t  nonce[KIRA_MACH_VAULT_NONCE_LEN];
    uint8_t  ciphertext[KIRA_MACH_VAULT_MAX_PAYLOAD];
    uint8_t  mac[KIRA_SHA256_DIGEST_SIZE];
} kira_mach_vault_seal_t;

_Static_assert(sizeof(kira_mach_cap_desc_t) == 32u,
               "kira_mach_cap_desc_t must be 32 bytes");
_Static_assert(sizeof(kira_mach_cap_table_t) <= 4096u,
               "kira_mach_cap_table_t must remain stack-safe (<= 4 KiB)");

/* Initialize a bounded capability port table with a 256-bit enclave secret */
kira_mach_cap_err_t kira_mach_cap_table_init(
    kira_mach_cap_table_t *table,
    const uint8_t enclave_secret[KIRA_MACH_CAP_KEY_LEN],
    bool sip_enforced);

/* Securely wipe the capability table and enclave secret */
void kira_mach_cap_table_wipe(kira_mach_cap_table_t *table);

/* Mint a new unforgeable capability port descriptor */
kira_mach_cap_err_t kira_mach_cap_mint(
    kira_mach_cap_table_t *table,
    uint32_t owner_uid,
    uint16_t rights,
    uint32_t sandbox_flags,
    kira_mach_cap_desc_t *out_cap);

/*
 * Validate a capability port descriptor against required rights, caller UID,
 * and caller sandbox flags. Uses constant-time token verification.
 * Ports with KIRA_MACH_RIGHT_SEND_ONCE are strictly auto-revoked on first use.
 */
kira_mach_cap_err_t kira_mach_cap_validate(
    kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    uint16_t required_rights,
    uint32_t caller_uid,
    uint32_t caller_sandbox_flags);

/* Revoke an active capability port and advance its slot generation */
kira_mach_cap_err_t kira_mach_cap_revoke(
    kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap);

/*
 * Delegate a subset of rights from src_cap to a new target port.
 * Enforces SIP policy denial for unauthorized delegation of SIP_GUARDED
 * or STRICT enclave ports and blocks privilege/right escalation.
 */
kira_mach_cap_err_t kira_mach_cap_delegate(
    kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *src_cap,
    uint32_t caller_uid,
    uint32_t target_uid,
    uint16_t delegated_rights,
    uint32_t target_sandbox_flags,
    kira_mach_cap_desc_t *out_cap);

/* Derive a 256-bit Secure-Enclave-style subkey bound to a VAULT_SEAL port */
kira_mach_cap_err_t kira_mach_cap_derive_key(
    const kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    const char *purpose,
    uint8_t out_key[KIRA_SHA256_DIGEST_SIZE]);

/* Seal a secret payload under a VAULT_SEAL capability port (Encrypt-then-MAC) */
kira_mach_cap_err_t kira_mach_cap_vault_seal(
    const kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    const uint8_t nonce[KIRA_MACH_VAULT_NONCE_LEN],
    const uint8_t *plaintext,
    size_t plaintext_len,
    kira_mach_vault_seal_t *out_seal);

/* Verify MAC in constant time and unseal a vault envelope */
kira_mach_cap_err_t kira_mach_cap_vault_verify_and_unseal(
    const kira_mach_cap_table_t *table,
    const kira_mach_cap_desc_t *cap,
    const kira_mach_vault_seal_t *seal,
    uint8_t *out_plaintext,
    size_t out_cap,
    size_t *out_len);

/* Built-in self-test: returns 0 on pass, negative error step on failure */
int kira_mach_cap_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACH_CAP_H */
