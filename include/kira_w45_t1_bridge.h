#ifndef KIRA_W45_T1_BRIDGE_H
#define KIRA_W45_T1_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Execute all 6 Wave 45 Team 1 live init selftests without short-circuiting.
 *
 * Returns 0 if all 6 selftests pass, or a positive failure count (1..6) if any
 * selftest fails.
 */
int kira_w45_t1_init_run_all(void);

/**
 * Execute all 4 Wave 45 Team 1 CLI-facing selftests without short-circuiting.
 *
 * Returns 0 if all 4 CLI-facing selftests pass, or a positive failure count
 * if any selftest fails.
 */
int kira_w45_t1_ctl_run_all(void);

/**
 * Format a bounds-checked JSON status summary for Wave 45 Team 1 into buf.
 *
 * Returns the number of bytes written (excluding the NUL terminator) on
 * success, or -1 if buf is NULL, cap is insufficient, or formatting fails.
 */
int kira_w45_t1_ctl_status_json(char *buf, size_t cap);

/* ============================================================================
 * Wave 47 N207 Kira-Keychain-Passkey (Clean-Room Linux Keyring + TPM2 Bridge)
 * ============================================================================
 */

/** Linux kernel keyring user/session scope permission mask. */
#define KIRA_W47_KEYRING_SCOPE_MASK   0x3f000000U

/** Default TPM2 kernel "trusted" key blob tag ("TPM2"). */
#define KIRA_W47_TPM2_TRUSTED_TAG     0x54504D32U

/** Maximum NUL-terminated service and account field capacities. */
#define KIRA_W47_SECITEM_SERVICE_MAX  64U
#define KIRA_W47_SECITEM_ACCOUNT_MAX  64U

/** Maximum WebAuthn RP-ID length (RFC 1035 hostname cap). */
#define KIRA_W47_RPID_MAX_LEN         253U

/** Recommended minimum buffer capacity for kira:tpm2:<service>:<account>. */
#define KIRA_W47_KEYRING_DESC_MAX     160U

/**
 * SecItem-equivalent descriptor mapping a service/account identity to the
 * Linux kernel keyring user/session scope and TPM2 trusted key blob tag.
 * Heap-free and free of gnome-keyring/D-Bus dependencies.
 */
typedef struct kira_w47_secitem {
    char     service[KIRA_W47_SECITEM_SERVICE_MAX];
    char     account[KIRA_W47_SECITEM_ACCOUNT_MAX];
    uint32_t scope;
    uint32_t tpm2_blob_tag;
} kira_w47_secitem_t;

/**
 * Constant-time byte comparison using a volatile accumulator with zero early
 * exit. Returns 1 if a and b are non-NULL and equal over len bytes, else 0.
 */
int kira_w47_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);

/**
 * Safely zero sensitive memory via volatile writes and a C11 signal fence so
 * the compiler cannot dead-store-eliminate the wipe.
 */
void kira_w47_secure_wipe(void *p, size_t len);

/**
 * Validate WebAuthn RP-ID syntax (bounded length 1..253, no whitespace,
 * control, or path characters, valid host labels) and compare expected vs.
 * presented SHA-256 RP-ID hashes in constant time.
 *
 * Returns 0 on valid RP-ID and matching hash, or -1 otherwise.
 */
int kira_w47_webauthn_verify_rpid(const char *rp_id,
                                  const uint8_t expected_sha256[32],
                                  const uint8_t presented_sha256[32]);

/**
 * Format a Linux kernel keyring descriptor as "kira:tpm2:<service>:<account>"
 * using bounded %.*s formatting after validating item fields and scope mask.
 *
 * Returns bytes written (excluding NUL) on success, or -1 on error/truncation.
 */
int kira_w47_keyring_desc_format(const kira_w47_secitem_t *item,
                                 char *out,
                                 size_t out_sz);

/**
 * Self-test covering constant-time match/mismatch, malformed RP-ID rejection,
 * keyring descriptor formatting, and secret wipe verification.
 *
 * Returns 0 on pass, or a negative error code on failure.
 */
int kira_w47_keychain_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_T1_BRIDGE_H */
