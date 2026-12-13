#ifndef KIRA_SPRINGBOARD_H
#define KIRA_SPRINGBOARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N168 Kira-SpringBoard: Clean-Room iOS SpringBoard / FrontBoardServices
 * App Lifecycle Broker, ActivityKit Live Activity / Dynamic Island IPC
 * Validator, cgroup v2 Freeze Policy Engine, and Secure Enclave ->
 * TPM2 / Kernel Keyring Attestation Verifier.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */

#define KIRA_SB_MAGIC                    0x4B534231u /* "KSB1" */
#define KIRA_SB_LA_MAGIC                 0x4B4C4131u /* "KLA1" */
#define KIRA_SB_ATTEST_MAGIC             0x4B534131u /* "KSA1" */

#define KIRA_SB_MAX_APPS                 32U
#define KIRA_SB_KEY_LEN                  32U
#define KIRA_SB_DIGEST_LEN               32U
#define KIRA_SB_NONCE_LEN                16U

/* ActivityKit Live Activity / Dynamic Island bounded IPC fields (376 B total) */
#define KIRA_SB_LA_BUNDLE_MAX            64U
#define KIRA_SB_LA_TITLE_MAX             64U
#define KIRA_SB_LA_SUBTITLE_MAX          96U
#define KIRA_SB_LA_COMPACT_MAX           32U
#define KIRA_SB_LA_ICON_MAX              40U
#define KIRA_SB_LA_MAX_MSG_BYTES         512U
#define KIRA_SB_LA_EXACT_MSG_BYTES       376U

#define KIRA_SB_MAX_RELEVANCE            1000U
#define KIRA_SB_MAX_PROGRESS             1000U
#define KIRA_SB_MAX_PRIORITY             3U

/* Default policy parameters */
#define KIRA_SB_DEFAULT_RATE_MAX_UPDATES 12U
#define KIRA_SB_DEFAULT_RATE_WINDOW_MS   10000ULL
#define KIRA_SB_DEFAULT_FREEZE_GRACE_MS  30000ULL
#define KIRA_SB_DEFAULT_PCR_MASK         0x00000083u /* PCR 0, 1, 7 */

typedef enum {
    KIRA_SB_OK                       = 0,
    KIRA_SB_ERR_INVALID_ARG          = -1,
    KIRA_SB_ERR_NOT_INIT             = -2,
    KIRA_SB_ERR_TABLE_FULL           = -3,
    KIRA_SB_ERR_NOT_FOUND            = -4,
    KIRA_SB_ERR_STALE_GEN            = -5,
    KIRA_SB_ERR_BAD_MAGIC            = -6,
    KIRA_SB_ERR_BOUNDS               = -7,
    KIRA_SB_ERR_BAD_UTF8             = -8,
    KIRA_SB_ERR_BUNDLE_MISMATCH      = -9,
    KIRA_SB_ERR_RATE_LIMITED         = -10,
    KIRA_SB_ERR_FREEZE_FORBIDDEN     = -11,
    KIRA_SB_ERR_BAD_STATE            = -12,
    KIRA_SB_ERR_ATTEST_NO_BACKEND    = -13,
    KIRA_SB_ERR_ATTEST_DOWNGRADE     = -14,
    KIRA_SB_ERR_ATTEST_CHALLENGE     = -15,
    KIRA_SB_ERR_ATTEST_PCR           = -16,
    KIRA_SB_ERR_ATTEST_SIGNATURE     = -17,
    KIRA_SB_ERR_ATTEST_EXPIRED       = -18,
    KIRA_SB_ERR_DUPLICATE            = -19
} kira_sb_err_t;

typedef enum {
    KIRA_SB_CLASS_MOBILE_IOS         = 0, /* Containerized iOS/iPadOS app: freeze-eligible */
    KIRA_SB_CLASS_MOBILE_ANDROID     = 1, /* Containerized Android app: freeze-eligible */
    KIRA_SB_CLASS_DESKTOP_POSIX      = 2, /* Desktop/POSIX app: NEVER auto-frozen */
    KIRA_SB_CLASS_SYSTEM_DAEMON      = 3  /* System daemon/shell: NEVER auto-frozen */
} kira_sb_app_class_t;

typedef enum {
    KIRA_SB_STATE_UNREGISTERED       = 0,
    KIRA_SB_STATE_FOREGROUND         = 1,
    KIRA_SB_STATE_BACKGROUND         = 2,
    KIRA_SB_STATE_SUSPENDED_FROZEN   = 3,
    KIRA_SB_STATE_TERMINATED         = 4
} kira_sb_app_state_t;

typedef enum {
    KIRA_SB_LA_MODE_COMPACT          = 0,
    KIRA_SB_LA_MODE_MINIMAL          = 1,
    KIRA_SB_LA_MODE_EXPANDED         = 2,
    KIRA_SB_LA_MODE_LOCK_SCREEN      = 3
} kira_sb_la_mode_t;

typedef enum {
    KIRA_SB_LA_ACTION_START          = 0,
    KIRA_SB_LA_ACTION_UPDATE         = 1,
    KIRA_SB_LA_ACTION_END            = 2
} kira_sb_la_action_t;

typedef enum {
    KIRA_SB_FREEZE_EXEMPT_DESKTOP    = 0, /* Desktop/POSIX apps are never auto-frozen */
    KIRA_SB_FREEZE_EXEMPT_SYSTEM     = 1, /* System daemons are never auto-frozen */
    KIRA_SB_FREEZE_KEEP_FOREGROUND   = 2, /* Active foreground scene */
    KIRA_SB_FREEZE_GRACE_ACTIVE      = 3, /* Within background grace or Live Activity window */
    KIRA_SB_FREEZE_ALREADY_FROZEN    = 4, /* Already in cgroup.freeze=1 */
    KIRA_SB_FREEZE_APPLY             = 5, /* Eligible to apply cgroup.freeze=1 */
    KIRA_SB_FREEZE_SKIP_TERMINATED   = 6  /* App terminated or inactive */
} kira_sb_freeze_reason_t;

typedef enum {
    KIRA_SB_ATTEST_BACKEND_NONE           = 0,
    KIRA_SB_ATTEST_BACKEND_TPM2           = 1, /* Hardware TPM 2.0 quote */
    KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING = 2  /* Linux kernel keyring fallback */
} kira_sb_attest_backend_t;

typedef enum {
    KIRA_SB_ATTEST_UNVERIFIED                = 0,
    KIRA_SB_ATTEST_VERIFIED_TPM2             = 1,
    KIRA_SB_ATTEST_VERIFIED_KEYRING_FALLBACK = 2,
    KIRA_SB_ATTEST_REJECTED_CHALLENGE        = 3,
    KIRA_SB_ATTEST_REJECTED_PCR              = 4,
    KIRA_SB_ATTEST_REJECTED_SIGNATURE        = 5,
    KIRA_SB_ATTEST_REJECTED_EXPIRED          = 6,
    KIRA_SB_ATTEST_REJECTED_DOWNGRADE        = 7
} kira_sb_attest_status_t;

/*
 * Bounded 376-byte ActivityKit Live Activity / Dynamic Island IPC message.
 * Natural alignment across 32-bit and 64-bit ABIs with zero implicit padding.
 */
typedef struct {
    uint64_t activity_id;
    uint64_t timestamp_ms;
    uint64_t stale_after_ms;
    uint32_t magic;
    uint32_t generation;
    uint16_t app_slot;
    uint16_t relevance_score;       /* 0..1000 */
    uint16_t progress_permille;     /* 0..1000 */
    uint16_t flags;
    uint8_t  presentation_mode;     /* kira_sb_la_mode_t */
    uint8_t  action;                /* kira_sb_la_action_t */
    uint8_t  priority;              /* 0..3 */
    uint8_t  reserved0;             /* Must be 0 */
    uint32_t reserved1;             /* Must be 0 */
    char     bundle_id[KIRA_SB_LA_BUNDLE_MAX];
    char     title[KIRA_SB_LA_TITLE_MAX];
    char     subtitle[KIRA_SB_LA_SUBTITLE_MAX];
    char     compact_leading[KIRA_SB_LA_COMPACT_MAX];
    char     compact_trailing[KIRA_SB_LA_COMPACT_MAX];
    char     icon_name[KIRA_SB_LA_ICON_MAX];
} kira_live_activity_msg_t;

_Static_assert(sizeof(kira_live_activity_msg_t) == KIRA_SB_LA_EXACT_MSG_BYTES,
               "kira_live_activity_msg_t must be exactly 376 bytes");
_Static_assert(sizeof(kira_live_activity_msg_t) <= KIRA_SB_LA_MAX_MSG_BYTES,
               "kira_live_activity_msg_t must not exceed 512 bytes");

/* Result of evaluating cgroup v2 freeze policy for an app slot */
typedef struct {
    uint16_t slot;
    uint8_t  should_freeze;         /* 1 -> write 1 to cgroup.freeze, 0 -> do not freeze */
    uint8_t  cgroup_freeze_value;   /* Desired cgroup.freeze value (0 or 1) */
    uint32_t reason;                /* kira_sb_freeze_reason_t */
    uint64_t remaining_grace_ms;    /* Remaining grace time if in grace window */
} kira_sb_freeze_decision_t;

/* Secure Enclave -> TPM2 / Linux kernel keyring attestation claim */
typedef struct {
    uint32_t magic;                 /* KIRA_SB_ATTEST_MAGIC */
    uint32_t generation;            /* Registered app slot generation */
    uint16_t app_slot;              /* Registered app slot index */
    uint8_t  backend;               /* kira_sb_attest_backend_t */
    uint8_t  reserved0;             /* Must be 0 */
    uint32_t pcr_mask;              /* TPM2 PCR selection mask (0 for keyring fallback) */
    uint64_t issued_at_ms;
    uint64_t expires_at_ms;
    uint8_t  nonce[KIRA_SB_NONCE_LEN];
    uint8_t  pcr_digest[KIRA_SB_DIGEST_LEN];
    uint8_t  signature[KIRA_SB_DIGEST_LEN]; /* HMAC-SHA256 attestation tag */
    char     bundle_id[KIRA_SB_LA_BUNDLE_MAX];
} kira_sb_attest_claim_t;

/* Attestation verification report */
typedef struct {
    uint8_t  verified;              /* 1 if accepted, 0 if rejected */
    uint8_t  used_fallback;         /* 1 if verified via kernel keyring fallback */
    uint8_t  backend;               /* kira_sb_attest_backend_t */
    uint8_t  status;                /* kira_sb_attest_status_t */
} kira_sb_attest_result_t;

/* FrontBoardServices-style app handle (generation-tagged against ABA) */
typedef struct {
    uint16_t slot;
    uint16_t reserved;
    uint32_t generation;
} kira_sb_app_handle_t;

/* Per-app lifecycle, cgroup v2 freeze, rate-limit, and attestation state */
typedef struct {
    uint32_t generation;
    uint32_t pid;
    uint32_t uid;
    uint32_t cgroup_id;
    uint8_t  active;
    uint8_t  app_class;             /* kira_sb_app_class_t */
    uint8_t  state;                 /* kira_sb_app_state_t */
    uint8_t  cgroup_frozen;         /* 0 = thawed, 1 = frozen */
    uint8_t  attest_status;         /* kira_sb_attest_status_t */
    uint8_t  attest_backend;        /* kira_sb_attest_backend_t */
    uint16_t last_relevance_score;
    uint16_t last_progress_permille;
    uint16_t rate_window_count;
    uint32_t freeze_count;
    uint32_t thaw_count;
    uint32_t rate_limited_drops;
    uint32_t la_accepted_count;
    uint64_t backgrounded_at_ms;
    uint64_t rate_window_start_ms;
    uint64_t last_activity_id;
    uint64_t last_activity_ms;
    uint64_t last_activity_stale_ms;
    uint64_t attest_verified_until_ms;
    char     bundle_id[KIRA_SB_LA_BUNDLE_MAX];
} kira_sb_app_slot_t;

/* Caller-owned Kira-SpringBoard broker instance (0 B static .bss) */
typedef struct {
    uint32_t           magic;
    uint32_t           next_generation;
    uint32_t           active_app_count;
    uint32_t           frozen_app_count;
    uint32_t           tpm2_available;
    uint32_t           keyring_available;
    uint32_t           required_pcr_mask;
    uint32_t           rate_max_updates;
    uint64_t           rate_window_ms;
    uint64_t           freeze_grace_ms;
    uint64_t           total_la_accepted;
    uint64_t           total_la_rejected;
    uint64_t           total_rate_limited;
    uint64_t           total_attest_tpm2;
    uint64_t           total_attest_keyring;
    uint64_t           total_attest_rejected;
    uint8_t            tpm2_attest_key[KIRA_SB_KEY_LEN];
    uint8_t            keyring_attest_key[KIRA_SB_KEY_LEN];
    uint8_t            expected_pcr_digest[KIRA_SB_DIGEST_LEN];
    kira_sb_app_slot_t apps[KIRA_SB_MAX_APPS];
} kira_springboard_t;

/* Broker initialization & configuration */
kira_sb_err_t kira_springboard_init(kira_springboard_t *sb,
                                    bool tpm2_available,
                                    bool keyring_available,
                                    const uint8_t tpm2_key[KIRA_SB_KEY_LEN],
                                    const uint8_t keyring_key[KIRA_SB_KEY_LEN],
                                    const uint8_t expected_pcr[KIRA_SB_DIGEST_LEN]);

kira_sb_err_t kira_springboard_configure_limits(kira_springboard_t *sb,
                                                uint32_t rate_max_updates,
                                                uint64_t rate_window_ms,
                                                uint64_t freeze_grace_ms,
                                                uint32_t required_pcr_mask);

/* FrontBoardServices app lifecycle broker */
kira_sb_err_t kira_sb_register_app(kira_springboard_t *sb,
                                   const char *bundle_id,
                                   kira_sb_app_class_t app_class,
                                   uint32_t pid,
                                   uint32_t uid,
                                   uint32_t cgroup_id,
                                   uint64_t now_ms,
                                   kira_sb_app_handle_t *out_handle);

kira_sb_err_t kira_sb_unregister_app(kira_springboard_t *sb,
                                     kira_sb_app_handle_t handle);

kira_sb_err_t kira_sb_set_app_state(kira_springboard_t *sb,
                                    kira_sb_app_handle_t handle,
                                    kira_sb_app_state_t new_state,
                                    uint64_t now_ms);

kira_sb_err_t kira_sb_get_app_slot(const kira_springboard_t *sb,
                                   kira_sb_app_handle_t handle,
                                   kira_sb_app_slot_t *out_slot);

/* ActivityKit Live Activity / Dynamic Island 376 B IPC validator */
bool kira_sb_is_valid_utf8_string(const char *buf, size_t buf_size, bool allow_empty);

kira_sb_err_t kira_sb_validate_live_activity(kira_springboard_t *sb,
                                             const kira_live_activity_msg_t *msg,
                                             uint64_t now_ms);

/* cgroup v2 freeze policy (NEVER auto-freezes Desktop/POSIX or System apps) */
kira_sb_err_t kira_sb_evaluate_freeze_policy(const kira_springboard_t *sb,
                                             kira_sb_app_handle_t handle,
                                             uint64_t now_ms,
                                             kira_sb_freeze_decision_t *out_decision);

kira_sb_err_t kira_sb_apply_freeze(kira_springboard_t *sb,
                                   kira_sb_app_handle_t handle,
                                   uint64_t now_ms,
                                   kira_sb_freeze_decision_t *out_decision);

kira_sb_err_t kira_sb_sweep_auto_freeze(kira_springboard_t *sb,
                                        uint64_t now_ms,
                                        uint32_t *out_newly_frozen);

/* Secure Enclave -> TPM2 / kernel keyring attestation verifier */
kira_sb_err_t kira_sb_sign_attestation(const kira_springboard_t *sb,
                                       kira_sb_app_handle_t handle,
                                       kira_sb_attest_backend_t backend,
                                       uint32_t pcr_mask,
                                       const uint8_t pcr_digest[KIRA_SB_DIGEST_LEN],
                                       const uint8_t nonce[KIRA_SB_NONCE_LEN],
                                       uint64_t issued_at_ms,
                                       uint64_t expires_at_ms,
                                       kira_sb_attest_claim_t *out_claim);

kira_sb_err_t kira_sb_verify_attestation(kira_springboard_t *sb,
                                         const kira_sb_attest_claim_t *claim,
                                         const uint8_t expected_nonce[KIRA_SB_NONCE_LEN],
                                         uint64_t now_ms,
                                         bool require_hardware_tpm2,
                                         kira_sb_attest_result_t *out_result);

/* Module selftest exported for kira-init wiring */
int kira_springboard_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SPRINGBOARD_H */
