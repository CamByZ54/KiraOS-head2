#ifndef KIRA_FIRMWARE_RECOVERY_H
#define KIRA_FIRMWARE_RECOVERY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FWREC_SLOT_A             0u
#define KIRA_FWREC_SLOT_B             1u
#define KIRA_FWREC_SLOT_COUNT         2u
#define KIRA_FWREC_SLOT_RECOVERY      0xFFFFFFFFu
#define KIRA_FWREC_DIGEST_LEN         32u

#define KIRA_FWREC_OK                 0
#define KIRA_FWREC_ENTERED_RECOVERY   1
#define KIRA_FWREC_ERR_INVAL         -1
#define KIRA_FWREC_ERR_ROLLBACK      -2

/* Recovery reason codes (ChromeOS vboot + macOS 1TR One True Recovery) */
typedef enum kira_fwrec_reason {
    KIRA_REC_NONE               = 0u,
    KIRA_REC_TRIES_EXHAUSTED    = 1u,
    KIRA_REC_ROLLBACK_VIOLATION = 2u,
    KIRA_REC_DIGEST_MISMATCH    = 3u,
    KIRA_REC_USER_1TR           = 4u
} kira_fwrec_reason_t;

/* UEFI A/B verified boot slot metadata */
typedef struct kira_fwrec_slot {
    uint32_t slot_id;                       /* 0 = Slot A, 1 = Slot B */
    uint8_t  priority;                      /* Higher priority boots first; 0 = disabled */
    uint8_t  tries_remaining;               /* Unverified boot attempts remaining */
    uint8_t  successful;                    /* 1 after OS confirms healthy boot */
    uint8_t  configured;                    /* 1 after slot metadata is configured */
    uint32_t min_sec_ver;                   /* Anti-rollback security version of slot image */
    uint8_t  digest[KIRA_FWREC_DIGEST_LEN]; /* SHA-256 verified boot digest */
} kira_fwrec_slot_t;

/* Firmware recovery & anti-rollback state machine */
typedef struct kira_fwrec_state {
    uint32_t          hw_sec_ver;                   /* Monotonic hardware/TPM rollback floor */
    uint32_t          active_slot;                  /* Selected slot or KIRA_FWREC_SLOT_RECOVERY */
    uint32_t          recovery_mode;                /* 1 when entered 1TR recovery mode */
    uint32_t          recovery_reason;              /* kira_fwrec_reason_t value */
    uint32_t          user_1tr_requested;           /* 1 if user explicitly requested 1TR */
    kira_fwrec_slot_t slots[KIRA_FWREC_SLOT_COUNT]; /* Slot A (0) and Slot B (1) */
} kira_fwrec_state_t;

/*
 * Initialize firmware recovery state with the current hardware security version.
 * Returns KIRA_FWREC_OK (0) on success, KIRA_FWREC_ERR_INVAL (-1) on invalid input.
 */
int kira_fwrec_init(kira_fwrec_state_t *st, uint32_t hw_sec_ver);

/*
 * Configure A/B slot metadata (slot 0 = A, slot 1 = B).
 * Resets slot successful flag to 0 until kira_fwrec_mark_boot_good() succeeds.
 * Returns KIRA_FWREC_OK (0) on success, KIRA_FWREC_ERR_INVAL (-1) on invalid input.
 */
int kira_fwrec_configure_slot(kira_fwrec_state_t *st,
                              uint32_t slot,
                              uint8_t priority,
                              uint8_t tries,
                              uint32_t sec_ver,
                              const uint8_t digest[32]);

/*
 * Select the highest-priority bootable slot passing anti-rollback and digest checks.
 * Decrements tries_remaining for unverified slots and falls back to the alternate slot.
 * If both slots fail or user 1TR is requested, enters 1TR recovery mode.
 *
 * Returns:
 *   KIRA_FWREC_OK (0)               - bootable slot selected (*out_slot = 0 or 1, *out_rec_reason = KIRA_REC_NONE)
 *   KIRA_FWREC_ENTERED_RECOVERY (1) - entered 1TR recovery (*out_slot = KIRA_FWREC_SLOT_RECOVERY)
 *   KIRA_FWREC_ERR_INVAL (-1)       - invalid pointer argument
 */
int kira_fwrec_select_boot_slot(kira_fwrec_state_t *st,
                                const uint8_t expected_digest[32],
                                uint32_t *out_slot,
                                uint32_t *out_rec_reason);

/*
 * Mark the given slot as successfully booted and monotonically ratchet hw_sec_ver forward.
 * Returns KIRA_FWREC_OK (0) on success, negative on invalid input or rollback violation.
 */
int kira_fwrec_mark_boot_good(kira_fwrec_state_t *st, uint32_t slot);

/*
 * Self-test covering A->B fallback after 3 failed tries, rollback rejection,
 * 1TR recovery entry when both slots fail, digest mismatch, and mark_boot_good ratchet.
 * Returns 0 on PASS, negative on FAIL.
 */
int kira_firmware_recovery_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FIRMWARE_RECOVERY_H */
