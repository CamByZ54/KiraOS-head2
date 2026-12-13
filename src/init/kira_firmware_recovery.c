#include "kira_firmware_recovery.h"

#include <stddef.h>
#include <string.h>

/* Constant-time 32-byte digest comparison to prevent timing side channels. */
static int kira_fwrec_digest_equal(const uint8_t a[KIRA_FWREC_DIGEST_LEN],
                                   const uint8_t b[KIRA_FWREC_DIGEST_LEN])
{
    uint8_t diff = 0u;
    size_t i;

    for (i = 0u; i < KIRA_FWREC_DIGEST_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0u) ? 1 : 0;
}

/* Higher severity value takes precedence when both slots fail. */
static uint32_t kira_fwrec_reason_rank(uint32_t reason)
{
    switch (reason) {
    case KIRA_REC_USER_1TR:
        return 4u;
    case KIRA_REC_ROLLBACK_VIOLATION:
        return 3u;
    case KIRA_REC_DIGEST_MISMATCH:
        return 2u;
    case KIRA_REC_TRIES_EXHAUSTED:
        return 1u;
    default:
        return 0u;
    }
}

/* Validate a single candidate slot without mutating state. */
static uint32_t kira_fwrec_validate_slot(const kira_fwrec_state_t *st,
                                         const kira_fwrec_slot_t *s,
                                         const uint8_t expected_digest[32])
{
    if (s->configured == 0u || s->priority == 0u) {
        return KIRA_REC_TRIES_EXHAUSTED;
    }
    if (s->successful == 0u && s->tries_remaining == 0u) {
        return KIRA_REC_TRIES_EXHAUSTED;
    }
    if (s->min_sec_ver < st->hw_sec_ver) {
        return KIRA_REC_ROLLBACK_VIOLATION;
    }
    if (expected_digest != NULL &&
        kira_fwrec_digest_equal(s->digest, expected_digest) == 0) {
        return KIRA_REC_DIGEST_MISMATCH;
    }
    return KIRA_REC_NONE;
}

int kira_fwrec_init(kira_fwrec_state_t *st, uint32_t hw_sec_ver)
{
    if (st == NULL) {
        return KIRA_FWREC_ERR_INVAL;
    }

    memset(st, 0, sizeof(*st));
    st->hw_sec_ver = hw_sec_ver;
    st->active_slot = KIRA_FWREC_SLOT_RECOVERY;
    st->recovery_mode = 0u;
    st->recovery_reason = KIRA_REC_NONE;
    st->user_1tr_requested = 0u;
    st->slots[KIRA_FWREC_SLOT_A].slot_id = KIRA_FWREC_SLOT_A;
    st->slots[KIRA_FWREC_SLOT_B].slot_id = KIRA_FWREC_SLOT_B;

    return KIRA_FWREC_OK;
}

int kira_fwrec_configure_slot(kira_fwrec_state_t *st,
                              uint32_t slot,
                              uint8_t priority,
                              uint8_t tries,
                              uint32_t sec_ver,
                              const uint8_t digest[32])
{
    kira_fwrec_slot_t *s;

    if (st == NULL || digest == NULL || slot >= KIRA_FWREC_SLOT_COUNT) {
        return KIRA_FWREC_ERR_INVAL;
    }

    s = &st->slots[slot];
    s->slot_id = slot;
    s->priority = priority;
    s->tries_remaining = tries;
    s->successful = 0u;
    s->configured = 1u;
    s->min_sec_ver = sec_ver;
    memcpy(s->digest, digest, KIRA_FWREC_DIGEST_LEN);

    return KIRA_FWREC_OK;
}

int kira_fwrec_select_boot_slot(kira_fwrec_state_t *st,
                                const uint8_t expected_digest[32],
                                uint32_t *out_slot,
                                uint32_t *out_rec_reason)
{
    uint32_t order[KIRA_FWREC_SLOT_COUNT];
    uint32_t chosen_reason = KIRA_REC_TRIES_EXHAUSTED;
    size_t i;

    if (st == NULL || out_slot == NULL || out_rec_reason == NULL) {
        return KIRA_FWREC_ERR_INVAL;
    }

    if (st->user_1tr_requested != 0u) {
        st->active_slot = KIRA_FWREC_SLOT_RECOVERY;
        st->recovery_mode = 1u;
        st->recovery_reason = KIRA_REC_USER_1TR;
        *out_slot = KIRA_FWREC_SLOT_RECOVERY;
        *out_rec_reason = KIRA_REC_USER_1TR;
        return KIRA_FWREC_ENTERED_RECOVERY;
    }

    if (st->slots[KIRA_FWREC_SLOT_B].priority > st->slots[KIRA_FWREC_SLOT_A].priority) {
        order[0] = KIRA_FWREC_SLOT_B;
        order[1] = KIRA_FWREC_SLOT_A;
    } else {
        order[0] = KIRA_FWREC_SLOT_A;
        order[1] = KIRA_FWREC_SLOT_B;
    }

    for (i = 0u; i < KIRA_FWREC_SLOT_COUNT; ++i) {
        uint32_t idx = order[i];
        kira_fwrec_slot_t *s = &st->slots[idx];
        uint32_t reason = kira_fwrec_validate_slot(st, s, expected_digest);

        if (reason == KIRA_REC_NONE) {
            if (s->successful == 0u && s->tries_remaining > 0u) {
                s->tries_remaining = (uint8_t)(s->tries_remaining - 1u);
            }
            st->active_slot = idx;
            st->recovery_mode = 0u;
            st->recovery_reason = KIRA_REC_NONE;
            *out_slot = idx;
            *out_rec_reason = KIRA_REC_NONE;
            return KIRA_FWREC_OK;
        }

        if (kira_fwrec_reason_rank(reason) > kira_fwrec_reason_rank(chosen_reason)) {
            chosen_reason = reason;
        }
    }

    st->active_slot = KIRA_FWREC_SLOT_RECOVERY;
    st->recovery_mode = 1u;
    st->recovery_reason = chosen_reason;
    *out_slot = KIRA_FWREC_SLOT_RECOVERY;
    *out_rec_reason = chosen_reason;

    return KIRA_FWREC_ENTERED_RECOVERY;
}

int kira_fwrec_mark_boot_good(kira_fwrec_state_t *st, uint32_t slot)
{
    kira_fwrec_slot_t *s;

    if (st == NULL || slot >= KIRA_FWREC_SLOT_COUNT) {
        return KIRA_FWREC_ERR_INVAL;
    }

    s = &st->slots[slot];
    if (s->configured == 0u) {
        return KIRA_FWREC_ERR_INVAL;
    }
    if (s->min_sec_ver < st->hw_sec_ver) {
        return KIRA_FWREC_ERR_ROLLBACK;
    }

    s->successful = 1u;
    st->active_slot = slot;
    st->recovery_mode = 0u;
    st->recovery_reason = KIRA_REC_NONE;

    if (s->min_sec_ver > st->hw_sec_ver) {
        st->hw_sec_ver = s->min_sec_ver;
    }

    return KIRA_FWREC_OK;
}

int kira_firmware_recovery_selftest(void)
{
    kira_fwrec_state_t st;
    uint8_t digest_ok[KIRA_FWREC_DIGEST_LEN];
    uint8_t digest_bad[KIRA_FWREC_DIGEST_LEN];
    uint32_t out_slot = 0u;
    uint32_t out_reason = KIRA_REC_NONE;
    int rc;
    size_t i;

    for (i = 0u; i < KIRA_FWREC_DIGEST_LEN; ++i) {
        digest_ok[i] = (uint8_t)(0xA0u + (uint8_t)i);
        digest_bad[i] = (uint8_t)(0x50u + (uint8_t)i);
    }

    /* 1. Test A -> B fallback after 3 failed tries on Slot A */
    if (kira_fwrec_init(&st, 1u) != KIRA_FWREC_OK) {
        return -1;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_A, 2u, 3u, 2u, digest_ok) != KIRA_FWREC_OK) {
        return -2;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_B, 1u, 2u, 1u, digest_ok) != KIRA_FWREC_OK) {
        return -3;
    }

    for (i = 0u; i < 3u; ++i) {
        rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
        if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_A || out_reason != KIRA_REC_NONE) {
            return -4;
        }
    }
    if (st.slots[KIRA_FWREC_SLOT_A].tries_remaining != 0u) {
        return -5;
    }

    /* 4th attempt must fall back to Slot B */
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_B || out_reason != KIRA_REC_NONE) {
        return -6;
    }
    if (st.slots[KIRA_FWREC_SLOT_B].tries_remaining != 1u) {
        return -7;
    }

    /* 2. Test anti-rollback rejection (Slot A stale -> Slot B, then both stale -> 1TR) */
    if (kira_fwrec_init(&st, 5u) != KIRA_FWREC_OK) {
        return -8;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_A, 2u, 3u, 3u, digest_ok) != KIRA_FWREC_OK) {
        return -9;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_B, 1u, 2u, 5u, digest_ok) != KIRA_FWREC_OK) {
        return -10;
    }

    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_B || out_reason != KIRA_REC_NONE) {
        return -11;
    }

    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_B, 1u, 2u, 4u, digest_ok) != KIRA_FWREC_OK) {
        return -12;
    }
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_ENTERED_RECOVERY ||
        out_slot != KIRA_FWREC_SLOT_RECOVERY ||
        out_reason != KIRA_REC_ROLLBACK_VIOLATION ||
        st.recovery_mode != 1u) {
        return -13;
    }

    /* 3. Test 1TR recovery entry when both slots exhaust tries */
    if (kira_fwrec_init(&st, 1u) != KIRA_FWREC_OK) {
        return -14;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_A, 2u, 1u, 1u, digest_ok) != KIRA_FWREC_OK) {
        return -15;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_B, 1u, 1u, 1u, digest_ok) != KIRA_FWREC_OK) {
        return -16;
    }

    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_A) {
        return -17;
    }
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_B) {
        return -18;
    }
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_ENTERED_RECOVERY ||
        out_slot != KIRA_FWREC_SLOT_RECOVERY ||
        out_reason != KIRA_REC_TRIES_EXHAUSTED ||
        st.recovery_mode != 1u) {
        return -19;
    }

    /* 4. Test digest mismatch rejection -> 1TR recovery */
    if (kira_fwrec_init(&st, 1u) != KIRA_FWREC_OK) {
        return -20;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_A, 2u, 2u, 1u, digest_bad) != KIRA_FWREC_OK) {
        return -21;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_B, 1u, 2u, 1u, digest_bad) != KIRA_FWREC_OK) {
        return -22;
    }
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_ENTERED_RECOVERY ||
        out_slot != KIRA_FWREC_SLOT_RECOVERY ||
        out_reason != KIRA_REC_DIGEST_MISMATCH ||
        st.recovery_mode != 1u) {
        return -23;
    }

    /* 5. Test mark_boot_good sets successful=1 and ratchets hw_sec_ver monotonically */
    if (kira_fwrec_init(&st, 2u) != KIRA_FWREC_OK) {
        return -24;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_A, 2u, 1u, 7u, digest_ok) != KIRA_FWREC_OK) {
        return -25;
    }
    if (kira_fwrec_configure_slot(&st, KIRA_FWREC_SLOT_B, 1u, 1u, 2u, digest_ok) != KIRA_FWREC_OK) {
        return -26;
    }

    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_A) {
        return -27;
    }
    if (kira_fwrec_mark_boot_good(&st, KIRA_FWREC_SLOT_A) != KIRA_FWREC_OK) {
        return -28;
    }
    if (st.slots[KIRA_FWREC_SLOT_A].successful != 1u || st.hw_sec_ver != 7u) {
        return -29;
    }

    /* Verified slot remains bootable even with tries_remaining == 0 */
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_OK || out_slot != KIRA_FWREC_SLOT_A || out_reason != KIRA_REC_NONE) {
        return -30;
    }

    /* Lower-version Slot B must be rejected by mark_boot_good and hw_sec_ver must not decrease */
    if (kira_fwrec_mark_boot_good(&st, KIRA_FWREC_SLOT_B) != KIRA_FWREC_ERR_ROLLBACK) {
        return -31;
    }
    if (st.hw_sec_ver != 7u) {
        return -32;
    }

    /* 6. Test explicit user 1TR request */
    st.user_1tr_requested = 1u;
    rc = kira_fwrec_select_boot_slot(&st, digest_ok, &out_slot, &out_reason);
    if (rc != KIRA_FWREC_ENTERED_RECOVERY ||
        out_slot != KIRA_FWREC_SLOT_RECOVERY ||
        out_reason != KIRA_REC_USER_1TR ||
        st.recovery_mode != 1u) {
        return -33;
    }

    return 0;
}
