#include "kira_seclave_vault.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void seclave_volatile_zero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0u; i < len; ++i) {
        p[i] = 0u;
    }
}

int kira_seclave_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if ((a == NULL) || (b == NULL) || (len == 0u)) {
        return 0;
    }
    volatile uint8_t diff = 0u;
    for (size_t i = 0u; i < len; ++i) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return (diff == 0u) ? 1 : 0;
}

static int seclave_policy_valid(uint32_t policy) {
    return (policy == (uint32_t)KIRA_SECLAVE_WHEN_UNLOCKED) ||
           (policy == (uint32_t)KIRA_SECLAVE_AFTER_FIRST_UNLOCK) ||
           (policy == (uint32_t)KIRA_SECLAVE_BIOMETRY_CURRENT_SET);
}

static int seclave_lock_state_valid(uint32_t state) {
    return (state == (uint32_t)LOCKED_BEFORE_FIRST_UNLOCK) ||
           (state == (uint32_t)LOCKED_AFTER_FIRST_UNLOCK) ||
           (state == (uint32_t)UNLOCKED);
}

int kira_seclave_vault_init(kira_seclave_vault_t *v, uint64_t boot_epoch) {
    if (v == NULL) {
        return KIRA_SECLAVE_ERR_INVAL;
    }

    seclave_volatile_zero(v, sizeof(*v));
    v->magic              = KIRA_SECLAVE_MAGIC;
    v->lock_state         = (uint32_t)LOCKED_BEFORE_FIRST_UNLOCK;
    v->key_count          = 0u;
    v->next_handle        = 1u;
    v->consecutive_fails  = 0u;
    v->bio_set_generation = 1u;
    v->boot_epoch         = boot_epoch;
    v->last_mono_ms       = 0u;
    v->bio_lease_expiry_ms = 0u;
    v->lockout_until_ms   = 0u;
    v->has_unlocked_once  = 0u;
    v->bio_lease_active   = 0u;

    return KIRA_SECLAVE_OK;
}

int kira_seclave_vault_create_key(kira_seclave_vault_t *v,
                                  const char *label,
                                  uint32_t access_policy,
                                  const uint8_t key_mat[32],
                                  uint32_t *out_handle) {
    if ((v == NULL) || (label == NULL) || (key_mat == NULL) || (out_handle == NULL)) {
        return KIRA_SECLAVE_ERR_INVAL;
    }
    if (v->magic != KIRA_SECLAVE_MAGIC) {
        return KIRA_SECLAVE_ERR_UNINIT;
    }
    if (!seclave_policy_valid(access_policy) || (label[0] == '\0')) {
        return KIRA_SECLAVE_ERR_INVAL;
    }
    if (v->key_count >= KIRA_SECLAVE_MAX_KEYS) {
        return KIRA_SECLAVE_ERR_FULL;
    }

    size_t slot_idx = KIRA_SECLAVE_MAX_KEYS;
    for (size_t i = 0u; i < KIRA_SECLAVE_MAX_KEYS; ++i) {
        if (v->slots[i].in_use == 0u) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx >= KIRA_SECLAVE_MAX_KEYS) {
        return KIRA_SECLAVE_ERR_FULL;
    }

    kira_seclave_key_slot_t *slot = &v->slots[slot_idx];
    seclave_volatile_zero(slot, sizeof(*slot));

    uint32_t handle = v->next_handle;
    if (handle == 0u) {
        handle = 1u;
    }
    v->next_handle = handle + 1u;

    slot->handle        = handle;
    slot->access_policy = access_policy;
    slot->created_epoch = v->boot_epoch;
    slot->in_use        = 1u;

    size_t j = 0u;
    while ((j + 1u < KIRA_SECLAVE_LABEL_MAX) && (label[j] != '\0')) {
        slot->label[j] = label[j];
        ++j;
    }
    slot->label[j] = '\0';

    memcpy(slot->key_mat, key_mat, KIRA_SECLAVE_KEY_LEN);
    v->key_count += 1u;
    *out_handle = handle;

    return KIRA_SECLAVE_OK;
}

int kira_seclave_vault_set_lock_state(kira_seclave_vault_t *v,
                                      uint32_t lock_state,
                                      uint64_t now_ms) {
    if (v == NULL) {
        return KIRA_SECLAVE_ERR_INVAL;
    }
    if (v->magic != KIRA_SECLAVE_MAGIC) {
        return KIRA_SECLAVE_ERR_UNINIT;
    }
    if (!seclave_lock_state_valid(lock_state)) {
        return KIRA_SECLAVE_ERR_INVAL;
    }
    if (now_ms < v->last_mono_ms) {
        return KIRA_SECLAVE_ERR_ROLLBACK;
    }

    if ((lock_state == (uint32_t)LOCKED_AFTER_FIRST_UNLOCK) &&
        (v->has_unlocked_once == 0u)) {
        return KIRA_SECLAVE_ERR_LOCKED;
    }
    if ((lock_state == (uint32_t)LOCKED_BEFORE_FIRST_UNLOCK) &&
        (v->has_unlocked_once != 0u)) {
        return KIRA_SECLAVE_ERR_INVAL;
    }

    v->last_mono_ms = now_ms;
    v->lock_state   = lock_state;

    if (lock_state == (uint32_t)UNLOCKED) {
        v->has_unlocked_once = 1u;
    } else {
        v->bio_lease_active    = 0u;
        v->bio_lease_expiry_ms = 0u;
    }

    return KIRA_SECLAVE_OK;
}

int kira_seclave_vault_auth_bio(kira_seclave_vault_t *v,
                                int success,
                                uint64_t now_ms,
                                uint64_t lease_ttl_ms) {
    if (v == NULL) {
        return KIRA_SECLAVE_ERR_INVAL;
    }
    if (v->magic != KIRA_SECLAVE_MAGIC) {
        return KIRA_SECLAVE_ERR_UNINIT;
    }
    if (now_ms < v->last_mono_ms) {
        return KIRA_SECLAVE_ERR_ROLLBACK;
    }

    v->last_mono_ms = now_ms;

    if ((v->lockout_until_ms != 0u) && (now_ms < v->lockout_until_ms)) {
        v->bio_lease_active    = 0u;
        v->bio_lease_expiry_ms = 0u;
        return KIRA_SECLAVE_ERR_LOCKED_OUT;
    }

    if (success != 0) {
        if ((lease_ttl_ms == 0u) || (lease_ttl_ms > KIRA_SECLAVE_MAX_LEASE_TTL_MS)) {
            return KIRA_SECLAVE_ERR_INVAL;
        }
        if ((UINT64_MAX - now_ms) < lease_ttl_ms) {
            return KIRA_SECLAVE_ERR_INVAL;
        }

        v->consecutive_fails   = 0u;
        v->lockout_until_ms    = 0u;
        v->bio_lease_active    = 1u;
        v->bio_lease_expiry_ms = now_ms + lease_ttl_ms;
        return KIRA_SECLAVE_OK;
    }

    v->bio_lease_active    = 0u;
    v->bio_lease_expiry_ms = 0u;

    if (v->consecutive_fails < UINT32_MAX) {
        v->consecutive_fails += 1u;
    }

    if (v->consecutive_fails >= KIRA_SECLAVE_MAX_FAILS) {
        uint32_t shift = v->consecutive_fails - KIRA_SECLAVE_MAX_FAILS;
        if (shift > 10u) {
            shift = 10u;
        }
        uint64_t backoff_ms = KIRA_SECLAVE_BASE_BACKOFF_MS << shift;
        if (backoff_ms > KIRA_SECLAVE_MAX_BACKOFF_MS) {
            backoff_ms = KIRA_SECLAVE_MAX_BACKOFF_MS;
        }
        if ((UINT64_MAX - now_ms) < backoff_ms) {
            v->lockout_until_ms = UINT64_MAX;
        } else {
            v->lockout_until_ms = now_ms + backoff_ms;
        }
        return KIRA_SECLAVE_ERR_LOCKED_OUT;
    }

    return KIRA_SECLAVE_ERR_BIO_FAIL;
}

int kira_seclave_vault_access_key(const kira_seclave_vault_t *v,
                                  uint32_t handle,
                                  uint64_t now_ms,
                                  uint8_t out_key[32]) {
    if (out_key != NULL) {
        seclave_volatile_zero(out_key, KIRA_SECLAVE_KEY_LEN);
    }
    if ((v == NULL) || (out_key == NULL) || (handle == 0u)) {
        return KIRA_SECLAVE_ERR_INVAL;
    }
    if (v->magic != KIRA_SECLAVE_MAGIC) {
        return KIRA_SECLAVE_ERR_UNINIT;
    }
    if (now_ms < v->last_mono_ms) {
        return KIRA_SECLAVE_ERR_ROLLBACK;
    }
    if ((v->lockout_until_ms != 0u) && (now_ms < v->lockout_until_ms)) {
        return KIRA_SECLAVE_ERR_LOCKED_OUT;
    }

    const kira_seclave_key_slot_t *slot = NULL;
    for (size_t i = 0u; i < KIRA_SECLAVE_MAX_KEYS; ++i) {
        if ((v->slots[i].in_use != 0u) && (v->slots[i].handle == handle)) {
            slot = &v->slots[i];
            break;
        }
    }
    if (slot == NULL) {
        return KIRA_SECLAVE_ERR_NOT_FOUND;
    }

    if (slot->created_epoch != v->boot_epoch) {
        return KIRA_SECLAVE_ERR_ROLLBACK;
    }

    switch (slot->access_policy) {
        case KIRA_SECLAVE_WHEN_UNLOCKED:
            if (v->lock_state != (uint32_t)UNLOCKED) {
                return KIRA_SECLAVE_ERR_LOCKED;
            }
            break;

        case KIRA_SECLAVE_AFTER_FIRST_UNLOCK:
            if ((v->has_unlocked_once == 0u) ||
                ((v->lock_state != (uint32_t)UNLOCKED) &&
                 (v->lock_state != (uint32_t)LOCKED_AFTER_FIRST_UNLOCK))) {
                return KIRA_SECLAVE_ERR_LOCKED;
            }
            break;

        case KIRA_SECLAVE_BIOMETRY_CURRENT_SET:
            if (v->lock_state != (uint32_t)UNLOCKED) {
                return KIRA_SECLAVE_ERR_LOCKED;
            }
            if ((v->bio_lease_active == 0u) || (now_ms >= v->bio_lease_expiry_ms)) {
                return KIRA_SECLAVE_ERR_LEASE_EXPIRED;
            }
            break;

        default:
            return KIRA_SECLAVE_ERR_INVAL;
    }

    memcpy(out_key, slot->key_mat, KIRA_SECLAVE_KEY_LEN);
    return KIRA_SECLAVE_OK;
}

int kira_seclave_vault_zeroize(kira_seclave_vault_t *v) {
    if (v == NULL) {
        return KIRA_SECLAVE_ERR_INVAL;
    }

    seclave_volatile_zero(v, sizeof(*v));
    return KIRA_SECLAVE_OK;
}

int kira_seclave_vault_selftest(void) {
    kira_seclave_vault_t v;
    uint8_t k_unlocked[KIRA_SECLAVE_KEY_LEN];
    uint8_t k_afu[KIRA_SECLAVE_KEY_LEN];
    uint8_t k_bio[KIRA_SECLAVE_KEY_LEN];
    uint8_t out[KIRA_SECLAVE_KEY_LEN];
    uint32_t h_unlocked = 0u;
    uint32_t h_afu      = 0u;
    uint32_t h_bio      = 0u;
    int rc              = 0;

    for (size_t i = 0u; i < KIRA_SECLAVE_KEY_LEN; ++i) {
        k_unlocked[i] = (uint8_t)(0x10u + i);
        k_afu[i]      = (uint8_t)(0x40u + i);
        k_bio[i]      = (uint8_t)(0x80u + i);
    }

    /* 1. Initialize vault in LOCKED_BEFORE_FIRST_UNLOCK */
    if (kira_seclave_vault_init(&v, 42ULL) != KIRA_SECLAVE_OK) {
        rc = -1;
        goto cleanup;
    }

    /* 2. Provision keys across all 3 accessibility classes */
    if (kira_seclave_vault_create_key(&v, "disk-wu", KIRA_SECLAVE_WHEN_UNLOCKED,
                                      k_unlocked, &h_unlocked) != KIRA_SECLAVE_OK) {
        rc = -2;
        goto cleanup;
    }
    if (kira_seclave_vault_create_key(&v, "net-afu", KIRA_SECLAVE_AFTER_FIRST_UNLOCK,
                                      k_afu, &h_afu) != KIRA_SECLAVE_OK) {
        rc = -3;
        goto cleanup;
    }
    if (kira_seclave_vault_create_key(&v, "pay-bio", KIRA_SECLAVE_BIOMETRY_CURRENT_SET,
                                      k_bio, &h_bio) != KIRA_SECLAVE_OK) {
        rc = -4;
        goto cleanup;
    }

    /* 3. BFU lock-state gating: all keys fail closed */
    if ((kira_seclave_vault_access_key(&v, h_unlocked, 100ULL, out) != KIRA_SECLAVE_ERR_LOCKED) ||
        (kira_seclave_vault_access_key(&v, h_afu, 100ULL, out) != KIRA_SECLAVE_ERR_LOCKED) ||
        (kira_seclave_vault_access_key(&v, h_bio, 100ULL, out) != KIRA_SECLAVE_ERR_LOCKED)) {
        rc = -5;
        goto cleanup;
    }

    /* 4. Unlock device: WU and AFU succeed; BIO requires active biometric lease */
    if (kira_seclave_vault_set_lock_state(&v, (uint32_t)UNLOCKED, 1000ULL) != KIRA_SECLAVE_OK) {
        rc = -6;
        goto cleanup;
    }
    if ((kira_seclave_vault_access_key(&v, h_unlocked, 1100ULL, out) != KIRA_SECLAVE_OK) ||
        (!kira_seclave_ct_equal(out, k_unlocked, KIRA_SECLAVE_KEY_LEN))) {
        rc = -7;
        goto cleanup;
    }
    if ((kira_seclave_vault_access_key(&v, h_afu, 1100ULL, out) != KIRA_SECLAVE_OK) ||
        (!kira_seclave_ct_equal(out, k_afu, KIRA_SECLAVE_KEY_LEN))) {
        rc = -8;
        goto cleanup;
    }
    if (kira_seclave_vault_access_key(&v, h_bio, 1100ULL, out) != KIRA_SECLAVE_ERR_LEASE_EXPIRED) {
        rc = -9;
        goto cleanup;
    }

    /* 5. Biometric lease grant and monotonic expiry */
    if (kira_seclave_vault_auth_bio(&v, 1, 1500ULL, 5000ULL) != KIRA_SECLAVE_OK) {
        rc = -10;
        goto cleanup;
    }
    if ((kira_seclave_vault_access_key(&v, h_bio, 2000ULL, out) != KIRA_SECLAVE_OK) ||
        (!kira_seclave_ct_equal(out, k_bio, KIRA_SECLAVE_KEY_LEN))) {
        rc = -11;
        goto cleanup;
    }
    if (kira_seclave_vault_access_key(&v, h_bio, 6500ULL, out) != KIRA_SECLAVE_ERR_LEASE_EXPIRED) {
        rc = -12;
        goto cleanup;
    }

    /* 6. Transition to LOCKED_AFTER_FIRST_UNLOCK: AFU stays accessible, WU/BIO fail closed */
    if (kira_seclave_vault_set_lock_state(&v, (uint32_t)LOCKED_AFTER_FIRST_UNLOCK,
                                          7000ULL) != KIRA_SECLAVE_OK) {
        rc = -13;
        goto cleanup;
    }
    if ((kira_seclave_vault_access_key(&v, h_afu, 7100ULL, out) != KIRA_SECLAVE_OK) ||
        (!kira_seclave_ct_equal(out, k_afu, KIRA_SECLAVE_KEY_LEN))) {
        rc = -14;
        goto cleanup;
    }
    if ((kira_seclave_vault_access_key(&v, h_unlocked, 7100ULL, out) != KIRA_SECLAVE_ERR_LOCKED) ||
        (kira_seclave_vault_access_key(&v, h_bio, 7100ULL, out) != KIRA_SECLAVE_ERR_LOCKED)) {
        rc = -15;
        goto cleanup;
    }

    /* 7. Re-unlock and verify 5-fail exponential backoff lockout */
    if (kira_seclave_vault_set_lock_state(&v, (uint32_t)UNLOCKED, 8000ULL) != KIRA_SECLAVE_OK) {
        rc = -16;
        goto cleanup;
    }
    for (uint32_t f = 0u; f < (KIRA_SECLAVE_MAX_FAILS - 1u); ++f) {
        if (kira_seclave_vault_auth_bio(&v, 0, 8010ULL + f, 0ULL) != KIRA_SECLAVE_ERR_BIO_FAIL) {
            rc = -17;
            goto cleanup;
        }
    }
    if (kira_seclave_vault_auth_bio(&v, 0, 8050ULL, 0ULL) != KIRA_SECLAVE_ERR_LOCKED_OUT) {
        rc = -18;
        goto cleanup;
    }
    /* Both key access and auth must fail closed during lockout window */
    if ((kira_seclave_vault_access_key(&v, h_unlocked, 9000ULL, out) != KIRA_SECLAVE_ERR_LOCKED_OUT) ||
        (kira_seclave_vault_auth_bio(&v, 1, 9100ULL, 3000ULL) != KIRA_SECLAVE_ERR_LOCKED_OUT)) {
        rc = -19;
        goto cleanup;
    }
    /* After backoff expires (8050 + 5000 = 13050), bio auth recovers */
    if (kira_seclave_vault_auth_bio(&v, 1, 13050ULL, 3000ULL) != KIRA_SECLAVE_OK) {
        rc = -20;
        goto cleanup;
    }
    if ((kira_seclave_vault_access_key(&v, h_bio, 13100ULL, out) != KIRA_SECLAVE_OK) ||
        (!kira_seclave_ct_equal(out, k_bio, KIRA_SECLAVE_KEY_LEN))) {
        rc = -21;
        goto cleanup;
    }

    out[KIRA_SECLAVE_KEY_LEN - 1u] ^= 0x01u;
    if (kira_seclave_ct_equal(out, k_bio, KIRA_SECLAVE_KEY_LEN) != 0) {
        rc = -27;
        goto cleanup;
    }

    /* 8. Anti-rollback checks (monotonic clock regression and boot epoch mismatch) */
    if (kira_seclave_vault_access_key(&v, h_unlocked, 1000ULL, out) != KIRA_SECLAVE_ERR_ROLLBACK) {
        rc = -22;
        goto cleanup;
    }
    v.boot_epoch = 41ULL;
    if (kira_seclave_vault_access_key(&v, h_unlocked, 13200ULL, out) != KIRA_SECLAVE_ERR_ROLLBACK) {
        rc = -23;
        goto cleanup;
    }
    v.boot_epoch = 42ULL;

    /* 9. Volatile zeroize scrub and post-zeroize fail-closed check */
    if (kira_seclave_vault_zeroize(&v) != KIRA_SECLAVE_OK) {
        rc = -24;
        goto cleanup;
    }
    {
        const volatile uint8_t *raw = (const volatile uint8_t *)&v;
        for (size_t i = 0u; i < sizeof(v); ++i) {
            if (raw[i] != 0u) {
                rc = -25;
                goto cleanup;
            }
        }
    }
    if (kira_seclave_vault_access_key(&v, h_unlocked, 14000ULL, out) != KIRA_SECLAVE_ERR_UNINIT) {
        rc = -26;
        goto cleanup;
    }

cleanup:
    seclave_volatile_zero(k_unlocked, sizeof(k_unlocked));
    seclave_volatile_zero(k_afu, sizeof(k_afu));
    seclave_volatile_zero(k_bio, sizeof(k_bio));
    seclave_volatile_zero(out, sizeof(out));
    seclave_volatile_zero(&v, sizeof(v));
    return rc;
}
