#include "kira_android_keystore.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_uid_isolation_and_crud(void) {
    kira_aks_store_t store;
    kira_aks_store_init(&store);

    const uint32_t uid_bank = 10101U;
    const uint32_t uid_chat = 10102U;
    const uint32_t uid_evil = 10199U;

    kira_aks_auth_attrs_t bank_attrs = {
        .purpose_mask = KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_VERIFY,
        .security_level = KIRA_AKS_SEC_STRONGBOX,
        .algorithm = KIRA_AKS_ALG_EC,
        .key_size_bits = 256U,
        .auth_required = false,
        .unlocked_device_required = false,
        .rollback_resistant = true,
        .auth_timeout_sec = 0U,
        .max_uses_per_boot = 0U,
        .active_not_before_sec = 0U,
        .origination_expire_sec = 0U
    };

    kira_aks_key_entry_t entry_bank;
    assert(kira_aks_register_key(&store, uid_bank, "primary_auth", &bank_attrs, 1000U, &entry_bank) == KIRA_AKS_OK);
    assert(entry_bank.uid == uid_bank);
    assert(strcmp(entry_bank.alias, "primary_auth") == 0);
    assert(entry_bank.key_handle == 1U);

    /* Duplicate (uid, alias) must fail */
    assert(kira_aks_register_key(&store, uid_bank, "primary_auth", &bank_attrs, 1001U, NULL) == KIRA_AKS_ERR_EXISTS);

    /* Different UID can register the same alias independently */
    kira_aks_auth_attrs_t chat_attrs = bank_attrs;
    chat_attrs.purpose_mask = KIRA_AKS_PURPOSE_ENCRYPT | KIRA_AKS_PURPOSE_DECRYPT;
    chat_attrs.security_level = KIRA_AKS_SEC_TRUSTED_ENVIRONMENT;
    chat_attrs.algorithm = KIRA_AKS_ALG_AES;

    kira_aks_key_entry_t entry_chat;
    assert(kira_aks_register_key(&store, uid_chat, "primary_auth", &chat_attrs, 1002U, &entry_chat) == KIRA_AKS_OK);
    assert(entry_chat.key_handle == 2U);
    assert(store.key_count == 2U);
    assert(kira_aks_count_for_uid(&store, uid_bank) == 1U);
    assert(kira_aks_count_for_uid(&store, uid_chat) == 1U);

    /* Cross-app access by uid_evil to "primary_auth" must be strictly denied */
    kira_aks_decision_t dec;
    assert(kira_aks_authorize_op(&store, uid_evil, "primary_auth", KIRA_AKS_PURPOSE_SIGN, 1100U, 0U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed);
    assert(dec.reason == KIRA_AKS_DENY_UID_ISOLATION);

    /* Non-existent alias returns KEY_NOT_FOUND */
    assert(kira_aks_authorize_op(&store, uid_evil, "does_not_exist", KIRA_AKS_PURPOSE_SIGN, 1100U, 0U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed);
    assert(dec.reason == KIRA_AKS_DENY_KEY_NOT_FOUND);

    /* uid_bank can SIGN, cannot ENCRYPT; uid_chat can ENCRYPT, cannot SIGN */
    assert(kira_aks_authorize_op(&store, uid_bank, "primary_auth", KIRA_AKS_PURPOSE_SIGN, 1100U, 0U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && dec.security_level == KIRA_AKS_SEC_STRONGBOX && dec.key_handle == 1U);

    assert(kira_aks_authorize_op(&store, uid_bank, "primary_auth", KIRA_AKS_PURPOSE_ENCRYPT, 1100U, 0U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_PURPOSE_MISMATCH);

    assert(kira_aks_authorize_op(&store, uid_chat, "primary_auth", KIRA_AKS_PURPOSE_ENCRYPT, 1100U, 0U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && dec.security_level == KIRA_AKS_SEC_TRUSTED_ENVIRONMENT && dec.key_handle == 2U);

    /* Cross-UID get/delete must not touch another app's key */
    kira_aks_key_entry_t fetched;
    assert(kira_aks_get_key(&store, uid_evil, "primary_auth", &fetched) == KIRA_AKS_ERR_NOT_FOUND);
    assert(kira_aks_delete_key(&store, uid_evil, "primary_auth") == KIRA_AKS_ERR_NOT_FOUND);
    assert(store.key_count == 2U);

    /* App uninstall cleanup removes only that UID's keys */
    assert(kira_aks_register_key(&store, uid_chat, "backup_wrap", &chat_attrs, 1105U, NULL) == KIRA_AKS_OK);
    assert(kira_aks_count_for_uid(&store, uid_chat) == 2U);
    assert(kira_aks_delete_all_for_uid(&store, uid_chat) == 2U);
    assert(kira_aks_count_for_uid(&store, uid_chat) == 0U);
    assert(kira_aks_count_for_uid(&store, uid_bank) == 1U);

    kira_aks_store_destroy(&store);
}

static void test_time_window_auth_and_usage_counter(void) {
    kira_aks_store_t store;
    kira_aks_store_init(&store);

    const uint32_t uid = 10200U;
    kira_aks_auth_attrs_t attrs = {
        .purpose_mask = KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_WRAP_KEY,
        .security_level = KIRA_AKS_SEC_STRONGBOX,
        .algorithm = KIRA_AKS_ALG_EC,
        .key_size_bits = 256U,
        .auth_required = true,
        .unlocked_device_required = true,
        .rollback_resistant = true,
        .auth_timeout_sec = 30U,
        .max_uses_per_boot = 3U,
        .active_not_before_sec = 2000U,
        .origination_expire_sec = 5000U
    };

    /* Invalid inverted time window must be rejected at registration */
    kira_aks_auth_attrs_t bad_attrs = attrs;
    bad_attrs.active_not_before_sec = 6000U;
    bad_attrs.origination_expire_sec = 5000U;
    assert(kira_aks_register_key(&store, uid, "bad_time", &bad_attrs, 1000U, NULL) == KIRA_AKS_ERR_INVAL);

    assert(kira_aks_register_key(&store, uid, "payment_key", &attrs, 1500U, NULL) == KIRA_AKS_OK);

    kira_aks_decision_t dec;

    /* 1. Device locked blocks operation without consuming usage counter */
    kira_aks_set_device_locked(&store, true);
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2500U, 2495U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_DEVICE_LOCKED);
    assert(dec.has_use_limit && dec.remaining_uses == 3U);
    kira_aks_set_device_locked(&store, false);

    /* 2. Before active_not_before_sec */
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 1999U, 1999U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_NOT_YET_ACTIVE);
    assert(dec.remaining_uses == 3U);

    /* 3. After origination_expire_sec */
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 5001U, 5000U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_EXPIRED);
    assert(dec.remaining_uses == 3U);

    /* 4. Missing user auth or future auth timestamp */
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2500U, 0U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_AUTH_REQUIRED);
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2500U, 2600U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_AUTH_REQUIRED);

    /* 5. Biometric/PIN recency timeout exceeded (age 31 > 30) */
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2531U, 2500U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_AUTH_EXPIRED);
    assert(dec.auth_age_sec == 31U);
    assert(dec.remaining_uses == 3U);

    /* 6. Boundary allowed (age == 30) -> monotonic decrement 3 -> 2 -> 1 -> 0 */
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2530U, 2500U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && dec.reason == KIRA_AKS_DENY_NONE && dec.remaining_uses == 2U);

    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_WRAP_KEY, 2540U, 2535U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && dec.remaining_uses == 1U);

    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2550U, 2550U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && dec.remaining_uses == 0U);

    /* 7. Fourth use in same boot must fail with MAX_USES_EXCEEDED */
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 2555U, 2555U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_MAX_USES_EXCEEDED && dec.remaining_uses == 0U);

    /* 8. Boot reset restores per-boot counter and increments boot_generation */
    uint32_t prev_boot = store.boot_generation;
    kira_aks_on_boot_reset(&store);
    assert(store.boot_generation == prev_boot + 1U);

    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 3000U, 2990U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && dec.remaining_uses == 2U);

    /* 9. Key revocation permanently blocks future operations */
    assert(kira_aks_revoke_key(&store, uid, "payment_key") == KIRA_AKS_OK);
    assert(kira_aks_authorize_op(&store, uid, "payment_key", KIRA_AKS_PURPOSE_SIGN, 3005U, 3005U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_KEY_REVOKED);

    kira_aks_store_destroy(&store);
}

static void test_per_op_auth_and_invalid_purpose(void) {
    kira_aks_store_t store;
    kira_aks_store_init(&store);

    kira_aks_auth_attrs_t per_op = {
        .purpose_mask = KIRA_AKS_PURPOSE_DECRYPT,
        .security_level = KIRA_AKS_SEC_TRUSTED_ENVIRONMENT,
        .algorithm = KIRA_AKS_ALG_AES,
        .key_size_bits = 256U,
        .auth_required = true,
        .unlocked_device_required = false,
        .rollback_resistant = false,
        .auth_timeout_sec = 0U, /* Per-operation biometric auth */
        .max_uses_per_boot = 0U,
        .active_not_before_sec = 0U,
        .origination_expire_sec = 0U
    };

    assert(kira_aks_register_key(&store, 10300U, "vault_dek", &per_op, 100U, NULL) == KIRA_AKS_OK);

    kira_aks_decision_t dec;
    /* Stale by even 1 second fails for auth_timeout_sec == 0 */
    assert(kira_aks_authorize_op(&store, 10300U, "vault_dek", KIRA_AKS_PURPOSE_DECRYPT, 500U, 499U, &dec) == KIRA_AKS_ERR_DENIED);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_AUTH_EXPIRED);

    /* Exact fresh auth succeeds */
    assert(kira_aks_authorize_op(&store, 10300U, "vault_dek", KIRA_AKS_PURPOSE_DECRYPT, 500U, 500U, &dec) == KIRA_AKS_OK);
    assert(dec.allowed && !dec.has_use_limit);

    /* Combined multi-bit purpose argument is rejected as invalid */
    assert(kira_aks_authorize_op(&store, 10300U, "vault_dek",
                                 KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_DECRYPT,
                                 500U, 500U, &dec) == KIRA_AKS_ERR_INVAL);
    assert(!dec.allowed && dec.reason == KIRA_AKS_DENY_INVALID_ARGS);

    kira_aks_store_destroy(&store);
}

static void test_attestation_and_policy_enforcer(void) {
    kira_aks_store_t *store = calloc(1, sizeof(*store));
    assert(store != NULL);
    kira_aks_store_init(store);
    assert(kira_aks_configure_platform(store, KIRA_AKS_BOOT_VERIFIED, true, 30100U, 202612U) == KIRA_AKS_OK);

    kira_aks_auth_attrs_t sb_attrs = {
        .purpose_mask = KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_VERIFY,
        .security_level = KIRA_AKS_SEC_STRONGBOX,
        .algorithm = KIRA_AKS_ALG_EC,
        .key_size_bits = 256U,
        .auth_required = true,
        .unlocked_device_required = true,
        .rollback_resistant = true,
        .auth_timeout_sec = 60U,
        .max_uses_per_boot = 10U,
        .active_not_before_sec = 0U,
        .origination_expire_sec = 0U
    };
    assert(kira_aks_register_key(store, 10400U, "hw_attest_key", &sb_attrs, 1000U, NULL) == KIRA_AKS_OK);

    const uint8_t challenge[] = "waydroid-play-integrity-nonce-2026";
    kira_aks_attestation_t attest;
    assert(kira_aks_generate_attestation(store, 10400U, "hw_attest_key",
                                         challenge, sizeof(challenge) - 1U,
                                         1050U, &attest) == KIRA_AKS_OK);

    kira_aks_attest_policy_t strict_policy = {
        .min_security_level = KIRA_AKS_SEC_STRONGBOX,
        .require_verified_boot = true,
        .require_boot_locked = true,
        .require_rollback_resistance = true,
        .min_os_version = 30100U,
        .min_os_patchlevel = 202612U,
        .required_purpose_mask = KIRA_AKS_PURPOSE_SIGN
    };

    /* Valid attestation passes strict policy */
    assert(kira_aks_verify_attestation(store, &attest, challenge, sizeof(challenge) - 1U, &strict_policy) == KIRA_AKS_OK);

    /* Wrong challenge fails */
    const uint8_t wrong_challenge[] = "wrong-nonce";
    assert(kira_aks_verify_attestation(store, &attest, wrong_challenge, sizeof(wrong_challenge) - 1U, &strict_policy) == KIRA_AKS_ERR_ATTEST_FAIL);

    /* Tampered attestation field fails HMAC-SHA256 digest verification */
    kira_aks_attestation_t tampered = attest;
    tampered.os_patchlevel = 202701U;
    assert(kira_aks_verify_attestation(store, &tampered, challenge, sizeof(challenge) - 1U, &strict_policy) == KIRA_AKS_ERR_ATTEST_FAIL);

    /* Attestation generated under one store fails verification under another store with a different random root key */
    kira_aks_store_t *other_store = calloc(1, sizeof(*other_store));
    assert(other_store != NULL);
    kira_aks_store_init(other_store);
    assert(kira_aks_verify_attestation(other_store, &attest, challenge, sizeof(challenge) - 1U, &strict_policy) == KIRA_AKS_ERR_ATTEST_FAIL);
    kira_aks_store_destroy(other_store);
    free(other_store);

    /* Software-backed key fails TEE/StrongBox minimum security level policy */
    kira_aks_auth_attrs_t sw_attrs = sb_attrs;
    sw_attrs.security_level = KIRA_AKS_SEC_SOFTWARE;
    assert(kira_aks_register_key(store, 10400U, "sw_key", &sw_attrs, 1060U, NULL) == KIRA_AKS_OK);
    kira_aks_attestation_t sw_attest;
    assert(kira_aks_generate_attestation(store, 10400U, "sw_key",
                                         challenge, sizeof(challenge) - 1U,
                                         1065U, &sw_attest) == KIRA_AKS_OK);
    assert(kira_aks_verify_attestation(store, &sw_attest, challenge, sizeof(challenge) - 1U, &strict_policy) == KIRA_AKS_ERR_ATTEST_FAIL);

    /* Unlocked bootloader fails require_boot_locked policy */
    assert(kira_aks_configure_platform(store, KIRA_AKS_BOOT_UNVERIFIED, false, 30100U, 202612U) == KIRA_AKS_OK);
    kira_aks_attestation_t unlocked_attest;
    assert(kira_aks_generate_attestation(store, 10400U, "hw_attest_key",
                                         challenge, sizeof(challenge) - 1U,
                                         1070U, &unlocked_attest) == KIRA_AKS_OK);
    assert(kira_aks_verify_attestation(store, &unlocked_attest, challenge, sizeof(challenge) - 1U, &strict_policy) == KIRA_AKS_ERR_ATTEST_FAIL);

    /* String helpers sanity check */
    assert(strcmp(kira_aks_security_level_str(KIRA_AKS_SEC_STRONGBOX), "STRONGBOX") == 0);
    assert(strcmp(kira_aks_deny_reason_str(KIRA_AKS_DENY_UID_ISOLATION), "UID_ISOLATION") == 0);

    kira_aks_store_destroy(store);
    free(store);
}

static void test_csprng_seed_and_zeroize(void) {
    /* 1. Random init generates distinct non-zero root keys across stores */
    kira_aks_store_t *rand_a = calloc(1, sizeof(*rand_a));
    kira_aks_store_t *rand_b = calloc(1, sizeof(*rand_b));
    assert(rand_a != NULL && rand_b != NULL);
    kira_aks_store_init(rand_a);
    kira_aks_store_init(rand_b);

    uint8_t zeros[KIRA_AKS_DIGEST_LEN];
    memset(zeros, 0, sizeof(zeros));

    assert(memcmp(rand_a->root_attest_key, zeros, KIRA_AKS_DIGEST_LEN) != 0);
    assert(memcmp(rand_b->root_attest_key, zeros, KIRA_AKS_DIGEST_LEN) != 0);
    assert(memcmp(rand_a->root_attest_key, rand_b->root_attest_key, KIRA_AKS_DIGEST_LEN) != 0);

    /* 2. Seeded init validation and deterministic HMAC-SHA256 digests */
    assert(kira_aks_store_init_with_seed(NULL, zeros) == KIRA_AKS_ERR_INVAL);
    assert(kira_aks_store_init_with_seed(rand_a, NULL) == KIRA_AKS_ERR_INVAL);

    uint8_t seed[KIRA_AKS_DIGEST_LEN];
    for (size_t i = 0U; i < KIRA_AKS_DIGEST_LEN; ++i) {
        seed[i] = (uint8_t)(0xA0U + i);
    }

    kira_aks_store_t *det_a = calloc(1, sizeof(*det_a));
    kira_aks_store_t *det_b = calloc(1, sizeof(*det_b));
    assert(det_a != NULL && det_b != NULL);
    assert(kira_aks_store_init_with_seed(det_a, seed) == KIRA_AKS_OK);
    assert(kira_aks_store_init_with_seed(det_b, seed) == KIRA_AKS_OK);
    assert(memcmp(det_a->root_attest_key, seed, KIRA_AKS_DIGEST_LEN) == 0);
    assert(memcmp(det_a->root_attest_key, det_b->root_attest_key, KIRA_AKS_DIGEST_LEN) == 0);

    kira_aks_auth_attrs_t attrs = {
        .purpose_mask = KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_VERIFY,
        .security_level = KIRA_AKS_SEC_STRONGBOX,
        .algorithm = KIRA_AKS_ALG_EC,
        .key_size_bits = 256U,
        .auth_required = false,
        .unlocked_device_required = false,
        .rollback_resistant = true,
        .auth_timeout_sec = 0U,
        .max_uses_per_boot = 0U,
        .active_not_before_sec = 0U,
        .origination_expire_sec = 0U
    };

    kira_aks_key_entry_t entry_a;
    kira_aks_key_entry_t entry_b;
    assert(kira_aks_register_key(det_a, 10500U, "det_key", &attrs, 2000U, &entry_a) == KIRA_AKS_OK);
    assert(kira_aks_register_key(det_b, 10500U, "det_key", &attrs, 2000U, &entry_b) == KIRA_AKS_OK);
    assert(memcmp(entry_a.key_blob_digest, entry_b.key_blob_digest, KIRA_AKS_DIGEST_LEN) == 0);

    const uint8_t challenge[] = "deterministic-hmac-test";
    kira_aks_attestation_t att_a;
    kira_aks_attestation_t att_b;
    assert(kira_aks_generate_attestation(det_a, 10500U, "det_key",
                                         challenge, sizeof(challenge) - 1U,
                                         2050U, &att_a) == KIRA_AKS_OK);
    assert(kira_aks_generate_attestation(det_b, 10500U, "det_key",
                                         challenge, sizeof(challenge) - 1U,
                                         2050U, &att_b) == KIRA_AKS_OK);
    assert(memcmp(att_a.attestation_digest, att_b.attestation_digest, KIRA_AKS_DIGEST_LEN) == 0);

    kira_aks_attest_policy_t pol = {
        .min_security_level = KIRA_AKS_SEC_STRONGBOX,
        .require_verified_boot = true,
        .require_boot_locked = true,
        .require_rollback_resistance = true,
        .min_os_version = 100U,
        .min_os_patchlevel = 202612U,
        .required_purpose_mask = KIRA_AKS_PURPOSE_SIGN
    };
    assert(kira_aks_verify_attestation(det_b, &att_a, challenge, sizeof(challenge) - 1U, &pol) == KIRA_AKS_OK);

    /* 3. kira_aks_memzero wipes buffers and kira_aks_store_destroy wipes root_attest_key + slots */
    uint8_t secret[32];
    memset(secret, 0x5A, sizeof(secret));
    kira_aks_memzero(secret, sizeof(secret));
    assert(memcmp(secret, zeros, sizeof(secret)) == 0);

    kira_aks_store_destroy(det_a);
    assert(memcmp(det_a->root_attest_key, zeros, KIRA_AKS_DIGEST_LEN) == 0);
    assert(det_a->key_count == 0U);
    assert(!det_a->keys[0].in_use);
    assert(memcmp(det_a->keys[0].key_blob_digest, zeros, KIRA_AKS_DIGEST_LEN) == 0);

    kira_aks_store_destroy(det_b);
    kira_aks_store_destroy(rand_a);
    kira_aks_store_destroy(rand_b);
    free(det_b);
    free(det_a);
    free(rand_b);
    free(rand_a);
}

static void test_hardening_lifecycle_hugepage_and_anomaly_guard(void) {
    kira_aks_store_t *store = calloc(1, sizeof(*store));
    assert(store != NULL);
    kira_aks_store_init(store);

    kira_aks_auth_attrs_t attrs = {
        .purpose_mask = KIRA_AKS_PURPOSE_SIGN | KIRA_AKS_PURPOSE_VERIFY,
        .security_level = KIRA_AKS_SEC_STRONGBOX,
        .algorithm = KIRA_AKS_ALG_EC,
        .key_size_bits = 256U,
        .auth_required = false,
        .unlocked_device_required = true,
        .rollback_resistant = true,
        .auth_timeout_sec = 0U,
        .max_uses_per_boot = 2U,
        .active_not_before_sec = 0U,
        .origination_expire_sec = 0U
    };
    assert(kira_aks_register_key(store, 10600U, "guard_key", &attrs, 1000U, NULL) == KIRA_AKS_OK);

    /* Clean request scores 0 on 0-float INT8 anomaly guard */
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_APP, 10600U, 0,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) == 0);

    /* Invalid / NULL args fail-closed at 127 */
    assert(kira_aks_score_anomaly_i8(NULL, KIRA_AKS_DOMAIN_APP, 10600U, 0,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) == (int8_t)127);
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_APP, 10600U, 0,
                                    "guard_key", 0U, 1010U, 0U) == (int8_t)127);

    /* Cross-UID & cross-namespace probes raise anomaly score above threshold */
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_APP, 10699U, 0,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) >= 64);
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_SELINUX, 10600U, 7,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) >= 48);

    /* Suspend/resume lifecycle and anomaly scoring */
    assert(kira_aks_suspend_key(store, 10600U, "guard_key") == KIRA_AKS_OK);
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_APP, 10600U, 0,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) >= 40);
    assert(kira_aks_resume_key(store, 10600U, "guard_key") == KIRA_AKS_OK);
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_APP, 10600U, 0,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) == 0);

    /* Export sealed blob, tamper with epoch + MAC, verify auth-tag check rejects before rollback */
    kira_aks_sealed_blob_t blob;
    assert(kira_aks_export_key_blob(store, 10600U, "guard_key", &blob) == KIRA_AKS_OK);
    assert(kira_aks_verify_key_blob(store, &blob) == KIRA_AKS_OK);
    blob.min_allowed_epoch = 999U;
    assert(kira_aks_verify_key_blob(store, &blob) == KIRA_AKS_ERR_DENIED);

    /* Tampered slot cannot be re-signed by advance_epoch and scores 127 fail-closed */
    store->keys[0].attrs.purpose_mask |= KIRA_AKS_PURPOSE_DECRYPT;
    assert(kira_aks_advance_epoch(store, 4U) == KIRA_AKS_OK);
    assert(kira_aks_score_anomaly_i8(store, KIRA_AKS_DOMAIN_APP, 10600U, 0,
                                    "guard_key", KIRA_AKS_PURPOSE_SIGN, 1010U, 0U) == (int8_t)127);
    assert(kira_aks_suspend_key(store, 10600U, "guard_key") == KIRA_AKS_ERR_DENIED);

    kira_aks_store_destroy(store);
    free(store);

    /* Built-in selftest covers 2 MiB+ hugepage arena (> 4 MiB), cert chains, and anomaly guard */
    assert(kira_aks_selftest());
}

int main(void) {
    test_uid_isolation_and_crud();
    test_time_window_auth_and_usage_counter();
    test_per_op_auth_and_invalid_purpose();
    test_attestation_and_policy_enforcer();
    test_csprng_seed_and_zeroize();
    test_hardening_lifecycle_hugepage_and_anomaly_guard();

    printf("PASS: test_android_keystore (6 suites: UID isolation, time/auth/usage policy, per-op auth, KeyMint HMAC-SHA256 attestation, CSPRNG/seed/memzero, lifecycle/hugepage/INT8 anomaly guard)\n");
    return 0;
}
