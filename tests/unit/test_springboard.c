/*
 * KiraOS v0.1.0-alpha — N168 Kira-SpringBoard Unit & Adversarial Test Suite
 *
 * Pure ISO C11, 0 B static .bss, GCC 15 clean (-Wall -Wextra -Werror).
 */
#include "kira_springboard.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg);\
            return -1;                                                     \
        }                                                                  \
    } while (0)

static void fill_test_secrets(uint8_t tpm_key[KIRA_SB_KEY_LEN],
                              uint8_t kr_key[KIRA_SB_KEY_LEN],
                              uint8_t pcr_ref[KIRA_SB_DIGEST_LEN],
                              uint8_t nonce[KIRA_SB_NONCE_LEN]) {
    for (size_t i = 0U; i < KIRA_SB_KEY_LEN; ++i) {
        tpm_key[i] = (uint8_t)(0xD1u ^ (uint8_t)(i * 7U));
        kr_key[i] = (uint8_t)(0x4Bu ^ (uint8_t)(i * 5U));
        pcr_ref[i] = (uint8_t)(0x90u + (uint8_t)i);
    }
    for (size_t i = 0U; i < KIRA_SB_NONCE_LEN; ++i) {
        nonce[i] = (uint8_t)(0x22u + (uint8_t)(i * 3U));
    }
}

static void init_valid_live_activity(kira_live_activity_msg_t *msg,
                                     kira_sb_app_handle_t handle,
                                     const char *bundle_id,
                                     uint64_t activity_id,
                                     uint64_t ts_ms,
                                     uint64_t stale_ms) {
    memset(msg, 0, sizeof(*msg));
    msg->activity_id = activity_id;
    msg->timestamp_ms = ts_ms;
    msg->stale_after_ms = stale_ms;
    msg->magic = KIRA_SB_LA_MAGIC;
    msg->generation = handle.generation;
    msg->app_slot = handle.slot;
    msg->relevance_score = 750U;
    msg->progress_permille = 400U;
    msg->flags = 0U;
    msg->presentation_mode = (uint8_t)KIRA_SB_LA_MODE_EXPANDED;
    msg->action = (uint8_t)KIRA_SB_LA_ACTION_START;
    msg->priority = 1U;
    msg->reserved0 = 0U;
    msg->reserved1 = 0U;

    size_t blen = strlen(bundle_id);
    if (blen >= sizeof(msg->bundle_id)) {
        blen = sizeof(msg->bundle_id) - 1U;
    }
    memcpy(msg->bundle_id, bundle_id, blen);
    msg->bundle_id[blen] = '\0';

    memcpy(msg->title, "Ride Arriving", 14U);
    memcpy(msg->subtitle, "3 min away", 11U);
    memcpy(msg->compact_leading, "Car", 4U);
    memcpy(msg->compact_trailing, "3m", 3U);
    memcpy(msg->icon_name, "car.fill", 9U);
}

static int test_layout_and_init(void) {
    CHECK(sizeof(kira_live_activity_msg_t) == 376U,
          "kira_live_activity_msg_t must be exactly 376 B");
    CHECK(sizeof(kira_live_activity_msg_t) <= 512U,
          "kira_live_activity_msg_t must be <= 512 B");

    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];
    fill_test_secrets(tpm_key, kr_key, pcr_ref, nonce);

    CHECK(kira_springboard_init(NULL, true, true, tpm_key, kr_key, pcr_ref) ==
          KIRA_SB_ERR_INVALID_ARG, "NULL broker rejected");
    CHECK(kira_springboard_init(&sb, true, false, NULL, NULL, pcr_ref) ==
          KIRA_SB_ERR_INVALID_ARG, "TPM2 enabled without key rejected");
    CHECK(kira_springboard_init(&sb, true, false, tpm_key, NULL, NULL) ==
          KIRA_SB_ERR_INVALID_ARG, "TPM2 enabled without expected PCR rejected");
    CHECK(kira_springboard_init(&sb, false, true, NULL, NULL, NULL) ==
          KIRA_SB_ERR_INVALID_ARG, "Keyring enabled without key rejected");

    memset(&sb, 0, sizeof(sb));
    CHECK(kira_springboard_configure_limits(&sb, 5U, 1000ULL, 5000ULL, 1U) ==
          KIRA_SB_ERR_NOT_INIT, "Uninitialized broker rejected");

    CHECK(kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) ==
          KIRA_SB_OK, "Valid init succeeds");
    CHECK(kira_springboard_configure_limits(&sb, 0U, 1000ULL, 5000ULL, 1U) ==
          KIRA_SB_ERR_INVALID_ARG, "Zero rate limit rejected");
    CHECK(kira_springboard_configure_limits(&sb, 10U, 0ULL, 5000ULL, 1U) ==
          KIRA_SB_ERR_INVALID_ARG, "Zero rate window rejected");
    CHECK(kira_springboard_configure_limits(&sb, 10U, 1000ULL, 5000ULL, 0U) ==
          KIRA_SB_ERR_INVALID_ARG, "Zero PCR mask rejected");
    CHECK(kira_springboard_configure_limits(&sb, 10U, 1000ULL, 5000ULL,
                                            KIRA_SB_DEFAULT_PCR_MASK) ==
          KIRA_SB_OK, "Valid limit configuration succeeds");
    return 0;
}

static int test_lifecycle_and_aba(void) {
    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];
    fill_test_secrets(tpm_key, kr_key, pcr_ref, nonce);

    CHECK(kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) == KIRA_SB_OK,
          "init ok");

    kira_sb_app_handle_t h1;
    CHECK(kira_sb_register_app(&sb, "com.kira.maps", KIRA_SB_CLASS_MOBILE_IOS,
                               2001U, 1000U, 101U, 1000ULL, &h1) == KIRA_SB_OK,
          "register ios app");
    CHECK(kira_sb_register_app(&sb, "com.kira.maps", KIRA_SB_CLASS_MOBILE_IOS,
                               2002U, 1000U, 102U, 1000ULL, &h1) == KIRA_SB_ERR_DUPLICATE,
          "duplicate bundle rejected");
    CHECK(kira_sb_register_app(&sb, "com.kira.badpid", KIRA_SB_CLASS_MOBILE_IOS,
                               0U, 1000U, 103U, 1000ULL, &h1) == KIRA_SB_ERR_INVALID_ARG,
          "pid=0 rejected");

    /* Unregister and re-register into same slot; old handle must fail ABA check */
    CHECK(kira_sb_unregister_app(&sb, h1) == KIRA_SB_OK, "unregister h1");
    kira_sb_app_handle_t h2;
    CHECK(kira_sb_register_app(&sb, "com.kira.maps", KIRA_SB_CLASS_MOBILE_IOS,
                               2005U, 1000U, 105U, 2000ULL, &h2) == KIRA_SB_OK,
          "re-register into recycled slot");
    CHECK(h2.slot == h1.slot && h2.generation != h1.generation,
          "generation bumped on slot reuse");

    kira_sb_app_slot_t info;
    CHECK(kira_sb_get_app_slot(&sb, h1, &info) == KIRA_SB_ERR_STALE_GEN,
          "stale generation rejected on get_app_slot");
    CHECK(kira_sb_set_app_state(&sb, h1, KIRA_SB_STATE_BACKGROUND, 3000ULL) ==
          KIRA_SB_ERR_STALE_GEN, "stale generation rejected on set_app_state");
    CHECK(kira_sb_get_app_slot(&sb, h2, &info) == KIRA_SB_OK && info.pid == 2005U,
          "fresh handle reads new slot");

    /* Fill table to KIRA_SB_MAX_APPS and verify TABLE_FULL */
    for (uint32_t i = 1U; i < KIRA_SB_MAX_APPS; ++i) {
        char bname[32];
        snprintf(bname, sizeof(bname), "com.kira.app%" PRIu32, i);
        kira_sb_app_handle_t tmp;
        CHECK(kira_sb_register_app(&sb, bname, KIRA_SB_CLASS_MOBILE_ANDROID,
                                   3000U + i, 1000U, 200U + i, 2000ULL, &tmp) == KIRA_SB_OK,
              "fill slot");
    }
    kira_sb_app_handle_t overflow_h;
    CHECK(kira_sb_register_app(&sb, "com.kira.overflow", KIRA_SB_CLASS_MOBILE_IOS,
                               9999U, 1000U, 999U, 2000ULL, &overflow_h) ==
          KIRA_SB_ERR_TABLE_FULL, "table full enforced");

    /* Terminated app cannot revive */
    CHECK(kira_sb_set_app_state(&sb, h2, KIRA_SB_STATE_TERMINATED, 4000ULL) == KIRA_SB_OK,
          "terminate h2");
    CHECK(kira_sb_set_app_state(&sb, h2, KIRA_SB_STATE_FOREGROUND, 5000ULL) ==
          KIRA_SB_ERR_BAD_STATE, "terminated app cannot return to foreground");

    return 0;
}

static int test_live_activity_validation_and_utf8(void) {
    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];
    fill_test_secrets(tpm_key, kr_key, pcr_ref, nonce);

    CHECK(kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) == KIRA_SB_OK,
          "init ok");

    kira_sb_app_handle_t h;
    CHECK(kira_sb_register_app(&sb, "com.kira.delivery", KIRA_SB_CLASS_MOBILE_IOS,
                               4001U, 1000U, 301U, 1000ULL, &h) == KIRA_SB_OK,
          "register app");

    kira_live_activity_msg_t msg;
    init_valid_live_activity(&msg, h, "com.kira.delivery", 77ULL, 1000ULL, 60000ULL);
    /* Include valid 2-byte (U+00E9), 3-byte (U+20AC), and 4-byte (U+1F3B5) UTF-8 */
    const char utf8_title[] = "Caf\xC3\xA9 \xE2\x82\xAC" "12 \xF0\x9F\x8E\xB5";
    memcpy(msg.title, utf8_title, sizeof(utf8_title));
    CHECK(kira_sb_validate_live_activity(&sb, &msg, 1500ULL) == KIRA_SB_OK,
          "valid multi-byte UTF-8 Live Activity accepted");

    /* Adversarial bounds checks */
    kira_live_activity_msg_t bad = msg;
    bad.relevance_score = 1001U;
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BOUNDS,
          "relevance_score > 1000 rejected");

    bad = msg;
    bad.progress_permille = 1001U;
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BOUNDS,
          "progress_permille > 1000 rejected");

    bad = msg;
    bad.activity_id = 0ULL;
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BOUNDS,
          "activity_id == 0 rejected");

    bad = msg;
    bad.stale_after_ms = bad.timestamp_ms - 1ULL;
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BOUNDS,
          "stale_after_ms < timestamp_ms rejected");

    bad = msg;
    bad.magic = 0xDEADBEEFu;
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_MAGIC,
          "bad magic rejected");

    bad = msg;
    bad.reserved1 = 1U;
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_INVALID_ARG,
          "nonzero reserved field rejected");

    /* Adversarial non-NUL-terminated string */
    bad = msg;
    memset(bad.title, 'A', sizeof(bad.title));
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_UTF8,
          "unterminated title rejected");

    /* Adversarial control characters, overlong, surrogate, out-of-range, truncated UTF-8 */
    bad = msg;
    memcpy(bad.subtitle, "ok\x07" "bell", 8U);
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_UTF8,
          "C0 control char rejected");

    bad = msg;
    memcpy(bad.subtitle, "\xC0\xAF", 3U);
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_UTF8,
          "overlong 2-byte UTF-8 rejected");

    bad = msg;
    memcpy(bad.subtitle, "\xED\xA0\x80", 4U);
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_UTF8,
          "UTF-16 surrogate rejected");

    bad = msg;
    memcpy(bad.subtitle, "\xF4\x90\x80\x80", 5U);
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_UTF8,
          "codepoint > U+10FFFF rejected");

    bad = msg;
    memcpy(bad.subtitle, "\xE2\x82", 3U);
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BAD_UTF8,
          "truncated UTF-8 rejected");

    /* Cross-app bundle_id spoofing */
    bad = msg;
    memset(bad.bundle_id, 0, sizeof(bad.bundle_id));
    memcpy(bad.bundle_id, "com.evil.spoof", 15U);
    CHECK(kira_sb_validate_live_activity(&sb, &bad, 1600ULL) == KIRA_SB_ERR_BUNDLE_MISMATCH,
          "bundle_id spoofing rejected");

    return 0;
}

static int test_live_activity_rate_limiting(void) {
    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];
    fill_test_secrets(tpm_key, kr_key, pcr_ref, nonce);

    CHECK(kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) == KIRA_SB_OK,
          "init ok");
    CHECK(kira_springboard_configure_limits(&sb, 4U, 10000ULL, 30000ULL,
                                            KIRA_SB_DEFAULT_PCR_MASK) == KIRA_SB_OK,
          "set rate limit to 4/10s");

    kira_sb_app_handle_t h1;
    kira_sb_app_handle_t h2;
    CHECK(kira_sb_register_app(&sb, "com.kira.sport", KIRA_SB_CLASS_MOBILE_IOS,
                               5001U, 1000U, 401U, 1000ULL, &h1) == KIRA_SB_OK, "reg h1");
    CHECK(kira_sb_register_app(&sb, "com.kira.timer", KIRA_SB_CLASS_MOBILE_IOS,
                               5002U, 1000U, 402U, 1000ULL, &h2) == KIRA_SB_OK, "reg h2");

    kira_live_activity_msg_t m1;
    kira_live_activity_msg_t m2;
    init_valid_live_activity(&m1, h1, "com.kira.sport", 10ULL, 1000ULL, 20000ULL);
    init_valid_live_activity(&m2, h2, "com.kira.timer", 20ULL, 1000ULL, 20000ULL);

    for (uint32_t i = 0U; i < 4U; ++i) {
        CHECK(kira_sb_validate_live_activity(&sb, &m1, 1000ULL + (i * 500ULL)) == KIRA_SB_OK,
              "within rate limit");
    }
    CHECK(kira_sb_validate_live_activity(&sb, &m1, 3500ULL) == KIRA_SB_ERR_RATE_LIMITED,
          "5th update within window rate-limited");

    /* Independent per-app slot bucket for h2 must still accept */
    CHECK(kira_sb_validate_live_activity(&sb, &m2, 3500ULL) == KIRA_SB_OK,
          "second app slot not affected by first app's rate limit");

    /* Advance past 10000 ms window -> h1 resets and accepts again */
    CHECK(kira_sb_validate_live_activity(&sb, &m1, 11000ULL) == KIRA_SB_OK,
          "rate limit window resets cleanly");

    kira_sb_app_slot_t s1;
    CHECK(kira_sb_get_app_slot(&sb, h1, &s1) == KIRA_SB_OK, "get slot");
    CHECK(s1.rate_limited_drops == 1U && s1.la_accepted_count == 5U,
          "rate limit counters accurate");
    return 0;
}

static int test_cgroup_v2_freeze_policy(void) {
    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];
    fill_test_secrets(tpm_key, kr_key, pcr_ref, nonce);

    CHECK(kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) == KIRA_SB_OK,
          "init ok");
    CHECK(kira_springboard_configure_limits(&sb, 12U, 10000ULL, 15000ULL,
                                            KIRA_SB_DEFAULT_PCR_MASK) == KIRA_SB_OK,
          "configure 15s freeze grace");

    kira_sb_app_handle_t h_ios;
    kira_sb_app_handle_t h_android;
    kira_sb_app_handle_t h_posix;
    kira_sb_app_handle_t h_sys;

    CHECK(kira_sb_register_app(&sb, "com.kira.ios.notes", KIRA_SB_CLASS_MOBILE_IOS,
                               6001U, 1000U, 501U, 1000ULL, &h_ios) == KIRA_SB_OK, "ios");
    CHECK(kira_sb_register_app(&sb, "com.kira.android.chat", KIRA_SB_CLASS_MOBILE_ANDROID,
                               6002U, 1000U, 502U, 1000ULL, &h_android) == KIRA_SB_OK, "android");
    CHECK(kira_sb_register_app(&sb, "org.kira.gcc.ide", KIRA_SB_CLASS_DESKTOP_POSIX,
                               6003U, 1000U, 503U, 1000ULL, &h_posix) == KIRA_SB_OK, "posix");
    CHECK(kira_sb_register_app(&sb, "org.kira.compositor", KIRA_SB_CLASS_SYSTEM_DAEMON,
                               6004U, 0U, 504U, 1000ULL, &h_sys) == KIRA_SB_OK, "system");

    /* Background all 4 apps at t=2000 ms */
    CHECK(kira_sb_set_app_state(&sb, h_ios, KIRA_SB_STATE_BACKGROUND, 2000ULL) == KIRA_SB_OK, "bg ios");
    CHECK(kira_sb_set_app_state(&sb, h_android, KIRA_SB_STATE_BACKGROUND, 2000ULL) == KIRA_SB_OK, "bg android");
    CHECK(kira_sb_set_app_state(&sb, h_posix, KIRA_SB_STATE_BACKGROUND, 2000ULL) == KIRA_SB_OK, "bg posix");
    CHECK(kira_sb_set_app_state(&sb, h_sys, KIRA_SB_STATE_BACKGROUND, 2000ULL) == KIRA_SB_OK, "bg sys");

    /* Direct freeze on Desktop/POSIX or System MUST be forbidden */
    CHECK(kira_sb_set_app_state(&sb, h_posix, KIRA_SB_STATE_SUSPENDED_FROZEN, 50000ULL) ==
          KIRA_SB_ERR_FREEZE_FORBIDDEN, "Desktop/POSIX cannot be forced frozen");
    CHECK(kira_sb_set_app_state(&sb, h_sys, KIRA_SB_STATE_SUSPENDED_FROZEN, 50000ULL) ==
          KIRA_SB_ERR_FREEZE_FORBIDDEN, "System daemon cannot be forced frozen");

    kira_sb_freeze_decision_t dec;
    CHECK(kira_sb_apply_freeze(&sb, h_posix, 999999ULL, &dec) == KIRA_SB_ERR_FREEZE_FORBIDDEN &&
          dec.should_freeze == 0U && dec.cgroup_freeze_value == 0U &&
          dec.reason == (uint32_t)KIRA_SB_FREEZE_EXEMPT_DESKTOP,
          "Desktop/POSIX permanently exempt from freeze");
    CHECK(kira_sb_apply_freeze(&sb, h_sys, 999999ULL, &dec) == KIRA_SB_ERR_FREEZE_FORBIDDEN &&
          dec.should_freeze == 0U && dec.reason == (uint32_t)KIRA_SB_FREEZE_EXEMPT_SYSTEM,
          "System daemon permanently exempt from freeze");

    /* Within 15s grace (t=10000 ms): mobile apps stay running */
    uint32_t newly_frozen = 99U;
    CHECK(kira_sb_sweep_auto_freeze(&sb, 10000ULL, &newly_frozen) == KIRA_SB_OK &&
          newly_frozen == 0U, "no freeze during grace window");

    /* Attach an active Live Activity to iOS app until t=25000 ms */
    kira_live_activity_msg_t la;
    init_valid_live_activity(&la, h_ios, "com.kira.ios.notes", 501ULL, 10000ULL, 25000ULL);
    CHECK(kira_sb_validate_live_activity(&sb, &la, 10000ULL) == KIRA_SB_OK, "attach LA");

    /* At t=20000 ms: Android freezes (grace expired), iOS spared by active LA, POSIX/Sys exempt */
    CHECK(kira_sb_sweep_auto_freeze(&sb, 20000ULL, &newly_frozen) == KIRA_SB_OK &&
          newly_frozen == 1U, "only Android freezes while iOS LA is live");

    /* At t=30000 ms: iOS LA stale -> iOS freezes; POSIX & System still NOT frozen */
    CHECK(kira_sb_sweep_auto_freeze(&sb, 30000ULL, &newly_frozen) == KIRA_SB_OK &&
          newly_frozen == 1U, "iOS freezes after LA expires");
    CHECK(sb.frozen_app_count == 2U, "exactly 2 mobile apps frozen");

    kira_sb_app_slot_t posix_slot;
    kira_sb_app_slot_t ios_slot;
    CHECK(kira_sb_get_app_slot(&sb, h_posix, &posix_slot) == KIRA_SB_OK &&
          posix_slot.cgroup_frozen == 0U &&
          posix_slot.state == (uint8_t)KIRA_SB_STATE_BACKGROUND,
          "Desktop/POSIX remains unfrozen after sweeps");

    /* Returning iOS app to foreground must thaw it */
    CHECK(kira_sb_set_app_state(&sb, h_ios, KIRA_SB_STATE_FOREGROUND, 35000ULL) == KIRA_SB_OK,
          "bring iOS app to foreground");
    CHECK(kira_sb_get_app_slot(&sb, h_ios, &ios_slot) == KIRA_SB_OK &&
          ios_slot.cgroup_frozen == 0U && ios_slot.thaw_count == 1U &&
          sb.frozen_app_count == 1U, "iOS app thawed on foreground transition");

    return 0;
}

static int test_attestation_tpm2_and_keyring(void) {
    kira_springboard_t sb;
    uint8_t tpm_key[KIRA_SB_KEY_LEN];
    uint8_t kr_key[KIRA_SB_KEY_LEN];
    uint8_t pcr_ref[KIRA_SB_DIGEST_LEN];
    uint8_t nonce[KIRA_SB_NONCE_LEN];
    uint8_t wrong_nonce[KIRA_SB_NONCE_LEN];
    fill_test_secrets(tpm_key, kr_key, pcr_ref, nonce);
    memcpy(wrong_nonce, nonce, KIRA_SB_NONCE_LEN);
    wrong_nonce[0] ^= 0xFFu;

    CHECK(kira_springboard_init(&sb, true, true, tpm_key, kr_key, pcr_ref) == KIRA_SB_OK,
          "init dual-backend broker");

    kira_sb_app_handle_t h;
    CHECK(kira_sb_register_app(&sb, "com.kira.wallet", KIRA_SB_CLASS_MOBILE_IOS,
                               7001U, 1000U, 601U, 1000ULL, &h) == KIRA_SB_OK,
          "register wallet app");

    /* 1. Valid hardware TPM2 attestation */
    kira_sb_attest_claim_t claim;
    kira_sb_attest_result_t res;
    CHECK(kira_sb_sign_attestation(&sb, h, KIRA_SB_ATTEST_BACKEND_TPM2,
                                   KIRA_SB_DEFAULT_PCR_MASK, pcr_ref, nonce,
                                   10000ULL, 60000ULL, &claim) == KIRA_SB_OK,
          "sign TPM2 attestation");
    CHECK(kira_sb_verify_attestation(&sb, &claim, nonce, 20000ULL, true, &res) == KIRA_SB_OK &&
          res.verified == 1U && res.used_fallback == 0U &&
          res.backend == (uint8_t)KIRA_SB_ATTEST_BACKEND_TPM2 &&
          res.status == (uint8_t)KIRA_SB_ATTEST_VERIFIED_TPM2,
          "verify TPM2 attestation");

    /* 2. Adversarial nonce replay/mismatch */
    CHECK(kira_sb_verify_attestation(&sb, &claim, wrong_nonce, 20000ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_CHALLENGE &&
          res.verified == 0U && res.status == (uint8_t)KIRA_SB_ATTEST_REJECTED_CHALLENGE,
          "wrong nonce rejected");

    /* 3. Adversarial expiry and pre-issuance clock skew */
    CHECK(kira_sb_verify_attestation(&sb, &claim, nonce, 60001ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_EXPIRED &&
          res.status == (uint8_t)KIRA_SB_ATTEST_REJECTED_EXPIRED,
          "expired claim rejected");
    CHECK(kira_sb_verify_attestation(&sb, &claim, nonce, 9999ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_EXPIRED, "not-yet-valid claim rejected");

    /* 4. Adversarial PCR tamper & missing PCR bit */
    kira_sb_attest_claim_t bad_pcr = claim;
    bad_pcr.pcr_digest[5] ^= 0x01u;
    CHECK(kira_sb_verify_attestation(&sb, &bad_pcr, nonce, 20000ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_PCR &&
          res.status == (uint8_t)KIRA_SB_ATTEST_REJECTED_PCR,
          "tampered PCR digest rejected");

    bad_pcr = claim;
    bad_pcr.pcr_mask &= ~1u;
    CHECK(kira_sb_verify_attestation(&sb, &bad_pcr, nonce, 20000ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_PCR, "incomplete PCR mask rejected");

    /* 5. Adversarial signature tamper */
    kira_sb_attest_claim_t bad_sig = claim;
    bad_sig.signature[31] ^= 0x80u;
    CHECK(kira_sb_verify_attestation(&sb, &bad_sig, nonce, 20000ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_SIGNATURE &&
          res.status == (uint8_t)KIRA_SB_ATTEST_REJECTED_SIGNATURE,
          "tampered HMAC signature rejected");

    /* 6. Keyring fallback broker (no hardware TPM2 present) */
    kira_springboard_t sb_fallback;
    CHECK(kira_springboard_init(&sb_fallback, false, true, NULL, kr_key, NULL) == KIRA_SB_OK,
          "init keyring-only broker");
    kira_sb_app_handle_t hf;
    CHECK(kira_sb_register_app(&sb_fallback, "com.kira.notes", KIRA_SB_CLASS_MOBILE_IOS,
                               7002U, 1000U, 602U, 1000ULL, &hf) == KIRA_SB_OK,
          "register fallback app");
    CHECK(kira_sb_sign_attestation(&sb_fallback, hf, KIRA_SB_ATTEST_BACKEND_TPM2,
                                   KIRA_SB_DEFAULT_PCR_MASK, pcr_ref, nonce,
                                   10000ULL, 60000ULL, &claim) == KIRA_SB_ERR_ATTEST_NO_BACKEND,
          "TPM2 sign fails when TPM2 absent");
    CHECK(kira_sb_sign_attestation(&sb_fallback, hf, KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING,
                                   0U, NULL, nonce, 10000ULL, 60000ULL, &claim) == KIRA_SB_OK,
          "keyring fallback sign succeeds");

    /* Strict hardware policy rejects downgrade to keyring */
    CHECK(kira_sb_verify_attestation(&sb_fallback, &claim, nonce, 20000ULL, true, &res) ==
          KIRA_SB_ERR_ATTEST_DOWNGRADE &&
          res.verified == 0U && res.status == (uint8_t)KIRA_SB_ATTEST_REJECTED_DOWNGRADE,
          "strict TPM2 policy rejects keyring downgrade");

    /* Non-strict policy accepts keyring fallback and flags used_fallback=1 */
    CHECK(kira_sb_verify_attestation(&sb_fallback, &claim, nonce, 20000ULL, false, &res) ==
          KIRA_SB_OK &&
          res.verified == 1U && res.used_fallback == 1U &&
          res.backend == (uint8_t)KIRA_SB_ATTEST_BACKEND_KERNEL_KEYRING &&
          res.status == (uint8_t)KIRA_SB_ATTEST_VERIFIED_KEYRING_FALLBACK,
          "keyring fallback verified with degraded status");

    return 0;
}

int main(void) {
    if (test_layout_and_init() != 0) {
        return 1;
    }
    if (test_lifecycle_and_aba() != 0) {
        return 1;
    }
    if (test_live_activity_validation_and_utf8() != 0) {
        return 1;
    }
    if (test_live_activity_rate_limiting() != 0) {
        return 1;
    }
    if (test_cgroup_v2_freeze_policy() != 0) {
        return 1;
    }
    if (test_attestation_tpm2_and_keyring() != 0) {
        return 1;
    }
    if (kira_springboard_selftest() != 0) {
        fprintf(stderr, "[FAIL] kira_springboard_selftest() failed\n");
        return 1;
    }

    printf("[PASS] N168 Kira-SpringBoard unit & adversarial suite (7/7 groups)\n");
    return 0;
}
