#define _GNU_SOURCE

#include "kira_ai_shell_gate.h"
#include "kira_scanout_ark.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

_Static_assert(sizeof(kira_ark_lkg_blueprint_t) == 256U,
               "kira_ark_lkg_blueprint_t must be exactly 256 bytes");

/* =========================================================================
 * N63 Kira-ScanoutArk Adversarial Tests
 * ========================================================================= */

static void test_n63_crc32c_and_lkg_blueprint(void) {
    /* Canonical Castagnoli CRC-32C vector */
    const uint8_t vec[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    CHECK(kira_ark_crc32c(vec, sizeof(vec)) == 0xE3069283ULL,
          "CRC32C canonical vector 123456789");
    CHECK(kira_ark_crc32c(NULL, 0U) == 0ULL, "CRC32C NULL len=0 returns 0");
    CHECK(kira_ark_crc32c(NULL, 16U) == 0ULL, "CRC32C NULL len>0 returns 0");
    CHECK(kira_ark_crc32c("", 0U) == 0ULL, "CRC32C empty buffer returns 0");

    kira_ark_lkg_blueprint_t bp;
    uint8_t full_blob[192];
    for (size_t i = 0U; i < sizeof(full_blob); ++i) {
        full_blob[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }

    /* Invalid save inputs */
    CHECK(kira_ark_lkg_save(NULL, 1U, 2U, 3U, 1920U, 1080U, 60000U,
                            0x34325258U, 0ULL, full_blob, 16U) == -EINVAL,
          "LKG save rejects NULL bp");
    CHECK(kira_ark_lkg_save(&bp, 1U, 2U, 3U, 0U, 1080U, 60000U,
                            0x34325258U, 0ULL, full_blob, 16U) == -EINVAL,
          "LKG save rejects width=0");
    CHECK(kira_ark_lkg_save(&bp, 1U, 2U, 3U, 1920U, 0U, 60000U,
                            0x34325258U, 0ULL, full_blob, 16U) == -EINVAL,
          "LKG save rejects height=0");
    CHECK(kira_ark_lkg_save(&bp, 1U, 2U, 3U, 1920U, 1080U, 0U,
                            0x34325258U, 0ULL, full_blob, 16U) == -EINVAL,
          "LKG save rejects refresh_mhz=0");
    CHECK(kira_ark_lkg_save(&bp, 1U, 2U, 3U, 1920U, 1080U, 60000U,
                            0x34325258U, 0ULL, full_blob, 193U) == -EINVAL,
          "LKG save rejects blob_len > 192");
    CHECK(kira_ark_lkg_save(&bp, 1U, 2U, 3U, 1920U, 1080U, 60000U,
                            0x34325258U, 0ULL, NULL, 8U) == -EINVAL,
          "LKG save rejects NULL blob with non-zero len");

    /* Valid 0-length NULL blob */
    CHECK(kira_ark_lkg_save(&bp, 10U, 20U, 30U, 2560U, 1440U, 144000U,
                            0x34325258U, 0x0100000000000001ULL, NULL, 0U) == 0,
          "LKG save accepts NULL blob with len=0");
    CHECK(kira_ark_lkg_verify(&bp), "LKG verify passes for 0-len blob");

    /* Valid max 192B blob */
    CHECK(kira_ark_lkg_save(&bp, 42U, 55U, 7U, 3840U, 2160U, 120000U,
                            0x34325258U, 0x0200000000000004ULL,
                            full_blob, sizeof(full_blob)) == 0,
          "LKG save succeeds with 192B blob");
    CHECK(bp.magic == KIRA_ARK_LKG_MAGIC && bp.valid == 1U,
          "LKG save sets magic and valid=1");
    CHECK(kira_ark_lkg_verify(&bp), "LKG verify passes on untampered 256B blueprint");
    CHECK(!kira_ark_lkg_verify(NULL), "LKG verify rejects NULL");

    /* Adversarial 1-bit tamper tests across fields */
    kira_ark_lkg_blueprint_t tampered = bp;
    tampered.mode_blob[0] ^= 0x01U;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects mode_blob[0] tamper");

    tampered = bp;
    tampered.mode_blob[191] ^= 0x80U;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects mode_blob[191] tamper");

    tampered = bp;
    tampered.magic ^= 1U;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects magic tamper");

    tampered = bp;
    tampered.valid = 0U;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects valid=0");

    tampered = bp;
    tampered.width = 1920U;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects width tamper");

    tampered = bp;
    tampered.fb_modifier ^= 1ULL;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects fb_modifier tamper");

    tampered = bp;
    tampered.mode_crc32c ^= 1ULL;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects CRC tamper");

    tampered = bp;
    tampered.reserved[2] ^= 0x01U;
    CHECK(!kira_ark_lkg_verify(&tampered), "LKG rejects reserved tail tamper");
}

static void test_n63_three_strike_fence_quarantine(void) {
    /* Non-blocking poll (timeout_nsec = 0 semantics) */
    CHECK(kira_ark_poll_fence_lease(NULL, false, 1000ULL) == -EINVAL,
          "Fence poll rejects NULL lease");

    /* UI client lease (250 ms budget) */
    kira_ark_fence_lease_t ui_lease = {
        .surface_id = 101U,
        .client_pidfd = -1,
        .syncobj_handle = 7U,
        .deadline_mono_ms = 1000ULL + KIRA_ARK_UI_LEASE_MS,
        .strikes = 0U,
        .is_gaming = false,
        .quarantined = false
    };

    /* Before deadline: no strike */
    CHECK(kira_ark_poll_fence_lease(&ui_lease, false, 1249ULL) == 0 &&
              ui_lease.strikes == 0U && !ui_lease.quarantined,
          "Unsignaled before deadline incurs 0 strikes");

    /* Strike 1 at exact deadline */
    CHECK(kira_ark_poll_fence_lease(&ui_lease, false, 1250ULL) == 0 &&
              ui_lease.strikes == 1U && !ui_lease.quarantined,
          "Strike 1 at exact deadline");

    /* Strike 2 */
    CHECK(kira_ark_poll_fence_lease(&ui_lease, false, 1500ULL) == 0 &&
              ui_lease.strikes == 2U && !ui_lease.quarantined,
          "Strike 2 does not yet quarantine");

    /* Signal resets strike counter before 3rd strike */
    CHECK(kira_ark_poll_fence_lease(&ui_lease, true, 1510ULL) == 0 &&
              ui_lease.strikes == 0U && !ui_lease.quarantined,
          "Signaled fence resets strikes to 0");

    /* 3 consecutive strikes -> quarantine */
    ui_lease.deadline_mono_ms = 2000ULL + KIRA_ARK_UI_LEASE_MS;
    CHECK(kira_ark_poll_fence_lease(&ui_lease, false, 2250ULL) == 0 &&
              ui_lease.strikes == 1U,
          "Fresh strike 1");
    CHECK(kira_ark_poll_fence_lease(&ui_lease, false, 2500ULL) == 0 &&
              ui_lease.strikes == 2U,
          "Fresh strike 2");
    CHECK(kira_ark_poll_fence_lease(&ui_lease, false, 2750ULL) == -ETIMEDOUT &&
              ui_lease.strikes == KIRA_ARK_MAX_STRIKES && ui_lease.quarantined,
          "3rd strike quarantines lease with -ETIMEDOUT");

    /* Sticky quarantine even if later signaled */
    CHECK(kira_ark_poll_fence_lease(&ui_lease, true, 2800ULL) == -ETIMEDOUT &&
              ui_lease.quarantined,
          "Quarantined lease stays quarantined even on late signal");

    /* Gaming lease (1000 ms budget) */
    kira_ark_fence_lease_t game_lease = {
        .surface_id = 202U,
        .client_pidfd = -1,
        .syncobj_handle = 19U,
        .deadline_mono_ms = 5000ULL + KIRA_ARK_GAME_LEASE_MS,
        .strikes = 0U,
        .is_gaming = true,
        .quarantined = false
    };
    CHECK(kira_ark_poll_fence_lease(&game_lease, false, 5999ULL) == 0 &&
              game_lease.strikes == 0U,
          "Gaming lease before 1000ms deadline has 0 strikes");
    CHECK(kira_ark_poll_fence_lease(&game_lease, false, 6000ULL) == 0 &&
              game_lease.strikes == 1U,
          "Gaming lease strike 1");
    CHECK(kira_ark_poll_fence_lease(&game_lease, false, 7000ULL) == 0 &&
              game_lease.strikes == 2U,
          "Gaming lease strike 2");
    CHECK(kira_ark_poll_fence_lease(&game_lease, false, 8000ULL) == -ETIMEDOUT &&
              game_lease.quarantined,
          "Gaming lease strike 3 quarantines with -ETIMEDOUT");
}

static void test_n63_survival_scanout_blanking(void) {
    kira_ark_mode_t mode = KIRA_ARK_HW_ACTIVE;
    bool blank_only = false;

    CHECK(kira_ark_enter_survival(NULL, NULL, &blank_only) == -EINVAL,
          "enter_survival rejects NULL mode");
    CHECK(kira_ark_enter_survival(&mode, NULL, NULL) == -EINVAL,
          "enter_survival rejects NULL blank_only");

    /* NULL slock fails closed -> blank_only = true */
    mode = KIRA_ARK_HW_ACTIVE;
    blank_only = false;
    CHECK(kira_ark_enter_survival(&mode, NULL, &blank_only) == 0 &&
              mode == KIRA_ARK_CPU_SURVIVAL && blank_only,
          "enter_survival with NULL slock blanks scanout (fail-closed)");

    /* Full session-lock lifecycle integration */
    kira_slock_ctx_t slock;
    kira_slock_init(&slock);
    CHECK(kira_slock_authorize_client(&slock, 4242) == 0,
          "slock authorize client succeeds");

    /* Unlocked -> blank_only = false */
    mode = KIRA_ARK_HW_ACTIVE;
    blank_only = true;
    CHECK(kira_ark_enter_survival(&mode, &slock, &blank_only) == 0 &&
              mode == KIRA_ARK_CPU_SURVIVAL && !blank_only,
          "enter_survival when KIRA_SLOCK_UNLOCKED allows survival UI");

    /* Locked -> blank_only = true */
    CHECK(kira_slock_request_lock(&slock, 4242) == 0 &&
              slock.state == KIRA_SLOCK_LOCKED,
          "slock transitions to KIRA_SLOCK_LOCKED");
    mode = KIRA_ARK_HW_ACTIVE;
    blank_only = false;
    CHECK(kira_ark_enter_survival(&mode, &slock, &blank_only) == 0 &&
              mode == KIRA_ARK_CPU_SURVIVAL && blank_only,
          "enter_survival when KIRA_SLOCK_LOCKED blanks scanout");

    /* Locking state -> blank_only = true */
    kira_slock_ctx_t locking = {.state = KIRA_SLOCK_LOCKING};
    blank_only = false;
    CHECK(kira_ark_enter_survival(&mode, &locking, &blank_only) == 0 && blank_only,
          "enter_survival when KIRA_SLOCK_LOCKING blanks scanout");

    /* Dead lock client (fail-closed) -> blank_only = true */
    kira_slock_client_died(&slock);
    CHECK(slock.state == KIRA_SLOCK_DEAD_FAILCLOSED,
          "slock enters DEAD_FAILCLOSED on lock client death");
    blank_only = false;
    CHECK(kira_ark_enter_survival(&mode, &slock, &blank_only) == 0 && blank_only,
          "enter_survival when KIRA_SLOCK_DEAD_FAILCLOSED blanks scanout");
}

static void test_n63_wedge_window_and_pinned_sw(void) {
    uint64_t ring[3] = {0ULL, 0ULL, 0ULL};
    uint8_t ring_len = 0U;
    kira_ark_mode_t mode = KIRA_ARK_HW_ACTIVE;

    CHECK(kira_ark_record_wedge_event(NULL, &ring_len, 1000ULL, &mode) == -EINVAL,
          "wedge record rejects NULL ring");
    CHECK(kira_ark_record_wedge_event(ring, NULL, 1000ULL, &mode) == -EINVAL,
          "wedge record rejects NULL ring_len");
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 1000ULL, NULL) == -EINVAL,
          "wedge record rejects NULL mode");

    /* 4 wedges strictly inside 60s window -> 4th transitions to KIRA_ARK_PINNED_SW */
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 1000ULL, &mode) == 0 &&
              ring_len == 1U && mode == KIRA_ARK_HW_ACTIVE,
          "Wedge 1/3 in 60s stays HW_ACTIVE");
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 15000ULL, &mode) == 0 &&
              ring_len == 2U && mode == KIRA_ARK_HW_ACTIVE,
          "Wedge 2/3 in 60s stays HW_ACTIVE");
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 30000ULL, &mode) == 0 &&
              ring_len == 3U && mode == KIRA_ARK_HW_ACTIVE,
          "Wedge 3/3 in 60s stays HW_ACTIVE");
    /* Exact 60000ms boundary: 61000 - 1000 == 60000 (inclusive) -> 4th wedge */
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 61000ULL, &mode) == 1 &&
              ring_len == 3U && mode == KIRA_ARK_PINNED_SW,
          "4th wedge at exact 60s boundary transitions to KIRA_ARK_PINNED_SW");

    /* Window expiration test: oldest pruned after >60000ms */
    memset(ring, 0, sizeof(ring));
    ring_len = 0U;
    mode = KIRA_ARK_HW_ACTIVE;
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 1000ULL, &mode) == 0,
          "Expiry test wedge 1");
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 25000ULL, &mode) == 0,
          "Expiry test wedge 2");
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 50000ULL, &mode) == 0,
          "Expiry test wedge 3");
    /* 61001 - 1000 = 60001 > 60000 -> 1000ms entry pruned, only 2 active -> stays HW */
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 61001ULL, &mode) == 0 &&
              ring_len == 3U && mode == KIRA_ARK_HW_ACTIVE,
          "Wedge after 1st expired prunes old entry and stays HW_ACTIVE");
    /* Next wedge at 70000ms -> 25000, 50000, 61001 all within 60s -> PINNED_SW */
    CHECK(kira_ark_record_wedge_event(ring, &ring_len, 70000ULL, &mode) == 1 &&
              mode == KIRA_ARK_PINNED_SW,
          "4th active wedge within sliding 60s window pins SW");

    /* Selftest */
    CHECK(kira_scanout_ark_selftest() == 0, "kira_scanout_ark_selftest() == 0");
}

/* =========================================================================
 * M8 kira_ai_shell_gate Adversarial Tests
 * ========================================================================= */

static void make_text_offer(kira_cmime_offer_t *offer, const char *text) {
    kira_cmime_offer_init(offer, 777U, KIRA_CMIME_SEL_CLIPBOARD);
    (void)kira_cmime_offer_add_mime(offer, "text/plain", text, strlen(text));
}

static bool has_chip(const kira_clipboard_chips_t *chips,
                     kira_action_chip_kind_t kind) {
    for (uint32_t i = 0U; i < chips->chip_count; ++i) {
        if (chips->chips[i] == kind) {
            return true;
        }
    }
    return false;
}

static void test_m8_secret_redaction_patterns(void) {
    kira_cmime_offer_t offer;
    kira_clipboard_chips_t chips;

    /* Invalid args */
    CHECK(kira_aishell_redact_and_classify(NULL, false, &chips) == -EINVAL,
          "redact_and_classify rejects NULL offer");
    make_text_offer(&offer, "hello");
    CHECK(kira_aishell_redact_and_classify(&offer, false, NULL) == -EINVAL,
          "redact_and_classify rejects NULL out");

    /* 1. AKIA... AWS key */
    make_text_offer(&offer, "aws_key= AKIAIOSFODNN7EXAMPLE end");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "AKIA") == NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts AKIA... AWS access key");

    /* 2. ghp_... GitHub PAT */
    make_text_offer(&offer, "token ghp_9f8e7d6c5b4a3210ABCDEF1234567890 ok");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "ghp_") == NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts ghp_... GitHub token");

    /* 3. sk-... API key */
    make_text_offer(&offer, "key sk-proj-AbCdEf0123456789xyz ok");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "sk-") == NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts sk-... API key");

    /* 4. eyJ... JWT */
    make_text_offer(&offer,
                    "jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc ok");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "eyJ") == NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts eyJ... JWT");

    /* 5. Bearer ... header */
    make_text_offer(&offer, "Authorization: Bearer myOauthSecretToken98765\n");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "myOauthSecretToken") == NULL &&
              strstr(chips.sanitized, "Bearer ") == NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts Bearer ... token");

    /* 6. -----BEGIN PEM block (complete and truncated) */
    make_text_offer(&offer,
                    "prefix\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n"
                    "-----END PRIVATE KEY-----\nsuffix");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "BEGIN") == NULL &&
              strstr(chips.sanitized, "MIIEvQ") == NULL &&
              strstr(chips.sanitized, "suffix") != NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts -----BEGIN ... -----END PEM block while preserving suffix");

    make_text_offer(&offer, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "OPENSSH") == NULL &&
              strcmp(chips.sanitized, "[REDACTED]") == 0,
          "Redacts truncated -----BEGIN PEM block to EOF");

    /* 7. Luhn-valid cards (plain, dashed, spaced, 15-digit) vs Luhn-invalid */
    make_text_offer(&offer, "card1 4532015112830366 card2 4532-0151-1283-0366 "
                            "card3 3782 822463 10005 invalid 4532015112830367");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 3U &&
              strstr(chips.sanitized, "4532015112830366") == NULL &&
              strstr(chips.sanitized, "4532-0151-1283-0366") == NULL &&
              strstr(chips.sanitized, "3782 822463 10005") == NULL &&
              strstr(chips.sanitized, "4532015112830367") != NULL,
          "Redacts Luhn-valid PANs (plain/dashed/spaced) and spares invalid Luhn");

    /* 8. High-entropy token (>=20 chars, H>=4.2) vs low-entropy long word */
    make_text_offer(&offer,
                    "secret aZ9#kL2$mN5%pQ8^rS1&tU4*wX7! benign aaaaaaaaaaaaaaaaaaaaaaaa");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 1U &&
              strstr(chips.sanitized, "aZ9#kL2") == NULL &&
              strstr(chips.sanitized, "aaaaaaaaaaaaaaaaaaaaaaaa") != NULL &&
              strstr(chips.sanitized, "[REDACTED]") != NULL,
          "Redacts high-entropy token and preserves low-entropy string");

    /* Combined payload containing all 8 classes */
    make_text_offer(
        &offer,
        "AKIA1234567890ABCDEF ghp_secretToken123 sk-live-987654 "
        "eyJhbGciOiJSUzI1NiJ9 Bearer tok_xyz 4532015112830366 "
        "bX9!cY2@dZ5#eW8$fV1%gU4^ -----BEGIN KEY-----\nAAAA\n-----END KEY-----\n");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.redacted_count == 8U &&
              strstr(chips.sanitized, "AKIA") == NULL &&
              strstr(chips.sanitized, "ghp_") == NULL &&
              strstr(chips.sanitized, "sk-live") == NULL &&
              strstr(chips.sanitized, "eyJ") == NULL &&
              strstr(chips.sanitized, "tok_xyz") == NULL &&
              strstr(chips.sanitized, "4532015112830366") == NULL &&
              strstr(chips.sanitized, "bX9!cY2") == NULL &&
              strstr(chips.sanitized, "BEGIN KEY") == NULL,
          "Combined 8-class secret payload fully redacted");
}

static void test_m8_secure_input_and_password_hints(void) {
    kira_cmime_offer_t offer;
    kira_clipboard_chips_t chips;

    /* 1. secure_input == true hard-blocks */
    make_text_offer(&offer, "Hi error: AKIA1234567890ABCDEF");
    CHECK(kira_aishell_redact_and_classify(&offer, true, &chips) == 0 &&
              chips.blocked_password_hint && chips.sanitized_len == 0U &&
              chips.redacted_count == 0U && chips.chip_count == 0U &&
              chips.sanitized[0] == '\0',
          "secure_input=true hard-blocks clipboard ingestion");

    /* 2. offer.sensitive flag hard-blocks */
    make_text_offer(&offer, "Hunter2!");
    kira_cmime_offer_set_sensitive(&offer, 1);
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.blocked_password_hint && chips.sanitized_len == 0U &&
              chips.chip_count == 0U,
          "offer.sensitive flag hard-blocks clipboard ingestion");

    /* 3. x-kde-passwordManagerHint MIME hard-blocks */
    make_text_offer(&offer, "my-vault-passphrase");
    (void)kira_cmime_offer_add_mime(&offer, KIRA_CMIME_HINT_KDE_PASSWORD, "secret", 6U);
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.blocked_password_hint && chips.sanitized_len == 0U &&
              chips.chip_count == 0U,
          "x-kde-passwordManagerHint MIME hard-blocks clipboard ingestion");

    /* 4. application/x-kira-sensitive MIME hard-blocks */
    make_text_offer(&offer, "2fa-backup-code");
    (void)kira_cmime_offer_add_mime(&offer, KIRA_CMIME_HINT_KIRA_SENSITIVE, "1", 1U);
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              chips.blocked_password_hint && chips.sanitized_len == 0U &&
              chips.chip_count == 0U,
          "application/x-kira-sensitive MIME hard-blocks clipboard ingestion");

    /* Action chip classification sanity */
    make_text_offer(&offer, "Hi team, error: command not found\n#include <stdio.h>\nint x = 1;");
    CHECK(kira_aishell_redact_and_classify(&offer, false, &chips) == 0 &&
              !chips.blocked_password_hint &&
              chips.chip_count <= KIRA_AISHELL_MAX_CHIPS &&
              has_chip(&chips, KIRA_CHIP_FIX_CMD) &&
              has_chip(&chips, KIRA_CHIP_EXPLAIN_CODE) &&
              has_chip(&chips, KIRA_CHIP_DRAFT_REPLY) &&
              has_chip(&chips, KIRA_CHIP_SUMMARIZE),
          "Deterministic Action Chips classify cmd, code, reply, summarize (<=4)");
}

static void test_m8_diff_path_reject_and_sanitization(void) {
    char dirpath[] = "/tmp/kira_w29_t2_XXXXXX";
    char *created = mkdtemp(dirpath);
    CHECK(created != NULL, "mkdtemp created test sandbox directory");
    if (!created) {
        return;
    }

    int dirfd = open(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "opened test sandbox dirfd");
    if (dirfd < 0) {
        (void)rmdir(dirpath);
        return;
    }

    kira_diff_preview_t prev;

    /* Invalid arguments */
    CHECK(kira_aishell_prepare_diff(-1, "ok.txt", "+a\n", &prev) == -EINVAL,
          "prepare_diff rejects negative dirfd");
    CHECK(kira_aishell_prepare_diff(dirfd, NULL, "+a\n", &prev) == -EINVAL,
          "prepare_diff rejects NULL rel_name");
    CHECK(kira_aishell_prepare_diff(dirfd, "ok.txt", NULL, &prev) == -EINVAL,
          "prepare_diff rejects NULL raw_diff");
    CHECK(kira_aishell_prepare_diff(dirfd, "ok.txt", "+a\n", NULL) == -EINVAL,
          "prepare_diff rejects NULL out");

    /* Path traversal & separator rejection */
    CHECK(kira_aishell_prepare_diff(dirfd, "../escape.txt", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects ../ traversal");
    CHECK(kira_aishell_prepare_diff(dirfd, "..", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects ..");
    CHECK(kira_aishell_prepare_diff(dirfd, ".", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects .");
    CHECK(kira_aishell_prepare_diff(dirfd, "sub/file.txt", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects slash path");
    CHECK(kira_aishell_prepare_diff(dirfd, "sub\\file.txt", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects backslash path");
    CHECK(kira_aishell_prepare_diff(dirfd, "foo..bar", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects embedded ..");
    CHECK(kira_aishell_prepare_diff(dirfd, "", "+x\n", &prev) == -EINVAL,
          "prepare_diff rejects empty filename");

    /* Sensitive denylist rejection */
    CHECK(kira_aishell_prepare_diff(dirfd, "authorized_keys", "+ssh-ed25519\n", &prev) == -EACCES,
          "prepare_diff rejects authorized_keys");
    CHECK(kira_aishell_prepare_diff(dirfd, "AUTHORIZED_KEYS", "+ssh-ed25519\n", &prev) == -EACCES,
          "prepare_diff rejects uppercase AUTHORIZED_KEYS");
    CHECK(kira_aishell_prepare_diff(dirfd, ".env", "+SECRET=1\n", &prev) == -EACCES,
          "prepare_diff rejects .env");
    CHECK(kira_aishell_prepare_diff(dirfd, "production.ENV", "+SECRET=1\n", &prev) == -EACCES,
          "prepare_diff rejects production.ENV");
    CHECK(kira_aishell_prepare_diff(dirfd, ".ssh_config", "+Host *\n", &prev) == -EACCES,
          "prepare_diff rejects .ssh*");
    CHECK(kira_aishell_prepare_diff(dirfd, "id_rsa", "+key\n", &prev) == -EACCES,
          "prepare_diff rejects id_rsa");
    CHECK(kira_aishell_prepare_diff(dirfd, "id_ed25519", "+key\n", &prev) == -EACCES,
          "prepare_diff rejects id_ed25519");
    CHECK(kira_aishell_prepare_diff(dirfd, "shadow", "+root::\n", &prev) == -EACCES,
          "prepare_diff rejects shadow");
    CHECK(kira_aishell_prepare_diff(dirfd, "passwd", "+root:x:\n", &prev) == -EACCES,
          "prepare_diff rejects passwd");

    /* Symlink rejection via O_NOFOLLOW */
    CHECK(symlinkat("/etc/hosts", dirfd, "link.txt") == 0,
          "created symlink for O_NOFOLLOW test");
    CHECK(kira_aishell_prepare_diff(dirfd, "link.txt", "+x\n", &prev) == -EACCES,
          "prepare_diff rejects symlink target with -EACCES");
    (void)unlinkat(dirfd, "link.txt", 0);

    /* ANSI CSI, ANSI OSC (BEL & ST), and Unicode BiDi override stripping */
    const char *evil_diff =
        "\x1b[31m\x1b[1;42m@@ -1 +1 @@\x1b[0m\n"
        "\x1b]0;malicious title\x07"
        "\x1b]8;;https://evil.invalid\x1b\\"
        "\xE2\x80\xAA\xE2\x80\xAB\xE2\x80\xAC\xE2\x80\xAD\xE2\x80\xAE"
        "+safe_line"
        "\xE2\x81\xA6\xE2\x81\xA7\xE2\x81\xA8\xE2\x81\xA9\n";
    CHECK(kira_aishell_prepare_diff(dirfd, "patch.txt", evil_diff, &prev) == 0 &&
              strcmp(prev.unified_diff, "@@ -1 +1 @@\n+safe_line\n") == 0 &&
              prev.diff_len == strlen("@@ -1 +1 @@\n+safe_line\n"),
          "Strips ANSI CSI/OSC and all Unicode BiDi override/isolate controls");

    /* Bounded diff cap (4095 bytes + NUL) */
    char huge[5000];
    memset(huge, 'A', sizeof(huge) - 1U);
    huge[sizeof(huge) - 1U] = '\0';
    CHECK(kira_aishell_prepare_diff(dirfd, "big.txt", huge, &prev) == 0 &&
              prev.diff_len == KIRA_AISHELL_DIFF_CAP_BYTES - 1U &&
              prev.unified_diff[KIRA_AISHELL_DIFF_CAP_BYTES - 1U] == '\0',
          "Caps sanitized diff preview at 4095 bytes + NUL");

    /* IntentGate arming delay, epoch, expiry, HMAC, TOCTOU, and atomic WAL apply */
    const char *clean_diff = "+hello kiraos\n";
    CHECK(kira_aishell_prepare_diff(dirfd, "target.txt", clean_diff, &prev) == 0,
          "prepare_diff succeeds for new target.txt");

    uint8_t key[32];
    memset(key, 0xA5, sizeof(key));
    prev.approval.session_epoch = 42ULL;
    prev.approval.shown_mono_ns = 1000000000ULL;
    prev.approval.approve_mono_ns = 1349999999ULL; /* 1 ns shy of 350 ms */
    prev.approval.exp_mono_ns = 5000000000ULL;

    CHECK(kira_aishell_apply_diff_with_wal(key, &prev, 42ULL, 1500000000ULL) == -EAGAIN,
          "apply_diff rejects approval before 350ms arming delay");

    /* Valid arming delay + signature, test wrong epoch / expired / bad HMAC */
    prev.approval.approve_mono_ns = 1350000000ULL;
    CHECK(kira_intent_gate_sign(key, &prev.approval) == 0,
          "kira_intent_gate_sign succeeds");

    CHECK(kira_aishell_apply_diff_with_wal(key, &prev, 99ULL, 1500000000ULL) != 0,
          "apply_diff rejects mismatched session_epoch");
    CHECK(kira_aishell_apply_diff_with_wal(key, &prev, 42ULL, 6000000000ULL) != 0,
          "apply_diff rejects expired approval");

    kira_diff_preview_t bad_sig = prev;
    bad_sig.approval.hmac_tag[0] ^= 0xFFU;
    CHECK(kira_aishell_apply_diff_with_wal(key, &bad_sig, 42ULL, 1500000000ULL) != 0,
          "apply_diff rejects tampered HMAC tag");

    /* TOCTOU drift detection: create target.txt behind preview's back */
    int fd = openat(dirfd, "target.txt", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0) {
        ssize_t wr = write(fd, "raced-content\n", 14U);
        (void)wr;
        close(fd);
    }
    CHECK(kira_aishell_apply_diff_with_wal(key, &prev, 42ULL, 1500000000ULL) == -ESTALE,
          "apply_diff detects TOCTOU drift with -ESTALE");

    /* Re-prepare against current file and commit atomically with WAL */
    CHECK(kira_aishell_prepare_diff(dirfd, "target.txt", clean_diff, &prev) == 0,
          "re-prepare_diff against existing target.txt succeeds");
    prev.approval.session_epoch = 42ULL;
    prev.approval.shown_mono_ns = 2000000000ULL;
    prev.approval.approve_mono_ns = 2400000000ULL;
    prev.approval.exp_mono_ns = 9000000000ULL;
    CHECK(kira_intent_gate_sign(key, &prev.approval) == 0,
          "re-sign approval succeeds");
    CHECK(kira_aishell_apply_diff_with_wal(key, &prev, 42ULL, 2500000000ULL) == 0,
          "apply_diff_with_wal succeeds with valid IntentGate approval");

    /* Verify committed file contents and WAL/tmp cleanup */
    char readbuf[64] = {0};
    fd = openat(dirfd, "target.txt", O_RDONLY | O_CLOEXEC);
    ssize_t nread = (fd >= 0) ? read(fd, readbuf, sizeof(readbuf) - 1U) : -1;
    if (fd >= 0) {
        close(fd);
    }
    CHECK(nread == (ssize_t)strlen(clean_diff) && strcmp(readbuf, clean_diff) == 0,
          "Committed target.txt matches sanitized diff");
    struct stat st;
    CHECK(fstatat(dirfd, ".kira_wal.target.txt", &st, AT_SYMLINK_NOFOLLOW) != 0 &&
              errno == ENOENT,
          "WAL file cleaned up after atomic rename");
    CHECK(fstatat(dirfd, ".kira_tmp.target.txt", &st, AT_SYMLINK_NOFOLLOW) != 0 &&
              errno == ENOENT,
          "Temp file moved/cleaned up after atomic rename");

    (void)unlinkat(dirfd, "target.txt", 0);
    close(dirfd);
    (void)rmdir(dirpath);

    /* Built-in selftest */
    CHECK(kira_aishell_selftest() == 0, "kira_aishell_selftest() == 0");
}

int main(void) {
    test_n63_crc32c_and_lkg_blueprint();
    test_n63_three_strike_fence_quarantine();
    test_n63_survival_scanout_blanking();
    test_n63_wedge_window_and_pinned_sw();

    test_m8_secret_redaction_patterns();
    test_m8_secure_input_and_password_hints();
    test_m8_diff_path_reject_and_sanitization();

    printf("test_w29_t2: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
