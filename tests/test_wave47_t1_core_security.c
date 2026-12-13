/*
 * KiraOS v0.1.0-alpha — Wave 47 Team 1 Core & Security Integration & Stress Test Suite
 * Pure ISO C11 | GCC 15 -std=c11 -O2 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3
 * Zero static .bss footprint, zero heap allocations, deterministic < 0.5 s runtime.
 *
 * Exercises:
 *   - N206 Kira-iOS-BackgroundTask (src/init/kira_cgroupv2.c)
 *   - N207 Kira-Keychain-Passkey   (src/ctl/kira_w45_t1_ctl_bridge.c)
 *   - N199 Kira-EventLog           (src/init/kira_logq.c)
 *   - N200 Kira-AppCertSign        (src/pkg/kira_prov_gate.c)
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_cgroupv2.h"
#include "kira_w45_t1_bridge.h"
#include "kira_logq.h"
#include "kira_prov_gate.h"

/* Explicit extern declarations for Wave 47 Team 1 selftest entrypoints */
extern int kira_w47_bg_task_selftest(void);
extern int kira_w47_keychain_selftest(void);
extern int kira_w47_eventlog_selftest(void);
extern int kira_w47_appcert_selftest(void);

static int run_zero_check(const char *name, int (*fn)(void), int *passed) {
    int rc = fn();
    if (rc != 0) {
        fprintf(stderr, "[FAIL] %s returned %d (expected 0)\n", name, rc);
        return -1;
    }
    (*passed)++;
    return 0;
}

static void record_check(const char *name, int cond, int *passed, int *failed) {
    if (cond) {
        (*passed)++;
    } else {
        fprintf(stderr, "[FAIL] %s\n", name);
        (*failed)++;
    }
}

/* ---- N206 Direct Boundary Tests: Thermal Ladder, Path Traversal, FSM ---- */
static int test_n206_thermal_and_path_boundaries(void) {
    /* 1. Thermal ladder exact thresholds & fail-closed negative sensor range */
    if (kira_w47_classify_thermal_mc(INT32_MIN) != KIRA_THERM_SERIOUS ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_MIN_VALID_MC - 1) != KIRA_THERM_SERIOUS ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_MIN_VALID_MC) != KIRA_THERM_NOMINAL ||
        kira_w47_classify_thermal_mc(0) != KIRA_THERM_NOMINAL ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_FAIR_MC - 1) != KIRA_THERM_NOMINAL ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_FAIR_MC) != KIRA_THERM_FAIR ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_SERIOUS_MC - 1) != KIRA_THERM_FAIR ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_SERIOUS_MC) != KIRA_THERM_SERIOUS ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_CRITICAL_MC - 1) != KIRA_THERM_SERIOUS ||
        kira_w47_classify_thermal_mc(KIRA_W47_THERM_CRITICAL_MC) != KIRA_THERM_CRITICAL ||
        kira_w47_classify_thermal_mc(INT32_MAX) != KIRA_THERM_CRITICAL) {
        return -1;
    }

    /* 2. Cgroup leaf slice path traversal, control-char, and truncation defenses */
    char path[128];
    static const char *const bad_ids[] = {
        "",
        ".",
        "..",
        "../systemd",
        "../../etc/shadow",
        "app/../escape",
        "sub/dir",
        "sub\\dir",
        ".leadingdot",
        "double..dot",
        "space app",
        "crlf\r\napp",
        "tab\tapp",
        "ctrl\x07"
    };
    for (size_t i = 0U; i < sizeof(bad_ids) / sizeof(bad_ids[0]); ++i) {
        if (kira_w47_bg_slice_path(bad_ids[i], path, sizeof(path)) == KIRA_CG2_OK) {
            return -2;
        }
    }
    if (kira_w47_bg_slice_path(NULL, path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("com.kira.valid", NULL, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("com.kira.valid", path, 0U) == KIRA_CG2_OK) {
        return -3;
    }

    char overlong[KIRA_W47_BG_APP_ID_MAX + 8U];
    memset(overlong, 'a', KIRA_W47_BG_APP_ID_MAX);
    overlong[KIRA_W47_BG_APP_ID_MAX] = '\0';
    if (kira_w47_bg_slice_path(overlong, path, sizeof(path)) == KIRA_CG2_OK) {
        return -4;
    }

    const char *good_id = "com.kira.sync_worker-01";
    const size_t expected_len = strlen(KIRA_W47_BG_SLICE_ROOT) + 1U + strlen(good_id);
    if (kira_w47_bg_slice_path(good_id, path, expected_len) == KIRA_CG2_OK || path[0] != '\0') {
        return -5;
    }
    if (kira_w47_bg_slice_path(good_id, path, expected_len + 1U) != KIRA_CG2_OK ||
        strcmp(path, "/sys/fs/cgroup/kira-bg.slice/com.kira.sync_worker-01") != 0) {
        return -6;
    }

    /* 3. FSM grace-window checkpointing, monotonicity, and CRITICAL immediate freeze */
    kira_w47_bg_task_t task;
    memset(&task, 0, sizeof(task));
    memcpy(task.app_id, "com.kira.bg", 12U);
    task.state = KIRA_BG_RUNNING;
    task.grace_window_ms = KIRA_W47_BG_GRACE_DEFAULT_MS;

    if (kira_w47_bg_fsm_step(&task, 40000, 10000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_RUNNING || task.cgroup_frozen) {
        return -7;
    }
    /* Monotonic clock regression must fail closed */
    if (kira_w47_bg_fsm_step(&task, 40000, 9999ULL) == KIRA_CG2_OK) {
        return -8;
    }
    /* SERIOUS enters FREEZE_PENDING and respects grace window before FROZEN */
    if (kira_w47_bg_fsm_step(&task, KIRA_W47_THERM_SERIOUS_MC, 11000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FREEZE_PENDING || task.cgroup_frozen) {
        return -9;
    }
    if (kira_w47_bg_fsm_step(&task, KIRA_W47_THERM_SERIOUS_MC, 13999ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FREEZE_PENDING || task.cgroup_frozen) {
        return -10;
    }
    if (kira_w47_bg_fsm_step(&task, KIRA_W47_THERM_SERIOUS_MC, 14000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FROZEN || !task.cgroup_frozen) {
        return -11;
    }
    /* CRITICAL forces immediate freeze from RUNNING */
    memset(&task, 0, sizeof(task));
    memcpy(task.app_id, "com.kira.bg2", 13U);
    task.state = KIRA_BG_RUNNING;
    task.grace_window_ms = KIRA_W47_BG_GRACE_DEFAULT_MS;
    if (kira_w47_bg_fsm_step(&task, KIRA_W47_THERM_CRITICAL_MC, 20000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FROZEN || !task.cgroup_frozen) {
        return -12;
    }

    return 0;
}

/* ---- N207 Direct Boundary Tests: Constant-Time RP-ID, Keyring, Wipe ---- */
static int test_n207_keychain_and_rpid_boundaries(void) {
    uint8_t h_exp[32];
    uint8_t h_got[32];
    for (size_t i = 0U; i < 32U; ++i) {
        h_exp[i] = (uint8_t)(0x5AU ^ (uint8_t)(i * 11U + 3U));
        h_got[i] = h_exp[i];
    }

    /* 1. Constant-time comparison across every byte position */
    if (kira_w47_ct_memeq(h_exp, h_got, 32U) != 1 ||
        kira_w47_ct_memeq(NULL, h_got, 32U) != 0 ||
        kira_w47_ct_memeq(h_exp, NULL, 32U) != 0) {
        return -1;
    }
    for (size_t i = 0U; i < 32U; ++i) {
        h_got[i] ^= 0x01U;
        if (kira_w47_ct_memeq(h_exp, h_got, 32U) != 0) {
            return -2;
        }
        if (kira_w47_webauthn_verify_rpid("passkey.kiraos.dev", h_exp, h_got) == 0) {
            return -3;
        }
        h_got[i] = h_exp[i];
    }

    /* 2. Valid RP-ID passes; malformed / phishing / overlong RP-IDs fail closed */
    if (kira_w47_webauthn_verify_rpid("login.passkey.kiraos.dev", h_exp, h_got) != 0) {
        return -4;
    }
    static const char *const bad_rpids[] = {
        "",
        ".kiraos.dev",
        "kiraos.dev.",
        "a..b.dev",
        "-lead.kiraos.dev",
        "trail-.kiraos.dev",
        "evil.dev/path",
        "evil.dev\\path",
        "evil.dev:8443",
        "evil.dev\r\n",
        "evil dev",
        "../etc/passwd",
        "evil\x7f.dev"
    };
    for (size_t i = 0U; i < sizeof(bad_rpids) / sizeof(bad_rpids[0]); ++i) {
        if (kira_w47_webauthn_verify_rpid(bad_rpids[i], h_exp, h_got) == 0) {
            return -5;
        }
    }
    if (kira_w47_webauthn_verify_rpid(NULL, h_exp, h_got) == 0 ||
        kira_w47_webauthn_verify_rpid("kiraos.dev", NULL, h_got) == 0 ||
        kira_w47_webauthn_verify_rpid("kiraos.dev", h_exp, NULL) == 0) {
        return -6;
    }

    /* 64-char single DNS label (> 63 RFC 1035 limit) must be rejected */
    char long_label[72];
    memset(long_label, 'x', 64U);
    memcpy(long_label + 64U, ".dev", 5U);
    if (kira_w47_webauthn_verify_rpid(long_label, h_exp, h_got) == 0) {
        return -7;
    }

    /* 3. Keyring descriptor scope, delimiter injection, and truncation */
    kira_w47_secitem_t item;
    memset(&item, 0, sizeof(item));
    memcpy(item.service, "webauthn", 8U);
    memcpy(item.account, "user@kiraos.dev", 15U);
    item.scope = KIRA_W47_KEYRING_SCOPE_MASK;
    item.tpm2_blob_tag = KIRA_W47_TPM2_TRUSTED_TAG;

    char desc[KIRA_W47_KEYRING_DESC_MAX];
    int n = kira_w47_keyring_desc_format(&item, desc, sizeof(desc));
    if (n <= 0 || strcmp(desc, "kira:tpm2:webauthn:user@kiraos.dev") != 0) {
        return -8;
    }
    if (kira_w47_keyring_desc_format(&item, desc, (size_t)n) >= 0) {
        return -9;
    }
    item.scope = 0U;
    if (kira_w47_keyring_desc_format(&item, desc, sizeof(desc)) >= 0) {
        return -10;
    }
    item.scope = KIRA_W47_KEYRING_SCOPE_MASK | 0x01U;
    if (kira_w47_keyring_desc_format(&item, desc, sizeof(desc)) >= 0) {
        return -11;
    }
    item.scope = KIRA_W47_KEYRING_SCOPE_MASK;
    item.tpm2_blob_tag = 0U;
    if (kira_w47_keyring_desc_format(&item, desc, sizeof(desc)) >= 0) {
        return -12;
    }
    item.tpm2_blob_tag = KIRA_W47_TPM2_TRUSTED_TAG;
    memcpy(item.account, "bad/acct", 9U);
    if (kira_w47_keyring_desc_format(&item, desc, sizeof(desc)) >= 0) {
        return -13;
    }

    /* 4. Secure wipe verification */
    uint8_t secret[64];
    memset(secret, 0xCC, sizeof(secret));
    kira_w47_secure_wipe(secret, sizeof(secret));
    const volatile uint8_t *vs = (const volatile uint8_t *)secret;
    for (size_t i = 0U; i < sizeof(secret); ++i) {
        if (vs[i] != 0U) {
            return -14;
        }
    }
    kira_w47_secure_wipe(h_exp, sizeof(h_exp));
    kira_w47_secure_wipe(h_got, sizeof(h_got));

    return 0;
}

/* ---- N199 Direct Boundary & Stress Tests: CRLF Injection & Hash Chain ---- */
static int test_n199_eventlog_crlf_and_chain_stress(void) {
    kira_w47_event_chain_t ch;
    char line[512];

    kira_w47_event_chain_init(&ch, UINT64_C(0x1122334455667788));
    if (ch.seq != 0U || ch.dropped != 0U || ch.chain_hash != UINT64_C(0x1122334455667788)) {
        return -1;
    }

    /* 1. CRLF, ANSI ESC, tab, and DEL log-injection neutralization */
    const uint64_t prev_h = ch.chain_hash;
    const char *attack = "login ok\r\nFAKE seq=999\x1b[31m\t\x01\x7f" "end";
    int rc = kira_w47_event_append(&ch, 4U, 2U, attack, line, sizeof(line));
    if (rc <= 0 || ch.seq != 1U) {
        return -2;
    }
    for (size_t i = 0U; i < (size_t)rc; ++i) {
        unsigned char c = (unsigned char)line[i];
        if (c == '\r' || c == '\n' || c < 0x20U || c >= 0x7FU) {
            return -3;
        }
    }
    /* Unsanitized raw attack string must NOT verify against the chained hash */
    if (kira_w47_event_verify_step(prev_h, 1U, 4U, 2U, attack, ch.chain_hash) == 0) {
        return -4;
    }

    /* 2. Truncation guard must not advance seq/chain_hash and must increment dropped */
    const uint64_t saved_seq = ch.seq;
    const uint64_t saved_hash = ch.chain_hash;
    char tiny[12];
    memset(tiny, 'Z', sizeof(tiny));
    if (kira_w47_event_append(&ch, 1U, 1U, "too small buffer", tiny, sizeof(tiny)) != KIRA_LOGQ_ERR_NOMEM) {
        return -5;
    }
    if (ch.seq != saved_seq || ch.chain_hash != saved_hash || ch.dropped != 1U ||
        tiny[sizeof(tiny) - 1U] != '\0') {
        return -6;
    }

    /* 3. NULL argument fail-closed checks + safe NULL msg sanitization */
    if (kira_w47_event_append(NULL, 1U, 1U, "x", line, sizeof(line)) != KIRA_LOGQ_ERR_INVAL ||
        kira_w47_event_append(&ch, 1U, 1U, "x", NULL, sizeof(line)) != KIRA_LOGQ_ERR_INVAL ||
        kira_w47_event_append(&ch, 1U, 1U, "x", line, 0U) != KIRA_LOGQ_ERR_INVAL ||
        kira_w47_event_verify_step(ch.chain_hash, 1U, 1U, 1U, NULL, ch.chain_hash) == 0) {
        return -7;
    }
    {
        uint64_t h_null = ch.chain_hash;
        if (kira_w47_event_append(&ch, 1U, 1U, NULL, line, sizeof(line)) <= 0 ||
            kira_w47_event_verify_step(h_null, ch.seq, 1U, 1U, "", ch.chain_hash) != 0) {
            return -12;
        }
    }

    /* 4. 256-record chain stress + per-step cryptographic verification */
    for (uint32_t i = 0U; i < 256U; ++i) {
        char msg[64];
        int mlen = snprintf(msg, sizeof(msg), "w47_stress_event_%u", (unsigned int)i);
        if (mlen <= 0 || (size_t)mlen >= sizeof(msg)) {
            return -8;
        }
        uint64_t h_before = ch.chain_hash;
        int wlen = kira_w47_event_append(&ch, (i % 8U) + 1U, (uint8_t)(i % 4U),
                                         msg, line, sizeof(line));
        if (wlen <= 0) {
            return -9;
        }
        if (kira_w47_event_verify_step(h_before, ch.seq, (i % 8U) + 1U,
                                       (uint8_t)(i % 4U), msg, ch.chain_hash) != 0) {
            return -10;
        }
        /* Single-bit tamper must be detected */
        if (kira_w47_event_verify_step(h_before, ch.seq, (i % 8U) + 1U,
                                       (uint8_t)(i % 4U), msg,
                                       ch.chain_hash ^ UINT64_C(0x8000000000000000)) == 0) {
            return -11;
        }
    }

    return 0;
}

/* ---- N200 Direct Boundary Tests: Multi-OS Magic & Revocation Epoch ---- */
static int test_n200_appcert_magic_and_epoch_boundaries(void) {
    /* 1. All supported executable/package magic variants + truncated/bad inputs */
    static const uint8_t m_elf[4]        = { 0x7FU, 'E', 'L', 'F' };
    static const uint8_t m_pe_mz[2]      = { 'M', 'Z' };
    static const uint8_t m_pe_raw[4]     = { 'P', 'E', 0x00U, 0x00U };
    static const uint8_t m_macho32_le[4] = { 0xCEU, 0xFAU, 0xEDU, 0xFEU };
    static const uint8_t m_macho32_be[4] = { 0xFEU, 0xEDU, 0xFAU, 0xCEU };
    static const uint8_t m_macho64_le[4] = { 0xCFU, 0xFAU, 0xEDU, 0xFEU };
    static const uint8_t m_macho64_be[4] = { 0xFEU, 0xEDU, 0xFAU, 0xCFU };
    static const uint8_t m_fat32_be[4]   = { 0xCAU, 0xFEU, 0xBAU, 0xBEU };
    static const uint8_t m_fat64_be[4]   = { 0xCAU, 0xFEU, 0xBAU, 0xBFU };
    static const uint8_t m_apk[4]        = { 'P', 'K', 0x03U, 0x04U };
    static const uint8_t m_junk[4]       = { 0xDEU, 0xADU, 0xBEU, 0xEFU };

    if (kira_w47_detect_bin_fmt(m_elf, sizeof(m_elf)) != KIRA_FMT_ELF ||
        kira_w47_detect_bin_fmt(m_pe_mz, sizeof(m_pe_mz)) != KIRA_FMT_PE ||
        kira_w47_detect_bin_fmt(m_pe_raw, sizeof(m_pe_raw)) != KIRA_FMT_PE ||
        kira_w47_detect_bin_fmt(m_macho32_le, sizeof(m_macho32_le)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(m_macho32_be, sizeof(m_macho32_be)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(m_macho64_le, sizeof(m_macho64_le)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(m_macho64_be, sizeof(m_macho64_be)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(m_fat32_be, sizeof(m_fat32_be)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(m_fat64_be, sizeof(m_fat64_be)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(m_apk, sizeof(m_apk)) != KIRA_FMT_APK) {
        return -1;
    }
    if (kira_w47_detect_bin_fmt(m_junk, sizeof(m_junk)) != KIRA_FMT_UNKNOWN ||
        kira_w47_detect_bin_fmt(m_elf, 3U) != KIRA_FMT_UNKNOWN ||
        kira_w47_detect_bin_fmt(m_apk, 3U) != KIRA_FMT_UNKNOWN ||
        kira_w47_detect_bin_fmt(m_pe_mz, 1U) != KIRA_FMT_UNKNOWN ||
        kira_w47_detect_bin_fmt(NULL, 4U) != KIRA_FMT_UNKNOWN) {
        return -2;
    }

    /* 2. Revocation epoch, validity window, and constant-time fingerprint boundaries */
    kira_w47_cert_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    uint8_t fp_ok[KIRA_PROV_SHA256_LEN];
    uint8_t fp_flip[KIRA_PROV_SHA256_LEN];
    for (size_t i = 0U; i < KIRA_PROV_SHA256_LEN; ++i) {
        fp_ok[i] = (uint8_t)(0xA5U ^ (uint8_t)(i * 13U + 5U));
        fp_flip[i] = fp_ok[i];
    }
    memcpy(pol.pinned_fp, fp_ok, KIRA_PROV_SHA256_LEN);
    pol.min_revocation_epoch = 47U;
    pol.not_before_s         = 1750000000ULL;
    pol.not_after_s          = 1850000000ULL;

    /* Exact inclusive boundaries pass */
    if (kira_w47_verify_appcert(&pol, fp_ok, 47U, 1750000000ULL) != KIRA_PROV_OK ||
        kira_w47_verify_appcert(&pol, fp_ok, 47U, 1850000000ULL) != KIRA_PROV_OK ||
        kira_w47_verify_appcert(&pol, fp_ok, UINT32_MAX, 1800000000ULL) != KIRA_PROV_OK) {
        return -3;
    }
    /* Revocation epoch rollback rejected */
    if (kira_w47_verify_appcert(&pol, fp_ok, 46U, 1800000000ULL) != KIRA_PROV_ERR_EPOCH_ROLLBACK ||
        kira_w47_verify_appcert(&pol, fp_ok, 0U, 1800000000ULL) != KIRA_PROV_ERR_EPOCH_ROLLBACK) {
        return -4;
    }
    /* Validity window off-by-one boundaries rejected */
    if (kira_w47_verify_appcert(&pol, fp_ok, 47U, 1749999999ULL) != KIRA_PROV_ERR_NOT_YET_VALID ||
        kira_w47_verify_appcert(&pol, fp_ok, 47U, 1850000001ULL) != KIRA_PROV_ERR_EXPIRED) {
        return -5;
    }
    /* First-byte and last-byte fingerprint bit flips rejected */
    fp_flip[0] ^= 0x80U;
    if (kira_w47_verify_appcert(&pol, fp_flip, 47U, 1800000000ULL) != KIRA_PROV_ERR_SIG_INVALID) {
        return -6;
    }
    fp_flip[0] = fp_ok[0];
    fp_flip[31] ^= 0x01U;
    if (kira_w47_verify_appcert(&pol, fp_flip, 47U, 1800000000ULL) != KIRA_PROV_ERR_SIG_INVALID) {
        return -7;
    }

    /* Inverted window & all-zero pinned_fp fail closed */
    kira_w47_cert_policy_t bad_pol = pol;
    bad_pol.not_before_s = 1850000001ULL;
    if (kira_w47_verify_appcert(&bad_pol, fp_ok, 47U, 1850000000ULL) != KIRA_PROV_ERR_MALFORMED) {
        return -8;
    }
    memset(bad_pol.pinned_fp, 0, sizeof(bad_pol.pinned_fp));
    bad_pol.not_before_s = pol.not_before_s;
    uint8_t zeros[KIRA_PROV_SHA256_LEN];
    memset(zeros, 0, sizeof(zeros));
    if (kira_w47_verify_appcert(&bad_pol, zeros, 47U, 1800000000ULL) != KIRA_PROV_ERR_SIG_INVALID) {
        return -9;
    }
    if (kira_w47_verify_appcert(NULL, fp_ok, 47U, 1800000000ULL) != KIRA_PROV_ERR_INVALID_ARG ||
        kira_w47_verify_appcert(&pol, NULL, 47U, 1800000000ULL) != KIRA_PROV_ERR_INVALID_ARG) {
        return -10;
    }

    return 0;
}

int main(void) {
    int passed = 0;
    int failed = 0;
    const int total_checks = 9;

    /* Checks 1-4: Built-in Wave 47 Team 1 subsystem selftests */
    if (run_zero_check("kira_w47_bg_task_selftest",
                       kira_w47_bg_task_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_w47_keychain_selftest",
                       kira_w47_keychain_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_w47_eventlog_selftest",
                       kira_w47_eventlog_selftest, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("kira_w47_appcert_selftest",
                       kira_w47_appcert_selftest, &passed) != 0) {
        failed++;
    }

    /* Check 5: Repeated 16x idempotency stress across all 4 selftests (0 B .bss) */
    {
        int repeat_ok = 1;
        for (int iter = 0; iter < 16; ++iter) {
            if (kira_w47_bg_task_selftest() != 0 ||
                kira_w47_keychain_selftest() != 0 ||
                kira_w47_eventlog_selftest() != 0 ||
                kira_w47_appcert_selftest() != 0) {
                repeat_ok = 0;
                break;
            }
        }
        record_check("w47_t1_16x_selftest_idempotency", repeat_ok, &passed, &failed);
    }

    /* Checks 6-9: Direct adversarial boundary & stress tests for N206/N207/N199/N200 */
    if (run_zero_check("n206_thermal_path_fsm_boundaries",
                       test_n206_thermal_and_path_boundaries, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("n207_keychain_ct_rpid_boundaries",
                       test_n207_keychain_and_rpid_boundaries, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("n199_eventlog_crlf_chain_stress",
                       test_n199_eventlog_crlf_and_chain_stress, &passed) != 0) {
        failed++;
    }
    if (run_zero_check("n200_appcert_magic_epoch_boundaries",
                       test_n200_appcert_magic_and_epoch_boundaries, &passed) != 0) {
        failed++;
    }

    if (failed != 0 || passed != total_checks) {
        fprintf(stderr,
                "[FAIL] Wave 47 Team 1 Core & Security: %d/%d checks passed (%d failed)\n",
                passed, total_checks, failed);
        return 1;
    }

    printf("[PASS] Wave 47 Team 1 Core & Security: %d/%d checks passed\n",
           passed, total_checks);
    return 0;
}
