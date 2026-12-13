/*
 * KiraOS v0.1.0-alpha — Unit tests for Bilingual Fastpath (Team 4 RFC-W27-T4, G14)
 */

#include "kira_fastpath_bi.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static void check_match(const char *label,
                        const char *utterance,
                        uint8_t exp_action,
                        uint8_t exp_confirm)
{
    kira_fastpath_res_t res;
    int rc = kira_fastpath_bi_eval(utterance, strlen(utterance), 0U, &res);
    if (rc == 0 &&
        res.matched_fastpath == 1U &&
        res.action_id == exp_action &&
        res.needs_confirm == exp_confirm &&
        res.bailout_reason == KIRA_FP_BAIL_NONE &&
        res.canonical_key[0] != '\0') {
        g_pass++;
        printf("[PASS] %s -> action=%u confirm=%u key=\"%s\"\n",
               label, (unsigned)res.action_id, (unsigned)res.needs_confirm,
               res.canonical_key);
    } else {
        g_fail++;
        printf("[FAIL] %s: rc=%d matched=%u action=%u(exp %u) confirm=%u(exp %u) bail=%u key=\"%s\"\n",
               label, rc, (unsigned)res.matched_fastpath,
               (unsigned)res.action_id, (unsigned)exp_action,
               (unsigned)res.needs_confirm, (unsigned)exp_confirm,
               (unsigned)res.bailout_reason, res.canonical_key);
    }
}

static void check_bailout(const char *label,
                          const char *utterance,
                          size_t len,
                          uint32_t taint_mask,
                          uint8_t exp_bail)
{
    kira_fastpath_res_t res;
    int rc = kira_fastpath_bi_eval(utterance, len, taint_mask, &res);
    if (rc == 0 &&
        res.matched_fastpath == 0U &&
        res.action_id == KIRA_FP_ACTION_NONE &&
        res.needs_confirm == 0U &&
        res.bailout_reason == exp_bail) {
        g_pass++;
        printf("[PASS] %s -> bailout=%u\n", label, (unsigned)res.bailout_reason);
    } else {
        g_fail++;
        printf("[FAIL] %s: rc=%d matched=%u action=%u confirm=%u bail=%u(exp %u)\n",
               label, rc, (unsigned)res.matched_fastpath,
               (unsigned)res.action_id, (unsigned)res.needs_confirm,
               (unsigned)res.bailout_reason, (unsigned)exp_bail);
    }
}

int main(void)
{
    /* Built-in selftest */
    int st = kira_fastpath_bi_selftest();
    if (st == 0) {
        g_pass++;
        printf("[PASS] kira_fastpath_bi_selftest\n");
    } else {
        g_fail++;
        printf("[FAIL] kira_fastpath_bi_selftest rc=%d\n", st);
    }

    /* NULL out parameter */
    if (kira_fastpath_bi_eval("wifi on", 7U, 0U, NULL) == -EINVAL) {
        g_pass++;
        printf("[PASS] null_out_returns_EINVAL\n");
    } else {
        g_fail++;
        printf("[FAIL] null_out_returns_EINVAL\n");
    }

    /* Wi-Fi ON (English, Hinglish, Hindi Devanagari) */
    check_match("wifi_on_en", "wifi on", KIRA_FP_ACTION_WIFI_ON, 0U);
    check_match("wifi_on_hinglish", "wifi chalu karo", KIRA_FP_ACTION_WIFI_ON, 0U);
    check_match("wifi_on_hindi", "वाईफाई चालू करो", KIRA_FP_ACTION_WIFI_ON, 0U);

    /* Wi-Fi OFF (English, Hinglish, Hindi Devanagari) */
    check_match("wifi_off_en", "wifi off", KIRA_FP_ACTION_WIFI_OFF, 0U);
    check_match("wifi_off_hinglish", "wifi band karo", KIRA_FP_ACTION_WIFI_OFF, 0U);
    check_match("wifi_off_hindi", "वाईफाई बंद करो", KIRA_FP_ACTION_WIFI_OFF, 0U);

    /* Brightness UP / DOWN */
    check_match("bright_up_hinglish", "brightness badhao", KIRA_FP_ACTION_BRIGHT_UP, 0U);
    check_match("bright_up_en", "brightness increase", KIRA_FP_ACTION_BRIGHT_UP, 0U);
    check_match("bright_down_hinglish", "brightness kam karo", KIRA_FP_ACTION_BRIGHT_DOWN, 0U);
    check_match("bright_down_en", "brightness decrease", KIRA_FP_ACTION_BRIGHT_DOWN, 0U);

    /* Volume MUTE */
    check_match("vol_mute_en", "volume mute", KIRA_FP_ACTION_VOL_MUTE, 0U);
    check_match("vol_mute_hinglish", "awaz band karo", KIRA_FP_ACTION_VOL_MUTE, 0U);
    check_match("vol_mute_hindi", "आवाज बंद करो", KIRA_FP_ACTION_VOL_MUTE, 0U);

    /* Reboot (MUST set needs_confirm == 1) */
    check_match("reboot_en", "system reboot", KIRA_FP_ACTION_REBOOT, 1U);
    check_match("reboot_hinglish", "reboot karo", KIRA_FP_ACTION_REBOOT, 1U);

    /* Taint bailout (f7_taint_mask != 0) */
    check_bailout("taint_wifi_on", "wifi on", 7U, 0x01U, KIRA_FP_BAIL_TAINT);
    check_bailout("taint_reboot", "reboot karo", 11U, 0x80000000U, KIRA_FP_BAIL_TAINT);

    /* Empty / NULL bailout */
    check_bailout("null_input", NULL, 0U, 0U, KIRA_FP_BAIL_EMPTY);
    check_bailout("empty_input", "", 0U, 0U, KIRA_FP_BAIL_EMPTY);

    /* Invalid UTF-8 bailout (surrogate & overlong) */
    const char surr[3] = { (char)0xED, (char)0xA0, (char)0x80 };
    check_bailout("invalid_utf8_surrogate", surr, sizeof(surr), 0U, KIRA_FP_BAIL_INVALID_UTF8);
    const char overlong[2] = { (char)0xC0, (char)0xAF };
    check_bailout("invalid_utf8_overlong", overlong, sizeof(overlong), 0U, KIRA_FP_BAIL_INVALID_UTF8);

    /* Question-word & '?' bailouts */
    check_bailout("question_hinglish_qmark", "wifi on kaise kare?", 19U, 0U, KIRA_FP_BAIL_QUESTION);
    check_bailout("question_kya", "kya wifi on karo", 16U, 0U, KIRA_FP_BAIL_QUESTION);
    check_bailout("question_hindi_kya", "क्या वाईफाई चालू करो", strlen("क्या वाईफाई चालू करो"), 0U, KIRA_FP_BAIL_QUESTION);
    check_bailout("question_hindi_kaise", "वाईफाई चालू कैसे करो", strlen("वाईफाई चालू कैसे करो"), 0U, KIRA_FP_BAIL_QUESTION);
    check_bailout("question_what", "what is wifi on", 15U, 0U, KIRA_FP_BAIL_QUESTION);
    check_bailout("question_how", "how to increase brightness", 26U, 0U, KIRA_FP_BAIL_QUESTION);
    check_bailout("question_why", "why reboot system", 17U, 0U, KIRA_FP_BAIL_QUESTION);

    /* Bare-object & polarity-missing bailouts */
    check_bailout("bare_wifi", "wifi", 4U, 0U, KIRA_FP_BAIL_MISSING_POLARITY);
    check_bailout("bare_brightness", "brightness", 10U, 0U, KIRA_FP_BAIL_MISSING_POLARITY);
    check_bailout("bare_reboot", "reboot", 6U, 0U, KIRA_FP_BAIL_MISSING_POLARITY);
    check_bailout("bare_system", "system", 6U, 0U, KIRA_FP_BAIL_MISSING_POLARITY);

    /* Conflict / negation bailouts */
    check_bailout("conflict_on_off", "wifi on off", 11U, 0U, KIRA_FP_BAIL_CONFLICT);
    check_bailout("negation_mat", "wifi band mat karo", 18U, 0U, KIRA_FP_BAIL_CONFLICT);

    printf("\nSUMMARY: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
