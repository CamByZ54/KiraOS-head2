/*
 * KiraOS v0.1.0-alpha — Bilingual Hindi/English/Hinglish Fastpath (Team 4 RFC-W27-T4, G14)
 *
 * Pure C11 implementation: zero external dependencies, zero heap allocations.
 */

#include "kira_fastpath_bi.h"
#include "kira_nls.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#define KIRA_FP_MAX_TOKENS 32U

/* Object bitflags */
#define KIRA_FP_OBJ_WIFI   (1U << 0)
#define KIRA_FP_OBJ_BRIGHT (1U << 1)
#define KIRA_FP_OBJ_VOL    (1U << 2)
#define KIRA_FP_OBJ_REBOOT (1U << 3)

/* Polarity bitflags */
#define KIRA_FP_POL_ON     (1U << 0)
#define KIRA_FP_POL_OFF    (1U << 1)
#define KIRA_FP_POL_UP     (1U << 2)
#define KIRA_FP_POL_DOWN   (1U << 3)
#define KIRA_FP_POL_MUTE   (1U << 4)

typedef struct {
    const char *ptr;
    size_t len;
} fp_token_t;

static bool tok_eq(const fp_token_t *t, const char *lit)
{
    size_t n = strlen(lit);
    return (t->len == n) && (memcmp(t->ptr, lit, n) == 0);
}

static bool tok_in_list(const fp_token_t *t, const char *const *list, size_t count)
{
    for (size_t i = 0U; i < count; i++) {
        if (tok_eq(t, list[i])) {
            return true;
        }
    }
    return false;
}

static size_t tokenize_pak(const uint8_t *pak, uint16_t pak_len,
                           fp_token_t *tokens, size_t max_tokens)
{
    size_t count = 0U;
    size_t i = 0U;
    size_t n = (size_t)pak_len;

    while (i < n && count < max_tokens) {
        while (i < n && pak[i] == (uint8_t)' ') {
            i++;
        }
        if (i >= n) {
            break;
        }
        size_t start = i;
        while (i < n && pak[i] != (uint8_t)' ') {
            i++;
        }
        tokens[count].ptr = (const char *)(pak + start);
        tokens[count].len = i - start;
        count++;
    }

    return count;
}

static bool contains_question_mark(const uint8_t *bytes, uint16_t len)
{
    size_t n = (size_t)len;
    for (size_t i = 0U; i < n; i++) {
        if (bytes[i] == (uint8_t)'?') {
            return true;
        }
        /* Fullwidth question mark U+FF1F (EF BC 9F) */
        if (i + 2U < n &&
            bytes[i] == 0xEFU &&
            bytes[i + 1U] == 0xBCU &&
            bytes[i + 2U] == 0x9FU) {
            return true;
        }
    }
    return false;
}

static uint32_t count_bits_u32(uint32_t v)
{
    uint32_t c = 0U;
    while (v != 0U) {
        c += (v & 1U);
        v >>= 1;
    }
    return c;
}

int kira_fastpath_bi_eval(const char *utterance_utf8,
                          size_t len,
                          uint32_t f7_taint_mask,
                          kira_fastpath_res_t *out)
{
    if (!out) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));
    out->action_id = KIRA_FP_ACTION_NONE;
    out->needs_confirm = 0U;
    out->matched_fastpath = 0U;
    out->bailout_reason = KIRA_FP_BAIL_NONE;

    /* 1. Fail-closed on F7 taint: tainted input NEVER hits fastpath */
    if (f7_taint_mask != 0U) {
        out->bailout_reason = KIRA_FP_BAIL_TAINT;
        return 0;
    }

    /* 2. Fail-closed on NULL or empty utterance */
    if (!utterance_utf8 || len == 0U) {
        out->bailout_reason = KIRA_FP_BAIL_EMPTY;
        return 0;
    }

    /* 3. Strict UTF-8 validation & security skeleton */
    kira_sec_skel_t skel;
    int rc = kira_nls_sec_skeleton(utterance_utf8, len, &skel);
    if (rc != 0) {
        out->bailout_reason = (rc == -ENOBUFS)
            ? KIRA_FP_BAIL_TOO_LONG
            : KIRA_FP_BAIL_INVALID_UTF8;
        return 0;
    }

    /* 4. Question punctuation bailout before PAK strips punctuation */
    if (contains_question_mark(skel.bytes, skel.len)) {
        out->bailout_reason = KIRA_FP_BAIL_QUESTION;
        return 0;
    }

    /* 5. Compute Kira-Akshara Dual Key (PAK) unifying Devanagari and Latin */
    kira_dual_key_t dk;
    rc = kira_nls_dual_key(utterance_utf8, len, &dk);
    if (rc != 0) {
        out->bailout_reason = (rc == -ENOBUFS)
            ? KIRA_FP_BAIL_TOO_LONG
            : KIRA_FP_BAIL_INVALID_UTF8;
        return 0;
    }

    if (dk.pak_len == 0U) {
        out->bailout_reason = KIRA_FP_BAIL_EMPTY;
        return 0;
    }

    /* Copy canonical PAK key into output (NUL-terminated) */
    size_t copy_len = (size_t)dk.pak_len;
    if (copy_len >= sizeof(out->canonical_key)) {
        copy_len = sizeof(out->canonical_key) - 1U;
    }
    memcpy(out->canonical_key, dk.pak, copy_len);
    out->canonical_key[copy_len] = '\0';

    fp_token_t tokens[KIRA_FP_MAX_TOKENS];
    size_t ntok = tokenize_pak(dk.pak, dk.pak_len, tokens, KIRA_FP_MAX_TOKENS);
    if (ntok == 0U) {
        out->bailout_reason = KIRA_FP_BAIL_EMPTY;
        return 0;
    }

    /* 6. Question-word bailout (Devanagari "क्या"/"कैसे" map to "kya"/"kaise" in PAK) */
    static const char *const k_question_words[] = {
        "kya", "kaise", "kyun", "kyon",
        "what", "how", "why", "when", "where", "who"
    };

    /* Negation cues fail closed so "wifi band mat karo" never executes */
    static const char *const k_negation_words[] = {
        "mat", "not", "dont", "nahi", "nahin", "never"
    };

    static const char *const k_wifi_objs[] = {
        "wifi", "wlan", "vaiphai", "vaifai", "waiphai", "waifai", "wifai"
    };

    static const char *const k_bright_objs[] = {
        "brightness", "bright", "braitnes", "braitanes",
        "roshni", "roshani"
    };

    static const char *const k_vol_objs[] = {
        "volume", "vol", "sound", "audio",
        "awaz", "aawaz", "avaz", "avaj", "aavaz", "aavaj",
        "valyum", "volyum"
    };

    static const char *const k_reboot_verbs[] = {
        "reboot", "restart", "ribut", "ristart"
    };

    static const char *const k_reboot_targets[] = {
        "system", "sys", "device", "pc", "computer", "machine",
        "os", "kiraos", "sistam"
    };

    static const char *const k_imperative_cues[] = {
        "karo", "kar", "kardo", "now", "please", "do", "abhi"
    };

    static const char *const k_pol_on[] = {
        "on", "enable", "start", "open", "connect",
        "chalu", "chaalu", "shuru"
    };

    static const char *const k_pol_off[] = {
        "off", "disable", "stop", "close", "disconnect",
        "band", "bandh"
    };

    static const char *const k_pol_up[] = {
        "up", "increase", "inc", "raise", "higher", "high", "more", "boost", "plus",
        "badhao", "badha", "badhaao", "jyada", "zyada", "tez", "upar"
    };

    static const char *const k_pol_down[] = {
        "down", "decrease", "dec", "lower", "low", "less", "dim", "reduce", "minus",
        "kam", "ghatao", "ghata", "ghataao", "niche", "neeche", "dhima"
    };

    static const char *const k_pol_mute[] = {
        "mute", "silent", "silence", "quiet", "myut"
    };

    uint32_t obj_mask = 0U;
    uint32_t pol_mask = 0U;
    bool has_reboot_verb = false;
    bool has_reboot_target = false;
    bool has_imperative = false;

    for (size_t i = 0U; i < ntok; i++) {
        const fp_token_t *t = &tokens[i];

        if (tok_in_list(t, k_question_words, sizeof(k_question_words) / sizeof(k_question_words[0]))) {
            out->bailout_reason = KIRA_FP_BAIL_QUESTION;
            return 0;
        }
        if (tok_in_list(t, k_negation_words, sizeof(k_negation_words) / sizeof(k_negation_words[0]))) {
            out->bailout_reason = KIRA_FP_BAIL_CONFLICT;
            return 0;
        }

        if (tok_in_list(t, k_wifi_objs, sizeof(k_wifi_objs) / sizeof(k_wifi_objs[0]))) {
            obj_mask |= KIRA_FP_OBJ_WIFI;
        } else if (tok_eq(t, "wi") && (i + 1U < ntok) && tok_eq(&tokens[i + 1U], "fi")) {
            obj_mask |= KIRA_FP_OBJ_WIFI;
            i++;
            continue;
        } else if (tok_in_list(t, k_bright_objs, sizeof(k_bright_objs) / sizeof(k_bright_objs[0]))) {
            obj_mask |= KIRA_FP_OBJ_BRIGHT;
        } else if (tok_in_list(t, k_vol_objs, sizeof(k_vol_objs) / sizeof(k_vol_objs[0]))) {
            obj_mask |= KIRA_FP_OBJ_VOL;
        } else if (tok_in_list(t, k_reboot_verbs, sizeof(k_reboot_verbs) / sizeof(k_reboot_verbs[0]))) {
            obj_mask |= KIRA_FP_OBJ_REBOOT;
            has_reboot_verb = true;
        } else if (tok_in_list(t, k_reboot_targets, sizeof(k_reboot_targets) / sizeof(k_reboot_targets[0]))) {
            obj_mask |= KIRA_FP_OBJ_REBOOT;
            has_reboot_target = true;
        }

        if (tok_in_list(t, k_imperative_cues, sizeof(k_imperative_cues) / sizeof(k_imperative_cues[0]))) {
            has_imperative = true;
        }
        if (tok_in_list(t, k_pol_on, sizeof(k_pol_on) / sizeof(k_pol_on[0]))) {
            pol_mask |= KIRA_FP_POL_ON;
        }
        if (tok_in_list(t, k_pol_off, sizeof(k_pol_off) / sizeof(k_pol_off[0]))) {
            pol_mask |= KIRA_FP_POL_OFF;
        }
        if (tok_in_list(t, k_pol_up, sizeof(k_pol_up) / sizeof(k_pol_up[0]))) {
            pol_mask |= KIRA_FP_POL_UP;
        }
        if (tok_in_list(t, k_pol_down, sizeof(k_pol_down) / sizeof(k_pol_down[0]))) {
            pol_mask |= KIRA_FP_POL_DOWN;
        }
        if (tok_in_list(t, k_pol_mute, sizeof(k_pol_mute) / sizeof(k_pol_mute[0]))) {
            pol_mask |= KIRA_FP_POL_MUTE;
        }
    }

    /* 7. Require exactly one object domain */
    if (obj_mask == 0U) {
        out->bailout_reason = KIRA_FP_BAIL_NO_MATCH;
        return 0;
    }
    if (count_bits_u32(obj_mask) > 1U) {
        out->bailout_reason = KIRA_FP_BAIL_CONFLICT;
        return 0;
    }

    /* 8. Require explicit polarity paired with the object */
    if (obj_mask == KIRA_FP_OBJ_WIFI) {
        bool is_on = (pol_mask & KIRA_FP_POL_ON) != 0U;
        bool is_off = (pol_mask & KIRA_FP_POL_OFF) != 0U;
        if (is_on && is_off) {
            out->bailout_reason = KIRA_FP_BAIL_CONFLICT;
            return 0;
        }
        if (is_on) {
            out->action_id = KIRA_FP_ACTION_WIFI_ON;
            out->needs_confirm = 0U;
            out->matched_fastpath = 1U;
            return 0;
        }
        if (is_off) {
            out->action_id = KIRA_FP_ACTION_WIFI_OFF;
            out->needs_confirm = 0U;
            out->matched_fastpath = 1U;
            return 0;
        }
        out->bailout_reason = KIRA_FP_BAIL_MISSING_POLARITY;
        return 0;
    }

    if (obj_mask == KIRA_FP_OBJ_BRIGHT) {
        bool is_up = (pol_mask & KIRA_FP_POL_UP) != 0U;
        bool is_down = (pol_mask & KIRA_FP_POL_DOWN) != 0U;
        if (is_up && is_down) {
            out->bailout_reason = KIRA_FP_BAIL_CONFLICT;
            return 0;
        }
        if (is_up) {
            out->action_id = KIRA_FP_ACTION_BRIGHT_UP;
            out->needs_confirm = 0U;
            out->matched_fastpath = 1U;
            return 0;
        }
        if (is_down) {
            out->action_id = KIRA_FP_ACTION_BRIGHT_DOWN;
            out->needs_confirm = 0U;
            out->matched_fastpath = 1U;
            return 0;
        }
        out->bailout_reason = KIRA_FP_BAIL_MISSING_POLARITY;
        return 0;
    }

    if (obj_mask == KIRA_FP_OBJ_VOL) {
        bool is_mute = ((pol_mask & (KIRA_FP_POL_MUTE | KIRA_FP_POL_OFF)) != 0U);
        bool is_conflict = ((pol_mask & (KIRA_FP_POL_ON | KIRA_FP_POL_UP)) != 0U);
        if (is_mute && is_conflict) {
            out->bailout_reason = KIRA_FP_BAIL_CONFLICT;
            return 0;
        }
        if (is_mute) {
            out->action_id = KIRA_FP_ACTION_VOL_MUTE;
            out->needs_confirm = 0U;
            out->matched_fastpath = 1U;
            return 0;
        }
        out->bailout_reason = KIRA_FP_BAIL_MISSING_POLARITY;
        return 0;
    }

    if (obj_mask == KIRA_FP_OBJ_REBOOT) {
        if (has_reboot_verb && (has_reboot_target || has_imperative)) {
            out->action_id = KIRA_FP_ACTION_REBOOT;
            out->needs_confirm = 1U;
            out->matched_fastpath = 1U;
            return 0;
        }
        out->bailout_reason = KIRA_FP_BAIL_MISSING_POLARITY;
        return 0;
    }

    out->bailout_reason = KIRA_FP_BAIL_NO_MATCH;
    return 0;
}

int kira_fastpath_bi_selftest(void)
{
    kira_fastpath_res_t res;

    /* 1. Devanagari Wi-Fi on */
    const char *hi_on = "\xE0\xA4\xB5\xE0\xA4\xBE\xE0\xA4\x88\xE0\xA4\xAB\xE0\xA4\xBE\xE0\xA4\x88 "
                        "\xE0\xA4\x9A\xE0\xA4\xBE\xE0\xA4\xB2\xE0\xA5\x82 "
                        "\xE0\xA4\x95\xE0\xA4\xB0\xE0\xA5\x8B";
    if (kira_fastpath_bi_eval(hi_on, strlen(hi_on), 0U, &res) != 0 ||
        res.matched_fastpath != 1U ||
        res.action_id != KIRA_FP_ACTION_WIFI_ON ||
        res.needs_confirm != 0U) {
        return -1;
    }

    /* 2. Hinglish brightness down */
    const char *br_dn = "brightness kam karo";
    if (kira_fastpath_bi_eval(br_dn, strlen(br_dn), 0U, &res) != 0 ||
        res.matched_fastpath != 1U ||
        res.action_id != KIRA_FP_ACTION_BRIGHT_DOWN) {
        return -2;
    }

    /* 3. Reboot requires confirmation */
    const char *rb = "reboot karo";
    if (kira_fastpath_bi_eval(rb, strlen(rb), 0U, &res) != 0 ||
        res.matched_fastpath != 1U ||
        res.action_id != KIRA_FP_ACTION_REBOOT ||
        res.needs_confirm != 1U) {
        return -3;
    }

    /* 4. Tainted input must bail out */
    const char *en_on = "wifi on";
    if (kira_fastpath_bi_eval(en_on, strlen(en_on), 1U, &res) != 0 ||
        res.matched_fastpath != 0U ||
        res.action_id != KIRA_FP_ACTION_NONE ||
        res.bailout_reason != KIRA_FP_BAIL_TAINT) {
        return -4;
    }

    /* 5. Question cue must bail out */
    const char *q = "wifi on kaise kare?";
    if (kira_fastpath_bi_eval(q, strlen(q), 0U, &res) != 0 ||
        res.matched_fastpath != 0U ||
        res.bailout_reason != KIRA_FP_BAIL_QUESTION) {
        return -5;
    }

    /* 6. Bare object must bail out */
    const char *bare = "wifi";
    if (kira_fastpath_bi_eval(bare, strlen(bare), 0U, &res) != 0 ||
        res.matched_fastpath != 0U ||
        res.bailout_reason != KIRA_FP_BAIL_MISSING_POLARITY) {
        return -6;
    }

    return 0;
}
