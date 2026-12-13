/*
 * KiraOS v0.1.0-alpha — Bilingual Hindi/English/Hinglish Fastpath (Team 4 RFC-W27-T4, G14)
 *
 * Pure C11, zero external dependencies, zero heap allocations.
 * Uses Kira-Akshara NLS (kira_nls_sec_skeleton + kira_nls_dual_key PAK) to
 * match bilingual Devanagari/Hinglish/English system commands with fail-closed
 * taint, UTF-8, question-cue, and explicit (object && polarity) enforcement.
 */

#ifndef KIRA_FASTPATH_BI_H
#define KIRA_FASTPATH_BI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Action IDs (strict C11 uint8_t constants) */
#define KIRA_FP_ACTION_NONE        0U
#define KIRA_FP_ACTION_WIFI_ON     1U
#define KIRA_FP_ACTION_WIFI_OFF    2U
#define KIRA_FP_ACTION_BRIGHT_UP   3U
#define KIRA_FP_ACTION_BRIGHT_DOWN 4U
#define KIRA_FP_ACTION_VOL_MUTE    5U
#define KIRA_FP_ACTION_REBOOT      6U

/* Fail-closed bailout reasons (strict C11 uint8_t constants) */
#define KIRA_FP_BAIL_NONE             0U
#define KIRA_FP_BAIL_TAINT            1U
#define KIRA_FP_BAIL_EMPTY            2U
#define KIRA_FP_BAIL_INVALID_UTF8     3U
#define KIRA_FP_BAIL_QUESTION         4U
#define KIRA_FP_BAIL_NO_MATCH         5U
#define KIRA_FP_BAIL_MISSING_POLARITY 6U
#define KIRA_FP_BAIL_CONFLICT         7U
#define KIRA_FP_BAIL_TOO_LONG         8U

typedef struct {
    uint8_t action_id;
    uint8_t needs_confirm;
    uint8_t matched_fastpath;
    uint8_t bailout_reason;
    char canonical_key[64];
} kira_fastpath_res_t;

/*
 * Evaluates a UTF-8 utterance against the bilingual Hindi/English/Hinglish
 * fastpath. Fails closed (matched_fastpath = 0) on tainted inputs
 * (f7_taint_mask != 0), NULL/empty input, invalid UTF-8, question cues,
 * missing polarity, or conflicting directives.
 *
 * Returns 0 on completed evaluation (check out->matched_fastpath),
 * or -EINVAL if out is NULL.
 */
int kira_fastpath_bi_eval(const char *utterance_utf8,
                          size_t len,
                          uint32_t f7_taint_mask,
                          kira_fastpath_res_t *out);

/*
 * Runs built-in fastpath self-tests. Returns 0 on pass, negative on failure.
 */
int kira_fastpath_bi_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FASTPATH_BI_H */
