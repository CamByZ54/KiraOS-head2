/*
 * KiraOS v1.6.0 RFC 3629 UTF-8 Codec & Multilingual Display-Width Test Suite
 */

#include "kira_utf8.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static void test_encode_decode_boundaries(void) {
    struct {
        uint32_t cp;
        size_t   len;
        uint8_t  bytes[4];
    } const vectors[] = {
        { 0x0000U,   1U, { 0x00U, 0x00U, 0x00U, 0x00U } },
        { 0x0024U,   1U, { 0x24U, 0x00U, 0x00U, 0x00U } }, /* '$' */
        { 0x007FU,   1U, { 0x7FU, 0x00U, 0x00U, 0x00U } },
        { 0x0080U,   2U, { 0xC2U, 0x80U, 0x00U, 0x00U } },
        { 0x00A2U,   2U, { 0xC2U, 0xA2U, 0x00U, 0x00U } }, /* cent */
        { 0x07FFU,   2U, { 0xDFU, 0xBFU, 0x00U, 0x00U } },
        { 0x0800U,   3U, { 0xE0U, 0xA0U, 0x80U, 0x00U } },
        { 0x0905U,   3U, { 0xE0U, 0xA4U, 0x85U, 0x00U } }, /* Devanagari A */
        { 0x20ACU,   3U, { 0xE2U, 0x82U, 0xACU, 0x00U } }, /* Euro */
        { 0x4E2DU,   3U, { 0xE4U, 0xB8U, 0xADU, 0x00U } }, /* CJK 'zhong' */
        { 0xD7FFU,   3U, { 0xEDU, 0x9FU, 0xBFU, 0x00U } },
        { 0xE000U,   3U, { 0xEEU, 0x80U, 0x80U, 0x00U } },
        { 0xFFFDU,   3U, { 0xEFU, 0xBFU, 0xBDU, 0x00U } },
        { 0xFFFFU,   3U, { 0xEFU, 0xBFU, 0xBFU, 0x00U } },
        { 0x10000U,  4U, { 0xF0U, 0x90U, 0x80U, 0x80U } },
        { 0x1F600U,  4U, { 0xF0U, 0x9FU, 0x98U, 0x80U } }, /* Grinning Face */
        { 0x20000U,  4U, { 0xF0U, 0xA0U, 0x80U, 0x80U } }, /* CJK Ext B */
        { 0x10FFFFU, 4U, { 0xF4U, 0x8FU, 0xBFU, 0xBFU } }
    };

    for (size_t i = 0U; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
        uint8_t buf[4] = { 0 };
        size_t enc_len = 0U;
        int rc = kira_utf8_encode(vectors[i].cp, buf, sizeof(buf), &enc_len);

        char label[96];
        snprintf(label, sizeof(label), "Encode U+%04X len & bytes", (unsigned)vectors[i].cp);
        check_cond(label,
                   rc == KIRA_UTF8_OK &&
                   enc_len == vectors[i].len &&
                   kira_utf8_encoded_len(vectors[i].cp) == vectors[i].len &&
                   memcmp(buf, vectors[i].bytes, vectors[i].len) == 0);

        uint32_t dec_cp = 0U;
        size_t dec_len = 0U;
        rc = kira_utf8_decode(buf, enc_len, &dec_cp, &dec_len);
        snprintf(label, sizeof(label), "Decode U+%04X round-trip", (unsigned)vectors[i].cp);
        check_cond(label,
                   rc == KIRA_UTF8_OK &&
                   dec_cp == vectors[i].cp &&
                   dec_len == vectors[i].len);
    }
}

static void test_encode_rejections(void) {
    uint8_t buf[4];
    size_t len = 99U;

    check_cond("Reject encode surrogate U+D800",
               kira_utf8_encode(0xD800U, buf, sizeof(buf), &len) == KIRA_UTF8_ERR_SURROGATE);
    check_cond("Reject encode surrogate U+DFFF",
               kira_utf8_encode(0xDFFFU, buf, sizeof(buf), &len) == KIRA_UTF8_ERR_SURROGATE);
    check_cond("Reject encode > U+10FFFF (0x110000)",
               kira_utf8_encode(0x110000U, buf, sizeof(buf), &len) == KIRA_UTF8_ERR_OUT_OF_RANGE);
    check_cond("Reject encode > U+10FFFF (0xFFFFFFFF)",
               kira_utf8_encode(0xFFFFFFFFU, buf, sizeof(buf), &len) == KIRA_UTF8_ERR_OUT_OF_RANGE);
    check_cond("Reject encode NULL out",
               kira_utf8_encode('A', NULL, 4U, &len) == KIRA_UTF8_ERR_ARGS);
    check_cond("Reject encode small buffer for 3-byte Devanagari",
               kira_utf8_encode(0x0905U, buf, 2U, &len) == KIRA_UTF8_ERR_BUFFER_SMALL);
    check_cond("encoded_len invalid surrogate returns 0",
               kira_utf8_encoded_len(0xD800U) == 0U && !kira_utf8_is_valid_codepoint(0xD800U));
    check_cond("encoded_len > U+10FFFF returns 0",
               kira_utf8_encoded_len(0x110000U) == 0U && !kira_utf8_is_valid_codepoint(0x110000U));
}

static void test_strict_validation_rejections(void) {
    /* Overlong 2-byte NUL: C0 80 */
    const uint8_t overlong_2a[] = { 0xC0U, 0x80U };
    /* Overlong 2-byte '/': C0 AF */
    const uint8_t overlong_2b[] = { 0xC0U, 0xAFU };
    /* Overlong 2-byte 0x7F: C1 BF */
    const uint8_t overlong_2c[] = { 0xC1U, 0xBFU };
    /* Overlong 3-byte NUL: E0 80 80 */
    const uint8_t overlong_3a[] = { 0xE0U, 0x80U, 0x80U };
    /* Overlong 3-byte 0x7FF: E0 9F BF */
    const uint8_t overlong_3b[] = { 0xE0U, 0x9FU, 0xBFU };
    /* Overlong 4-byte NUL: F0 80 80 80 */
    const uint8_t overlong_4a[] = { 0xF0U, 0x80U, 0x80U, 0x80U };
    /* Overlong 4-byte 0xFFFF: F0 8F BF BF */
    const uint8_t overlong_4b[] = { 0xF0U, 0x8FU, 0xBFU, 0xBFU };

    /* UTF-16 surrogates U+D800 (ED A0 80) and U+DFFF (ED BF BF) */
    const uint8_t surr_low[]  = { 0xEDU, 0xA0U, 0x80U };
    const uint8_t surr_high[] = { 0xEDU, 0xBFU, 0xBFU };

    /* Above U+10FFFF: F4 90 80 80 (U+110000) and F5 80 80 80 */
    const uint8_t above_max1[] = { 0xF4U, 0x90U, 0x80U, 0x80U };
    const uint8_t above_max2[] = { 0xF5U, 0x80U, 0x80U, 0x80U };

    /* Unexpected continuation byte & invalid bytes FE/FF */
    const uint8_t lone_cont[] = { 0x80U };
    const uint8_t bad_fe[]    = { 0xFEU };
    const uint8_t bad_ff[]    = { 0xFFU };

    /* Truncated sequences */
    const uint8_t trunc_2[] = { 0xC2U };
    const uint8_t trunc_3[] = { 0xE4U, 0xB8U };
    const uint8_t trunc_4[] = { 0xF0U, 0x9FU, 0x98U };

    /* Bad continuation byte */
    const uint8_t bad_cont[] = { 0xE4U, 0xB8U, 0x20U };

    size_t err_off = 999U;

    check_cond("Reject overlong 2-byte C0 80",
               kira_utf8_validate(overlong_2a, sizeof(overlong_2a), &err_off) == KIRA_UTF8_ERR_OVERLONG && err_off == 0U);
    check_cond("Reject overlong 2-byte C0 AF",
               kira_utf8_validate(overlong_2b, sizeof(overlong_2b), &err_off) == KIRA_UTF8_ERR_OVERLONG);
    check_cond("Reject overlong 2-byte C1 BF",
               kira_utf8_validate(overlong_2c, sizeof(overlong_2c), &err_off) == KIRA_UTF8_ERR_OVERLONG);
    check_cond("Reject overlong 3-byte E0 80 80",
               kira_utf8_validate(overlong_3a, sizeof(overlong_3a), &err_off) == KIRA_UTF8_ERR_OVERLONG);
    check_cond("Reject overlong 3-byte E0 9F BF",
               kira_utf8_validate(overlong_3b, sizeof(overlong_3b), &err_off) == KIRA_UTF8_ERR_OVERLONG);
    check_cond("Reject overlong 4-byte F0 80 80 80",
               kira_utf8_validate(overlong_4a, sizeof(overlong_4a), &err_off) == KIRA_UTF8_ERR_OVERLONG);
    check_cond("Reject overlong 4-byte F0 8F BF BF",
               kira_utf8_validate(overlong_4b, sizeof(overlong_4b), &err_off) == KIRA_UTF8_ERR_OVERLONG);

    check_cond("Reject surrogate U+D800",
               kira_utf8_validate(surr_low, sizeof(surr_low), &err_off) == KIRA_UTF8_ERR_SURROGATE);
    check_cond("Reject surrogate U+DFFF",
               kira_utf8_validate(surr_high, sizeof(surr_high), &err_off) == KIRA_UTF8_ERR_SURROGATE);

    check_cond("Reject > U+10FFFF (F4 90 80 80)",
               kira_utf8_validate(above_max1, sizeof(above_max1), &err_off) == KIRA_UTF8_ERR_OUT_OF_RANGE);
    check_cond("Reject invalid lead F5",
               kira_utf8_validate(above_max2, sizeof(above_max2), &err_off) == KIRA_UTF8_ERR_INVALID_LEAD);

    check_cond("Reject lone continuation 0x80",
               kira_utf8_validate(lone_cont, sizeof(lone_cont), &err_off) == KIRA_UTF8_ERR_INVALID_LEAD);
    check_cond("Reject 0xFE",
               kira_utf8_validate(bad_fe, sizeof(bad_fe), &err_off) == KIRA_UTF8_ERR_INVALID_LEAD);
    check_cond("Reject 0xFF",
               kira_utf8_validate(bad_ff, sizeof(bad_ff), &err_off) == KIRA_UTF8_ERR_INVALID_LEAD);

    check_cond("Reject truncated 2-byte",
               kira_utf8_validate(trunc_2, sizeof(trunc_2), &err_off) == KIRA_UTF8_ERR_TRUNCATED);
    check_cond("Reject truncated 3-byte",
               kira_utf8_validate(trunc_3, sizeof(trunc_3), &err_off) == KIRA_UTF8_ERR_TRUNCATED);
    check_cond("Reject truncated 4-byte",
               kira_utf8_validate(trunc_4, sizeof(trunc_4), &err_off) == KIRA_UTF8_ERR_TRUNCATED);
    check_cond("Reject bad continuation byte",
               kira_utf8_validate(bad_cont, sizeof(bad_cont), &err_off) == KIRA_UTF8_ERR_INVALID_CONT);

    /* Error offset mid-string */
    const uint8_t mid_err[] = { 'K', 'i', 'r', 'a', 0xEDU, 0xA0U, 0x80U, '!' };
    err_off = 0U;
    check_cond("Validate reports exact mid-string error offset",
               kira_utf8_validate(mid_err, sizeof(mid_err), &err_off) == KIRA_UTF8_ERR_SURROGATE &&
               err_off == 4U);

    /* Empty buffer is valid */
    check_cond("Empty buffer validates OK",
               kira_utf8_validate(NULL, 0U, NULL) == KIRA_UTF8_OK);
}

static void test_multilingual_count_and_width(void) {
    /* 1. Pure Latin ASCII */
    const char *latin = "KiraOS v1.6";
    size_t count = 0U, width = 0U;
    check_cond("Latin count == 11",
               kira_utf8_count_codepoints((const uint8_t *)latin, strlen(latin), &count) == KIRA_UTF8_OK &&
               count == 11U);
    check_cond("Latin width == 11",
               kira_utf8_str_width((const uint8_t *)latin, strlen(latin), &width) == KIRA_UTF8_OK &&
               width == 11U);

    /*
     * 2. Hindi Devanagari: "नमस्ते"
     *   न (U+0928, w=1) + म (U+092E, w=1) + स (U+0938, w=1)
     *   + ् (U+094D virama, w=0) + त (U+0924, w=1) + े (U+0947 matra E, w=0)
     *   => 18 bytes, 6 codepoints, 4 display columns.
     */
    const uint8_t namaste[] = {
        0xE0U, 0xA4U, 0xA8U, /* न U+0928 */
        0xE0U, 0xA4U, 0xAEU, /* म U+092E */
        0xE0U, 0xA4U, 0xB8U, /* स U+0938 */
        0xE0U, 0xA5U, 0x8DU, /* ् U+094D (Mn, width 0) */
        0xE0U, 0xA4U, 0xA4U, /* त U+0924 */
        0xE0U, 0xA5U, 0x87U  /* े U+0947 (Mn, width 0) */
    };
    check_cond("Hindi 'नमस्ते' valid UTF-8",
               kira_utf8_validate(namaste, sizeof(namaste), NULL) == KIRA_UTF8_OK);
    check_cond("Hindi 'नमस्ते' codepoint count == 6",
               kira_utf8_count_codepoints(namaste, sizeof(namaste), &count) == KIRA_UTF8_OK &&
               count == 6U);
    check_cond("Hindi 'नमस्ते' display width == 4",
               kira_utf8_str_width(namaste, sizeof(namaste), &width) == KIRA_UTF8_OK &&
               width == 4U);

    /*
     * 3. Hindi Devanagari with spacing matras: "भारत"
     *   भ (U+092D, w=1) + ा (U+093E, w=1) + र (U+0930, w=1) + त (U+0924, w=1)
     *   => 12 bytes, 4 codepoints, 4 display columns.
     */
    const uint8_t bharat[] = {
        0xE0U, 0xA4U, 0xADU, /* भ U+092D */
        0xE0U, 0xA4U, 0xBEU, /* ा U+093E (Mc, width 1) */
        0xE0U, 0xA4U, 0xB0U, /* र U+0930 */
        0xE0U, 0xA4U, 0xA4U  /* त U+0924 */
    };
    check_cond("Hindi 'भारत' codepoint count == 4 & width == 4",
               kira_utf8_count_codepoints(bharat, sizeof(bharat), &count) == KIRA_UTF8_OK &&
               count == 4U &&
               kira_utf8_str_width(bharat, sizeof(bharat), &width) == KIRA_UTF8_OK &&
               width == 4U);

    /* Devanagari script classifier & individual cp widths */
    check_cond("Devanagari classifier & mark widths",
               kira_utf8_is_devanagari(0x0905U) &&
               kira_utf8_is_devanagari(0x094DU) &&
               !kira_utf8_is_devanagari('A') &&
               kira_utf8_cp_width(0x0902U) == 0 && /* Anusvara */
               kira_utf8_cp_width(0x093CU) == 0 && /* Nukta */
               kira_utf8_cp_width(0x094DU) == 0 && /* Virama */
               kira_utf8_cp_width(0x093EU) == 1 && /* AA spacing sign */
               kira_utf8_cp_width(0x0915U) == 1);  /* KA */

    /*
     * 4. Wide CJK: "中文日本語" (5 ideographs -> 15 bytes, 5 codepoints, 10 columns)
     */
    const uint8_t cjk[] = {
        0xE4U, 0xB8U, 0xADU, /* 中 U+4E2D */
        0xE6U, 0x96U, 0x87U, /* 文 U+6587 */
        0xE6U, 0x97U, 0xA5U, /* 日 U+65E5 */
        0xE6U, 0x9CU, 0xACU, /* 本 U+672C */
        0xE8U, 0xAAU, 0x9EU  /* 語 U+8A9E */
    };
    check_cond("CJK '中文日本語' count == 5 & width == 10",
               kira_utf8_count_codepoints(cjk, sizeof(cjk), &count) == KIRA_UTF8_OK &&
               count == 5U &&
               kira_utf8_str_width(cjk, sizeof(cjk), &width) == KIRA_UTF8_OK &&
               width == 10U);
    check_cond("CJK classifier & fullwidth/Hangul widths",
               kira_utf8_is_cjk_wide(0x4E2DU) &&
               kira_utf8_cp_width(0xAC00U) == 2 && /* Hangul Ga */
               kira_utf8_cp_width(0xFF21U) == 2 && /* Fullwidth 'A' */
               kira_utf8_cp_width(0x1F600U) == 2 && /* Emoji */
               kira_utf8_cp_width(0x001BU) == -1 && /* ESC control */
               kira_utf8_cp_width(0x0000U) == 0);   /* NUL */

    /*
     * 5. Mixed Latin + Hindi + CJK: "Hi " (3) + "नमस्ते" (4) + " " (1) + "中文" (4) = 12 cols
     */
    uint8_t mixed[64];
    size_t mlen = 0U;
    memcpy(mixed + mlen, "Hi ", 3U); mlen += 3U;
    memcpy(mixed + mlen, namaste, sizeof(namaste)); mlen += sizeof(namaste);
    mixed[mlen++] = ' ';
    memcpy(mixed + mlen, cjk, 6U); mlen += 6U; /* 中文 */

    check_cond("Mixed Latin+Hindi+CJK count == 12 & width == 12",
               kira_utf8_count_codepoints(mixed, mlen, &count) == KIRA_UTF8_OK &&
               count == 12U &&
               kira_utf8_str_width(mixed, mlen, &width) == KIRA_UTF8_OK &&
               width == 12U);
}

static void test_safe_truncation(void) {
    /* "A中B" = 'A'(1B, 1c) + '中'(3B, 2c) + 'B'(1B, 1c) => 5 bytes, 4 cols */
    const uint8_t s[] = { 'A', 0xE4U, 0xB8U, 0xADU, 'B' };
    uint8_t out[16];
    size_t out_len = 0U;
    size_t out_cols = 0U;

    /* Truncate to 2 bytes: '中' starts at offset 1 and needs 3 bytes -> must stop at 1 byte ("A") */
    check_cond("Truncate bytes=2 never splits 3-byte CJK",
               kira_utf8_truncate_bytes(s, sizeof(s), 2U, out, sizeof(out), &out_len) == KIRA_UTF8_OK &&
               out_len == 1U && strcmp((const char *)out, "A") == 0 &&
               kira_utf8_validate(out, out_len, NULL) == KIRA_UTF8_OK);

    /* Truncate to 3 bytes: still cannot fit '中' (needs 4 total) -> stays "A" */
    check_cond("Truncate bytes=3 still keeps boundary at 1 byte",
               kira_utf8_truncate_bytes(s, sizeof(s), 3U, out, sizeof(out), &out_len) == KIRA_UTF8_OK &&
               out_len == 1U && strcmp((const char *)out, "A") == 0);

    /* Truncate to 4 bytes: fits "A中" exactly */
    check_cond("Truncate bytes=4 keeps 'A中'",
               kira_utf8_truncate_bytes(s, sizeof(s), 4U, out, sizeof(out), &out_len) == KIRA_UTF8_OK &&
               out_len == 4U && memcmp(out, s, 4U) == 0 && out[4] == '\0');

    /* Truncate by width: max_cols=2 cannot fit 'A'(1)+'中'(2)=3 -> stops at "A" (1 col) */
    check_cond("Truncate width=2 stops before wide CJK (1 col)",
               kira_utf8_truncate_width(s, sizeof(s), 2U, out, sizeof(out), &out_len, &out_cols) == KIRA_UTF8_OK &&
               out_len == 1U && out_cols == 1U && strcmp((const char *)out, "A") == 0);

    /* Truncate by width: max_cols=3 fits "A中" (3 cols, 4 bytes) */
    check_cond("Truncate width=3 fits 'A中' (3 cols, 4 bytes)",
               kira_utf8_truncate_width(s, sizeof(s), 3U, out, sizeof(out), &out_len, &out_cols) == KIRA_UTF8_OK &&
               out_len == 4U && out_cols == 3U && memcmp(out, s, 4U) == 0 && out[4] == '\0');

    /* Truncate Hindi "नमस्ते" (4 cols) to 3 cols: न(1)+म(1)+स(1)+्(0) = 12 bytes, 3 cols */
    const uint8_t namaste[] = {
        0xE0U, 0xA4U, 0xA8U,
        0xE0U, 0xA4U, 0xAEU,
        0xE0U, 0xA4U, 0xB8U,
        0xE0U, 0xA5U, 0x8DU,
        0xE0U, 0xA4U, 0xA4U,
        0xE0U, 0xA5U, 0x87U
    };
    check_cond("Truncate Hindi 'नमस्ते' to 3 cols preserves virama & valid UTF-8",
               kira_utf8_truncate_width(namaste, sizeof(namaste), 3U, out, sizeof(out), &out_len, &out_cols) == KIRA_UTF8_OK &&
               out_cols == 3U && out_len == 12U &&
               kira_utf8_validate(out, out_len, NULL) == KIRA_UTF8_OK);

    /* Truncate width=0 returns empty string */
    check_cond("Truncate width=0 returns empty string",
               kira_utf8_truncate_width(s, sizeof(s), 0U, out, sizeof(out), &out_len, &out_cols) == KIRA_UTF8_OK &&
               out_len == 0U && out_cols == 0U && out[0] == '\0');

    /* Measurement mode (dst == NULL) */
    check_cond("Truncate bytes measurement mode (dst == NULL)",
               kira_utf8_truncate_bytes(s, sizeof(s), 4U, NULL, 0U, &out_len) == KIRA_UTF8_OK &&
               out_len == 4U);

    /* Reject malformed UTF-8 during truncation */
    const uint8_t bad[] = { 'A', 0xFFU, 'B' };
    check_cond("Truncate rejects malformed UTF-8",
               kira_utf8_truncate_bytes(bad, sizeof(bad), 3U, out, sizeof(out), &out_len) == KIRA_UTF8_ERR_INVALID_LEAD);
}

int main(void) {
    printf("=== KiraOS v1.6.0 RFC 3629 UTF-8 & Display-Width Test Suite ===\n");

    test_encode_decode_boundaries();
    test_encode_rejections();
    test_strict_validation_rejections();
    test_multilingual_count_and_width();
    test_safe_truncation();

    printf("=== Summary: %d/%d tests passed ===\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
