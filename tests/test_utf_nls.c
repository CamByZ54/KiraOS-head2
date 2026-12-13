/*
 * Unit tests for KiraOS strict Unicode (UTF-8 / UTF-16LE) & Cross-OS
 * Filename Canonicalizer (include/kira_utf_nls.h, src/common/kira_utf_nls.c).
 */

#include "kira_utf_nls.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void test_overlong_and_range_rejection(void)
{
    /* 2-byte overlongs: '/' (U+002F) and U+007F */
    static const uint8_t ov2_a[] = { 0xC0U, 0xAFU };
    static const uint8_t ov2_b[] = { 0xC1U, 0xBFU };
    /* 3-byte overlongs: U+002F and U+07FF */
    static const uint8_t ov3_a[] = { 0xE0U, 0x80U, 0xAFU };
    static const uint8_t ov3_b[] = { 0xE0U, 0x9FU, 0xBFU };
    /* 4-byte overlongs: U+002F and U+FFFF */
    static const uint8_t ov4_a[] = { 0xF0U, 0x80U, 0x80U, 0xAFU };
    static const uint8_t ov4_b[] = { 0xF0U, 0x8FU, 0xBFU, 0xBFU };
    /* > U+10FFFF and invalid lead bytes */
    static const uint8_t oor_a[] = { 0xF4U, 0x90U, 0x80U, 0x80U };
    static const uint8_t oor_b[] = { 0xF5U, 0x80U, 0x80U, 0x80U };
    static const uint8_t bad_l[] = { 0xFEU };
    static const uint8_t bad_c[] = { 'a', 'b', 0x80U, 'c' };
    size_t err_off = 999U;

    CHECK(kira_utf_validate_strict(ov2_a, sizeof(ov2_a), &err_off) == KIRA_UTF_ERR_OVERLONG && err_off == 0U,
          "reject 2-byte overlong 0xC0 0xAF");
    CHECK(kira_utf_validate_strict(ov2_b, sizeof(ov2_b), &err_off) == KIRA_UTF_ERR_OVERLONG && err_off == 0U,
          "reject 2-byte overlong 0xC1 0xBF");
    CHECK(kira_utf_validate_strict(ov3_a, sizeof(ov3_a), &err_off) == KIRA_UTF_ERR_OVERLONG && err_off == 0U,
          "reject 3-byte overlong 0xE0 0x80 0xAF");
    CHECK(kira_utf_validate_strict(ov3_b, sizeof(ov3_b), &err_off) == KIRA_UTF_ERR_OVERLONG && err_off == 0U,
          "reject 3-byte overlong 0xE0 0x9F 0xBF");
    CHECK(kira_utf_validate_strict(ov4_a, sizeof(ov4_a), &err_off) == KIRA_UTF_ERR_OVERLONG && err_off == 0U,
          "reject 4-byte overlong 0xF0 0x80 0x80 0xAF");
    CHECK(kira_utf_validate_strict(ov4_b, sizeof(ov4_b), &err_off) == KIRA_UTF_ERR_OVERLONG && err_off == 0U,
          "reject 4-byte overlong 0xF0 0x8F 0xBF 0xBF");
    CHECK(kira_utf_validate_strict(oor_a, sizeof(oor_a), &err_off) == KIRA_UTF_ERR_OUT_OF_RANGE && err_off == 0U,
          "reject > U+10FFFF (0xF4 0x90 0x80 0x80)");
    CHECK(kira_utf_validate_strict(oor_b, sizeof(oor_b), &err_off) == KIRA_UTF_ERR_OUT_OF_RANGE && err_off == 0U,
          "reject > U+10FFFF lead 0xF5");
    CHECK(kira_utf_validate_strict(bad_l, sizeof(bad_l), &err_off) == KIRA_UTF_ERR_INVALID_LEAD && err_off == 0U,
          "reject invalid lead 0xFE");
    CHECK(kira_utf_validate_strict(bad_c, sizeof(bad_c), &err_off) == KIRA_UTF_ERR_INVALID_CONT && err_off == 2U,
          "reject stray continuation byte with exact offset");

    /* Valid boundary scalars: U+0000, U+007F, U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+10FFFF */
    static const uint8_t valid_bounds[] = {
        0x00U, 0x7FU,
        0xC2U, 0x80U,
        0xDFU, 0xBFU,
        0xE0U, 0xA0U, 0x80U,
        0xEDU, 0x9FU, 0xBFU,
        0xEEU, 0x80U, 0x80U,
        0xF4U, 0x8FU, 0xBFU, 0xBFU
    };
    CHECK(kira_utf_validate_strict(valid_bounds, sizeof(valid_bounds), NULL) == KIRA_UTF_OK,
          "accept all valid RFC 3629 boundary scalars");

    /* Long ASCII fast-path (> 16 bytes) */
    static const uint8_t ascii_long[] = "KiraOS_SWAR_ASCII_Validation_Path_OK_1234567890";
    CHECK(kira_utf_validate_strict(ascii_long, sizeof(ascii_long) - 1U, NULL) == KIRA_UTF_OK,
          "accept long ASCII via SWAR fast path");
}

static void test_surrogate_rejection(void)
{
    static const uint8_t s_d800[] = { 0xEDU, 0xA0U, 0x80U };
    static const uint8_t s_dbff[] = { 0xEDU, 0xAFU, 0xBFU };
    static const uint8_t s_dc00[] = { 0xEDU, 0xB0U, 0x80U };
    static const uint8_t s_dfff[] = { 0xEDU, 0xBFU, 0xBFU };
    uint8_t enc[8];
    size_t enc_len = 0U;

    CHECK(kira_utf_validate_strict(s_d800, sizeof(s_d800), NULL) == KIRA_UTF_ERR_SURROGATE,
          "reject UTF-8 surrogate U+D800");
    CHECK(kira_utf_validate_strict(s_dbff, sizeof(s_dbff), NULL) == KIRA_UTF_ERR_SURROGATE,
          "reject UTF-8 surrogate U+DBFF");
    CHECK(kira_utf_validate_strict(s_dc00, sizeof(s_dc00), NULL) == KIRA_UTF_ERR_SURROGATE,
          "reject UTF-8 surrogate U+DC00");
    CHECK(kira_utf_validate_strict(s_dfff, sizeof(s_dfff), NULL) == KIRA_UTF_ERR_SURROGATE,
          "reject UTF-8 surrogate U+DFFF");
    CHECK(kira_utf_encode_one(0xD800U, enc, sizeof(enc), &enc_len) == KIRA_UTF_ERR_SURROGATE,
          "reject encoding surrogate scalar U+D800");
    CHECK(kira_utf_encode_one(0x110000U, enc, sizeof(enc), &enc_len) == KIRA_UTF_ERR_OUT_OF_RANGE,
          "reject encoding scalar > U+10FFFF");
}

static void test_fffd_replacement_and_streaming_cursor(void)
{
    /*
     * Unicode §3.9 maximal subpart test:
     *   0xE2 0x82 (truncated valid 3-byte prefix) + 'A' -> 1x U+FFFD + 'A'
     *   0xED 0xA0 0x80 (surrogate) -> 3x U+FFFD (zero silent drops)
     *   0xF0 0x9F 0x9A (truncated 4-byte prefix at EOF) -> 1x U+FFFD
     */
    static const uint8_t mixed[] = {
        0xE2U, 0x82U, 'A',
        0xEDU, 0xA0U, 0x80U,
        0xF0U, 0x9FU, 0x9AU
    };
    uint8_t out[64];
    size_t out_len = 0U;
    size_t repl = 0U;

    CHECK(kira_utf_sanitize_utf8(mixed, sizeof(mixed),
                                 KIRA_UTF_ERR_REPLACE_FFFD,
                                 out, sizeof(out),
                                 &out_len, &repl) == KIRA_UTF_OK,
          "sanitize mixed ill-formed UTF-8 in REPLACE_FFFD mode");
    CHECK(repl == 5U, "exact Unicode §3.9 maximal-subpart replacement count (5)");
    CHECK(out_len == 16U, "5 * 3-byte U+FFFD + 1-byte 'A' = 16 bytes (zero silent drops)");
    CHECK(out[0] == 0xEFU && out[1] == 0xBFU && out[2] == 0xBDU && out[3] == 'A',
          "truncated 3-byte prefix replaced by single U+FFFD preserving following 'A'");
    CHECK(kira_utf_validate_strict(out, out_len, NULL) == KIRA_UTF_OK,
          "sanitized output is strictly valid RFC 3629 UTF-8");

    /* Stream the exact same buffer byte-by-byte through kira_utf_cursor_t */
    kira_utf_cursor_t cur;
    kira_utf_cursor_init(&cur, KIRA_UTF_ERR_REPLACE_FFFD);
    uint32_t cps[16];
    size_t total_cps = 0U;

    for (size_t i = 0U; i < sizeof(mixed); i++) {
        size_t got = 0U;
        size_t consumed = 0U;
        kira_utf_status_t st = kira_utf_cursor_feed(&cur, &mixed[i], 1U,
                                                    cps + total_cps,
                                                    16U - total_cps,
                                                    &got, &consumed);
        CHECK(st == KIRA_UTF_OK && consumed == 1U, "cursor byte-by-byte feed succeeds");
        total_cps += got;
    }
    size_t tail_got = 0U;
    CHECK(kira_utf_cursor_finish(&cur, cps + total_cps, 16U - total_cps, &tail_got) == KIRA_UTF_OK,
          "cursor finish flushes trailing truncated sequence");
    total_cps += tail_got;

    CHECK(total_cps == 6U &&
          cps[0] == 0xFFFDU && cps[1] == 'A' &&
          cps[2] == 0xFFFDU && cps[3] == 0xFFFDU &&
          cps[4] == 0xFFFDU && cps[5] == 0xFFFDU &&
          cur.errors == 5U,
          "streaming cursor matches Unicode §3.9 maximal-subpart semantics exactly");
}

static void test_utf16le_surrogate_pairs(void)
{
    /* Mixed string: "Hi" + Devanagari 'क' (U+0915) + Rocket '🚀' (U+1F680) + U+10FFFF */
    static const uint8_t u8_orig[] = {
        'H', 'i',
        0xE0U, 0xA4U, 0x95U,
        0xF0U, 0x9FU, 0x9AU, 0x80U,
        0xF4U, 0x8FU, 0xBFU, 0xBFU
    };
    uint8_t u16[64];
    size_t u16_len = 0U;
    uint8_t u8_rt[64];
    size_t u8_rt_len = 0U;

    CHECK(kira_utf8_to_utf16le(u8_orig, sizeof(u8_orig), KIRA_UTF_ERR_STRICT,
                               u16, sizeof(u16), &u16_len, NULL) == KIRA_UTF_OK,
          "UTF-8 to UTF-16LE strict encode");
    /* 2*2 + 2 + 4 + 4 = 14 bytes */
    CHECK(u16_len == 14U, "UTF-16LE encoded byte length matches BMP + 2 surrogate pairs");
    /* Verify U+1F680 surrogate pair: 0xD83D 0xDE80 in LE -> 3D D8 80 DE */
    CHECK(u16[6] == 0x3DU && u16[7] == 0xD8U && u16[8] == 0x80U && u16[9] == 0xDEU,
          "UTF-16LE surrogate pair encoding for U+1F680");
    /* Verify U+10FFFF surrogate pair: 0xDBFF 0xDFFF in LE -> FF DB FF DF */
    CHECK(u16[10] == 0xFFU && u16[11] == 0xDBU && u16[12] == 0xFFU && u16[13] == 0xDFU,
          "UTF-16LE surrogate pair encoding for U+10FFFF");

    CHECK(kira_utf16le_to_utf8(u16, u16_len, KIRA_UTF_ERR_STRICT,
                               u8_rt, sizeof(u8_rt), &u8_rt_len, NULL) == KIRA_UTF_OK,
          "UTF-16LE to UTF-8 strict decode");
    CHECK(u8_rt_len == sizeof(u8_orig) && memcmp(u8_rt, u8_orig, sizeof(u8_orig)) == 0,
          "UTF-8 <-> UTF-16LE round-trip bit-exact");

    /* Unpaired high surrogate followed by 'X', lone low surrogate, and odd trailing byte */
    static const uint8_t bad_u16_hi[]  = { 0x3DU, 0xD8U, 'X', 0x00U };
    static const uint8_t bad_u16_lo[]  = { 0x80U, 0xDEU };
    static const uint8_t bad_u16_odd[] = { 'A', 0x00U, 0x42U };
    size_t repl = 0U;

    CHECK(kira_utf16le_to_utf8(bad_u16_hi, sizeof(bad_u16_hi), KIRA_UTF_ERR_STRICT,
                               u8_rt, sizeof(u8_rt), &u8_rt_len, NULL) == KIRA_UTF_ERR_SURROGATE,
          "strict UTF-16LE rejects unpaired high surrogate");
    CHECK(kira_utf16le_to_utf8(bad_u16_lo, sizeof(bad_u16_lo), KIRA_UTF_ERR_STRICT,
                               u8_rt, sizeof(u8_rt), &u8_rt_len, NULL) == KIRA_UTF_ERR_SURROGATE,
          "strict UTF-16LE rejects lone low surrogate");
    CHECK(kira_utf16le_to_utf8(bad_u16_odd, sizeof(bad_u16_odd), KIRA_UTF_ERR_STRICT,
                               u8_rt, sizeof(u8_rt), &u8_rt_len, NULL) == KIRA_UTF_ERR_TRUNCATED,
          "strict UTF-16LE rejects odd trailing byte");

    CHECK(kira_utf16le_to_utf8(bad_u16_hi, sizeof(bad_u16_hi), KIRA_UTF_ERR_REPLACE_FFFD,
                               u8_rt, sizeof(u8_rt), &u8_rt_len, &repl) == KIRA_UTF_OK &&
          repl == 1U && u8_rt_len == 4U &&
          u8_rt[0] == 0xEFU && u8_rt[1] == 0xBFU && u8_rt[2] == 0xBDU && u8_rt[3] == 'X',
          "REPLACE_FFFD replaces unpaired high surrogate and preserves following 'X'");
}

static void test_devanagari_nukta_nfc_vs_nfd_hash(void)
{
    /* All 8 Devanagari nukta precomposed scalars U+0958..U+095F vs base + U+093C */
    static const struct {
        uint32_t pre;
        uint32_t base;
    } pairs[8] = {
        { 0x0958U, 0x0915U }, /* क़ <-> क + ़ */
        { 0x0959U, 0x0916U }, /* ख़ <-> ख + ़ */
        { 0x095AU, 0x0917U }, /* ग़ <-> ग + ़ */
        { 0x095BU, 0x091CU }, /* ज़ <-> ज + ़ */
        { 0x095CU, 0x0921U }, /* ड़ <-> ड + ़ */
        { 0x095DU, 0x0922U }, /* ढ़ <-> ढ + ़ */
        { 0x095EU, 0x092BU }, /* फ़ <-> फ + ़ */
        { 0x095FU, 0x092FU }  /* य़ <-> य + ़ */
    };

    for (size_t i = 0U; i < 8U; i++) {
        uint8_t pre_u8[8];
        uint8_t dec_u8[12];
        size_t pre_len = 0U, b_len = 0U, m_len = 0U;

        CHECK(kira_utf_encode_one(pairs[i].pre, pre_u8, sizeof(pre_u8), &pre_len) == KIRA_UTF_OK,
              "encode Devanagari precomposed nukta");
        CHECK(kira_utf_encode_one(pairs[i].base, dec_u8, sizeof(dec_u8), &b_len) == KIRA_UTF_OK,
              "encode Devanagari base consonant");
        CHECK(kira_utf_encode_one(0x093CU, dec_u8 + b_len, sizeof(dec_u8) - b_len, &m_len) == KIRA_UTF_OK,
              "encode Devanagari nukta U+093C");

        kira_fname_key_t k_pre, k_dec;
        CHECK(kira_utf_fname_fold(pre_u8, pre_len, KIRA_FNAME_POLICY_CROSS_OS, &k_pre) == KIRA_UTF_OK,
              "fold Devanagari precomposed filename");
        CHECK(kira_utf_fname_fold(dec_u8, b_len + m_len, KIRA_FNAME_POLICY_CROSS_OS, &k_dec) == KIRA_UTF_OK,
              "fold Devanagari decomposed filename");
        CHECK(k_pre.hash64 == k_dec.hash64 && kira_utf_fname_equal(&k_pre, &k_dec),
              "Devanagari NFC vs NFD produces identical folded bytes and hash64");
    }

    /* Full realistic Hindi filename: "क़िताब_फ़ाइल.txt" (precomposed vs decomposed) */
    static const uint8_t hindi_pre[] =
        "\xE0\xA5\x98\xE0\xA4\xBF\xE0\xA4\xA4\xE0\xA4\xBE\xE0\xA4\xAC_"
        "\xE0\xA5\x9E\xE0\xA4\xBE\xE0\xA4\x87\xE0\xA4\xB2.TXT";
    static const uint8_t hindi_dec[] =
        "\xE0\xA4\x95\xE0\xA4\xBC\xE0\xA4\xBF\xE0\xA4\xA4\xE0\xA4\xBE\xE0\xA4\xAC_"
        "\xE0\xA4\xAB\xE0\xA4\xBC\xE0\xA4\xBE\xE0\xA4\x87\xE0\xA4\xB2.txt";
    kira_fname_key_t kh1, kh2;
    CHECK(kira_utf_fname_fold(hindi_pre, sizeof(hindi_pre) - 1U, KIRA_FNAME_POLICY_CROSS_OS, &kh1) == KIRA_UTF_OK &&
          kira_utf_fname_fold(hindi_dec, sizeof(hindi_dec) - 1U, KIRA_FNAME_POLICY_CROSS_OS, &kh2) == KIRA_UTF_OK &&
          kh1.hash64 == kh2.hash64 && kira_utf_fname_equal(&kh1, &kh2),
          "Hindi filename NFC/NFD + ASCII extension case converge to identical hash");
}

static void test_latin_norm_ccc_and_cross_os_fname(void)
{
    /* Latin NFC/NFD + casefold convergence: Café / Cafe\u0301 / CAFÉ */
    static const uint8_t cafe_nfc[]  = "Caf\xC3\xA9.pdf";
    static const uint8_t cafe_nfd[]  = "Cafe\xCC\x81.PDF";
    static const uint8_t cafe_up[]   = "CAF\xC3\x89.pdf";
    kira_fname_key_t kc1, kc2, kc3;

    CHECK(kira_utf_fname_fold(cafe_nfc, sizeof(cafe_nfc) - 1U, KIRA_FNAME_POLICY_APFS_CI, &kc1) == KIRA_UTF_OK &&
          kira_utf_fname_fold(cafe_nfd, sizeof(cafe_nfd) - 1U, KIRA_FNAME_POLICY_APFS_CI, &kc2) == KIRA_UTF_OK &&
          kira_utf_fname_fold(cafe_up,  sizeof(cafe_up)  - 1U, KIRA_FNAME_POLICY_APFS_CI, &kc3) == KIRA_UTF_OK,
          "fold Latin NFC/NFD/uppercase filenames");
    CHECK(kira_utf_fname_equal(&kc1, &kc2) && kira_utf_fname_equal(&kc2, &kc3),
          "APFS/CROSS_OS folds Café, Cafe+acute, and CAFÉ to identical key");

    /* 1-to-many case fold: ß (U+00DF) -> ss */
    static const uint8_t sz_low[] = "stra\xC3\x9F" "e.txt";
    static const uint8_t sz_up[]  = "STRASSE.TXT";
    kira_fname_key_t ks1, ks2;
    CHECK(kira_utf_fname_fold(sz_low, sizeof(sz_low) - 1U, KIRA_FNAME_POLICY_CROSS_OS, &ks1) == KIRA_UTF_OK &&
          kira_utf_fname_fold(sz_up,  sizeof(sz_up)  - 1U, KIRA_FNAME_POLICY_CROSS_OS, &ks2) == KIRA_UTF_OK &&
          kira_utf_fname_equal(&ks1, &ks2),
          "1-to-many case fold ß -> ss matches STRASSE");

    /* CCC canonical reordering: 'a' + acute(230) + dot_below(220) == 'a' + dot_below(220) + acute(230) */
    static const uint8_t ccc_a[] = { 'a', 0xCCU, 0x81U, 0xCCU, 0xA3U };
    static const uint8_t ccc_b[] = { 'a', 0xCCU, 0xA3U, 0xCCU, 0x81U };
    uint8_t nfd_a[32], nfd_b[32];
    size_t len_a = 0U, len_b = 0U;
    CHECK(kira_utf_normalize(ccc_a, sizeof(ccc_a), KIRA_UTF_NORM_NFD,
                             KIRA_UTF_NORM_FLAG_STRICT_MARKS, nfd_a, sizeof(nfd_a), &len_a) == KIRA_UTF_OK &&
          kira_utf_normalize(ccc_b, sizeof(ccc_b), KIRA_UTF_NORM_NFD,
                             KIRA_UTF_NORM_FLAG_STRICT_MARKS, nfd_b, sizeof(nfd_b), &len_b) == KIRA_UTF_OK &&
          len_a == len_b && memcmp(nfd_a, nfd_b, len_a) == 0,
          "CCC canonical ordering sorts dot_below (220) before acute (230)");

    /* Cross-OS path security rejections */
    kira_fname_key_t bad_k;
    static const uint8_t dotdot[]      = "..";
    static const uint8_t fullwidth_sl[] = "etc\xEF\xBC\x8Fpasswd"; /* U+FF0F */
    static const uint8_t win_con[]     = "CON.txt";
    static const uint8_t bidi_rlo[]    = "invoice\xE2\x80\xAEgpj.exe"; /* U+202E */

    CHECK(kira_utf_fname_fold(dotdot, 2U, KIRA_FNAME_POLICY_CROSS_OS, &bad_k) == KIRA_UTF_ERR_UNSAFE_PATH &&
          (bad_k.flags & KIRA_FNAME_FLAG_TRAVERSAL) != 0U,
          "reject '..' traversal");
    CHECK(kira_utf_fname_fold(fullwidth_sl, sizeof(fullwidth_sl) - 1U, KIRA_FNAME_POLICY_CROSS_OS, &bad_k) == KIRA_UTF_ERR_UNSAFE_PATH &&
          (bad_k.flags & KIRA_FNAME_FLAG_CONFUSABLE_SEP) != 0U,
          "reject fullwidth slash best-fit smuggling (U+FF0F)");
    CHECK(kira_utf_fname_fold(win_con, sizeof(win_con) - 1U, KIRA_FNAME_POLICY_CROSS_OS, &bad_k) == KIRA_UTF_ERR_UNSAFE_PATH &&
          (bad_k.flags & KIRA_FNAME_FLAG_WIN_RESERVED) != 0U,
          "reject Windows reserved device name CON.txt");
    CHECK(kira_utf_fname_fold(bidi_rlo, sizeof(bidi_rlo) - 1U, KIRA_FNAME_POLICY_CROSS_OS, &bad_k) == KIRA_UTF_ERR_UNSAFE_PATH &&
          (bad_k.flags & KIRA_FNAME_FLAG_BIDI_SPOOF) != 0U,
          "reject BiDi RLO extension spoofing (U+202E)");
}

static void test_combining_mark_flood_safety(void)
{
    /* Exactly 32 combining marks: allowed in STRICT_MARKS mode */
    uint8_t ok32[1U + 32U * 2U];
    ok32[0] = 'x';
    for (size_t i = 0U; i < 32U; i++) {
        ok32[1U + i * 2U]      = 0xCCU;
        ok32[1U + i * 2U + 1U] = 0x81U; /* U+0301 */
    }
    uint8_t out_small[128];
    size_t out_len = 0U;
    CHECK(kira_utf_normalize(ok32, sizeof(ok32), KIRA_UTF_NORM_NFD,
                             KIRA_UTF_NORM_FLAG_STRICT_MARKS,
                             out_small, sizeof(out_small), &out_len) == KIRA_UTF_OK &&
          out_len == sizeof(ok32),
          "exactly 32 combining marks accepted within Stream-Safe stack bound");

    /* 33 combining marks: rejected in STRICT_MARKS mode and in fname_fold */
    uint8_t flood33[1U + 33U * 2U];
    flood33[0] = 'x';
    for (size_t i = 0U; i < 33U; i++) {
        flood33[1U + i * 2U]      = 0xCCU;
        flood33[1U + i * 2U + 1U] = 0x81U;
    }
    CHECK(kira_utf_normalize(flood33, sizeof(flood33), KIRA_UTF_NORM_NFC,
                             KIRA_UTF_NORM_FLAG_STRICT_MARKS,
                             out_small, sizeof(out_small), &out_len) == KIRA_UTF_ERR_MARK_FLOOD,
          "33 combining marks rejected with KIRA_UTF_ERR_MARK_FLOOD");

    kira_fname_key_t fk;
    CHECK(kira_utf_fname_fold(flood33, sizeof(flood33), KIRA_FNAME_POLICY_CROSS_OS, &fk) == KIRA_UTF_ERR_MARK_FLOOD &&
          (fk.flags & KIRA_FNAME_FLAG_MARK_FLOOD) != 0U,
          "filename canonicalizer rejects combining-mark flood safely");

    /* 120 combining marks in STREAM_SAFE mode: inserts U+034F (CGJ) every 30 marks */
    uint8_t flood120[1U + 120U * 2U];
    flood120[0] = 'z';
    for (size_t i = 0U; i < 120U; i++) {
        flood120[1U + i * 2U]      = 0xCCU;
        flood120[1U + i * 2U + 1U] = 0x81U;
    }
    uint8_t ss_out[512];
    size_t ss_len = 0U;
    CHECK(kira_utf_normalize(flood120, sizeof(flood120), KIRA_UTF_NORM_NFD,
                             KIRA_UTF_NORM_FLAG_STREAM_SAFE,
                             ss_out, sizeof(ss_out), &ss_len) == KIRA_UTF_OK,
          "120-mark flood handled in O(1) stack space via STREAM_SAFE CGJ insertion");
    /* 120 marks -> 3 CGJ insertions (at 30, 60, 90) -> 1 + 120*2 + 3*2 = 247 bytes */
    CHECK(ss_len == 247U && kira_utf_validate_strict(ss_out, ss_len, NULL) == KIRA_UTF_OK,
          "STREAM_SAFE output inserts 3 CGJ scalars and remains valid UTF-8");
}

int main(void)
{
    test_overlong_and_range_rejection();
    test_surrogate_rejection();
    test_fffd_replacement_and_streaming_cursor();
    test_utf16le_surrogate_pairs();
    test_devanagari_nukta_nfc_vs_nfd_hash();
    test_latin_norm_ccc_and_cross_os_fname();
    test_combining_mark_flood_safety();

    CHECK(kira_utf_nls_selftest() == 0, "built-in kira_utf_nls_selftest() passes");

    printf("test_utf_nls: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
