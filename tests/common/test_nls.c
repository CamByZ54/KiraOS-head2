/*
 * KiraOS v0.1.0-alpha — Unit Tests for Kira-Akshara libkiranls (RFC-W27-T2 N50)
 */

#include "kira_nls.h"

#include <errno.h>
#include <stdio.h>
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

static void test_strict_utf8_rejection(void)
{
    kira_sec_skel_t sk;
    kira_dual_key_t dk;

    /* UTF-16 surrogates: U+D800 (ED A0 80) and U+DFFF (ED BF BF) */
    const char surr_lo[3] = { (char)0xED, (char)0xA0, (char)0x80 };
    const char surr_hi[3] = { (char)0xED, (char)0xBF, (char)0xBF };
    CHECK(kira_nls_sec_skeleton(surr_lo, sizeof(surr_lo), &sk) == -EILSEQ,
          "reject U+D800 surrogate");
    CHECK((sk.sec_flags & KIRA_SEC_ILL_UTF8) != 0U, "flag KIRA_SEC_ILL_UTF8 on U+D800");
    CHECK(kira_nls_sec_skeleton(surr_hi, sizeof(surr_hi), &sk) == -EILSEQ,
          "reject U+DFFF surrogate");
    CHECK((sk.sec_flags & KIRA_SEC_ILL_UTF8) != 0U, "flag KIRA_SEC_ILL_UTF8 on U+DFFF");

    /* Overlong encodings: 2-byte C0 AF, 3-byte E0 80 AF, 4-byte F0 80 80 AF */
    const char ol2[2] = { (char)0xC0, (char)0xAF };
    const char ol3[3] = { (char)0xE0, (char)0x80, (char)0xAF };
    const char ol4[4] = { (char)0xF0, (char)0x80, (char)0x80, (char)0xAF };
    CHECK(kira_nls_sec_skeleton(ol2, sizeof(ol2), &sk) == -EILSEQ, "reject overlong C0 AF");
    CHECK((sk.sec_flags & KIRA_SEC_ILL_UTF8) != 0U, "flag KIRA_SEC_ILL_UTF8 on C0 AF");
    CHECK(kira_nls_sec_skeleton(ol3, sizeof(ol3), &sk) == -EILSEQ, "reject overlong E0 80 AF");
    CHECK(kira_nls_sec_skeleton(ol4, sizeof(ol4), &sk) == -EILSEQ, "reject overlong F0 80 80 AF");

    /* > U+10FFFF: F4 90 80 80 (U+110000) and invalid lead F5 */
    const char hi1[4] = { (char)0xF4, (char)0x90, (char)0x80, (char)0x80 };
    const char hi2[4] = { (char)0xF5, (char)0x80, (char)0x80, (char)0x80 };
    CHECK(kira_nls_sec_skeleton(hi1, sizeof(hi1), &sk) == -EILSEQ, "reject U+110000");
    CHECK((sk.sec_flags & KIRA_SEC_ILL_UTF8) != 0U, "flag KIRA_SEC_ILL_UTF8 on U+110000");
    CHECK(kira_nls_sec_skeleton(hi2, sizeof(hi2), &sk) == -EILSEQ, "reject F5 lead byte");

    /* Truncated multi-byte sequence and stray continuation byte */
    const char trunc[2] = { (char)0xE2, (char)0x82 };
    const char stray[1] = { (char)0x80 };
    CHECK(kira_nls_sec_skeleton(trunc, sizeof(trunc), &sk) == -EILSEQ, "reject truncated UTF-8");
    CHECK(kira_nls_sec_skeleton(stray, sizeof(stray), &sk) == -EILSEQ, "reject stray continuation");

    /* Dual key also enforces strict UTF-8 */
    CHECK(kira_nls_dual_key(ol2, sizeof(ol2), &dk) == -EILSEQ, "dual_key rejects overlong");
    CHECK((dk.sec_flags & KIRA_SEC_ILL_UTF8) != 0U, "dual_key flags KIRA_SEC_ILL_UTF8");
}

static void test_bidi_and_tag_stripping(void)
{
    kira_sec_skel_t sk;

    /* BiDi RLO (U+202E = E2 80 AE) + LRI (U+2066 = E2 81 A6) + PDI (U+2069 = E2 81 A9) */
    /* + Tag watermarks U+E0001 (F3 A0 80 81) and U+E007F (F3 A0 81 BF) */
    const char s[] =
        "File" "\xE2\x80\xAE" "Name" "\xE2\x81\xA6" "\xF3\xA0\x80\x81"
        ".TXT" "\xF3\xA0\x81\xBF" "\xE2\x81\xA9";

    CHECK(kira_nls_sec_skeleton(s, sizeof(s) - 1U, &sk) == 0, "BiDi + Tag stripping succeeds");
    CHECK((sk.sec_flags & KIRA_SEC_BIDI) != 0U, "KIRA_SEC_BIDI flag set");
    CHECK((sk.sec_flags & KIRA_SEC_TAG_WM) != 0U, "KIRA_SEC_TAG_WM flag set");
    CHECK((sk.sec_flags & KIRA_SEC_HOMOGLYPH) == 0U, "no false homoglyph flag");
    CHECK(sk.len == 12U && memcmp(sk.bytes, "filename.txt", 12U) == 0,
          "BiDi+Tag stripped and ASCII lowercased to filename.txt");
}

static void test_homoglyph_folding(void)
{
    kira_sec_skel_t sk;

    /* Cyrillic а(0430) е(0435) о(043E) р(0440) с(0441) х(0445) і(0456) */
    const char cyr[] =
        "\xD0\xB0" "\xD0\xB5" "\xD0\xBE" "\xD1\x80" "\xD1\x81" "\xD1\x85" "\xD1\x96";
    CHECK(kira_nls_sec_skeleton(cyr, sizeof(cyr) - 1U, &sk) == 0, "Cyrillic homoglyph fold succeeds");
    CHECK((sk.sec_flags & KIRA_SEC_HOMOGLYPH) != 0U, "KIRA_SEC_HOMOGLYPH flag set");
    CHECK(sk.len == 7U && memcmp(sk.bytes, "aeopcxi", 7U) == 0,
          "Cyrillic confusables fold to aeopcxi");

    /* Mixed Cyrillic 'а' in "pаypаl" -> "paypal" */
    const char spoof[] = "P\xD0\xB0yP\xD0\xB0l";
    CHECK(kira_nls_sec_skeleton(spoof, sizeof(spoof) - 1U, &sk) == 0, "spoofed paypal folds");
    CHECK((sk.sec_flags & KIRA_SEC_HOMOGLYPH) != 0U, "spoofed paypal flags homoglyph");
    CHECK(sk.len == 6U && memcmp(sk.bytes, "paypal", 6U) == 0, "spoofed paypal == paypal");

    /* Greek ο(03BF) α(03B1) -> oa */
    const char greek[] = "\xCE\xBF\xCE\xB1";
    CHECK(kira_nls_sec_skeleton(greek, sizeof(greek) - 1U, &sk) == 0, "Greek homoglyph fold succeeds");
    CHECK((sk.sec_flags & KIRA_SEC_HOMOGLYPH) != 0U, "Greek sets homoglyph flag");
    CHECK(sk.len == 2U && memcmp(sk.bytes, "oa", 2U) == 0, "Greek οα folds to oa");
}

static void test_dual_key_devanagari_latin(void)
{
    kira_dual_key_t dk_deva;
    kira_dual_key_t dk_latn;
    kira_dual_key_t dk_zwj;

    /* "नमस्ते" == "namaste" */
    const char namaste_hi[] =
        "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87";
    const char namaste_en[] = "namaste";

    CHECK(kira_nls_dual_key(namaste_hi, sizeof(namaste_hi) - 1U, &dk_deva) == 0,
          "dual_key Devanagari namaste");
    CHECK(kira_nls_dual_key(namaste_en, sizeof(namaste_en) - 1U, &dk_latn) == 0,
          "dual_key Latin namaste");
    CHECK(dk_deva.pak_len == dk_latn.pak_len &&
          dk_deva.pak_len == 7U &&
          memcmp(dk_deva.pak, dk_latn.pak, dk_deva.pak_len) == 0,
          "kira_nls_dual_key(\"नमस्ते\").pak == kira_nls_dual_key(\"namaste\").pak");
    CHECK(dk_deva.rail_a_len == sizeof(namaste_hi) - 1U &&
          memcmp(dk_deva.rail_a, namaste_hi, dk_deva.rail_a_len) == 0,
          "rail_a preserves Devanagari display string");

    /* ZWJ (U+200D = E2 80 8D) and ZWNJ (U+200C = E2 80 8C) preserved in rail_a, ignored in pak */
    const char namaste_zwj[] =
        "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE2\x80\x8D\xE0\xA4\xA4\xE0\xA5\x87";
    CHECK(kira_nls_dual_key(namaste_zwj, sizeof(namaste_zwj) - 1U, &dk_zwj) == 0,
          "dual_key Devanagari with ZWJ");
    CHECK(dk_zwj.rail_a_len == sizeof(namaste_zwj) - 1U &&
          memcmp(dk_zwj.rail_a, namaste_zwj, dk_zwj.rail_a_len) == 0,
          "rail_a preserves ZWJ U+200D");
    CHECK(dk_zwj.pak_len == dk_latn.pak_len &&
          memcmp(dk_zwj.pak, dk_latn.pak, dk_zwj.pak_len) == 0,
          "ZWJ variant still matches namaste pak");

    /* Additional Devanagari <-> Latin pairs */
    const char kamal_hi[] = "\xE0\xA4\x95\xE0\xA4\xAE\xE0\xA4\xB2"; /* कमल */
    const char kamal_en[] = "Kamal";
    CHECK(kira_nls_dual_key(kamal_hi, sizeof(kamal_hi) - 1U, &dk_deva) == 0 &&
          kira_nls_dual_key(kamal_en, sizeof(kamal_en) - 1U, &dk_latn) == 0 &&
          dk_deva.pak_len == dk_latn.pak_len &&
          memcmp(dk_deva.pak, dk_latn.pak, dk_deva.pak_len) == 0,
          "कमल == Kamal pak");

    const char kira_hi[] = "\xE0\xA4\x95\xE0\xA4\xBF\xE0\xA4\xB0\xE0\xA4\xBE"; /* किरा */
    const char kira_en[] = "Kira";
    CHECK(kira_nls_dual_key(kira_hi, sizeof(kira_hi) - 1U, &dk_deva) == 0 &&
          kira_nls_dual_key(kira_en, sizeof(kira_en) - 1U, &dk_latn) == 0 &&
          dk_deva.pak_len == dk_latn.pak_len &&
          memcmp(dk_deva.pak, dk_latn.pak, dk_deva.pak_len) == 0,
          "किरा == Kira pak");
}

static void test_selftest_and_args(void)
{
    kira_sec_skel_t sk;
    kira_dual_key_t dk;

    CHECK(kira_nls_selftest() == 0, "kira_nls_selftest() passes");
    CHECK(kira_nls_sec_skeleton(NULL, 0U, &sk) == -EINVAL, "sec_skeleton rejects NULL input");
    CHECK(kira_nls_sec_skeleton("abc", 3U, NULL) == -EINVAL, "sec_skeleton rejects NULL out");
    CHECK(kira_nls_dual_key(NULL, 0U, &dk) == -EINVAL, "dual_key rejects NULL input");
    CHECK(kira_nls_dual_key("abc", 3U, NULL) == -EINVAL, "dual_key rejects NULL out");
}

int main(void)
{
    test_strict_utf8_rejection();
    test_bidi_and_tag_stripping();
    test_homoglyph_folding();
    test_dual_key_devanagari_latin();
    test_selftest_and_args();

    printf("test_nls: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
