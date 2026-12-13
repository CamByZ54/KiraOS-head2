/*
 * KiraOS v0.1.0-alpha — Kira-Akshara NLS & Security Skeleton (Team 2 RFC-W27-T2, N50)
 *
 * Pure C11 implementation: zero external dependencies, zero heap allocations.
 */

#include "kira_nls.h"

#include <errno.h>
#include <stdbool.h>
#include <string.h>

/* -------------------------------------------------------------------------- */
/* Strict RFC 3629 UTF-8 decoder and encoder                                  */
/* -------------------------------------------------------------------------- */

static int utf8_decode_one(const uint8_t *s, size_t n, size_t *pos, uint32_t *cp_out)
{
    size_t i = *pos;
    if (i >= n) {
        return -EILSEQ;
    }

    uint8_t b0 = s[i];

    /* 1-byte: U+0000..U+007F */
    if (b0 <= 0x7FU) {
        *cp_out = (uint32_t)b0;
        *pos = i + 1U;
        return 0;
    }

    /* 2-byte: U+0080..U+07FF (0xC2..0xDF, rejecting 0xC0/0xC1 overlongs) */
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (i + 1U >= n) {
            return -EILSEQ;
        }
        uint8_t b1 = s[i + 1U];
        if ((b1 & 0xC0U) != 0x80U) {
            return -EILSEQ;
        }
        *cp_out = (((uint32_t)(b0 & 0x1FU)) << 6) | (uint32_t)(b1 & 0x3FU);
        *pos = i + 2U;
        return 0;
    }

    /* 3-byte: U+0800..U+FFFF excluding UTF-16 surrogates U+D800..U+DFFF */
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
        if (i + 2U >= n) {
            return -EILSEQ;
        }
        uint8_t b1 = s[i + 1U];
        uint8_t b2 = s[i + 2U];
        if ((b2 & 0xC0U) != 0x80U) {
            return -EILSEQ;
        }
        if (b0 == 0xE0U) {
            /* Reject overlong < U+0800 */
            if (b1 < 0xA0U || b1 > 0xBFU) {
                return -EILSEQ;
            }
        } else if (b0 == 0xEDU) {
            /* Reject UTF-16 surrogates U+D800..U+DFFF */
            if (b1 < 0x80U || b1 > 0x9FU) {
                return -EILSEQ;
            }
        } else {
            if ((b1 & 0xC0U) != 0x80U) {
                return -EILSEQ;
            }
        }
        *cp_out = (((uint32_t)(b0 & 0x0FU)) << 12) |
                  (((uint32_t)(b1 & 0x3FU)) << 6)  |
                  (uint32_t)(b2 & 0x3FU);
        *pos = i + 3U;
        return 0;
    }

    /* 4-byte: U+10000..U+10FFFF */
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
        if (i + 3U >= n) {
            return -EILSEQ;
        }
        uint8_t b1 = s[i + 1U];
        uint8_t b2 = s[i + 2U];
        uint8_t b3 = s[i + 3U];
        if ((b2 & 0xC0U) != 0x80U || (b3 & 0xC0U) != 0x80U) {
            return -EILSEQ;
        }
        if (b0 == 0xF0U) {
            /* Reject overlong < U+10000 */
            if (b1 < 0x90U || b1 > 0xBFU) {
                return -EILSEQ;
            }
        } else if (b0 == 0xF4U) {
            /* Reject > U+10FFFF */
            if (b1 < 0x80U || b1 > 0x8FU) {
                return -EILSEQ;
            }
        } else {
            if ((b1 & 0xC0U) != 0x80U) {
                return -EILSEQ;
            }
        }
        *cp_out = (((uint32_t)(b0 & 0x07U)) << 18) |
                  (((uint32_t)(b1 & 0x3FU)) << 12) |
                  (((uint32_t)(b2 & 0x3FU)) << 6)  |
                  (uint32_t)(b3 & 0x3FU);
        *pos = i + 4U;
        return 0;
    }

    return -EILSEQ;
}

static int utf8_append_cp(uint8_t *buf, size_t cap, uint16_t *len, uint32_t cp)
{
    uint8_t tmp[4];
    size_t enc_len = 0U;

    if (cp <= 0x7FU) {
        tmp[0] = (uint8_t)cp;
        enc_len = 1U;
    } else if (cp <= 0x7FFU) {
        tmp[0] = (uint8_t)(0xC0U | (cp >> 6));
        tmp[1] = (uint8_t)(0x80U | (cp & 0x3FU));
        enc_len = 2U;
    } else if (cp <= 0xFFFFU) {
        tmp[0] = (uint8_t)(0xE0U | (cp >> 12));
        tmp[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        tmp[2] = (uint8_t)(0x80U | (cp & 0x3FU));
        enc_len = 3U;
    } else if (cp <= 0x10FFFFU) {
        tmp[0] = (uint8_t)(0xF0U | (cp >> 18));
        tmp[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
        tmp[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        tmp[3] = (uint8_t)(0x80U | (cp & 0x3FU));
        enc_len = 4U;
    } else {
        return -EILSEQ;
    }

    /* Reserve 1 byte for NUL terminator */
    if ((size_t)(*len) + enc_len >= cap) {
        return -ENOBUFS;
    }

    memcpy(buf + *len, tmp, enc_len);
    *len = (uint16_t)(*len + (uint16_t)enc_len);
    buf[*len] = 0U;
    return 0;
}

static int buf_append_ascii(uint8_t *buf, size_t cap, uint16_t *len, const char *str)
{
    size_t slen = strlen(str);
    if ((size_t)(*len) + slen >= cap) {
        return -ENOBUFS;
    }
    memcpy(buf + *len, str, slen);
    *len = (uint16_t)(*len + (uint16_t)slen);
    buf[*len] = 0U;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Security classification & confusable folding                               */
/* -------------------------------------------------------------------------- */

static bool is_bidi_control(uint32_t cp)
{
    return (cp >= 0x202AU && cp <= 0x202EU) ||
           (cp >= 0x2066U && cp <= 0x2069U);
}

static bool is_tag_watermark(uint32_t cp)
{
    return (cp >= 0xE0001U && cp <= 0xE007FU);
}

/*
 * Maps common Cyrillic and Greek confusable homoglyphs to lowercase ASCII.
 * Returns 0 if cp is not in the confusable set.
 */
static uint8_t fold_homoglyph(uint32_t cp)
{
    switch (cp) {
    /* Cyrillic lowercase & uppercase confusables */
    case 0x0410U: case 0x0430U: return 'a'; /* А, а */
    case 0x0412U:               return 'b'; /* В */
    case 0x0421U: case 0x0441U: return 'c'; /* С, с */
    case 0x0501U:               return 'd'; /* ԁ */
    case 0x0415U: case 0x0435U: return 'e'; /* Е, е */
    case 0x041DU: case 0x04BBU: return 'h'; /* Н, һ */
    case 0x0406U: case 0x0456U: return 'i'; /* І, і */
    case 0x0408U: case 0x0458U: return 'j'; /* Ј, ј */
    case 0x041AU: case 0x043AU: return 'k'; /* К, к */
    case 0x041CU:               return 'm'; /* М */
    case 0x041EU: case 0x043EU: return 'o'; /* О, о */
    case 0x0420U: case 0x0440U: return 'p'; /* Р, р */
    case 0x051BU:               return 'q'; /* ԛ */
    case 0x0405U: case 0x0455U: return 's'; /* Ѕ, ѕ */
    case 0x0422U:               return 't'; /* Т */
    case 0x051DU:               return 'w'; /* ԝ */
    case 0x0425U: case 0x0445U: return 'x'; /* Х, х */
    case 0x0423U: case 0x0443U: return 'y'; /* У, у */

    /* Greek uppercase & lowercase confusables */
    case 0x0391U: case 0x03B1U: return 'a'; /* Α, α */
    case 0x0392U:               return 'b'; /* Β */
    case 0x0395U:               return 'e'; /* Ε */
    case 0x0397U:               return 'h'; /* Η */
    case 0x0399U: case 0x03B9U: return 'i'; /* Ι, ι */
    case 0x039AU: case 0x03BAU: return 'k'; /* Κ, κ */
    case 0x039CU:               return 'm'; /* Μ */
    case 0x039DU:               return 'n'; /* Ν */
    case 0x039FU: case 0x03BFU: return 'o'; /* Ο, ο */
    case 0x03A1U: case 0x03C1U: return 'p'; /* Ρ, ρ */
    case 0x03A4U:               return 't'; /* Τ */
    case 0x03A5U: case 0x03C5U: return 'u'; /* Υ, υ */
    case 0x03BDU:               return 'v'; /* ν */
    case 0x03A7U: case 0x03C7U: return 'x'; /* Χ, χ */
    case 0x0396U:               return 'z'; /* Ζ */

    default:
        return 0U;
    }
}

int kira_nls_sec_skeleton(const char *u8, size_t n, kira_sec_skel_t *out)
{
    if (!out || (!u8 && n > 0U)) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));
    if (!u8) {
        return -EINVAL;
    }

    const uint8_t *s = (const uint8_t *)u8;
    size_t pos = 0U;

    while (pos < n) {
        uint32_t cp = 0U;
        if (utf8_decode_one(s, n, &pos, &cp) != 0) {
            out->len = 0U;
            out->bytes[0] = 0U;
            out->sec_flags |= KIRA_SEC_ILL_UTF8;
            return -EILSEQ;
        }

        if (is_bidi_control(cp)) {
            out->sec_flags |= KIRA_SEC_BIDI;
            continue;
        }

        if (is_tag_watermark(cp)) {
            out->sec_flags |= KIRA_SEC_TAG_WM;
            continue;
        }

        uint8_t folded = fold_homoglyph(cp);
        if (folded != 0U) {
            out->sec_flags |= KIRA_SEC_HOMOGLYPH;
            cp = (uint32_t)folded;
        } else if (cp >= (uint32_t)'A' && cp <= (uint32_t)'Z') {
            cp += 32U;
        }

        int rc = utf8_append_cp(out->bytes, sizeof(out->bytes), &out->len, cp);
        if (rc != 0) {
            return rc;
        }
    }

    return 0;
}

/* -------------------------------------------------------------------------- */
/* Devanagari + Latin Phonetic Akshara Key (PAK)                              */
/* -------------------------------------------------------------------------- */

static bool is_devanagari(uint32_t cp)
{
    return (cp >= 0x0900U && cp <= 0x097FU);
}

static bool is_deva_matra(uint32_t cp)
{
    return (cp >= 0x093AU && cp <= 0x093BU) ||
           (cp >= 0x093EU && cp <= 0x094CU) ||
           (cp >= 0x094EU && cp <= 0x094FU) ||
           (cp >= 0x0955U && cp <= 0x0957U) ||
           (cp >= 0x0962U && cp <= 0x0963U);
}

/*
 * Maps a Devanagari consonant (U+0915..U+0939, U+0958..U+095F) to its phonetic
 * ASCII consonant string. Returns NULL if cp is not a Devanagari consonant.
 */
static const char *deva_consonant_key(uint32_t cp)
{
    switch (cp) {
    case 0x0915U: return "k";   /* क */
    case 0x0916U: return "kh";  /* ख */
    case 0x0917U: return "g";   /* ग */
    case 0x0918U: return "gh";  /* घ */
    case 0x0919U: return "n";   /* ङ */
    case 0x091AU: return "ch";  /* च */
    case 0x091BU: return "chh"; /* छ */
    case 0x091CU: return "j";   /* ज */
    case 0x091DU: return "jh";  /* झ */
    case 0x091EU: return "n";   /* ञ */
    case 0x091FU: return "t";   /* ट */
    case 0x0920U: return "th";  /* ठ */
    case 0x0921U: return "d";   /* ड */
    case 0x0922U: return "dh";  /* ढ */
    case 0x0923U: return "n";   /* ण */
    case 0x0924U: return "t";   /* त */
    case 0x0925U: return "th";  /* थ */
    case 0x0926U: return "d";   /* द */
    case 0x0927U: return "dh";  /* ध */
    case 0x0928U: return "n";   /* न */
    case 0x0929U: return "n";   /* ऩ */
    case 0x092AU: return "p";   /* प */
    case 0x092BU: return "ph";  /* फ */
    case 0x092CU: return "b";   /* ब */
    case 0x092DU: return "bh";  /* भ */
    case 0x092EU: return "m";   /* म */
    case 0x092FU: return "y";   /* य */
    case 0x0930U: return "r";   /* र */
    case 0x0931U: return "r";   /* ऱ */
    case 0x0932U: return "l";   /* ल */
    case 0x0933U: return "l";   /* ळ */
    case 0x0934U: return "l";   /* ऴ */
    case 0x0935U: return "v";   /* व */
    case 0x0936U: return "sh";  /* श */
    case 0x0937U: return "sh";  /* ष */
    case 0x0938U: return "s";   /* स */
    case 0x0939U: return "h";   /* ह */
    case 0x0958U: return "k";   /* क़ */
    case 0x0959U: return "kh";  /* ख़ */
    case 0x095AU: return "g";   /* ग़ */
    case 0x095BU: return "z";   /* ज़ */
    case 0x095CU: return "d";   /* ड़ */
    case 0x095DU: return "dh";  /* ढ़ */
    case 0x095EU: return "f";   /* फ़ */
    case 0x095FU: return "y";   /* य़ */
    default:      return NULL;
    }
}

/*
 * Maps Devanagari independent vowels, matras, anusvara/visarga, and digits.
 */
static const char *deva_non_consonant_key(uint32_t cp)
{
    switch (cp) {
    /* Nasalization & visarga */
    case 0x0901U: case 0x0902U: return "n";
    case 0x0903U:               return "h";

    /* Independent vowels */
    case 0x0904U: case 0x0905U: case 0x0906U: return "a";
    case 0x0907U: case 0x0908U:               return "i";
    case 0x0909U: case 0x090AU:               return "u";
    case 0x090BU: case 0x0960U:               return "ri";
    case 0x090CU: case 0x0961U:               return "li";
    case 0x090DU: case 0x090EU: case 0x090FU: return "e";
    case 0x0910U:                             return "ai";
    case 0x0911U: case 0x0912U: case 0x0913U: return "o";
    case 0x0914U:                             return "au";

    /* Dependent vowel signs (matras) */
    case 0x093EU:                             return "a";
    case 0x093FU: case 0x0940U:               return "i";
    case 0x0941U: case 0x0942U:               return "u";
    case 0x0943U: case 0x0944U:               return "ri";
    case 0x0945U: case 0x0946U: case 0x0947U: return "e";
    case 0x0948U:                             return "ai";
    case 0x0949U: case 0x094AU: case 0x094BU: return "o";
    case 0x094CU:                             return "au";

    /* Devanagari digits */
    case 0x0966U: return "0";
    case 0x0967U: return "1";
    case 0x0968U: return "2";
    case 0x0969U: return "3";
    case 0x096AU: return "4";
    case 0x096BU: return "5";
    case 0x096CU: return "6";
    case 0x096DU: return "7";
    case 0x096EU: return "8";
    case 0x096FU: return "9";

    /* Halant (virama) U+094D and nukta U+093C are skipped */
    case 0x094DU:
    case 0x093CU:
    default:
        return NULL;
    }
}

/*
 * Peeks ahead in the already-validated codepoint stream for the next
 * significant code point after index idx (skipping nukta, ZWJ, ZWNJ).
 * Returns 0 if no significant code point follows.
 */
static uint32_t peek_next_significant(const uint32_t *cps, size_t count, size_t idx)
{
    for (size_t j = idx + 1U; j < count; j++) {
        uint32_t c = cps[j];
        if (c == 0x093CU || c == 0x200CU || c == 0x200DU) {
            continue;
        }
        return c;
    }
    return 0U;
}

int kira_nls_dual_key(const char *u8, size_t n, kira_dual_key_t *out)
{
    if (!out || !u8) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));

    /* Stack-allocated decoded codepoint buffer (zero heap allocations). */
    uint32_t cps[256];
    size_t cp_count = 0U;

    const uint8_t *s = (const uint8_t *)u8;
    size_t pos = 0U;

    /* Pass 1: strict RFC 3629 decode, strip BiDi/Tag, populate rail_a. */
    while (pos < n) {
        uint32_t cp = 0U;
        if (utf8_decode_one(s, n, &pos, &cp) != 0) {
            out->rail_a_len = 0U;
            out->rail_a[0] = 0U;
            out->pak_len = 0U;
            out->pak[0] = 0U;
            out->sec_flags |= KIRA_SEC_ILL_UTF8;
            return -EILSEQ;
        }

        if (is_bidi_control(cp)) {
            out->sec_flags |= KIRA_SEC_BIDI;
            continue;
        }

        if (is_tag_watermark(cp)) {
            out->sec_flags |= KIRA_SEC_TAG_WM;
            continue;
        }

        /* Detect homoglyphs for sec_flags (rail_a keeps display form). */
        uint8_t folded = fold_homoglyph(cp);
        if (folded != 0U) {
            out->sec_flags |= KIRA_SEC_HOMOGLYPH;
        }

        /* rail_a preserves ZWJ (U+200D) and ZWNJ (U+200C) for display. */
        int rc = utf8_append_cp(out->rail_a, sizeof(out->rail_a), &out->rail_a_len, cp);
        if (rc != 0) {
            return rc;
        }

        if (cp_count >= (sizeof(cps) / sizeof(cps[0]))) {
            return -ENOBUFS;
        }
        cps[cp_count++] = (folded != 0U) ? (uint32_t)folded : cp;
    }

    /* Pass 2: build normalized Phonetic Akshara Key (PAK). */
    for (size_t i = 0U; i < cp_count; i++) {
        uint32_t cp = cps[i];

        /* Skip ZWJ / ZWNJ in phonetic key */
        if (cp == 0x200CU || cp == 0x200DU) {
            continue;
        }

        /* Devanagari U+0900..U+097F */
        if (is_devanagari(cp)) {
            const char *cons = deva_consonant_key(cp);
            if (cons != NULL) {
                int rc = buf_append_ascii(out->pak, sizeof(out->pak), &out->pak_len, cons);
                if (rc != 0) {
                    return rc;
                }
                /*
                 * Emit inherent schwa 'a' unless suppressed by halant (U+094D),
                 * a following vowel matra, or word-final position.
                 */
                uint32_t next_cp = peek_next_significant(cps, cp_count, i);
                if (next_cp != 0U &&
                    is_devanagari(next_cp) &&
                    next_cp != 0x094DU &&
                    !is_deva_matra(next_cp)) {
                    rc = buf_append_ascii(out->pak, sizeof(out->pak), &out->pak_len, "a");
                    if (rc != 0) {
                        return rc;
                    }
                }
                continue;
            }

            const char *non_cons = deva_non_consonant_key(cp);
            if (non_cons != NULL) {
                int rc = buf_append_ascii(out->pak, sizeof(out->pak), &out->pak_len, non_cons);
                if (rc != 0) {
                    return rc;
                }
            }
            continue;
        }

        /* Latin ASCII letters & digits */
        if (cp >= (uint32_t)'A' && cp <= (uint32_t)'Z') {
            cp += 32U;
        }
        if ((cp >= (uint32_t)'a' && cp <= (uint32_t)'z') ||
            (cp >= (uint32_t)'0' && cp <= (uint32_t)'9')) {
            char ch[2] = { (char)cp, '\0' };
            int rc = buf_append_ascii(out->pak, sizeof(out->pak), &out->pak_len, ch);
            if (rc != 0) {
                return rc;
            }
        } else if (cp == (uint32_t)' ' || cp == (uint32_t)'\t') {
            if (out->pak_len > 0U && out->pak[out->pak_len - 1U] != (uint8_t)' ') {
                int rc = buf_append_ascii(out->pak, sizeof(out->pak), &out->pak_len, " ");
                if (rc != 0) {
                    return rc;
                }
            }
        }
    }

    /* Trim trailing space in pak if any */
    while (out->pak_len > 0U && out->pak[out->pak_len - 1U] == (uint8_t)' ') {
        out->pak_len--;
        out->pak[out->pak_len] = 0U;
    }

    return 0;
}

/* -------------------------------------------------------------------------- */
/* Built-in self-test                                                         */
/* -------------------------------------------------------------------------- */

int kira_nls_selftest(void)
{
    kira_sec_skel_t sk;
    kira_dual_key_t dk_hi;
    kira_dual_key_t dk_en;

    /* 1. Reject UTF-16 surrogate (U+D800 = ED A0 80) */
    const char surr[3] = { (char)0xED, (char)0xA0, (char)0x80 };
    if (kira_nls_sec_skeleton(surr, sizeof(surr), &sk) != -EILSEQ ||
        (sk.sec_flags & KIRA_SEC_ILL_UTF8) == 0U) {
        return -1;
    }

    /* 2. Reject overlong '/' (C0 AF) */
    const char overlong[2] = { (char)0xC0, (char)0xAF };
    if (kira_nls_sec_skeleton(overlong, sizeof(overlong), &sk) != -EILSEQ ||
        (sk.sec_flags & KIRA_SEC_ILL_UTF8) == 0U) {
        return -2;
    }

    /* 3. Reject > U+10FFFF (F4 90 80 80) */
    const char too_high[4] = { (char)0xF4, (char)0x90, (char)0x80, (char)0x80 };
    if (kira_nls_sec_skeleton(too_high, sizeof(too_high), &sk) != -EILSEQ ||
        (sk.sec_flags & KIRA_SEC_ILL_UTF8) == 0U) {
        return -3;
    }

    /* 4. Strip BiDi RLO (U+202E) + Tag 'A' (U+E0041) + fold Cyrillic 'а' (U+0430) */
    const char attack[] = "\xE2\x80\xAE" "p\xD0\xB0yp\xD0\xB0l" "\xF3\xA0\x81\x81";
    if (kira_nls_sec_skeleton(attack, sizeof(attack) - 1U, &sk) != 0) {
        return -4;
    }
    if ((sk.sec_flags & (KIRA_SEC_BIDI | KIRA_SEC_TAG_WM | KIRA_SEC_HOMOGLYPH)) !=
        (KIRA_SEC_BIDI | KIRA_SEC_TAG_WM | KIRA_SEC_HOMOGLYPH)) {
        return -5;
    }
    if (sk.len != 6U || memcmp(sk.bytes, "paypal", 6U) != 0) {
        return -6;
    }

    /* 5. Dual key: "नमस्ते" and "namaste" produce identical PAK */
    const char deva[] = "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87";
    const char latn[] = "namaste";
    if (kira_nls_dual_key(deva, sizeof(deva) - 1U, &dk_hi) != 0 ||
        kira_nls_dual_key(latn, sizeof(latn) - 1U, &dk_en) != 0) {
        return -7;
    }
    if (dk_hi.pak_len != dk_en.pak_len ||
        memcmp(dk_hi.pak, dk_en.pak, dk_hi.pak_len) != 0) {
        return -8;
    }

    return 0;
}
