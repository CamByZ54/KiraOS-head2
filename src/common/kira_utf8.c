/*
 * KiraOS v1.6.0 RFC 3629 UTF-8 Codec & Multilingual Display-Width Helper
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_utf8.h"

#include <string.h>

static bool is_cont_byte(uint8_t b) {
    return (b & 0xC0U) == 0x80U;
}

bool kira_utf8_is_valid_codepoint(uint32_t cp) {
    if (cp > KIRA_UTF8_MAX_CODEPOINT) {
        return false;
    }
    if (cp >= KIRA_UTF8_SURROGATE_MIN && cp <= KIRA_UTF8_SURROGATE_MAX) {
        return false;
    }
    return true;
}

size_t kira_utf8_encoded_len(uint32_t cp) {
    if (!kira_utf8_is_valid_codepoint(cp)) {
        return 0U;
    }
    if (cp <= 0x7FU) {
        return 1U;
    }
    if (cp <= 0x7FFU) {
        return 2U;
    }
    if (cp <= 0xFFFFU) {
        return 3U;
    }
    return 4U;
}

int kira_utf8_encode(uint32_t cp,
                     uint8_t *out,
                     size_t out_cap,
                     size_t *out_len) {
    if (out == NULL) {
        return KIRA_UTF8_ERR_ARGS;
    }
    if (cp >= KIRA_UTF8_SURROGATE_MIN && cp <= KIRA_UTF8_SURROGATE_MAX) {
        return KIRA_UTF8_ERR_SURROGATE;
    }
    if (cp > KIRA_UTF8_MAX_CODEPOINT) {
        return KIRA_UTF8_ERR_OUT_OF_RANGE;
    }

    size_t need = kira_utf8_encoded_len(cp);
    if (out_cap < need) {
        return KIRA_UTF8_ERR_BUFFER_SMALL;
    }

    if (need == 1U) {
        out[0] = (uint8_t)cp;
    } else if (need == 2U) {
        out[0] = (uint8_t)(0xC0U | (cp >> 6));
        out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    } else if (need == 3U) {
        out[0] = (uint8_t)(0xE0U | (cp >> 12));
        out[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    } else {
        out[0] = (uint8_t)(0xF0U | (cp >> 18));
        out[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
        out[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        out[3] = (uint8_t)(0x80U | (cp & 0x3FU));
    }

    if (out_len != NULL) {
        *out_len = need;
    }
    return KIRA_UTF8_OK;
}

int kira_utf8_decode(const uint8_t *buf,
                     size_t len,
                     uint32_t *out_cp,
                     size_t *out_consumed) {
    if (buf == NULL) {
        return KIRA_UTF8_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_UTF8_ERR_TRUNCATED;
    }

    uint8_t b0 = buf[0];
    uint32_t cp = 0U;
    size_t consumed = 0U;

    if (b0 < 0x80U) {
        /* 1-byte ASCII: 0x00..0x7F */
        cp = (uint32_t)b0;
        consumed = 1U;
    } else if (b0 < 0xC0U) {
        /* Unexpected continuation byte 0x80..0xBF */
        return KIRA_UTF8_ERR_INVALID_LEAD;
    } else if (b0 < 0xC2U) {
        /* Overlong 2-byte lead 0xC0..0xC1 */
        return KIRA_UTF8_ERR_OVERLONG;
    } else if (b0 <= 0xDFU) {
        /* 2-byte sequence: U+0080..U+07FF */
        if (len < 2U) {
            return KIRA_UTF8_ERR_TRUNCATED;
        }
        uint8_t b1 = buf[1];
        if (!is_cont_byte(b1)) {
            return KIRA_UTF8_ERR_INVALID_CONT;
        }
        cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(b1 & 0x3FU);
        consumed = 2U;
    } else if (b0 <= 0xEFU) {
        /* 3-byte sequence: U+0800..U+FFFF (excluding U+D800..U+DFFF) */
        if (len < 2U) {
            return KIRA_UTF8_ERR_TRUNCATED;
        }
        uint8_t b1 = buf[1];
        if (!is_cont_byte(b1)) {
            return KIRA_UTF8_ERR_INVALID_CONT;
        }
        if (b0 == 0xE0U && b1 < 0xA0U) {
            return KIRA_UTF8_ERR_OVERLONG;
        }
        if (b0 == 0xEDU && b1 >= 0xA0U) {
            return KIRA_UTF8_ERR_SURROGATE;
        }
        if (len < 3U) {
            return KIRA_UTF8_ERR_TRUNCATED;
        }
        uint8_t b2 = buf[2];
        if (!is_cont_byte(b2)) {
            return KIRA_UTF8_ERR_INVALID_CONT;
        }
        cp = ((uint32_t)(b0 & 0x0FU) << 12) |
             ((uint32_t)(b1 & 0x3FU) << 6) |
             (uint32_t)(b2 & 0x3FU);
        consumed = 3U;
    } else if (b0 <= 0xF4U) {
        /* 4-byte sequence: U+10000..U+10FFFF */
        if (len < 2U) {
            return KIRA_UTF8_ERR_TRUNCATED;
        }
        uint8_t b1 = buf[1];
        if (!is_cont_byte(b1)) {
            return KIRA_UTF8_ERR_INVALID_CONT;
        }
        if (b0 == 0xF0U && b1 < 0x90U) {
            return KIRA_UTF8_ERR_OVERLONG;
        }
        if (b0 == 0xF4U && b1 >= 0x90U) {
            return KIRA_UTF8_ERR_OUT_OF_RANGE;
        }
        if (len < 3U) {
            return KIRA_UTF8_ERR_TRUNCATED;
        }
        uint8_t b2 = buf[2];
        if (!is_cont_byte(b2)) {
            return KIRA_UTF8_ERR_INVALID_CONT;
        }
        if (len < 4U) {
            return KIRA_UTF8_ERR_TRUNCATED;
        }
        uint8_t b3 = buf[3];
        if (!is_cont_byte(b3)) {
            return KIRA_UTF8_ERR_INVALID_CONT;
        }
        cp = ((uint32_t)(b0 & 0x07U) << 18) |
             ((uint32_t)(b1 & 0x3FU) << 12) |
             ((uint32_t)(b2 & 0x3FU) << 6) |
             (uint32_t)(b3 & 0x3FU);
        consumed = 4U;
    } else {
        /* 0xF5..0xFF are never valid in RFC 3629 UTF-8 */
        return KIRA_UTF8_ERR_INVALID_LEAD;
    }

    if (out_cp != NULL) {
        *out_cp = cp;
    }
    if (out_consumed != NULL) {
        *out_consumed = consumed;
    }
    return KIRA_UTF8_OK;
}

int kira_utf8_validate(const uint8_t *buf,
                       size_t len,
                       size_t *err_offset) {
    if (len == 0U) {
        return KIRA_UTF8_OK;
    }
    if (buf == NULL) {
        if (err_offset != NULL) {
            *err_offset = 0U;
        }
        return KIRA_UTF8_ERR_ARGS;
    }

    size_t pos = 0U;
    while (pos < len) {
        size_t consumed = 0U;
        int rc = kira_utf8_decode(buf + pos, len - pos, NULL, &consumed);
        if (rc != KIRA_UTF8_OK) {
            if (err_offset != NULL) {
                *err_offset = pos;
            }
            return rc;
        }
        pos += consumed;
    }
    return KIRA_UTF8_OK;
}

int kira_utf8_count_codepoints(const uint8_t *buf,
                               size_t len,
                               size_t *out_count) {
    if (out_count == NULL) {
        return KIRA_UTF8_ERR_ARGS;
    }
    if (len == 0U) {
        *out_count = 0U;
        return KIRA_UTF8_OK;
    }
    if (buf == NULL) {
        return KIRA_UTF8_ERR_ARGS;
    }

    size_t pos = 0U;
    size_t count = 0U;
    while (pos < len) {
        size_t consumed = 0U;
        int rc = kira_utf8_decode(buf + pos, len - pos, NULL, &consumed);
        if (rc != KIRA_UTF8_OK) {
            return rc;
        }
        pos += consumed;
        count++;
    }

    *out_count = count;
    return KIRA_UTF8_OK;
}

bool kira_utf8_is_devanagari(uint32_t cp) {
    return (cp >= 0x0900U && cp <= 0x097FU);
}

static bool is_devanagari_combining_mn(uint32_t cp) {
    /*
     * Unicode General Category Mn (Nonspacing_Mark) in Devanagari U+0900..U+097F:
     *   U+0900..U+0902 : Inverted Candrabindu, Candrabindu, Anusvara
     *   U+093A         : Vowel Sign OE
     *   U+093C         : Sign Nukta
     *   U+0941..U+0948 : Vowel Signs U, UU, Vocalic R, RR, Candra E, Short E, E, AI
     *   U+094D         : Sign Virama (Halant)
     *   U+0951..U+0957 : Stress/Vedic tone signs & Vowel Sign Candra Long E / UUE
     *   U+0962..U+0963 : Vowel Signs Vocalic L, LL
     */
    if (cp >= 0x0900U && cp <= 0x0902U) {
        return true;
    }
    if (cp == 0x093AU || cp == 0x093CU) {
        return true;
    }
    if (cp >= 0x0941U && cp <= 0x0948U) {
        return true;
    }
    if (cp == 0x094DU) {
        return true;
    }
    if (cp >= 0x0951U && cp <= 0x0957U) {
        return true;
    }
    if (cp >= 0x0962U && cp <= 0x0963U) {
        return true;
    }
    return false;
}

static bool is_zero_width_mark(uint32_t cp) {
    /* Combining Diacritical Marks & common zero-width format/joiner ranges */
    if (cp >= 0x0300U && cp <= 0x036FU) {
        return true;
    }
    if (is_devanagari_combining_mn(cp)) {
        return true;
    }
    if (cp >= 0x1AB0U && cp <= 0x1AFFU) {
        return true; /* Combining Diacritical Marks Extended */
    }
    if (cp >= 0x1DC0U && cp <= 0x1DFFU) {
        return true; /* Combining Diacritical Marks Supplement */
    }
    if (cp >= 0x200BU && cp <= 0x200FU) {
        return true; /* ZWSP, ZWNJ, ZWJ, LRM, RLM */
    }
    if (cp >= 0x202AU && cp <= 0x202EU) {
        return true; /* Bidi embedding/override */
    }
    if (cp >= 0x2060U && cp <= 0x206FU) {
        return true; /* Word joiner & invisible operators */
    }
    if (cp >= 0x20D0U && cp <= 0x20FFU) {
        return true; /* Combining Diacritical Marks for Symbols */
    }
    if (cp == 0x3099U || cp == 0x309AU) {
        return true; /* Combining Katakana-Hiragana Voiced Sound Marks */
    }
    if (cp >= 0xFE00U && cp <= 0xFE0FU) {
        return true; /* Variation Selectors */
    }
    if (cp >= 0xFE20U && cp <= 0xFE2FU) {
        return true; /* Combining Half Marks */
    }
    if (cp == 0xFEFFU) {
        return true; /* Zero Width No-Break Space / BOM */
    }
    if (cp >= 0xE0100U && cp <= 0xE01EFU) {
        return true; /* Variation Selectors Supplement */
    }
    return false;
}

bool kira_utf8_is_cjk_wide(uint32_t cp) {
    /* Hangul Jamo initial consonants */
    if (cp >= 0x1100U && cp <= 0x115FU) {
        return true;
    }
    /* Left/Right-Pointing Angle Bracket */
    if (cp == 0x2329U || cp == 0x232AU) {
        return true;
    }
    /* CJK Radicals Supplement .. CJK Symbols (excluding U+303F half fill space) */
    if (cp >= 0x2E80U && cp <= 0x303EU) {
        return true;
    }
    /* Hiragana, Katakana, Bopomofo, Hangul Compat Jamo, CJK Ext A, CJK Unified, Yi */
    if (cp >= 0x3040U && cp <= 0xA4CFU) {
        if (cp == 0x3099U || cp == 0x309AU) {
            return false; /* Combining voiced marks are zero-width */
        }
        return true;
    }
    /* Hangul Syllables */
    if (cp >= 0xAC00U && cp <= 0xD7A3U) {
        return true;
    }
    /* CJK Compatibility Ideographs */
    if (cp >= 0xF900U && cp <= 0xFAFFU) {
        return true;
    }
    /* Vertical Forms */
    if (cp >= 0xFE10U && cp <= 0xFE19U) {
        return true;
    }
    /* CJK Compatibility Forms & Small Form Variants */
    if (cp >= 0xFE30U && cp <= 0xFE6FU) {
        return true;
    }
    /* Fullwidth ASCII / Punctuation / Symbols */
    if ((cp >= 0xFF00U && cp <= 0xFF60U) || (cp >= 0xFFE0U && cp <= 0xFFE6U)) {
        return true;
    }
    /* CJK Unified Ideographs Extensions B..G & Compatibility Supplement */
    if ((cp >= 0x20000U && cp <= 0x2FFFDU) || (cp >= 0x30000U && cp <= 0x3FFFDU)) {
        return true;
    }
    return false;
}

static bool is_wide_emoji(uint32_t cp) {
    if (cp >= 0x1F300U && cp <= 0x1F64FU) {
        return true;
    }
    if (cp >= 0x1F680U && cp <= 0x1F6FFU) {
        return true;
    }
    if (cp >= 0x1F900U && cp <= 0x1F9FFU) {
        return true;
    }
    if (cp >= 0x1FA70U && cp <= 0x1FAFFU) {
        return true;
    }
    return false;
}

int kira_utf8_cp_width(uint32_t cp) {
    if (!kira_utf8_is_valid_codepoint(cp)) {
        return -1;
    }
    if (cp == 0U) {
        return 0;
    }
    /* C0 and C1 control characters */
    if (cp < 0x20U || (cp >= 0x7FU && cp < 0xA0U)) {
        return -1;
    }
    if (is_zero_width_mark(cp)) {
        return 0;
    }
    if (kira_utf8_is_cjk_wide(cp) || is_wide_emoji(cp)) {
        return 2;
    }
    return 1;
}

int kira_utf8_str_width(const uint8_t *buf,
                        size_t len,
                        size_t *out_width) {
    if (out_width == NULL) {
        return KIRA_UTF8_ERR_ARGS;
    }
    if (len == 0U) {
        *out_width = 0U;
        return KIRA_UTF8_OK;
    }
    if (buf == NULL) {
        return KIRA_UTF8_ERR_ARGS;
    }

    size_t pos = 0U;
    size_t width = 0U;
    while (pos < len) {
        uint32_t cp = 0U;
        size_t consumed = 0U;
        int rc = kira_utf8_decode(buf + pos, len - pos, &cp, &consumed);
        if (rc != KIRA_UTF8_OK) {
            return rc;
        }
        int w = kira_utf8_cp_width(cp);
        if (w > 0) {
            width += (size_t)w;
        }
        pos += consumed;
    }

    *out_width = width;
    return KIRA_UTF8_OK;
}

int kira_utf8_truncate_bytes(const uint8_t *src,
                             size_t src_len,
                             size_t max_bytes,
                             uint8_t *dst,
                             size_t dst_cap,
                             size_t *out_len) {
    if (src == NULL && src_len > 0U) {
        return KIRA_UTF8_ERR_ARGS;
    }
    if (dst != NULL && dst_cap == 0U) {
        return KIRA_UTF8_ERR_BUFFER_SMALL;
    }

    size_t limit = max_bytes;
    if (dst != NULL && (dst_cap - 1U) < limit) {
        limit = dst_cap - 1U;
    }
    if (limit > src_len) {
        limit = src_len;
    }

    size_t pos = 0U;
    while (pos < src_len) {
        size_t consumed = 0U;
        int rc = kira_utf8_decode(src + pos, src_len - pos, NULL, &consumed);
        if (rc != KIRA_UTF8_OK) {
            return rc;
        }
        if (pos + consumed > limit) {
            break;
        }
        pos += consumed;
    }

    if (dst != NULL) {
        if (pos > 0U) {
            memcpy(dst, src, pos);
        }
        dst[pos] = '\0';
    }
    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_UTF8_OK;
}

int kira_utf8_truncate_width(const uint8_t *src,
                             size_t src_len,
                             size_t max_cols,
                             uint8_t *dst,
                             size_t dst_cap,
                             size_t *out_len,
                             size_t *out_cols) {
    if (src == NULL && src_len > 0U) {
        return KIRA_UTF8_ERR_ARGS;
    }
    if (dst != NULL && dst_cap == 0U) {
        return KIRA_UTF8_ERR_BUFFER_SMALL;
    }

    size_t byte_limit = src_len;
    if (dst != NULL && (dst_cap - 1U) < byte_limit) {
        byte_limit = dst_cap - 1U;
    }

    size_t pos = 0U;
    size_t cols = 0U;

    if (max_cols > 0U) {
        while (pos < src_len) {
            uint32_t cp = 0U;
            size_t consumed = 0U;
            int rc = kira_utf8_decode(src + pos, src_len - pos, &cp, &consumed);
            if (rc != KIRA_UTF8_OK) {
                return rc;
            }
            if (pos + consumed > byte_limit) {
                break;
            }
            int w = kira_utf8_cp_width(cp);
            size_t add_w = (w > 0) ? (size_t)w : 0U;
            if (cols + add_w > max_cols) {
                break;
            }
            cols += add_w;
            pos += consumed;
        }
    }

    if (dst != NULL) {
        if (pos > 0U) {
            memcpy(dst, src, pos);
        }
        dst[pos] = '\0';
    }
    if (out_len != NULL) {
        *out_len = pos;
    }
    if (out_cols != NULL) {
        *out_cols = cols;
    }
    return KIRA_UTF8_OK;
}
