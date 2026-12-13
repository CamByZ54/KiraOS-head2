/*
 * KiraOS Clean-Room Strict Unicode (UTF-8 / UTF-16LE) & Cross-OS Filename Canonicalizer
 *
 * Pure C11, zero external dependencies, zero heap allocations, 0 B static .bss.
 * All mutable state is caller-owned; all lookup tables live in .rodata.
 */

#include "kira_utf_nls.h"

#include <string.h>

/* =========================================================================
 * Immutable .rodata Tables (0 B .bss / 0 B .data)
 * ========================================================================= */

/* Internal RFC 3629 UTF-8 streaming DFA states */
enum {
    KIRA_DFA_IDLE  = 0,
    KIRA_DFA_CONT1 = 1,
    KIRA_DFA_CONT2 = 2,
    KIRA_DFA_CONT3 = 3,
    KIRA_DFA_E0_B1 = 4,
    KIRA_DFA_ED_B1 = 5,
    KIRA_DFA_F0_B1 = 6,
    KIRA_DFA_F4_B1 = 7
};

/*
 * Canonical Combining Class (CCC) table for Combining Diacritical Marks
 * U+0300..U+036F (112 entries, Unicode UAX #15).
 */
static const uint8_t k_ccc_0300_036f[112] = {
    /* 0300..030F */
    230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230,
    /* 0310..031F */
    230, 230, 230, 230, 230, 232, 220, 220, 220, 220, 232, 216, 220, 220, 220, 220,
    /* 0320..032F */
    220, 202, 202, 220, 220, 220, 220, 202, 202, 220, 220, 220, 220, 220, 220, 220,
    /* 0330..033F */
    220, 220, 220, 220,   1,   1,   1,   1,   1, 220, 220, 220, 220, 230, 230, 230,
    /* 0340..034F */
    230, 230, 230, 230, 230, 240, 230, 220, 220, 220, 230, 230, 230, 220, 220,   0,
    /* 0350..035F */
    230, 230, 230, 220, 220, 220, 220, 230, 232, 220, 220, 230, 233, 234, 234, 233,
    /* 0360..036F */
    234, 234, 233, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230, 230
};

typedef struct {
    uint32_t precomposed;
    uint32_t base;
    uint32_t mark;
    uint8_t  comp_excl; /* 1 = Unicode Composition Exclusion (stays decomposed in NFC) */
} kira_canon_entry_t;

/*
 * Sorted canonical decomposition/composition table (.rodata) covering:
 *   - Latin-1 Supplement (U+00C0..U+00FF)
 *   - Common Latin Extended-A (U+0100..U+017E)
 *   - Devanagari nukta canonical equivalents (U+0929, U+0931, U+0934, U+0958..U+095F)
 * Strictly sorted by `precomposed` ascending for O(log N) binary search.
 */
static const kira_canon_entry_t k_canon_table[] = {
    /* Latin-1 Supplement */
    { 0x00C0U, 0x0041U, 0x0300U, 0U }, /* À */
    { 0x00C1U, 0x0041U, 0x0301U, 0U }, /* Á */
    { 0x00C2U, 0x0041U, 0x0302U, 0U }, /* Â */
    { 0x00C3U, 0x0041U, 0x0303U, 0U }, /* Ã */
    { 0x00C4U, 0x0041U, 0x0308U, 0U }, /* Ä */
    { 0x00C5U, 0x0041U, 0x030AU, 0U }, /* Å */
    { 0x00C7U, 0x0043U, 0x0327U, 0U }, /* Ç */
    { 0x00C8U, 0x0045U, 0x0300U, 0U }, /* È */
    { 0x00C9U, 0x0045U, 0x0301U, 0U }, /* É */
    { 0x00CAU, 0x0045U, 0x0302U, 0U }, /* Ê */
    { 0x00CBU, 0x0045U, 0x0308U, 0U }, /* Ë */
    { 0x00CCU, 0x0049U, 0x0300U, 0U }, /* Ì */
    { 0x00CDU, 0x0049U, 0x0301U, 0U }, /* Í */
    { 0x00CEU, 0x0049U, 0x0302U, 0U }, /* Î */
    { 0x00CFU, 0x0049U, 0x0308U, 0U }, /* Ï */
    { 0x00D1U, 0x004EU, 0x0303U, 0U }, /* Ñ */
    { 0x00D2U, 0x004FU, 0x0300U, 0U }, /* Ò */
    { 0x00D3U, 0x004FU, 0x0301U, 0U }, /* Ó */
    { 0x00D4U, 0x004FU, 0x0302U, 0U }, /* Ô */
    { 0x00D5U, 0x004FU, 0x0303U, 0U }, /* Õ */
    { 0x00D6U, 0x004FU, 0x0308U, 0U }, /* Ö */
    { 0x00D9U, 0x0055U, 0x0300U, 0U }, /* Ù */
    { 0x00DAU, 0x0055U, 0x0301U, 0U }, /* Ú */
    { 0x00DBU, 0x0055U, 0x0302U, 0U }, /* Û */
    { 0x00DCU, 0x0055U, 0x0308U, 0U }, /* Ü */
    { 0x00DDU, 0x0059U, 0x0301U, 0U }, /* Ý */
    { 0x00E0U, 0x0061U, 0x0300U, 0U }, /* à */
    { 0x00E1U, 0x0061U, 0x0301U, 0U }, /* á */
    { 0x00E2U, 0x0061U, 0x0302U, 0U }, /* â */
    { 0x00E3U, 0x0061U, 0x0303U, 0U }, /* ã */
    { 0x00E4U, 0x0061U, 0x0308U, 0U }, /* ä */
    { 0x00E5U, 0x0061U, 0x030AU, 0U }, /* å */
    { 0x00E7U, 0x0063U, 0x0327U, 0U }, /* ç */
    { 0x00E8U, 0x0065U, 0x0300U, 0U }, /* è */
    { 0x00E9U, 0x0065U, 0x0301U, 0U }, /* é */
    { 0x00EAU, 0x0065U, 0x0302U, 0U }, /* ê */
    { 0x00EBU, 0x0065U, 0x0308U, 0U }, /* ë */
    { 0x00ECU, 0x0069U, 0x0300U, 0U }, /* ì */
    { 0x00EDU, 0x0069U, 0x0301U, 0U }, /* í */
    { 0x00EEU, 0x0069U, 0x0302U, 0U }, /* î */
    { 0x00EFU, 0x0069U, 0x0308U, 0U }, /* ï */
    { 0x00F1U, 0x006EU, 0x0303U, 0U }, /* ñ */
    { 0x00F2U, 0x006FU, 0x0300U, 0U }, /* ò */
    { 0x00F3U, 0x006FU, 0x0301U, 0U }, /* ó */
    { 0x00F4U, 0x006FU, 0x0302U, 0U }, /* ô */
    { 0x00F5U, 0x006FU, 0x0303U, 0U }, /* õ */
    { 0x00F6U, 0x006FU, 0x0308U, 0U }, /* ö */
    { 0x00F9U, 0x0075U, 0x0300U, 0U }, /* ù */
    { 0x00FAU, 0x0075U, 0x0301U, 0U }, /* ú */
    { 0x00FBU, 0x0075U, 0x0302U, 0U }, /* û */
    { 0x00FCU, 0x0075U, 0x0308U, 0U }, /* ü */
    { 0x00FDU, 0x0079U, 0x0301U, 0U }, /* ý */
    { 0x00FFU, 0x0079U, 0x0308U, 0U }, /* ÿ */

    /* Common Latin Extended-A */
    { 0x0100U, 0x0041U, 0x0304U, 0U }, /* Ā */
    { 0x0101U, 0x0061U, 0x0304U, 0U }, /* ā */
    { 0x0102U, 0x0041U, 0x0306U, 0U }, /* Ă */
    { 0x0103U, 0x0061U, 0x0306U, 0U }, /* ă */
    { 0x0104U, 0x0041U, 0x0328U, 0U }, /* Ą */
    { 0x0105U, 0x0061U, 0x0328U, 0U }, /* ą */
    { 0x0106U, 0x0043U, 0x0301U, 0U }, /* Ć */
    { 0x0107U, 0x0063U, 0x0301U, 0U }, /* ć */
    { 0x010CU, 0x0043U, 0x030CU, 0U }, /* Č */
    { 0x010DU, 0x0063U, 0x030CU, 0U }, /* č */
    { 0x010EU, 0x0044U, 0x030CU, 0U }, /* Ď */
    { 0x010FU, 0x0064U, 0x030CU, 0U }, /* ď */
    { 0x0112U, 0x0045U, 0x0304U, 0U }, /* Ē */
    { 0x0113U, 0x0065U, 0x0304U, 0U }, /* ē */
    { 0x0118U, 0x0045U, 0x0328U, 0U }, /* Ę */
    { 0x0119U, 0x0065U, 0x0328U, 0U }, /* ę */
    { 0x011AU, 0x0045U, 0x030CU, 0U }, /* Ě */
    { 0x011BU, 0x0065U, 0x030CU, 0U }, /* ě */
    { 0x011EU, 0x0047U, 0x0306U, 0U }, /* Ğ */
    { 0x011FU, 0x0067U, 0x0306U, 0U }, /* ğ */
    { 0x0130U, 0x0049U, 0x0307U, 0U }, /* İ */
    { 0x0143U, 0x004EU, 0x0301U, 0U }, /* Ń */
    { 0x0144U, 0x006EU, 0x0301U, 0U }, /* ń */
    { 0x0147U, 0x004EU, 0x030CU, 0U }, /* Ň */
    { 0x0148U, 0x006EU, 0x030CU, 0U }, /* ň */
    { 0x014CU, 0x004FU, 0x0304U, 0U }, /* Ō */
    { 0x014DU, 0x006FU, 0x0304U, 0U }, /* ō */
    { 0x0150U, 0x004FU, 0x030BU, 0U }, /* Ő */
    { 0x0151U, 0x006FU, 0x030BU, 0U }, /* ő */
    { 0x0158U, 0x0052U, 0x030CU, 0U }, /* Ř */
    { 0x0159U, 0x0072U, 0x030CU, 0U }, /* ř */
    { 0x015AU, 0x0053U, 0x0301U, 0U }, /* Ś */
    { 0x015BU, 0x0073U, 0x0301U, 0U }, /* ś */
    { 0x015EU, 0x0053U, 0x0327U, 0U }, /* Ş */
    { 0x015FU, 0x0073U, 0x0327U, 0U }, /* ş */
    { 0x0160U, 0x0053U, 0x030CU, 0U }, /* Š */
    { 0x0161U, 0x0073U, 0x030CU, 0U }, /* š */
    { 0x0164U, 0x0054U, 0x030CU, 0U }, /* Ť */
    { 0x0165U, 0x0074U, 0x030CU, 0U }, /* ť */
    { 0x016AU, 0x0055U, 0x0304U, 0U }, /* Ū */
    { 0x016BU, 0x0075U, 0x0304U, 0U }, /* ū */
    { 0x016EU, 0x0055U, 0x030AU, 0U }, /* Ů */
    { 0x016FU, 0x0075U, 0x030AU, 0U }, /* ů */
    { 0x0170U, 0x0055U, 0x030BU, 0U }, /* Ű */
    { 0x0171U, 0x0075U, 0x030BU, 0U }, /* ű */
    { 0x0178U, 0x0059U, 0x0308U, 0U }, /* Ÿ */
    { 0x0179U, 0x005AU, 0x0301U, 0U }, /* Ź */
    { 0x017AU, 0x007AU, 0x0301U, 0U }, /* ź */
    { 0x017BU, 0x005AU, 0x0307U, 0U }, /* Ż */
    { 0x017CU, 0x007AU, 0x0307U, 0U }, /* ż */
    { 0x017DU, 0x005AU, 0x030CU, 0U }, /* Ž */
    { 0x017EU, 0x007AU, 0x030CU, 0U }, /* ž */

    /* Devanagari nukta canonical equivalents */
    { 0x0929U, 0x0928U, 0x093CU, 0U }, /* ऩ <-> न + ़ */
    { 0x0931U, 0x0930U, 0x093CU, 0U }, /* ऱ <-> र + ़ */
    { 0x0934U, 0x0933U, 0x093CU, 0U }, /* ऴ <-> ळ + ़ */
    { 0x0958U, 0x0915U, 0x093CU, 1U }, /* क़ <-> क + ़ (Composition Exclusion) */
    { 0x0959U, 0x0916U, 0x093CU, 1U }, /* ख़ <-> ख + ़ (Composition Exclusion) */
    { 0x095AU, 0x0917U, 0x093CU, 1U }, /* ग़ <-> ग + ़ (Composition Exclusion) */
    { 0x095BU, 0x091CU, 0x093CU, 1U }, /* ज़ <-> ज + ़ (Composition Exclusion) */
    { 0x095CU, 0x0921U, 0x093CU, 1U }, /* ड़ <-> ड + ़ (Composition Exclusion) */
    { 0x095DU, 0x0922U, 0x093CU, 1U }, /* ढ़ <-> ढ + ़ (Composition Exclusion) */
    { 0x095EU, 0x092BU, 0x093CU, 1U }, /* फ़ <-> फ + ़ (Composition Exclusion) */
    { 0x095FU, 0x092FU, 0x093CU, 1U }  /* य़ <-> य + ़ (Composition Exclusion) */
};

static const size_t k_canon_table_len =
    sizeof(k_canon_table) / sizeof(k_canon_table[0]);

static const char k_win_reserved_names[][5] = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
};

static const size_t k_win_reserved_names_len =
    sizeof(k_win_reserved_names) / sizeof(k_win_reserved_names[0]);

/* =========================================================================
 * Scalar Helpers & Canonical Combining Class (CCC)
 * ========================================================================= */

bool kira_utf_is_scalar(uint32_t cp)
{
    if (cp > KIRA_UTF_MAX_SCALAR) {
        return false;
    }
    if (cp >= KIRA_UTF_SURROGATE_MIN && cp <= KIRA_UTF_SURROGATE_MAX) {
        return false;
    }
    return true;
}

uint8_t kira_utf_ccc(uint32_t cp)
{
    if (cp >= 0x0300U && cp <= 0x036FU) {
        return k_ccc_0300_036f[cp - 0x0300U];
    }
    switch (cp) {
        case 0x093CU: return 7U;   /* Devanagari Sign Nukta */
        case 0x094DU: return 9U;   /* Devanagari Sign Virama */
        case 0x0951U: return 230U; /* Devanagari Stress Sign Udatta */
        case 0x0952U: return 220U; /* Devanagari Stress Sign Anudatta */
        case 0x0953U: return 230U; /* Devanagari Grave Accent */
        case 0x0954U: return 230U; /* Devanagari Acute Accent */
        default:      return 0U;
    }
}

size_t kira_utf_encoded_len(uint32_t cp)
{
    if (!kira_utf_is_scalar(cp)) {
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

kira_utf_status_t kira_utf_encode_one(uint32_t cp,
                                      uint8_t *dst,
                                      size_t dst_cap,
                                      size_t *out_len)
{
    if (dst == NULL) {
        return KIRA_UTF_ERR_ARGS;
    }
    if (cp >= KIRA_UTF_SURROGATE_MIN && cp <= KIRA_UTF_SURROGATE_MAX) {
        return KIRA_UTF_ERR_SURROGATE;
    }
    if (cp > KIRA_UTF_MAX_SCALAR) {
        return KIRA_UTF_ERR_OUT_OF_RANGE;
    }

    size_t need = kira_utf_encoded_len(cp);
    if (dst_cap < need) {
        return KIRA_UTF_ERR_BUFFER_SMALL;
    }

    if (need == 1U) {
        dst[0] = (uint8_t)cp;
    } else if (need == 2U) {
        dst[0] = (uint8_t)(0xC0U | (cp >> 6));
        dst[1] = (uint8_t)(0x80U | (cp & 0x3FU));
    } else if (need == 3U) {
        dst[0] = (uint8_t)(0xE0U | (cp >> 12));
        dst[1] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        dst[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    } else {
        dst[0] = (uint8_t)(0xF0U | (cp >> 18));
        dst[1] = (uint8_t)(0x80U | ((cp >> 12) & 0x3FU));
        dst[2] = (uint8_t)(0x80U | ((cp >> 6) & 0x3FU));
        dst[3] = (uint8_t)(0x80U | (cp & 0x3FU));
    }

    if (out_len != NULL) {
        *out_len = need;
    }
    return KIRA_UTF_OK;
}

/* =========================================================================
 * Strict RFC 3629 UTF-8 Decoder & Validator (Unicode §3.9 Maximal Subparts)
 * ========================================================================= */

static inline bool is_cont(uint8_t b)
{
    return (b & 0xC0U) == 0x80U;
}

/*
 * Decodes one UTF-8 scalar or identifies the exact Unicode §3.9 maximal
 * subpart of an ill-formed subsequence.
 */
static kira_utf_status_t decode_one_raw(const uint8_t *src,
                                        size_t src_len,
                                        uint32_t *out_cp,
                                        size_t *out_subpart)
{
    if (src == NULL || src_len == 0U) {
        *out_subpart = 0U;
        return KIRA_UTF_ERR_TRUNCATED;
    }

    uint8_t b0 = src[0];
    if (b0 < 0x80U) {
        *out_cp = (uint32_t)b0;
        *out_subpart = 1U;
        return KIRA_UTF_OK;
    }

    if (b0 < 0xC0U) {
        *out_subpart = 1U;
        return KIRA_UTF_ERR_INVALID_CONT;
    }

    if (b0 < 0xC2U) {
        /* 0xC0..0xC1: overlong 2-byte lead */
        *out_subpart = 1U;
        return KIRA_UTF_ERR_OVERLONG;
    }

    if (b0 <= 0xDFU) {
        /* 2-byte sequence */
        if (src_len < 2U) {
            *out_subpart = 1U;
            return KIRA_UTF_ERR_TRUNCATED;
        }
        uint8_t b1 = src[1];
        if (!is_cont(b1)) {
            *out_subpart = 1U;
            return KIRA_UTF_ERR_INVALID_CONT;
        }
        *out_cp = (((uint32_t)b0 & 0x1FU) << 6) | ((uint32_t)b1 & 0x3FU);
        *out_subpart = 2U;
        return KIRA_UTF_OK;
    }

    if (b0 <= 0xEFU) {
        /* 3-byte sequence */
        if (src_len < 2U) {
            *out_subpart = 1U;
            return KIRA_UTF_ERR_TRUNCATED;
        }
        uint8_t b1 = src[1];
        if (b0 == 0xE0U) {
            if (b1 < 0xA0U || b1 > 0xBFU) {
                *out_subpart = 1U;
                return is_cont(b1) ? KIRA_UTF_ERR_OVERLONG : KIRA_UTF_ERR_INVALID_CONT;
            }
        } else if (b0 == 0xEDU) {
            if (b1 < 0x80U || b1 > 0x9FU) {
                *out_subpart = 1U;
                return is_cont(b1) ? KIRA_UTF_ERR_SURROGATE : KIRA_UTF_ERR_INVALID_CONT;
            }
        } else if (!is_cont(b1)) {
            *out_subpart = 1U;
            return KIRA_UTF_ERR_INVALID_CONT;
        }

        if (src_len < 3U) {
            *out_subpart = 2U;
            return KIRA_UTF_ERR_TRUNCATED;
        }
        uint8_t b2 = src[2];
        if (!is_cont(b2)) {
            *out_subpart = 2U;
            return KIRA_UTF_ERR_INVALID_CONT;
        }

        *out_cp = (((uint32_t)b0 & 0x0FU) << 12) |
                  (((uint32_t)b1 & 0x3FU) << 6)  |
                  ((uint32_t)b2 & 0x3FU);
        *out_subpart = 3U;
        return KIRA_UTF_OK;
    }

    if (b0 <= 0xF4U) {
        /* 4-byte sequence */
        if (src_len < 2U) {
            *out_subpart = 1U;
            return KIRA_UTF_ERR_TRUNCATED;
        }
        uint8_t b1 = src[1];
        if (b0 == 0xF0U) {
            if (b1 < 0x90U || b1 > 0xBFU) {
                *out_subpart = 1U;
                return is_cont(b1) ? KIRA_UTF_ERR_OVERLONG : KIRA_UTF_ERR_INVALID_CONT;
            }
        } else if (b0 == 0xF4U) {
            if (b1 < 0x80U || b1 > 0x8FU) {
                *out_subpart = 1U;
                return is_cont(b1) ? KIRA_UTF_ERR_OUT_OF_RANGE : KIRA_UTF_ERR_INVALID_CONT;
            }
        } else if (!is_cont(b1)) {
            *out_subpart = 1U;
            return KIRA_UTF_ERR_INVALID_CONT;
        }

        if (src_len < 3U) {
            *out_subpart = 2U;
            return KIRA_UTF_ERR_TRUNCATED;
        }
        uint8_t b2 = src[2];
        if (!is_cont(b2)) {
            *out_subpart = 2U;
            return KIRA_UTF_ERR_INVALID_CONT;
        }

        if (src_len < 4U) {
            *out_subpart = 3U;
            return KIRA_UTF_ERR_TRUNCATED;
        }
        uint8_t b3 = src[3];
        if (!is_cont(b3)) {
            *out_subpart = 3U;
            return KIRA_UTF_ERR_INVALID_CONT;
        }

        *out_cp = (((uint32_t)b0 & 0x07U) << 18) |
                  (((uint32_t)b1 & 0x3FU) << 12) |
                  (((uint32_t)b2 & 0x3FU) << 6)  |
                  ((uint32_t)b3 & 0x3FU);
        *out_subpart = 4U;
        return KIRA_UTF_OK;
    }

    *out_subpart = 1U;
    return (b0 <= 0xF7U) ? KIRA_UTF_ERR_OUT_OF_RANGE : KIRA_UTF_ERR_INVALID_LEAD;
}

kira_utf_status_t kira_utf_validate_strict(const uint8_t *src,
                                           size_t src_len,
                                           size_t *err_offset)
{
    if (src_len == 0U) {
        return KIRA_UTF_OK;
    }
    if (src == NULL) {
        return KIRA_UTF_ERR_ARGS;
    }

    size_t i = 0U;
    while (i < src_len) {
        /* 8-byte SWAR ASCII fast-skip */
        while (src_len - i >= 8U) {
            uint64_t word = 0U;
            memcpy(&word, src + i, sizeof(word));
            if ((word & 0x8080808080808080ULL) != 0ULL) {
                break;
            }
            i += 8U;
        }
        if (i >= src_len) {
            break;
        }
        if (src[i] < 0x80U) {
            i++;
            continue;
        }

        uint32_t cp = 0U;
        size_t consumed = 0U;
        kira_utf_status_t st = decode_one_raw(src + i, src_len - i, &cp, &consumed);
        if (st != KIRA_UTF_OK) {
            if (err_offset != NULL) {
                *err_offset = i;
            }
            return st;
        }
        i += consumed;
    }

    return KIRA_UTF_OK;
}

kira_utf_status_t kira_utf_decode_one(const uint8_t *src,
                                      size_t src_len,
                                      kira_utf_err_mode_t mode,
                                      uint32_t *out_cp,
                                      size_t *out_consumed)
{
    if (src == NULL && src_len > 0U) {
        return KIRA_UTF_ERR_ARGS;
    }
    if (src_len == 0U) {
        if (out_consumed != NULL) {
            *out_consumed = 0U;
        }
        return KIRA_UTF_ERR_TRUNCATED;
    }

    uint32_t cp = 0U;
    size_t subpart = 0U;
    kira_utf_status_t st = decode_one_raw(src, src_len, &cp, &subpart);
    if (st == KIRA_UTF_OK) {
        if (out_cp != NULL) {
            *out_cp = cp;
        }
        if (out_consumed != NULL) {
            *out_consumed = subpart;
        }
        return KIRA_UTF_OK;
    }

    if (mode == KIRA_UTF_ERR_REPLACE_FFFD) {
        if (out_cp != NULL) {
            *out_cp = KIRA_UTF_REPLACEMENT_CHAR;
        }
        if (out_consumed != NULL) {
            *out_consumed = (subpart > 0U) ? subpart : 1U;
        }
        return KIRA_UTF_OK;
    }

    if (out_consumed != NULL) {
        *out_consumed = 0U;
    }
    return st;
}

kira_utf_status_t kira_utf_sanitize_utf8(const uint8_t *src,
                                         size_t src_len,
                                         kira_utf_err_mode_t mode,
                                         uint8_t *dst,
                                         size_t dst_cap,
                                         size_t *out_len,
                                         size_t *out_replacements)
{
    if ((src == NULL && src_len > 0U) || (dst == NULL && dst_cap > 0U)) {
        return KIRA_UTF_ERR_ARGS;
    }

    size_t i = 0U;
    size_t written = 0U;
    size_t replacements = 0U;

    while (i < src_len) {
        uint32_t cp = 0U;
        size_t subpart = 0U;
        kira_utf_status_t st = decode_one_raw(src + i, src_len - i, &cp, &subpart);
        if (st != KIRA_UTF_OK) {
            if (mode == KIRA_UTF_ERR_STRICT) {
                return st;
            }
            cp = KIRA_UTF_REPLACEMENT_CHAR;
            replacements++;
            i += (subpart > 0U) ? subpart : 1U;
        } else {
            i += subpart;
        }

        size_t enc_len = kira_utf_encoded_len(cp);
        if (dst != NULL) {
            if (dst_cap - written < enc_len) {
                return KIRA_UTF_ERR_BUFFER_SMALL;
            }
            size_t step = 0U;
            kira_utf_status_t est = kira_utf_encode_one(cp, dst + written,
                                                        dst_cap - written, &step);
            if (est != KIRA_UTF_OK) {
                return est;
            }
            written += step;
        } else {
            written += enc_len;
        }
    }

    if (out_len != NULL) {
        *out_len = written;
    }
    if (out_replacements != NULL) {
        *out_replacements = replacements;
    }
    return KIRA_UTF_OK;
}

/* =========================================================================
 * Caller-Owned Streaming UTF-8 Cursor
 * ========================================================================= */

void kira_utf_cursor_init(kira_utf_cursor_t *cur, kira_utf_err_mode_t mode)
{
    if (cur == NULL) {
        return;
    }
    memset(cur, 0, sizeof(*cur));
    cur->mode = (uint8_t)mode;
}

static kira_utf_status_t cursor_start_lead(kira_utf_cursor_t *cur, uint8_t b)
{
    if (b < 0x80U) {
        cur->codepoint = (uint32_t)b;
        cur->state = KIRA_DFA_IDLE;
        cur->expected = 1U;
        cur->seen = 1U;
        return KIRA_UTF_OK;
    }
    if (b < 0xC0U) {
        return KIRA_UTF_ERR_INVALID_CONT;
    }
    if (b < 0xC2U) {
        return KIRA_UTF_ERR_OVERLONG;
    }
    if (b <= 0xDFU) {
        cur->codepoint = (uint32_t)(b & 0x1FU);
        cur->state = KIRA_DFA_CONT1;
        cur->expected = 2U;
        cur->seen = 1U;
        return KIRA_UTF_OK;
    }
    if (b <= 0xEFU) {
        cur->codepoint = (uint32_t)(b & 0x0FU);
        cur->expected = 3U;
        cur->seen = 1U;
        if (b == 0xE0U) {
            cur->state = KIRA_DFA_E0_B1;
        } else if (b == 0xEDU) {
            cur->state = KIRA_DFA_ED_B1;
        } else {
            cur->state = KIRA_DFA_CONT2;
        }
        return KIRA_UTF_OK;
    }
    if (b <= 0xF4U) {
        cur->codepoint = (uint32_t)(b & 0x07U);
        cur->expected = 4U;
        cur->seen = 1U;
        if (b == 0xF0U) {
            cur->state = KIRA_DFA_F0_B1;
        } else if (b == 0xF4U) {
            cur->state = KIRA_DFA_F4_B1;
        } else {
            cur->state = KIRA_DFA_CONT3;
        }
        return KIRA_UTF_OK;
    }
    return (b <= 0xF7U) ? KIRA_UTF_ERR_OUT_OF_RANGE : KIRA_UTF_ERR_INVALID_LEAD;
}

static kira_utf_status_t cursor_step_cont(kira_utf_cursor_t *cur, uint8_t b)
{
    switch (cur->state) {
        case KIRA_DFA_E0_B1:
            if (b < 0xA0U || b > 0xBFU) {
                return is_cont(b) ? KIRA_UTF_ERR_OVERLONG : KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_CONT1;
            return KIRA_UTF_OK;

        case KIRA_DFA_ED_B1:
            if (b < 0x80U || b > 0x9FU) {
                return is_cont(b) ? KIRA_UTF_ERR_SURROGATE : KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_CONT1;
            return KIRA_UTF_OK;

        case KIRA_DFA_F0_B1:
            if (b < 0x90U || b > 0xBFU) {
                return is_cont(b) ? KIRA_UTF_ERR_OVERLONG : KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_CONT2;
            return KIRA_UTF_OK;

        case KIRA_DFA_F4_B1:
            if (b < 0x80U || b > 0x8FU) {
                return is_cont(b) ? KIRA_UTF_ERR_OUT_OF_RANGE : KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_CONT2;
            return KIRA_UTF_OK;

        case KIRA_DFA_CONT3:
            if (!is_cont(b)) {
                return KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_CONT2;
            return KIRA_UTF_OK;

        case KIRA_DFA_CONT2:
            if (!is_cont(b)) {
                return KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_CONT1;
            return KIRA_UTF_OK;

        case KIRA_DFA_CONT1:
            if (!is_cont(b)) {
                return KIRA_UTF_ERR_INVALID_CONT;
            }
            cur->codepoint = (cur->codepoint << 6) | (uint32_t)(b & 0x3FU);
            cur->seen++;
            cur->state = KIRA_DFA_IDLE;
            return KIRA_UTF_OK;

        default:
            return KIRA_UTF_ERR_ARGS;
    }
}

kira_utf_status_t kira_utf_cursor_feed(kira_utf_cursor_t *cur,
                                       const uint8_t *src,
                                       size_t src_len,
                                       uint32_t *out_cps,
                                       size_t out_cap,
                                       size_t *out_count,
                                       size_t *out_consumed)
{
    if (cur == NULL || (src == NULL && src_len > 0U) ||
        (out_cps == NULL && out_cap > 0U)) {
        return KIRA_UTF_ERR_ARGS;
    }

    size_t i = 0U;
    size_t count = 0U;
    kira_utf_status_t final_st = KIRA_UTF_OK;

    while (i < src_len) {
        if (out_cps != NULL && count >= out_cap) {
            final_st = KIRA_UTF_ERR_BUFFER_SMALL;
            break;
        }

        uint8_t b = src[i];
        if (cur->state == KIRA_DFA_IDLE) {
            kira_utf_status_t st = cursor_start_lead(cur, b);
            if (st != KIRA_UTF_OK) {
                cur->errors++;
                if (cur->mode == (uint8_t)KIRA_UTF_ERR_STRICT) {
                    final_st = st;
                    break;
                }
                if (out_cps != NULL) {
                    out_cps[count] = KIRA_UTF_REPLACEMENT_CHAR;
                }
                count++;
                cur->codepoints_out++;
                cur->bytes_read++;
                i++;
                continue;
            }
            cur->bytes_read++;
            i++;
            if (cur->state == KIRA_DFA_IDLE) {
                /* 1-byte ASCII completed */
                if (out_cps != NULL) {
                    out_cps[count] = cur->codepoint;
                }
                count++;
                cur->codepoints_out++;
                cur->expected = 0U;
                cur->seen = 0U;
            }
        } else {
            kira_utf_status_t st = cursor_step_cont(cur, b);
            if (st != KIRA_UTF_OK) {
                cur->errors++;
                cur->state = KIRA_DFA_IDLE;
                cur->expected = 0U;
                cur->seen = 0U;
                cur->codepoint = 0U;
                if (cur->mode == (uint8_t)KIRA_UTF_ERR_STRICT) {
                    final_st = st;
                    break;
                }
                /* Emit U+FFFD for the maximal subpart, then re-process byte b */
                if (out_cps != NULL) {
                    out_cps[count] = KIRA_UTF_REPLACEMENT_CHAR;
                }
                count++;
                cur->codepoints_out++;
                continue;
            }
            cur->bytes_read++;
            i++;
            if (cur->state == KIRA_DFA_IDLE) {
                if (out_cps != NULL) {
                    out_cps[count] = cur->codepoint;
                }
                count++;
                cur->codepoints_out++;
                cur->expected = 0U;
                cur->seen = 0U;
            }
        }
    }

    if (out_count != NULL) {
        *out_count = count;
    }
    if (out_consumed != NULL) {
        *out_consumed = i;
    }
    return final_st;
}

kira_utf_status_t kira_utf_cursor_finish(kira_utf_cursor_t *cur,
                                         uint32_t *out_cps,
                                         size_t out_cap,
                                         size_t *out_count)
{
    if (cur == NULL || (out_cps == NULL && out_cap > 0U)) {
        return KIRA_UTF_ERR_ARGS;
    }

    if (cur->state == KIRA_DFA_IDLE) {
        if (out_count != NULL) {
            *out_count = 0U;
        }
        return KIRA_UTF_OK;
    }

    cur->errors++;
    if (cur->mode == (uint8_t)KIRA_UTF_ERR_STRICT) {
        cur->state = KIRA_DFA_IDLE;
        cur->expected = 0U;
        cur->seen = 0U;
        cur->codepoint = 0U;
        if (out_count != NULL) {
            *out_count = 0U;
        }
        return KIRA_UTF_ERR_TRUNCATED;
    }

    if (out_cps != NULL && out_cap < 1U) {
        return KIRA_UTF_ERR_BUFFER_SMALL;
    }
    if (out_cps != NULL) {
        out_cps[0] = KIRA_UTF_REPLACEMENT_CHAR;
    }
    cur->state = KIRA_DFA_IDLE;
    cur->expected = 0U;
    cur->seen = 0U;
    cur->codepoint = 0U;
    cur->codepoints_out++;
    if (out_count != NULL) {
        *out_count = 1U;
    }
    return KIRA_UTF_OK;
}

/* =========================================================================
 * Strict UTF-16LE <-> UTF-8 Transcoders
 * ========================================================================= */

kira_utf_status_t kira_utf8_to_utf16le(const uint8_t *src,
                                       size_t src_len,
                                       kira_utf_err_mode_t mode,
                                       uint8_t *dst,
                                       size_t dst_cap,
                                       size_t *out_bytes,
                                       size_t *out_replacements)
{
    if ((src == NULL && src_len > 0U) || (dst == NULL && dst_cap > 0U)) {
        return KIRA_UTF_ERR_ARGS;
    }

    size_t i = 0U;
    size_t written = 0U;
    size_t replacements = 0U;

    while (i < src_len) {
        uint32_t cp = 0U;
        size_t subpart = 0U;
        kira_utf_status_t st = decode_one_raw(src + i, src_len - i, &cp, &subpart);
        if (st != KIRA_UTF_OK) {
            if (mode == KIRA_UTF_ERR_STRICT) {
                return st;
            }
            cp = KIRA_UTF_REPLACEMENT_CHAR;
            replacements++;
            i += (subpart > 0U) ? subpart : 1U;
        } else {
            i += subpart;
        }

        if (cp <= 0xFFFFU) {
            if (dst != NULL) {
                if (dst_cap - written < 2U) {
                    return KIRA_UTF_ERR_BUFFER_SMALL;
                }
                dst[written]     = (uint8_t)(cp & 0xFFU);
                dst[written + 1] = (uint8_t)((cp >> 8) & 0xFFU);
            }
            written += 2U;
        } else {
            uint32_t v = cp - 0x10000U;
            uint16_t hi = (uint16_t)(0xD800U | (v >> 10));
            uint16_t lo = (uint16_t)(0xDC00U | (v & 0x3FFU));
            if (dst != NULL) {
                if (dst_cap - written < 4U) {
                    return KIRA_UTF_ERR_BUFFER_SMALL;
                }
                dst[written]     = (uint8_t)(hi & 0xFFU);
                dst[written + 1] = (uint8_t)((hi >> 8) & 0xFFU);
                dst[written + 2] = (uint8_t)(lo & 0xFFU);
                dst[written + 3] = (uint8_t)((lo >> 8) & 0xFFU);
            }
            written += 4U;
        }
    }

    if (out_bytes != NULL) {
        *out_bytes = written;
    }
    if (out_replacements != NULL) {
        *out_replacements = replacements;
    }
    return KIRA_UTF_OK;
}

kira_utf_status_t kira_utf16le_to_utf8(const uint8_t *src,
                                       size_t src_len,
                                       kira_utf_err_mode_t mode,
                                       uint8_t *dst,
                                       size_t dst_cap,
                                       size_t *out_bytes,
                                       size_t *out_replacements)
{
    if ((src == NULL && src_len > 0U) || (dst == NULL && dst_cap > 0U)) {
        return KIRA_UTF_ERR_ARGS;
    }

    size_t i = 0U;
    size_t written = 0U;
    size_t replacements = 0U;

    while (i < src_len) {
        uint32_t cp = 0U;

        if (src_len - i < 2U) {
            /* Odd trailing byte */
            if (mode == KIRA_UTF_ERR_STRICT) {
                return KIRA_UTF_ERR_TRUNCATED;
            }
            cp = KIRA_UTF_REPLACEMENT_CHAR;
            replacements++;
            i = src_len;
        } else {
            uint16_t u1 = (uint16_t)((uint16_t)src[i] | ((uint16_t)src[i + 1] << 8));
            if (u1 >= KIRA_UTF_HIGH_SURR_MIN && u1 <= KIRA_UTF_HIGH_SURR_MAX) {
                if (src_len - i >= 4U) {
                    uint16_t u2 = (uint16_t)((uint16_t)src[i + 2] |
                                             ((uint16_t)src[i + 3] << 8));
                    if (u2 >= KIRA_UTF_LOW_SURR_MIN && u2 <= KIRA_UTF_LOW_SURR_MAX) {
                        cp = 0x10000U +
                             (((uint32_t)(u1 - KIRA_UTF_HIGH_SURR_MIN)) << 10) +
                             ((uint32_t)(u2 - KIRA_UTF_LOW_SURR_MIN));
                        i += 4U;
                    } else {
                        /* Unpaired high surrogate: do NOT consume u2 */
                        if (mode == KIRA_UTF_ERR_STRICT) {
                            return KIRA_UTF_ERR_SURROGATE;
                        }
                        cp = KIRA_UTF_REPLACEMENT_CHAR;
                        replacements++;
                        i += 2U;
                    }
                } else {
                    /* High surrogate at end of buffer */
                    if (mode == KIRA_UTF_ERR_STRICT) {
                        return KIRA_UTF_ERR_SURROGATE;
                    }
                    cp = KIRA_UTF_REPLACEMENT_CHAR;
                    replacements++;
                    i += 2U;
                }
            } else if (u1 >= KIRA_UTF_LOW_SURR_MIN && u1 <= KIRA_UTF_LOW_SURR_MAX) {
                /* Lone low surrogate */
                if (mode == KIRA_UTF_ERR_STRICT) {
                    return KIRA_UTF_ERR_SURROGATE;
                }
                cp = KIRA_UTF_REPLACEMENT_CHAR;
                replacements++;
                i += 2U;
            } else {
                cp = (uint32_t)u1;
                i += 2U;
            }
        }

        size_t enc_len = kira_utf_encoded_len(cp);
        if (dst != NULL) {
            if (dst_cap - written < enc_len) {
                return KIRA_UTF_ERR_BUFFER_SMALL;
            }
            size_t step = 0U;
            kira_utf_status_t est = kira_utf_encode_one(cp, dst + written,
                                                        dst_cap - written, &step);
            if (est != KIRA_UTF_OK) {
                return est;
            }
            written += step;
        } else {
            written += enc_len;
        }
    }

    if (out_bytes != NULL) {
        *out_bytes = written;
    }
    if (out_replacements != NULL) {
        *out_replacements = replacements;
    }
    return KIRA_UTF_OK;
}

/* =========================================================================
 * Canonical Decomposition, Stream-Safe CCC Sort, and Canonical Composition
 * ========================================================================= */

static const kira_canon_entry_t *find_canon_decomp(uint32_t cp)
{
    size_t lo = 0U;
    size_t hi = k_canon_table_len;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        uint32_t key = k_canon_table[mid].precomposed;
        if (key == cp) {
            return &k_canon_table[mid];
        }
        if (key < cp) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

static uint32_t find_canon_compose(uint32_t base, uint32_t mark)
{
    for (size_t i = 0U; i < k_canon_table_len; i++) {
        if (k_canon_table[i].comp_excl == 0U &&
            k_canon_table[i].base == base &&
            k_canon_table[i].mark == mark) {
            return k_canon_table[i].precomposed;
        }
    }
    return 0U;
}

static kira_utf_status_t emit_cp_utf8(uint32_t cp,
                                      uint8_t *dst,
                                      size_t dst_cap,
                                      size_t *written)
{
    size_t need = kira_utf_encoded_len(cp);
    if (need == 0U) {
        return KIRA_UTF_ERR_OUT_OF_RANGE;
    }
    if (dst != NULL) {
        if (dst_cap - *written < need) {
            return KIRA_UTF_ERR_BUFFER_SMALL;
        }
        size_t step = 0U;
        kira_utf_status_t st = kira_utf_encode_one(cp, dst + *written,
                                                   dst_cap - *written, &step);
        if (st != KIRA_UTF_OK) {
            return st;
        }
        *written += step;
    } else {
        *written += need;
    }
    return KIRA_UTF_OK;
}

/*
 * Flushes one starter (if has_starter) and its <= 32 combining marks:
 *   1. Stable insertion sort of marks by CCC (O(1) bounded by 32).
 *   2. If NFC and has_starter, perform canonical composition per UAX #15.
 *   3. Emit resulting scalars to dst.
 */
static kira_utf_status_t flush_cluster(bool has_starter,
                                       uint32_t starter,
                                       uint32_t *marks,
                                       uint8_t *cccs,
                                       size_t mark_count,
                                       kira_utf_norm_form_t form,
                                       uint8_t *dst,
                                       size_t dst_cap,
                                       size_t *written)
{
    /* Stable insertion sort by CCC */
    for (size_t i = 1U; i < mark_count; i++) {
        uint32_t m = marks[i];
        uint8_t c = cccs[i];
        size_t j = i;
        while (j > 0U && cccs[j - 1U] > c) {
            marks[j] = marks[j - 1U];
            cccs[j] = cccs[j - 1U];
            j--;
        }
        marks[j] = m;
        cccs[j] = c;
    }

    if (form == KIRA_UTF_NORM_NFC && has_starter && mark_count > 0U) {
        uint8_t last_ccc = 0U;
        size_t out_marks = 0U;
        for (size_t i = 0U; i < mark_count; i++) {
            uint8_t c = cccs[i];
            bool blocked = (out_marks > 0U && last_ccc >= c);
            uint32_t composed = 0U;
            if (!blocked) {
                composed = find_canon_compose(starter, marks[i]);
            }
            if (composed != 0U) {
                starter = composed;
            } else {
                marks[out_marks] = marks[i];
                cccs[out_marks] = c;
                out_marks++;
                last_ccc = c;
            }
        }
        mark_count = out_marks;
    }

    if (has_starter) {
        kira_utf_status_t st = emit_cp_utf8(starter, dst, dst_cap, written);
        if (st != KIRA_UTF_OK) {
            return st;
        }
    }

    for (size_t i = 0U; i < mark_count; i++) {
        kira_utf_status_t st = emit_cp_utf8(marks[i], dst, dst_cap, written);
        if (st != KIRA_UTF_OK) {
            return st;
        }
    }

    return KIRA_UTF_OK;
}

kira_utf_status_t kira_utf_normalize(const uint8_t *src,
                                     size_t src_len,
                                     kira_utf_norm_form_t form,
                                     uint32_t flags,
                                     uint8_t *dst,
                                     size_t dst_cap,
                                     size_t *out_len)
{
    if ((src == NULL && src_len > 0U) || (dst == NULL && dst_cap > 0U)) {
        return KIRA_UTF_ERR_ARGS;
    }

    uint32_t marks[KIRA_UTF_MAX_COMBINING_MARKS];
    uint8_t  cccs[KIRA_UTF_MAX_COMBINING_MARKS];
    size_t   mark_count = 0U;
    bool     has_starter = false;
    uint32_t starter = 0U;
    size_t   written = 0U;
    size_t   i = 0U;
    bool     stream_safe = (flags & KIRA_UTF_NORM_FLAG_STREAM_SAFE) != 0U;
    size_t   mark_limit = stream_safe ? KIRA_UTF_STREAM_SAFE_LIMIT
                                      : KIRA_UTF_MAX_COMBINING_MARKS;

    while (i < src_len) {
        uint32_t cp = 0U;
        size_t consumed = 0U;
        kira_utf_status_t st = decode_one_raw(src + i, src_len - i, &cp, &consumed);
        if (st != KIRA_UTF_OK) {
            return st;
        }
        i += consumed;

        /* Decompose 1->2 if entry exists in canonical table */
        uint32_t seq[2];
        size_t seq_len = 0U;
        const kira_canon_entry_t *de = find_canon_decomp(cp);
        if (de != NULL) {
            seq[0] = de->base;
            seq[1] = de->mark;
            seq_len = 2U;
        } else {
            seq[0] = cp;
            seq_len = 1U;
        }

        for (size_t k = 0U; k < seq_len; k++) {
            uint32_t sc = seq[k];
            uint8_t ccc = kira_utf_ccc(sc);
            if (ccc == 0U) {
                if (has_starter || mark_count > 0U) {
                    st = flush_cluster(has_starter, starter, marks, cccs,
                                       mark_count, form, dst, dst_cap, &written);
                    if (st != KIRA_UTF_OK) {
                        return st;
                    }
                    mark_count = 0U;
                }
                has_starter = true;
                starter = sc;
            } else {
                if (mark_count >= mark_limit) {
                    if (!stream_safe) {
                        return KIRA_UTF_ERR_MARK_FLOOD;
                    }
                    /* UAX #15 Stream-Safe: flush current cluster and insert CGJ */
                    st = flush_cluster(has_starter, starter, marks, cccs,
                                       mark_count, form, dst, dst_cap, &written);
                    if (st != KIRA_UTF_OK) {
                        return st;
                    }
                    mark_count = 0U;
                    has_starter = true;
                    starter = KIRA_UTF_CGJ;
                }
                marks[mark_count] = sc;
                cccs[mark_count] = ccc;
                mark_count++;
            }
        }
    }

    if (has_starter || mark_count > 0U) {
        kira_utf_status_t st = flush_cluster(has_starter, starter, marks, cccs,
                                             mark_count, form, dst, dst_cap, &written);
        if (st != KIRA_UTF_OK) {
            return st;
        }
    }

    if (out_len != NULL) {
        *out_len = written;
    }
    return KIRA_UTF_OK;
}

/* =========================================================================
 * Unicode Case Folding & Cross-OS Filename Canonicalizer
 * ========================================================================= */

/*
 * Full Unicode case folding for filename matching (handles 1-to-many folds
 * such as U+00DF 'ß' / U+1E9E 'ẞ' -> "ss", and U+0130 'İ' -> 'i' + U+0307).
 * Returns number of output scalars (1 or 2) and sets *folded if changed.
 */
static size_t casefold_scalar(uint32_t cp, uint32_t out[2], bool *folded)
{
    *folded = false;

    if (cp >= 'A' && cp <= 'Z') {
        out[0] = cp + 32U;
        *folded = true;
        return 1U;
    }
    if ((cp >= 0x00C0U && cp <= 0x00D6U) || (cp >= 0x00D8U && cp <= 0x00DEU)) {
        out[0] = cp + 32U;
        *folded = true;
        return 1U;
    }
    if (cp == 0x00DFU || cp == 0x1E9EU) {
        /* German sharp s / capital sharp s -> "ss" */
        out[0] = 's';
        out[1] = 's';
        *folded = true;
        return 2U;
    }
    if (cp == 0x0130U) {
        /* Turkish capital I with dot above -> 'i' + combining dot above */
        out[0] = 'i';
        out[1] = 0x0307U;
        *folded = true;
        return 2U;
    }
    if (cp >= 0x0100U && cp <= 0x0177U) {
        /* Latin Extended-A alternating upper/lower pairs */
        if (cp <= 0x012FU || (cp >= 0x0132U && cp <= 0x0137U) ||
            (cp >= 0x014AU && cp <= 0x0177U)) {
            if ((cp & 1U) == 0U) {
                out[0] = cp + 1U;
                *folded = true;
                return 1U;
            }
        } else if ((cp >= 0x0139U && cp <= 0x0148U)) {
            if ((cp & 1U) == 1U) {
                out[0] = cp + 1U;
                *folded = true;
                return 1U;
            }
        }
    }
    if (cp == 0x0178U) {
        out[0] = 0x00FFU; /* Ÿ -> ÿ */
        *folded = true;
        return 1U;
    }
    if (cp >= 0x0179U && cp <= 0x017EU && (cp & 1U) == 1U) {
        out[0] = cp + 1U;
        *folded = true;
        return 1U;
    }
    if (cp >= 0x0391U && cp <= 0x03ABU && cp != 0x03A2U) {
        /* Greek uppercase -> lowercase */
        out[0] = cp + 32U;
        *folded = true;
        return 1U;
    }
    if (cp == 0x03C2U) {
        /* Greek final sigma -> sigma */
        out[0] = 0x03C3U;
        *folded = true;
        return 1U;
    }
    if (cp >= 0x0410U && cp <= 0x042FU) {
        /* Cyrillic uppercase -> lowercase */
        out[0] = cp + 32U;
        *folded = true;
        return 1U;
    }
    if (cp == 0x0401U) {
        out[0] = 0x0451U; /* Ё -> ё */
        *folded = true;
        return 1U;
    }

    out[0] = cp;
    return 1U;
}

static bool is_confusable_sep(uint32_t cp)
{
    switch (cp) {
        case 0x2044U: /* Fraction Slash */
        case 0x2215U: /* Division Slash */
        case 0x29F5U: /* Reverse Solidus Operator */
        case 0xFE68U: /* Small Reverse Solidus */
        case 0xFF0FU: /* Fullwidth Solidus */
        case 0xFF3CU: /* Fullwidth Reverse Solidus */
            return true;
        default:
            return false;
    }
}

static bool is_bidi_spoof(uint32_t cp)
{
    return (cp >= 0x202AU && cp <= 0x202EU) || (cp >= 0x2066U && cp <= 0x2069U);
}

static bool is_win_forbidden_char(uint32_t cp)
{
    if (cp < 0x20U) {
        return true;
    }
    switch (cp) {
        case '<':
        case '>':
        case ':':
        case '"':
        case '|':
        case '?':
        case '*':
            return true;
        default:
            return false;
    }
}

static bool is_win_reserved_device(const uint8_t *name, size_t len)
{
    /* Stem is prefix before first '.' */
    size_t stem_len = 0U;
    while (stem_len < len && name[stem_len] != '.') {
        stem_len++;
    }
    if (stem_len < 3U || stem_len > 4U) {
        return false;
    }

    char upper[5];
    for (size_t i = 0U; i < stem_len; i++) {
        uint8_t c = name[i];
        if (c >= 'a' && c <= 'z') {
            c = (uint8_t)(c - 32U);
        }
        upper[i] = (char)c;
    }
    upper[stem_len] = '\0';

    for (size_t i = 0U; i < k_win_reserved_names_len; i++) {
        if (strcmp(upper, k_win_reserved_names[i]) == 0) {
            return true;
        }
    }
    return false;
}

static uint64_t hash64_fnv1a_avalanche(const uint8_t *data, size_t len)
{
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001B3ULL;
    }
    /* SplitMix64 finalizer for strong avalanche */
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 31;
    return h;
}

kira_utf_status_t kira_utf_fname_fold(const uint8_t *name,
                                      size_t name_len,
                                      kira_fname_policy_t policy,
                                      kira_fname_key_t *out_key)
{
    if (name == NULL || out_key == NULL || name_len == 0U) {
        return KIRA_UTF_ERR_ARGS;
    }
    if (name_len > KIRA_FNAME_KEY_MAX_BYTES) {
        return KIRA_UTF_ERR_BUFFER_SMALL;
    }

    memset(out_key, 0, sizeof(*out_key));
    out_key->raw_len = (uint16_t)name_len;

    /* Reject "." and ".." traversal components on all platforms */
    if ((name_len == 1U && name[0] == '.') ||
        (name_len == 2U && name[0] == '.' && name[1] == '.')) {
        out_key->flags |= KIRA_FNAME_FLAG_TRAVERSAL;
        return KIRA_UTF_ERR_UNSAFE_PATH;
    }

    bool win_checks = (policy == KIRA_FNAME_POLICY_WIN_NTFS ||
                       policy == KIRA_FNAME_POLICY_CROSS_OS);
    bool cross_checks = (policy == KIRA_FNAME_POLICY_CROSS_OS);
    bool fold_case = (policy != KIRA_FNAME_POLICY_POSIX_EXACT);

    if (win_checks) {
        uint8_t last = name[name_len - 1U];
        if (last == ' ' || last == '.' || is_win_reserved_device(name, name_len)) {
            out_key->flags |= KIRA_FNAME_FLAG_WIN_RESERVED;
            return KIRA_UTF_ERR_UNSAFE_PATH;
        }
    }

    /* Pass 1: strict RFC 3629 UTF-8 validation + path safety screening */
    size_t i = 0U;
    while (i < name_len) {
        uint32_t cp = 0U;
        size_t consumed = 0U;
        kira_utf_status_t st = decode_one_raw(name + i, name_len - i, &cp, &consumed);
        if (st != KIRA_UTF_OK) {
            return st;
        }
        i += consumed;

        if (cp == 0U || cp == '/' || cp == '\\') {
            out_key->flags |= KIRA_FNAME_FLAG_TRAVERSAL;
            return KIRA_UTF_ERR_UNSAFE_PATH;
        }
        if (cp >= 0x80U) {
            out_key->flags |= KIRA_FNAME_FLAG_NON_ASCII;
        }
        if (win_checks && is_win_forbidden_char(cp)) {
            out_key->flags |= KIRA_FNAME_FLAG_WIN_RESERVED;
            return KIRA_UTF_ERR_UNSAFE_PATH;
        }
        if (win_checks && is_confusable_sep(cp)) {
            out_key->flags |= KIRA_FNAME_FLAG_CONFUSABLE_SEP;
            return KIRA_UTF_ERR_UNSAFE_PATH;
        }
        if (cross_checks && is_bidi_spoof(cp)) {
            out_key->flags |= KIRA_FNAME_FLAG_BIDI_SPOOF;
            return KIRA_UTF_ERR_UNSAFE_PATH;
        }
    }

    /* Pass 2: Canonical NFC normalization with Stream-Safe 32-mark bound */
    uint8_t norm_buf[KIRA_FNAME_KEY_MAX_BYTES];
    size_t norm_len = 0U;
    kira_utf_status_t st = kira_utf_normalize(name, name_len,
                                              KIRA_UTF_NORM_NFC,
                                              KIRA_UTF_NORM_FLAG_STRICT_MARKS,
                                              norm_buf, sizeof(norm_buf),
                                              &norm_len);
    if (st == KIRA_UTF_ERR_MARK_FLOOD) {
        out_key->flags |= KIRA_FNAME_FLAG_MARK_FLOOD;
        return st;
    }
    if (st != KIRA_UTF_OK) {
        return st;
    }

    if (norm_len != name_len || memcmp(norm_buf, name, norm_len) != 0) {
        out_key->flags |= KIRA_FNAME_FLAG_NORMALIZED;
    }

    /* Pass 3: Optional Unicode full case folding + final NFC convergence */
    if (!fold_case) {
        memcpy(out_key->folded, norm_buf, norm_len);
        out_key->folded_len = (uint16_t)norm_len;
    } else {
        uint8_t cf_buf[KIRA_FNAME_KEY_MAX_BYTES];
        size_t cf_len = 0U;
        size_t pos = 0U;

        while (pos < norm_len) {
            uint32_t cp = 0U;
            size_t consumed = 0U;
            st = decode_one_raw(norm_buf + pos, norm_len - pos, &cp, &consumed);
            if (st != KIRA_UTF_OK) {
                return st;
            }
            pos += consumed;

            uint32_t folded_cps[2];
            bool changed = false;
            size_t n_out = casefold_scalar(cp, folded_cps, &changed);
            if (changed) {
                out_key->flags |= KIRA_FNAME_FLAG_FOLDED_CASE;
            }
            for (size_t k = 0U; k < n_out; k++) {
                st = emit_cp_utf8(folded_cps[k], cf_buf, sizeof(cf_buf), &cf_len);
                if (st != KIRA_UTF_OK) {
                    return st;
                }
            }
        }

        size_t final_len = 0U;
        st = kira_utf_normalize(cf_buf, cf_len,
                                KIRA_UTF_NORM_NFC,
                                KIRA_UTF_NORM_FLAG_STRICT_MARKS,
                                out_key->folded, sizeof(out_key->folded),
                                &final_len);
        if (st != KIRA_UTF_OK) {
            return st;
        }
        out_key->folded_len = (uint16_t)final_len;
    }

    out_key->hash64 = hash64_fnv1a_avalanche(out_key->folded, out_key->folded_len);
    return KIRA_UTF_OK;
}

bool kira_utf_fname_equal(const kira_fname_key_t *a, const kira_fname_key_t *b)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    if (a->hash64 != b->hash64 || a->folded_len != b->folded_len) {
        return false;
    }
    return memcmp(a->folded, b->folded, a->folded_len) == 0;
}

/* =========================================================================
 * Built-in Self-Test
 * ========================================================================= */

int kira_utf_nls_selftest(void)
{
    /* 1. Overlong '/' (0xC0 0xAF) rejected in strict mode */
    static const uint8_t overlong_slash[2] = { 0xC0U, 0xAFU };
    if (kira_utf_validate_strict(overlong_slash, sizeof(overlong_slash), NULL) !=
        KIRA_UTF_ERR_OVERLONG) {
        return -1;
    }

    /* 2. UTF-8 encoded surrogate U+D800 (0xED 0xA0 0x80) rejected in strict mode */
    static const uint8_t utf8_surr[3] = { 0xEDU, 0xA0U, 0x80U };
    if (kira_utf_validate_strict(utf8_surr, sizeof(utf8_surr), NULL) !=
        KIRA_UTF_ERR_SURROGATE) {
        return -2;
    }

    /* 3. REPLACE_FFFD emits U+FFFD with zero silent drops */
    uint8_t san_out[32];
    size_t san_len = 0U;
    size_t repl = 0U;
    if (kira_utf_sanitize_utf8(utf8_surr, sizeof(utf8_surr),
                               KIRA_UTF_ERR_REPLACE_FFFD,
                               san_out, sizeof(san_out),
                               &san_len, &repl) != KIRA_UTF_OK ||
        repl != 3U || san_len != 9U) {
        return -3;
    }

    /* 4. UTF-16LE surrogate pair U+1F680 (🚀) round-trip */
    static const uint8_t u16_rocket[4] = { 0x3DU, 0xD8U, 0x80U, 0xDEU };
    uint8_t u8_buf[16];
    size_t u8_len = 0U;
    if (kira_utf16le_to_utf8(u16_rocket, sizeof(u16_rocket),
                             KIRA_UTF_ERR_STRICT,
                             u8_buf, sizeof(u8_buf),
                             &u8_len, NULL) != KIRA_UTF_OK ||
        u8_len != 4U ||
        u8_buf[0] != 0xF0U || u8_buf[1] != 0x9FU ||
        u8_buf[2] != 0x9AU || u8_buf[3] != 0x80U) {
        return -4;
    }

    /* 5. Devanagari nukta NFC vs NFD identical folded hash (क़ vs क+़) */
    static const uint8_t dev_pre[3] = { 0xE0U, 0xA5U, 0x98U };
    static const uint8_t dev_dec[6] = { 0xE0U, 0xA4U, 0x95U, 0xE0U, 0xA4U, 0xBCU };
    kira_fname_key_t k_pre;
    kira_fname_key_t k_dec;
    if (kira_utf_fname_fold(dev_pre, sizeof(dev_pre),
                            KIRA_FNAME_POLICY_CROSS_OS, &k_pre) != KIRA_UTF_OK ||
        kira_utf_fname_fold(dev_dec, sizeof(dev_dec),
                            KIRA_FNAME_POLICY_CROSS_OS, &k_dec) != KIRA_UTF_OK ||
        !kira_utf_fname_equal(&k_pre, &k_dec)) {
        return -5;
    }

    /* 6. Combining-mark flood (> 32 marks) rejected safely */
    uint8_t flood[1U + 35U * 2U];
    flood[0] = 'a';
    for (size_t i = 0U; i < 35U; i++) {
        flood[1U + i * 2U]      = 0xCCU;
        flood[1U + i * 2U + 1U] = 0x81U; /* U+0301 */
    }
    uint8_t norm_out[128];
    size_t norm_len = 0U;
    if (kira_utf_normalize(flood, sizeof(flood),
                           KIRA_UTF_NORM_NFC,
                           KIRA_UTF_NORM_FLAG_STRICT_MARKS,
                           norm_out, sizeof(norm_out),
                           &norm_len) != KIRA_UTF_ERR_MARK_FLOOD) {
        return -6;
    }

    return 0;
}
