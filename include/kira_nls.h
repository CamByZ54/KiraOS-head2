/*
 * KiraOS v0.1.0-alpha — Kira-Akshara NLS & Security Skeleton (Team 2 RFC-W27-T2, N50)
 *
 * Pure C11, zero external dependencies, zero heap allocations.
 * Provides:
 *   - Strict RFC 3629 UTF-8 decoding (rejects surrogates, overlongs, > U+10FFFF)
 *   - BiDi override/isolate and Unicode Tag watermark stripping
 *   - Cyrillic/Greek confusable homoglyph folding + ASCII lowercasing
 *   - Dual-rail Kira-Akshara key: display rail (preserving ZWJ/ZWNJ) +
 *     normalized Phonetic Akshara Key (PAK) unifying Devanagari and Latin.
 */

#ifndef KIRA_NLS_H
#define KIRA_NLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SEC_ILL_UTF8   (1U << 0)
#define KIRA_SEC_BIDI       (1U << 1)
#define KIRA_SEC_TAG_WM     (1U << 2)
#define KIRA_SEC_HOMOGLYPH  (1U << 3)

typedef struct {
    uint8_t  bytes[256];
    uint16_t len;
    uint32_t sec_flags;
} kira_sec_skel_t;

typedef struct {
    uint8_t  rail_a[256];
    uint16_t rail_a_len;
    uint8_t  pak[128];
    uint16_t pak_len;
    uint32_t sec_flags;
} kira_dual_key_t;

/*
 * Computes a security-normalized skeleton from UTF-8 input (u8, n bytes):
 *   - Strictly validates RFC 3629 UTF-8; rejects surrogates, overlongs, and
 *     code points > U+10FFFF (sets KIRA_SEC_ILL_UTF8 and returns -EILSEQ).
 *   - Strips BiDi overrides/isolates (U+202A..U+202E, U+2066..U+2069) and sets
 *     KIRA_SEC_BIDI.
 *   - Strips Unicode Tag watermarks (U+E0001..U+E007F) and sets KIRA_SEC_TAG_WM.
 *   - Folds common Cyrillic/Greek confusable homoglyphs to ASCII (sets
 *     KIRA_SEC_HOMOGLYPH) and lowercases ASCII A-Z.
 * Returns 0 on success, or a negative errno (-EINVAL, -EILSEQ, -ENOBUFS).
 */
int kira_nls_sec_skeleton(const char *u8, size_t n, kira_sec_skel_t *out);

/*
 * Computes the Kira-Akshara dual key from UTF-8 input (u8, n bytes):
 *   - Populates rail_a for display (stripping BiDi/Tag attacks while preserving
 *     ZWJ U+200D and ZWNJ U+200C).
 *   - Populates pak (Phonetic Akshara Key) mapping both Devanagari
 *     (U+0900..U+097F) and Latin ASCII into the same normalized phonetic key.
 * Returns 0 on success, or a negative errno (-EINVAL, -EILSEQ, -ENOBUFS).
 */
int kira_nls_dual_key(const char *u8, size_t n, kira_dual_key_t *out);

/*
 * Runs built-in library self-tests. Returns 0 on pass, negative on failure.
 */
int kira_nls_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_NLS_H */
