#ifndef KIRA_UTF8_H
#define KIRA_UTF8_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.6.0 RFC 3629 UTF-8 Codec & Multilingual Display-Width Helper
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Strict RFC 3629 UTF-8 validation (rejecting overlong sequences,
 *     UTF-16 surrogates U+D800..U+DFFF, > U+10FFFF, invalid lead/continuation
 *     bytes, and truncated multi-byte sequences)
 *   - Unicode scalar value encode / decode (1..4 bytes)
 *   - UTF-8 codepoint counting
 *   - Multilingual terminal/UI display column width (Latin, Hindi Devanagari
 *     U+0900..U+097F with non-spacing combining marks vs spacing signs,
 *     combining diacritics, and East Asian Wide / Fullwidth CJK & emoji)
 *   - Safe UTF-8 truncation by byte budget and by display column width
 *     without ever splitting a multi-byte UTF-8 sequence
 */

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 3629 UTF-8 constants */
#define KIRA_UTF8_MAX_BYTES       4U
#define KIRA_UTF8_MAX_CODEPOINT   0x10FFFFU
#define KIRA_UTF8_REPLACEMENT_CP  0xFFFDU
#define KIRA_UTF8_SURROGATE_MIN   0xD800U
#define KIRA_UTF8_SURROGATE_MAX   0xDFFFU

/* Status / error codes */
typedef enum {
    KIRA_UTF8_OK               =  0,
    KIRA_UTF8_ERR_ARGS         = -1,
    KIRA_UTF8_ERR_TRUNCATED    = -2,
    KIRA_UTF8_ERR_INVALID_LEAD = -3,
    KIRA_UTF8_ERR_INVALID_CONT = -4,
    KIRA_UTF8_ERR_OVERLONG     = -5,
    KIRA_UTF8_ERR_SURROGATE    = -6,
    KIRA_UTF8_ERR_OUT_OF_RANGE = -7,
    KIRA_UTF8_ERR_BUFFER_SMALL = -8
} kira_utf8_status_t;

/*
 * Returns true if `cp` is a valid Unicode scalar value
 * (0x0000..0xD7FF or 0xE000..0x10FFFF), false otherwise.
 */
bool kira_utf8_is_valid_codepoint(uint32_t cp);

/*
 * Returns the UTF-8 encoded byte length (1..4) for a valid Unicode scalar
 * value `cp`, or 0 if `cp` is invalid (surrogate or > U+10FFFF).
 */
size_t kira_utf8_encoded_len(uint32_t cp);

/*
 * Encode a single Unicode scalar value `cp` into RFC 3629 UTF-8 bytes.
 *
 * Writes 1..4 bytes to `out` (which must have at least `out_cap` bytes).
 * If `out_len` is non-NULL, stores the number of bytes written.
 *
 * Returns KIRA_UTF8_OK on success, or a negative kira_utf8_status_t error:
 *   - KIRA_UTF8_ERR_ARGS if `out` is NULL
 *   - KIRA_UTF8_ERR_SURROGATE if `cp` is in U+D800..U+DFFF
 *   - KIRA_UTF8_ERR_OUT_OF_RANGE if `cp` > U+10FFFF
 *   - KIRA_UTF8_ERR_BUFFER_SMALL if `out_cap` < required byte length
 */
int kira_utf8_encode(uint32_t cp,
                     uint8_t *out,
                     size_t out_cap,
                     size_t *out_len);

/*
 * Decode a single RFC 3629 UTF-8 codepoint from `buf[0..len-1]`.
 *
 * Strictly rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF),
 * codepoints > U+10FFFF, invalid lead/continuation bytes, and truncated
 * sequences.
 *
 * On success, writes the decoded scalar value to `*out_cp` (if non-NULL)
 * and the number of bytes consumed (1..4) to `*out_consumed` (if non-NULL),
 * and returns KIRA_UTF8_OK.
 */
int kira_utf8_decode(const uint8_t *buf,
                     size_t len,
                     uint32_t *out_cp,
                     size_t *out_consumed);

/*
 * Validate an entire byte buffer `buf[0..len-1]` as strict RFC 3629 UTF-8.
 *
 * An empty buffer (`len == 0`) is valid even if `buf == NULL`.
 * On error, if `err_offset` is non-NULL, stores the byte offset of the first
 * invalid sequence and returns the corresponding negative kira_utf8_status_t.
 */
int kira_utf8_validate(const uint8_t *buf,
                       size_t len,
                       size_t *err_offset);

/*
 * Count the number of Unicode scalar values (codepoints) in a strictly valid
 * UTF-8 byte buffer `buf[0..len-1]`.
 *
 * Returns KIRA_UTF8_OK and writes the count to `*out_count`, or returns a
 * negative kira_utf8_status_t on invalid arguments or malformed UTF-8.
 */
int kira_utf8_count_codepoints(const uint8_t *buf,
                               size_t len,
                               size_t *out_count);

/*
 * Script classification helpers.
 */
bool kira_utf8_is_devanagari(uint32_t cp);
bool kira_utf8_is_cjk_wide(uint32_t cp);

/*
 * Return the monospace display column width of a single Unicode scalar value:
 *   - -1 : invalid scalar value (surrogate / > U+10FFFF) or C0/C1 control char
 *   -  0 : NUL, zero-width format/joiners, combining diacritics, and
 *          Devanagari non-spacing combining marks (Mn: candrabindu, anusvara,
 *          nukta, U+0941..U+0948 vowel matras, virama/halant U+094D, accents)
 *   -  1 : Latin, printable ASCII, Devanagari base letters & spacing vowel
 *          signs (Mc: e.g. U+093E..U+0940, U+0903), and other narrow scripts
 *   -  2 : East Asian Wide / Fullwidth CJK ideographs, Hiragana, Katakana,
 *          Hangul syllables, fullwidth ASCII/punctuation, and wide emoji
 */
int kira_utf8_cp_width(uint32_t cp);

/*
 * Compute the total display column width of a strictly valid UTF-8 byte
 * buffer `buf[0..len-1]`.
 *
 * Control characters (for which kira_utf8_cp_width returns -1) contribute 0
 * columns so multi-line UI strings can be measured without failing, while
 * malformed UTF-8 is strictly rejected with a negative error code.
 *
 * Returns KIRA_UTF8_OK and writes total width to `*out_width`.
 */
int kira_utf8_str_width(const uint8_t *buf,
                        size_t len,
                        size_t *out_width);

/*
 * Safely truncate a valid UTF-8 byte buffer `src[0..src_len-1]` to at most
 * `max_bytes` bytes without ever splitting a multi-byte UTF-8 sequence.
 *
 * If `dst` is non-NULL:
 *   - `dst_cap` must be >= 1 (space for the trailing NUL terminator).
 *   - At most `min(max_bytes, dst_cap - 1)` bytes are copied, ending cleanly
 *     on a UTF-8 codepoint boundary, and `dst[*out_len] = '\0'` is written.
 * If `dst` is NULL:
 *   - Measurement mode: computes the truncated byte length into `*out_len`.
 *
 * Returns KIRA_UTF8_OK on success, or a negative error code on invalid args
 * or malformed UTF-8 within the inspected prefix.
 */
int kira_utf8_truncate_bytes(const uint8_t *src,
                             size_t src_len,
                             size_t max_bytes,
                             uint8_t *dst,
                             size_t dst_cap,
                             size_t *out_len);

/*
 * Safely truncate a valid UTF-8 byte buffer `src[0..src_len-1]` so that the
 * resulting prefix occupies at most `max_cols` display columns (and fits
 * within `dst_cap - 1` bytes when `dst != NULL`), without ever splitting a
 * multi-byte UTF-8 sequence.
 *
 * Zero-width combining marks immediately following a fitting base character
 * are retained if they fit in `dst_cap`; if `max_cols == 0`, the result is
 * always 0 bytes / 0 columns.
 *
 * If `dst` is non-NULL, `dst_cap` must be >= 1 and `dst` is NUL-terminated.
 * `out_len` and `out_cols` may each be NULL if not needed.
 */
int kira_utf8_truncate_width(const uint8_t *src,
                             size_t src_len,
                             size_t max_cols,
                             uint8_t *dst,
                             size_t dst_cap,
                             size_t *out_len,
                             size_t *out_cols);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_UTF8_H */
