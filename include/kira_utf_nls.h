/*
 * KiraOS Clean-Room Strict Unicode (UTF-8 / UTF-16LE) & Cross-OS Filename Canonicalizer
 *
 * Pure C11, zero external dependencies, zero heap allocations, 0 B static .bss.
 * All mutable state is caller-owned; all lookup tables are immutable .rodata.
 *
 * Features:
 *   - Strict RFC 3629 UTF-8 validator and streaming cursor (kira_utf_cursor_t)
 *     rejecting overlong encodings, UTF-8 surrogates (U+D800..U+DFFF),
 *     codepoints > U+10FFFF, and truncated sequences.
 *   - Unicode §3.9 maximal-subpart U+FFFD replacement mode (zero silent drops).
 *   - Strict UTF-16LE <-> UTF-8 transcoder with surrogate-pair validation.
 *   - Devanagari nukta canonicalization (U+0958..U+095F <-> base + U+093C,
 *     plus U+0929/U+0931/U+0934) and Latin combining-accent NFC/NFD
 *     normalization with UAX #15 Stream-Safe 32-mark CCC bound.
 *   - Shared cross-OS filename canonicalizer (kira_utf_fname_fold /
 *     kira_fname_key_t) for APFS, Windows NTFS, and Linux collision-free path
 *     matching and security-policy enforcement.
 */

#ifndef KIRA_UTF_NLS_H
#define KIRA_UTF_NLS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Core Unicode constants */
#define KIRA_UTF_MAX_SCALAR          0x10FFFFU
#define KIRA_UTF_SURROGATE_MIN       0xD800U
#define KIRA_UTF_SURROGATE_MAX       0xDFFFU
#define KIRA_UTF_HIGH_SURR_MIN       0xD800U
#define KIRA_UTF_HIGH_SURR_MAX       0xDBFFU
#define KIRA_UTF_LOW_SURR_MIN        0xDC00U
#define KIRA_UTF_LOW_SURR_MAX        0xDFFFU
#define KIRA_UTF_REPLACEMENT_CHAR    0xFFFDU
#define KIRA_UTF_CGJ                 0x034FU

/* Stream-Safe Text (UAX #15) combining-mark stack bound */
#define KIRA_UTF_MAX_COMBINING_MARKS 32U
#define KIRA_UTF_STREAM_SAFE_LIMIT   30U

/* Canonical filename key buffer size */
#define KIRA_FNAME_KEY_MAX_BYTES     512U

/* Status codes */
typedef enum {
    KIRA_UTF_OK                =  0,
    KIRA_UTF_ERR_ARGS          = -1,
    KIRA_UTF_ERR_TRUNCATED     = -2,
    KIRA_UTF_ERR_INVALID_LEAD  = -3,
    KIRA_UTF_ERR_INVALID_CONT  = -4,
    KIRA_UTF_ERR_OVERLONG      = -5,
    KIRA_UTF_ERR_SURROGATE     = -6,
    KIRA_UTF_ERR_OUT_OF_RANGE  = -7,
    KIRA_UTF_ERR_BUFFER_SMALL  = -8,
    KIRA_UTF_ERR_MARK_FLOOD    = -9,
    KIRA_UTF_ERR_UNSAFE_PATH   = -10
} kira_utf_status_t;

/* Error-handling mode for decoders and transcoders */
typedef enum {
    KIRA_UTF_ERR_STRICT       = 0,  /* Fail immediately on any ill-formed input */
    KIRA_UTF_ERR_REPLACE_FFFD = 1   /* Emit U+FFFD per Unicode §3.9 (never drop) */
} kira_utf_err_mode_t;

/* Normalization form */
typedef enum {
    KIRA_UTF_NORM_NFD = 0,
    KIRA_UTF_NORM_NFC = 1
} kira_utf_norm_form_t;

/* Normalization flags */
#define KIRA_UTF_NORM_FLAG_STRICT_MARKS  0U         /* Reject > 32 consecutive marks */
#define KIRA_UTF_NORM_FLAG_STREAM_SAFE   (1U << 0)  /* Insert U+034F (CGJ) at bound */

/* Cross-OS filename folding policies */
typedef enum {
    KIRA_FNAME_POLICY_POSIX_EXACT = 0,  /* Strict UTF-8, NFC, case-sensitive */
    KIRA_FNAME_POLICY_APFS_CI     = 1,  /* Normalization- & case-insensitive */
    KIRA_FNAME_POLICY_WIN_NTFS    = 2,  /* Case-insensitive + NTFS safety rules */
    KIRA_FNAME_POLICY_CROSS_OS    = 3   /* Strictest APFS/Windows/Linux union */
} kira_fname_policy_t;

/* Diagnostic flags recorded in kira_fname_key_t.flags */
#define KIRA_FNAME_FLAG_FOLDED_CASE     (1U << 0)
#define KIRA_FNAME_FLAG_NORMALIZED      (1U << 1)
#define KIRA_FNAME_FLAG_NON_ASCII       (1U << 2)
#define KIRA_FNAME_FLAG_TRAVERSAL       (1U << 3)
#define KIRA_FNAME_FLAG_CONFUSABLE_SEP  (1U << 4)
#define KIRA_FNAME_FLAG_WIN_RESERVED    (1U << 5)
#define KIRA_FNAME_FLAG_BIDI_SPOOF      (1U << 6)
#define KIRA_FNAME_FLAG_MARK_FLOOD      (1U << 7)

/*
 * Caller-owned streaming UTF-8 cursor (zero static state).
 */
typedef struct {
    uint32_t codepoint;       /* In-progress scalar accumulator */
    uint8_t  state;           /* Internal RFC 3629 DFA state (0 = idle) */
    uint8_t  expected;        /* Expected sequence length (0 when idle) */
    uint8_t  seen;            /* Bytes accumulated in current sequence */
    uint8_t  mode;            /* kira_utf_err_mode_t */
    uint64_t bytes_read;      /* Total input bytes processed */
    uint64_t codepoints_out;  /* Total Unicode scalars emitted */
    uint64_t errors;          /* Count of ill-formed subparts encountered */
} kira_utf_cursor_t;

/*
 * Caller-owned canonical filename key shared by VFS and security matchers.
 */
typedef struct {
    uint8_t  folded[KIRA_FNAME_KEY_MAX_BYTES];
    uint16_t folded_len;
    uint16_t raw_len;
    uint32_t flags;
    uint64_t hash64;
} kira_fname_key_t;

/* --- Scalar helpers & CCC lookup --- */

bool kira_utf_is_scalar(uint32_t cp);
uint8_t kira_utf_ccc(uint32_t cp);
size_t kira_utf_encoded_len(uint32_t cp);
kira_utf_status_t kira_utf_encode_one(uint32_t cp,
                                      uint8_t *dst,
                                      size_t dst_cap,
                                      size_t *out_len);

/* --- Strict RFC 3629 UTF-8 validation, decoding & sanitization --- */

kira_utf_status_t kira_utf_validate_strict(const uint8_t *src,
                                           size_t src_len,
                                           size_t *err_offset);

kira_utf_status_t kira_utf_decode_one(const uint8_t *src,
                                      size_t src_len,
                                      kira_utf_err_mode_t mode,
                                      uint32_t *out_cp,
                                      size_t *out_consumed);

kira_utf_status_t kira_utf_sanitize_utf8(const uint8_t *src,
                                         size_t src_len,
                                         kira_utf_err_mode_t mode,
                                         uint8_t *dst,
                                         size_t dst_cap,
                                         size_t *out_len,
                                         size_t *out_replacements);

/* --- Caller-owned streaming UTF-8 cursor --- */

void kira_utf_cursor_init(kira_utf_cursor_t *cur, kira_utf_err_mode_t mode);

kira_utf_status_t kira_utf_cursor_feed(kira_utf_cursor_t *cur,
                                       const uint8_t *src,
                                       size_t src_len,
                                       uint32_t *out_cps,
                                       size_t out_cap,
                                       size_t *out_count,
                                       size_t *out_consumed);

kira_utf_status_t kira_utf_cursor_finish(kira_utf_cursor_t *cur,
                                         uint32_t *out_cps,
                                         size_t out_cap,
                                         size_t *out_count);

/* --- Strict UTF-16LE <-> UTF-8 transcoders --- */

kira_utf_status_t kira_utf8_to_utf16le(const uint8_t *src,
                                       size_t src_len,
                                       kira_utf_err_mode_t mode,
                                       uint8_t *dst,
                                       size_t dst_cap,
                                       size_t *out_bytes,
                                       size_t *out_replacements);

kira_utf_status_t kira_utf16le_to_utf8(const uint8_t *src,
                                       size_t src_len,
                                       kira_utf_err_mode_t mode,
                                       uint8_t *dst,
                                       size_t dst_cap,
                                       size_t *out_bytes,
                                       size_t *out_replacements);

/* --- Devanagari nukta & Latin NFC/NFD normalization (Stream-Safe 32-mark bound) --- */

kira_utf_status_t kira_utf_normalize(const uint8_t *src,
                                     size_t src_len,
                                     kira_utf_norm_form_t form,
                                     uint32_t flags,
                                     uint8_t *dst,
                                     size_t dst_cap,
                                     size_t *out_len);

/* --- Shared Cross-OS Filename Canonicalizer (APFS / Windows / Linux) --- */

kira_utf_status_t kira_utf_fname_fold(const uint8_t *name,
                                      size_t name_len,
                                      kira_fname_policy_t policy,
                                      kira_fname_key_t *out_key);

bool kira_utf_fname_equal(const kira_fname_key_t *a, const kira_fname_key_t *b);

/* --- Built-in module self-test --- */

int kira_utf_nls_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_UTF_NLS_H */
