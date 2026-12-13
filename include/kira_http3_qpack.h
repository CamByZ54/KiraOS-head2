#ifndef KIRA_HTTP3_QPACK_H
#define KIRA_HTTP3_QPACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.1.0 RFC 9204 HTTP/3 QPACK Prefix-Integer Codec & Static-Table
 * Header Field Section Encoder/Decoder.
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - RFC 7541 Section 5.1 / RFC 9204 Section 4.1.1:
 *       Exact N-bit prefix integer encoder & decoder (N = 1..8) with strict
 *       uint64_t overflow and truncation protection.
 *   - RFC 9204 Appendix A:
 *       Complete 99-entry QPACK Static Table (indices 0..98) with lookup and
 *       exact / name-only matching.
 *   - RFC 9204 Section 4.5:
 *       QPACK Field Section encoder & decoder with Required Insert Count = 0,
 *       supporting Indexed Field Lines (static), Literal Field Lines with
 *       Static Name Reference, and Literal Field Lines with Literal Name.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol & capacity constants */
#define KIRA_QPACK_STATIC_TABLE_SIZE       99U
#define KIRA_QPACK_MIN_PREFIX_BITS         1U
#define KIRA_QPACK_MAX_PREFIX_BITS         8U
#define KIRA_QPACK_MAX_NAME_LEN            256U
#define KIRA_QPACK_MAX_VALUE_LEN           1024U

/* RFC 9204 Section 4.5 field line bit patterns */
#define KIRA_QPACK_LINE_INDEXED_MASK       0x80U
#define KIRA_QPACK_LINE_INDEXED_STATIC     0xC0U /* 11xxxxxx (T=1, 6-bit index) */
#define KIRA_QPACK_LINE_INDEXED_T_BIT      0x40U

#define KIRA_QPACK_LINE_LIT_NAMEREF_MASK   0xC0U
#define KIRA_QPACK_LINE_LIT_NAMEREF_VAL    0x40U /* 01NTxxxx (4-bit name index) */
#define KIRA_QPACK_LINE_LIT_NAMEREF_N_BIT  0x20U
#define KIRA_QPACK_LINE_LIT_NAMEREF_T_BIT  0x10U

#define KIRA_QPACK_LINE_LIT_NAME_MASK      0xE0U
#define KIRA_QPACK_LINE_LIT_NAME_VAL       0x20U /* 001NHxxx (3-bit name len) */
#define KIRA_QPACK_LINE_LIT_NAME_N_BIT     0x10U
#define KIRA_QPACK_LINE_LIT_NAME_H_BIT     0x08U

#define KIRA_QPACK_LINE_POSTBASE_MASK      0xF0U
#define KIRA_QPACK_LINE_POSTBASE_IDX_VAL   0x10U /* 0001xxxx (dynamic post-base) */
#define KIRA_QPACK_LINE_POSTBASE_REF_VAL   0x00U /* 0000Nxxx (dynamic post-base) */

#define KIRA_QPACK_STRING_HUFFMAN_BIT      0x80U
#define KIRA_QPACK_PREFIX_SIGN_BIT         0x80U

/* Status codes */
typedef enum kira_qpack_status {
    KIRA_QPACK_OK = 0,
    KIRA_QPACK_ERR_NULL_ARG = -1,
    KIRA_QPACK_ERR_INVALID_PREFIX_BITS = -2,
    KIRA_QPACK_ERR_BUFFER_TOO_SMALL = -3,
    KIRA_QPACK_ERR_TRUNCATED = -4,
    KIRA_QPACK_ERR_INT_OVERFLOW = -5,
    KIRA_QPACK_ERR_INVALID_STATIC_INDEX = -6,
    KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC = -7,
    KIRA_QPACK_ERR_UNSUPPORTED_HUFFMAN = -8,
    KIRA_QPACK_ERR_HEADER_TOO_LARGE = -9,
    KIRA_QPACK_ERR_TOO_MANY_HEADERS = -10,
    KIRA_QPACK_ERR_INVALID_PREFIX = -11,
    KIRA_QPACK_ERR_EMPTY_NAME = -12
} kira_qpack_status_t;

/* Static table match result */
typedef enum kira_qpack_match_kind {
    KIRA_QPACK_MATCH_NONE = 0,
    KIRA_QPACK_MATCH_NAME_ONLY = 1,
    KIRA_QPACK_MATCH_EXACT = 2
} kira_qpack_match_kind_t;

/* RFC 9204 Appendix A static table entry */
typedef struct kira_qpack_static_entry {
    uint8_t index;
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
} kira_qpack_static_entry_t;

/* Decoded / encodable HTTP/3 header field */
typedef struct kira_qpack_header {
    char name[KIRA_QPACK_MAX_NAME_LEN];
    size_t name_len;
    char value[KIRA_QPACK_MAX_VALUE_LEN];
    size_t value_len;
    bool never_index;
} kira_qpack_header_t;

/* RFC 9204 Section 4.5.1 Encoded Field Section Prefix */
typedef struct kira_qpack_section_prefix {
    uint64_t required_insert_count;
    bool sign;
    uint64_t delta_base;
} kira_qpack_section_prefix_t;

/* -------------------------------------------------------------------------
 * RFC 7541 Section 5.1 / RFC 9204 Section 4.1.1: Prefix Integer Codec
 * ------------------------------------------------------------------------- */

/*
 * Encodes `value` using an N-bit prefix integer (prefix_bits in 1..8).
 * Upper (8 - prefix_bits) bits of `prefix_flags` are preserved in out[0].
 */
kira_qpack_status_t kira_qpack_encode_int(
    uint64_t value,
    uint8_t prefix_bits,
    uint8_t prefix_flags,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

/*
 * Decodes an N-bit prefix integer (prefix_bits in 1..8) from `in[0..in_len-1]`.
 * Guards against uint64_t overflow, excessive continuation bytes, and truncation.
 */
kira_qpack_status_t kira_qpack_decode_int(
    const uint8_t *in,
    size_t in_len,
    uint8_t prefix_bits,
    uint64_t *out_value,
    size_t *out_consumed);

/* -------------------------------------------------------------------------
 * RFC 9204 Appendix A: QPACK Static Table
 * ------------------------------------------------------------------------- */

/* Returns the static table entry for `index` (0..98), or NULL if out of range. */
const kira_qpack_static_entry_t *kira_qpack_static_get(uint8_t index);

/* Returns the total number of entries in the QPACK static table (99). */
size_t kira_qpack_static_count(void);

/*
 * Searches the QPACK static table for (name, value).
 * Returns KIRA_QPACK_MATCH_EXACT if both name and value match,
 * KIRA_QPACK_MATCH_NAME_ONLY if only name matches (first matching index),
 * or KIRA_QPACK_MATCH_NONE if no entry matches.
 */
kira_qpack_match_kind_t kira_qpack_static_find(
    const char *name,
    size_t name_len,
    const char *value,
    size_t value_len,
    uint8_t *out_index);

/* -------------------------------------------------------------------------
 * Header Helpers & RFC 9204 Section 4.5 Field Section Codec
 * ------------------------------------------------------------------------- */

/* Initializes a header struct from explicit lengths (NUL-terminates buffers). */
kira_qpack_status_t kira_qpack_header_init(
    kira_qpack_header_t *hdr,
    const char *name,
    size_t name_len,
    const char *value,
    size_t value_len,
    bool never_index);

/* Initializes a header struct from NUL-terminated C strings. */
kira_qpack_status_t kira_qpack_header_set(
    kira_qpack_header_t *hdr,
    const char *name,
    const char *value,
    bool never_index);

/*
 * Encodes a list of headers into an RFC 9204 QPACK Field Section with
 * Required Insert Count = 0 and Delta Base = 0 (static-table only).
 */
kira_qpack_status_t kira_qpack_encode_headers(
    const kira_qpack_header_t *headers,
    size_t header_count,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len);

/*
 * Decodes an RFC 9204 QPACK Field Section into `out_headers[0..max_headers-1]`.
 * Rejects dynamic table references (Required Insert Count != 0, T=0, post-base)
 * and Huffman-encoded strings cleanly. `out_prefix` may be NULL.
 */
kira_qpack_status_t kira_qpack_decode_headers(
    const uint8_t *in,
    size_t in_len,
    kira_qpack_header_t *out_headers,
    size_t max_headers,
    size_t *out_header_count,
    kira_qpack_section_prefix_t *out_prefix);

/* Returns a human-readable string for a status code. */
const char *kira_qpack_status_str(kira_qpack_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HTTP3_QPACK_H */
