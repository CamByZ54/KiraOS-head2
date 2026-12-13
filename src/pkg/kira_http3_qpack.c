#include "kira_http3_qpack.h"

#include <string.h>

/* Helper macro to populate static table entries with compile-time lengths */
#define QPACK_STATIC_ROW(idx, nm, val) \
    { (uint8_t)(idx), (nm), sizeof(nm) - 1U, (val), sizeof(val) - 1U }

/*
 * Complete RFC 9204 Appendix A QPACK Static Table (99 entries, indices 0..98).
 */
static const kira_qpack_static_entry_t k_qpack_static_table[KIRA_QPACK_STATIC_TABLE_SIZE] = {
    QPACK_STATIC_ROW(0,  ":authority", ""),
    QPACK_STATIC_ROW(1,  ":path", "/"),
    QPACK_STATIC_ROW(2,  "age", "0"),
    QPACK_STATIC_ROW(3,  "content-disposition", ""),
    QPACK_STATIC_ROW(4,  "content-length", "0"),
    QPACK_STATIC_ROW(5,  "cookie", ""),
    QPACK_STATIC_ROW(6,  "date", ""),
    QPACK_STATIC_ROW(7,  "etag", ""),
    QPACK_STATIC_ROW(8,  "if-modified-since", ""),
    QPACK_STATIC_ROW(9,  "if-none-match", ""),
    QPACK_STATIC_ROW(10, "last-modified", ""),
    QPACK_STATIC_ROW(11, "link", ""),
    QPACK_STATIC_ROW(12, "location", ""),
    QPACK_STATIC_ROW(13, "referer", ""),
    QPACK_STATIC_ROW(14, "set-cookie", ""),
    QPACK_STATIC_ROW(15, ":method", "CONNECT"),
    QPACK_STATIC_ROW(16, ":method", "DELETE"),
    QPACK_STATIC_ROW(17, ":method", "GET"),
    QPACK_STATIC_ROW(18, ":method", "HEAD"),
    QPACK_STATIC_ROW(19, ":method", "OPTIONS"),
    QPACK_STATIC_ROW(20, ":method", "POST"),
    QPACK_STATIC_ROW(21, ":method", "PUT"),
    QPACK_STATIC_ROW(22, ":scheme", "http"),
    QPACK_STATIC_ROW(23, ":scheme", "https"),
    QPACK_STATIC_ROW(24, ":status", "103"),
    QPACK_STATIC_ROW(25, ":status", "200"),
    QPACK_STATIC_ROW(26, ":status", "304"),
    QPACK_STATIC_ROW(27, ":status", "404"),
    QPACK_STATIC_ROW(28, ":status", "503"),
    QPACK_STATIC_ROW(29, "accept", "*/*"),
    QPACK_STATIC_ROW(30, "accept", "application/dns-message"),
    QPACK_STATIC_ROW(31, "accept-encoding", "gzip, deflate, br"),
    QPACK_STATIC_ROW(32, "accept-ranges", "bytes"),
    QPACK_STATIC_ROW(33, "access-control-allow-headers", "cache-control"),
    QPACK_STATIC_ROW(34, "access-control-allow-headers", "content-type"),
    QPACK_STATIC_ROW(35, "access-control-allow-origin", "*"),
    QPACK_STATIC_ROW(36, "cache-control", "max-age=0"),
    QPACK_STATIC_ROW(37, "cache-control", "max-age=2592000"),
    QPACK_STATIC_ROW(38, "cache-control", "max-age=604800"),
    QPACK_STATIC_ROW(39, "cache-control", "no-cache"),
    QPACK_STATIC_ROW(40, "cache-control", "no-store"),
    QPACK_STATIC_ROW(41, "cache-control", "public, max-age=31536000"),
    QPACK_STATIC_ROW(42, "content-encoding", "br"),
    QPACK_STATIC_ROW(43, "content-encoding", "gzip"),
    QPACK_STATIC_ROW(44, "content-type", "application/dns-message"),
    QPACK_STATIC_ROW(45, "content-type", "application/javascript"),
    QPACK_STATIC_ROW(46, "content-type", "application/json"),
    QPACK_STATIC_ROW(47, "content-type", "application/x-www-form-urlencoded"),
    QPACK_STATIC_ROW(48, "content-type", "image/gif"),
    QPACK_STATIC_ROW(49, "content-type", "image/jpeg"),
    QPACK_STATIC_ROW(50, "content-type", "image/png"),
    QPACK_STATIC_ROW(51, "content-type", "text/css"),
    QPACK_STATIC_ROW(52, "content-type", "text/html; charset=utf-8"),
    QPACK_STATIC_ROW(53, "content-type", "text/plain"),
    QPACK_STATIC_ROW(54, "content-type", "text/plain;charset=utf-8"),
    QPACK_STATIC_ROW(55, "range", "bytes=0-"),
    QPACK_STATIC_ROW(56, "strict-transport-security", "max-age=31536000"),
    QPACK_STATIC_ROW(57, "strict-transport-security", "max-age=31536000; includesubdomains"),
    QPACK_STATIC_ROW(58, "strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    QPACK_STATIC_ROW(59, "vary", "accept-encoding"),
    QPACK_STATIC_ROW(60, "vary", "origin"),
    QPACK_STATIC_ROW(61, "x-content-type-options", "nosniff"),
    QPACK_STATIC_ROW(62, "x-xss-protection", "1; mode=block"),
    QPACK_STATIC_ROW(63, ":status", "100"),
    QPACK_STATIC_ROW(64, ":status", "204"),
    QPACK_STATIC_ROW(65, ":status", "206"),
    QPACK_STATIC_ROW(66, ":status", "302"),
    QPACK_STATIC_ROW(67, ":status", "400"),
    QPACK_STATIC_ROW(68, ":status", "403"),
    QPACK_STATIC_ROW(69, ":status", "421"),
    QPACK_STATIC_ROW(70, ":status", "425"),
    QPACK_STATIC_ROW(71, ":status", "500"),
    QPACK_STATIC_ROW(72, "accept-language", ""),
    QPACK_STATIC_ROW(73, "access-control-allow-credentials", "FALSE"),
    QPACK_STATIC_ROW(74, "access-control-allow-credentials", "TRUE"),
    QPACK_STATIC_ROW(75, "access-control-allow-headers", "*"),
    QPACK_STATIC_ROW(76, "access-control-allow-methods", "get"),
    QPACK_STATIC_ROW(77, "access-control-allow-methods", "get, post, options"),
    QPACK_STATIC_ROW(78, "access-control-allow-methods", "options"),
    QPACK_STATIC_ROW(79, "access-control-expose-headers", "content-length"),
    QPACK_STATIC_ROW(80, "access-control-request-headers", "content-type"),
    QPACK_STATIC_ROW(81, "access-control-request-method", "get"),
    QPACK_STATIC_ROW(82, "access-control-request-method", "post"),
    QPACK_STATIC_ROW(83, "alt-svc", "clear"),
    QPACK_STATIC_ROW(84, "authorization", ""),
    QPACK_STATIC_ROW(85, "content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    QPACK_STATIC_ROW(86, "early-data", "1"),
    QPACK_STATIC_ROW(87, "expect-ct", ""),
    QPACK_STATIC_ROW(88, "forwarded", ""),
    QPACK_STATIC_ROW(89, "if-range", ""),
    QPACK_STATIC_ROW(90, "origin", ""),
    QPACK_STATIC_ROW(91, "purpose", "prefetch"),
    QPACK_STATIC_ROW(92, "server", ""),
    QPACK_STATIC_ROW(93, "timing-allow-origin", "*"),
    QPACK_STATIC_ROW(94, "upgrade-insecure-requests", "1"),
    QPACK_STATIC_ROW(95, "user-agent", ""),
    QPACK_STATIC_ROW(96, "x-forwarded-for", ""),
    QPACK_STATIC_ROW(97, "x-frame-options", "deny"),
    QPACK_STATIC_ROW(98, "x-frame-options", "sameorigin")
};

#undef QPACK_STATIC_ROW

/* -------------------------------------------------------------------------
 * Prefix Integer Codec (RFC 7541 Section 5.1 / RFC 9204 Section 4.1.1)
 * ------------------------------------------------------------------------- */

kira_qpack_status_t kira_qpack_encode_int(
    uint64_t value,
    uint8_t prefix_bits,
    uint8_t prefix_flags,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (out == NULL || out_len == NULL) {
        return KIRA_QPACK_ERR_NULL_ARG;
    }
    if (prefix_bits < KIRA_QPACK_MIN_PREFIX_BITS ||
        prefix_bits > KIRA_QPACK_MAX_PREFIX_BITS) {
        return KIRA_QPACK_ERR_INVALID_PREFIX_BITS;
    }

    const uint8_t max_prefix = (uint8_t)((1U << prefix_bits) - 1U);
    const uint8_t top_bits = (uint8_t)(prefix_flags & (uint8_t)(~max_prefix));

    if (out_cap < 1U) {
        return KIRA_QPACK_ERR_BUFFER_TOO_SMALL;
    }

    if (value < (uint64_t)max_prefix) {
        out[0] = (uint8_t)(top_bits | (uint8_t)value);
        *out_len = 1U;
        return KIRA_QPACK_OK;
    }

    size_t pos = 0U;
    out[pos++] = (uint8_t)(top_bits | max_prefix);

    uint64_t rem = value - (uint64_t)max_prefix;
    while (rem >= 128ULL) {
        if (pos >= out_cap) {
            return KIRA_QPACK_ERR_BUFFER_TOO_SMALL;
        }
        out[pos++] = (uint8_t)((rem & 0x7FULL) | 0x80U);
        rem >>= 7U;
    }

    if (pos >= out_cap) {
        return KIRA_QPACK_ERR_BUFFER_TOO_SMALL;
    }
    out[pos++] = (uint8_t)rem;

    *out_len = pos;
    return KIRA_QPACK_OK;
}

kira_qpack_status_t kira_qpack_decode_int(
    const uint8_t *in,
    size_t in_len,
    uint8_t prefix_bits,
    uint64_t *out_value,
    size_t *out_consumed)
{
    if (in == NULL || out_value == NULL || out_consumed == NULL) {
        return KIRA_QPACK_ERR_NULL_ARG;
    }
    if (prefix_bits < KIRA_QPACK_MIN_PREFIX_BITS ||
        prefix_bits > KIRA_QPACK_MAX_PREFIX_BITS) {
        return KIRA_QPACK_ERR_INVALID_PREFIX_BITS;
    }
    if (in_len == 0U) {
        return KIRA_QPACK_ERR_TRUNCATED;
    }

    const uint8_t max_prefix = (uint8_t)((1U << prefix_bits) - 1U);
    uint64_t val = (uint64_t)(in[0] & max_prefix);

    if (val < (uint64_t)max_prefix) {
        *out_value = val;
        *out_consumed = 1U;
        return KIRA_QPACK_OK;
    }

    size_t pos = 1U;
    unsigned int shift = 0U;

    for (;;) {
        if (pos >= in_len) {
            return KIRA_QPACK_ERR_TRUNCATED;
        }

        const uint8_t byte = in[pos++];
        const uint64_t chunk = (uint64_t)(byte & 0x7FU);

        if (shift >= 64U) {
            return KIRA_QPACK_ERR_INT_OVERFLOW;
        }
        if (chunk > (UINT64_MAX >> shift)) {
            return KIRA_QPACK_ERR_INT_OVERFLOW;
        }

        const uint64_t addend = chunk << shift;
        if (addend > UINT64_MAX - val) {
            return KIRA_QPACK_ERR_INT_OVERFLOW;
        }
        val += addend;

        if ((byte & 0x80U) == 0U) {
            break;
        }
        shift += 7U;
    }

    *out_value = val;
    *out_consumed = pos;
    return KIRA_QPACK_OK;
}

/* -------------------------------------------------------------------------
 * Static Table Accessors (RFC 9204 Appendix A)
 * ------------------------------------------------------------------------- */

const kira_qpack_static_entry_t *kira_qpack_static_get(uint8_t index)
{
    if ((size_t)index >= KIRA_QPACK_STATIC_TABLE_SIZE) {
        return NULL;
    }
    return &k_qpack_static_table[index];
}

size_t kira_qpack_static_count(void)
{
    return KIRA_QPACK_STATIC_TABLE_SIZE;
}

kira_qpack_match_kind_t kira_qpack_static_find(
    const char *name,
    size_t name_len,
    const char *value,
    size_t value_len,
    uint8_t *out_index)
{
    if (name == NULL || name_len == 0U || (value == NULL && value_len > 0U)) {
        return KIRA_QPACK_MATCH_NONE;
    }

    bool found_name = false;
    uint8_t first_name_idx = 0U;

    for (size_t i = 0U; i < KIRA_QPACK_STATIC_TABLE_SIZE; ++i) {
        const kira_qpack_static_entry_t *e = &k_qpack_static_table[i];
        if (e->name_len != name_len || memcmp(e->name, name, name_len) != 0) {
            continue;
        }

        if (!found_name) {
            found_name = true;
            first_name_idx = e->index;
        }

        if (e->value_len == value_len &&
            (value_len == 0U || memcmp(e->value, value, value_len) == 0)) {
            if (out_index != NULL) {
                *out_index = e->index;
            }
            return KIRA_QPACK_MATCH_EXACT;
        }
    }

    if (found_name) {
        if (out_index != NULL) {
            *out_index = first_name_idx;
        }
        return KIRA_QPACK_MATCH_NAME_ONLY;
    }

    return KIRA_QPACK_MATCH_NONE;
}

/* -------------------------------------------------------------------------
 * Header Helpers
 * ------------------------------------------------------------------------- */

kira_qpack_status_t kira_qpack_header_init(
    kira_qpack_header_t *hdr,
    const char *name,
    size_t name_len,
    const char *value,
    size_t value_len,
    bool never_index)
{
    if (hdr == NULL || name == NULL || (value == NULL && value_len > 0U)) {
        return KIRA_QPACK_ERR_NULL_ARG;
    }
    if (name_len == 0U) {
        return KIRA_QPACK_ERR_EMPTY_NAME;
    }
    if (name_len >= KIRA_QPACK_MAX_NAME_LEN || value_len >= KIRA_QPACK_MAX_VALUE_LEN) {
        return KIRA_QPACK_ERR_HEADER_TOO_LARGE;
    }

    memcpy(hdr->name, name, name_len);
    hdr->name[name_len] = '\0';
    hdr->name_len = name_len;

    if (value_len > 0U) {
        memcpy(hdr->value, value, value_len);
    }
    hdr->value[value_len] = '\0';
    hdr->value_len = value_len;
    hdr->never_index = never_index;
    return KIRA_QPACK_OK;
}

kira_qpack_status_t kira_qpack_header_set(
    kira_qpack_header_t *hdr,
    const char *name,
    const char *value,
    bool never_index)
{
    if (hdr == NULL || name == NULL || value == NULL) {
        return KIRA_QPACK_ERR_NULL_ARG;
    }
    return kira_qpack_header_init(
        hdr, name, strlen(name), value, strlen(value), never_index);
}

/* -------------------------------------------------------------------------
 * Internal String Codec Helpers (RFC 9204 Section 4.1.2)
 * ------------------------------------------------------------------------- */

static kira_qpack_status_t qpack_encode_raw_string(
    const char *str,
    size_t str_len,
    uint8_t prefix_bits,
    uint8_t prefix_flags,
    uint8_t *out,
    size_t out_cap,
    size_t *out_written)
{
    size_t int_len = 0U;
    kira_qpack_status_t st = kira_qpack_encode_int(
        (uint64_t)str_len, prefix_bits, prefix_flags, out, out_cap, &int_len);
    if (st != KIRA_QPACK_OK) {
        return st;
    }
    if (str_len > out_cap - int_len) {
        return KIRA_QPACK_ERR_BUFFER_TOO_SMALL;
    }
    if (str_len > 0U) {
        memcpy(out + int_len, str, str_len);
    }
    *out_written = int_len + str_len;
    return KIRA_QPACK_OK;
}

static kira_qpack_status_t qpack_decode_raw_string(
    const uint8_t *in,
    size_t in_len,
    uint8_t prefix_bits,
    uint8_t huffman_mask,
    char *dst,
    size_t dst_cap,
    size_t *out_str_len,
    size_t *out_consumed)
{
    if (in_len == 0U) {
        return KIRA_QPACK_ERR_TRUNCATED;
    }
    if ((in[0] & huffman_mask) != 0U) {
        return KIRA_QPACK_ERR_UNSUPPORTED_HUFFMAN;
    }

    uint64_t len64 = 0U;
    size_t int_consumed = 0U;
    kira_qpack_status_t st = kira_qpack_decode_int(
        in, in_len, prefix_bits, &len64, &int_consumed);
    if (st != KIRA_QPACK_OK) {
        return st;
    }
    if (len64 > (uint64_t)(in_len - int_consumed)) {
        return KIRA_QPACK_ERR_TRUNCATED;
    }
    if (len64 >= (uint64_t)dst_cap) {
        return KIRA_QPACK_ERR_HEADER_TOO_LARGE;
    }

    const size_t str_len = (size_t)len64;
    if (str_len > 0U) {
        memcpy(dst, in + int_consumed, str_len);
    }
    dst[str_len] = '\0';
    *out_str_len = str_len;
    *out_consumed = int_consumed + str_len;
    return KIRA_QPACK_OK;
}

/* -------------------------------------------------------------------------
 * RFC 9204 Section 4.5 Field Section Encoder & Decoder
 * ------------------------------------------------------------------------- */

kira_qpack_status_t kira_qpack_encode_headers(
    const kira_qpack_header_t *headers,
    size_t header_count,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len)
{
    if (out == NULL || out_len == NULL || (headers == NULL && header_count > 0U)) {
        return KIRA_QPACK_ERR_NULL_ARG;
    }

    /* Encoded Field Section Prefix (Section 4.5.1): RIC=0, S=0, Delta Base=0 */
    if (out_cap < 2U) {
        return KIRA_QPACK_ERR_BUFFER_TOO_SMALL;
    }
    size_t pos = 0U;
    out[pos++] = 0x00U; /* Required Insert Count = 0 (8-bit prefix) */
    out[pos++] = 0x00U; /* S = 0, Delta Base = 0 (7-bit prefix) */

    for (size_t i = 0U; i < header_count; ++i) {
        const kira_qpack_header_t *hdr = &headers[i];
        if (hdr->name_len == 0U) {
            return KIRA_QPACK_ERR_EMPTY_NAME;
        }
        if (hdr->name_len >= KIRA_QPACK_MAX_NAME_LEN ||
            hdr->value_len >= KIRA_QPACK_MAX_VALUE_LEN) {
            return KIRA_QPACK_ERR_HEADER_TOO_LARGE;
        }

        uint8_t static_idx = 0U;
        const kira_qpack_match_kind_t match = kira_qpack_static_find(
            hdr->name, hdr->name_len, hdr->value, hdr->value_len, &static_idx);

        if (match == KIRA_QPACK_MATCH_EXACT && !hdr->never_index) {
            /* Section 4.5.2: Indexed Field Line (static: 11xxxxxx, 6-bit prefix) */
            size_t written = 0U;
            kira_qpack_status_t st = kira_qpack_encode_int(
                (uint64_t)static_idx,
                6U,
                KIRA_QPACK_LINE_INDEXED_STATIC,
                out + pos,
                out_cap - pos,
                &written);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += written;
        } else if (match == KIRA_QPACK_MATCH_NAME_ONLY ||
                   (match == KIRA_QPACK_MATCH_EXACT && hdr->never_index)) {
            /* Section 4.5.4: Literal Field Line with Static Name Reference (01N1xxxx, 4-bit) */
            const uint8_t flags = (uint8_t)(
                KIRA_QPACK_LINE_LIT_NAMEREF_VAL |
                KIRA_QPACK_LINE_LIT_NAMEREF_T_BIT |
                (hdr->never_index ? KIRA_QPACK_LINE_LIT_NAMEREF_N_BIT : 0x00U));

            size_t written = 0U;
            kira_qpack_status_t st = kira_qpack_encode_int(
                (uint64_t)static_idx, 4U, flags, out + pos, out_cap - pos, &written);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += written;

            st = qpack_encode_raw_string(
                hdr->value, hdr->value_len, 7U, 0x00U, out + pos, out_cap - pos, &written);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += written;
        } else {
            /* Section 4.5.6: Literal Field Line with Literal Name (001N0xxx, 3-bit name len) */
            const uint8_t name_flags = (uint8_t)(
                KIRA_QPACK_LINE_LIT_NAME_VAL |
                (hdr->never_index ? KIRA_QPACK_LINE_LIT_NAME_N_BIT : 0x00U));

            size_t written = 0U;
            kira_qpack_status_t st = qpack_encode_raw_string(
                hdr->name, hdr->name_len, 3U, name_flags, out + pos, out_cap - pos, &written);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += written;

            st = qpack_encode_raw_string(
                hdr->value, hdr->value_len, 7U, 0x00U, out + pos, out_cap - pos, &written);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += written;
        }
    }

    *out_len = pos;
    return KIRA_QPACK_OK;
}

kira_qpack_status_t kira_qpack_decode_headers(
    const uint8_t *in,
    size_t in_len,
    kira_qpack_header_t *out_headers,
    size_t max_headers,
    size_t *out_header_count,
    kira_qpack_section_prefix_t *out_prefix)
{
    if (in == NULL || out_header_count == NULL ||
        (out_headers == NULL && max_headers > 0U)) {
        return KIRA_QPACK_ERR_NULL_ARG;
    }

    size_t pos = 0U;
    uint64_t req_insert_count = 0U;
    size_t consumed = 0U;

    /* 1. Encoded Field Section Prefix (RFC 9204 Section 4.5.1) */
    kira_qpack_status_t st = kira_qpack_decode_int(
        in + pos, in_len - pos, 8U, &req_insert_count, &consumed);
    if (st != KIRA_QPACK_OK) {
        return st;
    }
    pos += consumed;

    if (pos >= in_len) {
        return KIRA_QPACK_ERR_TRUNCATED;
    }

    const bool sign = (in[pos] & KIRA_QPACK_PREFIX_SIGN_BIT) != 0U;
    uint64_t delta_base = 0U;
    st = kira_qpack_decode_int(
        in + pos, in_len - pos, 7U, &delta_base, &consumed);
    if (st != KIRA_QPACK_OK) {
        return st;
    }
    pos += consumed;

    if (out_prefix != NULL) {
        out_prefix->required_insert_count = req_insert_count;
        out_prefix->sign = sign;
        out_prefix->delta_base = delta_base;
    }

    if (req_insert_count != 0U) {
        return KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC;
    }
    if (sign || delta_base != 0U) {
        return KIRA_QPACK_ERR_INVALID_PREFIX;
    }

    /* 2. Decode Field Line Representations */
    size_t count = 0U;
    while (pos < in_len) {
        if (count >= max_headers) {
            return KIRA_QPACK_ERR_TOO_MANY_HEADERS;
        }

        const uint8_t first = in[pos];
        kira_qpack_header_t *hdr = &out_headers[count];

        if ((first & KIRA_QPACK_LINE_INDEXED_MASK) != 0U) {
            /* Section 4.5.2: Indexed Field Line (1Txxxxxx) */
            if ((first & KIRA_QPACK_LINE_INDEXED_T_BIT) == 0U) {
                return KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC;
            }

            uint64_t idx = 0U;
            st = kira_qpack_decode_int(in + pos, in_len - pos, 6U, &idx, &consumed);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += consumed;

            if (idx >= KIRA_QPACK_STATIC_TABLE_SIZE) {
                return KIRA_QPACK_ERR_INVALID_STATIC_INDEX;
            }

            const kira_qpack_static_entry_t *e = &k_qpack_static_table[idx];
            st = kira_qpack_header_init(
                hdr, e->name, e->name_len, e->value, e->value_len, false);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            ++count;
        } else if ((first & KIRA_QPACK_LINE_LIT_NAMEREF_MASK) == KIRA_QPACK_LINE_LIT_NAMEREF_VAL) {
            /* Section 4.5.4: Literal Field Line with Name Reference (01NTxxxx) */
            const bool never_index = (first & KIRA_QPACK_LINE_LIT_NAMEREF_N_BIT) != 0U;
            if ((first & KIRA_QPACK_LINE_LIT_NAMEREF_T_BIT) == 0U) {
                return KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC;
            }

            uint64_t idx = 0U;
            st = kira_qpack_decode_int(in + pos, in_len - pos, 4U, &idx, &consumed);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += consumed;

            if (idx >= KIRA_QPACK_STATIC_TABLE_SIZE) {
                return KIRA_QPACK_ERR_INVALID_STATIC_INDEX;
            }

            const kira_qpack_static_entry_t *e = &k_qpack_static_table[idx];
            if (e->name_len >= KIRA_QPACK_MAX_NAME_LEN) {
                return KIRA_QPACK_ERR_HEADER_TOO_LARGE;
            }
            memcpy(hdr->name, e->name, e->name_len);
            hdr->name[e->name_len] = '\0';
            hdr->name_len = e->name_len;

            st = qpack_decode_raw_string(
                in + pos,
                in_len - pos,
                7U,
                KIRA_QPACK_STRING_HUFFMAN_BIT,
                hdr->value,
                KIRA_QPACK_MAX_VALUE_LEN,
                &hdr->value_len,
                &consumed);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += consumed;

            hdr->never_index = never_index;
            ++count;
        } else if ((first & KIRA_QPACK_LINE_LIT_NAME_MASK) == KIRA_QPACK_LINE_LIT_NAME_VAL) {
            /* Section 4.5.6: Literal Field Line with Literal Name (001NHxxx) */
            const bool never_index = (first & KIRA_QPACK_LINE_LIT_NAME_N_BIT) != 0U;

            st = qpack_decode_raw_string(
                in + pos,
                in_len - pos,
                3U,
                KIRA_QPACK_LINE_LIT_NAME_H_BIT,
                hdr->name,
                KIRA_QPACK_MAX_NAME_LEN,
                &hdr->name_len,
                &consumed);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += consumed;

            if (hdr->name_len == 0U) {
                return KIRA_QPACK_ERR_EMPTY_NAME;
            }

            st = qpack_decode_raw_string(
                in + pos,
                in_len - pos,
                7U,
                KIRA_QPACK_STRING_HUFFMAN_BIT,
                hdr->value,
                KIRA_QPACK_MAX_VALUE_LEN,
                &hdr->value_len,
                &consumed);
            if (st != KIRA_QPACK_OK) {
                return st;
            }
            pos += consumed;

            hdr->never_index = never_index;
            ++count;
        } else {
            /* Section 4.5.3 (0001xxxx) or Section 4.5.5 (0000Nxxx): post-base dynamic */
            return KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC;
        }
    }

    *out_header_count = count;
    return KIRA_QPACK_OK;
}

const char *kira_qpack_status_str(kira_qpack_status_t status)
{
    switch (status) {
        case KIRA_QPACK_OK:                      return "OK";
        case KIRA_QPACK_ERR_NULL_ARG:            return "NULL_ARG";
        case KIRA_QPACK_ERR_INVALID_PREFIX_BITS: return "INVALID_PREFIX_BITS";
        case KIRA_QPACK_ERR_BUFFER_TOO_SMALL:    return "BUFFER_TOO_SMALL";
        case KIRA_QPACK_ERR_TRUNCATED:           return "TRUNCATED";
        case KIRA_QPACK_ERR_INT_OVERFLOW:        return "INT_OVERFLOW";
        case KIRA_QPACK_ERR_INVALID_STATIC_INDEX:return "INVALID_STATIC_INDEX";
        case KIRA_QPACK_ERR_UNSUPPORTED_DYNAMIC: return "UNSUPPORTED_DYNAMIC";
        case KIRA_QPACK_ERR_UNSUPPORTED_HUFFMAN: return "UNSUPPORTED_HUFFMAN";
        case KIRA_QPACK_ERR_HEADER_TOO_LARGE:    return "HEADER_TOO_LARGE";
        case KIRA_QPACK_ERR_TOO_MANY_HEADERS:    return "TOO_MANY_HEADERS";
        case KIRA_QPACK_ERR_INVALID_PREFIX:      return "INVALID_PREFIX";
        case KIRA_QPACK_ERR_EMPTY_NAME:          return "EMPTY_NAME";
        default:                                 return "UNKNOWN";
    }
}
