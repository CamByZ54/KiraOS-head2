#include "kira_apk_manifest.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Contract: kira_apk_manifest_module
 *   requires:   non-NULL AXML buffer and valid output manifest pointer.
 *   ensures:    decodes RES_XML_TYPE, StringPool, ResourceMap, and manifest attributes with bounds checks.
 *   terminates: bounded by chunk size and string/attribute counts.
 *   effects:    writes parsed manifest struct or synthetic AXML buffer only.
 */

/* -------------------------------------------------------------------------
 * Little-endian binary helpers
 * ------------------------------------------------------------------------- */

static uint16_t kira_axml_rd_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t kira_axml_rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int32_t kira_axml_rd_i32(const uint8_t *p) {
    return (int32_t)kira_axml_rd_u32(p);
}

static void kira_axml_wr_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_axml_wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_axml_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int kira_axml_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

/*
 * Contract: kira_axml_has_encoded_traversal
 *   requires:   none (returns true if s == NULL && len > 0).
 *   ensures:    returns true iff s[0..len-1] contains %00, %2e, %2f, or %5c (case-insensitive).
 *   terminates: bounded by len.
 *   effects:    none (pure).
 */
static bool kira_axml_has_encoded_traversal(const char *s, size_t len) {
    if (!s) {
        return len > 0U;
    }
    if (len < 3U) {
        return false;
    }
    size_t limit = len - 2U;
    for (size_t i = 0U; i < limit; ++i) {
        if (s[i] == '%') {
            int hi = kira_axml_hex_val((unsigned char)s[i + 1U]);
            int lo = kira_axml_hex_val((unsigned char)s[i + 2U]);
            if (hi >= 0 && lo >= 0) {
                unsigned int byte = (unsigned int)((hi << 4) | lo);
                if (byte == 0x00U || byte == 0x2EU || byte == 0x2FU || byte == 0x5CU) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * Contract: kira_axml_validate_package_name
 *   requires:   none (returns false if pkg == NULL or empty).
 *   ensures:    returns true iff pkg has length < KIRA_AXML_PACKAGE_MAX, no leading/trailing '.',
 *               no '..', no control chars, no '/'/'\\'/':', and no encoded traversal sequences.
 *   terminates: O(strlen(pkg)).
 *   effects:    none (pure).
 */
static bool kira_axml_validate_package_name(const char *pkg) {
    if (!pkg || pkg[0] == '\0') {
        return false;
    }
    size_t len = strlen(pkg);
    if (len >= KIRA_AXML_PACKAGE_MAX) {
        return false;
    }
    if (pkg[0] == '.' || pkg[len - 1U] == '.') {
        return false;
    }
    if (kira_axml_has_encoded_traversal(pkg, len)) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)pkg[i];
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
        if (c == '/' || c == '\\' || c == ':') {
            return false;
        }
        if (c == '.' && (i + 1U) < len && pkg[i + 1U] == '.') {
            return false;
        }
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Chunk header reader
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_axml_read_chunk_header
 *   requires:   buf != NULL, out_hdr != NULL.
 *   ensures:    validates offset <= len, >= 8-byte header, header_size >= 8,
 *               size >= header_size, and size <= len - offset.
 *   terminates: O(1).
 *   effects:    writes *out_hdr on KIRA_AXML_OK.
 */
int kira_axml_read_chunk_header(const uint8_t *buf, size_t len, size_t offset,
                                kira_axml_chunk_header_t *out_hdr) {
    if (!buf || !out_hdr) {
        return KIRA_AXML_ERR_ARGS;
    }
    if (offset > len || (len - offset) < KIRA_AXML_CHUNK_HEADER_SIZE) {
        return KIRA_AXML_ERR_TRUNCATED;
    }

    const uint8_t *p = buf + offset;
    uint16_t type = kira_axml_rd_u16(p);
    uint16_t header_size = kira_axml_rd_u16(p + 2);
    uint32_t size = kira_axml_rd_u32(p + 4);

    if (header_size < KIRA_AXML_CHUNK_HEADER_SIZE ||
        size < KIRA_AXML_CHUNK_HEADER_SIZE ||
        size < (uint32_t)header_size) {
        return KIRA_AXML_ERR_FORMAT;
    }
    if ((size_t)size > (len - offset)) {
        return KIRA_AXML_ERR_TRUNCATED;
    }

    out_hdr->type = type;
    out_hdr->header_size = header_size;
    out_hdr->size = size;
    return KIRA_AXML_OK;
}

/* -------------------------------------------------------------------------
 * UTF-8 & UTF-16LE StringPool decoding
 * ------------------------------------------------------------------------- */

static int kira_axml_decode_utf8_len(const uint8_t *data, size_t avail,
                                     size_t *out_val, size_t *out_consumed) {
    if (avail < 1U) {
        return KIRA_AXML_ERR_BOUNDS;
    }
    uint8_t b0 = data[0];
    if ((b0 & 0x80U) != 0U) {
        if (avail < 2U) {
            return KIRA_AXML_ERR_BOUNDS;
        }
        *out_val = (((size_t)(b0 & 0x7FU)) << 8) | (size_t)data[1];
        *out_consumed = 2U;
    } else {
        *out_val = (size_t)b0;
        *out_consumed = 1U;
    }
    return KIRA_AXML_OK;
}

static int kira_axml_decode_utf16_len(const uint8_t *data, size_t avail,
                                      size_t *out_val, size_t *out_consumed) {
    if (avail < 2U) {
        return KIRA_AXML_ERR_BOUNDS;
    }
    uint16_t u0 = kira_axml_rd_u16(data);
    if ((u0 & 0x8000U) != 0U) {
        if (avail < 4U) {
            return KIRA_AXML_ERR_BOUNDS;
        }
        uint16_t u1 = kira_axml_rd_u16(data + 2);
        *out_val = (((size_t)(u0 & 0x7FFFU)) << 16) | (size_t)u1;
        *out_consumed = 4U;
    } else {
        *out_val = (size_t)u0;
        *out_consumed = 2U;
    }
    return KIRA_AXML_OK;
}

static size_t kira_axml_encode_utf8_cp(uint32_t cp, char *dst) {
    if (cp <= 0x7FU) {
        dst[0] = (char)cp;
        return 1U;
    }
    if (cp <= 0x7FFU) {
        dst[0] = (char)(0xC0U | (cp >> 6));
        dst[1] = (char)(0x80U | (cp & 0x3FU));
        return 2U;
    }
    if (cp <= 0xFFFFU) {
        dst[0] = (char)(0xE0U | (cp >> 12));
        dst[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        dst[2] = (char)(0x80U | (cp & 0x3FU));
        return 3U;
    }
    if (cp <= 0x10FFFFU) {
        dst[0] = (char)(0xF0U | (cp >> 18));
        dst[1] = (char)(0x80U | ((cp >> 12) & 0x3FU));
        dst[2] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        dst[3] = (char)(0x80U | (cp & 0x3FU));
        return 4U;
    }
    /* Replacement character U+FFFD */
    dst[0] = (char)0xEFU;
    dst[1] = (char)0xBFU;
    dst[2] = (char)0xBDU;
    return 3U;
}

static int kira_axml_decode_pool_utf8(const uint8_t *data, size_t avail,
                                      char **out_str) {
    size_t utf16_len = 0U;
    size_t c1 = 0U;
    int rc = kira_axml_decode_utf8_len(data, avail, &utf16_len, &c1);
    if (rc != KIRA_AXML_OK) {
        return rc;
    }
    (void)utf16_len;

    size_t byte_len = 0U;
    size_t c2 = 0U;
    rc = kira_axml_decode_utf8_len(data + c1, avail - c1, &byte_len, &c2);
    if (rc != KIRA_AXML_OK) {
        return rc;
    }

    size_t hdr_bytes = c1 + c2;
    if (hdr_bytes > avail || byte_len > (avail - hdr_bytes)) {
        return KIRA_AXML_ERR_BOUNDS;
    }
    if (byte_len > 0U && memchr(data + hdr_bytes, '\0', byte_len) != NULL) {
        return KIRA_AXML_ERR_FORMAT;
    }

    if (byte_len == SIZE_MAX) {
        return KIRA_AXML_ERR_BOUNDS;
    }
    char *s = (char *)malloc(byte_len + 1U);
    if (!s) {
        return KIRA_AXML_ERR_NOMEM;
    }
    if (byte_len > 0U) {
        memcpy(s, data + hdr_bytes, byte_len);
    }
    s[byte_len] = '\0';
    *out_str = s;
    return KIRA_AXML_OK;
}

static int kira_axml_decode_pool_utf16(const uint8_t *data, size_t avail,
                                       char **out_str) {
    size_t code_units = 0U;
    size_t hdr_bytes = 0U;
    int rc = kira_axml_decode_utf16_len(data, avail, &code_units, &hdr_bytes);
    if (rc != KIRA_AXML_OK) {
        return rc;
    }

    if (hdr_bytes > avail ||
        code_units > (SIZE_MAX / 4U) ||
        code_units > ((avail - hdr_bytes) / 2U)) {
        return KIRA_AXML_ERR_BOUNDS;
    }

    /* Each UTF-16 code unit expands to at most 3 UTF-8 bytes;
     * a surrogate pair (2 code units) expands to 4 UTF-8 bytes (<= 6). */
    size_t alloc_cap = code_units * 3U + 1U;
    char *s = (char *)malloc(alloc_cap);
    if (!s) {
        return KIRA_AXML_ERR_NOMEM;
    }

    const uint8_t *p = data + hdr_bytes;
    size_t out_pos = 0U;
    for (size_t i = 0U; i < code_units; ++i) {
        uint16_t u1 = kira_axml_rd_u16(p + i * 2U);
        if (u1 == 0U) {
            free(s);
            return KIRA_AXML_ERR_FORMAT;
        }
        uint32_t cp = (uint32_t)u1;
        if (u1 >= 0xD800U && u1 <= 0xDBFFU && (i + 1U) < code_units) {
            uint16_t u2 = kira_axml_rd_u16(p + (i + 1U) * 2U);
            if (u2 >= 0xDC00U && u2 <= 0xDFFFU) {
                cp = 0x10000U +
                     (((uint32_t)(u1 - 0xD800U)) << 10) +
                     (uint32_t)(u2 - 0xDC00U);
                ++i;
            } else {
                cp = 0xFFFDU;
            }
        } else if (u1 >= 0xD800U && u1 <= 0xDFFFU) {
            cp = 0xFFFDU;
        }
        out_pos += kira_axml_encode_utf8_cp(cp, s + out_pos);
    }
    s[out_pos] = '\0';
    *out_str = s;
    return KIRA_AXML_OK;
}

/*
 * Contract: kira_axml_parse_string_pool
 *   requires:   chunk != NULL, out_pool != NULL.
 *   ensures:    validates RES_STRING_POOL_TYPE header, offset tables, and decodes
 *               UTF-8/UTF-16LE strings <= KIRA_AXML_MAX_STRINGS without embedded NULs.
 *   terminates: bounded by string_count <= KIRA_AXML_MAX_STRINGS and chunk_len.
 *   effects:    allocates out_pool->strings and writes *out_pool.
 */
int kira_axml_parse_string_pool(const uint8_t *chunk, size_t chunk_len,
                                kira_axml_string_pool_t *out_pool) {
    if (!chunk || !out_pool) {
        return KIRA_AXML_ERR_ARGS;
    }
    memset(out_pool, 0, sizeof(*out_pool));

    kira_axml_chunk_header_t hdr;
    int rc = kira_axml_read_chunk_header(chunk, chunk_len, 0U, &hdr);
    if (rc != KIRA_AXML_OK) {
        return rc;
    }
    if (hdr.type != KIRA_AXML_RES_STRING_POOL_TYPE) {
        return KIRA_AXML_ERR_FORMAT;
    }
    if (hdr.header_size < KIRA_AXML_STRING_POOL_HDR_SZ) {
        return KIRA_AXML_ERR_FORMAT;
    }

    uint32_t string_count = kira_axml_rd_u32(chunk + 8);
    uint32_t style_count = kira_axml_rd_u32(chunk + 12);
    uint32_t flags = kira_axml_rd_u32(chunk + 16);
    uint32_t strings_start = kira_axml_rd_u32(chunk + 20);
    uint32_t styles_start = kira_axml_rd_u32(chunk + 24);
    (void)styles_start;

    if (string_count > KIRA_AXML_MAX_STRINGS) {
        return KIRA_AXML_ERR_BOUNDS;
    }

    /* Validate offset tables fit inside chunk */
    size_t offsets_start = (size_t)hdr.header_size;
    size_t body_avail = (size_t)hdr.size - offsets_start;
    if ((size_t)string_count > (body_avail / 4U)) {
        return KIRA_AXML_ERR_BOUNDS;
    }
    size_t str_table_bytes = (size_t)string_count * 4U;
    if ((size_t)style_count > ((body_avail - str_table_bytes) / 4U)) {
        return KIRA_AXML_ERR_BOUNDS;
    }
    size_t style_table_bytes = (size_t)style_count * 4U;
    size_t tables_end = offsets_start + str_table_bytes + style_table_bytes;

    if (string_count > 0U) {
        if ((size_t)strings_start < tables_end ||
            (size_t)strings_start >= (size_t)hdr.size) {
            return KIRA_AXML_ERR_BOUNDS;
        }
    }
    if (style_count > 0U && styles_start != 0U) {
        if ((size_t)styles_start < tables_end ||
            (size_t)styles_start > (size_t)hdr.size) {
            return KIRA_AXML_ERR_BOUNDS;
        }
    }

    out_pool->string_count = string_count;
    out_pool->style_count = style_count;
    out_pool->flags = flags;
    out_pool->is_utf8 = ((flags & KIRA_AXML_UTF8_FLAG) != 0U);

    if (string_count == 0U) {
        return KIRA_AXML_OK;
    }

    out_pool->strings = (char **)calloc((size_t)string_count, sizeof(char *));
    if (!out_pool->strings) {
        memset(out_pool, 0, sizeof(*out_pool));
        return KIRA_AXML_ERR_NOMEM;
    }

    size_t strings_avail = (size_t)hdr.size - (size_t)strings_start;
    for (uint32_t i = 0U; i < string_count; ++i) {
        uint32_t rel_off = kira_axml_rd_u32(chunk + offsets_start + (size_t)i * 4U);
        if ((size_t)rel_off >= strings_avail) {
            kira_axml_string_pool_free(out_pool);
            return KIRA_AXML_ERR_BOUNDS;
        }
        size_t abs_off = (size_t)strings_start + (size_t)rel_off;
        size_t avail = (size_t)hdr.size - abs_off;

        if (out_pool->is_utf8) {
            rc = kira_axml_decode_pool_utf8(chunk + abs_off, avail, &out_pool->strings[i]);
        } else {
            rc = kira_axml_decode_pool_utf16(chunk + abs_off, avail, &out_pool->strings[i]);
        }
        if (rc != KIRA_AXML_OK) {
            kira_axml_string_pool_free(out_pool);
            return rc;
        }
    }

    return KIRA_AXML_OK;
}

/*
 * Contract: kira_axml_string_pool_free
 *   requires:   none (no-op if pool == NULL).
 *   ensures:    frees all decoded strings and zero-initializes *pool.
 *   terminates: bounded by pool->string_count.
 *   effects:    frees heap allocations and resets *pool.
 */
void kira_axml_string_pool_free(kira_axml_string_pool_t *pool) {
    if (!pool) {
        return;
    }
    if (pool->strings) {
        for (uint32_t i = 0U; i < pool->string_count; ++i) {
            free(pool->strings[i]);
        }
        free(pool->strings);
    }
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_axml_string_pool_get
 *   requires:   none (returns NULL if pool == NULL or index out of range).
 *   ensures:    returns NUL-terminated UTF-8 string at index, or NULL if invalid.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_axml_string_pool_get(const kira_axml_string_pool_t *pool,
                                      int32_t index) {
    if (!pool || !pool->strings || index < 0) {
        return NULL;
    }
    if ((uint32_t)index >= pool->string_count) {
        return NULL;
    }
    return pool->strings[(uint32_t)index];
}

/* -------------------------------------------------------------------------
 * Element attribute extraction helpers
 * ------------------------------------------------------------------------- */

static const char *kira_axml_attr_string(const kira_axml_string_pool_t *pool,
                                         int32_t raw_value,
                                         uint8_t value_type,
                                         uint32_t value_data) {
    if (raw_value >= 0) {
        const char *s = kira_axml_string_pool_get(pool, raw_value);
        if (s) {
            return s;
        }
    }
    if (value_type == KIRA_AXML_TYPE_STRING) {
        return kira_axml_string_pool_get(pool, (int32_t)value_data);
    }
    return NULL;
}

static bool kira_axml_attr_int(const kira_axml_string_pool_t *pool,
                               int32_t raw_value,
                               uint8_t value_type,
                               uint32_t value_data,
                               int32_t *out_val) {
    if (value_type == KIRA_AXML_TYPE_INT_DEC ||
        value_type == KIRA_AXML_TYPE_INT_HEX) {
        *out_val = (int32_t)value_data;
        return true;
    }
    const char *s = kira_axml_attr_string(pool, raw_value, value_type, value_data);
    if (s && s[0] != '\0') {
        char *endp = NULL;
        errno = 0;
        long v = strtol(s, &endp, 0);
        if (errno == 0 && endp != s && *endp == '\0' && v >= INT32_MIN && v <= INT32_MAX) {
            *out_val = (int32_t)v;
            return true;
        }
    }
    return false;
}

static uint32_t kira_axml_lookup_res_id(const uint32_t *res_map,
                                        uint32_t res_map_count,
                                        int32_t name_idx) {
    if (!res_map || name_idx < 0 || (uint32_t)name_idx >= res_map_count) {
        return 0U;
    }
    return res_map[(uint32_t)name_idx];
}

/*
 * Contract: kira_axml_handle_start_element
 *   requires:   chunk, hdr, pool, and manifest non-NULL.
 *   ensures:    validates attrExt and attribute array bounds before reading; rejects invalid
 *               package names via kira_axml_validate_package_name.
 *   terminates: bounded by attr_count (<= 65535).
 *   effects:    updates *manifest.
 */
static int kira_axml_handle_start_element(const uint8_t *chunk,
                                          const kira_axml_chunk_header_t *hdr,
                                          const kira_axml_string_pool_t *pool,
                                          const uint32_t *res_map,
                                          uint32_t res_map_count,
                                          kira_axml_manifest_t *manifest) {
    if (hdr->header_size < KIRA_AXML_XML_NODE_HDR_SZ) {
        return KIRA_AXML_ERR_FORMAT;
    }
    size_t ext_off = (size_t)hdr->header_size;
    if ((size_t)hdr->size < ext_off ||
        ((size_t)hdr->size - ext_off) < KIRA_AXML_ATTR_EXT_SIZE) {
        return KIRA_AXML_ERR_TRUNCATED;
    }

    const uint8_t *ext = chunk + ext_off;
    int32_t elem_name_idx = kira_axml_rd_i32(ext + 4);
    uint16_t attr_start = kira_axml_rd_u16(ext + 8);
    uint16_t attr_size = kira_axml_rd_u16(ext + 10);
    uint16_t attr_count = kira_axml_rd_u16(ext + 12);

    if (attr_count > 0U) {
        if (attr_start < KIRA_AXML_ATTR_EXT_SIZE ||
            attr_size < KIRA_AXML_ATTR_ITEM_SIZE) {
            return KIRA_AXML_ERR_FORMAT;
        }
        size_t attrs_off = ext_off + (size_t)attr_start;
        if (attrs_off > (size_t)hdr->size ||
            (size_t)attr_count > ((size_t)hdr->size - attrs_off) / (size_t)attr_size) {
            return KIRA_AXML_ERR_BOUNDS;
        }
    }

    if (manifest->element_count < UINT32_MAX) {
        manifest->element_count++;
    }

    const char *elem_name = kira_axml_string_pool_get(pool, elem_name_idx);
    if (!elem_name) {
        return KIRA_AXML_OK;
    }

    bool is_manifest = (strcmp(elem_name, "manifest") == 0);
    bool is_uses_sdk = (strcmp(elem_name, "uses-sdk") == 0);
    bool is_uses_perm = (strcmp(elem_name, "uses-permission") == 0);

    if (is_manifest) {
        manifest->has_manifest = true;
    } else if (is_uses_sdk) {
        manifest->has_uses_sdk = true;
    } else if (!is_uses_perm) {
        return KIRA_AXML_OK;
    }

    size_t attrs_off = ext_off + (size_t)attr_start;
    for (uint16_t i = 0U; i < attr_count; ++i) {
        const uint8_t *ap = chunk + attrs_off + (size_t)i * (size_t)attr_size;
        int32_t attr_name_idx = kira_axml_rd_i32(ap + 4);
        int32_t raw_value = kira_axml_rd_i32(ap + 8);
        uint8_t val_type = ap[15];
        uint32_t val_data = kira_axml_rd_u32(ap + 16);

        const char *attr_name = kira_axml_string_pool_get(pool, attr_name_idx);
        uint32_t res_id = kira_axml_lookup_res_id(res_map, res_map_count, attr_name_idx);

        if (is_manifest) {
            if (attr_name && strcmp(attr_name, "package") == 0) {
                const char *s = kira_axml_attr_string(pool, raw_value, val_type, val_data);
                if (!s || !kira_axml_validate_package_name(s)) {
                    return KIRA_AXML_ERR_FORMAT;
                }
                kira_axml_copy_str(manifest->package_name, sizeof(manifest->package_name), s);
            } else if ((attr_name && strcmp(attr_name, "versionCode") == 0) ||
                       res_id == KIRA_AXML_ATTR_ID_VERSION_CODE) {
                int32_t v = 0;
                if (kira_axml_attr_int(pool, raw_value, val_type, val_data, &v)) {
                    manifest->version_code = v;
                    manifest->has_version_code = true;
                }
            } else if ((attr_name && strcmp(attr_name, "versionName") == 0) ||
                       res_id == KIRA_AXML_ATTR_ID_VERSION_NAME) {
                const char *s = kira_axml_attr_string(pool, raw_value, val_type, val_data);
                if (s) {
                    kira_axml_copy_str(manifest->version_name, sizeof(manifest->version_name), s);
                } else if (val_type == KIRA_AXML_TYPE_INT_DEC ||
                           val_type == KIRA_AXML_TYPE_INT_HEX) {
                    (void)snprintf(manifest->version_name, sizeof(manifest->version_name),
                                   "%d", (int)(int32_t)val_data);
                }
            }
        } else if (is_uses_sdk) {
            if ((attr_name && strcmp(attr_name, "minSdkVersion") == 0) ||
                res_id == KIRA_AXML_ATTR_ID_MIN_SDK_VERSION) {
                int32_t v = 0;
                if (kira_axml_attr_int(pool, raw_value, val_type, val_data, &v)) {
                    manifest->min_sdk_version = v;
                    manifest->has_min_sdk = true;
                }
            } else if ((attr_name && strcmp(attr_name, "targetSdkVersion") == 0) ||
                       res_id == KIRA_AXML_ATTR_ID_TARGET_SDK_VERSION) {
                int32_t v = 0;
                if (kira_axml_attr_int(pool, raw_value, val_type, val_data, &v)) {
                    manifest->target_sdk_version = v;
                    manifest->has_target_sdk = true;
                }
            }
        } else if (is_uses_perm) {
            if ((attr_name && strcmp(attr_name, "name") == 0) ||
                res_id == KIRA_AXML_ATTR_ID_NAME) {
                const char *s = kira_axml_attr_string(pool, raw_value, val_type, val_data);
                if (s && s[0] != '\0') {
                    if (manifest->total_permissions_seen < UINT32_MAX) {
                        manifest->total_permissions_seen++;
                    }
                    if (manifest->permission_count < KIRA_AXML_MAX_PERMISSIONS) {
                        kira_axml_copy_str(manifest->permissions[manifest->permission_count],
                                           KIRA_AXML_PERM_MAX, s);
                        manifest->permission_count++;
                    }
                }
            }
        }
    }

    return KIRA_AXML_OK;
}

/* -------------------------------------------------------------------------
 * Full AXML Manifest Parser
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_axml_parse_manifest
 *   requires:   buf != NULL, out_manifest != NULL.
 *   ensures:    validates RES_XML_TYPE container, StringPool, ResourceMap, and manifest
 *               elements/attributes with strict chunk bounds; zeroes *out_manifest on error.
 *   terminates: bounded by root chunk size.
 *   effects:    writes *out_manifest.
 */
int kira_axml_parse_manifest(const uint8_t *buf, size_t len,
                             kira_axml_manifest_t *out_manifest) {
    if (!buf || !out_manifest) {
        return KIRA_AXML_ERR_ARGS;
    }
    memset(out_manifest, 0, sizeof(*out_manifest));

    kira_axml_chunk_header_t root_hdr;
    int rc = kira_axml_read_chunk_header(buf, len, 0U, &root_hdr);
    if (rc != KIRA_AXML_OK) {
        return rc;
    }
    if (root_hdr.type != KIRA_AXML_RES_XML_TYPE) {
        return KIRA_AXML_ERR_MAGIC;
    }

    kira_axml_string_pool_t pool;
    memset(&pool, 0, sizeof(pool));
    bool has_pool = false;

    uint32_t *res_map = NULL;
    uint32_t res_map_count = 0U;

    size_t offset = (size_t)root_hdr.header_size;
    size_t end = (size_t)root_hdr.size;

    while (offset < end) {
        kira_axml_chunk_header_t hdr;
        rc = kira_axml_read_chunk_header(buf, end, offset, &hdr);
        if (rc != KIRA_AXML_OK) {
            goto cleanup;
        }

        const uint8_t *chunk = buf + offset;
        switch (hdr.type) {
            case KIRA_AXML_RES_STRING_POOL_TYPE:
                if (has_pool) {
                    kira_axml_string_pool_free(&pool);
                }
                rc = kira_axml_parse_string_pool(chunk, (size_t)hdr.size, &pool);
                if (rc != KIRA_AXML_OK) {
                    goto cleanup;
                }
                has_pool = true;
                out_manifest->string_pool_utf8 = pool.is_utf8;
                out_manifest->string_pool_count = pool.string_count;
                break;

            case KIRA_AXML_RES_XML_RESOURCE_MAP_TYPE: {
                size_t body = (size_t)hdr.size - (size_t)hdr.header_size;
                if ((body % 4U) != 0U) {
                    rc = KIRA_AXML_ERR_FORMAT;
                    goto cleanup;
                }
                uint32_t count = (uint32_t)(body / 4U);
                free(res_map);
                res_map = NULL;
                res_map_count = 0U;
                if (count > 0U && count <= KIRA_AXML_MAX_STRINGS) {
                    res_map = (uint32_t *)malloc((size_t)count * sizeof(uint32_t));
                    if (!res_map) {
                        rc = KIRA_AXML_ERR_NOMEM;
                        goto cleanup;
                    }
                    const uint8_t *rp = chunk + hdr.header_size;
                    for (uint32_t i = 0U; i < count; ++i) {
                        res_map[i] = kira_axml_rd_u32(rp + (size_t)i * 4U);
                    }
                    res_map_count = count;
                }
                break;
            }

            case KIRA_AXML_RES_XML_START_ELEMENT_TYPE:
                if (!has_pool) {
                    rc = KIRA_AXML_ERR_NO_STRING_POOL;
                    goto cleanup;
                }
                rc = kira_axml_handle_start_element(chunk, &hdr, &pool,
                                                    res_map, res_map_count,
                                                    out_manifest);
                if (rc != KIRA_AXML_OK) {
                    goto cleanup;
                }
                break;

            case KIRA_AXML_RES_XML_START_NAMESPACE_TYPE:
            case KIRA_AXML_RES_XML_END_NAMESPACE_TYPE:
            case KIRA_AXML_RES_XML_END_ELEMENT_TYPE:
            case KIRA_AXML_RES_XML_CDATA_TYPE:
            default:
                /* Valid chunk header already verified; advance cleanly */
                break;
        }

        if (hdr.size < KIRA_AXML_CHUNK_HEADER_SIZE ||
            (size_t)hdr.size > (end - offset)) {
            rc = KIRA_AXML_ERR_BOUNDS;
            goto cleanup;
        }
        offset += (size_t)hdr.size;
    }

    if (!has_pool) {
        rc = KIRA_AXML_ERR_NO_STRING_POOL;
        goto cleanup;
    }
    if (!out_manifest->has_manifest) {
        rc = KIRA_AXML_ERR_NO_MANIFEST;
        goto cleanup;
    }
    rc = KIRA_AXML_OK;

cleanup:
    free(res_map);
    if (has_pool) {
        kira_axml_string_pool_free(&pool);
    }
    if (rc != KIRA_AXML_OK) {
        memset(out_manifest, 0, sizeof(*out_manifest));
    }
    return rc;
}

/* -------------------------------------------------------------------------
 * Synthetic AXML Builder (for self-tests and fixture generation)
 * ------------------------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    bool     oom;
} kira_axml_buf_t;

static void kira_axml_buf_reserve(kira_axml_buf_t *b, size_t extra) {
    if (b->oom) {
        return;
    }
    if (extra > SIZE_MAX - b->len) {
        b->oom = true;
        return;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) {
        return;
    }
    size_t new_cap = (b->cap == 0U) ? 256U : b->cap;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = need;
            break;
        }
        new_cap *= 2U;
    }
    uint8_t *next = (uint8_t *)realloc(b->data, new_cap);
    if (!next) {
        b->oom = true;
        return;
    }
    b->data = next;
    b->cap = new_cap;
}

static void kira_axml_buf_push_u8(kira_axml_buf_t *b, uint8_t v) {
    kira_axml_buf_reserve(b, 1U);
    if (!b->oom) {
        b->data[b->len++] = v;
    }
}

static void kira_axml_buf_push_u16(kira_axml_buf_t *b, uint16_t v) {
    kira_axml_buf_reserve(b, 2U);
    if (!b->oom) {
        kira_axml_wr_u16(b->data + b->len, v);
        b->len += 2U;
    }
}

static void kira_axml_buf_push_u32(kira_axml_buf_t *b, uint32_t v) {
    kira_axml_buf_reserve(b, 4U);
    if (!b->oom) {
        kira_axml_wr_u32(b->data + b->len, v);
        b->len += 4U;
    }
}

static void kira_axml_buf_push_i32(kira_axml_buf_t *b, int32_t v) {
    kira_axml_buf_push_u32(b, (uint32_t)v);
}

static void kira_axml_buf_push_bytes(kira_axml_buf_t *b, const void *src, size_t n) {
    if (n == 0U) {
        return;
    }
    kira_axml_buf_reserve(b, n);
    if (!b->oom) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
}

static void kira_axml_buf_align4(kira_axml_buf_t *b) {
    while ((b->len & 3U) != 0U) {
        kira_axml_buf_push_u8(b, 0U);
    }
}

/* Decode one UTF-8 codepoint from s[*pos], advancing *pos */
static uint32_t kira_axml_next_utf8_cp(const char *s, size_t len, size_t *pos) {
    uint8_t b0 = (uint8_t)s[*pos];
    if (b0 < 0x80U) {
        (*pos) += 1U;
        return (uint32_t)b0;
    }
    if ((b0 & 0xE0U) == 0xC0U && (*pos + 1U) < len) {
        uint8_t b1 = (uint8_t)s[*pos + 1U];
        (*pos) += 2U;
        return (((uint32_t)(b0 & 0x1FU)) << 6) | (uint32_t)(b1 & 0x3FU);
    }
    if ((b0 & 0xF0U) == 0xE0U && (*pos + 2U) < len) {
        uint8_t b1 = (uint8_t)s[*pos + 1U];
        uint8_t b2 = (uint8_t)s[*pos + 2U];
        (*pos) += 3U;
        return (((uint32_t)(b0 & 0x0FU)) << 12) |
               (((uint32_t)(b1 & 0x3FU)) << 6) |
               (uint32_t)(b2 & 0x3FU);
    }
    if ((b0 & 0xF8U) == 0xF0U && (*pos + 3U) < len) {
        uint8_t b1 = (uint8_t)s[*pos + 1U];
        uint8_t b2 = (uint8_t)s[*pos + 2U];
        uint8_t b3 = (uint8_t)s[*pos + 3U];
        (*pos) += 4U;
        return (((uint32_t)(b0 & 0x07U)) << 18) |
               (((uint32_t)(b1 & 0x3FU)) << 12) |
               (((uint32_t)(b2 & 0x3FU)) << 6) |
               (uint32_t)(b3 & 0x3FU);
    }
    (*pos) += 1U;
    return 0xFFFDU;
}

static size_t kira_axml_count_utf16_units(const char *s) {
    size_t len = strlen(s);
    size_t pos = 0U;
    size_t units = 0U;
    while (pos < len) {
        uint32_t cp = kira_axml_next_utf8_cp(s, len, &pos);
        units += (cp > 0xFFFFU) ? 2U : 1U;
    }
    return units;
}

static void kira_axml_encode_utf8_len(kira_axml_buf_t *b, size_t v) {
    if (v >= 0x80U) {
        kira_axml_buf_push_u8(b, (uint8_t)(0x80U | ((v >> 8) & 0x7FU)));
        kira_axml_buf_push_u8(b, (uint8_t)(v & 0xFFU));
    } else {
        kira_axml_buf_push_u8(b, (uint8_t)v);
    }
}

static void kira_axml_encode_utf16_len(kira_axml_buf_t *b, size_t v) {
    if (v >= 0x8000U) {
        kira_axml_buf_push_u16(b, (uint16_t)(0x8000U | ((v >> 16) & 0x7FFFU)));
        kira_axml_buf_push_u16(b, (uint16_t)(v & 0xFFFFU));
    } else {
        kira_axml_buf_push_u16(b, (uint16_t)v);
    }
}

typedef struct {
    const char *items[128];
    uint32_t    count;
} kira_axml_strtab_t;

static int32_t kira_axml_strtab_add(kira_axml_strtab_t *t, const char *s) {
    for (uint32_t i = 0U; i < t->count; ++i) {
        if (strcmp(t->items[i], s) == 0) {
            return (int32_t)i;
        }
    }
    if (t->count >= 128U) {
        return -1;
    }
    t->items[t->count] = s;
    return (int32_t)(t->count++);
}

typedef struct {
    int32_t  ns;
    int32_t  name;
    int32_t  raw_value;
    uint8_t  val_type;
    uint32_t val_data;
} kira_axml_synth_attr_t;

static void kira_axml_emit_ns_chunk(kira_axml_buf_t *b, uint16_t type,
                                    uint32_t line, int32_t prefix, int32_t uri) {
    kira_axml_buf_push_u16(b, type);
    kira_axml_buf_push_u16(b, KIRA_AXML_XML_NODE_HDR_SZ);
    kira_axml_buf_push_u32(b, 24U);
    kira_axml_buf_push_u32(b, line);
    kira_axml_buf_push_i32(b, -1); /* comment */
    kira_axml_buf_push_i32(b, prefix);
    kira_axml_buf_push_i32(b, uri);
}

static void kira_axml_emit_start_elem(kira_axml_buf_t *b, uint32_t line,
                                      int32_t ns, int32_t name,
                                      const kira_axml_synth_attr_t *attrs,
                                      uint16_t attr_count) {
    uint32_t chunk_size = KIRA_AXML_XML_NODE_HDR_SZ +
                          KIRA_AXML_ATTR_EXT_SIZE +
                          (uint32_t)attr_count * KIRA_AXML_ATTR_ITEM_SIZE;
    kira_axml_buf_push_u16(b, KIRA_AXML_RES_XML_START_ELEMENT_TYPE);
    kira_axml_buf_push_u16(b, KIRA_AXML_XML_NODE_HDR_SZ);
    kira_axml_buf_push_u32(b, chunk_size);
    kira_axml_buf_push_u32(b, line);
    kira_axml_buf_push_i32(b, -1); /* comment */

    /* ResXMLTree_attrExt */
    kira_axml_buf_push_i32(b, ns);
    kira_axml_buf_push_i32(b, name);
    kira_axml_buf_push_u16(b, KIRA_AXML_ATTR_EXT_SIZE);
    kira_axml_buf_push_u16(b, KIRA_AXML_ATTR_ITEM_SIZE);
    kira_axml_buf_push_u16(b, attr_count);
    kira_axml_buf_push_u16(b, 0U);
    kira_axml_buf_push_u16(b, 0U);
    kira_axml_buf_push_u16(b, 0U);

    for (uint16_t i = 0U; i < attr_count; ++i) {
        kira_axml_buf_push_i32(b, attrs[i].ns);
        kira_axml_buf_push_i32(b, attrs[i].name);
        kira_axml_buf_push_i32(b, attrs[i].raw_value);
        kira_axml_buf_push_u16(b, 8U); /* Res_value.size */
        kira_axml_buf_push_u8(b, 0U);  /* Res_value.res0 */
        kira_axml_buf_push_u8(b, attrs[i].val_type);
        kira_axml_buf_push_u32(b, attrs[i].val_data);
    }
}

static void kira_axml_emit_end_elem(kira_axml_buf_t *b, uint32_t line,
                                    int32_t ns, int32_t name) {
    kira_axml_buf_push_u16(b, KIRA_AXML_RES_XML_END_ELEMENT_TYPE);
    kira_axml_buf_push_u16(b, KIRA_AXML_XML_NODE_HDR_SZ);
    kira_axml_buf_push_u32(b, 24U);
    kira_axml_buf_push_u32(b, line);
    kira_axml_buf_push_i32(b, -1); /* comment */
    kira_axml_buf_push_i32(b, ns);
    kira_axml_buf_push_i32(b, name);
}

/*
 * Contract: kira_axml_build_synthetic
 *   requires:   spec != NULL, out_len != NULL.
 *   ensures:    encodes valid RES_XML_TYPE AXML buffer with 32-bit size guard and writes
 *               required size to *out_len.
 *   terminates: bounded by spec->permission_count <= KIRA_AXML_MAX_PERMISSIONS.
 *   effects:    writes *out_len and out_buf[0..*out_len-1] when capacity suffices.
 */
int kira_axml_build_synthetic(const kira_axml_manifest_t *spec,
                              bool use_utf8_pool,
                              uint8_t *out_buf, size_t out_cap,
                              size_t *out_len) {
    if (!spec || !out_len) {
        return KIRA_AXML_ERR_ARGS;
    }
    *out_len = 0U;
    if (memchr(spec->package_name, '\0', sizeof(spec->package_name)) == NULL ||
        memchr(spec->version_name, '\0', sizeof(spec->version_name)) == NULL) {
        return KIRA_AXML_ERR_ARGS;
    }

    uint32_t perm_n = spec->permission_count;
    if (perm_n > KIRA_AXML_MAX_PERMISSIONS) {
        perm_n = KIRA_AXML_MAX_PERMISSIONS;
    }
    for (uint32_t i = 0U; i < perm_n; ++i) {
        if (memchr(spec->permissions[i], '\0', KIRA_AXML_PERM_MAX) == NULL) {
            return KIRA_AXML_ERR_ARGS;
        }
    }

    kira_axml_strtab_t st;
    memset(&st, 0, sizeof(st));

    /* First 5 indices correspond to Android framework resource map IDs */
    int32_t idx_attr_name = kira_axml_strtab_add(&st, "name");
    int32_t idx_attr_min_sdk = kira_axml_strtab_add(&st, "minSdkVersion");
    int32_t idx_attr_ver_code = kira_axml_strtab_add(&st, "versionCode");
    int32_t idx_attr_ver_name = kira_axml_strtab_add(&st, "versionName");
    int32_t idx_attr_target_sdk = kira_axml_strtab_add(&st, "targetSdkVersion");

    int32_t idx_ns_prefix = kira_axml_strtab_add(&st, "android");
    int32_t idx_ns_uri = kira_axml_strtab_add(&st, "http://schemas.android.com/apk/res/android");
    int32_t idx_elem_manifest = kira_axml_strtab_add(&st, "manifest");
    int32_t idx_attr_package = kira_axml_strtab_add(&st, "package");
    int32_t idx_elem_uses_sdk = kira_axml_strtab_add(&st, "uses-sdk");
    int32_t idx_elem_uses_perm = kira_axml_strtab_add(&st, "uses-permission");

    int32_t idx_pkg_val = -1;
    if (spec->package_name[0] != '\0') {
        idx_pkg_val = kira_axml_strtab_add(&st, spec->package_name);
        if (idx_pkg_val < 0) {
            return KIRA_AXML_ERR_BOUNDS;
        }
    }
    int32_t idx_ver_name_val = -1;
    if (spec->version_name[0] != '\0') {
        idx_ver_name_val = kira_axml_strtab_add(&st, spec->version_name);
        if (idx_ver_name_val < 0) {
            return KIRA_AXML_ERR_BOUNDS;
        }
    }

    int32_t perm_idx[KIRA_AXML_MAX_PERMISSIONS];
    for (uint32_t i = 0U; i < perm_n; ++i) {
        perm_idx[i] = kira_axml_strtab_add(&st, spec->permissions[i]);
        if (perm_idx[i] < 0) {
            return KIRA_AXML_ERR_BOUNDS;
        }
    }

    /* Encode StringPool data section */
    kira_axml_buf_t str_data = {0};
    uint32_t str_offsets[128];
    for (uint32_t i = 0U; i < st.count; ++i) {
        const char *s = st.items[i];
        size_t slen = strlen(s);
        if (str_data.len > UINT32_MAX) {
            free(str_data.data);
            return KIRA_AXML_ERR_BOUNDS;
        }
        str_offsets[i] = (uint32_t)str_data.len;

        if (use_utf8_pool) {
            size_t utf16_units = kira_axml_count_utf16_units(s);
            kira_axml_encode_utf8_len(&str_data, utf16_units);
            kira_axml_encode_utf8_len(&str_data, slen);
            kira_axml_buf_push_bytes(&str_data, s, slen);
            kira_axml_buf_push_u8(&str_data, 0U);
        } else {
            size_t utf16_units = kira_axml_count_utf16_units(s);
            kira_axml_encode_utf16_len(&str_data, utf16_units);
            size_t pos = 0U;
            while (pos < slen) {
                uint32_t cp = kira_axml_next_utf8_cp(s, slen, &pos);
                if (cp <= 0xFFFFU) {
                    kira_axml_buf_push_u16(&str_data, (uint16_t)cp);
                } else {
                    uint32_t adj = cp - 0x10000U;
                    uint16_t hi = (uint16_t)(0xD800U + (adj >> 10));
                    uint16_t lo = (uint16_t)(0xDC00U + (adj & 0x3FFU));
                    kira_axml_buf_push_u16(&str_data, hi);
                    kira_axml_buf_push_u16(&str_data, lo);
                }
            }
            kira_axml_buf_push_u16(&str_data, 0U);
        }
    }
    kira_axml_buf_align4(&str_data);

    kira_axml_buf_t out = {0};

    /* 1. Root RES_XML_TYPE header (patch size at the end) */
    kira_axml_buf_push_u16(&out, KIRA_AXML_RES_XML_TYPE);
    kira_axml_buf_push_u16(&out, KIRA_AXML_CHUNK_HEADER_SIZE);
    kira_axml_buf_push_u32(&out, 0U); /* placeholder */

    /* 2. RES_STRING_POOL_TYPE chunk */
    uint32_t strings_start = KIRA_AXML_STRING_POOL_HDR_SZ + st.count * 4U;
    if (str_data.oom || str_data.len > (size_t)(UINT32_MAX - strings_start)) {
        free(str_data.data);
        free(out.data);
        return str_data.oom ? KIRA_AXML_ERR_NOMEM : KIRA_AXML_ERR_BOUNDS;
    }
    uint32_t pool_size = strings_start + (uint32_t)str_data.len;
    kira_axml_buf_push_u16(&out, KIRA_AXML_RES_STRING_POOL_TYPE);
    kira_axml_buf_push_u16(&out, KIRA_AXML_STRING_POOL_HDR_SZ);
    kira_axml_buf_push_u32(&out, pool_size);
    kira_axml_buf_push_u32(&out, st.count);
    kira_axml_buf_push_u32(&out, 0U); /* styleCount */
    kira_axml_buf_push_u32(&out, use_utf8_pool ? KIRA_AXML_UTF8_FLAG : 0U);
    kira_axml_buf_push_u32(&out, strings_start);
    kira_axml_buf_push_u32(&out, 0U); /* stylesStart */
    for (uint32_t i = 0U; i < st.count; ++i) {
        kira_axml_buf_push_u32(&out, str_offsets[i]);
    }
    kira_axml_buf_push_bytes(&out, str_data.data, str_data.len);
    free(str_data.data);
    str_data.data = NULL;
    str_data.cap = 0U;

    /* 3. RES_XML_RESOURCE_MAP_TYPE chunk (5 standard Android attr IDs) */
    static const uint32_t k_res_ids[5] = {
        KIRA_AXML_ATTR_ID_NAME,
        KIRA_AXML_ATTR_ID_MIN_SDK_VERSION,
        KIRA_AXML_ATTR_ID_VERSION_CODE,
        KIRA_AXML_ATTR_ID_VERSION_NAME,
        KIRA_AXML_ATTR_ID_TARGET_SDK_VERSION
    };
    kira_axml_buf_push_u16(&out, KIRA_AXML_RES_XML_RESOURCE_MAP_TYPE);
    kira_axml_buf_push_u16(&out, KIRA_AXML_CHUNK_HEADER_SIZE);
    kira_axml_buf_push_u32(&out, KIRA_AXML_CHUNK_HEADER_SIZE + 5U * 4U);
    for (size_t i = 0U; i < 5U; ++i) {
        kira_axml_buf_push_u32(&out, k_res_ids[i]);
    }

    /* 4. START_NAMESPACE (android) */
    uint32_t line = 2U;
    kira_axml_emit_ns_chunk(&out, KIRA_AXML_RES_XML_START_NAMESPACE_TYPE,
                            line, idx_ns_prefix, idx_ns_uri);

    /* 5. <manifest package="..." android:versionCode="..." android:versionName="..."> */
    kira_axml_synth_attr_t m_attrs[3];
    uint16_t m_count = 0U;
    if (idx_pkg_val >= 0) {
        m_attrs[m_count].ns = -1;
        m_attrs[m_count].name = idx_attr_package;
        m_attrs[m_count].raw_value = idx_pkg_val;
        m_attrs[m_count].val_type = KIRA_AXML_TYPE_STRING;
        m_attrs[m_count].val_data = (uint32_t)idx_pkg_val;
        m_count++;
    }
    if (spec->has_version_code || spec->version_code != 0) {
        m_attrs[m_count].ns = idx_ns_uri;
        m_attrs[m_count].name = idx_attr_ver_code;
        m_attrs[m_count].raw_value = -1;
        m_attrs[m_count].val_type = KIRA_AXML_TYPE_INT_DEC;
        m_attrs[m_count].val_data = (uint32_t)spec->version_code;
        m_count++;
    }
    if (idx_ver_name_val >= 0) {
        m_attrs[m_count].ns = idx_ns_uri;
        m_attrs[m_count].name = idx_attr_ver_name;
        m_attrs[m_count].raw_value = idx_ver_name_val;
        m_attrs[m_count].val_type = KIRA_AXML_TYPE_STRING;
        m_attrs[m_count].val_data = (uint32_t)idx_ver_name_val;
        m_count++;
    }
    kira_axml_emit_start_elem(&out, line++, -1, idx_elem_manifest, m_attrs, m_count);

    /* 6. <uses-sdk android:minSdkVersion="..." android:targetSdkVersion="..."/> */
    if (spec->has_uses_sdk || spec->has_min_sdk || spec->has_target_sdk ||
        spec->min_sdk_version != 0 || spec->target_sdk_version != 0) {
        kira_axml_synth_attr_t sdk_attrs[2];
        uint16_t sdk_count = 0U;
        if (spec->has_min_sdk || spec->min_sdk_version != 0) {
            sdk_attrs[sdk_count].ns = idx_ns_uri;
            sdk_attrs[sdk_count].name = idx_attr_min_sdk;
            sdk_attrs[sdk_count].raw_value = -1;
            sdk_attrs[sdk_count].val_type = KIRA_AXML_TYPE_INT_DEC;
            sdk_attrs[sdk_count].val_data = (uint32_t)spec->min_sdk_version;
            sdk_count++;
        }
        if (spec->has_target_sdk || spec->target_sdk_version != 0) {
            sdk_attrs[sdk_count].ns = idx_ns_uri;
            sdk_attrs[sdk_count].name = idx_attr_target_sdk;
            sdk_attrs[sdk_count].raw_value = -1;
            sdk_attrs[sdk_count].val_type = KIRA_AXML_TYPE_INT_DEC;
            sdk_attrs[sdk_count].val_data = (uint32_t)spec->target_sdk_version;
            sdk_count++;
        }
        kira_axml_emit_start_elem(&out, line, -1, idx_elem_uses_sdk, sdk_attrs, sdk_count);
        kira_axml_emit_end_elem(&out, line++, -1, idx_elem_uses_sdk);
    }

    /* 7. <uses-permission android:name="..."/> */
    for (uint32_t i = 0U; i < perm_n; ++i) {
        kira_axml_synth_attr_t p_attr;
        p_attr.ns = idx_ns_uri;
        p_attr.name = idx_attr_name;
        p_attr.raw_value = perm_idx[i];
        p_attr.val_type = KIRA_AXML_TYPE_STRING;
        p_attr.val_data = (uint32_t)perm_idx[i];
        kira_axml_emit_start_elem(&out, line, -1, idx_elem_uses_perm, &p_attr, 1U);
        kira_axml_emit_end_elem(&out, line++, -1, idx_elem_uses_perm);
    }

    /* 8. Close </manifest> and END_NAMESPACE */
    kira_axml_emit_end_elem(&out, line++, -1, idx_elem_manifest);
    kira_axml_emit_ns_chunk(&out, KIRA_AXML_RES_XML_END_NAMESPACE_TYPE,
                            line, idx_ns_prefix, idx_ns_uri);

    int rc = KIRA_AXML_OK;
    if (str_data.oom || out.oom) {
        rc = KIRA_AXML_ERR_NOMEM;
    } else if (out.len > UINT32_MAX || str_data.len > UINT32_MAX - (KIRA_AXML_STRING_POOL_HDR_SZ + st.count * 4U)) {
        rc = KIRA_AXML_ERR_BOUNDS;
    } else {
        /* Patch total size in root RES_XML_TYPE chunk header */
        kira_axml_wr_u32(out.data + 4, (uint32_t)out.len);
        *out_len = out.len;
        if (!out_buf || out_cap < out.len) {
            rc = KIRA_AXML_ERR_BUF_TOO_SMALL;
        } else {
            memcpy(out_buf, out.data, out.len);
            rc = KIRA_AXML_OK;
        }
    }

    free(str_data.data);
    free(out.data);
    return rc;
}

/* -------------------------------------------------------------------------
 * Utility helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_axml_has_permission
 *   requires:   none (returns false if manifest == NULL or permission == NULL).
 *   ensures:    returns true iff permission matches an entry in manifest->permissions.
 *   terminates: bounded by KIRA_AXML_MAX_PERMISSIONS.
 *   effects:    none (pure).
 */
bool kira_axml_has_permission(const kira_axml_manifest_t *manifest,
                              const char *permission) {
    if (!manifest || !permission) {
        return false;
    }
    uint32_t n = manifest->permission_count;
    if (n > KIRA_AXML_MAX_PERMISSIONS) {
        n = KIRA_AXML_MAX_PERMISSIONS;
    }
    for (uint32_t i = 0U; i < n; ++i) {
        if (strcmp(manifest->permissions[i], permission) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_axml_strerror
 *   requires:   none.
 *   ensures:    returns static NUL-terminated diagnostic string for any err code.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_axml_strerror(int err) {
    switch (err) {
        case KIRA_AXML_OK:                  return "OK";
        case KIRA_AXML_ERR_ARGS:            return "Invalid arguments";
        case KIRA_AXML_ERR_TRUNCATED:       return "Truncated AXML chunk";
        case KIRA_AXML_ERR_MAGIC:           return "Invalid RES_XML_TYPE container header";
        case KIRA_AXML_ERR_FORMAT:          return "Malformed AXML chunk structure";
        case KIRA_AXML_ERR_BOUNDS:          return "AXML offset or length out of bounds";
        case KIRA_AXML_ERR_NO_STRING_POOL:  return "Missing RES_STRING_POOL_TYPE chunk";
        case KIRA_AXML_ERR_NO_MANIFEST:     return "Missing <manifest> element";
        case KIRA_AXML_ERR_NOMEM:           return "Out of memory";
        case KIRA_AXML_ERR_BUF_TOO_SMALL:   return "Output buffer too small";
        default:                            return "Unknown AXML error";
    }
}
