#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_dyld4_fixups.h"

#include <string.h>

/*
 * Contract: kira_dyld4_fixups_module
 *   requires:   non-NULL chained-fixups payload and bounded segment table.
 *   ensures:    validates LC_DYLD_CHAINED_FIXUPS pointer chains and page_starts
 *               offsets without out-of-bounds reads, cycles, or integer wraps.
 *   terminates: bounded by page_count and chain length.
 *   effects:    writes caller-owned fixup targets, reports, and HugePage arenas.
 */

/*
 * Kira-Dyld4Fixups Implementation
 * Pure ISO C11, 0 B static .bss, zero libm, 2 MiB MADV_HUGEPAGE arena support.
 */
_Static_assert(KIRA_DYLD4_PAGE_WINDOW_SIZE * sizeof(uint16_t) < 65536U,
               "page_starts_win stack buffer >= 64 KiB");
_Static_assert(KIRA_DYLD4_MAX_TRIE_DEPTH * sizeof(uint32_t) < 65536U,
               "visited_path stack buffer >= 64 KiB");
_Static_assert(KIRA_DYLD4_MAX_PATH < 65536U, "KIRA_DYLD4_MAX_PATH >= 64 KiB");
_Static_assert(KIRA_DYLD4_MAX_EXPORT_NAME < 65536U, "KIRA_DYLD4_MAX_EXPORT_NAME >= 64 KiB");

/*
 * Contract: kira_dyld4_read_u16_le
 *   requires:   p != NULL and points to >= 2 readable bytes.
 *   ensures:    returns little-endian uint16_t decoded from p[0..1].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint16_t kira_dyld4_read_u16_le(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

/*
 * Contract: kira_dyld4_read_u32_le
 *   requires:   p != NULL and points to >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t decoded from p[0..3].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t kira_dyld4_read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: kira_dyld4_read_u64_le
 *   requires:   p != NULL and points to >= 8 readable bytes.
 *   ensures:    returns little-endian uint64_t decoded from p[0..7].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t kira_dyld4_read_u64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/*
 * Contract: kira_dyld4_write_u16_le
 *   requires:   p != NULL and points to >= 2 writable bytes.
 *   ensures:    stores v in little-endian order into p[0..1].
 *   terminates: O(1)
 *   effects:    writes 2 bytes at p.
 */
static void kira_dyld4_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: kira_dyld4_write_u32_le
 *   requires:   p != NULL and points to >= 4 writable bytes.
 *   ensures:    stores v in little-endian order into p[0..3].
 *   terminates: O(1)
 *   effects:    writes 4 bytes at p.
 */
static void kira_dyld4_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: kira_dyld4_write_u64_le
 *   requires:   p != NULL and points to >= 8 writable bytes.
 *   ensures:    stores v in little-endian order into p[0..7].
 *   terminates: O(1)
 *   effects:    writes 8 bytes at p.
 */
static void kira_dyld4_write_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFULL);
    p[1] = (uint8_t)((v >> 8) & 0xFFULL);
    p[2] = (uint8_t)((v >> 16) & 0xFFULL);
    p[3] = (uint8_t)((v >> 24) & 0xFFULL);
    p[4] = (uint8_t)((v >> 32) & 0xFFULL);
    p[5] = (uint8_t)((v >> 40) & 0xFFULL);
    p[6] = (uint8_t)((v >> 48) & 0xFFULL);
    p[7] = (uint8_t)((v >> 56) & 0xFFULL);
}

/*
 * Contract: kira_dyld4_bounded_strlen
 *   requires:   s != NULL and readable up to max_len or NUL terminator.
 *   ensures:    returns min(strlen(s), max_len).
 *   terminates: O(max_len)
 *   effects:    none (pure)
 */
static size_t kira_dyld4_bounded_strlen(const char *s, size_t max_len) {
    size_t i = 0U;
    while (i < max_len && s[i] != '\0') {
        i++;
    }
    return i;
}

/*
 * Contract: kira_dyld4_mem_contains
 *   requires:   haystack[0..hay_len) and needle[0..needle_len) are readable when > 0.
 *   ensures:    returns true iff needle_len > 0 and needle appears in haystack.
 *   terminates: O(hay_len * needle_len)
 *   effects:    none (pure)
 */
static bool kira_dyld4_mem_contains(const char *haystack, size_t hay_len,
                                    const char *needle, size_t needle_len) {
    size_t i;
    if (needle_len == 0U || needle_len > hay_len) {
        return false;
    }
    for (i = 0U; i <= hay_len - needle_len; i++) {
        if (haystack[i] == needle[0] &&
            memcmp(haystack + i, needle, needle_len) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_dyld4_path_has_dotdot
 *   requires:   path[0..len) is readable.
 *   ensures:    returns true iff any slash-delimited segment equals "..".
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool kira_dyld4_path_has_dotdot(const char *path, size_t len) {
    size_t i = 0U;
    while (i < len) {
        size_t start = i;
        while (i < len && path[i] != '/') {
            i++;
        }
        size_t seg_len = i - start;
        if (seg_len == 2U && path[start] == '.' && path[start + 1U] == '.') {
            return true;
        }
        if (i < len && path[i] == '/') {
            i++;
        }
    }
    return false;
}

/*
 * Contract: kira_dyld4_has_bundle_anchor
 *   requires:   root[0..len) is readable.
 *   ensures:    returns true iff root contains a ".app" or ".ipa" bundle component.
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool kira_dyld4_has_bundle_anchor(const char *root, size_t len) {
    size_t i;
    if (len < 4U) {
        return false;
    }
    for (i = 1U; i + 4U <= len; i++) {
        if (root[i] == '.' && root[i - 1U] != '/' &&
            ((root[i + 1U] == 'a' && root[i + 2U] == 'p' && root[i + 3U] == 'p') ||
             (root[i + 1U] == 'i' && root[i + 2U] == 'p' && root[i + 3U] == 'a'))) {
            size_t after = i + 4U;
            if (after == len || root[after] == '/') {
                return true;
            }
        }
    }
    return false;
}

/*
 * Contract: kira_dyld4_is_valid_ptr_format
 *   requires:   none
 *   ensures:    returns true iff fmt is a supported dyld4 chained pointer format.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool kira_dyld4_is_valid_ptr_format(uint16_t fmt) {
    return fmt == (uint16_t)KIRA_DYLD4_PTR_ARM64E ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_64 ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_64_OFFSET ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24;
}

/*
 * Contract: kira_dyld4_is_safe_path_chars
 *   requires:   s[0..len) is readable.
 *   ensures:    returns true iff s contains no control chars, DEL, '\\', or "..".
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool kira_dyld4_is_safe_path_chars(const char *s, size_t len) {
    size_t i;
    for (i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return false;
        }
    }
    return !kira_dyld4_path_has_dotdot(s, len);
}

/*
 * Contract: kira_dyld4_rotl64
 *   requires:   0 < b < 64.
 *   ensures:    returns x rotated left by b bits.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t kira_dyld4_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64U - b));
}

#define KIRA_DYLD4_SIPROUND(v0, v1, v2, v3) \
    do {                                    \
        (v0) += (v1);                       \
        (v1) = kira_dyld4_rotl64((v1), 13U); \
        (v1) ^= (v0);                       \
        (v0) = kira_dyld4_rotl64((v0), 32U); \
        (v2) += (v3);                       \
        (v3) = kira_dyld4_rotl64((v3), 16U); \
        (v3) ^= (v2);                       \
        (v0) += (v3);                       \
        (v3) = kira_dyld4_rotl64((v3), 21U); \
        (v3) ^= (v0);                       \
        (v2) += (v1);                       \
        (v1) = kira_dyld4_rotl64((v1), 17U); \
        (v1) ^= (v2);                       \
        (v2) = kira_dyld4_rotl64((v2), 32U); \
    } while (0)

/*
 * Contract: kira_dyld4_siphash24_128
 *   requires:   key != NULL (16B), out_lo != NULL, out_hi != NULL,
 *               and data != NULL when len > 0.
 *   ensures:    computes 128-bit SipHash-2-4 tag into *out_lo and *out_hi.
 *   terminates: O(len)
 *   effects:    writes *out_lo and *out_hi.
 */
static void kira_dyld4_siphash24_128(const uint8_t key[16],
                                     const uint8_t *data, size_t len,
                                     uint64_t *out_lo, uint64_t *out_hi) {
    uint64_t k0 = kira_dyld4_read_u64_le(key + 0U);
    uint64_t k1 = kira_dyld4_read_u64_le(key + 8U);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    size_t full_blocks = len / 8U;
    size_t rem = len & 7U;
    size_t i;
    uint64_t b = ((uint64_t)len & 0xFFULL) << 56;
    const uint8_t *tail = data + full_blocks * 8U;

    /* SipHash-2-4-128 initialization tweak */
    v1 ^= 0xeeULL;

    for (i = 0U; i < full_blocks; i++) {
        uint64_t m = kira_dyld4_read_u64_le(data + i * 8U);
        v3 ^= m;
        KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
        KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
    }

    switch (rem) {
    case 7:
        b |= ((uint64_t)tail[6]) << 48; /* fallthrough */
    case 6:
        b |= ((uint64_t)tail[5]) << 40; /* fallthrough */
    case 5:
        b |= ((uint64_t)tail[4]) << 32; /* fallthrough */
    case 4:
        b |= ((uint64_t)tail[3]) << 24; /* fallthrough */
    case 3:
        b |= ((uint64_t)tail[2]) << 16; /* fallthrough */
    case 2:
        b |= ((uint64_t)tail[1]) << 8;  /* fallthrough */
    case 1:
        b |= ((uint64_t)tail[0]);
        break;
    default:
        break;
    }

    v3 ^= b;
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xeeULL;
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    *out_lo = v0 ^ v1 ^ v2 ^ v3;

    v1 ^= 0xddULL;
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    KIRA_DYLD4_SIPROUND(v0, v1, v2, v3);
    *out_hi = v0 ^ v1 ^ v2 ^ v3;
}

/*
 * Contract: kira_dyld4_compute_prebuilt_mac
 *   requires:   loader != NULL, out_lo != NULL, out_hi != NULL.
 *   ensures:    computes 128-bit SipHash-2-4 MAC over prebuilt loader fields.
 *   terminates: O(KIRA_DYLD4_MAX_PREBUILT_DEPS)
 *   effects:    writes *out_lo and *out_hi.
 */
static void kira_dyld4_compute_prebuilt_mac(const kira_dyld4_prebuilt_loader_t *loader,
                                            uint64_t *out_lo, uint64_t *out_hi) {
    uint8_t msg[4U + 16U + 16U + 4U + 4U + KIRA_DYLD4_MAX_PREBUILT_DEPS * 4U + 4U + 4U + 1U];
    size_t pos = 0U;
    uint32_t i;

    kira_dyld4_write_u32_le(msg + pos, loader->version);
    pos += 4U;
    memcpy(msg + pos, loader->image_uuid, 16U);
    pos += 16U;
    memcpy(msg + pos, loader->cache_uuid, 16U);
    pos += 16U;
    kira_dyld4_write_u32_le(msg + pos, loader->trust_domain_id);
    pos += 4U;
    kira_dyld4_write_u32_le(msg + pos, loader->dep_count);
    pos += 4U;
    for (i = 0U; i < KIRA_DYLD4_MAX_PREBUILT_DEPS; i++) {
        uint32_t dep = (i < loader->dep_count) ? loader->dep_cache_indices[i] : 0U;
        kira_dyld4_write_u32_le(msg + pos, dep);
        pos += 4U;
    }
    kira_dyld4_write_u32_le(msg + pos, loader->fixups_applied);
    pos += 4U;
    kira_dyld4_write_u32_le(msg + pos, loader->auth_slots_verified);
    pos += 4U;
    msg[pos++] = loader->ro_const_sealed ? 1U : 0U;

    kira_dyld4_siphash24_128(loader->boot_nonce, msg, pos, out_lo, out_hi);
}

/*
 * Contract: kira_dyld4_import_entry_size
 *   requires:   none
 *   ensures:    returns 4, 8, or 16 for valid formats, or 0 otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
size_t kira_dyld4_import_entry_size(uint32_t imports_format) {
    switch (imports_format) {
    case KIRA_DYLD4_CHAINED_IMPORT:
        return 4U;
    case KIRA_DYLD4_CHAINED_IMPORT_ADDEND:
        return 8U;
    case KIRA_DYLD4_CHAINED_IMPORT_ADDEND64:
        return 16U;
    default:
        return 0U;
    }
}

/*
 * Contract: kira_dyld4_parse_fixups_header
 *   requires:   out_hdr != NULL, buf != NULL when len > 0.
 *   ensures:    on KIRA_DYLD4_OK, *out_hdr has validated offsets with no overlap
 *               or integer overflow; on error, *out_hdr is zeroed.
 *   terminates: O(1)
 *   effects:    writes *out_hdr.
 */
int kira_dyld4_parse_fixups_header(const uint8_t *buf, size_t len,
                                   kira_dyld4_fixups_hdr_t *out_hdr) {
    kira_dyld4_fixups_hdr_t hdr;
    size_t entry_size;
    uint64_t imports_bytes;

    if (out_hdr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_hdr, 0, sizeof(*out_hdr));

    if (buf == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (len < KIRA_DYLD4_FIXUPS_HDR_SIZE) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }

    hdr.fixups_version = kira_dyld4_read_u32_le(buf + 0U);
    hdr.starts_offset  = kira_dyld4_read_u32_le(buf + 4U);
    hdr.imports_offset = kira_dyld4_read_u32_le(buf + 8U);
    hdr.symbols_offset = kira_dyld4_read_u32_le(buf + 12U);
    hdr.imports_count  = kira_dyld4_read_u32_le(buf + 16U);
    hdr.imports_format = kira_dyld4_read_u32_le(buf + 20U);
    hdr.symbols_format = kira_dyld4_read_u32_le(buf + 24U);

    if (hdr.fixups_version != KIRA_DYLD4_FIXUPS_VERSION_0) {
        return KIRA_DYLD4_ERR_VERSION;
    }

    entry_size = kira_dyld4_import_entry_size(hdr.imports_format);
    if (entry_size == 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }

    if (hdr.symbols_format != KIRA_DYLD4_SYMBOLS_UNCOMPRESSED) {
        return KIRA_DYLD4_ERR_FORMAT;
    }

    if (hdr.imports_count > KIRA_DYLD4_MAX_IMPORTS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    /* starts_offset must lie after header and leave room for seg_count (uint32_t) */
    if (hdr.starts_offset < KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        hdr.starts_offset > len ||
        (len - (size_t)hdr.starts_offset) < 4U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    /* imports_offset must lie after header and fit imports_count * entry_size */
    if (hdr.imports_offset < KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        hdr.imports_offset > len) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    imports_bytes = (uint64_t)hdr.imports_count * (uint64_t)entry_size;
    if (imports_bytes > (uint64_t)(len - (size_t)hdr.imports_offset)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    /* symbols_offset must lie within [header, len] and not overlap imports table */
    if (hdr.symbols_offset < KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        hdr.symbols_offset > len) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    if (hdr.imports_count > 0U &&
        hdr.imports_offset <= hdr.symbols_offset &&
        imports_bytes > (uint64_t)(hdr.symbols_offset - hdr.imports_offset)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    /* Reject overlap between starts header (4B seg_count) and imports/symbols */
    if (hdr.imports_count > 0U) {
        uint64_t starts_end = (uint64_t)hdr.starts_offset + 4ULL;
        uint64_t imports_end = (uint64_t)hdr.imports_offset + imports_bytes;
        if ((uint64_t)hdr.starts_offset < imports_end &&
            (uint64_t)hdr.imports_offset < starts_end) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
    }
    if ((uint64_t)hdr.symbols_offset >= (uint64_t)hdr.starts_offset &&
        (uint64_t)hdr.symbols_offset < (uint64_t)hdr.starts_offset + 4ULL) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    *out_hdr = hdr;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_decode_ptr64
 *   requires:   out_ptr != NULL.
 *   ensures:    on KIRA_DYLD4_OK, *out_ptr contains decoded fields, reserved bits == 0,
 *               ordinal < max_imports (when is_bind && max_imports > 0), and
 *               next_offset > cur_offset with >= 8B remaining in region_size when has_next.
 *   terminates: O(1)
 *   effects:    writes *out_ptr.
 */
int kira_dyld4_decode_ptr64(uint64_t raw_ptr,
                            kira_dyld4_ptr_format_t fmt,
                            size_t cur_offset,
                            size_t region_size,
                            uint32_t max_imports,
                            kira_dyld4_decoded_ptr_t *out_ptr) {
    kira_dyld4_decoded_ptr_t dec;
    size_t stride;
    size_t next_delta_bytes;

    if (out_ptr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_ptr, 0, sizeof(*out_ptr));
    memset(&dec, 0, sizeof(dec));

    if (cur_offset > region_size || (region_size - cur_offset) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    if (fmt == KIRA_DYLD4_PTR_64 || fmt == KIRA_DYLD4_PTR_64_OFFSET) {
        stride = 4U;
        dec.is_bind  = ((raw_ptr >> 63) & 1ULL) != 0ULL;
        dec.is_auth  = false;
        dec.next_raw = (uint32_t)((raw_ptr >> 51) & 0xFFFULL);

        if (dec.is_bind) {
            uint32_t reserved = (uint32_t)((raw_ptr >> 32) & 0x7FFFFULL);
            if (reserved != 0U) {
                return KIRA_DYLD4_ERR_FORMAT;
            }
            dec.ordinal = (uint32_t)(raw_ptr & 0xFFFFFFULL);
            dec.addend  = (int64_t)((raw_ptr >> 24) & 0xFFULL);
        } else {
            uint32_t reserved = (uint32_t)((raw_ptr >> 44) & 0x7FULL);
            if (reserved != 0U) {
                return KIRA_DYLD4_ERR_FORMAT;
            }
            dec.target = raw_ptr & 0xFFFFFFFFFULL;
            dec.high8  = (uint8_t)((raw_ptr >> 36) & 0xFFULL);
        }
    } else if (fmt == KIRA_DYLD4_PTR_ARM64E ||
               fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND ||
               fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND24) {
        stride = 8U;
        dec.is_auth  = ((raw_ptr >> 63) & 1ULL) != 0ULL;
        dec.is_bind  = ((raw_ptr >> 62) & 1ULL) != 0ULL;
        dec.next_raw = (uint32_t)((raw_ptr >> 51) & 0x7FFULL);

        if (dec.is_bind) {
            if (fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND24) {
                uint32_t reserved = (uint32_t)((raw_ptr >> 24) & 0xFFULL);
                if (reserved != 0U) {
                    return KIRA_DYLD4_ERR_FORMAT;
                }
                dec.ordinal = (uint32_t)(raw_ptr & 0xFFFFFFULL);
            } else {
                uint32_t zero_bits = (uint32_t)((raw_ptr >> 16) & 0xFFFFULL);
                if (zero_bits != 0U) {
                    return KIRA_DYLD4_ERR_FORMAT;
                }
                dec.ordinal = (uint32_t)(raw_ptr & 0xFFFFULL);
            }
            if (dec.is_auth) {
                dec.diversity = (uint16_t)((raw_ptr >> 32) & 0xFFFFULL);
                dec.addr_div  = ((raw_ptr >> 48) & 1ULL) != 0ULL;
                dec.key       = (uint8_t)((raw_ptr >> 49) & 0x3ULL);
                dec.addend    = 0;
            } else {
                uint32_t raw_addend = (uint32_t)((raw_ptr >> 32) & 0x7FFFFULL);
                if ((raw_addend & 0x40000U) != 0U) {
                    dec.addend = -((int64_t)((~raw_addend + 1U) & 0x7FFFFU));
                } else {
                    dec.addend = (int64_t)raw_addend;
                }
            }
        } else {
            if (dec.is_auth) {
                dec.target    = raw_ptr & 0xFFFFFFFFULL;
                dec.diversity = (uint16_t)((raw_ptr >> 32) & 0xFFFFULL);
                dec.addr_div  = ((raw_ptr >> 48) & 1ULL) != 0ULL;
                dec.key       = (uint8_t)((raw_ptr >> 49) & 0x3ULL);
            } else {
                dec.target = raw_ptr & 0x7FFFFFFFFFFULL;
                dec.high8  = (uint8_t)((raw_ptr >> 43) & 0xFFULL);
            }
        }
    } else {
        return KIRA_DYLD4_ERR_FORMAT;
    }

    if (dec.is_bind && max_imports > 0U && dec.ordinal >= max_imports) {
        return KIRA_DYLD4_ERR_ORDINAL;
    }

    /* Strict 4-byte minimum alignment, overflow & forward next-delta bounds check prevent overlap, OOB & infinite chains */
    if ((cur_offset % 4U) != 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (dec.next_raw != 0U) {
        if ((size_t)dec.next_raw > SIZE_MAX / stride) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        next_delta_bytes = (size_t)dec.next_raw * stride;
        if (next_delta_bytes < 8U || (next_delta_bytes % stride) != 0U ||
            next_delta_bytes > (region_size - cur_offset) ||
            (region_size - (cur_offset + next_delta_bytes)) < 8U) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        dec.has_next    = true;
        dec.next_offset = cur_offset + next_delta_bytes;
    } else {
        dec.has_next    = false;
        dec.next_offset = 0U;
    }

    *out_ptr = dec;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_validate_pac_diversity
 *   requires:   dec != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff dec is authenticated, key <= 3 is permitted
 *               by allowed_keys_mask, and diversity/addr_div constraints hold.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_dyld4_validate_pac_diversity(const kira_dyld4_decoded_ptr_t *dec,
                                      uint8_t allowed_keys_mask,
                                      bool require_addr_div,
                                      bool reject_zero_diversity) {
    uint8_t key_bit;

    if (dec == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!dec->is_auth || dec->key > 3U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    key_bit = (uint8_t)(1U << dec->key);
    if ((allowed_keys_mask & key_bit) == 0U) {
        return KIRA_DYLD4_ERR_PAC_DIVERSITY;
    }
    if (require_addr_div && !dec->addr_div) {
        return KIRA_DYLD4_ERR_PAC_DIVERSITY;
    }
    if (reject_zero_diversity && !dec->addr_div && dec->diversity == 0U) {
        return KIRA_DYLD4_ERR_PAC_DIVERSITY;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_validate_chain
 *   requires:   region != NULL, region[0..region_size) is readable.
 *   ensures:    returns KIRA_DYLD4_OK iff chain starting at start_offset terminates
 *               within limit steps with strictly increasing offsets and valid nodes.
 *   terminates: bounded by min(max_steps, KIRA_DYLD4_MAX_CHAIN_STEPS)
 *   effects:    writes *out_count when non-NULL.
 */
int kira_dyld4_validate_chain(const uint8_t *region,
                              size_t region_size,
                              size_t start_offset,
                              kira_dyld4_ptr_format_t fmt,
                              uint32_t max_imports,
                              uint32_t max_steps,
                              uint32_t *out_count) {
    size_t cur = start_offset;
    uint32_t steps = 0U;
    uint32_t limit = (max_steps == 0U || max_steps > KIRA_DYLD4_MAX_CHAIN_STEPS)
                         ? KIRA_DYLD4_MAX_CHAIN_STEPS
                         : max_steps;

    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (region == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (start_offset > region_size || (region_size - start_offset) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    while (steps < limit) {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t raw = kira_dyld4_read_u64_le(region + cur);
        int rc = kira_dyld4_decode_ptr64(raw, fmt, cur, region_size,
                                         max_imports, &dec);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        steps++;
        if (!dec.has_next) {
            if (out_count != NULL) {
                *out_count = steps;
            }
            return KIRA_DYLD4_OK;
        }
        if (dec.next_offset <= cur) {
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        cur = dec.next_offset;
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

/*
 * Contract: kira_dyld4_parse_starts_in_image
 *   requires:   fixups_buf != NULL, hdr != NULL, out_seg_count != NULL.
 *   ensures:    validates seg_count <= KIRA_DYLD4_MAX_SEGMENTS and all non-zero
 *               seg_info_offset entries lie strictly after the offset table.
 *   terminates: O(seg_count)
 *   effects:    writes *out_seg_count.
 */
int kira_dyld4_parse_starts_in_image(const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     uint32_t *out_seg_count) {
    uint32_t seg_count;
    uint64_t table_end;
    uint32_t i;

    if (out_seg_count != NULL) {
        *out_seg_count = 0U;
    }
    if (fixups_buf == NULL || hdr == NULL || out_seg_count == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (hdr->starts_offset < KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        hdr->starts_offset > fixups_len ||
        (fixups_len - (size_t)hdr->starts_offset) < 4U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    seg_count = kira_dyld4_read_u32_le(fixups_buf + hdr->starts_offset);
    if (seg_count > KIRA_DYLD4_MAX_SEGMENTS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    table_end = (uint64_t)hdr->starts_offset + 4ULL + (uint64_t)seg_count * 4ULL;
    if (table_end > (uint64_t)fixups_len) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    for (i = 0U; i < seg_count; i++) {
        uint32_t seg_off = kira_dyld4_read_u32_le(
            fixups_buf + (size_t)hdr->starts_offset + 4U + (size_t)i * 4U);
        if (seg_off != 0U) {
            if ((uint64_t)seg_off < 4ULL + (uint64_t)seg_count * 4ULL ||
                (uint64_t)hdr->starts_offset + (uint64_t)seg_off > (uint64_t)fixups_len) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }
        }
    }

    *out_seg_count = seg_count;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_parse_starts_in_segment_checked
 *   requires:   fixups_buf != NULL, hdr != NULL, out_seg != NULL.
 *   ensures:    on KIRA_DYLD4_OK, *out_seg is zeroed (when seg_off == 0) or holds
 *               validated page_size, pointer_format, non-wrapping segment_offset,
 *               and page_starts bounds.
 *   terminates: O(1)
 *   effects:    writes *out_seg.
 */
static int kira_dyld4_parse_starts_in_segment_checked(const uint8_t *fixups_buf,
                                                      size_t fixups_len,
                                                      const kira_dyld4_fixups_hdr_t *hdr,
                                                      uint32_t seg_count,
                                                      uint32_t seg_index,
                                                      kira_dyld4_seg_starts_t *out_seg) {
    uint32_t seg_off_rel;
    size_t seg_abs;
    kira_dyld4_seg_starts_t seg;
    uint64_t min_size;

    if (out_seg == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_seg, 0, sizeof(*out_seg));

    if (seg_index >= seg_count) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    seg_off_rel = kira_dyld4_read_u32_le(
        fixups_buf + (size_t)hdr->starts_offset + 4U + (size_t)seg_index * 4U);
    if (seg_off_rel == 0U) {
        return KIRA_DYLD4_OK;
    }

    if ((size_t)hdr->starts_offset > fixups_len ||
        (size_t)seg_off_rel > (fixups_len - (size_t)hdr->starts_offset)) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }
    seg_abs = (size_t)hdr->starts_offset + (size_t)seg_off_rel;
    if ((fixups_len - seg_abs) < 22U) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }

    seg.size               = kira_dyld4_read_u32_le(fixups_buf + seg_abs + 0U);
    seg.page_size          = kira_dyld4_read_u16_le(fixups_buf + seg_abs + 4U);
    seg.pointer_format     = kira_dyld4_read_u16_le(fixups_buf + seg_abs + 6U);
    seg.segment_offset     = kira_dyld4_read_u64_le(fixups_buf + seg_abs + 8U);
    seg.max_valid_pointer  = kira_dyld4_read_u32_le(fixups_buf + seg_abs + 16U);
    seg.page_count         = kira_dyld4_read_u16_le(fixups_buf + seg_abs + 20U);
    seg.page_starts_offset = seg_abs + 22U;

    if (!kira_dyld4_is_valid_ptr_format(seg.pointer_format)) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (seg.page_size < 16U || (seg.page_size & (seg.page_size - 1U)) != 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if ((uint64_t)seg.page_count * (uint64_t)seg.page_size >
        UINT64_MAX - seg.segment_offset) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    min_size = 22ULL + (uint64_t)seg.page_count * 2ULL;
    if ((uint64_t)seg.size < min_size ||
        (uint64_t)seg.size > (uint64_t)(fixups_len - seg_abs)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    *out_seg = seg;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_parse_starts_in_segment
 *   requires:   fixups_buf != NULL, hdr != NULL, out_seg != NULL.
 *   ensures:    on KIRA_DYLD4_OK, *out_seg is zeroed (when seg_off == 0) or holds
 *               validated page_size, pointer_format, non-wrapping segment_offset,
 *               and page_starts bounds.
 *   terminates: O(seg_count)
 *   effects:    writes *out_seg.
 */
int kira_dyld4_parse_starts_in_segment(const uint8_t *fixups_buf, size_t fixups_len,
                                       const kira_dyld4_fixups_hdr_t *hdr,
                                       uint32_t seg_index,
                                       kira_dyld4_seg_starts_t *out_seg) {
    uint32_t seg_count = 0U;
    int rc;

    if (out_seg == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_seg, 0, sizeof(*out_seg));

    rc = kira_dyld4_parse_starts_in_image(fixups_buf, fixups_len, hdr, &seg_count);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    return kira_dyld4_parse_starts_in_segment_checked(
        fixups_buf, fixups_len, hdr, seg_count, seg_index, out_seg);
}

/*
 * Contract: kira_dyld4_read_import
 *   requires:   fixups_buf != NULL, hdr != NULL, out_imp != NULL,
 *               out_name_sz > 0 when out_name != NULL.
 *   ensures:    decodes import entry `ordinal` and copies NUL-terminated symbol name.
 *   terminates: O(sym_len) bounded by fixups_len
 *   effects:    writes *out_imp and out_name[0..sym_len].
 */
int kira_dyld4_read_import(const uint8_t *fixups_buf, size_t fixups_len,
                           const kira_dyld4_fixups_hdr_t *hdr,
                           uint32_t ordinal,
                           kira_dyld4_import_t *out_imp,
                           char *out_name, size_t out_name_sz) {
    kira_dyld4_import_t imp;
    size_t entry_sz;
    uint64_t entry_off;
    uint64_t sym_abs;
    size_t avail;
    const uint8_t *sym_ptr;
    const void *nul;
    size_t sym_len;

    if (out_imp == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_imp, 0, sizeof(*out_imp));
    memset(&imp, 0, sizeof(imp));

    if (out_name != NULL) {
        if (out_name_sz == 0U) {
            return KIRA_DYLD4_ERR_ARG;
        }
        out_name[0] = '\0';
    }
    if (fixups_buf == NULL || hdr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (ordinal >= hdr->imports_count) {
        return KIRA_DYLD4_ERR_ORDINAL;
    }

    entry_sz = kira_dyld4_import_entry_size(hdr->imports_format);
    if (entry_sz == 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (hdr->imports_offset > fixups_len || hdr->symbols_offset > fixups_len) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    if ((uint64_t)ordinal > ((uint64_t)fixups_len - (uint64_t)hdr->imports_offset) / (uint64_t)entry_sz) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    entry_off = (uint64_t)hdr->imports_offset + (uint64_t)ordinal * (uint64_t)entry_sz;
    if ((uint64_t)entry_sz > (uint64_t)fixups_len - entry_off) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    if (hdr->imports_format == KIRA_DYLD4_CHAINED_IMPORT) {
        uint32_t w = kira_dyld4_read_u32_le(fixups_buf + (size_t)entry_off);
        imp.lib_ordinal = (int32_t)(int8_t)(w & 0xFFU);
        imp.weak_import = ((w >> 8) & 1U) != 0U;
        imp.name_offset = (w >> 9) & 0x7FFFFFU;
        imp.addend      = 0;
    } else if (hdr->imports_format == KIRA_DYLD4_CHAINED_IMPORT_ADDEND) {
        uint32_t w0 = kira_dyld4_read_u32_le(fixups_buf + (size_t)entry_off);
        uint32_t w1 = kira_dyld4_read_u32_le(fixups_buf + (size_t)entry_off + 4U);
        imp.lib_ordinal = (int32_t)(int8_t)(w0 & 0xFFU);
        imp.weak_import = ((w0 >> 8) & 1U) != 0U;
        imp.name_offset = (w0 >> 9) & 0x7FFFFFU;
        imp.addend      = (int64_t)(int32_t)w1;
    } else {
        uint64_t q0 = kira_dyld4_read_u64_le(fixups_buf + (size_t)entry_off);
        uint64_t q1 = kira_dyld4_read_u64_le(fixups_buf + (size_t)entry_off + 8U);
        imp.lib_ordinal = (int32_t)(int16_t)(q0 & 0xFFFFULL);
        imp.weak_import = ((q0 >> 16) & 1ULL) != 0ULL;
        imp.name_offset = (uint32_t)((q0 >> 32) & 0xFFFFFFFFULL);
        imp.addend      = (int64_t)q1;
    }

    sym_abs = (uint64_t)hdr->symbols_offset + (uint64_t)imp.name_offset;
    if (sym_abs >= (uint64_t)fixups_len) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    avail = fixups_len - (size_t)sym_abs;
    sym_ptr = fixups_buf + (size_t)sym_abs;
    nul = memchr(sym_ptr, '\0', avail);
    if (nul == NULL) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }

    sym_len = (size_t)((const uint8_t *)nul - sym_ptr);
    if (out_name != NULL) {
        if (sym_len >= out_name_sz) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        memcpy(out_name, sym_ptr, sym_len + 1U);
    }

    *out_imp = imp;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_arena_alloc_fixups
 *   requires:   byte_len > 0, out_arena != NULL.
 *   ensures:    allocates zeroed arena using 2 MiB MADV_HUGEPAGE when
 *               byte_len >= KIRA_HUGEPAGE_SIZE (no 4 MiB cap).
 *   terminates: O(1)
 *   effects:    allocates memory/mmap into *out_arena.
 */
int kira_dyld4_arena_alloc_fixups(size_t byte_len, kira_huge_buf_t *out_arena) {
    if (out_arena == NULL || byte_len == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_huge_alloc(byte_len, true, out_arena) ||
        !kira_huge_truss_buf_valid(out_arena, byte_len)) {
        kira_huge_free(out_arena);
        return KIRA_DYLD4_ERR_NOMEM;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_arena_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases arena mapping/heap memory and zeroes *arena.
 *   terminates: O(1)
 *   effects:    unmaps or frees *arena.
 */
void kira_dyld4_arena_free(kira_huge_buf_t *arena) {
    kira_huge_free(arena);
}

/*
 * Contract: kira_dyld4_stage_alloc_2m
 *   requires:   min_bytes > 0, out_stage != NULL.
 *   ensures:    on KIRA_DYLD4_OK, *out_stage holds a zeroed buffer allocated
 *               via kira_huge_alloc_tier_policy(KIRA_HUGE_TIER_2M, KIRA_HUGE_FORK_STRICT)
 *               sized to at least max(min_bytes, KIRA_HUGEPAGE_SIZE) rounded up to
 *               2 MiB with no 4 MiB cap; mapped buffers verify dontfork_ok and
 *               trim_verified; caller releases via kira_huge_free(out_stage).
 *   terminates: O(1)
 *   effects:    allocates memory/mmap into *out_stage.
 */
static int kira_dyld4_stage_alloc_2m(size_t min_bytes, kira_huge_buf_t *out_stage) {
    size_t alloc_bytes;
    kira_huge_alloc_meta_t meta;

    if (out_stage == NULL || min_bytes == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    alloc_bytes = kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (alloc_bytes == 0U) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc_tier_policy(alloc_bytes, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_STRICT, out_stage, &meta) ||
        !kira_huge_truss_buf_valid(out_stage, alloc_bytes) ||
        (out_stage->mapped_len > 0U && (!meta.dontfork_ok || !meta.trim_verified))) {
        kira_huge_free(out_stage);
        return KIRA_DYLD4_ERR_NOMEM;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_import_table_build
 *   requires:   fixups_buf != NULL, hdr != NULL, out_table != NULL.
 *   ensures:    materializes all hdr->imports_count entries into a 2 MiB
 *               MADV_HUGEPAGE-capable arena and validates symbol NUL termination.
 *   terminates: O(hdr->imports_count)
 *   effects:    allocates out_table->arena and writes *out_table.
 */
int kira_dyld4_import_table_build(const uint8_t *fixups_buf, size_t fixups_len,
                                  const kira_dyld4_fixups_hdr_t *hdr,
                                  kira_dyld4_import_table_t *out_table) {
    uint32_t i;
    size_t alloc_bytes;

    if (out_table == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_table, 0, sizeof(*out_table));

    if (fixups_buf == NULL || hdr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (hdr->imports_count > KIRA_DYLD4_MAX_IMPORTS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if (hdr->imports_count == 0U) {
        return KIRA_DYLD4_OK;
    }

    _Static_assert((uint64_t)KIRA_DYLD4_MAX_IMPORTS <= (uint64_t)(SIZE_MAX / sizeof(kira_dyld4_import_t)),
                   "KIRA_DYLD4_MAX_IMPORTS * sizeof(kira_dyld4_import_t) overflows size_t");
    alloc_bytes = (size_t)hdr->imports_count * sizeof(kira_dyld4_import_t);
    if (!kira_huge_alloc(alloc_bytes, true, &out_table->arena) ||
        !kira_huge_truss_buf_valid(&out_table->arena, alloc_bytes)) {
        kira_huge_free(&out_table->arena);
        return KIRA_DYLD4_ERR_NOMEM;
    }

    out_table->entries = (kira_dyld4_import_t *)out_table->arena.ptr;
    out_table->count = hdr->imports_count;
    out_table->uses_hugepage = (out_table->arena.mapped_len >= KIRA_HUGEPAGE_SIZE);

    for (i = 0U; i < hdr->imports_count; i++) {
        int rc = kira_dyld4_read_import(fixups_buf, fixups_len, hdr, i,
                                        &out_table->entries[i], NULL, 0U);
        if (rc != KIRA_DYLD4_OK) {
            kira_dyld4_import_table_free(out_table);
            return rc;
        }
    }

    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_import_table_free
 *   requires:   none (NULL-safe).
 *   ensures:    frees import table arena and zeroes *table.
 *   terminates: O(1)
 *   effects:    releases table->arena.
 */
void kira_dyld4_import_table_free(kira_dyld4_import_table_t *table) {
    if (table == NULL) {
        return;
    }
    kira_huge_free(&table->arena);
    memset(table, 0, sizeof(*table));
}

/*
 * Contract: kira_dyld4_add_signed_offset
 *   requires:   out_val != NULL.
 *   ensures:    computes base + delta without uint64_t overflow or underflow.
 *   terminates: O(1)
 *   effects:    writes *out_val.
 */
static int kira_dyld4_add_signed_offset(uint64_t base, int64_t delta, uint64_t *out_val) {
    if (out_val == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (delta >= 0) {
        uint64_t u = (uint64_t)delta;
        if (u > UINT64_MAX - base) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        *out_val = base + u;
    } else {
        uint64_t abs_d = (uint64_t)(-(delta + 1)) + 1ULL;
        if (abs_d > base) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        *out_val = base - abs_d;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_compute_slot_value
 *   requires:   dec != NULL, hdr != NULL, fixups_buf != NULL, out_val != NULL.
 *   ensures:    resolves bind or rebase target with uint64_t overflow protection
 *               and max_valid_pointer enforcement.
 *   terminates: O(1) + resolver callback
 *   effects:    writes *out_val.
 */
static int kira_dyld4_compute_slot_value(const kira_dyld4_decoded_ptr_t *dec,
                                         uint64_t image_base_vmaddr,
                                         uint64_t slide,
                                         uint32_t max_valid_pointer,
                                         const uint8_t *fixups_buf,
                                         size_t fixups_len,
                                         const kira_dyld4_fixups_hdr_t *hdr,
                                         kira_dyld4_ptr_format_t fmt,
                                         kira_dyld4_resolve_sym_fn resolver,
                                         void *resolver_ctx,
                                         uint64_t *out_val) {
    uint64_t val = 0ULL;

    if (dec->is_bind) {
        kira_dyld4_import_t imp;
        char sym_name[256];
        uint64_t sym_addr = 0ULL;
        int rc;

        rc = kira_dyld4_read_import(fixups_buf, fixups_len, hdr,
                                    dec->ordinal, &imp,
                                    sym_name, sizeof(sym_name));
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        if (resolver == NULL) {
            return KIRA_DYLD4_ERR_UNRESOLVED;
        }
        rc = resolver(resolver_ctx, imp.lib_ordinal, sym_name,
                      imp.weak_import, &sym_addr);
        if (rc != KIRA_DYLD4_OK) {
            if (imp.weak_import) {
                val = 0ULL;
            } else {
                return KIRA_DYLD4_ERR_UNRESOLVED;
            }
        } else {
            rc = kira_dyld4_add_signed_offset(sym_addr, imp.addend, &val);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
            rc = kira_dyld4_add_signed_offset(val, dec->addend, &val);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
        }
    } else {
        if (max_valid_pointer != 0U && dec->target > (uint64_t)max_valid_pointer) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if (fmt == KIRA_DYLD4_PTR_64_OFFSET ||
            fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND ||
            fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND24 ||
            (fmt == KIRA_DYLD4_PTR_ARM64E && dec->is_auth)) {
            if (dec->target > UINT64_MAX - image_base_vmaddr) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            val = image_base_vmaddr + dec->target;
            if (slide > UINT64_MAX - val) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            val += slide;
        } else {
            if (slide > UINT64_MAX - dec->target) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            val = dec->target + slide;
        }
        if (!dec->is_auth) {
            val |= ((uint64_t)dec->high8 << 56);
        }
    }

    *out_val = val;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_apply_real_fixup_slot
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, seg_starts != NULL.
 *   ensures:    decodes slot at slot_offset, validates image bounds and slide
 *               overflow, optionally computes PAC tuple digest, and writes the
 *               relocated 64-bit value into seg_mem + slot_offset.
 *   terminates: O(1) + resolver callback
 *   effects:    updates seg_mem[slot_offset..slot_offset+8) and optional outputs.
 */
int kira_dyld4_apply_real_fixup_slot(uint8_t *seg_mem, size_t seg_len,
                                     size_t slot_offset,
                                     uint64_t image_base_vmaddr,
                                     uint64_t image_size,
                                     uint64_t slide,
                                     const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     const kira_dyld4_seg_starts_t *seg_starts,
                                     kira_dyld4_resolve_sym_fn resolver,
                                     void *resolver_ctx,
                                     const uint8_t *boot_nonce,
                                     kira_dyld4_decoded_ptr_t *out_dec,
                                     uint64_t *out_written_val) {
    kira_dyld4_decoded_ptr_t dec;
    uint64_t raw;
    uint64_t val = 0ULL;
    kira_dyld4_ptr_format_t fmt;
    int rc;

    if (out_dec != NULL) {
        memset(out_dec, 0, sizeof(*out_dec));
    }
    if (out_written_val != NULL) {
        *out_written_val = 0ULL;
    }
    if (seg_mem == NULL || fixups_buf == NULL || hdr == NULL || seg_starts == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (slot_offset > seg_len || (seg_len - slot_offset) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    fmt = (kira_dyld4_ptr_format_t)seg_starts->pointer_format;
    raw = kira_dyld4_read_u64_le(seg_mem + slot_offset);
    rc = kira_dyld4_decode_ptr64(raw, fmt, slot_offset, seg_len,
                                  hdr->imports_count, &dec);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }

    if (image_size > 0ULL && !dec.is_bind) {
        rc = kira_dyld4_validate_fixup_bounds(seg_starts, &dec, fmt,
                                             image_base_vmaddr, image_size,
                                             slide, hdr->imports_count, NULL);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    }

    rc = kira_dyld4_compute_slot_value(&dec, image_base_vmaddr, slide,
                                       seg_starts->max_valid_pointer,
                                       fixups_buf, fixups_len, hdr, fmt,
                                       resolver, resolver_ctx, &val);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }

    if (dec.is_auth && boot_nonce != NULL) {
        kira_dyld4_pac_tuple_t pac;
        uint64_t slot_va = image_base_vmaddr;
        if (slide > UINT64_MAX - slot_va) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        slot_va += slide;
        if (seg_starts->segment_offset > UINT64_MAX - slot_va) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        slot_va += seg_starts->segment_offset;
        if ((uint64_t)slot_offset > UINT64_MAX - slot_va) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        slot_va += (uint64_t)slot_offset;
        rc = kira_dyld4_pac_tuple_digest(boot_nonce, &dec, slot_va, val, &pac);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    }

    kira_dyld4_write_u64_le(seg_mem + slot_offset, val);

    if (out_dec != NULL) {
        *out_dec = dec;
    }
    if (out_written_val != NULL) {
        *out_written_val = val;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_apply_chain_at
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL,
 *               io_applied != NULL, io_auth_slots != NULL.
 *   ensures:    walks and patches a chained fixup list starting at start_off
 *               with strict forward progression and bounded step count.
 *   terminates: bounded by KIRA_DYLD4_MAX_CHAIN_STEPS
 *   effects:    updates seg_mem, *io_applied, *io_auth_slots, and *out_last_off (if non-NULL).
 */
static int kira_dyld4_apply_chain_at(uint8_t *seg_mem, size_t seg_len,
                                     size_t start_off,
                                     uint64_t image_base_vmaddr, uint64_t slide,
                                     uint32_t max_valid_pointer,
                                     const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     kira_dyld4_ptr_format_t fmt,
                                     kira_dyld4_resolve_sym_fn resolver,
                                     void *resolver_ctx,
                                     uint32_t *io_applied,
                                     uint32_t *io_auth_slots,
                                     size_t *out_last_off) {
    size_t cur = start_off;
    uint32_t steps = 0U;

    uint32_t max_possible_steps;
    uint32_t limit;

    if (out_last_off != NULL) {
        *out_last_off = start_off;
    }
    if (seg_mem == NULL || fixups_buf == NULL || hdr == NULL ||
        io_applied == NULL || io_auth_slots == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (start_off > seg_len || (seg_len - start_off) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    /* Tight step cap derived from remaining segment bytes guarantees termination */
    {
        size_t avail_slots = (seg_len - start_off) / 8U;
        max_possible_steps = (avail_slots > (size_t)KIRA_DYLD4_MAX_CHAIN_STEPS)
                                 ? KIRA_DYLD4_MAX_CHAIN_STEPS
                                 : (uint32_t)avail_slots;
        limit = (max_possible_steps == 0U) ? 1U : max_possible_steps;
    }

    while (steps < limit) {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t raw = kira_dyld4_read_u64_le(seg_mem + cur);
        uint64_t val = 0ULL;
        int rc = kira_dyld4_decode_ptr64(raw, fmt, cur, seg_len,
                                         hdr->imports_count, &dec);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }

        rc = kira_dyld4_compute_slot_value(&dec, image_base_vmaddr, slide,
                                           max_valid_pointer,
                                           fixups_buf, fixups_len, hdr, fmt,
                                           resolver, resolver_ctx, &val);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }

        if (dec.is_auth) {
            if (*io_auth_slots == UINT32_MAX) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            (*io_auth_slots)++;
        }
        if (*io_applied == UINT32_MAX) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        kira_dyld4_write_u64_le(seg_mem + cur, val);
        (*io_applied)++;
        steps++;

        if (!dec.has_next) {
            if (out_last_off != NULL) {
                *out_last_off = cur;
            }
            return KIRA_DYLD4_OK;
        }
        if (dec.next_offset <= cur || (dec.next_offset - cur) < 8U) {
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        cur = dec.next_offset;
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

/*
 * Contract: kira_dyld4_apply_segment_fixups_window
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, seg_starts != NULL,
 *               0 < win_page_count <= KIRA_DYLD4_PAGE_WINDOW_SIZE.
 *   ensures:    applies all single and MULTI overflow chains in [win_start_page,
 *               win_start_page + win_page_count) with monotonic non-overlapping MULTI offsets.
 *   terminates: bounded by win_page_count * KIRA_DYLD4_MAX_MULTI_PER_PAGE * chain length
 *   effects:    updates seg_mem, *io_applied, and *io_auth_slots.
 */
int kira_dyld4_apply_segment_fixups_window(uint8_t *seg_mem, size_t seg_len,
                                           uint64_t image_base_vmaddr, uint64_t slide,
                                           const uint8_t *fixups_buf, size_t fixups_len,
                                           const kira_dyld4_fixups_hdr_t *hdr,
                                           const kira_dyld4_seg_starts_t *seg_starts,
                                           uint32_t win_start_page,
                                           uint32_t win_page_count,
                                           kira_dyld4_resolve_sym_fn resolver,
                                           void *resolver_ctx,
                                           uint32_t *io_applied,
                                           uint32_t *io_auth_slots) {
    uint16_t page_starts_win[KIRA_DYLD4_PAGE_WINDOW_SIZE];
    uint32_t applied = (io_applied != NULL) ? *io_applied : 0U;
    uint32_t auth_slots = (io_auth_slots != NULL) ? *io_auth_slots : 0U;
    uint32_t i;

    if (seg_mem == NULL || fixups_buf == NULL || hdr == NULL || seg_starts == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (win_page_count == 0U || win_page_count > KIRA_DYLD4_PAGE_WINDOW_SIZE) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (win_start_page > (uint32_t)seg_starts->page_count ||
        win_page_count > (uint32_t)seg_starts->page_count - win_start_page) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (!kira_dyld4_is_valid_ptr_format(seg_starts->pointer_format)) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (seg_starts->page_size < 16U ||
        (seg_starts->page_size & (seg_starts->page_size - 1U)) != 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (seg_starts->page_starts_offset > fixups_len ||
        (uint64_t)seg_starts->page_count * 2ULL >
            (uint64_t)(fixups_len - seg_starts->page_starts_offset)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    for (i = 0U; i < win_page_count; i++) {
        uint32_t p = win_start_page + i;
        page_starts_win[i] = kira_dyld4_read_u16_le(
            fixups_buf + seg_starts->page_starts_offset + (size_t)p * 2U);
    }

    for (i = 0U; i < win_page_count; i++) {
        uint32_t p = win_start_page + i;
        uint16_t page_start = page_starts_win[i];
        size_t page_base;

        if (page_start == KIRA_DYLD4_PTR_START_NONE) {
            continue;
        }

        if ((size_t)p >= seg_len / (size_t)seg_starts->page_size) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        page_base = (size_t)p * (size_t)seg_starts->page_size;

        if ((page_start & KIRA_DYLD4_PTR_START_MULTI) != 0U) {
            uint32_t idx = (uint32_t)(page_start & 0x7FFFU);
            uint32_t multi_steps = 0U;
            uint16_t prev_in_page_off = 0U;
            size_t prev_chain_end = 0U;
            bool done = false;

            if (idx < (uint32_t)seg_starts->page_count) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }

            while (multi_steps < KIRA_DYLD4_MAX_MULTI_PER_PAGE) {
                uint16_t sub;
                uint16_t in_page_off;
                bool is_last;
                size_t start_off;
                size_t chain_end = 0U;
                int rc;

                if (seg_starts->page_starts_offset > fixups_len ||
                    ((uint64_t)idx + 1ULL) * 2ULL >
                        (uint64_t)(fixups_len - seg_starts->page_starts_offset) ||
                    seg_starts->size < 22U ||
                    ((uint64_t)idx + 1ULL) * 2ULL >
                        (uint64_t)(seg_starts->size - 22U)) {
                    return KIRA_DYLD4_ERR_BOUNDS;
                }

                sub = kira_dyld4_read_u16_le(
                    fixups_buf + seg_starts->page_starts_offset + (size_t)idx * 2U);
                is_last = (sub & KIRA_DYLD4_PTR_START_LAST) != 0U;
                in_page_off = (uint16_t)(sub & 0x7FFFU);

                if (multi_steps > 0U && in_page_off <= prev_in_page_off) {
                    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
                }
                if (multi_steps > 0U && (uint32_t)(in_page_off - prev_in_page_off) < 8U) {
                    return KIRA_DYLD4_ERR_BOUNDS;
                }

                if ((size_t)in_page_off >= (size_t)seg_starts->page_size ||
                    ((size_t)seg_starts->page_size - (size_t)in_page_off) < 8U ||
                    page_base > seg_len ||
                    (size_t)in_page_off > (seg_len - page_base)) {
                    return KIRA_DYLD4_ERR_BOUNDS;
                }
                start_off = page_base + (size_t)in_page_off;
                if (multi_steps > 0U &&
                    (start_off <= prev_chain_end || (start_off - prev_chain_end) < 8U)) {
                    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
                }

                rc = kira_dyld4_apply_chain_at(
                    seg_mem, seg_len, start_off,
                    image_base_vmaddr, slide,
                    seg_starts->max_valid_pointer,
                    fixups_buf, fixups_len, hdr,
                    (kira_dyld4_ptr_format_t)seg_starts->pointer_format,
                    resolver, resolver_ctx, &applied, &auth_slots, &chain_end);
                if (rc != KIRA_DYLD4_OK) {
                    return rc;
                }

                prev_in_page_off = in_page_off;
                prev_chain_end = chain_end;
                multi_steps++;
                if (is_last) {
                    done = true;
                    break;
                }
                idx++;
            }
            if (!done) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
        } else {
            size_t start_off;
            int rc;

            if ((size_t)page_start >= (size_t)seg_starts->page_size ||
                ((size_t)seg_starts->page_size - (size_t)page_start) < 8U ||
                page_base > seg_len ||
                (size_t)page_start > (seg_len - page_base)) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            start_off = page_base + (size_t)page_start;

            rc = kira_dyld4_apply_chain_at(
                seg_mem, seg_len, start_off,
                image_base_vmaddr, slide,
                seg_starts->max_valid_pointer,
                fixups_buf, fixups_len, hdr,
                (kira_dyld4_ptr_format_t)seg_starts->pointer_format,
                resolver, resolver_ctx, &applied, &auth_slots, NULL);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
        }
    }

    if (io_applied != NULL) {
        *io_applied = applied;
    }
    if (io_auth_slots != NULL) {
        *io_auth_slots = auth_slots;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_apply_segment_fixups
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, seg_starts != NULL.
 *   ensures:    processes all pages of seg_starts in bounded 256-page windows.
 *   terminates: O(seg_starts->page_count) windows
 *   effects:    updates seg_mem and optional out_applied/out_auth_slots.
 */
int kira_dyld4_apply_segment_fixups(uint8_t *seg_mem, size_t seg_len,
                                    uint64_t image_base_vmaddr, uint64_t slide,
                                    const uint8_t *fixups_buf, size_t fixups_len,
                                    const kira_dyld4_fixups_hdr_t *hdr,
                                    const kira_dyld4_seg_starts_t *seg_starts,
                                    kira_dyld4_resolve_sym_fn resolver,
                                    void *resolver_ctx,
                                    uint32_t *out_applied,
                                    uint32_t *out_auth_slots) {
    uint32_t applied = 0U;
    uint32_t auth_slots = 0U;
    uint32_t win_start;

    if (out_applied != NULL) {
        *out_applied = 0U;
    }
    if (out_auth_slots != NULL) {
        *out_auth_slots = 0U;
    }
    if (seg_mem == NULL || fixups_buf == NULL || hdr == NULL || seg_starts == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (seg_starts->page_count == 0U) {
        return KIRA_DYLD4_OK;
    }

    for (win_start = 0U;
         win_start < (uint32_t)seg_starts->page_count;
         win_start += KIRA_DYLD4_PAGE_WINDOW_SIZE) {
        uint32_t win_count = (uint32_t)seg_starts->page_count - win_start;
        int rc;
        if (win_count > KIRA_DYLD4_PAGE_WINDOW_SIZE) {
            win_count = KIRA_DYLD4_PAGE_WINDOW_SIZE;
        }
        rc = kira_dyld4_apply_segment_fixups_window(
            seg_mem, seg_len, image_base_vmaddr, slide,
            fixups_buf, fixups_len, hdr, seg_starts,
            win_start, win_count, resolver, resolver_ctx,
            &applied, &auth_slots);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    }

    if (out_applied != NULL) {
        *out_applied = applied;
    }
    if (out_auth_slots != NULL) {
        *out_auth_slots = auth_slots;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_apply_mapped_segments
 *   requires:   segments != NULL, seg_count > 0, fixups_buf != NULL.
 *   ensures:    parses fixups header and starts_in_image, validates import table
 *               (using 2 MiB MADV_HUGEPAGE arena when large), patches all mapped
 *               segments, and seals RO_CONST segments if boot_nonce != NULL.
 *   terminates: O(seg_count * page_count)
 *   effects:    patches segments[i].seg_mem, writes out_seals and out_report.
 */
int kira_dyld4_apply_mapped_segments(kira_dyld4_mapped_segment_t *segments,
                                     uint32_t seg_count,
                                     uint64_t image_base_vmaddr,
                                     uint64_t image_size,
                                     uint64_t slide,
                                     const uint8_t *fixups_buf,
                                     size_t fixups_len,
                                     kira_dyld4_resolve_sym_fn resolver,
                                     void *resolver_ctx,
                                     const uint8_t *boot_nonce,
                                     kira_dyld4_ro_const_seal_t *out_seals,
                                     uint32_t max_seals,
                                     kira_dyld4_fixup_report_t *out_report) {
    kira_dyld4_fixups_hdr_t hdr;
    kira_dyld4_import_table_t imp_table;
    uint32_t fixup_seg_count = 0U;
    uint32_t i;
    kira_dyld4_fixup_report_t report;
    int rc;

    memset(&report, 0, sizeof(report));
    memset(&imp_table, 0, sizeof(imp_table));
    if (out_report != NULL) {
        memset(out_report, 0, sizeof(*out_report));
    }
    if (segments == NULL || seg_count == 0U || fixups_buf == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (seg_count > KIRA_DYLD4_MAX_SEGMENTS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if (slide > UINT64_MAX - image_base_vmaddr) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    rc = kira_dyld4_parse_fixups_header(fixups_buf, fixups_len, &hdr);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    rc = kira_dyld4_parse_starts_in_image(fixups_buf, fixups_len, &hdr, &fixup_seg_count);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    if (fixup_seg_count > seg_count) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    rc = kira_dyld4_import_table_build(fixups_buf, fixups_len, &hdr, &imp_table);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    report.seg_count = fixup_seg_count;
    report.import_arena_hugepage = imp_table.uses_hugepage;

    for (i = 0U; i < fixup_seg_count; i++) {
        kira_dyld4_seg_starts_t seg_starts;
        uint32_t seg_applied = 0U;
        uint32_t seg_auth = 0U;

        if (segments[i].seg_mem == NULL || segments[i].seg_len == 0U) {
            kira_dyld4_import_table_free(&imp_table);
            return KIRA_DYLD4_ERR_ARG;
        }
        rc = kira_dyld4_parse_starts_in_segment_checked(
            fixups_buf, fixups_len, &hdr, fixup_seg_count, i, &seg_starts);
        if (rc != KIRA_DYLD4_OK) {
            kira_dyld4_import_table_free(&imp_table);
            return rc;
        }
        if (seg_starts.page_count > 0U) {
            uint64_t seg_span = (uint64_t)seg_starts.page_count * (uint64_t)seg_starts.page_size;
            if (seg_span > segments[i].seg_len) {
                kira_dyld4_import_table_free(&imp_table);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            if (image_size > 0ULL &&
                (seg_starts.segment_offset >= image_size ||
                 seg_span > (image_size - seg_starts.segment_offset))) {
                kira_dyld4_import_table_free(&imp_table);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            rc = kira_dyld4_apply_segment_fixups(segments[i].seg_mem,
                                                segments[i].seg_len,
                                                image_base_vmaddr,
                                                slide,
                                                fixups_buf,
                                                fixups_len,
                                                &hdr,
                                                &seg_starts,
                                                resolver,
                                                resolver_ctx,
                                                &seg_applied,
                                                &seg_auth);
            if (rc != KIRA_DYLD4_OK) {
                kira_dyld4_import_table_free(&imp_table);
                return rc;
            }
            if (seg_applied > UINT32_MAX - report.fixups_applied ||
                seg_auth > UINT32_MAX - report.auth_slots_verified) {
                kira_dyld4_import_table_free(&imp_table);
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            report.segments_patched++;
            report.fixups_applied += seg_applied;
            report.auth_slots_verified += seg_auth;
        }

        if (segments[i].is_ro_const && boot_nonce != NULL &&
            out_seals != NULL && report.ro_const_sealed_count < max_seals) {
            rc = kira_dyld4_seal_ro_const(segments[i].seg_mem,
                                          segments[i].seg_len,
                                          segments[i].seg_fileoff,
                                          boot_nonce,
                                          seg_applied,
                                          seg_auth,
                                          &out_seals[report.ro_const_sealed_count]);
            if (rc != KIRA_DYLD4_OK) {
                kira_dyld4_import_table_free(&imp_table);
                return rc;
            }
            report.ro_const_sealed_count++;
        }
    }

    kira_dyld4_import_table_free(&imp_table);
    if (out_report != NULL) {
        *out_report = report;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_closure_policy_ok
 *   requires:   none
 *   ensures:    returns true iff cache is present, no forbidden env/interpose
 *               flags are set, and RO_CONST is sealed.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool kira_dyld4_closure_policy_ok(uint32_t policy_flags, bool ro_const_sealed) {
    uint32_t forbidden = KIRA_DYLD4_POLICY_INSERT_LIBS |
                         KIRA_DYLD4_POLICY_ENV_PATHS |
                         KIRA_DYLD4_POLICY_IMAGE_SUFFIX |
                         KIRA_DYLD4_POLICY_INTERPOSE;
    if ((policy_flags & KIRA_DYLD4_POLICY_HAS_CACHE) == 0U) {
        return false;
    }
    if ((policy_flags & forbidden) != 0U) {
        return false;
    }
    return ro_const_sealed;
}

/*
 * Contract: kira_dyld4_prebuilt_build
 *   requires:   image_uuid != NULL, cache_uuid != NULL, boot_nonce != NULL, out_loader != NULL.
 *   ensures:    builds SipHash-2-4 128-bit MAC authenticated prebuilt loader record
 *               when closure policy and dependency bounds pass.
 *   terminates: O(KIRA_DYLD4_MAX_PREBUILT_DEPS)
 *   effects:    writes *out_loader.
 */
int kira_dyld4_prebuilt_build(const uint8_t image_uuid[16],
                              const uint8_t cache_uuid[16],
                              const uint8_t boot_nonce[16],
                              uint32_t trust_domain_id,
                              uint32_t policy_flags,
                              const uint32_t *dep_indices, uint32_t dep_count,
                              uint32_t fixups_applied, uint32_t auth_slots,
                              bool ro_const_sealed,
                              kira_dyld4_prebuilt_loader_t *out_loader) {
    kira_dyld4_prebuilt_loader_t loader;
    uint32_t i;

    if (image_uuid == NULL || cache_uuid == NULL ||
        boot_nonce == NULL || out_loader == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_loader, 0, sizeof(*out_loader));

    if (dep_count > KIRA_DYLD4_MAX_PREBUILT_DEPS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if (dep_count > 0U && dep_indices == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_dyld4_closure_policy_ok(policy_flags, ro_const_sealed)) {
        return KIRA_DYLD4_ERR_POLICY;
    }

    memset(&loader, 0, sizeof(loader));
    loader.version = KIRA_DYLD4_PREBUILT_VERSION;
    memcpy(loader.image_uuid, image_uuid, 16U);
    memcpy(loader.cache_uuid, cache_uuid, 16U);
    memcpy(loader.boot_nonce, boot_nonce, 16U);
    loader.trust_domain_id     = trust_domain_id;
    loader.dep_count           = dep_count;
    for (i = 0U; i < dep_count; i++) {
        loader.dep_cache_indices[i] = dep_indices[i];
    }
    loader.fixups_applied      = fixups_applied;
    loader.auth_slots_verified = auth_slots;
    loader.ro_const_sealed     = ro_const_sealed;

    kira_dyld4_compute_prebuilt_mac(&loader, &loader.digest_lo, &loader.digest_hi);
    *out_loader = loader;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_prebuilt_validate
 *   requires:   loader != NULL, image_uuid != NULL, cache_uuid != NULL, boot_nonce != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff policy, version, UUIDs, trust domain,
 *               and constant-time SipHash-2-4 128-bit MAC all match.
 *   terminates: O(KIRA_DYLD4_MAX_PREBUILT_DEPS)
 *   effects:    none (pure)
 */
int kira_dyld4_prebuilt_validate(const kira_dyld4_prebuilt_loader_t *loader,
                                 const uint8_t image_uuid[16],
                                 const uint8_t cache_uuid[16],
                                 const uint8_t boot_nonce[16],
                                 uint32_t trust_domain_id,
                                 uint32_t policy_flags) {
    uint64_t expected_lo = 0ULL;
    uint64_t expected_hi = 0ULL;
    uint64_t diff = 0ULL;
    size_t i;

    if (loader == NULL || image_uuid == NULL ||
        cache_uuid == NULL || boot_nonce == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_dyld4_closure_policy_ok(policy_flags, loader->ro_const_sealed)) {
        return KIRA_DYLD4_ERR_POLICY;
    }
    if (loader->version != KIRA_DYLD4_PREBUILT_VERSION ||
        loader->dep_count > KIRA_DYLD4_MAX_PREBUILT_DEPS) {
        return KIRA_DYLD4_ERR_CLOSURE;
    }

    kira_dyld4_compute_prebuilt_mac(loader, &expected_lo, &expected_hi);

    diff = (expected_lo ^ loader->digest_lo) | (expected_hi ^ loader->digest_hi);
    for (i = 0U; i < 16U; i++) {
        diff |= (uint64_t)(loader->image_uuid[i] ^ image_uuid[i]);
        diff |= (uint64_t)(loader->cache_uuid[i] ^ cache_uuid[i]);
        diff |= (uint64_t)(loader->boot_nonce[i] ^ boot_nonce[i]);
    }
    diff |= (uint64_t)(loader->trust_domain_id ^ trust_domain_id);

    return (diff == 0ULL) ? KIRA_DYLD4_OK : KIRA_DYLD4_ERR_CLOSURE;
}

/*
 * Contract: kira_dyld4_join_dir_rel
 *   requires:   dir != NULL, rel != NULL, out_buf != NULL, out_buf_sz > 0.
 *   ensures:    safely joins absolute dir and relative rel without traversal or overflow.
 *   terminates: O(KIRA_DYLD4_MAX_PATH)
 *   effects:    writes out_buf[0..total].
 */
static int kira_dyld4_join_dir_rel(const char *dir, const char *rel,
                                   char *out_buf, size_t out_buf_sz) {
    size_t dir_len;
    size_t rel_len;
    bool need_slash;
    size_t total;

    if (dir == NULL || rel == NULL || out_buf == NULL || out_buf_sz == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    dir_len = kira_dyld4_bounded_strlen(dir, KIRA_DYLD4_MAX_PATH + 1U);
    rel_len = kira_dyld4_bounded_strlen(rel, KIRA_DYLD4_MAX_PATH + 1U);
    if (dir_len == 0U || dir_len > KIRA_DYLD4_MAX_PATH ||
        rel_len == 0U || rel_len > KIRA_DYLD4_MAX_PATH) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }
    if (!kira_dyld4_is_safe_path_chars(dir, dir_len) ||
        !kira_dyld4_is_safe_path_chars(rel, rel_len)) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }
    if (dir[0] != '/') {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }

    need_slash = (dir[dir_len - 1U] != '/');
    {
        size_t sep = need_slash ? 1U : 0U;
        if (sep > KIRA_DYLD4_MAX_PATH - dir_len ||
            rel_len > KIRA_DYLD4_MAX_PATH - dir_len - sep) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        total = dir_len + sep + rel_len;
    }
    if (total + 1U > out_buf_sz) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    memcpy(out_buf, dir, dir_len);
    if (need_slash) {
        out_buf[dir_len] = '/';
        memcpy(out_buf + dir_len + 1U, rel, rel_len);
    } else {
        memcpy(out_buf + dir_len, rel, rel_len);
    }
    out_buf[total] = '\0';
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_check_rpath_candidate
 *   requires:   candidate != NULL, policy != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff candidate is an absolute safe path
 *               matching policy->permitted_prefixes (when permitted_count > 0).
 *   terminates: O(KIRA_DYLD4_MAX_PATH + policy->permitted_count)
 *   effects:    none (pure)
 */
static int kira_dyld4_check_rpath_candidate(const char *candidate,
                                            const kira_dyld4_rpath_policy_t *policy) {
    size_t len = kira_dyld4_bounded_strlen(candidate, KIRA_DYLD4_MAX_PATH + 1U);
    uint32_t j;

    if (len == 0U || len >= KIRA_DYLD4_MAX_PATH) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }
    if (candidate[0] != '/' || !kira_dyld4_is_safe_path_chars(candidate, len)) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }

    if (policy->permitted_count == 0U) {
        return KIRA_DYLD4_OK;
    }

    for (j = 0U; j < policy->permitted_count; j++) {
        const char *pfx = policy->permitted_prefixes[j];
        size_t pfx_len;
        if (pfx == NULL) {
            continue;
        }
        pfx_len = kira_dyld4_bounded_strlen(pfx, KIRA_DYLD4_MAX_PATH + 1U);
        if (pfx_len == 0U || pfx_len > len) {
            continue;
        }
        if (memcmp(candidate, pfx, pfx_len) == 0 &&
            (pfx[pfx_len - 1U] == '/' ||
             candidate[pfx_len] == '/' ||
             candidate[pfx_len] == '\0')) {
            return KIRA_DYLD4_OK;
        }
    }

    return KIRA_DYLD4_ERR_POLICY;
}

/*
 * Contract: kira_dyld4_resolve_rpath
 *   requires:   dylib_install_name != NULL, policy != NULL, out_path != NULL, out_path_sz > 0.
 *   ensures:    resolves @loader_path, @executable_path, @rpath, or absolute path
 *               under hardened runtime trust-domain and prefix policy.
 *   terminates: O(rpath_count * KIRA_DYLD4_MAX_PATH)
 *   effects:    writes out_path.
 */
int kira_dyld4_resolve_rpath(const char *dylib_install_name,
                             const char *loader_dir,
                             const char *exec_dir,
                             const char (*rpaths)[256], uint32_t rpath_count,
                             const kira_dyld4_rpath_policy_t *policy,
                             uint32_t candidate_trust_domain,
                             char *out_path, size_t out_path_sz) {
    static const char k_loader_pfx[] = "@loader_path/";
    static const char k_exec_pfx[]   = "@executable_path/";
    static const char k_rpath_pfx[]  = "@rpath/";
    char candidate[KIRA_DYLD4_MAX_PATH];
    size_t name_len;
    size_t cand_len;
    int rc;

    if (dylib_install_name == NULL || policy == NULL ||
        out_path == NULL || out_path_sz == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    out_path[0] = '\0';

    if (policy->permitted_count > KIRA_DYLD4_MAX_PERMITTED_PREFIX) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    if ((policy->policy_flags & KIRA_DYLD4_POLICY_HARDENED_RUNTIME) != 0U) {
        uint32_t forbidden = KIRA_DYLD4_POLICY_INSERT_LIBS |
                             KIRA_DYLD4_POLICY_ENV_PATHS |
                             KIRA_DYLD4_POLICY_IMAGE_SUFFIX;
        if (candidate_trust_domain != policy->trust_domain_id) {
            return KIRA_DYLD4_ERR_TRUST_DOMAIN;
        }
        if ((policy->policy_flags & forbidden) != 0U) {
            return KIRA_DYLD4_ERR_POLICY;
        }
    }

    name_len = kira_dyld4_bounded_strlen(dylib_install_name, KIRA_DYLD4_MAX_PATH + 1U);
    if (name_len == 0U || name_len >= KIRA_DYLD4_MAX_PATH) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }
    if (!kira_dyld4_is_safe_path_chars(dylib_install_name, name_len)) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }

    if (name_len > (sizeof(k_loader_pfx) - 1U) &&
        memcmp(dylib_install_name, k_loader_pfx, sizeof(k_loader_pfx) - 1U) == 0) {
        rc = kira_dyld4_join_dir_rel(loader_dir,
                                     dylib_install_name + (sizeof(k_loader_pfx) - 1U),
                                     candidate, sizeof(candidate));
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        rc = kira_dyld4_check_rpath_candidate(candidate, policy);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    } else if (name_len > (sizeof(k_exec_pfx) - 1U) &&
               memcmp(dylib_install_name, k_exec_pfx, sizeof(k_exec_pfx) - 1U) == 0) {
        rc = kira_dyld4_join_dir_rel(exec_dir,
                                     dylib_install_name + (sizeof(k_exec_pfx) - 1U),
                                     candidate, sizeof(candidate));
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        rc = kira_dyld4_check_rpath_candidate(candidate, policy);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    } else if (name_len > (sizeof(k_rpath_pfx) - 1U) &&
               memcmp(dylib_install_name, k_rpath_pfx, sizeof(k_rpath_pfx) - 1U) == 0) {
        const char *rel = dylib_install_name + (sizeof(k_rpath_pfx) - 1U);
        uint32_t i;
        int last_err = KIRA_DYLD4_ERR_PATH_ESCAPE;
        bool found = false;

        if (rpaths == NULL || rpath_count == 0U) {
            return KIRA_DYLD4_ERR_PATH_ESCAPE;
        }
        for (i = 0U; i < rpath_count; i++) {
            const char *rp = rpaths[i];
            size_t rp_len = kira_dyld4_bounded_strlen(rp, 256U);
            char rp_dir[KIRA_DYLD4_MAX_PATH];

            if (rp_len == 0U || rp_len >= 256U ||
                !kira_dyld4_is_safe_path_chars(rp, rp_len)) {
                last_err = KIRA_DYLD4_ERR_PATH_ESCAPE;
                continue;
            }

            if (rp_len >= (sizeof(k_loader_pfx) - 1U) &&
                memcmp(rp, k_loader_pfx, sizeof(k_loader_pfx) - 1U) == 0) {
                rc = kira_dyld4_join_dir_rel(loader_dir,
                                             rp + (sizeof(k_loader_pfx) - 1U),
                                             rp_dir, sizeof(rp_dir));
            } else if (rp_len >= (sizeof(k_exec_pfx) - 1U) &&
                       memcmp(rp, k_exec_pfx, sizeof(k_exec_pfx) - 1U) == 0) {
                rc = kira_dyld4_join_dir_rel(exec_dir,
                                             rp + (sizeof(k_exec_pfx) - 1U),
                                             rp_dir, sizeof(rp_dir));
            } else {
                if (rp[0] != '/') {
                    last_err = KIRA_DYLD4_ERR_PATH_ESCAPE;
                    continue;
                }
                memcpy(rp_dir, rp, rp_len + 1U);
                rc = KIRA_DYLD4_OK;
            }
            if (rc != KIRA_DYLD4_OK) {
                last_err = rc;
                continue;
            }

            rc = kira_dyld4_join_dir_rel(rp_dir, rel, candidate, sizeof(candidate));
            if (rc != KIRA_DYLD4_OK) {
                last_err = rc;
                continue;
            }
            rc = kira_dyld4_check_rpath_candidate(candidate, policy);
            if (rc == KIRA_DYLD4_OK) {
                found = true;
                break;
            }
            last_err = rc;
        }
        if (!found) {
            return last_err;
        }
    } else if (dylib_install_name[0] == '@') {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    } else {
        memcpy(candidate, dylib_install_name, name_len + 1U);
        rc = kira_dyld4_check_rpath_candidate(candidate, policy);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    }

    cand_len = kira_dyld4_bounded_strlen(candidate, sizeof(candidate));
    if (cand_len + 1U > out_path_sz) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    memcpy(out_path, candidate, cand_len + 1U);
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_check_fairplay_failclosed
 *   requires:   macho_buf != NULL when macho_len > 0.
 *   ensures:    returns KIRA_DYLD4_OK ONLY when all load commands are in-bounds
 *               and no LC_ENCRYPTION_INFO(_64) has cryptid != 0.
 *   terminates: O(ncmds) bounded by KIRA_DYLD4_MACHO_MAX_LOAD_CMDS
 *   effects:    writes *out_info when non-NULL.
 */
int kira_dyld4_check_fairplay_failclosed(const uint8_t *macho_buf,
                                         size_t macho_len,
                                         kira_dyld4_fairplay_info_t *out_info) {
    uint32_t magic;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    uint32_t i;
    size_t offset;
    size_t cmds_end;

    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (macho_buf == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (macho_len < KIRA_DYLD4_MACHO_HEADER64_SIZE) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }

    magic = kira_dyld4_read_u32_le(macho_buf + 0U);
    if (magic != KIRA_DYLD4_MACHO_MAGIC_64) {
        return KIRA_DYLD4_ERR_MAGIC;
    }

    ncmds      = kira_dyld4_read_u32_le(macho_buf + 16U);
    sizeofcmds = kira_dyld4_read_u32_le(macho_buf + 20U);

    if (ncmds > KIRA_DYLD4_MACHO_MAX_LOAD_CMDS) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if ((size_t)sizeofcmds > (macho_len - KIRA_DYLD4_MACHO_HEADER64_SIZE)) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }
    if ((ncmds == 0U && sizeofcmds != 0U) ||
        (uint64_t)ncmds * 8ULL > (uint64_t)sizeofcmds) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    offset   = KIRA_DYLD4_MACHO_HEADER64_SIZE;
    cmds_end = KIRA_DYLD4_MACHO_HEADER64_SIZE + (size_t)sizeofcmds;

    for (i = 0U; i < ncmds; i++) {
        uint32_t cmd;
        uint32_t cmdsize;

        if ((cmds_end - offset) < 8U) {
            return KIRA_DYLD4_ERR_TRUNCATED;
        }
        cmd     = kira_dyld4_read_u32_le(macho_buf + offset + 0U);
        cmdsize = kira_dyld4_read_u32_le(macho_buf + offset + 4U);

        if (cmd == 0U || cmdsize < 8U || (cmdsize & 3U) != 0U ||
            (size_t)cmdsize > (cmds_end - offset)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }

        if (cmd == KIRA_DYLD4_LC_ENCRYPTION_INFO_64 ||
            cmd == KIRA_DYLD4_LC_ENCRYPTION_INFO) {
            uint32_t min_sz = (cmd == KIRA_DYLD4_LC_ENCRYPTION_INFO_64)
                                  ? KIRA_DYLD4_LC_ENC_INFO_64_SIZE
                                  : KIRA_DYLD4_LC_ENC_INFO_SIZE;
            uint32_t cryptoff;
            uint32_t cryptsize;
            uint32_t cryptid;

            if (cmdsize < min_sz) {
                return KIRA_DYLD4_ERR_TRUNCATED;
            }

            cryptoff  = kira_dyld4_read_u32_le(macho_buf + offset + 8U);
            cryptsize = kira_dyld4_read_u32_le(macho_buf + offset + 12U);
            cryptid   = kira_dyld4_read_u32_le(macho_buf + offset + 16U);

            if (out_info != NULL) {
                out_info->found     = true;
                out_info->cmd       = cmd;
                out_info->cryptoff  = cryptoff;
                out_info->cryptsize = cryptsize;
                out_info->cryptid   = cryptid;
            }

            /* Fail-closed: return 0 ONLY when cryptid == 0 */
            if (cryptid != 0U) {
                return KIRA_DYLD4_ERR_ENCRYPTED;
            }
        }

        offset += (size_t)cmdsize;
    }

    if (offset != cmds_end) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_verify_bundle_confinement
 *   requires:   bundle_root != NULL, rel_path != NULL.
 *   ensures:    enforces O_NOFOLLOW, .app/.ipa anchor, and rejects traversal/escapes.
 *   terminates: O(KIRA_DYLD4_MAX_PATH)
 *   effects:    none (pure)
 */
int kira_dyld4_verify_bundle_confinement(const char *bundle_root,
                                         const char *rel_path,
                                         uint32_t open_flags) {
    size_t root_len;
    size_t rel_len;
    size_t i;

    /* Enforce O_NOFOLLOW to block symlink escapes */
    if ((open_flags & KIRA_DYLD4_O_NOFOLLOW) == 0U) {
        return KIRA_DYLD4_ERR_NOFOLLOW;
    }

    if (bundle_root == NULL || rel_path == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    root_len = kira_dyld4_bounded_strlen(bundle_root, KIRA_DYLD4_MAX_PATH + 1U);
    rel_len  = kira_dyld4_bounded_strlen(rel_path, KIRA_DYLD4_MAX_PATH + 1U);

    if (root_len == 0U || root_len > KIRA_DYLD4_MAX_PATH ||
        rel_len == 0U || rel_len > KIRA_DYLD4_MAX_PATH ||
        rel_len >= KIRA_DYLD4_MAX_PATH - root_len) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }

    /* Validate bundle_root has .app/.ipa anchor and no '..' or control chars */
    if (!kira_dyld4_has_bundle_anchor(bundle_root, root_len) ||
        kira_dyld4_path_has_dotdot(bundle_root, root_len)) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }
    for (i = 0U; i < root_len; i++) {
        unsigned char c = (unsigned char)bundle_root[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return KIRA_DYLD4_ERR_PATH_ESCAPE;
        }
    }

    /* Reject absolute path escape in rel_path */
    if (rel_path[0] == '/' || rel_path[0] == '\\') {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }

    /* Reject control characters, backslashes, drive colons, and '..' segments */
    for (i = 0U; i < rel_len; i++) {
        unsigned char c = (unsigned char)rel_path[i];
        if (c < 0x20U || c == 0x7FU || c == '\\' || c == ':') {
            return KIRA_DYLD4_ERR_PATH_ESCAPE;
        }
    }
    if (kira_dyld4_path_has_dotdot(rel_path, rel_len)) {
        return KIRA_DYLD4_ERR_PATH_ESCAPE;
    }

    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_verify_entitlements
 *   requires:   entitlements_xml != NULL when entitlements_len > 0.
 *   ensures:    rejects embedded NULs, entity/DOCTYPE smuggling, skip-library-validation,
 *               and get-task-allow in release mode.
 *   terminates: O(entitlements_len)
 *   effects:    none (pure)
 */
int kira_dyld4_verify_entitlements(const char *entitlements_xml,
                                   size_t entitlements_len,
                                   kira_dyld4_build_mode_t mode) {
    static const char k_skip_lib_val[] = "com.apple.private.skip-library-validation";
    static const char k_get_task_allow[] = "get-task-allow";
    size_t i;

    if (mode != KIRA_DYLD4_MODE_RELEASE && mode != KIRA_DYLD4_MODE_DEBUG) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (entitlements_len > KIRA_DYLD4_MAX_ENTITLEMENTS_SIZE) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (entitlements_len == 0U) {
        return KIRA_DYLD4_OK;
    }
    if (entitlements_xml == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    /* Reject embedded NUL bytes (fail-closed against truncation smuggling) */
    for (i = 0U; i < entitlements_len; i++) {
        if (entitlements_xml[i] == '\0' || entitlements_xml[i] == '&' ||
            (entitlements_xml[i] == '<' && (i + 1U) < entitlements_len &&
             entitlements_xml[i + 1U] == '!')) {
            return KIRA_DYLD4_ERR_ENTITLEMENT;
        }
    }

    /* Always reject com.apple.private.skip-library-validation */
    if (kira_dyld4_mem_contains(entitlements_xml, entitlements_len,
                                k_skip_lib_val, sizeof(k_skip_lib_val) - 1U)) {
        return KIRA_DYLD4_ERR_ENTITLEMENT;
    }

    /* Fail-closed in release mode: reject get-task-allow */
    if (mode == KIRA_DYLD4_MODE_RELEASE &&
        kira_dyld4_mem_contains(entitlements_xml, entitlements_len,
                                k_get_task_allow, sizeof(k_get_task_allow) - 1U)) {
        return KIRA_DYLD4_ERR_ENTITLEMENT;
    }

    return KIRA_DYLD4_OK;
}

typedef struct {
    const char *sym_name;
    uint64_t    addr;
} kira_dyld4_selftest_sym_t;

/*
 * Contract: kira_dyld4_selftest_resolver
 *   requires:   ctx points to NULL-terminated kira_dyld4_selftest_sym_t table,
 *               sym_name != NULL, out_addr != NULL.
 *   ensures:    resolves matching symbol address or returns KIRA_DYLD4_ERR_UNRESOLVED.
 *   terminates: O(table_len)
 *   effects:    writes *out_addr on match.
 */
static int kira_dyld4_selftest_resolver(void *ctx,
                                        int32_t lib_ordinal,
                                        const char *sym_name,
                                        bool weak_import,
                                        uint64_t *out_addr) {
    const kira_dyld4_selftest_sym_t *table = (const kira_dyld4_selftest_sym_t *)ctx;
    size_t i;
    (void)lib_ordinal;
    (void)weak_import;

    if (table == NULL || sym_name == NULL || out_addr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    for (i = 0U; table[i].sym_name != NULL; i++) {
        if (strcmp(table[i].sym_name, sym_name) == 0) {
            *out_addr = table[i].addr;
            return KIRA_DYLD4_OK;
        }
    }
    return KIRA_DYLD4_ERR_UNRESOLVED;
}

/*
 * Contract: kira_dyld4_int8_anomaly_score
 *   requires:   none.
 *   ensures:    returns 0-float INT8 quantized anomaly score clamped to [0, 127].
 *   terminates: O(1)
 *   effects:    none (pure).
 */
static uint8_t kira_dyld4_int8_anomaly_score(uint32_t bad_format_probes,
                                             uint32_t bounds_errors,
                                             uint32_t ordinal_overflows,
                                             uint32_t unaligned_fixups) {
    if (bad_format_probes > 8U) bad_format_probes = 8U;
    if (bounds_errors > 8U) bounds_errors = 8U;
    if (ordinal_overflows > 8U) ordinal_overflows = 8U;
    if (unaligned_fixups > 8U) unaligned_fixups = 8U;
    uint32_t s = bad_format_probes * 16U + bounds_errors * 24U +
                 ordinal_overflows * 32U + unaligned_fixups * 16U;
    return (s > 127U) ? 127U : (uint8_t)s;
}

/*
 * Contract: kira_dyld4_fixups_selftest
 *   requires:   none
 *   ensures:    returns KIRA_DYLD4_OK (0) iff all header, pointer decode,
 *               FairPlay, bundle confinement, entitlement, and closure tests pass.
 *   terminates: O(1)
 *   effects:    local stack buffers only (0 B static .bss, < 16 KiB stack).
 */
int kira_dyld4_fixups_selftest(void) {
    /* 1. Test dyld4 chained fixups header parsing across IMPORT, ADDEND, ADDEND64 */
    {
        uint8_t buf[96];
        kira_dyld4_fixups_hdr_t hdr;
        uint32_t fmt;

        memset(buf, 0, sizeof(buf));
        for (fmt = KIRA_DYLD4_CHAINED_IMPORT;
             fmt <= KIRA_DYLD4_CHAINED_IMPORT_ADDEND64;
             fmt++) {
            kira_dyld4_write_u32_le(buf + 0U, 0U);   /* fixups_version */
            kira_dyld4_write_u32_le(buf + 4U, 32U);  /* starts_offset */
            kira_dyld4_write_u32_le(buf + 8U, 40U);  /* imports_offset */
            kira_dyld4_write_u32_le(buf + 12U, 88U); /* symbols_offset */
            kira_dyld4_write_u32_le(buf + 16U, 3U);  /* imports_count (3*16=48 -> 88) */
            kira_dyld4_write_u32_le(buf + 20U, fmt); /* imports_format */
            kira_dyld4_write_u32_le(buf + 24U, 0U);  /* symbols_format */

            if (kira_dyld4_parse_fixups_header(buf, sizeof(buf), &hdr) != KIRA_DYLD4_OK) {
                return -101;
            }
            if (hdr.imports_format != fmt || hdr.imports_count != 3U) {
                return -102;
            }
        }

        /* Bad version must fail */
        kira_dyld4_write_u32_le(buf + 0U, 1U);
        if (kira_dyld4_parse_fixups_header(buf, sizeof(buf), &hdr) != KIRA_DYLD4_ERR_VERSION) {
            return -103;
        }
        kira_dyld4_write_u32_le(buf + 0U, 0U);

        /* Bad imports_format must fail */
        kira_dyld4_write_u32_le(buf + 20U, 99U);
        if (kira_dyld4_parse_fixups_header(buf, sizeof(buf), &hdr) != KIRA_DYLD4_ERR_FORMAT) {
            return -104;
        }
        kira_dyld4_write_u32_le(buf + 20U, KIRA_DYLD4_CHAINED_IMPORT_ADDEND64);

        /* Out-of-bounds imports_count must fail */
        kira_dyld4_write_u32_le(buf + 16U, 10U);
        if (kira_dyld4_parse_fixups_header(buf, sizeof(buf), &hdr) != KIRA_DYLD4_ERR_BOUNDS) {
            return -105;
        }

        /* Truncated header must fail */
        if (kira_dyld4_parse_fixups_header(buf, 16U, &hdr) != KIRA_DYLD4_ERR_TRUNCATED) {
            return -106;
        }
    }

    /* 2. Test DYLD_CHAINED_PTR_64 and DYLD_CHAINED_PTR_ARM64E decode & bounds */
    {
        kira_dyld4_decoded_ptr_t dec;
        uint8_t region[64];
        uint32_t count = 0U;
        uint64_t ptr64_bind;
        uint64_t ptr64_rebase;
        uint64_t arm64e_auth_bind;
        uint64_t arm64e_neg_addend_bind;
        uint64_t bad_next_ptr;

        memset(region, 0, sizeof(region));

        /* PTR_64 bind: bind=1, next=2 (delta=8 bytes), addend=5, ordinal=7 */
        ptr64_bind = (1ULL << 63) | (2ULL << 51) | (5ULL << 24) | 7ULL;
        /* PTR_64 rebase: bind=0, next=0, high8=0xAB, target=0x123456 */
        ptr64_rebase = (0xABULL << 36) | 0x123456ULL;

        if (kira_dyld4_decode_ptr64(ptr64_bind, KIRA_DYLD4_PTR_64, 0U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_OK) {
            return -201;
        }
        if (!dec.is_bind || dec.ordinal != 7U || dec.addend != 5 ||
            !dec.has_next || dec.next_offset != 8U) {
            return -202;
        }

        if (kira_dyld4_decode_ptr64(ptr64_rebase, KIRA_DYLD4_PTR_64, 8U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_OK) {
            return -203;
        }
        if (dec.is_bind || dec.target != 0x123456ULL || dec.high8 != 0xABU || dec.has_next) {
            return -204;
        }

        /* Walk 2-node PTR_64 chain */
        kira_dyld4_write_u64_le(region + 0U, ptr64_bind);
        kira_dyld4_write_u64_le(region + 8U, ptr64_rebase);
        if (kira_dyld4_validate_chain(region, sizeof(region), 0U,
                                      KIRA_DYLD4_PTR_64, 16U, 32U, &count) != KIRA_DYLD4_OK ||
            count != 2U) {
            return -205;
        }

        /* ARM64E auth bind: auth=1, bind=1, next=1 (delta=8), key=2, addr_div=1, div=0xBEEF, ord=4 */
        arm64e_auth_bind = (1ULL << 63) | (1ULL << 62) | (1ULL << 51) |
                           (2ULL << 49) | (1ULL << 48) | (0xBEEFULL << 32) | 4ULL;
        if (kira_dyld4_decode_ptr64(arm64e_auth_bind, KIRA_DYLD4_PTR_ARM64E, 0U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_OK) {
            return -206;
        }
        if (!dec.is_auth || !dec.is_bind || dec.key != 2U || !dec.addr_div ||
            dec.diversity != 0xBEEFU || dec.ordinal != 4U || dec.next_offset != 8U) {
            return -207;
        }

        /* ARM64E non-auth bind with negative 19-bit addend (-4 = 0x7FFFC) */
        arm64e_neg_addend_bind = (1ULL << 62) | (0x7FFFCULL << 32) | 3ULL;
        if (kira_dyld4_decode_ptr64(arm64e_neg_addend_bind, KIRA_DYLD4_PTR_ARM64E, 0U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_OK ||
            dec.addend != -4) {
            return -208;
        }

        /* Out-of-bounds next delta must fail closed */
        bad_next_ptr = (1ULL << 63) | (500ULL << 51) | 1ULL;
        if (kira_dyld4_decode_ptr64(bad_next_ptr, KIRA_DYLD4_PTR_64, 0U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_ERR_BOUNDS) {
            return -209;
        }

        /* Out-of-range ordinal must fail closed */
        if (kira_dyld4_decode_ptr64(ptr64_bind, KIRA_DYLD4_PTR_64, 0U,
                                    sizeof(region), 4U, &dec) != KIRA_DYLD4_ERR_ORDINAL) {
            return -210;
        }
    }

    /* 3. Test FairPlay LC_ENCRYPTION_INFO_64 fail-closed gate */
    {
        uint8_t macho[64];
        kira_dyld4_fairplay_info_t info;

        memset(macho, 0, sizeof(macho));
        kira_dyld4_write_u32_le(macho + 0U, KIRA_DYLD4_MACHO_MAGIC_64);
        kira_dyld4_write_u32_le(macho + 16U, 1U);  /* ncmds */
        kira_dyld4_write_u32_le(macho + 20U, 24U); /* sizeofcmds */

        /* LC_ENCRYPTION_INFO_64 with cryptid == 0 -> PASS */
        kira_dyld4_write_u32_le(macho + 32U, KIRA_DYLD4_LC_ENCRYPTION_INFO_64);
        kira_dyld4_write_u32_le(macho + 36U, 24U);
        kira_dyld4_write_u32_le(macho + 40U, 0x4000U);
        kira_dyld4_write_u32_le(macho + 44U, 0x1000U);
        kira_dyld4_write_u32_le(macho + 48U, 0U); /* cryptid == 0 */

        if (kira_dyld4_check_fairplay_failclosed(macho, sizeof(macho), &info) != KIRA_DYLD4_OK ||
            !info.found || info.cryptid != 0U) {
            return -301;
        }

        /* LC_ENCRYPTION_INFO_64 with cryptid == 1 -> FAIL-CLOSED (-EACCES) */
        kira_dyld4_write_u32_le(macho + 48U, 1U);
        if (kira_dyld4_check_fairplay_failclosed(macho, sizeof(macho), &info) !=
            KIRA_DYLD4_ERR_ENCRYPTED) {
            return -302;
        }
    }

    /* 4. Test bundle confinement and entitlement gates */
    {
        static const char k_ok_ent[] =
            "<plist><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>";
        static const char k_skip_ent[] =
            "<plist><dict><key>com.apple.private.skip-library-validation</key><true/></dict></plist>";
        static const char k_debug_ent[] =
            "<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>";
        static const char k_nul_ent[] =
            "<plist>\0<key>get-task-allow</key></plist>";

        if (kira_dyld4_verify_bundle_confinement("/Applications/Demo.app",
                                                 "Contents/MacOS/Demo",
                                                 KIRA_DYLD4_O_NOFOLLOW) != KIRA_DYLD4_OK) {
            return -401;
        }
        if (kira_dyld4_verify_bundle_confinement("/var/bundles/App.ipa",
                                                 "Payload/App.app/App",
                                                 KIRA_DYLD4_O_NOFOLLOW) != KIRA_DYLD4_OK) {
            return -402;
        }
        /* Missing O_NOFOLLOW must fail */
        if (kira_dyld4_verify_bundle_confinement("/Applications/Demo.app",
                                                 "Contents/MacOS/Demo",
                                                 0U) != KIRA_DYLD4_ERR_NOFOLLOW) {
            return -403;
        }
        /* '..' traversal must fail */
        if (kira_dyld4_verify_bundle_confinement("/Applications/Demo.app",
                                                 "Contents/../../etc/passwd",
                                                 KIRA_DYLD4_O_NOFOLLOW) !=
            KIRA_DYLD4_ERR_PATH_ESCAPE) {
            return -404;
        }
        /* Absolute escape must fail */
        if (kira_dyld4_verify_bundle_confinement("/Applications/Demo.app",
                                                 "/etc/passwd",
                                                 KIRA_DYLD4_O_NOFOLLOW) !=
            KIRA_DYLD4_ERR_PATH_ESCAPE) {
            return -405;
        }

        if (kira_dyld4_verify_entitlements(k_ok_ent, sizeof(k_ok_ent) - 1U,
                                           KIRA_DYLD4_MODE_RELEASE) != KIRA_DYLD4_OK) {
            return -406;
        }
        if (kira_dyld4_verify_entitlements(k_skip_ent, sizeof(k_skip_ent) - 1U,
                                           KIRA_DYLD4_MODE_RELEASE) !=
            KIRA_DYLD4_ERR_ENTITLEMENT) {
            return -407;
        }
        if (kira_dyld4_verify_entitlements(k_debug_ent, sizeof(k_debug_ent) - 1U,
                                           KIRA_DYLD4_MODE_RELEASE) !=
            KIRA_DYLD4_ERR_ENTITLEMENT) {
            return -408;
        }
        if (kira_dyld4_verify_entitlements(k_debug_ent, sizeof(k_debug_ent) - 1U,
                                           KIRA_DYLD4_MODE_DEBUG) != KIRA_DYLD4_OK) {
            return -409;
        }
        if (kira_dyld4_verify_entitlements(k_nul_ent, sizeof(k_nul_ent) - 1U,
                                           KIRA_DYLD4_MODE_RELEASE) !=
            KIRA_DYLD4_ERR_ENTITLEMENT) {
            return -410;
        }
    }

    /* 5. Test PTR_64_OFFSET, ARM64E_USERLAND, and ARM64E_USERLAND24 */
    {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t ptr_u24 = (1ULL << 63) | (1ULL << 62) | (1ULL << 51) |
                           (1ULL << 49) | (1ULL << 48) | (0xCAFEULL << 32) | 0x123456ULL;
        uint64_t ptr_u24_bad = ptr_u24 | (1ULL << 24);
        uint64_t ptr_u_rebase = 0x4000ULL;

        if (kira_dyld4_decode_ptr64(ptr_u24, KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                    0U, 64U, 0U, &dec) != KIRA_DYLD4_OK ||
            !dec.is_auth || !dec.is_bind || dec.ordinal != 0x123456U ||
            dec.diversity != 0xCAFEU || dec.next_offset != 8U) {
            return -501;
        }
        if (kira_dyld4_decode_ptr64(ptr_u24_bad, KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                    0U, 64U, 0U, &dec) != KIRA_DYLD4_ERR_FORMAT) {
            return -502;
        }
        if (kira_dyld4_decode_ptr64(ptr_u_rebase, KIRA_DYLD4_PTR_ARM64E_USERLAND,
                                    0U, 64U, 0U, &dec) != KIRA_DYLD4_OK ||
            dec.is_bind || dec.target != 0x4000ULL) {
            return -503;
        }
        if (kira_dyld4_decode_ptr64(ptr_u_rebase, KIRA_DYLD4_PTR_64_OFFSET,
                                    0U, 64U, 0U, &dec) != KIRA_DYLD4_OK ||
            dec.is_bind || dec.target != 0x4000ULL) {
            return -504;
        }
    }

    /* 6. Test parse_starts_in_image/segment, read_import, and apply_segment_fixups */
    {
        uint8_t fixups_buf[160];
        uint8_t seg_mem[192]; /* 3 pages * 64B */
        kira_dyld4_fixups_hdr_t hdr;
        kira_dyld4_seg_starts_t seg0;
        kira_dyld4_seg_starts_t seg1;
        kira_dyld4_import_t imp;
        char sym_buf[32];
        uint32_t seg_count = 0U;
        uint32_t applied = 0U;
        uint32_t auth_slots = 0U;
        static const kira_dyld4_selftest_sym_t k_syms[] = {
            { "_printf", 0x70001000ULL },
            { NULL, 0ULL }
        };

        memset(fixups_buf, 0, sizeof(fixups_buf));
        memset(seg_mem, 0, sizeof(seg_mem));

        /* Header */
        kira_dyld4_write_u32_le(fixups_buf + 0U, 0U);
        kira_dyld4_write_u32_le(fixups_buf + 4U, 28U);
        kira_dyld4_write_u32_le(fixups_buf + 8U, 72U);
        kira_dyld4_write_u32_le(fixups_buf + 12U, 96U);
        kira_dyld4_write_u32_le(fixups_buf + 16U, 3U);
        kira_dyld4_write_u32_le(fixups_buf + 20U, KIRA_DYLD4_CHAINED_IMPORT_ADDEND);
        kira_dyld4_write_u32_le(fixups_buf + 24U, 0U);

        /* starts_in_image */
        kira_dyld4_write_u32_le(fixups_buf + 28U, 2U);  /* seg_count */
        kira_dyld4_write_u32_le(fixups_buf + 32U, 0U);  /* seg 0: none */
        kira_dyld4_write_u32_le(fixups_buf + 36U, 12U); /* seg 1: at 28+12=40 */

        /* starts_in_segment at 40 */
        kira_dyld4_write_u32_le(fixups_buf + 40U, 32U); /* size */
        kira_dyld4_write_u16_le(fixups_buf + 44U, 64U); /* page_size */
        kira_dyld4_write_u16_le(fixups_buf + 46U, (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND);
        kira_dyld4_write_u64_le(fixups_buf + 48U, 0x4000ULL);
        kira_dyld4_write_u32_le(fixups_buf + 56U, 0U);
        kira_dyld4_write_u16_le(fixups_buf + 60U, 3U);  /* page_count */
        /* page_start[] at 62 */
        kira_dyld4_write_u16_le(fixups_buf + 62U, (uint16_t)KIRA_DYLD4_PTR_START_NONE);
        kira_dyld4_write_u16_le(fixups_buf + 64U, 8U);
        kira_dyld4_write_u16_le(fixups_buf + 66U, (uint16_t)(KIRA_DYLD4_PTR_START_MULTI | 3U));
        /* overflow chain at idx 3 (68) & idx 4 (70) */
        kira_dyld4_write_u16_le(fixups_buf + 68U, 4U);
        kira_dyld4_write_u16_le(fixups_buf + 70U, (uint16_t)(KIRA_DYLD4_PTR_START_LAST | 24U));

        /* imports (ADDEND) at 72 */
        kira_dyld4_write_u32_le(fixups_buf + 72U, 1U | (0U << 9));
        kira_dyld4_write_u32_le(fixups_buf + 76U, 0U);
        kira_dyld4_write_u32_le(fixups_buf + 80U, ((uint32_t)(uint8_t)(-2)) | (1U << 8) | (8U << 9));
        kira_dyld4_write_u32_le(fixups_buf + 84U, 16U);
        kira_dyld4_write_u32_le(fixups_buf + 88U, 1U | (13U << 9));
        kira_dyld4_write_u32_le(fixups_buf + 92U, 0U);

        /* symbols at 96 */
        memcpy(fixups_buf + 96U, "_printf\0_opt\0_missing\0", 22U);

        if (kira_dyld4_parse_fixups_header(fixups_buf, sizeof(fixups_buf), &hdr) != KIRA_DYLD4_OK) {
            return -601;
        }
        if (kira_dyld4_parse_starts_in_image(fixups_buf, sizeof(fixups_buf), &hdr, &seg_count) != KIRA_DYLD4_OK ||
            seg_count != 2U) {
            return -602;
        }
        if (kira_dyld4_parse_starts_in_segment(fixups_buf, sizeof(fixups_buf), &hdr, 0U, &seg0) != KIRA_DYLD4_OK ||
            seg0.page_count != 0U) {
            return -603;
        }
        if (kira_dyld4_parse_starts_in_segment(fixups_buf, sizeof(fixups_buf), &hdr, 1U, &seg1) != KIRA_DYLD4_OK ||
            seg1.page_count != 3U || seg1.page_size != 64U) {
            return -604;
        }
        if (kira_dyld4_read_import(fixups_buf, sizeof(fixups_buf), &hdr, 1U, &imp,
                                   sym_buf, sizeof(sym_buf)) != KIRA_DYLD4_OK ||
            imp.lib_ordinal != -2 || !imp.weak_import || imp.addend != 16 ||
            strcmp(sym_buf, "_opt") != 0) {
            return -605;
        }

        /* Populate seg_mem chains */
        kira_dyld4_write_u64_le(seg_mem + 72U,
            (1ULL << 63) | (1ULL << 62) | (1ULL << 51) | 0ULL);
        kira_dyld4_write_u64_le(seg_mem + 80U,
            (0x11ULL << 43) | 0x200ULL);
        kira_dyld4_write_u64_le(seg_mem + 132U,
            (1ULL << 62) | 1ULL);
        kira_dyld4_write_u64_le(seg_mem + 152U,
            (1ULL << 63) | 0x300ULL);

        if (kira_dyld4_apply_segment_fixups(seg_mem, sizeof(seg_mem),
                                            0x100000000ULL, 0x2000ULL,
                                            fixups_buf, sizeof(fixups_buf),
                                            &hdr, &seg1,
                                            kira_dyld4_selftest_resolver,
                                            (void *)(uintptr_t)k_syms,
                                            &applied, &auth_slots) != KIRA_DYLD4_OK) {
            return -606;
        }
        if (applied != 4U || auth_slots != 2U) {
            return -607;
        }
        if (kira_dyld4_read_u64_le(seg_mem + 72U) != 0x70001000ULL ||
            kira_dyld4_read_u64_le(seg_mem + 80U) != ((0x11ULL << 56) | 0x100002200ULL) ||
            kira_dyld4_read_u64_le(seg_mem + 132U) != 0ULL ||
            kira_dyld4_read_u64_le(seg_mem + 152U) != 0x100002300ULL) {
            return -608;
        }

        /* Strong unresolved bind must fail with KIRA_DYLD4_ERR_UNRESOLVED */
        kira_dyld4_write_u64_le(seg_mem + 132U, (1ULL << 62) | 2ULL);
        if (kira_dyld4_apply_segment_fixups(seg_mem, sizeof(seg_mem),
                                            0x100000000ULL, 0x2000ULL,
                                            fixups_buf, sizeof(fixups_buf),
                                            &hdr, &seg1,
                                            kira_dyld4_selftest_resolver,
                                            (void *)(uintptr_t)k_syms,
                                            &applied, &auth_slots) != KIRA_DYLD4_ERR_UNRESOLVED) {
            return -609;
        }
    }

    /* 7. Test prebuilt closure MAC build/validate & DynLoad-Isolation rpath */
    {
        static const uint8_t k_img[16]   = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        static const uint8_t k_cache[16] = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
        static const uint8_t k_nonce[16] = {0xAA,0xBB,0xCC,0xDD,1,2,3,4,5,6,7,8,9,0,1,2};
        static const uint32_t k_deps[2]  = { 12U, 45U };
        kira_dyld4_prebuilt_loader_t loader;
        kira_dyld4_prebuilt_loader_t bad_loader;
        kira_dyld4_rpath_policy_t rpol;
        char rpath_out[256];
        const char rpaths[2][256] = {
            "/untrusted/lib",
            "@executable_path/../Frameworks"
        };
        const char rpaths_ok[2][256] = {
            "/untrusted/lib",
            "@loader_path/Frameworks"
        };

        if (kira_dyld4_prebuilt_build(k_img, k_cache, k_nonce, 7U,
                                      KIRA_DYLD4_POLICY_HAS_CACHE,
                                      k_deps, 2U, 4U, 2U, true,
                                      &loader) != KIRA_DYLD4_OK) {
            return -701;
        }
        if (kira_dyld4_prebuilt_validate(&loader, k_img, k_cache, k_nonce, 7U,
                                         KIRA_DYLD4_POLICY_HAS_CACHE) != KIRA_DYLD4_OK) {
            return -702;
        }
        /* Policy violation must fail closed */
        if (kira_dyld4_prebuilt_build(k_img, k_cache, k_nonce, 7U,
                                      KIRA_DYLD4_POLICY_HAS_CACHE | KIRA_DYLD4_POLICY_INSERT_LIBS,
                                      k_deps, 2U, 4U, 2U, true,
                                      &bad_loader) != KIRA_DYLD4_ERR_POLICY) {
            return -703;
        }
        /* Tampered digest must fail with ERR_CLOSURE */
        loader.digest_lo ^= 1ULL;
        if (kira_dyld4_prebuilt_validate(&loader, k_img, k_cache, k_nonce, 7U,
                                         KIRA_DYLD4_POLICY_HAS_CACHE) != KIRA_DYLD4_ERR_CLOSURE) {
            return -704;
        }

        memset(&rpol, 0, sizeof(rpol));
        rpol.policy_flags          = KIRA_DYLD4_POLICY_HARDENED_RUNTIME;
        rpol.trust_domain_id       = 7U;
        rpol.permitted_count       = 1U;
        rpol.permitted_prefixes[0] = "/Applications/Demo.app/";

        if (kira_dyld4_resolve_rpath("@rpath/Foo.framework/Foo",
                                     "/Applications/Demo.app/Contents/MacOS",
                                     "/Applications/Demo.app/Contents/MacOS",
                                     rpaths_ok, 2U, &rpol, 7U,
                                     rpath_out, sizeof(rpath_out)) != KIRA_DYLD4_OK ||
            strcmp(rpath_out, "/Applications/Demo.app/Contents/MacOS/Frameworks/Foo.framework/Foo") != 0) {
            return -705;
        }
        /* Trust domain mismatch must fail */
        if (kira_dyld4_resolve_rpath("@loader_path/libFoo.dylib",
                                     "/Applications/Demo.app/Contents/MacOS",
                                     "/Applications/Demo.app/Contents/MacOS",
                                     rpaths_ok, 2U, &rpol, 99U,
                                     rpath_out, sizeof(rpath_out)) != KIRA_DYLD4_ERR_TRUST_DOMAIN) {
            return -706;
        }
        /* '..' in rpath must fail */
        if (kira_dyld4_resolve_rpath("@rpath/Foo.dylib",
                                     "/Applications/Demo.app/Contents/MacOS",
                                     "/Applications/Demo.app/Contents/MacOS",
                                     rpaths, 2U, &rpol, 7U,
                                     rpath_out, sizeof(rpath_out)) == KIRA_DYLD4_OK) {
            return -707;
        }
    }

    if (kira_dyld4_int8_anomaly_score(0U, 0U, 0U, 0U) != 0U ||
        kira_dyld4_int8_anomaly_score(1U, 1U, 1U, 1U) == 0U ||
        kira_dyld4_int8_anomaly_score(50U, 50U, 50U, 50U) != 127U) {
        return -708;
    }

    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_validate_fixup_bounds
 *   requires:   seg_starts != NULL, dec != NULL.
 *   ensures:    validates page_size (4096/16384), segment_offset alignment,
 *               slide overflow, max_valid_pointer, and target within image_size.
 *   terminates: O(1)
 *   effects:    writes *out_resolved_target when non-NULL and !dec->is_bind.
 */
int kira_dyld4_validate_fixup_bounds(const kira_dyld4_seg_starts_t *seg_starts,
                                     const kira_dyld4_decoded_ptr_t *dec,
                                     kira_dyld4_ptr_format_t fmt, uint64_t image_base_vmaddr,
                                     uint64_t image_size, uint64_t slide,
                                     uint32_t max_imports, uint64_t *out_resolved_target) {
    uint64_t page_sz, slid_base, resolved;
    bool offset_based;

    if (out_resolved_target != NULL) { *out_resolved_target = 0ULL; }
    if (seg_starts == NULL || dec == NULL) { return KIRA_DYLD4_ERR_ARG; }
    if (!kira_dyld4_is_valid_ptr_format((uint16_t)fmt)) { return KIRA_DYLD4_ERR_FORMAT; }
    page_sz = (uint64_t)seg_starts->page_size;
    if ((page_sz != 4096ULL && page_sz != 16384ULL) || (page_sz & (page_sz - 1ULL)) != 0ULL) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (image_size == 0ULL || seg_starts->segment_offset >= image_size ||
        (seg_starts->segment_offset & (page_sz - 1ULL)) != 0ULL ||
        ((uint64_t)seg_starts->page_count * page_sz) > (image_size - seg_starts->segment_offset)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (slide > UINT64_MAX - image_base_vmaddr) { return KIRA_DYLD4_ERR_OVERFLOW; }
    slid_base = image_base_vmaddr + slide;
    if (image_size > UINT64_MAX - slid_base) { return KIRA_DYLD4_ERR_OVERFLOW; }
    if (dec->is_bind) {
        return (max_imports == 0U || dec->ordinal >= max_imports) ? KIRA_DYLD4_ERR_ORDINAL : KIRA_DYLD4_OK;
    }
    if (seg_starts->max_valid_pointer != 0U && dec->target > (uint64_t)seg_starts->max_valid_pointer) { return KIRA_DYLD4_ERR_BOUNDS; }
    offset_based = (fmt == KIRA_DYLD4_PTR_64_OFFSET || fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND ||
                    fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND24 ||
                    (fmt == KIRA_DYLD4_PTR_ARM64E && dec->is_auth));
    if (offset_based) {
        if (dec->target >= image_size) { return KIRA_DYLD4_ERR_BOUNDS; }
        resolved = slid_base + dec->target;
    } else {
        if (dec->target < image_base_vmaddr || (dec->target - image_base_vmaddr) >= image_size) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        resolved = dec->target + slide;
    }
    if (out_resolved_target != NULL) { *out_resolved_target = resolved; }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_fixups_bounds_selftest
 *   requires:   none
 *   ensures:    returns KIRA_DYLD4_OK (0) iff all fixup bounds checks pass.
 *   terminates: O(1)
 *   effects:    none (stack-local)
 */
int kira_dyld4_fixups_bounds_selftest(void) {
    kira_dyld4_seg_starts_t seg = { 0U, 16384U, (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND, 0x4000ULL, 0U, 2U, 0U };
    kira_dyld4_decoded_ptr_t dec;
    uint64_t resolved = 0ULL;

    memset(&dec, 0, sizeof(dec));
    dec.target = 0x8000ULL;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_ARM64E_USERLAND,
            0x100000000ULL, 0x20000ULL, 0x4000ULL, 8U, &resolved) != KIRA_DYLD4_OK ||
        resolved != 0x10000C000ULL) { return -801; }
    seg.page_size = 4096U;
    dec.target = 0x100005000ULL;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_64,
            0x100000000ULL, 0x20000ULL, 0x2000ULL, 8U, &resolved) != KIRA_DYLD4_OK ||
        resolved != 0x100007000ULL) { return -802; }
    seg.page_size = 8192U;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_64,
            0x100000000ULL, 0x20000ULL, 0x2000ULL, 8U, NULL) != KIRA_DYLD4_ERR_FORMAT) { return -803; }
    seg.page_size = 4096U;
    seg.segment_offset = 0x4004ULL;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_64,
            0x100000000ULL, 0x20000ULL, 0x2000ULL, 8U, NULL) != KIRA_DYLD4_ERR_BOUNDS) { return -804; }
    seg.segment_offset = 0x4000ULL;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_64,
            0x100000000ULL, 0x20000ULL, UINT64_MAX - 0xFFFULL, 8U, NULL) != KIRA_DYLD4_ERR_OVERFLOW) { return -805; }
    dec.target = 0x30000ULL;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_ARM64E_USERLAND,
            0x100000000ULL, 0x20000ULL, 0x2000ULL, 8U, NULL) != KIRA_DYLD4_ERR_BOUNDS) { return -806; }
    dec.is_bind = true;
    dec.ordinal = 8U;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_ARM64E_USERLAND,
            0x100000000ULL, 0x20000ULL, 0x2000ULL, 8U, NULL) != KIRA_DYLD4_ERR_ORDINAL) { return -807; }
    dec.ordinal = 3U;
    if (kira_dyld4_validate_fixup_bounds(&seg, &dec, KIRA_DYLD4_PTR_ARM64E_USERLAND,
            0x100000000ULL, 0x20000ULL, 0x2000ULL, 8U, NULL) != KIRA_DYLD4_OK) { return -808; }
    {
        uint8_t chain_buf[32];
        uint32_t chain_count = 0U;

        memset(chain_buf, 0, sizeof(chain_buf));
        /* Valid 2-node ARM64E_USERLAND rebase chain: slot 0 -> slot 16 -> end */
        kira_dyld4_write_u64_le(chain_buf + 0U, (2ULL << 51) | 0x1000ULL);
        kira_dyld4_write_u64_le(chain_buf + 16U, 0x2000ULL);
        if (kira_dyld4_validate_chain(chain_buf, sizeof(chain_buf), 0U,
                KIRA_DYLD4_PTR_ARM64E_USERLAND, 8U, 8U, &chain_count) != KIRA_DYLD4_OK ||
            chain_count != 2U) { return -809; }
        /* Step-limit exhaustion must fail closed with ERR_CHAIN_CYCLE */
        if (kira_dyld4_validate_chain(chain_buf, sizeof(chain_buf), 0U,
                KIRA_DYLD4_PTR_ARM64E_USERLAND, 8U, 1U, NULL) != KIRA_DYLD4_ERR_CHAIN_CYCLE) { return -810; }
        /* Misaligned start offset (2B, not 4B) must fail closed */
        if (kira_dyld4_validate_chain(chain_buf, sizeof(chain_buf), 2U,
                KIRA_DYLD4_PTR_ARM64E_USERLAND, 8U, 8U, NULL) != KIRA_DYLD4_ERR_FORMAT) { return -811; }
        /* OOB next offset past region_size must fail closed */
        kira_dyld4_write_u64_le(chain_buf + 0U, (4ULL << 51) | 0x1000ULL);
        if (kira_dyld4_validate_chain(chain_buf, sizeof(chain_buf), 0U,
                KIRA_DYLD4_PTR_ARM64E_USERLAND, 8U, 8U, NULL) != KIRA_DYLD4_ERR_BOUNDS) { return -812; }
        /* Overlapping 4-byte step on PTR_64 must fail closed */
        kira_dyld4_write_u64_le(chain_buf + 0U, (1ULL << 51) | 0x1000ULL);
        if (kira_dyld4_validate_chain(chain_buf, sizeof(chain_buf), 0U,
                KIRA_DYLD4_PTR_64, 8U, 8U, NULL) != KIRA_DYLD4_ERR_BOUNDS) { return -813; }
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_ro_const_mac
 *   requires:   seg_mem != NULL, seg_len > 0, boot_nonce != NULL,
 *               out_lo != NULL, out_hi != NULL.
 *   ensures:    computes 128-bit SipHash-2-4 MAC over segment metadata + payload.
 *   terminates: O(seg_len)
 *   effects:    writes *out_lo and *out_hi.
 */
static void kira_dyld4_ro_const_mac(const uint8_t *seg_mem, size_t seg_len,
                                    uint64_t segment_offset,
                                    uint32_t fixups_applied,
                                    uint32_t auth_slots_verified,
                                    const uint8_t boot_nonce[16],
                                    uint64_t *out_lo, uint64_t *out_hi) {
    uint8_t hdr_bytes[24];
    uint64_t hdr_lo = 0ULL, hdr_hi = 0ULL;
    uint64_t body_lo = 0ULL, body_hi = 0ULL;

    kira_dyld4_write_u64_le(hdr_bytes + 0U, segment_offset);
    kira_dyld4_write_u64_le(hdr_bytes + 8U, (uint64_t)seg_len);
    kira_dyld4_write_u32_le(hdr_bytes + 16U, fixups_applied);
    kira_dyld4_write_u32_le(hdr_bytes + 20U, auth_slots_verified);

    kira_dyld4_siphash24_128(boot_nonce, hdr_bytes, sizeof(hdr_bytes), &hdr_lo, &hdr_hi);
    kira_dyld4_siphash24_128(boot_nonce, seg_mem, seg_len, &body_lo, &body_hi);

    {
        uint8_t comb[32];
        kira_dyld4_write_u64_le(comb + 0U, hdr_lo);
        kira_dyld4_write_u64_le(comb + 8U, hdr_hi);
        kira_dyld4_write_u64_le(comb + 16U, body_lo);
        kira_dyld4_write_u64_le(comb + 24U, body_hi);
        kira_dyld4_siphash24_128(boot_nonce, comb, sizeof(comb), out_lo, out_hi);
    }
}

/*
 * Contract: kira_dyld4_seal_ro_const
 *   requires:   seg_mem != NULL, seg_len > 0, boot_nonce != NULL, out_seal != NULL.
 *   ensures:    computes and stores immutable RO_CONST SipHash-2-4 128-bit seal.
 *   terminates: O(seg_len)
 *   effects:    writes *out_seal.
 */
int kira_dyld4_seal_ro_const(const uint8_t *seg_mem, size_t seg_len,
                             uint64_t segment_offset,
                             const uint8_t boot_nonce[16],
                             uint32_t fixups_applied,
                             uint32_t auth_slots_verified,
                             kira_dyld4_ro_const_seal_t *out_seal) {
    if (out_seal != NULL) {
        memset(out_seal, 0, sizeof(*out_seal));
    }
    if (seg_mem == NULL || seg_len == 0U || boot_nonce == NULL || out_seal == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    out_seal->segment_offset      = segment_offset;
    out_seal->segment_size        = (uint64_t)seg_len;
    out_seal->fixups_applied      = fixups_applied;
    out_seal->auth_slots_verified = auth_slots_verified;
    kira_dyld4_ro_const_mac(seg_mem, seg_len, segment_offset,
                            fixups_applied, auth_slots_verified,
                            boot_nonce, &out_seal->digest_lo, &out_seal->digest_hi);
    out_seal->sealed = true;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_verify_ro_const_seal
 *   requires:   seg_mem != NULL, seg_len > 0, boot_nonce != NULL, seal != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff seal->sealed and 128-bit MAC matches.
 *   terminates: O(seg_len)
 *   effects:    none (pure)
 */
int kira_dyld4_verify_ro_const_seal(const uint8_t *seg_mem, size_t seg_len,
                                    const uint8_t boot_nonce[16],
                                    const kira_dyld4_ro_const_seal_t *seal) {
    uint64_t exp_lo = 0ULL, exp_hi = 0ULL;
    uint64_t diff;

    if (seg_mem == NULL || seg_len == 0U || boot_nonce == NULL || seal == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!seal->sealed || (uint64_t)seg_len != seal->segment_size) {
        return KIRA_DYLD4_ERR_CLOSURE;
    }

    kira_dyld4_ro_const_mac(seg_mem, seg_len, seal->segment_offset,
                            seal->fixups_applied, seal->auth_slots_verified,
                            boot_nonce, &exp_lo, &exp_hi);
    diff = (exp_lo ^ seal->digest_lo) | (exp_hi ^ seal->digest_hi);
    return (diff == 0ULL) ? KIRA_DYLD4_OK : KIRA_DYLD4_ERR_CLOSURE;
}

/*
 * Contract: kira_dyld4_compute_pac_tuple_mac
 *   requires:   boot_nonce != NULL, out_lo != NULL, out_hi != NULL.
 *   ensures:    computes SipHash-2-4 128-bit MAC over (key, addr_div, diversity,
 *               slot_va, target_va).
 *   terminates: O(1)
 *   effects:    writes *out_lo and *out_hi.
 */
static void kira_dyld4_compute_pac_tuple_mac(const uint8_t boot_nonce[16],
                                             uint8_t key,
                                             bool addr_div,
                                             uint16_t diversity,
                                             uint64_t slot_va,
                                             uint64_t target_va,
                                             uint64_t *out_lo,
                                             uint64_t *out_hi) {
    uint8_t msg[20];
    msg[0] = key;
    msg[1] = addr_div ? 1U : 0U;
    kira_dyld4_write_u16_le(msg + 2U, diversity);
    kira_dyld4_write_u64_le(msg + 4U, addr_div ? slot_va : 0ULL);
    kira_dyld4_write_u64_le(msg + 12U, target_va);
    kira_dyld4_siphash24_128(boot_nonce, msg, sizeof(msg), out_lo, out_hi);
}

/*
 * Contract: kira_dyld4_pac_tuple_digest
 *   requires:   boot_nonce != NULL, dec != NULL, out_tuple != NULL.
 *   ensures:    populates *out_tuple with authenticated PAC tuple MAC when
 *               dec->is_auth && dec->key <= 3.
 *   terminates: O(1)
 *   effects:    writes *out_tuple.
 */
int kira_dyld4_pac_tuple_digest(const uint8_t boot_nonce[16],
                                const kira_dyld4_decoded_ptr_t *dec,
                                uint64_t slot_va,
                                uint64_t resolved_target_va,
                                kira_dyld4_pac_tuple_t *out_tuple) {
    if (out_tuple != NULL) {
        memset(out_tuple, 0, sizeof(*out_tuple));
    }
    if (boot_nonce == NULL || dec == NULL || out_tuple == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!dec->is_auth || dec->key > 3U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    out_tuple->key       = dec->key;
    out_tuple->addr_div  = dec->addr_div;
    out_tuple->diversity = dec->diversity;
    out_tuple->slot_va   = dec->addr_div ? slot_va : 0ULL;
    out_tuple->target_va = resolved_target_va;
    kira_dyld4_compute_pac_tuple_mac(boot_nonce,
                                     out_tuple->key,
                                     out_tuple->addr_div,
                                     out_tuple->diversity,
                                     out_tuple->slot_va,
                                     out_tuple->target_va,
                                     &out_tuple->digest_lo,
                                     &out_tuple->digest_hi);
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_pac_tuple_verify
 *   requires:   boot_nonce != NULL, tuple != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff tuple->key <= 3 and 128-bit MAC matches.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_dyld4_pac_tuple_verify(const uint8_t boot_nonce[16],
                                const kira_dyld4_pac_tuple_t *tuple) {
    uint64_t exp_lo = 0ULL, exp_hi = 0ULL;
    uint64_t diff;

    if (boot_nonce == NULL || tuple == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (tuple->key > 3U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    kira_dyld4_compute_pac_tuple_mac(boot_nonce,
                                     tuple->key,
                                     tuple->addr_div,
                                     tuple->diversity,
                                     tuple->slot_va,
                                     tuple->target_va,
                                     &exp_lo,
                                     &exp_hi);
    diff = (exp_lo ^ tuple->digest_lo) | (exp_hi ^ tuple->digest_hi);
    return (diff == 0ULL) ? KIRA_DYLD4_OK : KIRA_DYLD4_ERR_CLOSURE;
}


/*
 * Contract: kira_dyld4_read_uleb128
 *   requires:   buf != NULL when len > 0, io_off != NULL, out_val != NULL.
 *   ensures:    on KIRA_DYLD4_OK, decodes <= 10-byte ULEB128 into *out_val without
 *               64-bit shift overflow and advances *io_off; on error, *out_val == 0
 *               and *io_off is unchanged.
 *   terminates: O(1) bounded by KIRA_DYLD4_ULEB128_MAX_BYTES (10).
 *   effects:    writes *out_val and *io_off.
 */
int kira_dyld4_read_uleb128(const uint8_t *buf, size_t len,
                            size_t *io_off, uint64_t *out_val) {
    size_t pos;
    uint64_t result = 0ULL;
    unsigned int shift = 0U;
    unsigned int i;

    if (out_val != NULL) {
        *out_val = 0ULL;
    }
    if (buf == NULL || io_off == NULL || out_val == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    pos = *io_off;
    if (pos >= len) {
        return KIRA_DYLD4_ERR_TRUNCATED;
    }

    for (i = 0U; i < KIRA_DYLD4_ULEB128_MAX_BYTES; i++) {
        uint8_t byte;
        if (pos >= len) {
            return KIRA_DYLD4_ERR_TRUNCATED;
        }
        byte = buf[pos++];
        if (i == (KIRA_DYLD4_ULEB128_MAX_BYTES - 1U) && (byte & 0xFEU) != 0U) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        result |= ((uint64_t)(byte & 0x7FU)) << shift;
        if ((byte & 0x80U) == 0U) {
            *io_off = pos;
            *out_val = result;
            return KIRA_DYLD4_OK;
        }
        shift += 7U;
    }

    return KIRA_DYLD4_ERR_OVERFLOW;
}

/*
 * Contract: kira_dyld4_decode_export_terminal
 *   requires:   trie != NULL, term_start <= term_end <= trie_len, out_info != NULL.
 *   ensures:    decodes flags, address/resolver/reexport metadata within [term_start, term_end).
 *   terminates: O(term_end - term_start)
 *   effects:    writes *out_info.
 */
static int kira_dyld4_decode_export_terminal(const uint8_t *trie,
                                             size_t term_start,
                                             size_t term_end,
                                             kira_dyld4_export_info_t *out_info) {
    kira_dyld4_export_info_t info;
    size_t pos = term_start;
    uint64_t flags = 0ULL;
    uint64_t kind;
    int rc;

    if (trie == NULL || out_info == NULL || term_start > term_end) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(&info, 0, sizeof(info));
    memset(out_info, 0, sizeof(*out_info));

    rc = kira_dyld4_read_uleb128(trie, term_end, &pos, &flags);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    if ((flags & ~KIRA_DYLD4_EXPORT_VALID_FLAGS_MASK) != 0ULL) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    kind = flags & KIRA_DYLD4_EXPORT_KIND_MASK;
    if (kind > KIRA_DYLD4_EXPORT_KIND_ABSOLUTE) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if ((flags & KIRA_DYLD4_EXPORT_REEXPORT) != 0ULL &&
        (flags & KIRA_DYLD4_EXPORT_STUB_AND_RESOLVER) != 0ULL) {
        return KIRA_DYLD4_ERR_FORMAT;
    }

    info.flags = flags;
    info.is_weak = (flags & KIRA_DYLD4_EXPORT_WEAK_DEFINITION) != 0ULL;

    if ((flags & KIRA_DYLD4_EXPORT_REEXPORT) != 0ULL) {
        const void *nul;
        size_t avail;
        size_t name_len;

        info.is_reexport = true;
        rc = kira_dyld4_read_uleb128(trie, term_end, &pos, &info.reexport_ordinal);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        if (pos >= term_end) {
            return KIRA_DYLD4_ERR_TRUNCATED;
        }
        avail = term_end - pos;
        nul = memchr(trie + pos, '\0', avail);
        if (nul == NULL) {
            return KIRA_DYLD4_ERR_TRUNCATED;
        }
        name_len = (size_t)((const uint8_t *)nul - (trie + pos));
        if (name_len >= sizeof(info.import_name)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if (name_len > 0U) {
            memcpy(info.import_name, trie + pos, name_len);
        }
        info.import_name[name_len] = '\0';
    } else if ((flags & KIRA_DYLD4_EXPORT_STUB_AND_RESOLVER) != 0ULL) {
        info.has_resolver = true;
        rc = kira_dyld4_read_uleb128(trie, term_end, &pos, &info.address);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        rc = kira_dyld4_read_uleb128(trie, term_end, &pos, &info.resolver_offset);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    } else {
        rc = kira_dyld4_read_uleb128(trie, term_end, &pos, &info.address);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
    }

    *out_info = info;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_exports_trie_lookup
 *   requires:   trie != NULL, trie_len > 0, symbol_name != NULL, out_info != NULL.
 *   ensures:    iteratively walks exports trie with cycle detection and bounded
 *               ULEB128 decoding; returns KIRA_DYLD4_OK iff symbol is exported.
 *   terminates: bounded by KIRA_DYLD4_MAX_TRIE_DEPTH (256) and trie_len.
 *   effects:    writes *out_info.
 */
int kira_dyld4_exports_trie_lookup(const uint8_t *trie, size_t trie_len,
                                   const char *symbol_name,
                                   kira_dyld4_export_info_t *out_info) {
    uint32_t visited_path[KIRA_DYLD4_MAX_TRIE_DEPTH];
    size_t cur_off = 0U;
    size_t sym_pos = 0U;
    size_t sym_len;
    uint32_t depth = 0U;

    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (trie == NULL || trie_len == 0U || symbol_name == NULL || out_info == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    sym_len = kira_dyld4_bounded_strlen(symbol_name, KIRA_DYLD4_MAX_PATH + 1U);
    if (sym_len == 0U || sym_len > KIRA_DYLD4_MAX_PATH) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    while (depth < KIRA_DYLD4_MAX_TRIE_DEPTH) {
        size_t pos = cur_off;
        uint64_t terminal_size = 0ULL;
        size_t term_end;
        uint8_t child_count;
        uint8_t c;
        bool matched_child = false;
        int rc;

        visited_path[depth] = (uint32_t)cur_off;
        rc = kira_dyld4_read_uleb128(trie, trie_len, &pos, &terminal_size);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        if (terminal_size > (uint64_t)(trie_len - pos)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        term_end = pos + (size_t)terminal_size;

        if (sym_pos == sym_len) {
            if (terminal_size == 0ULL) {
                return KIRA_DYLD4_ERR_UNRESOLVED;
            }
            return kira_dyld4_decode_export_terminal(trie, pos, term_end, out_info);
        }

        pos = term_end;
        if (pos >= trie_len) {
            return KIRA_DYLD4_ERR_UNRESOLVED;
        }
        child_count = trie[pos++];
        for (c = 0U; c < child_count; c++) {
            const void *nul;
            size_t avail;
            size_t edge_len;
            const char *edge_str;
            uint64_t child_off_u64 = 0ULL;
            size_t child_off;
            uint32_t v;

            if (pos >= trie_len) {
                return KIRA_DYLD4_ERR_TRUNCATED;
            }
            avail = trie_len - pos;
            nul = memchr(trie + pos, '\0', avail);
            if (nul == NULL) {
                return KIRA_DYLD4_ERR_TRUNCATED;
            }
            edge_str = (const char *)(trie + pos);
            edge_len = (size_t)((const uint8_t *)nul - (trie + pos));
            pos += edge_len + 1U;

            rc = kira_dyld4_read_uleb128(trie, trie_len, &pos, &child_off_u64);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
            if (edge_len == 0U) {
                return KIRA_DYLD4_ERR_FORMAT;
            }
            if (child_off_u64 >= (uint64_t)trie_len ||
                child_off_u64 > (uint64_t)UINT32_MAX) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            child_off = (size_t)child_off_u64;
            if (child_off == cur_off) {
                return KIRA_DYLD4_ERR_CHAIN_CYCLE;
            }
            for (v = 0U; v <= depth; v++) {
                if ((size_t)visited_path[v] == child_off) {
                    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
                }
            }

            if (edge_len <= (sym_len - sym_pos) &&
                memcmp(symbol_name + sym_pos, edge_str, edge_len) == 0) {
                sym_pos += edge_len;
                cur_off = child_off;
                depth++;
                matched_child = true;
                break;
            }
        }

        if (!matched_child) {
            return KIRA_DYLD4_ERR_UNRESOLVED;
        }
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

/*
 * Contract: kira_dyld4_exports_trie_resolve_addr
 *   requires:   trie != NULL, trie_len > 0, symbol_name != NULL, out_addr != NULL.
 *   ensures:    resolves non-reexport export address with image_size bounds and
 *               uint64_t slide addition overflow checks.
 *   terminates: bounded by KIRA_DYLD4_MAX_TRIE_DEPTH and trie_len.
 *   effects:    writes *out_addr and optional *out_info.
 */
int kira_dyld4_exports_trie_resolve_addr(const uint8_t *trie, size_t trie_len,
                                         const char *symbol_name,
                                         uint64_t image_base_vmaddr,
                                         uint64_t image_size,
                                         uint64_t slide,
                                         kira_dyld4_export_info_t *out_info,
                                         uint64_t *out_addr) {
    kira_dyld4_export_info_t info;
    uint64_t kind;
    uint64_t addr = 0ULL;
    int rc;

    if (out_addr != NULL) {
        *out_addr = 0ULL;
    }
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
    }
    if (trie == NULL || trie_len == 0U || symbol_name == NULL || out_addr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    rc = kira_dyld4_exports_trie_lookup(trie, trie_len, symbol_name, &info);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    if (info.is_reexport) {
        if (out_info != NULL) {
            *out_info = info;
        }
        return KIRA_DYLD4_ERR_UNRESOLVED;
    }

    kind = info.flags & KIRA_DYLD4_EXPORT_KIND_MASK;
    if (kind == KIRA_DYLD4_EXPORT_KIND_ABSOLUTE) {
        addr = info.address;
    } else {
        if (image_size > 0ULL && info.address >= image_size) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if (slide > UINT64_MAX - image_base_vmaddr) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        addr = image_base_vmaddr + slide;
        if (info.address > UINT64_MAX - addr) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        addr += info.address;
    }

    if (out_info != NULL) {
        *out_info = info;
    }
    *out_addr = addr;
    return KIRA_DYLD4_OK;
}

typedef struct {
    size_t   edge_off;
    uint32_t node_offset;
    uint16_t edge_len;
    uint16_t prefix_len;
    uint16_t depth;
} kira_dyld4_trie_frame_t;

/*
 * Contract: kira_dyld4_exports_trie_table_build
 *   requires:   trie != NULL, trie_len > 0, out_table != NULL.
 *   ensures:    iteratively traverses exports trie with cycle detection, validates
 *               all reachable nodes, reconstructs symbol names, and materializes
 *               entries into a 2 MiB MADV_HUGEPAGE-capable arena (no 4 MiB cap).
 *   terminates: bounded by trie_len and min(max_exports, KIRA_DYLD4_MAX_EXPORTS).
 *   effects:    allocates out_table->arena and temporary DFS/visited arenas; writes *out_table.
 */
int kira_dyld4_exports_trie_table_build(const uint8_t *trie, size_t trie_len,
                                        uint32_t max_exports,
                                        kira_dyld4_export_table_t *out_table) {
    uint32_t cap;
    size_t entries_bytes;
    size_t visited_bytes;
    size_t stack_cap;
    size_t stack_bytes;
    kira_huge_buf_t visited_arena;
    kira_huge_buf_t stack_arena;
    uint8_t *visited_bits;
    kira_dyld4_trie_frame_t *dfs;
    size_t sp = 0U;
    uint32_t count = 0U;
    char cur_name[KIRA_DYLD4_MAX_EXPORT_NAME];

    if (out_table != NULL) {
        memset(out_table, 0, sizeof(*out_table));
    }
    if (trie == NULL || trie_len == 0U || out_table == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    cap = (max_exports == 0U || max_exports > KIRA_DYLD4_MAX_EXPORTS)
              ? KIRA_DYLD4_MAX_EXPORTS
              : max_exports;
    if ((size_t)cap > trie_len) {
        cap = (uint32_t)trie_len;
    }
    if (cap == 0U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    _Static_assert((uint64_t)KIRA_DYLD4_MAX_EXPORTS <= (uint64_t)(SIZE_MAX / sizeof(kira_dyld4_export_entry_t)),
                   "KIRA_DYLD4_MAX_EXPORTS * sizeof(kira_dyld4_export_entry_t) overflows size_t");
    entries_bytes = (size_t)cap * sizeof(kira_dyld4_export_entry_t);
    if (!kira_huge_alloc(entries_bytes, true, &out_table->arena) ||
        !kira_huge_truss_buf_valid(&out_table->arena, entries_bytes)) {
        kira_huge_free(&out_table->arena);
        return KIRA_DYLD4_ERR_NOMEM;
    }

    if (trie_len > SIZE_MAX - 7U) {
        kira_huge_free(&out_table->arena);
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    visited_bytes = (trie_len + 7U) / 8U;
    if (visited_bytes == 0U) {
        visited_bytes = 1U;
    }
    memset(&visited_arena, 0, sizeof(visited_arena));
    if (!kira_huge_alloc(visited_bytes, true, &visited_arena) ||
        !kira_huge_truss_buf_valid(&visited_arena, visited_bytes)) {
        kira_huge_free(&visited_arena);
        kira_huge_free(&out_table->arena);
        return KIRA_DYLD4_ERR_NOMEM;
    }

    stack_cap = (trie_len < 4096U) ? 4096U : trie_len;
    if (stack_cap > KIRA_DYLD4_MAX_EXPORTS) {
        stack_cap = KIRA_DYLD4_MAX_EXPORTS;
    }
    if (stack_cap > SIZE_MAX / sizeof(kira_dyld4_trie_frame_t)) {
        kira_huge_free(&visited_arena);
        kira_huge_free(&out_table->arena);
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    stack_bytes = stack_cap * sizeof(kira_dyld4_trie_frame_t);
    memset(&stack_arena, 0, sizeof(stack_arena));
    if (!kira_huge_alloc(stack_bytes, false, &stack_arena) ||
        !kira_huge_truss_buf_valid(&stack_arena, stack_bytes)) {
        kira_huge_free(&stack_arena);
        kira_huge_free(&visited_arena);
        kira_huge_free(&out_table->arena);
        return KIRA_DYLD4_ERR_NOMEM;
    }

    out_table->entries = (kira_dyld4_export_entry_t *)out_table->arena.ptr;
    out_table->uses_hugepage = (out_table->arena.mapped_len >= KIRA_HUGEPAGE_SIZE);
    visited_bits = (uint8_t *)visited_arena.ptr;
    dfs = (kira_dyld4_trie_frame_t *)stack_arena.ptr;
    memset(cur_name, 0, sizeof(cur_name));

    dfs[sp].edge_off = 0U;
    dfs[sp].node_offset = 0U;
    dfs[sp].edge_len = 0U;
    dfs[sp].prefix_len = 0U;
    dfs[sp].depth = 0U;
    sp++;

    while (sp > 0U) {
        kira_dyld4_trie_frame_t frame = dfs[--sp];
        size_t pos = (size_t)frame.node_offset;
        uint64_t terminal_size = 0ULL;
        size_t term_end;
        uint8_t child_count;
        uint8_t c;
        int rc;

        if (frame.edge_len > 0U) {
            size_t base_len = (size_t)(frame.prefix_len - frame.edge_len);
            memcpy(cur_name + base_len, trie + frame.edge_off, frame.edge_len);
        }
        cur_name[frame.prefix_len] = '\0';

        if (pos >= trie_len) {
            kira_huge_free(&stack_arena);
            kira_huge_free(&visited_arena);
            kira_dyld4_exports_trie_table_free(out_table);
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if ((visited_bits[pos >> 3] & (uint8_t)(1U << (pos & 7U))) != 0U) {
            kira_huge_free(&stack_arena);
            kira_huge_free(&visited_arena);
            kira_dyld4_exports_trie_table_free(out_table);
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        visited_bits[pos >> 3] |= (uint8_t)(1U << (pos & 7U));

        rc = kira_dyld4_read_uleb128(trie, trie_len, &pos, &terminal_size);
        if (rc != KIRA_DYLD4_OK) {
            kira_huge_free(&stack_arena);
            kira_huge_free(&visited_arena);
            kira_dyld4_exports_trie_table_free(out_table);
            return rc;
        }
        if (terminal_size > (uint64_t)(trie_len - pos)) {
            kira_huge_free(&stack_arena);
            kira_huge_free(&visited_arena);
            kira_dyld4_exports_trie_table_free(out_table);
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        term_end = pos + (size_t)terminal_size;

        if (terminal_size > 0ULL) {
            kira_dyld4_export_info_t info;
            if (count >= cap) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            rc = kira_dyld4_decode_export_terminal(trie, pos, term_end, &info);
            if (rc != KIRA_DYLD4_OK) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return rc;
            }
            out_table->entries[count].node_offset = frame.node_offset;
            out_table->entries[count].info = info;
            if (frame.prefix_len > 0U) {
                memcpy(out_table->entries[count].symbol_name, cur_name, frame.prefix_len);
            }
            out_table->entries[count].symbol_name[frame.prefix_len] = '\0';
            count++;
        }

        pos = term_end;
        if (pos >= trie_len) {
            continue;
        }
        child_count = trie[pos++];
        for (c = 0U; c < child_count; c++) {
            const void *nul;
            size_t avail;
            size_t edge_off;
            size_t edge_len;
            uint64_t child_off = 0ULL;

            if (pos >= trie_len) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return KIRA_DYLD4_ERR_TRUNCATED;
            }
            avail = trie_len - pos;
            nul = memchr(trie + pos, '\0', avail);
            if (nul == NULL) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return KIRA_DYLD4_ERR_TRUNCATED;
            }
            edge_off = pos;
            edge_len = (size_t)((const uint8_t *)nul - (trie + pos));
            if (edge_len == 0U ||
                (size_t)frame.prefix_len + edge_len >= KIRA_DYLD4_MAX_EXPORT_NAME) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            pos += edge_len + 1U;
            rc = kira_dyld4_read_uleb128(trie, trie_len, &pos, &child_off);
            if (rc != KIRA_DYLD4_OK) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return rc;
            }
            if (child_off >= (uint64_t)trie_len || child_off > (uint64_t)UINT32_MAX) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            if (frame.depth + 1U >= KIRA_DYLD4_MAX_TRIE_DEPTH || sp >= stack_cap) {
                kira_huge_free(&stack_arena);
                kira_huge_free(&visited_arena);
                kira_dyld4_exports_trie_table_free(out_table);
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            dfs[sp].edge_off = edge_off;
            dfs[sp].node_offset = (uint32_t)child_off;
            dfs[sp].edge_len = (uint16_t)edge_len;
            dfs[sp].prefix_len = (uint16_t)(frame.prefix_len + edge_len);
            dfs[sp].depth = (uint16_t)(frame.depth + 1U);
            sp++;
        }
    }

    kira_huge_free(&stack_arena);
    kira_huge_free(&visited_arena);
    out_table->count = count;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_exports_trie_table_free
 *   requires:   none (NULL-safe).
 *   ensures:    frees export table arena and zeroes *table.
 *   terminates: O(1)
 *   effects:    releases table->arena.
 */
void kira_dyld4_exports_trie_table_free(kira_dyld4_export_table_t *table) {
    if (table == NULL) {
        return;
    }
    kira_huge_free(&table->arena);
    memset(table, 0, sizeof(*table));
}

#ifndef KIRA_TRUSS_APPLE_PROOF_DEFINED
#define KIRA_TRUSS_APPLE_PROOF_DEFINED 1
typedef struct kira_truss_apple_proof {
    uint32_t magic;
    uint16_t version;
    uint16_t domain;
    uint32_t item_count;
    uint32_t reserved;
    uint64_t flags_mask;
    uint64_t digest_lo;
    uint64_t digest_hi;
} kira_truss_apple_proof_t;
#endif

#define KIRA_TRUSS_APPLE_MAGIC 0x4B525031U
#define KIRA_TRUSS_APPLE_VER   1U
#define KIRA_TRUSS_DOM_FIXUPS  3U

/*
 * Contract: kira_dyld4_proof_fnv1a
 *   requires:   none
 *   ensures:    returns deterministic FNV-1a 64-bit hash update for val.
 *   terminates: O(1) (8 byte steps)
 *   effects:    none (pure)
 */
static uint64_t kira_dyld4_proof_fnv1a(uint64_t h, uint64_t val) {
    for (uint32_t i = 0U; i < 8U; i++) {
        h ^= (uint64_t)((val >> (i * 8U)) & 0xFFULL);
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_dyld4_emit_proof
 *   requires:   report != NULL, out_proof != NULL, (seal_count == 0 || seals != NULL).
 *   ensures:    on KIRA_DYLD4_OK, *out_proof holds a deterministic replayable
 *               proof record over fixup application report and RO_CONST seals.
 *   terminates: O(seal_count)
 *   effects:    writes *out_proof.
 */
static int kira_dyld4_emit_proof(const kira_dyld4_fixup_report_t *report,
                                 const kira_dyld4_ro_const_seal_t *seals,
                                 uint32_t seal_count,
                                 kira_truss_apple_proof_t *out_proof) {
    if (!report || !out_proof || (seal_count > 0U && !seals)) {
        return KIRA_DYLD4_ERR_ARG;
    }
    uint64_t h_lo = 14695981039346656037ULL;
    uint64_t h_hi = 0x9E3779B97F4A7C15ULL;

    h_lo = kira_dyld4_proof_fnv1a(h_lo, (uint64_t)report->segments_patched);
    h_lo = kira_dyld4_proof_fnv1a(h_lo, (uint64_t)report->fixups_applied);
    h_lo = kira_dyld4_proof_fnv1a(h_lo, (uint64_t)report->auth_slots_verified);
    h_hi = kira_dyld4_proof_fnv1a(h_hi, (uint64_t)report->ro_const_sealed_count);
    h_hi = kira_dyld4_proof_fnv1a(h_hi, (uint64_t)seal_count);

    for (uint32_t i = 0U; i < seal_count; i++) {
        h_lo = kira_dyld4_proof_fnv1a(h_lo, seals[i].digest_lo);
        h_hi = kira_dyld4_proof_fnv1a(h_hi, seals[i].digest_hi);
    }

    out_proof->magic      = KIRA_TRUSS_APPLE_MAGIC;
    out_proof->version    = KIRA_TRUSS_APPLE_VER;
    out_proof->domain     = KIRA_TRUSS_DOM_FIXUPS;
    out_proof->item_count = report->fixups_applied;
    out_proof->reserved   = 0U;
    out_proof->flags_mask = ((uint64_t)report->auth_slots_verified << 32) |
                            (uint64_t)report->ro_const_sealed_count;
    out_proof->digest_lo  = h_lo;
    out_proof->digest_hi  = h_hi;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_verify_proof
 *   requires:   report != NULL, proof != NULL, (seal_count == 0 || seals != NULL).
 *   ensures:    returns KIRA_DYLD4_OK iff proof matches recomputed deterministic digest.
 *   terminates: O(seal_count)
 *   effects:    none (pure)
 */
static int kira_dyld4_verify_proof(const kira_dyld4_fixup_report_t *report,
                                   const kira_dyld4_ro_const_seal_t *seals,
                                   uint32_t seal_count,
                                   const kira_truss_apple_proof_t *proof) {
    if (!report || !proof || (seal_count > 0U && !seals)) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (proof->magic != KIRA_TRUSS_APPLE_MAGIC ||
        proof->version != KIRA_TRUSS_APPLE_VER ||
        proof->domain != KIRA_TRUSS_DOM_FIXUPS) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    kira_truss_apple_proof_t expected;
    int rc = kira_dyld4_emit_proof(report, seals, seal_count, &expected);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    uint64_t diff = (expected.digest_lo ^ proof->digest_lo) |
                    (expected.digest_hi ^ proof->digest_hi) |
                    (expected.flags_mask ^ proof->flags_mask) |
                    (uint64_t)(expected.item_count ^ proof->item_count);
    return (diff == 0ULL) ? KIRA_DYLD4_OK : KIRA_DYLD4_ERR_FORMAT;
}

/*
 * Contract: kira_dyld4_u64_sub_range_ok
 *   requires:   none
 *   ensures:    returns true iff offset <= total_len and span <= total_len - offset,
 *               avoiding uint64_t addition wraparound and imposing no 4 MiB ceiling.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool kira_dyld4_u64_sub_range_ok(uint64_t total_len,
                                        uint64_t offset,
                                        uint64_t span) {
    if (offset > total_len) {
        return false;
    }
    return span <= (total_len - offset);
}

/*
 * Contract: kira_dyld4_validate_fixups_tables_bounds
 *   requires:   hdr != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff starts, imports, and symbols table bounds
 *               fit within fixups_len using subtraction-safe 64-bit arithmetic with
 *               no header overlap, no imports/starts/symbols overlap, and no 4 MiB cap.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int kira_dyld4_validate_fixups_tables_bounds(const kira_dyld4_fixups_hdr_t *hdr,
                                                    size_t fixups_len) {
    uint64_t total = (uint64_t)fixups_len;
    uint64_t entry_sz;
    uint64_t imports_bytes;
    uint64_t starts_off;
    uint64_t imports_off;
    uint64_t symbols_off;

    if (hdr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (hdr->fixups_version != KIRA_DYLD4_FIXUPS_VERSION_0) {
        return KIRA_DYLD4_ERR_VERSION;
    }
    entry_sz = (uint64_t)kira_dyld4_import_entry_size(hdr->imports_format);
    if (entry_sz == 0ULL || hdr->symbols_format != KIRA_DYLD4_SYMBOLS_UNCOMPRESSED) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (hdr->imports_count > KIRA_DYLD4_MAX_IMPORTS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if ((uint64_t)hdr->imports_count > UINT64_MAX / entry_sz) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    starts_off = (uint64_t)hdr->starts_offset;
    imports_off = (uint64_t)hdr->imports_offset;
    symbols_off = (uint64_t)hdr->symbols_offset;
    imports_bytes = (uint64_t)hdr->imports_count * entry_sz;

    if (starts_off < (uint64_t)KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        !kira_dyld4_u64_sub_range_ok(total, starts_off, 4ULL)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (imports_off < (uint64_t)KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        !kira_dyld4_u64_sub_range_ok(total, imports_off, imports_bytes)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (symbols_off < (uint64_t)KIRA_DYLD4_FIXUPS_HDR_SIZE ||
        !kira_dyld4_u64_sub_range_ok(total, symbols_off, 0ULL)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (hdr->imports_count > 0U) {
        if (imports_off <= symbols_off &&
            !kira_dyld4_u64_sub_range_ok(symbols_off, imports_off, imports_bytes)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if (starts_off < imports_off) {
            if (!kira_dyld4_u64_sub_range_ok(imports_off, starts_off, 4ULL)) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }
        } else if (!kira_dyld4_u64_sub_range_ok(starts_off, imports_off, imports_bytes)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
    }
    if (symbols_off >= starts_off && (symbols_off - starts_off) < 4ULL) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_validate_chain_stride_bounds
 *   requires:   out_next_off != NULL.
 *   ensures:    on KIRA_DYLD4_OK, cur_off has >= 8B in region_size and either
 *               next_raw == 0 (*out_next_off == 0) or *out_next_off is strictly
 *               greater than cur_off, stride-aligned, non-overlapping (>= 8B delta),
 *               and has >= 8B remaining in region_size. Rejects self-pointers,
 *               cycles, overlapping steps, and unsupported pointer formats.
 *   terminates: O(1)
 *   effects:    writes *out_next_off.
 */
static int kira_dyld4_validate_chain_stride_bounds(uint64_t cur_off,
                                                   uint64_t region_size,
                                                   kira_dyld4_ptr_format_t fmt,
                                                   uint32_t next_raw,
                                                   uint64_t *out_next_off) {
    uint64_t stride;
    uint64_t delta;
    uint64_t next_off;

    if (out_next_off == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    *out_next_off = 0ULL;

    if (!kira_dyld4_u64_sub_range_ok(region_size, cur_off, 8ULL)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (fmt == KIRA_DYLD4_PTR_64 || fmt == KIRA_DYLD4_PTR_64_OFFSET) {
        stride = 4ULL;
    } else if (fmt == KIRA_DYLD4_PTR_ARM64E ||
               fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND ||
               fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND24) {
        stride = 8ULL;
    } else {
        return KIRA_DYLD4_ERR_FORMAT;
    }

    if ((cur_off % stride) != 0ULL) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (next_raw == 0U) {
        return KIRA_DYLD4_OK;
    }
    if ((uint64_t)next_raw > UINT64_MAX / stride) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    delta = (uint64_t)next_raw * stride;
    if (delta < 8ULL || (delta % stride) != 0ULL) {
        return KIRA_DYLD4_ERR_CHAIN_CYCLE;
    }
    if (!kira_dyld4_u64_sub_range_ok(region_size, cur_off, delta)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    next_off = cur_off + delta;
    if (next_off <= cur_off || !kira_dyld4_u64_sub_range_ok(region_size, next_off, 8ULL)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    *out_next_off = next_off;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_validate_rebase_arena_2m
 *   requires:   arena != NULL, min_bytes > 0.
 *   ensures:    returns KIRA_DYLD4_OK iff arena satisfies kira_huge_truss_buf_valid,
 *               [ptr, ptr + min_bytes) does not wrap, and when backed by an mmap
 *               mapping (or requiring >= 2 MiB), ptr is 2 MiB aligned with
 *               mapped_len a non-zero multiple of KIRA_HUGEPAGE_SIZE (no 4 MiB cap).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int kira_dyld4_validate_rebase_arena_2m(const kira_huge_buf_t *arena,
                                               size_t min_bytes) {
    if (arena == NULL || min_bytes == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_huge_truss_buf_valid(arena, min_bytes) ||
        !kira_huge_truss_range_valid(arena->ptr, min_bytes)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    if (arena->mapped_len > 0U || min_bytes >= KIRA_HUGEPAGE_SIZE) {
        if (!kira_huge_truss_is_aligned(arena->ptr, KIRA_HUGEPAGE_SIZE)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if (arena->mapped_len > 0U &&
            (arena->mapped_len < KIRA_HUGEPAGE_SIZE ||
             (arena->mapped_len % KIRA_HUGEPAGE_SIZE) != 0U)) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_chain_digest_fnv1a64
 *   requires:   region != NULL, out_digest != NULL, region[0..region_size) readable.
 *   ensures:    on KIRA_DYLD4_OK, writes a deterministic 0-float FNV-1a-64 digest
 *               over every decoded node in the chain starting at start_offset and
 *               terminating strictly within min(max_steps, KIRA_DYLD4_MAX_CHAIN_STEPS).
 *   terminates: bounded by min(max_steps, KIRA_DYLD4_MAX_CHAIN_STEPS)
 *   effects:    writes *out_digest and *out_nodes (when non-NULL).
 */
static int kira_dyld4_chain_digest_fnv1a64(const uint8_t *region,
                                           size_t region_size,
                                           size_t start_offset,
                                           kira_dyld4_ptr_format_t fmt,
                                           uint32_t max_imports,
                                           uint32_t max_steps,
                                           uint64_t *out_digest,
                                           uint32_t *out_nodes) {
    uint64_t cur = (uint64_t)start_offset;
    uint32_t steps = 0U;
    uint32_t limit = (max_steps == 0U || max_steps > KIRA_DYLD4_MAX_CHAIN_STEPS)
                         ? KIRA_DYLD4_MAX_CHAIN_STEPS
                         : max_steps;
    uint64_t h = 14695981039346656037ULL;

    if (out_digest == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    *out_digest = 0ULL;
    if (out_nodes != NULL) {
        *out_nodes = 0U;
    }
    if (region == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_dyld4_u64_sub_range_ok((uint64_t)region_size, cur, 8ULL)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    h = kira_dyld4_proof_fnv1a(h, (uint64_t)fmt);

    while (steps < limit) {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t raw = kira_dyld4_read_u64_le(region + (size_t)cur);
        uint64_t next_off = 0ULL;
        int rc = kira_dyld4_decode_ptr64(raw, fmt, (size_t)cur, region_size,
                                         max_imports, &dec);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        rc = kira_dyld4_validate_chain_stride_bounds(cur, (uint64_t)region_size,
                                                     fmt, dec.next_raw, &next_off);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }

        h = kira_dyld4_proof_fnv1a(h, cur);
        h = kira_dyld4_proof_fnv1a(h, raw);
        h = kira_dyld4_proof_fnv1a(
            h,
            ((uint64_t)(dec.is_bind ? 1U : 0U)) |
                ((uint64_t)(dec.is_auth ? 1U : 0U) << 1) |
                ((uint64_t)(dec.addr_div ? 1U : 0U) << 2) |
                ((uint64_t)dec.key << 4) |
                ((uint64_t)dec.high8 << 8) |
                ((uint64_t)dec.diversity << 16));
        h = kira_dyld4_proof_fnv1a(h, dec.is_bind ? (uint64_t)dec.ordinal : dec.target);
        h = kira_dyld4_proof_fnv1a(h, (uint64_t)dec.addend);
        steps++;

        if (!dec.has_next) {
            h = kira_dyld4_proof_fnv1a(h, (uint64_t)steps);
            *out_digest = h;
            if (out_nodes != NULL) {
                *out_nodes = steps;
            }
            return KIRA_DYLD4_OK;
        }
        if (next_off <= cur) {
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        cur = next_off;
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

/* -------------------------------------------------------------------------
 * 2 MiB HugePage RestrictedSids Arena, Monotonic TSYNC Seal & Fixup Digests
 * ------------------------------------------------------------------------- */

#ifndef LANDLOCK_RESTRICT_SELF_TSYNC
#define LANDLOCK_RESTRICT_SELF_TSYNC (1U << 0)
#endif

#define KIRA_DYLD4_L3_ARENA_MAGIC   0x44594C344C335331ULL
#define KIRA_DYLD4_L3_MAX_SIDS      16U

#define KIRA_DYLD4_L3_PERM_EXEC     (1U << 0)
#define KIRA_DYLD4_L3_PERM_READ     (1U << 1)
#define KIRA_DYLD4_L3_PERM_WRITE    (1U << 2)
#define KIRA_DYLD4_L3_PERM_REBASE   (1U << 3)
#define KIRA_DYLD4_L3_PERM_BIND     (1U << 4)
#define KIRA_DYLD4_L3_PERM_PAC_AUTH (1U << 5)

#define KIRA_DYLD4_L3_SEAL_MONO     (1U << 0)
#define KIRA_DYLD4_L3_SEAL_TSYNC_HW (1U << 1)
#define KIRA_DYLD4_L3_SEAL_TSYNC_SW (1U << 2)

typedef struct {
    uint64_t sid_hash;
    uint32_t access_mask;
    uint32_t flags;
} kira_dyld4_sid_entry_t;

typedef struct {
    uint64_t magic;
    uint32_t primary_count;
    uint32_t restricted_count;
    uint32_t effective_mask;
    uint32_t token_is_restricted;
    uint32_t seal_flags;
    uint32_t sealed;
    uint32_t digest_count;
    int8_t   guard_score_i8;
    uint8_t  reserved[3];
    uint64_t chain_digest;
} kira_dyld4_token_arena_hdr_t;

typedef struct {
    uint64_t slot_off;
    uint64_t target_or_ord;
    uint32_t flags;
    uint32_t effective_mask;
    int8_t   guard_score_i8;
    uint8_t  reserved[3];
    uint32_t reserved2;
    uint64_t digest;
} kira_dyld4_fixup_digest_rec_t;

typedef struct {
    kira_huge_buf_t                arena;
    kira_dyld4_token_arena_hdr_t  *hdr;
    kira_dyld4_sid_entry_t        *primary;
    kira_dyld4_sid_entry_t        *restricted;
    kira_dyld4_fixup_digest_rec_t *digests;
    size_t                         digest_cap;
} kira_dyld4_l3_sandbox_t;

_Static_assert(sizeof(kira_dyld4_token_arena_hdr_t) < 65536U,
               "kira_dyld4_token_arena_hdr_t >= 64 KiB");
_Static_assert(sizeof(kira_dyld4_l3_sandbox_t) < 65536U,
               "kira_dyld4_l3_sandbox_t >= 64 KiB");

/*
 * Contract: kira_dyld4_l3_dual_pass_intersect
 *   requires:   out_mask != NULL; primary[0..p_cnt) readable when p_cnt > 0;
 *               restricted[0..r_cnt) readable when r_cnt > 0.
 *   ensures:    computes monotonic dual-pass RestrictedSids intersection:
 *               Pass 1 unions primary access_mask; Pass 2 (when token_is_restricted)
 *               intersects with the union of restricted SIDs whose sid_hash matches
 *               a primary SID. Fails closed (*out_mask == 0) on empty/disjoint sets.
 *   terminates: O(p_cnt * r_cnt), bounded by KIRA_DYLD4_L3_MAX_SIDS^2.
 *   effects:    writes *out_mask.
 */
static int kira_dyld4_l3_dual_pass_intersect(const kira_dyld4_sid_entry_t *primary,
                                             uint32_t p_cnt,
                                             const kira_dyld4_sid_entry_t *restricted,
                                             uint32_t r_cnt,
                                             bool token_is_restricted,
                                             uint32_t *out_mask) {
    uint32_t pass1 = 0U;
    uint32_t pass2 = 0U;
    uint32_t i;
    uint32_t j;

    if (out_mask == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    *out_mask = 0U;

    if (p_cnt > KIRA_DYLD4_L3_MAX_SIDS || r_cnt > KIRA_DYLD4_L3_MAX_SIDS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if (p_cnt == 0U || primary == NULL) {
        return KIRA_DYLD4_OK;
    }

    /* Pass 1: aggregate primary token access mask */
    for (i = 0U; i < p_cnt; i++) {
        if (primary[i].sid_hash != 0ULL) {
            pass1 |= primary[i].access_mask;
        }
    }

    if (!token_is_restricted) {
        *out_mask = pass1;
        return KIRA_DYLD4_OK;
    }

    if (r_cnt == 0U || restricted == NULL) {
        /* Fail closed: restricted token without RestrictedSids grants nothing */
        *out_mask = 0U;
        return KIRA_DYLD4_OK;
    }

    /* Pass 2: intersect only SIDs present in both primary and restricted sets */
    for (i = 0U; i < r_cnt; i++) {
        if (restricted[i].sid_hash == 0ULL) {
            continue;
        }
        for (j = 0U; j < p_cnt; j++) {
            if (primary[j].sid_hash == restricted[i].sid_hash) {
                pass2 |= (primary[j].access_mask & restricted[i].access_mask);
                break;
            }
        }
    }

    *out_mask = pass1 & pass2;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_l3_guard_score_i8
 *   requires:   none
 *   ensures:    returns deterministic 0-float INT8 risk score clamped to [0, 127].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int8_t kira_dyld4_l3_guard_score_i8(uint32_t effective_mask,
                                           bool token_is_restricted,
                                           bool sealed,
                                           bool is_bind,
                                           bool is_auth) {
    int32_t score = 0;

    if (!sealed) {
        score += 24;
    }
    if (!token_is_restricted) {
        score += 20;
    }
    if ((effective_mask & (KIRA_DYLD4_L3_PERM_WRITE | KIRA_DYLD4_L3_PERM_EXEC)) ==
        (KIRA_DYLD4_L3_PERM_WRITE | KIRA_DYLD4_L3_PERM_EXEC)) {
        score += 48;
    }
    if (is_bind && !is_auth) {
        score += 18;
    }
    if (sealed && token_is_restricted && is_auth) {
        score -= 8;
    }
    if (score < 0) {
        score = 0;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_dyld4_l3_sandbox_free
 *   requires:   sb == NULL or points to kira_dyld4_l3_sandbox_t.
 *   ensures:    releases 2 MiB+ HugePage arena and zeroes *sb.
 *   terminates: O(1)
 *   effects:    unmaps/frees sb->arena and zeroes *sb if non-NULL.
 */
static void kira_dyld4_l3_sandbox_free(kira_dyld4_l3_sandbox_t *sb) {
    if (sb == NULL) {
        return;
    }
    kira_huge_free(&sb->arena);
    memset(sb, 0, sizeof(*sb));
}

/*
 * Contract: kira_dyld4_l3_sandbox_init
 *   requires:   sb != NULL; primary/restricted readable per counts.
 *   ensures:    on KIRA_DYLD4_OK, sb->arena is backed by >= 2 MiB (no 4 MiB cap),
 *               header magic and dual-pass RestrictedSids intersection are stored,
 *               and digest ring capacity fills the remainder of the arena.
 *   terminates: O(p_cnt * r_cnt)
 *   effects:    allocates HugePage arena via kira_huge_alloc_tier and initializes *sb.
 */
static int kira_dyld4_l3_sandbox_init(kira_dyld4_l3_sandbox_t *sb,
                                      size_t min_bytes,
                                      const kira_dyld4_sid_entry_t *primary,
                                      uint32_t p_cnt,
                                      const kira_dyld4_sid_entry_t *restricted,
                                      uint32_t r_cnt,
                                      bool token_is_restricted) {
    size_t alloc_bytes;
    size_t total_len;
    size_t hdr_bytes;
    size_t sids_bytes;
    size_t digests_off;
    uint32_t eff_mask = 0U;
    uint8_t *base;
    int rc;

    if (sb == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(sb, 0, sizeof(*sb));

    rc = kira_dyld4_l3_dual_pass_intersect(primary, p_cnt, restricted, r_cnt,
                                           token_is_restricted, &eff_mask);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }

    alloc_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    {
        kira_huge_alloc_meta_t meta;
        if (!kira_huge_alloc_tier_policy(alloc_bytes, KIRA_HUGE_TIER_2M, true,
                                         KIRA_HUGE_FORK_STRICT, &sb->arena, &meta) ||
            (sb->arena.mapped_len > 0U && (!meta.dontfork_ok || !meta.trim_verified))) {
            kira_dyld4_l3_sandbox_free(sb);
            return KIRA_DYLD4_ERR_NOMEM;
        }
    }
    if (kira_dyld4_validate_rebase_arena_2m(&sb->arena, alloc_bytes) != KIRA_DYLD4_OK) {
        kira_dyld4_l3_sandbox_free(sb);
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    total_len = (sb->arena.mapped_len > 0U) ? sb->arena.mapped_len : alloc_bytes;
    hdr_bytes = kira_huge_align_up(sizeof(kira_dyld4_token_arena_hdr_t), 16U);
    sids_bytes = (size_t)KIRA_DYLD4_L3_MAX_SIDS * sizeof(kira_dyld4_sid_entry_t);
    if (hdr_bytes == 0U || total_len < hdr_bytes + 2U * sids_bytes) {
        kira_dyld4_l3_sandbox_free(sb);
        return KIRA_DYLD4_ERR_NOMEM;
    }
    digests_off = kira_huge_align_up(hdr_bytes + 2U * sids_bytes, 16U);
    if (digests_off == 0U || digests_off >= total_len) {
        kira_dyld4_l3_sandbox_free(sb);
        return KIRA_DYLD4_ERR_NOMEM;
    }

    base = (uint8_t *)sb->arena.ptr;
    sb->hdr        = (kira_dyld4_token_arena_hdr_t *)base;
    sb->primary    = (kira_dyld4_sid_entry_t *)(base + hdr_bytes);
    sb->restricted = (kira_dyld4_sid_entry_t *)(base + hdr_bytes + sids_bytes);
    sb->digests    = (kira_dyld4_fixup_digest_rec_t *)(base + digests_off);
    sb->digest_cap = (total_len - digests_off) / sizeof(kira_dyld4_fixup_digest_rec_t);
    if (sb->digest_cap == 0U) {
        kira_dyld4_l3_sandbox_free(sb);
        return KIRA_DYLD4_ERR_NOMEM;
    }

    if (p_cnt > 0U && primary != NULL) {
        memcpy(sb->primary, primary, (size_t)p_cnt * sizeof(kira_dyld4_sid_entry_t));
    }
    if (r_cnt > 0U && restricted != NULL) {
        memcpy(sb->restricted, restricted, (size_t)r_cnt * sizeof(kira_dyld4_sid_entry_t));
    }

    sb->hdr->magic               = KIRA_DYLD4_L3_ARENA_MAGIC;
    sb->hdr->primary_count       = p_cnt;
    sb->hdr->restricted_count    = r_cnt;
    sb->hdr->effective_mask      = eff_mask;
    sb->hdr->token_is_restricted = token_is_restricted ? 1U : 0U;
    sb->hdr->seal_flags          = 0U;
    sb->hdr->sealed              = 0U;
    sb->hdr->digest_count        = 0U;
    sb->hdr->guard_score_i8      = kira_dyld4_l3_guard_score_i8(
                                       eff_mask, token_is_restricted, false, false, false);
    sb->hdr->chain_digest        = kira_dyld4_proof_fnv1a(14695981039346656037ULL,
                                                          (uint64_t)eff_mask);
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_l3_sandbox_seal_tsync
 *   requires:   sb != NULL and initialized with valid arena magic.
 *   ensures:    applies a monotonic seal; refuses downgrade if already sealed with
 *               strictly stronger flags. When require_hw_tsync is true and kernel
 *               LANDLOCK_RESTRICT_SELF_TSYNC is unavailable, fails closed with
 *               KIRA_DYLD4_ERR_POLICY; otherwise records KIRA_DYLD4_L3_SEAL_TSYNC_SW.
 *   terminates: O(1)
 *   effects:    updates sb->hdr->sealed, seal_flags, guard_score_i8, and chain_digest.
 */
static int kira_dyld4_l3_sandbox_seal_tsync(kira_dyld4_l3_sandbox_t *sb,
                                            int ruleset_fd,
                                            bool require_hw_tsync) {
    uint32_t new_flags = KIRA_DYLD4_L3_SEAL_MONO;

    if (sb == NULL || sb->hdr == NULL || sb->hdr->magic != KIRA_DYLD4_L3_ARENA_MAGIC) {
        return KIRA_DYLD4_ERR_ARG;
    }

    if (sb->hdr->sealed != 0U) {
        /* Monotonic: reject downgrading a hardware TSYNC seal to software-only */
        if ((sb->hdr->seal_flags & KIRA_DYLD4_L3_SEAL_TSYNC_HW) != 0U &&
            !require_hw_tsync) {
            return KIRA_DYLD4_ERR_POLICY;
        }
        return KIRA_DYLD4_OK;
    }

#if defined(__linux__) && defined(SYS_landlock_restrict_self)
    if (ruleset_fd >= 0) {
        long rc = syscall((long)SYS_landlock_restrict_self,
                          (long)ruleset_fd,
                          (unsigned long)LANDLOCK_RESTRICT_SELF_TSYNC);
        if (rc == 0L) {
            new_flags |= KIRA_DYLD4_L3_SEAL_TSYNC_HW;
        } else if (require_hw_tsync) {
            return KIRA_DYLD4_ERR_POLICY;
        } else {
            new_flags |= KIRA_DYLD4_L3_SEAL_TSYNC_SW;
        }
    } else if (require_hw_tsync) {
        return KIRA_DYLD4_ERR_POLICY;
    } else {
        new_flags |= KIRA_DYLD4_L3_SEAL_TSYNC_SW;
    }
#else
    (void)ruleset_fd;
    if (require_hw_tsync) {
        return KIRA_DYLD4_ERR_POLICY;
    }
    new_flags |= KIRA_DYLD4_L3_SEAL_TSYNC_SW;
#endif

    sb->hdr->seal_flags |= new_flags;
    sb->hdr->sealed      = 1U;
    sb->hdr->guard_score_i8 = kira_dyld4_l3_guard_score_i8(
        sb->hdr->effective_mask,
        sb->hdr->token_is_restricted != 0U,
        true, false, false);
    sb->hdr->chain_digest = kira_dyld4_proof_fnv1a(sb->hdr->chain_digest,
                                                   (uint64_t)sb->hdr->seal_flags);
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_l3_sandbox_record_fixup_digest
 *   requires:   sb != NULL and initialized; out_digest may be NULL.
 *   ensures:    fails closed (KIRA_DYLD4_ERR_POLICY) if required_mask is not a subset
 *               of sb->hdr->effective_mask; otherwise appends a chained FNV-1a-64
 *               fixup contract digest and updates 0-float INT8 guard_score_i8.
 *   terminates: O(1)
 *   effects:    appends digest record in 2 MiB arena and updates header digest/score.
 */
static int kira_dyld4_l3_sandbox_record_fixup_digest(kira_dyld4_l3_sandbox_t *sb,
                                                     uint64_t slot_off,
                                                     uint64_t target_or_ord,
                                                     uint32_t flags,
                                                     uint32_t required_mask,
                                                     bool is_bind,
                                                     bool is_auth,
                                                     uint64_t *out_digest) {
    uint64_t h;
    int8_t score;
    kira_dyld4_fixup_digest_rec_t *rec;

    if (out_digest != NULL) {
        *out_digest = 0ULL;
    }
    if (sb == NULL || sb->hdr == NULL || sb->digests == NULL ||
        sb->hdr->magic != KIRA_DYLD4_L3_ARENA_MAGIC) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if ((sb->hdr->effective_mask & required_mask) != required_mask) {
        return KIRA_DYLD4_ERR_POLICY;
    }
    if ((size_t)sb->hdr->digest_count >= sb->digest_cap) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    score = kira_dyld4_l3_guard_score_i8(sb->hdr->effective_mask,
                                         sb->hdr->token_is_restricted != 0U,
                                         sb->hdr->sealed != 0U,
                                         is_bind, is_auth);

    h = sb->hdr->chain_digest;
    h = kira_dyld4_proof_fnv1a(h, slot_off);
    h = kira_dyld4_proof_fnv1a(h, target_or_ord);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)flags);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)sb->hdr->effective_mask);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)sb->hdr->seal_flags);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)(uint8_t)score);

    rec = &sb->digests[sb->hdr->digest_count];
    rec->slot_off       = slot_off;
    rec->target_or_ord  = target_or_ord;
    rec->flags          = flags;
    rec->effective_mask = sb->hdr->effective_mask;
    rec->guard_score_i8 = score;
    rec->reserved[0]    = 0U;
    rec->reserved[1]    = 0U;
    rec->reserved[2]    = 0U;
    rec->reserved2      = 0U;
    rec->digest         = h;

    sb->hdr->digest_count++;
    sb->hdr->chain_digest = h;
    if (score > sb->hdr->guard_score_i8) {
        sb->hdr->guard_score_i8 = score;
    }
    if (out_digest != NULL) {
        *out_digest = h;
    }
    return KIRA_DYLD4_OK;
}

/* -------------------------------------------------------------------------
 * Hardened Multi-Segment Pointer-Chain Walker, Bind/Addend Bounds,
 * Post-Fixup __DATA_CONST RO Freeze Verification & Replayable Digest
 * ------------------------------------------------------------------------- */

typedef struct {
    uint64_t digest;
    uint32_t segments_walked;
    uint32_t chains_walked;
    uint32_t nodes_validated;
    uint32_t bind_nodes;
    uint32_t rebase_nodes;
    uint32_t auth_nodes;
    uint32_t ro_const_verified;
    int8_t   max_guard_score_i8;
    bool     arena_hugepage;
    bool     ro_const_frozen;
} kira_dyld4_multiseg_digest_t;

_Static_assert(sizeof(kira_dyld4_multiseg_digest_t) < 65536U,
               "kira_dyld4_multiseg_digest_t >= 64 KiB");

/*
 * Contract: kira_dyld4_bind_addend_checked
 *   requires:   hdr != NULL, out_resolved != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff ordinal < hdr->imports_count (failing
 *               closed even when imports_count == 0), symbols_offset + name_offset
 *               lies strictly within fixups_len, and sym_addr + import_addend +
 *               ptr_addend does not overflow or underflow uint64_t.
 *   terminates: O(1)
 *   effects:    writes *out_resolved (0 on error).
 */
static int kira_dyld4_bind_addend_checked(const kira_dyld4_fixups_hdr_t *hdr,
                                          size_t fixups_len,
                                          uint32_t ordinal,
                                          uint32_t name_offset,
                                          uint64_t sym_addr,
                                          int64_t import_addend,
                                          int64_t ptr_addend,
                                          uint64_t *out_resolved) {
    uint64_t val = 0ULL;
    int rc;

    if (out_resolved == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    *out_resolved = 0ULL;

    if (hdr == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (hdr->imports_count == 0U || ordinal >= hdr->imports_count) {
        return KIRA_DYLD4_ERR_ORDINAL;
    }
    if (!kira_dyld4_u64_sub_range_ok((uint64_t)fixups_len,
                                     (uint64_t)hdr->symbols_offset,
                                     (uint64_t)name_offset) ||
        ((uint64_t)fixups_len - (uint64_t)hdr->symbols_offset - (uint64_t)name_offset) == 0ULL) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    rc = kira_dyld4_add_signed_offset(sym_addr, import_addend, &val);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    rc = kira_dyld4_add_signed_offset(val, ptr_addend, &val);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    *out_resolved = val;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_verify_ro_const_freeze
 *   requires:   seg_mem != NULL, boot_nonce != NULL (16B), seal != NULL.
 *   ensures:    returns KIRA_DYLD4_OK iff seal->sealed is true, seg_len matches
 *               seal->segment_size, and the constant-time SipHash-2-4-128 MAC
 *               matches the __DATA_CONST segment bytes. Fails closed on unsealed
 *               segments (KIRA_DYLD4_ERR_POLICY) or tampering (KIRA_DYLD4_ERR_CLOSURE).
 *   terminates: O(seg_len)
 *   effects:    none (pure read-only verification).
 */
static int kira_dyld4_verify_ro_const_freeze(const uint8_t *seg_mem,
                                             size_t seg_len,
                                             const uint8_t boot_nonce[16],
                                             const kira_dyld4_ro_const_seal_t *seal) {
    if (seg_mem == NULL || boot_nonce == NULL || seal == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!seal->sealed) {
        return KIRA_DYLD4_ERR_POLICY;
    }
    if ((uint64_t)seg_len != seal->segment_size) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    return kira_dyld4_verify_ro_const_seal(seg_mem, seg_len, boot_nonce, seal);
}

/*
 * Contract: kira_dyld4_walk_chain_checked
 *   requires:   seg_mem != NULL, fixups_buf != NULL, hdr != NULL, io_digest != NULL,
 *               io_stats != NULL.
 *   ensures:    walks one chained pointer list starting at start_off with strict
 *               alignment, non-overlapping forward progression (delta >= 8B), cycle
 *               detection bounded by KIRA_DYLD4_MAX_CHAIN_STEPS, overflow-safe bind
 *               addend/ordinal checks, and rolling FNV-1a-64 contract digest updates.
 *               When sb != NULL, records each validated node into the 2 MiB+ arena.
 *   terminates: bounded by KIRA_DYLD4_MAX_CHAIN_STEPS.
 *   effects:    updates *io_digest, *io_stats, *out_last_off (if non-NULL), and
 *               optional *sb digest ring. Does not mutate seg_mem.
 */
static int kira_dyld4_walk_chain_checked(const uint8_t *seg_mem,
                                         size_t seg_len,
                                         size_t start_off,
                                         uint64_t image_base_vmaddr,
                                         uint64_t slide,
                                         uint32_t max_valid_pointer,
                                         const uint8_t *fixups_buf,
                                         size_t fixups_len,
                                         const kira_dyld4_fixups_hdr_t *hdr,
                                         kira_dyld4_ptr_format_t fmt,
                                         kira_dyld4_l3_sandbox_t *sb,
                                         uint64_t *io_digest,
                                         kira_dyld4_multiseg_digest_t *io_stats,
                                         size_t *out_last_off) {
    uint64_t cur = (uint64_t)start_off;
    uint32_t steps = 0U;

    if (out_last_off != NULL) {
        *out_last_off = start_off;
    }
    if (seg_mem == NULL || fixups_buf == NULL || hdr == NULL ||
        io_digest == NULL || io_stats == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_dyld4_u64_sub_range_ok((uint64_t)seg_len, cur, 8ULL)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    while (steps < KIRA_DYLD4_MAX_CHAIN_STEPS) {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t raw = kira_dyld4_read_u64_le(seg_mem + (size_t)cur);
        uint64_t next_off = 0ULL;
        uint64_t resolved_val = 0ULL;
        uint32_t req_perm = 0U;
        int8_t score_i8;
        int rc;

        rc = kira_dyld4_decode_ptr64(raw, fmt, (size_t)cur, seg_len,
                                     hdr->imports_count, &dec);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        rc = kira_dyld4_validate_chain_stride_bounds(cur, (uint64_t)seg_len,
                                                     fmt, dec.next_raw, &next_off);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }

        if (dec.is_bind) {
            kira_dyld4_import_t imp;
            rc = kira_dyld4_read_import(fixups_buf, fixups_len, hdr,
                                        dec.ordinal, &imp, NULL, 0U);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
            rc = kira_dyld4_bind_addend_checked(hdr, fixups_len, dec.ordinal,
                                                imp.name_offset,
                                                image_base_vmaddr,
                                                imp.addend, dec.addend,
                                                &resolved_val);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
            req_perm |= KIRA_DYLD4_L3_PERM_BIND;
            if (io_stats->bind_nodes == UINT32_MAX) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            io_stats->bind_nodes++;
        } else {
            if (max_valid_pointer != 0U && dec.target > (uint64_t)max_valid_pointer) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            if (dec.target > UINT64_MAX - image_base_vmaddr ||
                slide > UINT64_MAX - (image_base_vmaddr + dec.target)) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            resolved_val = image_base_vmaddr + dec.target + slide;
            req_perm |= KIRA_DYLD4_L3_PERM_REBASE;
            if (io_stats->rebase_nodes == UINT32_MAX) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            io_stats->rebase_nodes++;
        }

        if (dec.is_auth) {
            req_perm |= KIRA_DYLD4_L3_PERM_PAC_AUTH;
            if (io_stats->auth_nodes == UINT32_MAX) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            io_stats->auth_nodes++;
        }
        if (io_stats->nodes_validated == UINT32_MAX) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        io_stats->nodes_validated++;

        score_i8 = kira_dyld4_l3_guard_score_i8(
            (sb != NULL && sb->hdr != NULL) ? sb->hdr->effective_mask : req_perm,
            (sb != NULL && sb->hdr != NULL) ? (sb->hdr->token_is_restricted != 0U) : true,
            (sb != NULL && sb->hdr != NULL) ? (sb->hdr->sealed != 0U) : true,
            dec.is_bind, dec.is_auth);
        if (score_i8 > io_stats->max_guard_score_i8) {
            io_stats->max_guard_score_i8 = score_i8;
        }

        *io_digest = kira_dyld4_proof_fnv1a(*io_digest, cur);
        *io_digest = kira_dyld4_proof_fnv1a(*io_digest, raw);
        *io_digest = kira_dyld4_proof_fnv1a(*io_digest, resolved_val);
        *io_digest = kira_dyld4_proof_fnv1a(*io_digest, (uint64_t)(uint8_t)score_i8);

        if (sb != NULL) {
            uint64_t rec_digest = 0ULL;
            rc = kira_dyld4_l3_sandbox_record_fixup_digest(
                sb, cur, dec.is_bind ? (uint64_t)dec.ordinal : dec.target,
                req_perm, req_perm, dec.is_bind, dec.is_auth, &rec_digest);
            if (rc != KIRA_DYLD4_OK) {
                return rc;
            }
            *io_digest = kira_dyld4_proof_fnv1a(*io_digest, rec_digest);
        }

        steps++;
        if (!dec.has_next) {
            if (out_last_off != NULL) {
                *out_last_off = (size_t)cur;
            }
            return KIRA_DYLD4_OK;
        }
        if (next_off <= cur) {
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        cur = next_off;
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

/*
 * Contract: kira_dyld4_multiseg_verify_and_freeze
 *   requires:   segments != NULL, seg_count > 0, fixups_buf != NULL, out_digest != NULL.
 *   ensures:    validates LC_DYLD_CHAINED_FIXUPS tables with subtraction-safe 64-bit
 *               bounds (no 4 MiB cap), allocates a 2 MiB+ MADV_HUGEPAGE digest arena,
 *               walks all segments & pages rejecting cross-page chain overlap and
 *               cycles, verifies post-fixup __DATA_CONST RO freeze seals when
 *               boot_nonce != NULL and seals != NULL, and writes a deterministic
 *               replayable FNV-1a-64 contract digest into *out_digest.
 *   terminates: bounded by seg_count * page_count * KIRA_DYLD4_MAX_MULTI_PER_PAGE
 *               * KIRA_DYLD4_MAX_CHAIN_STEPS.
 *   effects:    allocates and frees temporary 2 MiB+ HugePage arena; writes *out_digest.
 */
static int kira_dyld4_multiseg_verify_and_freeze(
    const kira_dyld4_mapped_segment_t *segments,
    uint32_t seg_count,
    uint64_t image_base_vmaddr,
    uint64_t slide,
    const uint8_t *fixups_buf,
    size_t fixups_len,
    const uint8_t *boot_nonce,
    const kira_dyld4_ro_const_seal_t *seals,
    uint32_t seal_count,
    size_t arena_min_bytes,
    kira_dyld4_multiseg_digest_t *out_digest) {
    kira_dyld4_fixups_hdr_t hdr;
    kira_dyld4_l3_sandbox_t sb;
    kira_dyld4_multiseg_digest_t stats;
    uint32_t fixup_seg_count = 0U;
    uint32_t seal_idx = 0U;
    uint32_t s;
    uint64_t h = 14695981039346656037ULL;
    size_t min_arena;
    int rc;
    static const kira_dyld4_sid_entry_t k_verify_sids[1] = {
        { 0xD14D4F19ULL,
          KIRA_DYLD4_L3_PERM_READ | KIRA_DYLD4_L3_PERM_REBASE |
          KIRA_DYLD4_L3_PERM_BIND | KIRA_DYLD4_L3_PERM_PAC_AUTH,
          0U }
    };

    if (out_digest != NULL) {
        memset(out_digest, 0, sizeof(*out_digest));
    }
    if (segments == NULL || seg_count == 0U || fixups_buf == NULL || out_digest == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (seg_count > KIRA_DYLD4_MAX_SEGMENTS) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    if (slide > UINT64_MAX - image_base_vmaddr) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    memset(&stats, 0, sizeof(stats));
    memset(&sb, 0, sizeof(sb));

    rc = kira_dyld4_parse_fixups_header(fixups_buf, fixups_len, &hdr);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    rc = kira_dyld4_validate_fixups_tables_bounds(&hdr, fixups_len);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    rc = kira_dyld4_parse_starts_in_image(fixups_buf, fixups_len, &hdr, &fixup_seg_count);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    if (fixup_seg_count > seg_count) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    min_arena = (arena_min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : arena_min_bytes;
    rc = kira_dyld4_l3_sandbox_init(&sb, min_arena,
                                    k_verify_sids, 1U, k_verify_sids, 1U, true);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    rc = kira_dyld4_l3_sandbox_seal_tsync(&sb, -1, false);
    if (rc != KIRA_DYLD4_OK) {
        kira_dyld4_l3_sandbox_free(&sb);
        return rc;
    }
    stats.arena_hugepage = (sb.arena.mapped_len >= KIRA_HUGEPAGE_SIZE) &&
                           kira_huge_truss_is_aligned(sb.arena.ptr, KIRA_HUGEPAGE_SIZE);

    h = kira_dyld4_proof_fnv1a(h, image_base_vmaddr);
    h = kira_dyld4_proof_fnv1a(h, slide);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)fixup_seg_count);

    for (s = 0U; s < fixup_seg_count; s++) {
        kira_dyld4_seg_starts_t seg_starts;
        uint32_t p;
        size_t prev_page_chain_end = 0U;
        bool has_prev_chain = false;

        if (segments[s].seg_mem == NULL || segments[s].seg_len == 0U) {
            kira_dyld4_l3_sandbox_free(&sb);
            return KIRA_DYLD4_ERR_ARG;
        }
        rc = kira_dyld4_parse_starts_in_segment_checked(
            fixups_buf, fixups_len, &hdr, fixup_seg_count, s, &seg_starts);
        if (rc != KIRA_DYLD4_OK) {
            kira_dyld4_l3_sandbox_free(&sb);
            return rc;
        }

        h = kira_dyld4_proof_fnv1a(h, (uint64_t)s);
        h = kira_dyld4_proof_fnv1a(h, segments[s].seg_fileoff);
        h = kira_dyld4_proof_fnv1a(h, (uint64_t)seg_starts.page_count);
        stats.segments_walked++;

        for (p = 0U; p < (uint32_t)seg_starts.page_count; p++) {
            uint16_t page_start;
            size_t page_base;

            if (!kira_dyld4_u64_sub_range_ok((uint64_t)fixups_len,
                                             (uint64_t)seg_starts.page_starts_offset,
                                             ((uint64_t)p + 1ULL) * 2ULL)) {
                kira_dyld4_l3_sandbox_free(&sb);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            page_start = kira_dyld4_read_u16_le(
                fixups_buf + seg_starts.page_starts_offset + (size_t)p * 2U);
            if (page_start == KIRA_DYLD4_PTR_START_NONE) {
                continue;
            }
            if ((size_t)p >= segments[s].seg_len / (size_t)seg_starts.page_size) {
                kira_dyld4_l3_sandbox_free(&sb);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            page_base = (size_t)p * (size_t)seg_starts.page_size;

            if ((page_start & KIRA_DYLD4_PTR_START_MULTI) != 0U) {
                uint32_t idx = (uint32_t)(page_start & 0x7FFFU);
                uint32_t msteps = 0U;
                uint16_t prev_off = 0U;
                bool done = false;

                if (idx < (uint32_t)seg_starts.page_count) {
                    kira_dyld4_l3_sandbox_free(&sb);
                    return KIRA_DYLD4_ERR_BOUNDS;
                }
                while (msteps < KIRA_DYLD4_MAX_MULTI_PER_PAGE) {
                    uint16_t sub;
                    uint16_t in_page_off;
                    bool is_last;
                    size_t start_off;
                    size_t chain_end = 0U;

                    if (!kira_dyld4_u64_sub_range_ok((uint64_t)fixups_len,
                                                     (uint64_t)seg_starts.page_starts_offset,
                                                     ((uint64_t)idx + 1ULL) * 2ULL) ||
                        22ULL + ((uint64_t)idx + 1ULL) * 2ULL > (uint64_t)seg_starts.size) {
                        kira_dyld4_l3_sandbox_free(&sb);
                        return KIRA_DYLD4_ERR_BOUNDS;
                    }
                    sub = kira_dyld4_read_u16_le(
                        fixups_buf + seg_starts.page_starts_offset + (size_t)idx * 2U);
                    is_last = (sub & KIRA_DYLD4_PTR_START_LAST) != 0U;
                    in_page_off = (uint16_t)(sub & 0x7FFFU);

                    if (msteps > 0U && in_page_off <= prev_off) {
                        kira_dyld4_l3_sandbox_free(&sb);
                        return KIRA_DYLD4_ERR_CHAIN_CYCLE;
                    }
                    if ((size_t)in_page_off >= (size_t)seg_starts.page_size ||
                        page_base > segments[s].seg_len ||
                        (size_t)in_page_off > (segments[s].seg_len - page_base)) {
                        kira_dyld4_l3_sandbox_free(&sb);
                        return KIRA_DYLD4_ERR_BOUNDS;
                    }
                    start_off = page_base + (size_t)in_page_off;
                    if (has_prev_chain &&
                        (start_off <= prev_page_chain_end ||
                         (start_off - prev_page_chain_end) < 8U)) {
                        kira_dyld4_l3_sandbox_free(&sb);
                        return KIRA_DYLD4_ERR_CHAIN_CYCLE;
                    }
                    rc = kira_dyld4_walk_chain_checked(
                        segments[s].seg_mem, segments[s].seg_len, start_off,
                        image_base_vmaddr, slide, seg_starts.max_valid_pointer,
                        fixups_buf, fixups_len, &hdr,
                        (kira_dyld4_ptr_format_t)seg_starts.pointer_format,
                        &sb, &h, &stats, &chain_end);
                    if (rc != KIRA_DYLD4_OK) {
                        kira_dyld4_l3_sandbox_free(&sb);
                        return rc;
                    }
                    stats.chains_walked++;
                    prev_off = in_page_off;
                    prev_page_chain_end = chain_end;
                    has_prev_chain = true;
                    msteps++;
                    if (is_last) {
                        done = true;
                        break;
                    }
                    idx++;
                }
                if (!done) {
                    kira_dyld4_l3_sandbox_free(&sb);
                    return KIRA_DYLD4_ERR_OVERFLOW;
                }
            } else {
                size_t start_off;
                size_t chain_end = 0U;

                if ((size_t)page_start >= (size_t)seg_starts.page_size ||
                    page_base > segments[s].seg_len ||
                    (size_t)page_start > (segments[s].seg_len - page_base)) {
                    kira_dyld4_l3_sandbox_free(&sb);
                    return KIRA_DYLD4_ERR_BOUNDS;
                }
                start_off = page_base + (size_t)page_start;
                if (has_prev_chain &&
                    (start_off <= prev_page_chain_end ||
                     (start_off - prev_page_chain_end) < 8U)) {
                    kira_dyld4_l3_sandbox_free(&sb);
                    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
                }
                rc = kira_dyld4_walk_chain_checked(
                    segments[s].seg_mem, segments[s].seg_len, start_off,
                    image_base_vmaddr, slide, seg_starts.max_valid_pointer,
                    fixups_buf, fixups_len, &hdr,
                    (kira_dyld4_ptr_format_t)seg_starts.pointer_format,
                    &sb, &h, &stats, &chain_end);
                if (rc != KIRA_DYLD4_OK) {
                    kira_dyld4_l3_sandbox_free(&sb);
                    return rc;
                }
                stats.chains_walked++;
                prev_page_chain_end = chain_end;
                has_prev_chain = true;
            }
        }

        if (segments[s].is_ro_const && boot_nonce != NULL && seals != NULL) {
            if (seal_idx >= seal_count) {
                kira_dyld4_l3_sandbox_free(&sb);
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            rc = kira_dyld4_verify_ro_const_freeze(segments[s].seg_mem,
                                                   segments[s].seg_len,
                                                   boot_nonce,
                                                   &seals[seal_idx]);
            if (rc != KIRA_DYLD4_OK) {
                kira_dyld4_l3_sandbox_free(&sb);
                return rc;
            }
            h = kira_dyld4_proof_fnv1a(h, seals[seal_idx].digest_lo);
            h = kira_dyld4_proof_fnv1a(h, seals[seal_idx].digest_hi);
            stats.ro_const_verified++;
            seal_idx++;
        }
    }

    if (stats.ro_const_verified > 0U) {
        stats.ro_const_frozen = true;
    }
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)stats.nodes_validated);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)stats.ro_const_verified);
    h = kira_dyld4_proof_fnv1a(h, (uint64_t)(uint8_t)stats.max_guard_score_i8);
    stats.digest = h;

    kira_dyld4_l3_sandbox_free(&sb);
    *out_digest = stats;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_replay_multiseg_digest
 *   requires:   segments != NULL, fixups_buf != NULL, expected != NULL.
 *   ensures:    re-runs kira_dyld4_multiseg_verify_and_freeze and returns
 *               KIRA_DYLD4_OK iff digest and all structural counters match
 *               expected identically; otherwise returns KIRA_DYLD4_ERR_CLOSURE.
 *   terminates: same as kira_dyld4_multiseg_verify_and_freeze.
 *   effects:    allocates and frees temporary 2 MiB+ HugePage arena.
 */
static int kira_dyld4_replay_multiseg_digest(
    const kira_dyld4_mapped_segment_t *segments,
    uint32_t seg_count,
    uint64_t image_base_vmaddr,
    uint64_t slide,
    const uint8_t *fixups_buf,
    size_t fixups_len,
    const uint8_t *boot_nonce,
    const kira_dyld4_ro_const_seal_t *seals,
    uint32_t seal_count,
    size_t arena_min_bytes,
    const kira_dyld4_multiseg_digest_t *expected) {
    kira_dyld4_multiseg_digest_t actual;
    int rc;

    if (expected == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    rc = kira_dyld4_multiseg_verify_and_freeze(
        segments, seg_count, image_base_vmaddr, slide,
        fixups_buf, fixups_len, boot_nonce, seals, seal_count,
        arena_min_bytes, &actual);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    if (actual.digest != expected->digest ||
        actual.segments_walked != expected->segments_walked ||
        actual.chains_walked != expected->chains_walked ||
        actual.nodes_validated != expected->nodes_validated ||
        actual.bind_nodes != expected->bind_nodes ||
        actual.rebase_nodes != expected->rebase_nodes ||
        actual.auth_nodes != expected->auth_nodes ||
        actual.ro_const_verified != expected->ro_const_verified ||
        actual.max_guard_score_i8 != expected->max_guard_score_i8) {
        return KIRA_DYLD4_ERR_CLOSURE;
    }
    return KIRA_DYLD4_OK;
}

#define KIRA_DYLD4_HARDENED_FNV_OFFSET 0xCBF29CE484222325ULL
#define KIRA_DYLD4_HARDENED_FLAG_BIND  0x01U
#define KIRA_DYLD4_HARDENED_FLAG_AUTH  0x02U
#define KIRA_DYLD4_HARDENED_FLAG_WRITE 0x04U
#define KIRA_DYLD4_HARDENED_FLAG_EXEC  0x08U

typedef struct kira_dyld4_hardened_entry {
    uint64_t slot_offset;
    uint64_t raw_ptr;
    uint64_t target_or_ord;
    uint32_t ordinal;
    uint16_t ptr_format;
    uint8_t  flags;
    uint8_t  pac_key;
} kira_dyld4_hardened_entry_t;

typedef struct kira_dyld4_hardened_stage {
    kira_huge_buf_t arena;
    size_t          entry_cap;
    size_t          entry_count;
    uint32_t        max_hops;
    uint64_t        digest;
} kira_dyld4_hardened_stage_t;

/*
 * Contract: kira_dyld4_hardened_wx_auth_check
 *   requires:   none
 *   ensures:    returns KIRA_DYLD4_OK iff fmt is a supported chained pointer format,
 *               segment permissions satisfy strict W^X (never writable && executable),
 *               and authenticated-pointer requirements hold for executable/auth slots.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int kira_dyld4_hardened_wx_auth_check(bool seg_writable,
                                             bool seg_executable,
                                             bool is_auth_slot,
                                             bool require_auth_on_exec,
                                             uint16_t fmt,
                                             uint8_t pac_key,
                                             uint8_t allowed_keys_mask) {
    if (!kira_dyld4_is_valid_ptr_format(fmt)) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (seg_writable && seg_executable) {
        return KIRA_DYLD4_ERR_POLICY;
    }
    if (seg_executable && require_auth_on_exec && !is_auth_slot) {
        return KIRA_DYLD4_ERR_PAC_DIVERSITY;
    }
    if (is_auth_slot) {
        uint8_t key_bit;
        if (pac_key > 3U) {
            return KIRA_DYLD4_ERR_FORMAT;
        }
        key_bit = (uint8_t)(1U << pac_key);
        if ((allowed_keys_mask & key_bit) == 0U) {
            return KIRA_DYLD4_ERR_PAC_DIVERSITY;
        }
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_hardened_stage_init
 *   requires:   stage != NULL, min_entries > 0.
 *   ensures:    on KIRA_DYLD4_OK, stage->arena is a zeroed 2 MiB-aligned MADV_HUGEPAGE
 *               staging buffer allocated via kira_huge_alloc_tier with no 4 MiB cap,
 *               and stage->entry_cap >= min_entries.
 *   terminates: O(1)
 *   effects:    allocates memory/mmap into stage->arena and initializes *stage.
 */
static int kira_dyld4_hardened_stage_init(kira_dyld4_hardened_stage_t *stage,
                                          size_t min_entries,
                                          uint32_t max_hops) {
    size_t req_bytes;
    size_t alloc_bytes;

    if (stage == NULL || min_entries == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(stage, 0, sizeof(*stage));

    if (min_entries > SIZE_MAX / sizeof(kira_dyld4_hardened_entry_t)) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    req_bytes = min_entries * sizeof(kira_dyld4_hardened_entry_t);
    alloc_bytes = kira_huge_align_up(req_bytes, KIRA_HUGEPAGE_SIZE);
    if (alloc_bytes == 0U) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    {
        kira_huge_alloc_meta_t meta;
        if (!kira_huge_alloc_tier_policy(alloc_bytes, KIRA_HUGE_TIER_2M, true,
                                         KIRA_HUGE_FORK_STRICT, &stage->arena, &meta) ||
            !kira_huge_truss_buf_valid(&stage->arena, alloc_bytes) ||
            (stage->arena.mapped_len > 0U && (!meta.dontfork_ok || !meta.trim_verified))) {
            kira_huge_free(&stage->arena);
            return KIRA_DYLD4_ERR_NOMEM;
        }
    }

    stage->entry_cap   = stage->arena.mapped_len > 0U
                             ? (stage->arena.mapped_len / sizeof(kira_dyld4_hardened_entry_t))
                             : (alloc_bytes / sizeof(kira_dyld4_hardened_entry_t));
    stage->entry_count = 0U;
    stage->max_hops    = (max_hops == 0U || max_hops > KIRA_DYLD4_MAX_CHAIN_STEPS)
                             ? KIRA_DYLD4_MAX_CHAIN_STEPS
                             : max_hops;
    stage->digest      = KIRA_DYLD4_HARDENED_FNV_OFFSET;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_hardened_stage_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases stage->arena via kira_huge_free and zeroes *stage.
 *   terminates: O(1)
 *   effects:    unmaps or frees stage->arena and zeroes *stage.
 */
static void kira_dyld4_hardened_stage_free(kira_dyld4_hardened_stage_t *stage) {
    if (stage == NULL) {
        return;
    }
    kira_huge_free(&stage->arena);
    memset(stage, 0, sizeof(*stage));
}

/*
 * Contract: kira_dyld4_hardened_stage_audit_chain
 *   requires:   stage != NULL, stage->arena.ptr != NULL, region != NULL,
 *               region[0..region_size) is readable.
 *   ensures:    validates chain stride alignment, pointer format, bounds,
 *               cycle/max-hop termination, and W^X/auth-pointer integrity for every
 *               node from start_offset; records validated nodes into stage->arena
 *               and updates stage->digest deterministically.
 *   terminates: bounded by stage->max_hops and remaining stage->entry_cap.
 *   effects:    appends entries to stage->arena and updates stage->entry_count/digest;
 *               writes *out_hops when non-NULL.
 */
static int kira_dyld4_hardened_stage_audit_chain(kira_dyld4_hardened_stage_t *stage,
                                                 const uint8_t *region,
                                                 size_t region_size,
                                                 size_t start_offset,
                                                 kira_dyld4_ptr_format_t fmt,
                                                 uint32_t max_imports,
                                                 bool seg_writable,
                                                 bool seg_executable,
                                                 bool require_auth_on_exec,
                                                 uint8_t allowed_keys_mask,
                                                 uint32_t *out_hops) {
    size_t cur = start_offset;
    uint32_t hops = 0U;
    size_t stride;
    kira_dyld4_hardened_entry_t *entries;

    if (out_hops != NULL) {
        *out_hops = 0U;
    }
    if (stage == NULL || stage->arena.ptr == NULL || region == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (!kira_dyld4_is_valid_ptr_format((uint16_t)fmt)) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (seg_writable && seg_executable) {
        return KIRA_DYLD4_ERR_POLICY;
    }
    if (start_offset > region_size || (region_size - start_offset) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    stride = (fmt == KIRA_DYLD4_PTR_64 || fmt == KIRA_DYLD4_PTR_64_OFFSET) ? 4U : 8U;
    if ((start_offset % stride) != 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }

    entries = (kira_dyld4_hardened_entry_t *)stage->arena.ptr;
    while (hops < stage->max_hops) {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t raw;
        int rc;
        uint8_t flags = 0U;
        kira_dyld4_hardened_entry_t ent;

        if (stage->entry_count >= stage->entry_cap) {
            return KIRA_DYLD4_ERR_OVERFLOW;
        }
        raw = kira_dyld4_read_u64_le(region + cur);
        rc = kira_dyld4_decode_ptr64(raw, fmt, cur, region_size, max_imports, &dec);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        rc = kira_dyld4_hardened_wx_auth_check(seg_writable, seg_executable,
                                               dec.is_auth, require_auth_on_exec,
                                               (uint16_t)fmt, dec.key,
                                               allowed_keys_mask);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }

        if (dec.is_bind) {
            flags |= KIRA_DYLD4_HARDENED_FLAG_BIND;
        }
        if (dec.is_auth) {
            flags |= KIRA_DYLD4_HARDENED_FLAG_AUTH;
        }
        if (seg_writable) {
            flags |= KIRA_DYLD4_HARDENED_FLAG_WRITE;
        }
        if (seg_executable) {
            flags |= KIRA_DYLD4_HARDENED_FLAG_EXEC;
        }

        ent.slot_offset   = (uint64_t)cur;
        ent.raw_ptr       = raw;
        ent.target_or_ord = dec.is_bind ? (uint64_t)dec.ordinal : dec.target;
        ent.ordinal       = dec.is_bind ? dec.ordinal : 0U;
        ent.ptr_format    = (uint16_t)fmt;
        ent.flags         = flags;
        ent.pac_key       = dec.is_auth ? dec.key : 0U;

        entries[stage->entry_count++] = ent;
        stage->digest = kira_dyld4_proof_fnv1a(stage->digest, ent.slot_offset);
        stage->digest = kira_dyld4_proof_fnv1a(stage->digest, ent.raw_ptr);
        stage->digest = kira_dyld4_proof_fnv1a(stage->digest, (uint64_t)ent.flags);
        hops++;

        if (!dec.has_next) {
            if (out_hops != NULL) {
                *out_hops = hops;
            }
            return KIRA_DYLD4_OK;
        }
        if (dec.next_offset <= cur || (dec.next_offset % stride) != 0U) {
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        cur = dec.next_offset;
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

/*
 * Hardened dyld4 chained-fixup arena planner & atomic verifier.
 * Backed by 2 MiB-aligned kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)
 * with no 4 MiB cap and fail-closed rollback on any verification error.
 */
typedef struct kira_dyld4_atomic_slot_plan {
    uint64_t slot_offset;
    uint64_t orig_raw;
    uint64_t new_val;
    uint32_t ordinal;
    uint8_t  is_bind;
    uint8_t  is_auth;
    uint8_t  pac_key;
    uint8_t  reserved;
} kira_dyld4_atomic_slot_plan_t;

typedef struct kira_dyld4_atomic_planner {
    kira_huge_buf_t arena;
    size_t          plan_cap;
    size_t          plan_count;
    uint32_t        max_hops;
    uint32_t        imports_bound;
    uint32_t        auth_slots;
    uint32_t        bind_slots;
    uint32_t        rebase_slots;
    uint64_t        plan_digest;
} kira_dyld4_atomic_planner_t;

/*
 * Contract: kira_dyld4_atomic_planner_init
 *   requires:   planner != NULL, min_slots > 0.
 *   ensures:    on KIRA_DYLD4_OK, planner->arena is a zeroed 2 MiB-aligned HugePage
 *               buffer allocated via kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...)
 *               with no 4 MiB cap, planner->plan_cap >= min_slots, and counters are 0.
 *   terminates: O(1)
 *   effects:    allocates arena via kira_huge_alloc_tier and initializes *planner.
 */
static int kira_dyld4_atomic_planner_init(kira_dyld4_atomic_planner_t *planner,
                                          size_t min_slots,
                                          uint32_t max_hops,
                                          uint32_t imports_bound) {
    size_t req_bytes;
    size_t alloc_bytes;

    if (planner == NULL || min_slots == 0U) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(planner, 0, sizeof(*planner));

    if (min_slots > SIZE_MAX / sizeof(kira_dyld4_atomic_slot_plan_t)) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }
    req_bytes = min_slots * sizeof(kira_dyld4_atomic_slot_plan_t);
    alloc_bytes = kira_huge_align_up(req_bytes, KIRA_HUGEPAGE_SIZE);
    if (alloc_bytes == 0U) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    {
        kira_huge_alloc_meta_t meta;
        if (!kira_huge_alloc_tier_policy(alloc_bytes, KIRA_HUGE_TIER_2M, true,
                                         KIRA_HUGE_FORK_STRICT, &planner->arena, &meta) ||
            !kira_huge_truss_buf_valid(&planner->arena, alloc_bytes) ||
            (planner->arena.mapped_len > 0U && (!meta.dontfork_ok || !meta.trim_verified))) {
            kira_huge_free(&planner->arena);
            return KIRA_DYLD4_ERR_NOMEM;
        }
    }

    planner->plan_cap = (planner->arena.mapped_len > 0U)
                            ? (planner->arena.mapped_len / sizeof(kira_dyld4_atomic_slot_plan_t))
                            : (alloc_bytes / sizeof(kira_dyld4_atomic_slot_plan_t));
    planner->plan_count    = 0U;
    planner->max_hops      = (max_hops == 0U || max_hops > KIRA_DYLD4_MAX_CHAIN_STEPS)
                                 ? KIRA_DYLD4_MAX_CHAIN_STEPS
                                 : max_hops;
    planner->imports_bound = imports_bound;
    planner->auth_slots    = 0U;
    planner->bind_slots    = 0U;
    planner->rebase_slots  = 0U;
    planner->plan_digest   = KIRA_DYLD4_HARDENED_FNV_OFFSET;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_atomic_planner_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases planner->arena via kira_huge_free and zeroes *planner.
 *   terminates: O(1)
 *   effects:    unmaps or frees planner->arena and zeroes *planner.
 */
static void kira_dyld4_atomic_planner_free(kira_dyld4_atomic_planner_t *planner) {
    if (planner == NULL) {
        return;
    }
    kira_huge_free(&planner->arena);
    memset(planner, 0, sizeof(*planner));
}

/*
 * Contract: kira_dyld4_atomic_validate_chain_header
 *   requires:   fixups_buf != NULL, out_hdr != NULL, out_seg_count != NULL,
 *               out_total_pages != NULL.
 *   ensures:    on KIRA_DYLD4_OK, *out_hdr passes version/starts_offset/table bounds,
 *               all segment starts headers pass page_size/pointer_format checks, and
 *               *out_total_pages is the overflow-checked sum of segment page_count values.
 *   terminates: O(seg_count), bounded by KIRA_DYLD4_MAX_SEGMENTS.
 *   effects:    writes *out_hdr, *out_seg_count, and *out_total_pages.
 */
static int kira_dyld4_atomic_validate_chain_header(const uint8_t *fixups_buf,
                                                   size_t fixups_len,
                                                   kira_dyld4_fixups_hdr_t *out_hdr,
                                                   uint32_t *out_seg_count,
                                                   uint64_t *out_total_pages) {
    kira_dyld4_fixups_hdr_t hdr;
    uint32_t seg_count = 0U;
    uint64_t total_pages = 0ULL;
    uint32_t i;
    int rc;

    if (out_hdr != NULL) {
        memset(out_hdr, 0, sizeof(*out_hdr));
    }
    if (out_seg_count != NULL) {
        *out_seg_count = 0U;
    }
    if (out_total_pages != NULL) {
        *out_total_pages = 0ULL;
    }
    if (fixups_buf == NULL || out_hdr == NULL ||
        out_seg_count == NULL || out_total_pages == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    rc = kira_dyld4_parse_fixups_header(fixups_buf, fixups_len, &hdr);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    rc = kira_dyld4_parse_starts_in_image(fixups_buf, fixups_len, &hdr, &seg_count);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }

    for (i = 0U; i < seg_count; i++) {
        kira_dyld4_seg_starts_t seg;
        rc = kira_dyld4_parse_starts_in_segment_checked(
            fixups_buf, fixups_len, &hdr, seg_count, i, &seg);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }
        if (seg.page_count > 0U) {
            if ((uint64_t)seg.page_count > UINT64_MAX - total_pages) {
                return KIRA_DYLD4_ERR_OVERFLOW;
            }
            total_pages += (uint64_t)seg.page_count;
        }
    }

    *out_hdr = hdr;
    *out_seg_count = seg_count;
    *out_total_pages = total_pages;
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_atomic_plan_and_verify_chain
 *   requires:   planner != NULL, planner->arena.ptr != NULL, seg_mem != NULL,
 *               fixups_buf != NULL, hdr != NULL, seg_starts != NULL.
 *   ensures:    on KIRA_DYLD4_OK, verifies stride alignment, cycle/hop bounds,
 *               strict import ordinal bounds, PAC diversity, and target computation
 *               for every node starting at start_offset without modifying seg_mem,
 *               appending staged plans into planner->arena. On any error, rolls back
 *               planner state to its pre-call snapshot (fail-closed).
 *   terminates: bounded by planner->max_hops and remaining planner->plan_cap.
 *   effects:    on success updates planner->arena and planner counters/digest;
 *               writes *out_planned when non-NULL; never mutates seg_mem.
 */
static int kira_dyld4_atomic_plan_and_verify_chain(
    kira_dyld4_atomic_planner_t *planner,
    const uint8_t *seg_mem,
    size_t seg_len,
    size_t start_offset,
    uint64_t image_base_vmaddr,
    uint64_t slide,
    const uint8_t *fixups_buf,
    size_t fixups_len,
    const kira_dyld4_fixups_hdr_t *hdr,
    const kira_dyld4_seg_starts_t *seg_starts,
    kira_dyld4_resolve_sym_fn resolver,
    void *resolver_ctx,
    uint8_t allowed_keys_mask,
    bool require_addr_div,
    uint32_t *out_planned) {
    kira_dyld4_atomic_slot_plan_t *plans;
    kira_dyld4_ptr_format_t fmt;
    size_t stride;
    size_t cur;
    uint32_t hops = 0U;
    size_t save_count;
    uint32_t save_auth;
    uint32_t save_bind;
    uint32_t save_rebase;
    uint64_t save_digest;
    int rc;

    if (out_planned != NULL) {
        *out_planned = 0U;
    }
    if (planner == NULL || planner->arena.ptr == NULL ||
        seg_mem == NULL || fixups_buf == NULL ||
        hdr == NULL || seg_starts == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }

    fmt = (kira_dyld4_ptr_format_t)seg_starts->pointer_format;
    if (!kira_dyld4_is_valid_ptr_format((uint16_t)fmt)) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    stride = (fmt == KIRA_DYLD4_PTR_64 || fmt == KIRA_DYLD4_PTR_64_OFFSET) ? 4U : 8U;

    if ((start_offset % stride) != 0U) {
        return KIRA_DYLD4_ERR_FORMAT;
    }
    if (start_offset > seg_len || (seg_len - start_offset) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    save_count  = planner->plan_count;
    save_auth   = planner->auth_slots;
    save_bind   = planner->bind_slots;
    save_rebase = planner->rebase_slots;
    save_digest = planner->plan_digest;

    plans = (kira_dyld4_atomic_slot_plan_t *)planner->arena.ptr;
    cur = start_offset;

    while (hops < planner->max_hops) {
        kira_dyld4_decoded_ptr_t dec;
        kira_dyld4_atomic_slot_plan_t slot;
        uint64_t raw;
        uint64_t computed = 0ULL;
        uint32_t eff_imports;

        if (planner->plan_count >= planner->plan_cap) {
            rc = KIRA_DYLD4_ERR_OVERFLOW;
            goto rollback;
        }
        if ((cur % stride) != 0U) {
            rc = KIRA_DYLD4_ERR_FORMAT;
            goto rollback;
        }
        if (cur > seg_len || (seg_len - cur) < 8U) {
            rc = KIRA_DYLD4_ERR_BOUNDS;
            goto rollback;
        }

        raw = kira_dyld4_read_u64_le(seg_mem + cur);
        eff_imports = hdr->imports_count;
        if (planner->imports_bound > 0U &&
            (eff_imports == 0U || planner->imports_bound < eff_imports)) {
            eff_imports = planner->imports_bound;
        }

        rc = kira_dyld4_decode_ptr64(raw, fmt, cur, seg_len, eff_imports, &dec);
        if (rc != KIRA_DYLD4_OK) {
            goto rollback;
        }

        if (dec.is_bind) {
            if (hdr->imports_count == 0U || dec.ordinal >= hdr->imports_count) {
                rc = KIRA_DYLD4_ERR_ORDINAL;
                goto rollback;
            }
            if (planner->imports_bound > 0U && dec.ordinal >= planner->imports_bound) {
                rc = KIRA_DYLD4_ERR_ORDINAL;
                goto rollback;
            }
        }

        if (dec.is_auth) {
            rc = kira_dyld4_validate_pac_diversity(
                &dec, allowed_keys_mask, require_addr_div, true);
            if (rc != KIRA_DYLD4_OK) {
                goto rollback;
            }
        }

        rc = kira_dyld4_compute_slot_value(
            &dec, image_base_vmaddr, slide, seg_starts->max_valid_pointer,
            fixups_buf, fixups_len, hdr, fmt, resolver, resolver_ctx, &computed);
        if (rc != KIRA_DYLD4_OK) {
            goto rollback;
        }

        memset(&slot, 0, sizeof(slot));
        slot.slot_offset = (uint64_t)cur;
        slot.orig_raw    = raw;
        slot.new_val     = computed;
        slot.ordinal     = dec.is_bind ? dec.ordinal : 0U;
        slot.is_bind     = dec.is_bind ? 1U : 0U;
        slot.is_auth     = dec.is_auth ? 1U : 0U;
        slot.pac_key     = dec.is_auth ? dec.key : 0U;

        plans[planner->plan_count++] = slot;
        planner->plan_digest = kira_dyld4_proof_fnv1a(planner->plan_digest, slot.slot_offset);
        planner->plan_digest = kira_dyld4_proof_fnv1a(planner->plan_digest, slot.new_val);
        if (dec.is_auth) {
            planner->auth_slots++;
        }
        if (dec.is_bind) {
            planner->bind_slots++;
        } else {
            planner->rebase_slots++;
        }
        hops++;

        if (!dec.has_next) {
            if (out_planned != NULL) {
                *out_planned = hops;
            }
            return KIRA_DYLD4_OK;
        }
        if (dec.next_offset <= cur || (dec.next_offset % stride) != 0U) {
            rc = KIRA_DYLD4_ERR_CHAIN_CYCLE;
            goto rollback;
        }
        cur = dec.next_offset;
    }

    rc = KIRA_DYLD4_ERR_CHAIN_CYCLE;

rollback:
    planner->plan_count   = save_count;
    planner->auth_slots   = save_auth;
    planner->bind_slots   = save_bind;
    planner->rebase_slots = save_rebase;
    planner->plan_digest  = save_digest;
    return rc;
}

/*
 * Contract: kira_dyld4_atomic_apply_or_rollback
 *   requires:   planner != NULL, planner->arena.ptr != NULL, seg_mem != NULL.
 *   ensures:    pre-verifies every staged slot still matches its expected offset
 *               bounds and orig_raw value before writing any byte; on success writes
 *               all staged new_val entries into seg_mem and sets *out_applied. On any
 *               mismatch/error, leaves seg_mem unchanged (fail-closed rollback).
 *   terminates: O(planner->plan_count)
 *   effects:    updates seg_mem only if all staged pre-checks pass; writes *out_applied.
 */
static int kira_dyld4_atomic_apply_or_rollback(const kira_dyld4_atomic_planner_t *planner,
                                               uint8_t *seg_mem,
                                               size_t seg_len,
                                               size_t *out_applied) {
    const kira_dyld4_atomic_slot_plan_t *plans;
    size_t i;

    if (out_applied != NULL) {
        *out_applied = 0U;
    }
    if (planner == NULL || planner->arena.ptr == NULL || seg_mem == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    if (planner->plan_count > planner->plan_cap) {
        return KIRA_DYLD4_ERR_OVERFLOW;
    }

    plans = (const kira_dyld4_atomic_slot_plan_t *)planner->arena.ptr;
    for (i = 0U; i < planner->plan_count; i++) {
        size_t off;
        if (plans[i].slot_offset > (uint64_t)seg_len) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        off = (size_t)plans[i].slot_offset;
        if ((seg_len - off) < 8U) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        if ((off % 4U) != 0U) {
            return KIRA_DYLD4_ERR_FORMAT;
        }
        if (kira_dyld4_read_u64_le(seg_mem + off) != plans[i].orig_raw) {
            return KIRA_DYLD4_ERR_CLOSURE;
        }
    }

    for (i = 0U; i < planner->plan_count; i++) {
        kira_dyld4_write_u64_le(seg_mem + (size_t)plans[i].slot_offset,
                                plans[i].new_val);
    }
    if (out_applied != NULL) {
        *out_applied = planner->plan_count;
    }
    return KIRA_DYLD4_OK;
}

/*
 * Contract: kira_dyld4_layer3_selftest
 *   requires:   none
 *   ensures:    returns KIRA_DYLD4_OK (0) iff chunked page windows, malformed chain
 *               rejections, PAC tuple & diversity checks, RO_CONST sealing,
 *               2 MiB MADV_HUGEPAGE arena mapped-segment fixup application, and
 *               RestrictedSids/TSYNC/digest arena checks all pass.
 *   terminates: bounded
 *   effects:    allocates and frees temporary 2 MiB+ HugePage arenas; 0 B .bss.
 */
int kira_dyld4_layer3_selftest(void) {
    static const uint8_t k_nonce[16] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01
    };

    /* 1. Verify > 4096 pages (5000 pages) via chunked page windows */
    {
        /* 28B hdr + 8B starts_in_image + 22B seg_hdr + 5000*2B page_starts = 10058 B */
        uint8_t fixups[10064];
        uint8_t seg_mem[64];
        kira_dyld4_fixups_hdr_t hdr;
        kira_dyld4_seg_starts_t seg;
        uint32_t applied = 0U, auth = 0U;
        uint16_t p;

        memset(fixups, 0, sizeof(fixups));
        memset(seg_mem, 0, sizeof(seg_mem));

        kira_dyld4_write_u32_le(fixups + 0U, 0U);
        kira_dyld4_write_u32_le(fixups + 4U, 28U);
        kira_dyld4_write_u32_le(fixups + 8U, 10060U);
        kira_dyld4_write_u32_le(fixups + 12U, 10060U);
        kira_dyld4_write_u32_le(fixups + 16U, 0U);
        kira_dyld4_write_u32_le(fixups + 20U, KIRA_DYLD4_CHAINED_IMPORT);
        kira_dyld4_write_u32_le(fixups + 24U, 0U);

        kira_dyld4_write_u32_le(fixups + 28U, 1U);
        kira_dyld4_write_u32_le(fixups + 32U, 8U);

        kira_dyld4_write_u32_le(fixups + 36U, 10022U);
        kira_dyld4_write_u16_le(fixups + 40U, 16U);
        kira_dyld4_write_u16_le(fixups + 42U, (uint16_t)KIRA_DYLD4_PTR_64_OFFSET);
        kira_dyld4_write_u64_le(fixups + 44U, 0x4000ULL);
        kira_dyld4_write_u32_le(fixups + 52U, 0U);
        kira_dyld4_write_u16_le(fixups + 56U, 5000U); /* > 4096 */
        for (p = 0U; p < 5000U; p++) {
            kira_dyld4_write_u16_le(fixups + 58U + (size_t)p * 2U,
                                    (uint16_t)KIRA_DYLD4_PTR_START_NONE);
        }
        /* Put one rebase at page 1 */
        kira_dyld4_write_u16_le(fixups + 58U + 2U, 0U);
        kira_dyld4_write_u64_le(seg_mem + 16U, 0x100ULL);

        if (kira_dyld4_parse_fixups_header(fixups, sizeof(fixups), &hdr) != KIRA_DYLD4_OK ||
            kira_dyld4_parse_starts_in_segment(fixups, sizeof(fixups), &hdr, 0U, &seg) != KIRA_DYLD4_OK ||
            seg.page_count != 5000U) {
            return -901;
        }
        if (kira_dyld4_apply_segment_fixups(seg_mem, sizeof(seg_mem),
                                            0x100000000ULL, 0x1000ULL,
                                            fixups, sizeof(fixups),
                                            &hdr, &seg, NULL, NULL,
                                            &applied, &auth) != KIRA_DYLD4_OK ||
            applied != 1U ||
            kira_dyld4_read_u64_le(seg_mem + 16U) != 0x100001100ULL) {
            return -902;
        }
    }

    /* 2. RO_CONST seal & tamper detection */
    {
        uint8_t ro_seg[64];
        kira_dyld4_ro_const_seal_t seal;
        memset(ro_seg, 0xA5, sizeof(ro_seg));
        if (kira_dyld4_seal_ro_const(ro_seg, sizeof(ro_seg), 0x8000ULL,
                                     k_nonce, 4U, 2U, &seal) != KIRA_DYLD4_OK ||
            !seal.sealed ||
            kira_dyld4_verify_ro_const_seal(ro_seg, sizeof(ro_seg), k_nonce, &seal) != KIRA_DYLD4_OK) {
            return -903;
        }
        ro_seg[17] ^= 0x01U;
        if (kira_dyld4_verify_ro_const_seal(ro_seg, sizeof(ro_seg), k_nonce, &seal) != KIRA_DYLD4_ERR_CLOSURE) {
            return -904;
        }
    }

    /* 3. arm64e PAC tuple digest, tamper detection, and PAC diversity checks */
    {
        kira_dyld4_decoded_ptr_t dec;
        kira_dyld4_pac_tuple_t pac;
        memset(&dec, 0, sizeof(dec));
        dec.is_auth   = true;
        dec.key       = 2U;
        dec.addr_div  = true;
        dec.diversity = 0xCAFEU;
        dec.target    = 0x4000ULL;

        if (kira_dyld4_validate_pac_diversity(&dec, KIRA_DYLD4_PAC_KEY_DA, true, true) != KIRA_DYLD4_OK) {
            return -905;
        }
        if (kira_dyld4_validate_pac_diversity(&dec, KIRA_DYLD4_PAC_KEY_IA, true, true) !=
            KIRA_DYLD4_ERR_PAC_DIVERSITY) {
            return -906;
        }
        if (kira_dyld4_pac_tuple_digest(k_nonce, &dec, 0x100008010ULL,
                                        0x100004000ULL, &pac) != KIRA_DYLD4_OK ||
            kira_dyld4_pac_tuple_verify(k_nonce, &pac) != KIRA_DYLD4_OK) {
            return -907;
        }
        pac.diversity ^= 1U;
        if (kira_dyld4_pac_tuple_verify(k_nonce, &pac) != KIRA_DYLD4_ERR_CLOSURE) {
            return -908;
        }
        dec.addr_div = false;
        dec.diversity = 0U;
        if (kira_dyld4_validate_pac_diversity(&dec, KIRA_DYLD4_PAC_KEYS_ALL, false, true) !=
            KIRA_DYLD4_ERR_PAC_DIVERSITY) {
            return -909;
        }
    }

    /* 4. Malformed chains: overlapping next=1 on PTR_64, OOB next, reserved bits, non-monotonic MULTI */
    {
        uint8_t region[64];
        kira_dyld4_decoded_ptr_t dec;
        uint32_t count = 0U;
        uint64_t ptr64_overlap = (1ULL << 51) | 0x1000ULL; /* next=1 * stride=4 -> 4B < 8B */
        uint64_t ptr64_rsvd_bind = (1ULL << 63) | (1ULL << 40) | 1ULL;
        uint64_t ptr64_rsvd_rebase = (1ULL << 46) | 0x100ULL;

        memset(region, 0, sizeof(region));
        kira_dyld4_write_u64_le(region + 0U, ptr64_overlap);
        if (kira_dyld4_validate_chain(region, sizeof(region), 0U,
                                      KIRA_DYLD4_PTR_64, 16U, 32U, &count) != KIRA_DYLD4_ERR_BOUNDS) {
            return -910;
        }
        if (kira_dyld4_decode_ptr64(ptr64_rsvd_bind, KIRA_DYLD4_PTR_64, 0U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_ERR_FORMAT) {
            return -911;
        }
        if (kira_dyld4_decode_ptr64(ptr64_rsvd_rebase, KIRA_DYLD4_PTR_64, 0U,
                                    sizeof(region), 16U, &dec) != KIRA_DYLD4_ERR_FORMAT) {
            return -912;
        }

        /* Non-monotonic MULTI overflow list must fail closed */
        {
            uint8_t bad_fixups[128];
            uint8_t seg_buf[128];
            kira_dyld4_fixups_hdr_t hdr;
            kira_dyld4_seg_starts_t seg;
            uint32_t applied = 0U, auth = 0U;

            memset(bad_fixups, 0, sizeof(bad_fixups));
            memset(seg_buf, 0, sizeof(seg_buf));

            kira_dyld4_write_u32_le(bad_fixups + 0U, 0U);
            kira_dyld4_write_u32_le(bad_fixups + 4U, 28U);
            kira_dyld4_write_u32_le(bad_fixups + 8U, 96U);
            kira_dyld4_write_u32_le(bad_fixups + 12U, 96U);
            kira_dyld4_write_u32_le(bad_fixups + 16U, 0U);
            kira_dyld4_write_u32_le(bad_fixups + 20U, KIRA_DYLD4_CHAINED_IMPORT);
            kira_dyld4_write_u32_le(bad_fixups + 24U, 0U);

            kira_dyld4_write_u32_le(bad_fixups + 28U, 1U);
            kira_dyld4_write_u32_le(bad_fixups + 32U, 8U);

            kira_dyld4_write_u32_le(bad_fixups + 36U, 28U); /* 22 + 1*2 + 2*2 = 28 */
            kira_dyld4_write_u16_le(bad_fixups + 40U, 64U);
            kira_dyld4_write_u16_le(bad_fixups + 42U, (uint16_t)KIRA_DYLD4_PTR_64_OFFSET);
            kira_dyld4_write_u64_le(bad_fixups + 44U, 0x4000ULL);
            kira_dyld4_write_u32_le(bad_fixups + 52U, 0U);
            kira_dyld4_write_u16_le(bad_fixups + 56U, 1U);
            kira_dyld4_write_u16_le(bad_fixups + 58U, (uint16_t)(KIRA_DYLD4_PTR_START_MULTI | 1U));
            kira_dyld4_write_u16_le(bad_fixups + 60U, 16U);
            kira_dyld4_write_u16_le(bad_fixups + 62U, (uint16_t)(KIRA_DYLD4_PTR_START_LAST | 8U)); /* non-monotonic */

            if (kira_dyld4_parse_fixups_header(bad_fixups, sizeof(bad_fixups), &hdr) != KIRA_DYLD4_OK ||
                kira_dyld4_parse_starts_in_segment(bad_fixups, sizeof(bad_fixups), &hdr, 0U, &seg) != KIRA_DYLD4_OK) {
                return -913;
            }
            if (kira_dyld4_apply_segment_fixups(seg_buf, sizeof(seg_buf),
                                                0x100000000ULL, 0x1000ULL,
                                                bad_fixups, sizeof(bad_fixups),
                                                &hdr, &seg, NULL, NULL,
                                                &applied, &auth) != KIRA_DYLD4_ERR_CHAIN_CYCLE) {
                return -914;
            }
            /* segment_offset + page_count * page_size overflow must fail closed */
            kira_dyld4_write_u64_le(bad_fixups + 44U, UINT64_MAX - 16ULL);
            if (kira_dyld4_parse_starts_in_segment(bad_fixups, sizeof(bad_fixups), &hdr, 0U, &seg) !=
                KIRA_DYLD4_ERR_OVERFLOW) {
                return -935;
            }
        }
    }

    /* 5. 2 MiB MADV_HUGEPAGE arena fixup application + real-fixup slot + mapped segments */
    {
        kira_huge_buf_t seg_arena;
        uint8_t fixups[128];
        kira_dyld4_fixups_hdr_t hdr;
        kira_dyld4_seg_starts_t seg_starts;
        kira_dyld4_mapped_segment_t mapped[2];
        kira_dyld4_ro_const_seal_t seals[1];
        kira_dyld4_fixup_report_t report;
        kira_dyld4_decoded_ptr_t slot_dec;
        uint64_t slot_written = 0ULL;
        static const kira_dyld4_selftest_sym_t k_syms[] = {
            { "_dyld_stub", 0x80004000ULL },
            { NULL, 0ULL }
        };

        if (kira_dyld4_arena_alloc_fixups(KIRA_HUGEPAGE_SIZE, &seg_arena) != KIRA_DYLD4_OK) {
            return -915;
        }
        if (!kira_huge_truss_buf_valid(&seg_arena, KIRA_HUGEPAGE_SIZE)) {
            kira_dyld4_arena_free(&seg_arena);
            return -916;
        }

        memset(fixups, 0, sizeof(fixups));
        /* Header: 1 import at 80, symbol "_dyld_stub" at 88 */
        kira_dyld4_write_u32_le(fixups + 0U, 0U);
        kira_dyld4_write_u32_le(fixups + 4U, 28U);
        kira_dyld4_write_u32_le(fixups + 8U, 80U);
        kira_dyld4_write_u32_le(fixups + 12U, 88U);
        kira_dyld4_write_u32_le(fixups + 16U, 1U);
        kira_dyld4_write_u32_le(fixups + 20U, KIRA_DYLD4_CHAINED_IMPORT_ADDEND);
        kira_dyld4_write_u32_le(fixups + 24U, 0U);

        /* starts_in_image: 2 segments (seg 0 = none, seg 1 at rel 12 -> abs 40) */
        kira_dyld4_write_u32_le(fixups + 28U, 2U);
        kira_dyld4_write_u32_le(fixups + 32U, 0U);
        kira_dyld4_write_u32_le(fixups + 36U, 12U);

        /* starts_in_segment at 40: page_size=4096, page_count=2, ARM64E_USERLAND24 */
        kira_dyld4_write_u32_le(fixups + 40U, 26U);
        kira_dyld4_write_u16_le(fixups + 44U, 4096U);
        kira_dyld4_write_u16_le(fixups + 46U, (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24);
        kira_dyld4_write_u64_le(fixups + 48U, 0x4000ULL);
        kira_dyld4_write_u32_le(fixups + 56U, 0U);
        kira_dyld4_write_u16_le(fixups + 60U, 2U);
        kira_dyld4_write_u16_le(fixups + 62U, 16U);   /* page 0 start at +16 */
        kira_dyld4_write_u16_le(fixups + 64U, 4088U); /* page 1 start at +4088 */

        /* import[0]: lib=1, weak=0, name_off=0, addend=0x20 */
        kira_dyld4_write_u32_le(fixups + 80U, 1U);
        kira_dyld4_write_u32_le(fixups + 84U, 0x20U);
        memcpy(fixups + 88U, "_dyld_stub\0", 11U);

        /* Stage 2 chains in 2 MiB arena:
         * - page 0 + 16: auth bind ord=0, next=1 (+8 -> +24)
         * - page 0 + 24: auth rebase target=0x1200, next=0
         * - page 1 + 4088 (8184): unauth rebase target=0x2400, next=0
         */
        {
            uint8_t *arena_bytes = (uint8_t *)seg_arena.ptr;
            kira_dyld4_write_u64_le(arena_bytes + 16U,
                (1ULL << 63) | (1ULL << 62) | (1ULL << 51) | (1ULL << 48) | (0x1234ULL << 32) | 0ULL);
            kira_dyld4_write_u64_le(arena_bytes + 24U,
                (1ULL << 63) | (2ULL << 49) | (1ULL << 48) | (0x5678ULL << 32) | 0x1200ULL);
            kira_dyld4_write_u64_le(arena_bytes + 4096U + 4088U, 0x2400ULL);

            /* Also test single-slot real-fixup apply helper at offset 4096 + 4088 first?
               Wait: test apply_real_fixup_slot on offset 16384 separately, then apply_mapped_segments! */
            kira_dyld4_write_u64_le(arena_bytes + 16384U,
                (1ULL << 63) | (1ULL << 48) | (0xABCDULL << 32) | 0x3000ULL);

            if (kira_dyld4_parse_fixups_header(fixups, sizeof(fixups), &hdr) != KIRA_DYLD4_OK ||
                kira_dyld4_parse_starts_in_segment(fixups, sizeof(fixups), &hdr, 1U, &seg_starts) != KIRA_DYLD4_OK) {
                kira_dyld4_arena_free(&seg_arena);
                return -917;
            }
            if (kira_dyld4_apply_real_fixup_slot(arena_bytes, KIRA_HUGEPAGE_SIZE, 16384U,
                                                 0x100000000ULL, KIRA_HUGEPAGE_SIZE, 0x4000ULL,
                                                 fixups, sizeof(fixups), &hdr, &seg_starts,
                                                 kira_dyld4_selftest_resolver,
                                                 (void *)(uintptr_t)k_syms,
                                                 k_nonce, &slot_dec, &slot_written) != KIRA_DYLD4_OK ||
                slot_written != 0x100007000ULL ||
                kira_dyld4_read_u64_le(arena_bytes + 16384U) != 0x100007000ULL) {
                kira_dyld4_arena_free(&seg_arena);
                return -918;
            }

            /* Apply across mapped segments */
            mapped[0].seg_mem     = arena_bytes;
            mapped[0].seg_len     = 4096U;
            mapped[0].seg_vmaddr  = 0x100000000ULL;
            mapped[0].seg_fileoff = 0ULL;
            mapped[0].is_ro_const = false;

            mapped[1].seg_mem     = arena_bytes;
            mapped[1].seg_len     = KIRA_HUGEPAGE_SIZE;
            mapped[1].seg_vmaddr  = 0x100004000ULL;
            mapped[1].seg_fileoff = 0x4000ULL;
            mapped[1].is_ro_const = true;

            if (kira_dyld4_apply_mapped_segments(mapped, 2U,
                                                 0x100000000ULL, KIRA_HUGEPAGE_SIZE, 0x4000ULL,
                                                 fixups, sizeof(fixups),
                                                 kira_dyld4_selftest_resolver,
                                                 (void *)(uintptr_t)k_syms,
                                                 k_nonce, seals, 1U, &report) != KIRA_DYLD4_OK) {
                kira_dyld4_arena_free(&seg_arena);
                return -919;
            }
            if (report.segments_patched != 1U || report.fixups_applied != 3U ||
                report.auth_slots_verified != 2U || report.ro_const_sealed_count != 1U ||
                kira_dyld4_read_u64_le(arena_bytes + 16U) != 0x80004020ULL ||
                kira_dyld4_read_u64_le(arena_bytes + 24U) != 0x100005200ULL ||
                kira_dyld4_read_u64_le(arena_bytes + 4096U + 4088U) != 0x100006400ULL ||
                kira_dyld4_verify_ro_const_seal(arena_bytes, KIRA_HUGEPAGE_SIZE, k_nonce, &seals[0]) != KIRA_DYLD4_OK) {
                kira_dyld4_arena_free(&seg_arena);
                return -920;
            }
            {
                kira_truss_apple_proof_t proof;
                if (kira_dyld4_emit_proof(&report, seals, 1U, &proof) != KIRA_DYLD4_OK ||
                    kira_dyld4_verify_proof(&report, seals, 1U, &proof) != KIRA_DYLD4_OK) {
                    kira_dyld4_arena_free(&seg_arena);
                    return -933;
                }
                proof.digest_hi ^= 1ULL;
                if (kira_dyld4_verify_proof(&report, seals, 1U, &proof) != KIRA_DYLD4_ERR_FORMAT) {
                    kira_dyld4_arena_free(&seg_arena);
                    return -934;
                }
            }
        }

        kira_dyld4_arena_free(&seg_arena);
    }


    /* 6. Bounded ULEB128 decoding & exports trie lookup/resolve/cycle-protection */
    {
        /* ULEB128: 0x00 -> 0, 0x80 0x01 -> 128, 10-byte UINT64_MAX, overflow, truncated */
        static const uint8_t k_u_ok[] = { 0x80U, 0x01U };
        static const uint8_t k_u_max[] = {
            0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x01U
        };
        static const uint8_t k_u_ovf[] = {
            0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x02U
        };
        static const uint8_t k_u_trunc[] = { 0x80U };
        size_t off = 0U;
        uint64_t uval = 0ULL;

        if (kira_dyld4_read_uleb128(k_u_ok, sizeof(k_u_ok), &off, &uval) != KIRA_DYLD4_OK ||
            uval != 128ULL || off != 2U) {
            return -921;
        }
        off = 0U;
        if (kira_dyld4_read_uleb128(k_u_max, sizeof(k_u_max), &off, &uval) != KIRA_DYLD4_OK ||
            uval != UINT64_MAX || off != 10U) {
            return -922;
        }
        off = 0U;
        if (kira_dyld4_read_uleb128(k_u_ovf, sizeof(k_u_ovf), &off, &uval) != KIRA_DYLD4_ERR_OVERFLOW) {
            return -923;
        }
        off = 0U;
        if (kira_dyld4_read_uleb128(k_u_trunc, sizeof(k_u_trunc), &off, &uval) != KIRA_DYLD4_ERR_TRUNCATED) {
            return -924;
        }

        /* Exports trie with 2 symbols:
         *   "_foo" -> REGULAR, offset 0x1200
         *   "_bar" -> REEXPORT, ordinal 1, import "_baz"
         * Layout:
         *   Node 0 (offset 0): term_size=0, child_count=1, edge="_", child_off=5
         *   Node 1 (offset 5): term_size=0, child_count=2, edge="foo", child_off=19, edge="bar", child_off=24
         *   Node 2 (offset 19): term_size=3, flags=0x00, addr=0x1200 (0x80, 0x24), child_count=0
         *   Node 3 (offset 24): term_size=7, flags=0x08, ord=1, "_baz\0", child_count=0
         */
        {
            static const uint8_t k_trie[] = {
                /* 0: */  0x00U, 0x01U, '_', 0x00U, 0x05U,
                /* 5: */  0x00U, 0x02U, 'f', 'o', 'o', 0x00U, 19U, 'b', 'a', 'r', 0x00U, 24U, 0x00U, 0x00U,
                /* 19: */ 0x03U, 0x00U, 0x80U, 0x24U, 0x00U,
                /* 24: */ 0x07U, 0x08U, 0x01U, '_', 'b', 'a', 'z', 0x00U, 0x00U
            };
            kira_dyld4_export_info_t einfo;
            uint64_t resolved = 0ULL;
            kira_dyld4_export_table_t etable;

            if (kira_dyld4_exports_trie_lookup(k_trie, sizeof(k_trie), "_foo", &einfo) != KIRA_DYLD4_OK ||
                einfo.address != 0x1200ULL || einfo.is_reexport) {
                return -925;
            }
            if (kira_dyld4_exports_trie_resolve_addr(k_trie, sizeof(k_trie), "_foo",
                                                     0x100000000ULL, 0x10000ULL, 0x4000ULL,
                                                     &einfo, &resolved) != KIRA_DYLD4_OK ||
                resolved != 0x100005200ULL) {
                return -926;
            }
            if (kira_dyld4_exports_trie_lookup(k_trie, sizeof(k_trie), "_bar", &einfo) != KIRA_DYLD4_OK ||
                !einfo.is_reexport || einfo.reexport_ordinal != 1ULL ||
                strcmp(einfo.import_name, "_baz") != 0) {
                return -927;
            }
            if (kira_dyld4_exports_trie_lookup(k_trie, sizeof(k_trie), "_missing", &einfo) != KIRA_DYLD4_ERR_UNRESOLVED) {
                return -928;
            }
            if (kira_dyld4_exports_trie_table_build(k_trie, sizeof(k_trie), 0U, &etable) != KIRA_DYLD4_OK ||
                etable.count != 2U ||
                strcmp(etable.entries[0].symbol_name, "_bar") != 0 ||
                strcmp(etable.entries[1].symbol_name, "_foo") != 0) {
                kira_dyld4_exports_trie_table_free(&etable);
                return -929;
            }
            kira_dyld4_exports_trie_table_free(&etable);

            /* Cycle in trie must fail closed with KIRA_DYLD4_ERR_CHAIN_CYCLE */
            {
                static const uint8_t k_cycle_trie[] = {
                    0x00U, 0x01U, 'a', 0x00U, 0x00U
                };
                if (kira_dyld4_exports_trie_lookup(k_cycle_trie, sizeof(k_cycle_trie), "aa", &einfo) !=
                    KIRA_DYLD4_ERR_CHAIN_CYCLE) {
                    return -930;
                }
            }

            /* Conflicting export flags (REEXPORT | STUB_AND_RESOLVER) must fail */
            {
                static const uint8_t k_bad_flags_trie[] = {
                    0x00U, 0x01U, '_', 'x', 0x00U, 0x06U,
                    0x05U, (uint8_t)(KIRA_DYLD4_EXPORT_REEXPORT | KIRA_DYLD4_EXPORT_STUB_AND_RESOLVER),
                    0x01U, '_', 'y', 0x00U, 0x00U
                };
                if (kira_dyld4_exports_trie_lookup(k_bad_flags_trie, sizeof(k_bad_flags_trie),
                                                   "_x", &einfo) != KIRA_DYLD4_ERR_FORMAT) {
                    return -931;
                }
            }

            /* Signed addend underflow/overflow must fail with KIRA_DYLD4_ERR_OVERFLOW */
            {
                uint64_t out_v = 0ULL;
                if (kira_dyld4_add_signed_offset(0x10ULL, -32, &out_v) != KIRA_DYLD4_ERR_OVERFLOW ||
                    kira_dyld4_add_signed_offset(UINT64_MAX - 4ULL, 10, &out_v) != KIRA_DYLD4_ERR_OVERFLOW) {
                    return -932;
                }
            }
        }
    }

    /* 7. Subtraction-safe 64-bit table bounds, stride/cycle termination,
     *    2 MiB HugePage arena alignment, and deterministic FNV-1a-64 chain digest. */
    {
        /* 7a. Subtraction-safe 64-bit range helper (no 4 MiB cap) */
        if (!kira_dyld4_u64_sub_range_ok(16ULL * 1024ULL * 1024ULL,
                                         8ULL * 1024ULL * 1024ULL,
                                         8ULL * 1024ULL * 1024ULL) ||
            kira_dyld4_u64_sub_range_ok(16ULL, 20ULL, 0ULL) ||
            kira_dyld4_u64_sub_range_ok(UINT64_MAX, UINT64_MAX - 4ULL, 8ULL)) {
            return -936;
        }

        /* 7b. Fixups table bounds (> 4 MiB payload ok, overlap/overflow rejected) */
        {
            kira_dyld4_fixups_hdr_t ok_hdr;
            memset(&ok_hdr, 0, sizeof(ok_hdr));
            ok_hdr.fixups_version = KIRA_DYLD4_FIXUPS_VERSION_0;
            ok_hdr.starts_offset  = 28U;
            ok_hdr.imports_offset = 1024U;
            ok_hdr.symbols_offset = 6U * 1024U * 1024U; /* > 4 MiB */
            ok_hdr.imports_count  = 16U;
            ok_hdr.imports_format = KIRA_DYLD4_CHAINED_IMPORT_ADDEND64;
            ok_hdr.symbols_format = KIRA_DYLD4_SYMBOLS_UNCOMPRESSED;
            if (kira_dyld4_validate_fixups_tables_bounds(&ok_hdr, 8U * 1024U * 1024U) != KIRA_DYLD4_OK) {
                return -937;
            }
            /* Overlapping imports and symbols must fail closed */
            ok_hdr.symbols_offset = 1032U;
            if (kira_dyld4_validate_fixups_tables_bounds(&ok_hdr, 8U * 1024U * 1024U) != KIRA_DYLD4_ERR_BOUNDS) {
                return -938;
            }
            /* Excessive imports_count must fail closed */
            ok_hdr.symbols_offset = 6U * 1024U * 1024U;
            ok_hdr.imports_count  = KIRA_DYLD4_MAX_IMPORTS + 1U;
            if (kira_dyld4_validate_fixups_tables_bounds(&ok_hdr, 8U * 1024U * 1024U) != KIRA_DYLD4_ERR_OVERFLOW) {
                return -939;
            }
            if (kira_dyld4_validate_fixups_tables_bounds(NULL, 64U) != KIRA_DYLD4_ERR_ARG) {
                return -940;
            }
        }

        /* 7c. Stride & self-pointer/cycle termination checks */
        {
            uint64_t next_off = 0ULL;
            if (kira_dyld4_validate_chain_stride_bounds(
                    0ULL, 64ULL, KIRA_DYLD4_PTR_64_OFFSET, 2U, &next_off) != KIRA_DYLD4_OK ||
                next_off != 8ULL) {
                return -941;
            }
            if (kira_dyld4_validate_chain_stride_bounds(
                    8ULL, 64ULL, KIRA_DYLD4_PTR_64_OFFSET, 0U, &next_off) != KIRA_DYLD4_OK ||
                next_off != 0ULL) {
                return -942;
            }
            /* next_raw=1 with 4B stride overlaps current 8B slot */
            if (kira_dyld4_validate_chain_stride_bounds(
                    0ULL, 64ULL, KIRA_DYLD4_PTR_64, 1U, &next_off) != KIRA_DYLD4_ERR_CHAIN_CYCLE) {
                return -943;
            }
            /* Out-of-bounds jump past region end */
            if (kira_dyld4_validate_chain_stride_bounds(
                    0ULL, 16ULL, KIRA_DYLD4_PTR_ARM64E, 2U, &next_off) != KIRA_DYLD4_ERR_BOUNDS) {
                return -944;
            }
        }

        /* 7d. 2 MiB HugePage rebase arena validation (positive + negative) */
        {
            kira_huge_buf_t arena2m;
            kira_huge_buf_t bad_arena;
            uint8_t dummy[64];
            memset(dummy, 0, sizeof(dummy));

            if (kira_dyld4_arena_alloc_fixups(KIRA_HUGEPAGE_SIZE, &arena2m) != KIRA_DYLD4_OK) {
                return -945;
            }
            if (kira_dyld4_validate_rebase_arena_2m(&arena2m, KIRA_HUGEPAGE_SIZE) != KIRA_DYLD4_OK) {
                kira_dyld4_arena_free(&arena2m);
                return -946;
            }
            kira_dyld4_arena_free(&arena2m);

            /* Misaligned / non-2M-multiple mapped_len must be rejected */
            bad_arena.ptr = dummy + 1U;
            bad_arena.mapped_len = KIRA_HUGEPAGE_SIZE;
            bad_arena.hugepage_hint = false;
            if (kira_dyld4_validate_rebase_arena_2m(&bad_arena, KIRA_HUGEPAGE_SIZE) != KIRA_DYLD4_ERR_BOUNDS ||
                kira_dyld4_validate_rebase_arena_2m(NULL, KIRA_HUGEPAGE_SIZE) != KIRA_DYLD4_ERR_ARG ||
                kira_dyld4_validate_rebase_arena_2m(&bad_arena, 0U) != KIRA_DYLD4_ERR_ARG) {
                return -947;
            }
        }

        /* 7e. Deterministic 0-float FNV-1a-64 fixup-chain digest */
        {
            uint8_t chain_buf[32];
            uint64_t d1 = 0ULL, d2 = 0ULL, d3 = 0ULL;
            uint32_t n1 = 0U, n2 = 0U;
            memset(chain_buf, 0, sizeof(chain_buf));
            /* Node 0: ARM64E rebase target=0x1000, next=1 (+8B) */
            kira_dyld4_write_u64_le(chain_buf + 0U, (1ULL << 51) | 0x1000ULL);
            /* Node 1: ARM64E rebase target=0x2000, next=0 (end) */
            kira_dyld4_write_u64_le(chain_buf + 8U, 0x2000ULL);

            if (kira_dyld4_chain_digest_fnv1a64(chain_buf, sizeof(chain_buf), 0U,
                                                KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                                16U, 8U, &d1, &n1) != KIRA_DYLD4_OK ||
                kira_dyld4_chain_digest_fnv1a64(chain_buf, sizeof(chain_buf), 0U,
                                                KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                                16U, 8U, &d2, &n2) != KIRA_DYLD4_OK ||
                n1 != 2U || n2 != 2U || d1 == 0ULL || d1 != d2) {
                return -948;
            }
            /* Mutating target must change digest */
            kira_dyld4_write_u64_le(chain_buf + 8U, 0x2008ULL);
            if (kira_dyld4_chain_digest_fnv1a64(chain_buf, sizeof(chain_buf), 0U,
                                                KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                                16U, 8U, &d3, &n2) != KIRA_DYLD4_OK ||
                d3 == d1) {
                return -949;
            }
            /* Step limit truncation must fail closed with cycle error */
            if (kira_dyld4_chain_digest_fnv1a64(chain_buf, sizeof(chain_buf), 0U,
                                                KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                                16U, 1U, &d3, &n2) != KIRA_DYLD4_ERR_CHAIN_CYCLE) {
                return -950;
            }
        }

        /* 7f. 2 MiB staging buffer + alignment/cycle/OOB rejection + valid chain apply */
        {
            kira_huge_buf_t stage;
            kira_dyld4_fixups_hdr_t dummy_hdr;
            uint8_t *buf;
            uint64_t next_off = 0ULL;
            uint32_t applied = 0U;
            uint32_t auth_slots = 0U;
            uint32_t count = 0U;
            size_t last_off = 0U;
            const uint64_t base_vm = 0x100000000ULL;
            const uint64_t slide = 0x4000ULL;

            memset(&stage, 0, sizeof(stage));
            memset(&dummy_hdr, 0, sizeof(dummy_hdr));
            if (kira_dyld4_stage_alloc_2m(0U, &stage) != KIRA_DYLD4_ERR_ARG ||
                kira_dyld4_stage_alloc_2m(64U, NULL) != KIRA_DYLD4_ERR_ARG) {
                return -951;
            }
            if (kira_dyld4_stage_alloc_2m(64U, &stage) != KIRA_DYLD4_OK ||
                !kira_huge_truss_buf_valid(&stage, KIRA_HUGEPAGE_SIZE)) {
                kira_huge_free(&stage);
                return -952;
            }
            buf = (uint8_t *)stage.ptr;

            /* Misaligned cur_off must be rejected for both 4B and 8B strides */
            if (kira_dyld4_validate_chain_stride_bounds(
                    2ULL, KIRA_HUGEPAGE_SIZE, KIRA_DYLD4_PTR_64, 0U, &next_off) != KIRA_DYLD4_ERR_FORMAT ||
                kira_dyld4_validate_chain_stride_bounds(
                    4ULL, KIRA_HUGEPAGE_SIZE, KIRA_DYLD4_PTR_ARM64E_USERLAND24, 0U, &next_off) != KIRA_DYLD4_ERR_FORMAT) {
                kira_huge_free(&stage);
                return -953;
            }

            /* Overlapping/cyclic next=1 with 4B stride must be rejected */
            kira_dyld4_write_u64_le(buf + 0U, (1ULL << 51) | 0x100ULL);
            if (kira_dyld4_validate_chain(buf, 64U, 0U, KIRA_DYLD4_PTR_64_OFFSET,
                                          0U, 8U, &count) != KIRA_DYLD4_ERR_BOUNDS) {
                kira_huge_free(&stage);
                return -954;
            }

            /* OOB jump past region end must be rejected */
            kira_dyld4_write_u64_le(buf + 0U, (4ULL << 51) | 0x100ULL);
            if (kira_dyld4_validate_chain(buf, 32U, 0U, KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                          0U, 8U, &count) != KIRA_DYLD4_ERR_BOUNDS) {
                kira_huge_free(&stage);
                return -955;
            }

            /* Valid 2-node ARM64E_USERLAND24 rebase chain on 2 MiB staging buffer */
            kira_dyld4_write_u64_le(buf + 0U, (1ULL << 51) | 0x1200ULL);
            kira_dyld4_write_u64_le(buf + 8U, 0x2400ULL);
            if (kira_dyld4_validate_chain(buf, KIRA_HUGEPAGE_SIZE, 0U,
                                          KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                          0U, 8U, &count) != KIRA_DYLD4_OK ||
                count != 2U) {
                kira_huge_free(&stage);
                return -956;
            }
            if (kira_dyld4_apply_chain_at(buf, KIRA_HUGEPAGE_SIZE, 0U,
                                          base_vm, slide, 0U,
                                          buf, 0U, &dummy_hdr,
                                          KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                          NULL, NULL,
                                          &applied, &auth_slots, &last_off) != KIRA_DYLD4_OK ||
                applied != 2U || auth_slots != 0U || last_off != 8U ||
                kira_dyld4_read_u64_le(buf + 0U) != base_vm + slide + 0x1200ULL ||
                kira_dyld4_read_u64_le(buf + 8U) != base_vm + slide + 0x2400ULL) {
                kira_huge_free(&stage);
                return -957;
            }

            kira_huge_free(&stage);
            if (stage.ptr != NULL) {
                return -958;
            }
        }
    }

    /* 8. 2 MiB+ HugePage RestrictedSids intersection, monotonic TSYNC seal,
     *    0-float INT8 guard score, and replayable fixup contract digests. */
    {
        static const kira_dyld4_sid_entry_t k_primary[] = {
            { 0xAAA1ULL, KIRA_DYLD4_L3_PERM_READ | KIRA_DYLD4_L3_PERM_WRITE |
                         KIRA_DYLD4_L3_PERM_REBASE | KIRA_DYLD4_L3_PERM_BIND |
                         KIRA_DYLD4_L3_PERM_PAC_AUTH, 0U },
            { 0xBBB2ULL, KIRA_DYLD4_L3_PERM_EXEC, 0U }
        };
        static const kira_dyld4_sid_entry_t k_restricted[] = {
            { 0xAAA1ULL, KIRA_DYLD4_L3_PERM_READ | KIRA_DYLD4_L3_PERM_REBASE |
                         KIRA_DYLD4_L3_PERM_BIND | KIRA_DYLD4_L3_PERM_PAC_AUTH, 0U }
        };
        static const kira_dyld4_sid_entry_t k_disjoint[] = {
            { 0xCCC3ULL, KIRA_DYLD4_L3_PERM_READ, 0U }
        };
        kira_dyld4_l3_sandbox_t sb;
        uint32_t eff = 0U;
        uint64_t d1 = 0ULL;
        uint64_t d2 = 0ULL;

        /* Dual-pass intersection: restricted subset, disjoint -> 0, empty -> 0 */
        if (kira_dyld4_l3_dual_pass_intersect(k_primary, 2U, k_restricted, 1U,
                                              true, &eff) != KIRA_DYLD4_OK ||
            eff != (KIRA_DYLD4_L3_PERM_READ | KIRA_DYLD4_L3_PERM_REBASE |
                    KIRA_DYLD4_L3_PERM_BIND | KIRA_DYLD4_L3_PERM_PAC_AUTH)) {
            return -959;
        }
        if (kira_dyld4_l3_dual_pass_intersect(k_primary, 2U, k_disjoint, 1U,
                                              true, &eff) != KIRA_DYLD4_OK ||
            eff != 0U) {
            return -960;
        }
        if (kira_dyld4_l3_dual_pass_intersect(k_primary, 2U, NULL, 0U,
                                              true, &eff) != KIRA_DYLD4_OK ||
            eff != 0U) {
            return -961;
        }

        /* 6 MiB multi-hugepage arena proves no 4 MiB cap */
        if (kira_dyld4_l3_sandbox_init(&sb, (size_t)6U * 1024U * 1024U,
                                       k_primary, 2U, k_restricted, 1U, true) != KIRA_DYLD4_OK) {
            return -962;
        }
        if (kira_dyld4_validate_rebase_arena_2m(&sb.arena, (size_t)6U * 1024U * 1024U) != KIRA_DYLD4_OK) {
            kira_dyld4_l3_sandbox_free(&sb);
            return -963;
        }

        /* Require hardware TSYNC with invalid FD must fail closed */
        if (kira_dyld4_l3_sandbox_seal_tsync(&sb, -1, true) != KIRA_DYLD4_ERR_POLICY ||
            sb.hdr->sealed != 0U) {
            kira_dyld4_l3_sandbox_free(&sb);
            return -964;
        }

        /* Fallback software monotonic seal succeeds and is idempotent */
        if (kira_dyld4_l3_sandbox_seal_tsync(&sb, -1, false) != KIRA_DYLD4_OK ||
            sb.hdr->sealed != 1U ||
            (sb.hdr->seal_flags & (KIRA_DYLD4_L3_SEAL_MONO | KIRA_DYLD4_L3_SEAL_TSYNC_SW)) !=
                (KIRA_DYLD4_L3_SEAL_MONO | KIRA_DYLD4_L3_SEAL_TSYNC_SW) ||
            kira_dyld4_l3_sandbox_seal_tsync(&sb, -1, false) != KIRA_DYLD4_OK) {
            kira_dyld4_l3_sandbox_free(&sb);
            return -965;
        }

        /* Denied permission (EXEC dropped by RestrictedSids) must fail closed */
        if (kira_dyld4_l3_sandbox_record_fixup_digest(&sb, 0x10U, 0x2000ULL, 0U,
                                                      KIRA_DYLD4_L3_PERM_EXEC,
                                                      false, true, &d1) != KIRA_DYLD4_ERR_POLICY) {
            kira_dyld4_l3_sandbox_free(&sb);
            return -966;
        }

        /* Permitted fixups chain deterministic FNV-1a-64 contract digests */
        if (kira_dyld4_l3_sandbox_record_fixup_digest(&sb, 0x10U, 0x2000ULL, 1U,
                                                      KIRA_DYLD4_L3_PERM_REBASE |
                                                      KIRA_DYLD4_L3_PERM_PAC_AUTH,
                                                      false, true, &d1) != KIRA_DYLD4_OK ||
            kira_dyld4_l3_sandbox_record_fixup_digest(&sb, 0x18U, 0x0001ULL, 2U,
                                                      KIRA_DYLD4_L3_PERM_BIND,
                                                      true, false, &d2) != KIRA_DYLD4_OK ||
            sb.hdr->digest_count != 2U || d1 == 0ULL || d2 == d1 ||
            sb.digests[1].digest != d2 || sb.hdr->chain_digest != d2 ||
            sb.digests[1].guard_score_i8 <= sb.digests[0].guard_score_i8) {
            kira_dyld4_l3_sandbox_free(&sb);
            return -967;
        }

        kira_dyld4_l3_sandbox_free(&sb);
        if (sb.arena.ptr != NULL) {
            return -968;
        }
    }

    /* 9. Multi-segment pointer-chain walker, cross-page overlap/cycle rejection,
     *    overflow-safe bind/addend bounds, 6 MiB HugePage arena (no 4 MiB cap),
     *    post-fixup __DATA_CONST RO freeze verification, and replayable digest. */
    {
        kira_dyld4_fixups_hdr_t hdr;
        uint8_t fixups[160];
        uint8_t seg_const[8192];
        uint8_t seg_data[4096];
        kira_dyld4_mapped_segment_t segs[2];
        kira_dyld4_ro_const_seal_t ro_seal;
        kira_dyld4_multiseg_digest_t dig1;
        uint64_t resolved = 0ULL;

        /* 9a. Overflow-safe bind/addend/ordinal checks */
        memset(&hdr, 0, sizeof(hdr));
        hdr.fixups_version = KIRA_DYLD4_FIXUPS_VERSION_0;
        hdr.imports_count  = 0U;
        hdr.symbols_offset = 96U;
        if (kira_dyld4_bind_addend_checked(&hdr, sizeof(fixups), 0U, 0U,
                                           0x100000000ULL, 0, 0, &resolved) != KIRA_DYLD4_ERR_ORDINAL) {
            return -969;
        }
        hdr.imports_count = 2U;
        if (kira_dyld4_bind_addend_checked(&hdr, sizeof(fixups), 2U, 0U,
                                           0x100000000ULL, 0, 0, &resolved) != KIRA_DYLD4_ERR_ORDINAL ||
            kira_dyld4_bind_addend_checked(&hdr, sizeof(fixups), 0U, 128U,
                                           0x100000000ULL, 0, 0, &resolved) != KIRA_DYLD4_ERR_BOUNDS ||
            kira_dyld4_bind_addend_checked(&hdr, sizeof(fixups), 0U, 0U,
                                           UINT64_MAX - 8ULL, 16, 0, &resolved) != KIRA_DYLD4_ERR_OVERFLOW ||
            kira_dyld4_bind_addend_checked(&hdr, sizeof(fixups), 0U, 0U,
                                           0x10ULL, -32, 0, &resolved) != KIRA_DYLD4_ERR_OVERFLOW ||
            kira_dyld4_bind_addend_checked(&hdr, sizeof(fixups), 0U, 0U,
                                           0x100000000ULL, 0x20, -0x08, &resolved) != KIRA_DYLD4_OK ||
            resolved != 0x100000018ULL) {
            return -970;
        }

        /* 9b. Multi-segment LC_DYLD_CHAINED_FIXUPS fixture (2 segments):
         *   - header: 0..27 (1 import at 96, symbol "_msym" at 112)
         *   - starts_in_image: 28..39 (seg_count=2, seg0 rel=12 -> 40, seg1 rel=40 -> 68)
         *   - seg0 starts_in_segment at 40: page_size=4096, page_count=2, ARM64E_USERLAND24
         *     page 0 -> +16 (auth bind ord=0), page 1 -> +8 (rebase target=0x2200)
         *   - seg1 starts_in_segment at 68: page_size=4096, page_count=1, PTR_64_OFFSET
         *     page 0 -> +24 (rebase target=0x3300)
         */
        memset(fixups, 0, sizeof(fixups));
        memset(seg_const, 0, sizeof(seg_const));
        memset(seg_data, 0, sizeof(seg_data));

        kira_dyld4_write_u32_le(fixups + 0U, 0U);
        kira_dyld4_write_u32_le(fixups + 4U, 28U);
        kira_dyld4_write_u32_le(fixups + 8U, 96U);
        kira_dyld4_write_u32_le(fixups + 12U, 112U);
        kira_dyld4_write_u32_le(fixups + 16U, 1U);
        kira_dyld4_write_u32_le(fixups + 20U, KIRA_DYLD4_CHAINED_IMPORT_ADDEND);
        kira_dyld4_write_u32_le(fixups + 24U, 0U);

        kira_dyld4_write_u32_le(fixups + 28U, 2U);
        kira_dyld4_write_u32_le(fixups + 32U, 12U); /* seg0 at 40 */
        kira_dyld4_write_u32_le(fixups + 36U, 40U); /* seg1 at 68 */

        /* seg0 (__DATA_CONST) */
        kira_dyld4_write_u32_le(fixups + 40U, 26U);
        kira_dyld4_write_u16_le(fixups + 44U, 4096U);
        kira_dyld4_write_u16_le(fixups + 46U, (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24);
        kira_dyld4_write_u64_le(fixups + 48U, 0x4000ULL);
        kira_dyld4_write_u32_le(fixups + 56U, 0U);
        kira_dyld4_write_u16_le(fixups + 60U, 2U);
        kira_dyld4_write_u16_le(fixups + 62U, 16U); /* page 0 + 16 */
        kira_dyld4_write_u16_le(fixups + 64U, 8U);  /* page 1 + 8 */

        /* seg1 (__DATA) */
        kira_dyld4_write_u32_le(fixups + 68U, 24U);
        kira_dyld4_write_u16_le(fixups + 72U, 4096U);
        kira_dyld4_write_u16_le(fixups + 74U, (uint16_t)KIRA_DYLD4_PTR_64_OFFSET);
        kira_dyld4_write_u64_le(fixups + 76U, 0x8000ULL);
        kira_dyld4_write_u32_le(fixups + 84U, 0U);
        kira_dyld4_write_u16_le(fixups + 88U, 1U);
        kira_dyld4_write_u16_le(fixups + 90U, 24U); /* page 0 + 24 */

        /* import[0] and symbol */
        kira_dyld4_write_u32_le(fixups + 96U, 1U);
        kira_dyld4_write_u32_le(fixups + 100U, 0x10U);
        memcpy(fixups + 112U, "_msym\0", 6U);

        /* Populate fixup slots */
        kira_dyld4_write_u64_le(seg_const + 16U,
            (1ULL << 63) | (1ULL << 62) | (1ULL << 48) | (0x1234ULL << 32) | 0ULL);
        kira_dyld4_write_u64_le(seg_const + 4096U + 8U, 0x2200ULL);
        kira_dyld4_write_u64_le(seg_data + 24U, 0x3300ULL);

        segs[0].seg_mem     = seg_const;
        segs[0].seg_len     = sizeof(seg_const);
        segs[0].seg_vmaddr  = 0x100004000ULL;
        segs[0].seg_fileoff = 0x4000ULL;
        segs[0].is_ro_const = true;

        segs[1].seg_mem     = seg_data;
        segs[1].seg_len     = sizeof(seg_data);
        segs[1].seg_vmaddr  = 0x100008000ULL;
        segs[1].seg_fileoff = 0x8000ULL;
        segs[1].is_ro_const = false;

        if (kira_dyld4_seal_ro_const(seg_const, sizeof(seg_const), 0x4000ULL,
                                     k_nonce, 2U, 1U, &ro_seal) != KIRA_DYLD4_OK) {
            return -971;
        }

        /* 9c. Verify with 6 MiB HugePage arena (no 4 MiB cap) & replay digest */
        if (kira_dyld4_multiseg_verify_and_freeze(
                segs, 2U, 0x100000000ULL, 0x4000ULL,
                fixups, sizeof(fixups), k_nonce, &ro_seal, 1U,
                (size_t)6U * 1024U * 1024U, &dig1) != KIRA_DYLD4_OK ||
            dig1.segments_walked != 2U || dig1.chains_walked != 3U ||
            dig1.nodes_validated != 3U || dig1.bind_nodes != 1U ||
            dig1.rebase_nodes != 2U || dig1.auth_nodes != 1U ||
            dig1.ro_const_verified != 1U || !dig1.ro_const_frozen ||
            dig1.digest == 0ULL || dig1.max_guard_score_i8 < 0) {
            return -972;
        }
        if (kira_dyld4_replay_multiseg_digest(
                segs, 2U, 0x100000000ULL, 0x4000ULL,
                fixups, sizeof(fixups), k_nonce, &ro_seal, 1U,
                (size_t)6U * 1024U * 1024U, &dig1) != KIRA_DYLD4_OK) {
            return -973;
        }
        /* Tampered digest must fail replay */
        {
            kira_dyld4_multiseg_digest_t bad_dig = dig1;
            bad_dig.digest ^= 0x1ULL;
            if (kira_dyld4_replay_multiseg_digest(
                    segs, 2U, 0x100000000ULL, 0x4000ULL,
                    fixups, sizeof(fixups), k_nonce, &ro_seal, 1U,
                    (size_t)6U * 1024U * 1024U, &bad_dig) != KIRA_DYLD4_ERR_CLOSURE) {
                return -974;
            }
        }
        /* Unsealed / size-mismatch / tampered __DATA_CONST must fail closed */
        {
            kira_dyld4_ro_const_seal_t unsealed = ro_seal;
            unsealed.sealed = false;
            if (kira_dyld4_verify_ro_const_freeze(seg_const, sizeof(seg_const),
                                                  k_nonce, &unsealed) != KIRA_DYLD4_ERR_POLICY ||
                kira_dyld4_verify_ro_const_freeze(seg_const, sizeof(seg_const) - 8U,
                                                  k_nonce, &ro_seal) != KIRA_DYLD4_ERR_BOUNDS) {
                return -975;
            }
            seg_const[4096U + 12U] ^= 0x01U;
            if (kira_dyld4_verify_ro_const_freeze(seg_const, sizeof(seg_const),
                                                  k_nonce, &ro_seal) != KIRA_DYLD4_ERR_CLOSURE) {
                return -976;
            }
            seg_const[4096U + 12U] ^= 0x01U;
        }
        /* Cross-page chain overlap (page 0 jumps directly onto page 1 start) must fail closed */
        {
            kira_dyld4_multiseg_digest_t dig_bad;
            /* Delta from +16 to +(4096+8) is 4088 bytes = 511 * 8B stride */
            kira_dyld4_write_u64_le(seg_const + 16U,
                (1ULL << 63) | (1ULL << 62) | (511ULL << 51) | (1ULL << 48) | (0x1234ULL << 32) | 0ULL);
            if (kira_dyld4_seal_ro_const(seg_const, sizeof(seg_const), 0x4000ULL,
                                         k_nonce, 2U, 1U, &ro_seal) != KIRA_DYLD4_OK ||
                kira_dyld4_multiseg_verify_and_freeze(
                    segs, 2U, 0x100000000ULL, 0x4000ULL,
                    fixups, sizeof(fixups), k_nonce, &ro_seal, 1U,
                    KIRA_HUGEPAGE_SIZE, &dig_bad) != KIRA_DYLD4_ERR_CHAIN_CYCLE) {
                return -977;
            }
        }
    }

    /* 10. Hardened 2 MiB+ staging arena (no 4 MiB cap), strict W^X/auth-pointer
     *     integrity check, stride alignment, and max-hop chain audit. */
    {
        kira_dyld4_hardened_stage_t hstage;
        uint8_t region[64];
        uint32_t hops = 0U;
        size_t six_mib_entries = ((size_t)6U * 1024U * 1024U) / sizeof(kira_dyld4_hardened_entry_t);

        /* W^X violation and auth-pointer policy checks */
        if (kira_dyld4_hardened_wx_auth_check(true, true, true, true,
                                              (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                              0U, 0x0FU) != KIRA_DYLD4_ERR_POLICY ||
            kira_dyld4_hardened_wx_auth_check(false, true, false, true,
                                              (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                              0U, 0x0FU) != KIRA_DYLD4_ERR_PAC_DIVERSITY ||
            kira_dyld4_hardened_wx_auth_check(false, true, true, true,
                                              (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                              2U, 0x03U) != KIRA_DYLD4_ERR_PAC_DIVERSITY ||
            kira_dyld4_hardened_wx_auth_check(false, true, true, true,
                                              0xFFFFU, 0U, 0x0FU) != KIRA_DYLD4_ERR_FORMAT ||
            kira_dyld4_hardened_wx_auth_check(false, true, true, true,
                                              (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24,
                                              1U, 0x0FU) != KIRA_DYLD4_OK) {
            return -978;
        }

        /* 6 MiB 2 MiB-aligned staging arena (proves zero 4 MiB cap) */
        if (kira_dyld4_hardened_stage_init(&hstage, six_mib_entries, 4U) != KIRA_DYLD4_OK ||
            hstage.entry_cap < six_mib_entries ||
            kira_dyld4_validate_rebase_arena_2m(&hstage.arena,
                                                (size_t)6U * 1024U * 1024U) != KIRA_DYLD4_OK) {
            kira_dyld4_hardened_stage_free(&hstage);
            return -979;
        }

        /* Build 2-node ARM64E_USERLAND24 auth chain: +0 (auth rebase next=1*8B) -> +8 (auth bind ord=0) */
        memset(region, 0, sizeof(region));
        kira_dyld4_write_u64_le(region + 0U,
            (1ULL << 63) | (1ULL << 51) | (1ULL << 48) | (0x0001ULL << 32) | 0x2000ULL);
        kira_dyld4_write_u64_le(region + 8U,
            (1ULL << 63) | (1ULL << 62) | (1ULL << 48) | (0x0002ULL << 32) | 0ULL);

        /* Misaligned start_offset for 8-byte stride format must fail closed */
        if (kira_dyld4_hardened_stage_audit_chain(&hstage, region, sizeof(region), 4U,
                                                  KIRA_DYLD4_PTR_ARM64E_USERLAND24, 1U,
                                                  false, true, true, 0x0FU, &hops) != KIRA_DYLD4_ERR_FORMAT) {
            kira_dyld4_hardened_stage_free(&hstage);
            return -980;
        }

        /* Valid 2-node auth chain succeeds and updates digest */
        if (kira_dyld4_hardened_stage_audit_chain(&hstage, region, sizeof(region), 0U,
                                                  KIRA_DYLD4_PTR_ARM64E_USERLAND24, 1U,
                                                  false, true, true, 0x0FU, &hops) != KIRA_DYLD4_OK ||
            hops != 2U || hstage.entry_count != 2U ||
            hstage.digest == KIRA_DYLD4_HARDENED_FNV_OFFSET) {
            kira_dyld4_hardened_stage_free(&hstage);
            return -981;
        }

        /* Max-hop limit exceeded (max_hops=1 on 2-node chain) must fail with ERR_CHAIN_CYCLE */
        hstage.max_hops = 1U;
        if (kira_dyld4_hardened_stage_audit_chain(&hstage, region, sizeof(region), 0U,
                                                  KIRA_DYLD4_PTR_ARM64E_USERLAND24, 1U,
                                                  false, true, true, 0x0FU, &hops) != KIRA_DYLD4_ERR_CHAIN_CYCLE) {
            kira_dyld4_hardened_stage_free(&hstage);
            return -982;
        }

        kira_dyld4_hardened_stage_free(&hstage);
        if (hstage.arena.ptr != NULL) {
            return -983;
        }
    }

    /* 11. Hardened chained-fixup arena planner & atomic verifier (no 4 MiB cap):
     *     valid rebase/bind chain, cycle/loop reject, OOB import ordinal reject,
     *     misaligned offset reject, and fail-closed rollback verification. */
    {
        static const kira_dyld4_selftest_sym_t k_syms[] = {
            { "_atomic_sym", 0x80009000ULL },
            { NULL, 0ULL }
        };
        kira_dyld4_atomic_planner_t planner;
        kira_dyld4_fixups_hdr_t hdr;
        kira_dyld4_seg_starts_t seg_starts;
        uint8_t fixups[128];
        uint8_t seg_mem[64];
        uint32_t seg_count = 0U;
        uint64_t total_pages = 0ULL;
        uint32_t planned = 0U;
        size_t applied = 0U;
        size_t six_mib_slots = ((size_t)6U * 1024U * 1024U) / sizeof(kira_dyld4_atomic_slot_plan_t);

        /* Minimal valid LC_DYLD_CHAINED_FIXUPS fixture with 1 segment and 1 import */
        memset(fixups, 0, sizeof(fixups));
        kira_dyld4_write_u32_le(fixups + 0U, KIRA_DYLD4_FIXUPS_VERSION_0);
        kira_dyld4_write_u32_le(fixups + 4U, 28U);  /* starts_offset */
        kira_dyld4_write_u32_le(fixups + 8U, 64U);  /* imports_offset */
        kira_dyld4_write_u32_le(fixups + 12U, 80U); /* symbols_offset */
        kira_dyld4_write_u32_le(fixups + 16U, 1U);  /* imports_count */
        kira_dyld4_write_u32_le(fixups + 20U, KIRA_DYLD4_CHAINED_IMPORT);
        kira_dyld4_write_u32_le(fixups + 24U, KIRA_DYLD4_SYMBOLS_UNCOMPRESSED);

        /* starts_in_image at 28: seg_count=1, seg0 rel=8 -> 36 */
        kira_dyld4_write_u32_le(fixups + 28U, 1U);
        kira_dyld4_write_u32_le(fixups + 32U, 8U);

        /* starts_in_segment at 36: page_size=4096, ARM64E_USERLAND24, page_count=1 */
        kira_dyld4_write_u32_le(fixups + 36U, 24U);
        kira_dyld4_write_u16_le(fixups + 40U, 4096U);
        kira_dyld4_write_u16_le(fixups + 42U, (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24);
        kira_dyld4_write_u64_le(fixups + 44U, 0x4000ULL);
        kira_dyld4_write_u32_le(fixups + 52U, 0U);
        kira_dyld4_write_u16_le(fixups + 56U, 1U);
        kira_dyld4_write_u16_le(fixups + 58U, 0U);

        /* import[0] (name_offset=0) -> "_atomic_sym" at 80 */
        kira_dyld4_write_u32_le(fixups + 64U, 1U);
        memcpy(fixups + 80U, "_atomic_sym\0", 12U);

        if (kira_dyld4_atomic_validate_chain_header(fixups, sizeof(fixups),
                                                    &hdr, &seg_count,
                                                    &total_pages) != KIRA_DYLD4_OK ||
            seg_count != 1U || total_pages != 1ULL ||
            kira_dyld4_parse_starts_in_segment_checked(fixups, sizeof(fixups),
                                                       &hdr, seg_count, 0U,
                                                       &seg_starts) != KIRA_DYLD4_OK) {
            return -984;
        }

        /* 6 MiB 2 MiB-aligned HugePage planner arena (no 4 MiB cap) */
        if (kira_dyld4_atomic_planner_init(&planner, six_mib_slots, 4U, 1U) != KIRA_DYLD4_OK ||
            planner.plan_cap < six_mib_slots ||
            kira_dyld4_validate_rebase_arena_2m(&planner.arena,
                                                (size_t)6U * 1024U * 1024U) != KIRA_DYLD4_OK) {
            kira_dyld4_atomic_planner_free(&planner);
            return -985;
        }

        /* 11a. Negative: misaligned start offset (4B on 8B ARM64E stride) */
        memset(seg_mem, 0, sizeof(seg_mem));
        if (kira_dyld4_atomic_plan_and_verify_chain(
                &planner, seg_mem, sizeof(seg_mem), 4U,
                0x100000000ULL, 0x4000ULL, fixups, sizeof(fixups), &hdr, &seg_starts,
                kira_dyld4_selftest_resolver, (void *)(uintptr_t)k_syms,
                0x0FU, true, &planned) != KIRA_DYLD4_ERR_FORMAT ||
            planner.plan_count != 0U) {
            kira_dyld4_atomic_planner_free(&planner);
            return -986;
        }

        /* 11b. Negative: out-of-bounds import ordinal (ordinal=5 >= imports_count=1) */
        kira_dyld4_write_u64_le(seg_mem + 0U,
            (1ULL << 63) | (1ULL << 62) | (1ULL << 48) | (0x0042ULL << 32) | 5ULL);
        if (kira_dyld4_atomic_plan_and_verify_chain(
                &planner, seg_mem, sizeof(seg_mem), 0U,
                0x100000000ULL, 0x4000ULL, fixups, sizeof(fixups), &hdr, &seg_starts,
                kira_dyld4_selftest_resolver, (void *)(uintptr_t)k_syms,
                0x0FU, true, &planned) != KIRA_DYLD4_ERR_ORDINAL ||
            planner.plan_count != 0U) {
            kira_dyld4_atomic_planner_free(&planner);
            return -987;
        }

        /* 11c. Negative: cycle/max-hop exceeded rolls back planner cleanly */
        kira_dyld4_write_u64_le(seg_mem + 0U,
            (1ULL << 63) | (1ULL << 51) | (1ULL << 48) | (0x0011ULL << 32) | 0x1000ULL);
        kira_dyld4_write_u64_le(seg_mem + 8U,
            (1ULL << 63) | (1ULL << 62) | (1ULL << 48) | (0x0022ULL << 32) | 0ULL);
        planner.max_hops = 1U;
        if (kira_dyld4_atomic_plan_and_verify_chain(
                &planner, seg_mem, sizeof(seg_mem), 0U,
                0x100000000ULL, 0x4000ULL, fixups, sizeof(fixups), &hdr, &seg_starts,
                kira_dyld4_selftest_resolver, (void *)(uintptr_t)k_syms,
                0x0FU, true, &planned) != KIRA_DYLD4_ERR_CHAIN_CYCLE ||
            planner.plan_count != 0U ||
            planner.auth_slots != 0U ||
            planner.bind_slots != 0U ||
            planner.rebase_slots != 0U) {
            kira_dyld4_atomic_planner_free(&planner);
            return -988;
        }

        /* 11d. Positive: valid auth rebase + auth bind chain plans and applies atomically */
        planner.max_hops = 4U;
        if (kira_dyld4_atomic_plan_and_verify_chain(
                &planner, seg_mem, sizeof(seg_mem), 0U,
                0x100000000ULL, 0x4000ULL, fixups, sizeof(fixups), &hdr, &seg_starts,
                kira_dyld4_selftest_resolver, (void *)(uintptr_t)k_syms,
                0x0FU, true, &planned) != KIRA_DYLD4_OK ||
            planned != 2U || planner.plan_count != 2U ||
            planner.auth_slots != 2U || planner.bind_slots != 1U ||
            planner.rebase_slots != 1U) {
            kira_dyld4_atomic_planner_free(&planner);
            return -989;
        }

        /* TOCTOU mismatch on slot 1 must abort without writing slot 0 */
        {
            uint64_t orig0 = kira_dyld4_read_u64_le(seg_mem + 0U);
            uint64_t orig1 = kira_dyld4_read_u64_le(seg_mem + 8U);
            kira_dyld4_write_u64_le(seg_mem + 8U, orig1 ^ 1ULL);
            if (kira_dyld4_atomic_apply_or_rollback(&planner, seg_mem, sizeof(seg_mem),
                                                    &applied) != KIRA_DYLD4_ERR_CLOSURE ||
                applied != 0U ||
                kira_dyld4_read_u64_le(seg_mem + 0U) != orig0) {
                kira_dyld4_atomic_planner_free(&planner);
                return -990;
            }
            kira_dyld4_write_u64_le(seg_mem + 8U, orig1);
        }

        /* Clean atomic apply writes both relocated slots */
        if (kira_dyld4_atomic_apply_or_rollback(&planner, seg_mem, sizeof(seg_mem),
                                                &applied) != KIRA_DYLD4_OK ||
            applied != 2U ||
            kira_dyld4_read_u64_le(seg_mem + 0U) != 0x100005000ULL ||
            kira_dyld4_read_u64_le(seg_mem + 8U) != 0x80009000ULL) {
            kira_dyld4_atomic_planner_free(&planner);
            return -991;
        }

        kira_dyld4_atomic_planner_free(&planner);
        if (planner.arena.ptr != NULL) {
            return -992;
        }
    }

    return KIRA_DYLD4_OK;
}
