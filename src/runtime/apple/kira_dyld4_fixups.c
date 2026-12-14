#include "kira_dyld4_fixups.h"

#include <string.h>

/*
 * Contract: kira_dyld4_fixups_module
 *   requires:   non-NULL chained-fixups payload and bounded segment table.
 *   ensures:    validates LC_DYLD_CHAINED_FIXUPS pointer chains and page_starts
 *               offsets without out-of-bounds reads.
 *   terminates: bounded by page_count and chain length.
 *   effects:    writes fixup summary struct only.
 */

/*
 * Kira-Dyld4Fixups Implementation
 * Pure ISO C11, 0 B static .bss, zero malloc/free, zero libm.
 */

static uint16_t kira_dyld4_read_u16_le(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static uint32_t kira_dyld4_read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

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

static void kira_dyld4_write_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void kira_dyld4_write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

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

static size_t kira_dyld4_bounded_strlen(const char *s, size_t max_len) {
    size_t i = 0U;
    while (i < max_len && s[i] != '\0') {
        i++;
    }
    return i;
}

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

static bool kira_dyld4_is_valid_ptr_format(uint16_t fmt) {
    return fmt == (uint16_t)KIRA_DYLD4_PTR_ARM64E ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_64 ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_64_OFFSET ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND ||
           fmt == (uint16_t)KIRA_DYLD4_PTR_ARM64E_USERLAND24;
}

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

    /* Strict forward next-delta bounds check prevents overlap, OOB & infinite chains */
    if (dec.next_raw != 0U) {
        next_delta_bytes = (size_t)dec.next_raw * stride;
        if (next_delta_bytes < 8U ||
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

int kira_dyld4_parse_starts_in_segment(const uint8_t *fixups_buf, size_t fixups_len,
                                       const kira_dyld4_fixups_hdr_t *hdr,
                                       uint32_t seg_index,
                                       kira_dyld4_seg_starts_t *out_seg) {
    uint32_t seg_count = 0U;
    uint32_t seg_off_rel;
    size_t seg_abs;
    kira_dyld4_seg_starts_t seg;
    uint64_t min_size;
    int rc;

    if (out_seg == NULL) {
        return KIRA_DYLD4_ERR_ARG;
    }
    memset(out_seg, 0, sizeof(*out_seg));

    rc = kira_dyld4_parse_starts_in_image(fixups_buf, fixups_len, hdr, &seg_count);
    if (rc != KIRA_DYLD4_OK) {
        return rc;
    }
    if (seg_index >= seg_count) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    seg_off_rel = kira_dyld4_read_u32_le(
        fixups_buf + (size_t)hdr->starts_offset + 4U + (size_t)seg_index * 4U);
    if (seg_off_rel == 0U) {
        return KIRA_DYLD4_OK;
    }

    seg_abs = (size_t)hdr->starts_offset + (size_t)seg_off_rel;
    if (seg_abs > fixups_len || (fixups_len - seg_abs) < 22U) {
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

    min_size = 22ULL + (uint64_t)seg.page_count * 2ULL;
    if ((uint64_t)seg.size < min_size ||
        (uint64_t)seg.size > (uint64_t)(fixups_len - seg_abs)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    *out_seg = seg;
    return KIRA_DYLD4_OK;
}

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

    entry_off = (uint64_t)hdr->imports_offset + (uint64_t)ordinal * (uint64_t)entry_sz;
    if (entry_off + (uint64_t)entry_sz > (uint64_t)fixups_len) {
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
        if (sym_len + 1U > out_name_sz) {
            return KIRA_DYLD4_ERR_BOUNDS;
        }
        memcpy(out_name, sym_ptr, sym_len + 1U);
    }

    *out_imp = imp;
    return KIRA_DYLD4_OK;
}

static int kira_dyld4_apply_chain_at(uint8_t *seg_mem, size_t seg_len,
                                     size_t start_off,
                                     uint64_t image_base_vmaddr, uint64_t slide,
                                     const uint8_t *fixups_buf, size_t fixups_len,
                                     const kira_dyld4_fixups_hdr_t *hdr,
                                     kira_dyld4_ptr_format_t fmt,
                                     kira_dyld4_resolve_sym_fn resolver,
                                     void *resolver_ctx,
                                     uint32_t *io_applied,
                                     uint32_t *io_auth_slots) {
    size_t cur = start_off;
    uint32_t steps = 0U;

    if (start_off > seg_len || (seg_len - start_off) < 8U) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }

    while (steps < KIRA_DYLD4_MAX_CHAIN_STEPS) {
        kira_dyld4_decoded_ptr_t dec;
        uint64_t raw = kira_dyld4_read_u64_le(seg_mem + cur);
        uint64_t val = 0ULL;
        int rc = kira_dyld4_decode_ptr64(raw, fmt, cur, seg_len,
                                         hdr->imports_count, &dec);
        if (rc != KIRA_DYLD4_OK) {
            return rc;
        }

        if (dec.is_bind) {
            kira_dyld4_import_t imp;
            char sym_name[256];
            uint64_t sym_addr = 0ULL;

            rc = kira_dyld4_read_import(fixups_buf, fixups_len, hdr,
                                        dec.ordinal, &imp,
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
                val = sym_addr + (uint64_t)imp.addend + (uint64_t)dec.addend;
            }
        } else {
            if (fmt == KIRA_DYLD4_PTR_64_OFFSET ||
                fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND ||
                fmt == KIRA_DYLD4_PTR_ARM64E_USERLAND24 ||
                (fmt == KIRA_DYLD4_PTR_ARM64E && dec.is_auth)) {
                val = image_base_vmaddr + dec.target + slide;
            } else {
                val = dec.target + slide;
            }
            if (!dec.is_auth) {
                val |= ((uint64_t)dec.high8 << 56);
            }
        }

        if (dec.is_auth) {
            (*io_auth_slots)++;
        }
        kira_dyld4_write_u64_le(seg_mem + cur, val);
        (*io_applied)++;
        steps++;

        if (!dec.has_next) {
            return KIRA_DYLD4_OK;
        }
        if (dec.next_offset <= cur) {
            return KIRA_DYLD4_ERR_CHAIN_CYCLE;
        }
        cur = dec.next_offset;
    }

    return KIRA_DYLD4_ERR_CHAIN_CYCLE;
}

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
        size_t page_base = (size_t)p * (size_t)seg_starts->page_size;

        if (page_start == KIRA_DYLD4_PTR_START_NONE) {
            continue;
        }

        if ((page_start & KIRA_DYLD4_PTR_START_MULTI) != 0U) {
            uint32_t idx = (uint32_t)(page_start & 0x7FFFU);
            uint32_t multi_steps = 0U;
            bool done = false;

            while (multi_steps < KIRA_DYLD4_MAX_MULTI_PER_PAGE) {
                uint16_t sub;
                uint16_t in_page_off;
                bool is_last;
                size_t start_off;
                int rc;

                if ((uint64_t)seg_starts->page_starts_offset +
                        ((uint64_t)idx + 1ULL) * 2ULL > (uint64_t)fixups_len ||
                    22ULL + ((uint64_t)idx + 1ULL) * 2ULL > (uint64_t)seg_starts->size) {
                    return KIRA_DYLD4_ERR_BOUNDS;
                }

                sub = kira_dyld4_read_u16_le(
                    fixups_buf + seg_starts->page_starts_offset + (size_t)idx * 2U);
                is_last = (sub & KIRA_DYLD4_PTR_START_LAST) != 0U;
                in_page_off = (uint16_t)(sub & 0x7FFFU);

                if ((size_t)in_page_off >= (size_t)seg_starts->page_size ||
                    page_base > seg_len ||
                    (size_t)in_page_off > (seg_len - page_base)) {
                    return KIRA_DYLD4_ERR_BOUNDS;
                }
                start_off = page_base + (size_t)in_page_off;

                rc = kira_dyld4_apply_chain_at(
                    seg_mem, seg_len, start_off,
                    image_base_vmaddr, slide,
                    fixups_buf, fixups_len, hdr,
                    (kira_dyld4_ptr_format_t)seg_starts->pointer_format,
                    resolver, resolver_ctx, &applied, &auth_slots);
                if (rc != KIRA_DYLD4_OK) {
                    return rc;
                }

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
                page_base > seg_len ||
                (size_t)page_start > (seg_len - page_base)) {
                return KIRA_DYLD4_ERR_BOUNDS;
            }
            start_off = page_base + (size_t)page_start;

            rc = kira_dyld4_apply_chain_at(
                seg_mem, seg_len, start_off,
                image_base_vmaddr, slide,
                fixups_buf, fixups_len, hdr,
                (kira_dyld4_ptr_format_t)seg_starts->pointer_format,
                resolver, resolver_ctx, &applied, &auth_slots);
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
    if (rel_len > KIRA_DYLD4_MAX_PATH - dir_len - (need_slash ? 1U : 0U)) {
        return KIRA_DYLD4_ERR_BOUNDS;
    }
    total = dir_len + (need_slash ? 1U : 0U) + rel_len;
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
        /*
         * Layout of fixups_buf (160 bytes):
         *   0..27  : fixups header
         *   28..39 : starts_in_image (seg_count=2, off[0]=0, off[1]=12)
         *   40..71 : starts_in_segment (22B hdr + 3*2B page_start + 2*2B multi_list = 32B)
         *            page_count=3, page_size=64:
         *              page 0: NONE (0xFFFF)
         *              page 1: 8
         *              page 2: MULTI | 3 -> idx 3: [4, LAST | 24]
         *   72..95 : imports (3 * 8B ADDEND entries)
         *              0: lib=1, weak=0, name_off=0  ("_printf"), addend=0
         *              1: lib=-2, weak=1, name_off=8 ("_opt"), addend=16
         *              2: lib=1, weak=0, name_off=13 ("_missing"), addend=0
         *   96..127: symbols ("_printf\0_opt\0_missing\0")
         */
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

        /* Populate seg_mem chains:
         * page 1 + 8  (72):  auth bind ord=0, next=1 (delta=8 -> 80)
         * page 1 + 16 (80):  unauth rebase target=0x200, high8=0x11, next=0
         * page 2 + 4  (132): unauth bind ord=1 (weak unresolved -> 0), next=0
         * page 2 + 24 (152): auth rebase target=0x300, next=0
         */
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

    return KIRA_DYLD4_OK;
}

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
    return KIRA_DYLD4_OK;
}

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

    /* 3. arm64e PAC tuple digest & tamper detection */
    {
        kira_dyld4_decoded_ptr_t dec;
        kira_dyld4_pac_tuple_t pac;
        memset(&dec, 0, sizeof(dec));
        dec.is_auth   = true;
        dec.key       = 2U;
        dec.addr_div  = true;
        dec.diversity = 0xCAFEU;
        dec.target    = 0x4000ULL;

        if (kira_dyld4_pac_tuple_digest(k_nonce, &dec, 0x100008010ULL,
                                        0x100004000ULL, &pac) != KIRA_DYLD4_OK ||
            kira_dyld4_pac_tuple_verify(k_nonce, &pac) != KIRA_DYLD4_OK) {
            return -905;
        }
        pac.diversity ^= 1U;
        if (kira_dyld4_pac_tuple_verify(k_nonce, &pac) != KIRA_DYLD4_ERR_CLOSURE) {
            return -906;
        }
    }

    return KIRA_DYLD4_OK;
}
