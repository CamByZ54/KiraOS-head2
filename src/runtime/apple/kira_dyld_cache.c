#include "kira_dyld_cache.h"

#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_dyld_cache_module
 *   requires:   non-NULL dyld_shared_cache header and bounded len.
 *   ensures:    validates cache magic, mappingCount, imageCount, slide mappings, and subcaches.
 *   terminates: bounded by validated header counts and buffer length.
 *   effects:    writes caller-provided metadata structs and temporary HugePage arenas.
 */

/* Clean-room dyld_v1 shared cache binary layout offsets (little-endian). */
#define DYLD_OFF_MAGIC                0u
#define DYLD_OFF_MAP_OFFSET           16u
#define DYLD_OFF_MAP_COUNT            20u
#define DYLD_OFF_IMG_OFFSET           24u
#define DYLD_OFF_IMG_COUNT            28u
#define DYLD_OFF_BASE_ADDR            32u
#define DYLD_OFF_UUID                 0x58u
#define DYLD_OFF_SLIDE_MAP_OFF        0x138u
#define DYLD_OFF_SLIDE_MAP_CNT        0x13Cu
#define DYLD_OFF_SUBCACHE_OFF         0x1B0u
#define DYLD_OFF_SUBCACHE_CNT         0x1B4u
#define DYLD_OFF_SYM_UUID             0x1B8u

#define DYLD_WATERMARK_UUID           0x68u
#define DYLD_WATERMARK_SLIDE_MAP      0x140u
#define DYLD_WATERMARK_SUBCACHE_V1    0x1C8u
#define DYLD_WATERMARK_SUBCACHE_V2    0x1D0u

#define DYLD_MAPPING_ENTRY_SIZE       32u
#define DYLD_IMAGE_ENTRY_SIZE         32u
#define DYLD_SLIDE_MAPPING_ENTRY_SIZE 56u
#define DYLD_SUBCACHE_V1_ENTRY_SIZE   24u
#define DYLD_SUBCACHE_V2_ENTRY_SIZE   56u

#define KIRA_DYLD_MAX_PATH_LEN        4096u

#define VM_PROT_WRITE 0x02u
#define VM_PROT_EXEC  0x04u
#define VM_PROT_WX    (VM_PROT_WRITE | VM_PROT_EXEC)

/*
 * requires:   p points to at least 4 readable bytes.
 * ensures:    returns little-endian 32-bit unsigned integer decoded from p.
 * terminates: O(1).
 * effects:    none (pure).
 */
static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/*
 * requires:   p points to at least 8 readable bytes.
 * ensures:    returns little-endian 64-bit unsigned integer decoded from p.
 * terminates: O(1).
 * effects:    none (pure).
 */
static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4u) << 32);
}

/*
 * requires:   none.
 * ensures:    returns true iff a + b overflows uint64_t; otherwise stores a + b in *out if non-NULL.
 * terminates: O(1).
 * effects:    writes *out on non-overflow when out != NULL.
 */
static bool add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > UINT64_MAX - b) {
        return true;
    }
    if (out) {
        *out = a + b;
    }
    return false;
}

/*
 * requires:   none.
 * ensures:    returns true iff a * b overflows uint64_t; otherwise stores a * b in *out if non-NULL.
 * terminates: O(1).
 * effects:    writes *out on non-overflow when out != NULL.
 */
static bool mul_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0u && b > UINT64_MAX / a) {
        return true;
    }
    if (out) {
        *out = a * b;
    }
    return false;
}

/*
 * requires:   none.
 * ensures:    returns true iff [off, off + size) does not overflow and lies within [0, limit].
 * terminates: O(1).
 * effects:    none (pure).
 */
static bool range_within_u64(uint64_t off, uint64_t size, uint64_t limit) {
    if (off > limit) {
        return false;
    }
    return size <= (limit - off);
}

/*
 * requires:   none.
 * ensures:    returns true iff non-empty [a_off, a_off + a_sz) and [b_off, b_off + b_sz)
 *             overlap or either range overflows uint64_t.
 * terminates: O(1).
 * effects:    none (pure).
 */
static bool ranges_overlap_u64(uint64_t a_off, uint64_t a_sz,
                               uint64_t b_off, uint64_t b_sz) {
    uint64_t a_end = 0u;
    uint64_t b_end = 0u;
    if (a_sz == 0u || b_sz == 0u) {
        return false;
    }
    if (add_overflow_u64(a_off, a_sz, &a_end) ||
        add_overflow_u64(b_off, b_sz, &b_end)) {
        return true;
    }
    return (a_off < b_end) && (b_off < a_end);
}

/*
 * requires:   magic is NULL or points to at least 16 readable bytes.
 * ensures:    returns matching kira_dyld_arch_t or KIRA_DYLD_ARCH_UNKNOWN.
 * terminates: O(1).
 * effects:    none (pure).
 */
static kira_dyld_arch_t classify_magic(const uint8_t *magic) {
    if (!magic) {
        return KIRA_DYLD_ARCH_UNKNOWN;
    }
    if (memcmp(magic, "dyld_v1  x86_64", 15u) == 0 && magic[15] == '\0') {
        return KIRA_DYLD_ARCH_X86_64;
    }
    if (memcmp(magic, "dyld_v1 x86_64h", 15u) == 0 && magic[15] == '\0') {
        return KIRA_DYLD_ARCH_X86_64H;
    }
    if (memcmp(magic, "dyld_v1   arm64", 15u) == 0 && magic[15] == '\0') {
        return KIRA_DYLD_ARCH_ARM64;
    }
    if (memcmp(magic, "dyld_v1  arm64e", 15u) == 0 && magic[15] == '\0') {
        return KIRA_DYLD_ARCH_ARM64E;
    }
    return KIRA_DYLD_ARCH_UNKNOWN;
}

/*
 * requires:   none.
 * ensures:    returns static string literal naming arch.
 * terminates: O(1).
 * effects:    none (pure).
 */
const char *kira_dyld_arch_name(kira_dyld_arch_t arch) {
    switch (arch) {
        case KIRA_DYLD_ARCH_X86_64:  return "x86_64";
        case KIRA_DYLD_ARCH_X86_64H: return "x86_64h";
        case KIRA_DYLD_ARCH_ARM64:   return "arm64";
        case KIRA_DYLD_ARCH_ARM64E:  return "arm64e";
        default:                     return "unknown";
    }
}

/*
 * requires:   buf != NULL, out_hdr != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    on KIRA_DYLD_OK, out_hdr is populated and up to max_maps mappings are copied;
 *             on error, out_hdr is zeroed.
 * terminates: O(mapping_count^2) bounded by buf length.
 * effects:    writes out_hdr, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_header_ex(const uint8_t *buf, size_t len, uint32_t flags,
                              kira_dyld_header_t *out_hdr,
                              kira_dyld_mapping_t *out_maps,
                              size_t max_maps) {
    if (!buf || !out_hdr || (!out_maps && max_maps > 0u)) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_hdr, 0, sizeof(*out_hdr));
    if (len < KIRA_DYLD_MIN_HEADER_SIZE) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }

    kira_dyld_arch_t arch = classify_magic(buf + DYLD_OFF_MAGIC);
    if (arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }

    kira_dyld_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, buf + DYLD_OFF_MAGIC, KIRA_DYLD_MAGIC_LEN);
    hdr.magic[KIRA_DYLD_MAGIC_LEN] = '\0';
    hdr.arch = arch;
    hdr.mapping_offset = read_le32(buf + DYLD_OFF_MAP_OFFSET);
    hdr.mapping_count  = read_le32(buf + DYLD_OFF_MAP_COUNT);
    hdr.images_offset  = read_le32(buf + DYLD_OFF_IMG_OFFSET);
    hdr.images_count   = read_le32(buf + DYLD_OFF_IMG_COUNT);
    hdr.dyld_base_address = read_le64(buf + DYLD_OFF_BASE_ADDR);

    if (hdr.mapping_offset >= DYLD_WATERMARK_UUID && len >= DYLD_WATERMARK_UUID) {
        hdr.has_uuid = true;
        memcpy(hdr.uuid, buf + DYLD_OFF_UUID, KIRA_DYLD_UUID_LEN);
    }
    if (hdr.mapping_offset >= DYLD_WATERMARK_SLIDE_MAP && len >= DYLD_WATERMARK_SLIDE_MAP) {
        hdr.mapping_with_slide_offset = read_le32(buf + DYLD_OFF_SLIDE_MAP_OFF);
        hdr.mapping_with_slide_count  = read_le32(buf + DYLD_OFF_SLIDE_MAP_CNT);
    }

    if (hdr.mapping_count == 0u) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    uint64_t buf_len = (uint64_t)len;
    uint64_t map_off = (uint64_t)hdr.mapping_offset;
    uint64_t map_bytes = 0u;
    if (mul_overflow_u64((uint64_t)hdr.mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
        map_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(map_off, map_bytes, buf_len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    if (hdr.images_count > 0u) {
        uint64_t img_off = (uint64_t)hdr.images_offset;
        uint64_t img_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr.images_count, (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes) ||
            img_off < KIRA_DYLD_MIN_HEADER_SIZE ||
            !range_within_u64(img_off, img_bytes, buf_len)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (ranges_overlap_u64(map_off, map_bytes, img_off, img_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }

    uint64_t arena_bytes = 0u;
    if (mul_overflow_u64((uint64_t)hdr.mapping_count, (uint64_t)sizeof(kira_dyld_mapping_t), &arena_bytes) ||
        arena_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    kira_huge_buf_t arena;
    if (!kira_huge_alloc((size_t)arena_bytes, false, &arena)) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    kira_dyld_mapping_t *local_maps = (kira_dyld_mapping_t *)arena.ptr;

    for (uint32_t i = 0; i < hdr.mapping_count; i++) {
        size_t entry_off = (size_t)(map_off + (uint64_t)i * (uint64_t)DYLD_MAPPING_ENTRY_SIZE);
        const uint8_t *p = buf + entry_off;
        kira_dyld_mapping_t m;
        m.address     = read_le64(p + 0u);
        m.size        = read_le64(p + 8u);
        m.file_offset = read_le64(p + 16u);
        m.max_prot    = read_le32(p + 24u);
        m.init_prot   = read_le32(p + 28u);

        uint64_t b1 = 0u;
        if (m.size == 0u ||
            add_overflow_u64(m.address, m.size, &b1) ||
            add_overflow_u64(m.file_offset, m.size, NULL)) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if ((m.init_prot & VM_PROT_WX) == VM_PROT_WX ||
            (m.max_prot & VM_PROT_WX) == VM_PROT_WX) {
            hdr.has_wx_violation = true;
        }
        /* Reject overlapping virtual address ranges. */
        for (uint32_t j = 0; j < i; j++) {
            uint64_t a0 = local_maps[j].address;
            uint64_t a1 = a0 + local_maps[j].size;
            uint64_t b0 = m.address;
            if (a0 < b1 && b0 < a1) {
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_OVERLAP;
            }
        }
        local_maps[i] = m;
    }

    if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u && hdr.has_wx_violation) {
        kira_huge_free(&arena);
        memset(out_hdr, 0, sizeof(*out_hdr));
        return KIRA_DYLD_ERR_WX_VIOLATION;
    }

    *out_hdr = hdr;
    if (out_maps && max_maps > 0u) {
        size_t copy_count = (size_t)hdr.mapping_count;
        if (copy_count > max_maps) {
            copy_count = max_maps;
        }
        memcpy(out_maps, local_maps, copy_count * sizeof(kira_dyld_mapping_t));
    }

    kira_huge_free(&arena);
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, out_hdr != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    equivalent to kira_dyld_parse_header_ex(..., KIRA_DYLD_PARSE_DEFAULT, ...).
 * terminates: O(mapping_count^2) bounded by buf length.
 * effects:    writes out_hdr, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_header(const uint8_t *buf, size_t len,
                           kira_dyld_header_t *out_hdr,
                           kira_dyld_mapping_t *out_maps,
                           size_t max_maps) {
    return kira_dyld_parse_header_ex(buf, len, KIRA_DYLD_PARSE_DEFAULT, out_hdr, out_maps, max_maps);
}

/*
 * requires:   suffix != NULL, max_len > 0.
 * ensures:    returns KIRA_DYLD_OK iff suffix is NUL-terminated within bound, starts with '.',
 *             has length >= 2, uses only [A-Za-z0-9._-], and contains no "..".
 * terminates: O(min(max_len, KIRA_DYLD_SUBCACHE_SUFFIX_LEN)).
 * effects:    none (read-only).
 */
int kira_dyld_validate_subcache_suffix(const char *suffix, size_t max_len) {
    if (!suffix || max_len == 0u) {
        return KIRA_DYLD_ERR_ARG;
    }
    size_t bound = max_len > KIRA_DYLD_SUBCACHE_SUFFIX_LEN ? KIRA_DYLD_SUBCACHE_SUFFIX_LEN : max_len;
    const char *nul = (const char *)memchr(suffix, '\0', bound);
    if (!nul) {
        return KIRA_DYLD_ERR_SUFFIX;
    }
    size_t slen = (size_t)(nul - suffix);
    if (slen < 2u || suffix[0] != '.') {
        return KIRA_DYLD_ERR_SUFFIX;
    }
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)suffix[i];
        bool ok = (c >= 'A' && c <= 'Z')
               || (c >= 'a' && c <= 'z')
               || (c >= '0' && c <= '9')
               || c == '.'
               || c == '_'
               || c == '-';
        if (!ok) {
            return KIRA_DYLD_ERR_SUFFIX;
        }
        if (i > 0u && c == '.' && suffix[i - 1u] == '.') {
            return KIRA_DYLD_ERR_SUFFIX;
        }
    }
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, hdr != NULL, entries != NULL, count > 0,
 *             [arr_off, arr_off + count * entry_sz) is within len.
 * ensures:    populates entries[0..count-1] with strictly increasing non-zero vm_offset values
 *             and validated suffixes (v2) or synthesized ".NN" suffixes (v1).
 * terminates: O(count).
 * effects:    writes entries[0..count-1].
 */
static int parse_subcache_entries(const uint8_t *buf, uint32_t arr_off,
                                  uint32_t count, bool is_v2,
                                  kira_dyld_subcache_entry_t *entries) {
    uint64_t entry_sz = is_v2 ? (uint64_t)DYLD_SUBCACHE_V2_ENTRY_SIZE
                              : (uint64_t)DYLD_SUBCACHE_V1_ENTRY_SIZE;

    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *p = buf + (size_t)((uint64_t)arr_off + (uint64_t)i * entry_sz);
        kira_dyld_subcache_entry_t *e = &entries[i];
        memcpy(e->uuid, p, KIRA_DYLD_UUID_LEN);
        e->vm_offset = read_le64(p + 16u);

        if (e->vm_offset == 0u || (i > 0u && e->vm_offset <= entries[i - 1u].vm_offset)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }

        if (is_v2) {
            memcpy(e->file_suffix, p + 24u, KIRA_DYLD_SUBCACHE_SUFFIX_LEN);
            int rc = kira_dyld_validate_subcache_suffix(e->file_suffix, KIRA_DYLD_SUBCACHE_SUFFIX_LEN);
            if (rc != KIRA_DYLD_OK) {
                return rc;
            }
            e->has_explicit_suffix = true;
        } else {
            (void)snprintf(e->file_suffix, sizeof(e->file_suffix), ".%02u", (unsigned)(i + 1u));
            e->has_explicit_suffix = false;
        }
    }
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, hdr != NULL, out_arr_off != NULL, out_count != NULL,
 *             out_is_v2 != NULL, out_has_syms != NULL, out_sym_uuid != NULL.
 * ensures:    validates subcache header watermarks, table bounds, and non-overlap with
 *             mapping and image tables; returns KIRA_DYLD_OK on valid header.
 * terminates: O(1).
 * effects:    writes output metadata pointers.
 */
static int validate_subcache_header(const uint8_t *buf, size_t len,
                                    const kira_dyld_header_t *hdr,
                                    uint32_t *out_arr_off, uint32_t *out_count,
                                    bool *out_is_v2, bool *out_has_syms,
                                    uint8_t *out_sym_uuid) {
    *out_arr_off = 0u;
    *out_count = 0u;
    *out_is_v2 = false;
    *out_has_syms = false;
    memset(out_sym_uuid, 0, KIRA_DYLD_UUID_LEN);

    if (len < KIRA_DYLD_MIN_HEADER_SIZE) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }
    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    if (hdr->mapping_offset < DYLD_WATERMARK_SUBCACHE_V1) {
        return KIRA_DYLD_OK;
    }

    bool is_v2 = (hdr->mapping_offset >= DYLD_WATERMARK_SUBCACHE_V2);
    size_t watermark = is_v2 ? DYLD_WATERMARK_SUBCACHE_V2 : DYLD_WATERMARK_SUBCACHE_V1;
    if (len < watermark) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }

    uint32_t arr_off = read_le32(buf + DYLD_OFF_SUBCACHE_OFF);
    uint32_t count   = read_le32(buf + DYLD_OFF_SUBCACHE_CNT);

    *out_is_v2 = is_v2;
    memcpy(out_sym_uuid, buf + DYLD_OFF_SYM_UUID, KIRA_DYLD_UUID_LEN);
    for (size_t k = 0; k < KIRA_DYLD_UUID_LEN; k++) {
        if (out_sym_uuid[k] != 0u) {
            *out_has_syms = true;
            break;
        }
    }

    if (count == 0u) {
        return KIRA_DYLD_OK;
    }

    uint64_t entry_sz = is_v2 ? (uint64_t)DYLD_SUBCACHE_V2_ENTRY_SIZE
                              : (uint64_t)DYLD_SUBCACHE_V1_ENTRY_SIZE;
    uint64_t table_bytes = 0u;
    if (mul_overflow_u64((uint64_t)count, entry_sz, &table_bytes) ||
        (uint64_t)arr_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64((uint64_t)arr_off, table_bytes, (uint64_t)len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    if (hdr->mapping_count > 0u) {
        uint64_t map_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
            ranges_overlap_u64((uint64_t)arr_off, table_bytes, (uint64_t)hdr->mapping_offset, map_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }
    if (hdr->images_count > 0u) {
        uint64_t img_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->images_count, (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes) ||
            ranges_overlap_u64((uint64_t)arr_off, table_bytes, (uint64_t)hdr->images_offset, img_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }

    *out_arr_off = arr_off;
    *out_count = count;
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, hdr != NULL, out_table != NULL.
 * ensures:    on KIRA_DYLD_OK, out_table->count <= KIRA_DYLD_MAX_SUBCACHES with validated entries;
 *             on error, out_table is zeroed.
 * terminates: O(count) bounded by KIRA_DYLD_MAX_SUBCACHES.
 * effects:    writes out_table.
 */
int kira_dyld_parse_subcaches(const uint8_t *buf, size_t len,
                              const kira_dyld_header_t *hdr,
                              kira_dyld_subcache_table_t *out_table) {
    if (!buf || !hdr || !out_table) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_table, 0, sizeof(*out_table));

    uint32_t arr_off = 0u;
    uint32_t count = 0u;
    bool is_v2 = false;
    bool has_syms = false;
    uint8_t sym_uuid[KIRA_DYLD_UUID_LEN];

    int rc = validate_subcache_header(buf, len, hdr, &arr_off, &count, &is_v2, &has_syms, sym_uuid);
    if (rc != KIRA_DYLD_OK) {
        return rc;
    }
    if (count > KIRA_DYLD_MAX_SUBCACHES) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    out_table->is_v2 = is_v2;
    out_table->has_symbols_subcache = has_syms;
    memcpy(out_table->symbol_file_uuid, sym_uuid, KIRA_DYLD_UUID_LEN);

    if (count == 0u) {
        return KIRA_DYLD_OK;
    }

    rc = parse_subcache_entries(buf, arr_off, count, is_v2, out_table->entries);
    if (rc != KIRA_DYLD_OK) {
        memset(out_table, 0, sizeof(*out_table));
        return rc;
    }

    out_table->count = count;
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, hdr != NULL, out_arena != NULL.
 * ensures:    on KIRA_DYLD_OK, out_arena->entries holds out_arena->count validated entries
 *             backed by 2 MiB HugePage-capable arena; on error, out_arena is zeroed.
 * terminates: O(count) bounded by buf length.
 * effects:    writes out_arena, allocates out_arena->arena via kira_huge_alloc when count > 0.
 */
int kira_dyld_parse_subcaches_arena(const uint8_t *buf, size_t len,
                                    const kira_dyld_header_t *hdr,
                                    kira_dyld_subcache_arena_t *out_arena) {
    if (!buf || !hdr || !out_arena) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_arena, 0, sizeof(*out_arena));

    uint32_t arr_off = 0u;
    uint32_t count = 0u;
    bool is_v2 = false;
    bool has_syms = false;
    uint8_t sym_uuid[KIRA_DYLD_UUID_LEN];

    int rc = validate_subcache_header(buf, len, hdr, &arr_off, &count, &is_v2, &has_syms, sym_uuid);
    if (rc != KIRA_DYLD_OK) {
        return rc;
    }

    out_arena->is_v2 = is_v2;
    out_arena->has_symbols_subcache = has_syms;
    memcpy(out_arena->symbol_file_uuid, sym_uuid, KIRA_DYLD_UUID_LEN);

    if (count == 0u) {
        return KIRA_DYLD_OK;
    }

    uint64_t arena_bytes = 0u;
    if (mul_overflow_u64((uint64_t)count, (uint64_t)sizeof(kira_dyld_subcache_entry_t), &arena_bytes) ||
        arena_bytes > (uint64_t)SIZE_MAX) {
        memset(out_arena, 0, sizeof(*out_arena));
        return KIRA_DYLD_ERR_LIMIT;
    }

    if (!kira_huge_alloc((size_t)arena_bytes, true, &out_arena->arena)) {
        memset(out_arena, 0, sizeof(*out_arena));
        return KIRA_DYLD_ERR_LIMIT;
    }
    out_arena->entries = (kira_dyld_subcache_entry_t *)out_arena->arena.ptr;

    rc = parse_subcache_entries(buf, arr_off, count, is_v2, out_arena->entries);
    if (rc != KIRA_DYLD_OK) {
        kira_dyld_free_subcaches_arena(out_arena);
        return rc;
    }

    out_arena->count = count;
    return KIRA_DYLD_OK;
}

/*
 * requires:   none (NULL-safe).
 * ensures:    frees out_arena->arena and zeroes out_arena.
 * terminates: O(1).
 * effects:    unmaps/frees arena memory and zeroes *out_arena.
 */
void kira_dyld_free_subcaches_arena(kira_dyld_subcache_arena_t *out_arena) {
    if (!out_arena) {
        return;
    }
    kira_huge_free(&out_arena->arena);
    memset(out_arena, 0, sizeof(*out_arena));
}

/*
 * requires:   buf != NULL, hdr != NULL, out_count != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    on KIRA_DYLD_OK, *out_count equals validated slide mapping count and up to
 *             max_maps entries are copied to out_maps; on error, *out_count is 0.
 * terminates: O(mapping_with_slide_count^2) bounded by buf length.
 * effects:    writes *out_count, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_slide_mappings(const uint8_t *buf, size_t len,
                                   const kira_dyld_header_t *hdr,
                                   uint32_t flags,
                                   kira_dyld_slide_mapping_t *out_maps,
                                   size_t max_maps,
                                   uint32_t *out_count) {
    if (!buf || !hdr || (!out_maps && max_maps > 0u) || !out_count) {
        return KIRA_DYLD_ERR_ARG;
    }
    *out_count = 0u;

    if (len < KIRA_DYLD_MIN_HEADER_SIZE) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }
    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }

    uint32_t cnt = hdr->mapping_with_slide_count;
    if (cnt == 0u) {
        return KIRA_DYLD_OK;
    }

    uint64_t off = (uint64_t)hdr->mapping_with_slide_offset;
    uint64_t bytes = 0u;
    if (mul_overflow_u64((uint64_t)cnt, (uint64_t)DYLD_SLIDE_MAPPING_ENTRY_SIZE, &bytes) ||
        off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(off, bytes, (uint64_t)len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    if (hdr->mapping_count > 0u) {
        uint64_t map_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
            ranges_overlap_u64(off, bytes, (uint64_t)hdr->mapping_offset, map_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }
    if (hdr->images_count > 0u) {
        uint64_t img_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->images_count, (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes) ||
            ranges_overlap_u64(off, bytes, (uint64_t)hdr->images_offset, img_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }

    uint64_t arena_bytes = 0u;
    if (mul_overflow_u64((uint64_t)cnt, (uint64_t)sizeof(kira_dyld_slide_mapping_t), &arena_bytes) ||
        arena_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    kira_huge_buf_t arena;
    if (!kira_huge_alloc((size_t)arena_bytes, false, &arena)) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    kira_dyld_slide_mapping_t *local_maps = (kira_dyld_slide_mapping_t *)arena.ptr;

    for (uint32_t i = 0; i < cnt; i++) {
        const uint8_t *p = buf + (size_t)(off + (uint64_t)i * (uint64_t)DYLD_SLIDE_MAPPING_ENTRY_SIZE);
        kira_dyld_slide_mapping_t m;
        m.address         = read_le64(p + 0u);
        m.size            = read_le64(p + 8u);
        m.file_offset     = read_le64(p + 16u);
        m.slide_info_off  = read_le64(p + 24u);
        m.slide_info_size = read_le64(p + 32u);
        m.flags           = read_le64(p + 40u);
        m.max_prot        = read_le32(p + 48u);
        m.init_prot       = read_le32(p + 52u);

        uint64_t b1 = 0u;
        if (m.size == 0u ||
            add_overflow_u64(m.address, m.size, &b1) ||
            add_overflow_u64(m.file_offset, m.size, NULL) ||
            add_overflow_u64(m.slide_info_off, m.slide_info_size, NULL)) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (m.slide_info_size > 0u && m.slide_info_off < KIRA_DYLD_MIN_HEADER_SIZE) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u &&
            ((m.init_prot & VM_PROT_WX) == VM_PROT_WX ||
             (m.max_prot & VM_PROT_WX) == VM_PROT_WX)) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_WX_VIOLATION;
        }
        for (uint32_t j = 0; j < i; j++) {
            uint64_t a0 = local_maps[j].address;
            uint64_t a1 = a0 + local_maps[j].size;
            uint64_t b0 = m.address;
            if (a0 < b1 && b0 < a1) {
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_OVERLAP;
            }
            if (m.slide_info_size > 0u && local_maps[j].slide_info_size > 0u &&
                ranges_overlap_u64(local_maps[j].slide_info_off, local_maps[j].slide_info_size,
                                   m.slide_info_off, m.slide_info_size)) {
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_OVERLAP;
            }
        }
        local_maps[i] = m;
    }

    if (out_maps && max_maps > 0u) {
        size_t copy_count = (size_t)cnt;
        if (copy_count > max_maps) {
            copy_count = max_maps;
        }
        memcpy(out_maps, local_maps, copy_count * sizeof(kira_dyld_slide_mapping_t));
    }
    kira_huge_free(&arena);
    *out_count = cnt;
    return KIRA_DYLD_OK;
}

/*
 * requires:   hdr != NULL, out_subcache_idx != NULL, out_rel_vm_offset != NULL,
 *             (entries != NULL || count == 0).
 * ensures:    resolves vm_addr to -1 (primary) or [0, count - 1] via binary search.
 * terminates: O(log(count)).
 * effects:    writes *out_subcache_idx and *out_rel_vm_offset.
 */
static int resolve_subcache_vm_entries(const kira_dyld_header_t *hdr,
                                       const kira_dyld_subcache_entry_t *entries,
                                       uint32_t count,
                                       uint64_t vm_addr,
                                       int32_t *out_subcache_idx,
                                       uint64_t *out_rel_vm_offset) {
    *out_subcache_idx = -1;
    *out_rel_vm_offset = 0u;

    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    if (vm_addr < hdr->dyld_base_address) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    uint64_t rel = vm_addr - hdr->dyld_base_address;
    if (count == 0u || rel < entries[0].vm_offset) {
        *out_subcache_idx = -1;
        *out_rel_vm_offset = rel;
        return KIRA_DYLD_OK;
    }

    uint32_t lo = 0u;
    uint32_t hi = count - 1u;
    uint32_t match = 0u;
    while (lo <= hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (entries[mid].vm_offset <= rel) {
            match = mid;
            lo = mid + 1u;
        } else {
            if (mid == 0u) {
                break;
            }
            hi = mid - 1u;
        }
    }

    if (match > (uint32_t)INT32_MAX) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    *out_subcache_idx = (int32_t)match;
    *out_rel_vm_offset = rel - entries[match].vm_offset;
    return KIRA_DYLD_OK;
}

/*
 * requires:   hdr != NULL, table != NULL, out_subcache_idx != NULL, out_rel_vm_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_subcache_idx is -1 (primary) or [0, table->count - 1].
 * terminates: O(log(table->count)).
 * effects:    writes *out_subcache_idx and *out_rel_vm_offset.
 */
int kira_dyld_resolve_subcache_vm(const kira_dyld_header_t *hdr,
                                  const kira_dyld_subcache_table_t *table,
                                  uint64_t vm_addr,
                                  int32_t *out_subcache_idx,
                                  uint64_t *out_rel_vm_offset) {
    if (!hdr || !table || !out_subcache_idx || !out_rel_vm_offset) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (table->count > KIRA_DYLD_MAX_SUBCACHES) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    return resolve_subcache_vm_entries(hdr, table->entries, table->count,
                                       vm_addr, out_subcache_idx, out_rel_vm_offset);
}

/*
 * requires:   hdr != NULL, arena != NULL, out_subcache_idx != NULL, out_rel_vm_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_subcache_idx is -1 (primary) or [0, arena->count - 1].
 * terminates: O(log(arena->count)).
 * effects:    writes *out_subcache_idx and *out_rel_vm_offset.
 */
int kira_dyld_resolve_subcache_vm_arena(const kira_dyld_header_t *hdr,
                                        const kira_dyld_subcache_arena_t *arena,
                                        uint64_t vm_addr,
                                        int32_t *out_subcache_idx,
                                        uint64_t *out_rel_vm_offset) {
    if (!hdr || !arena || !out_subcache_idx || !out_rel_vm_offset) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (arena->count > 0u && !arena->entries) {
        return KIRA_DYLD_ERR_ARG;
    }
    return resolve_subcache_vm_entries(hdr, arena->entries, arena->count,
                                       vm_addr, out_subcache_idx, out_rel_vm_offset);
}

/*
 * requires:   path != NULL, out_len != NULL.
 * ensures:    returns true iff path is non-empty, <= KIRA_DYLD_MAX_PATH_LEN,
 *             and contains no ASCII control characters (< 0x20 or 0x7F).
 * terminates: O(min(strlen(path), KIRA_DYLD_MAX_PATH_LEN + 1)).
 * effects:    writes *out_len.
 */
static bool validate_target_path(const char *path, size_t *out_len) {
    const char *nul = (const char *)memchr(path, '\0', KIRA_DYLD_MAX_PATH_LEN + 1u);
    if (!nul) {
        return false;
    }
    size_t plen = (size_t)(nul - path);
    if (plen == 0u) {
        return false;
    }
    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7Fu) {
            return false;
        }
    }
    *out_len = plen;
    return true;
}

/*
 * requires:   buf != NULL, hdr != NULL, target_path != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the matched image VM address; returns
 *             KIRA_DYLD_ERR_NOT_FOUND if absent, or KIRA_DYLD_ERR_BOUNDS on corrupt paths/tables.
 * terminates: O(images_count * path_len) bounded by buf length.
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_find_image(const uint8_t *buf, size_t len,
                         const kira_dyld_header_t *hdr,
                         const char *target_path,
                         uint64_t *out_vm_addr) {
    if (!buf || !hdr || !target_path || !out_vm_addr) {
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;

    size_t target_len = 0u;
    if (!validate_target_path(target_path, &target_len)) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (len < KIRA_DYLD_MIN_HEADER_SIZE) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }
    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    if (hdr->images_count == 0u) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    uint64_t buf_len = (uint64_t)len;
    uint64_t img_off = (uint64_t)hdr->images_offset;
    uint64_t img_bytes = 0u;
    if (mul_overflow_u64((uint64_t)hdr->images_count, (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes) ||
        img_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(img_off, img_bytes, buf_len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    if (hdr->mapping_count > 0u) {
        uint64_t map_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
            ranges_overlap_u64(img_off, img_bytes, (uint64_t)hdr->mapping_offset, map_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }

    for (uint32_t i = 0; i < hdr->images_count; i++) {
        size_t entry_off = (size_t)(img_off + (uint64_t)i * (uint64_t)DYLD_IMAGE_ENTRY_SIZE);
        const uint8_t *e = buf + entry_off;
        uint64_t vm_addr = read_le64(e + 0u);
        uint32_t path_off = read_le32(e + 24u);
        if (path_off < KIRA_DYLD_MIN_HEADER_SIZE || (uint64_t)path_off >= buf_len) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (hdr->dyld_base_address != 0u && vm_addr < hdr->dyld_base_address) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t max_rem = (size_t)(buf_len - (uint64_t)path_off);
        const uint8_t *path_ptr = buf + (size_t)path_off;
        const uint8_t *nul = (const uint8_t *)memchr(path_ptr, '\0', max_rem);
        if (!nul) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t path_len = (size_t)(nul - path_ptr);
        if (path_len == 0u || path_len > KIRA_DYLD_MAX_PATH_LEN) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (path_len == target_len && memcmp(path_ptr, target_path, target_len) == 0) {
            *out_vm_addr = vm_addr;
            return KIRA_DYLD_OK;
        }
    }
    return KIRA_DYLD_ERR_NOT_FOUND;
}

/*
 * requires:   p points to at least 4 writable bytes.
 * ensures:    encodes v in little-endian order into p[0..3].
 * terminates: O(1).
 * effects:    writes p[0..3].
 */
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * requires:   p points to at least 8 writable bytes.
 * ensures:    encodes v in little-endian order into p[0..7].
 * terminates: O(1).
 * effects:    writes p[0..7].
 */
static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    put_le32(p + 4u, (uint32_t)(v >> 32));
}

/*
 * requires:   none.
 * ensures:    exercises unbounded mappings, 2 MiB HugePage subcache arenas, slide/mapping
 *             overlap checks, path-lookup hardening, and fail-closed error paths; returns 0 on pass.
 * terminates: bounded.
 * effects:    allocates and frees temporary HugePage arenas.
 */
int kira_dyld_cache_selftest(void) {
    uint8_t img[256];
    memset(img, 0, sizeof(img));

    memcpy(img, "dyld_v1  arm64e", 15u);
    put_le32(img + DYLD_OFF_MAP_OFFSET, 64u);
    put_le32(img + DYLD_OFF_MAP_COUNT, 1u);
    put_le32(img + DYLD_OFF_IMG_OFFSET, 96u);
    put_le32(img + DYLD_OFF_IMG_COUNT, 1u);
    put_le64(img + DYLD_OFF_BASE_ADDR, 0x180000000ULL);

    /* Mapping 0: RX text segment */
    put_le64(img + 64u + 0u, 0x180000000ULL);
    put_le64(img + 64u + 8u, 0x100000ULL);
    put_le64(img + 64u + 16u, 0ULL);
    put_le32(img + 64u + 24u, 5u);
    put_le32(img + 64u + 28u, 5u);

    /* Image 0: /usr/lib/libSystem.B.dylib */
    put_le64(img + 96u + 0u, 0x180010000ULL);
    put_le32(img + 96u + 24u, 160u);
    const char *lib = "/usr/lib/libSystem.B.dylib";
    memcpy(img + 160u, lib, strlen(lib) + 1u);

    kira_dyld_header_t hdr;
    kira_dyld_mapping_t maps[4];
    if (kira_dyld_parse_header(img, sizeof(img), &hdr, maps, 4u) != KIRA_DYLD_OK) {
        return -1;
    }
    if (hdr.arch != KIRA_DYLD_ARCH_ARM64E || hdr.has_wx_violation || hdr.has_uuid) {
        return -2;
    }

    uint64_t vm_addr = 0u;
    if (kira_dyld_find_image(img, sizeof(img), &hdr, lib, &vm_addr) != KIRA_DYLD_OK) {
        return -3;
    }
    if (vm_addr != 0x180010000ULL) {
        return -4;
    }

    /* Absent valid image returns KIRA_DYLD_ERR_NOT_FOUND; control chars fail closed */
    if (kira_dyld_find_image(img, sizeof(img), &hdr, "/usr/lib/libMissing.dylib", &vm_addr) != KIRA_DYLD_ERR_NOT_FOUND ||
        kira_dyld_find_image(img, sizeof(img), &hdr, "/usr/lib/\nfoo.dylib", &vm_addr) != KIRA_DYLD_ERR_ARG) {
        return -23;
    }

    /* Fail closed on NULL arguments and truncated inputs */
    if (kira_dyld_parse_header(NULL, sizeof(img), &hdr, maps, 4u) != KIRA_DYLD_ERR_ARG ||
        kira_dyld_parse_header(img, sizeof(img), NULL, maps, 4u) != KIRA_DYLD_ERR_ARG ||
        kira_dyld_parse_header(img, sizeof(img), &hdr, NULL, 1u) != KIRA_DYLD_ERR_ARG ||
        kira_dyld_parse_header(img, KIRA_DYLD_MIN_HEADER_SIZE - 1u, &hdr, maps, 4u) != KIRA_DYLD_ERR_TRUNCATED) {
        return -5;
    }

    /* Fail closed on mapping file_offset + size 64-bit overflow and keep out_hdr zeroed */
    uint8_t bad[256];
    memcpy(bad, img, sizeof(bad));
    put_le64(bad + 64u + 16u, UINT64_MAX - 0x100ULL);
    if (kira_dyld_parse_header(bad, sizeof(bad), &hdr, maps, 4u) != KIRA_DYLD_ERR_BOUNDS ||
        hdr.arch != KIRA_DYLD_ARCH_UNKNOWN) {
        return -6;
    }

    /* Fail closed on mapping table overlapping header or image table */
    memcpy(bad, img, sizeof(bad));
    put_le32(bad + DYLD_OFF_MAP_OFFSET, 16u);
    if (kira_dyld_parse_header(bad, sizeof(bad), &hdr, maps, 4u) != KIRA_DYLD_ERR_BOUNDS) {
        return -7;
    }
    memcpy(bad, img, sizeof(bad));
    put_le32(bad + DYLD_OFF_IMG_OFFSET, 80u);
    if (kira_dyld_parse_header(bad, sizeof(bad), &hdr, maps, 4u) != KIRA_DYLD_ERR_OVERLAP) {
        return -8;
    }

    /* Fail closed on out-of-range image count/offset and unterminated path in find_image */
    if (kira_dyld_parse_header(img, sizeof(img), &hdr, maps, 4u) != KIRA_DYLD_OK) {
        return -9;
    }
    kira_dyld_header_t forged = hdr;
    forged.images_count = KIRA_DYLD_MAX_IMAGES + 1u;
    if (kira_dyld_find_image(img, sizeof(img), &forged, lib, &vm_addr) != KIRA_DYLD_ERR_BOUNDS) {
        return -10;
    }
    forged = hdr;
    forged.images_offset = UINT32_MAX;
    if (kira_dyld_find_image(img, sizeof(img), &forged, lib, &vm_addr) != KIRA_DYLD_ERR_BOUNDS) {
        return -11;
    }
    memcpy(bad, img, sizeof(bad));
    memset(bad + 160u, 'A', sizeof(bad) - 160u);
    if (kira_dyld_find_image(bad, sizeof(bad), &hdr, lib, &vm_addr) != KIRA_DYLD_ERR_BOUNDS) {
        return -12;
    }

    /* Strict W^X enforcement via kira_dyld_parse_header_ex */
    memcpy(bad, img, sizeof(bad));
    put_le32(bad + 64u + 28u, VM_PROT_WX);
    if (kira_dyld_parse_header(bad, sizeof(bad), &hdr, maps, 4u) != KIRA_DYLD_OK ||
        !hdr.has_wx_violation) {
        return -13;
    }
    if (kira_dyld_parse_header_ex(bad, sizeof(bad), KIRA_DYLD_PARSE_STRICT_WX, &hdr, maps, 4u) != KIRA_DYLD_ERR_WX_VIOLATION ||
        hdr.arch != KIRA_DYLD_ARCH_UNKNOWN) {
        return -14;
    }

    /* Subcache suffix validation */
    if (kira_dyld_validate_subcache_suffix(".01", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_OK ||
        kira_dyld_validate_subcache_suffix(".symbols", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_OK ||
        kira_dyld_validate_subcache_suffix("01", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_ERR_SUFFIX ||
        kira_dyld_validate_subcache_suffix("../01", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_ERR_SUFFIX ||
        kira_dyld_validate_subcache_suffix("./01", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_ERR_SUFFIX ||
        kira_dyld_validate_subcache_suffix(".a..b", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_ERR_SUFFIX ||
        kira_dyld_validate_subcache_suffix(".", KIRA_DYLD_SUBCACHE_SUFFIX_LEN) != KIRA_DYLD_ERR_SUFFIX) {
        return -15;
    }

    /* Extended v2 header with UUID, slide mappings, and v2 subcaches */
    uint8_t ext[768];
    memset(ext, 0, sizeof(ext));
    memcpy(ext, "dyld_v1  arm64e", 15u);
    put_le32(ext + DYLD_OFF_MAP_OFFSET, 0x1D0u);
    put_le32(ext + DYLD_OFF_MAP_COUNT, 1u);
    put_le64(ext + DYLD_OFF_BASE_ADDR, 0x180000000ULL);
    ext[DYLD_OFF_UUID] = 0xAAu;
    put_le32(ext + DYLD_OFF_SLIDE_MAP_OFF, 0x200u);
    put_le32(ext + DYLD_OFF_SLIDE_MAP_CNT, 1u);
    put_le32(ext + DYLD_OFF_SUBCACHE_OFF, 0x280u);
    put_le32(ext + DYLD_OFF_SUBCACHE_CNT, 2u);
    ext[DYLD_OFF_SYM_UUID] = 0x55u;

    /* Mapping 0 at 0x1D0 */
    put_le64(ext + 0x1D0u + 0u, 0x180000000ULL);
    put_le64(ext + 0x1D0u + 8u, 0x100000ULL);
    put_le32(ext + 0x1D0u + 24u, 5u);
    put_le32(ext + 0x1D0u + 28u, 5u);

    /* Slide mapping 0 at 0x200 */
    put_le64(ext + 0x200u + 0u, 0x180000000ULL);
    put_le64(ext + 0x200u + 8u, 0x100000ULL);
    put_le64(ext + 0x200u + 24u, 0x1000ULL);
    put_le64(ext + 0x200u + 32u, 0x200ULL);
    put_le32(ext + 0x200u + 48u, 5u);
    put_le32(ext + 0x200u + 52u, 5u);

    /* Subcache v2 entries at 0x280 (56B each) */
    ext[0x280u] = 0x11u;
    put_le64(ext + 0x280u + 16u, 0x1000000ULL);
    memcpy(ext + 0x280u + 24u, ".01", 4u);
    ext[0x280u + 56u] = 0x22u;
    put_le64(ext + 0x280u + 56u + 16u, 0x2000000ULL);
    memcpy(ext + 0x280u + 56u + 24u, ".02", 4u);

    if (kira_dyld_parse_header_ex(ext, sizeof(ext), KIRA_DYLD_PARSE_STRICT_WX, &hdr, maps, 4u) != KIRA_DYLD_OK ||
        !hdr.has_uuid || hdr.uuid[0] != 0xAAu || hdr.mapping_with_slide_count != 1u) {
        return -16;
    }

    kira_dyld_slide_mapping_t smaps[4];
    uint32_t scnt = 0u;
    if (kira_dyld_parse_slide_mappings(ext, sizeof(ext), &hdr, KIRA_DYLD_PARSE_STRICT_WX, smaps, 4u, &scnt) != KIRA_DYLD_OK ||
        scnt != 1u || smaps[0].slide_info_off != 0x1000ULL) {
        return -17;
    }

    /* Slide mapping with overlapping slide_info range must fail closed */
    put_le32(ext + DYLD_OFF_SLIDE_MAP_CNT, 2u);
    put_le64(ext + 0x238u + 0u, 0x180200000ULL);
    put_le64(ext + 0x238u + 8u, 0x100000ULL);
    put_le64(ext + 0x238u + 24u, 0x1100ULL);
    put_le64(ext + 0x238u + 32u, 0x200ULL);
    put_le32(ext + 0x238u + 48u, 5u);
    put_le32(ext + 0x238u + 52u, 5u);
    hdr.mapping_with_slide_count = 2u;
    if (kira_dyld_parse_slide_mappings(ext, sizeof(ext), &hdr, KIRA_DYLD_PARSE_STRICT_WX, smaps, 4u, &scnt) != KIRA_DYLD_ERR_OVERLAP) {
        return -24;
    }
    put_le32(ext + DYLD_OFF_SLIDE_MAP_CNT, 1u);
    hdr.mapping_with_slide_count = 1u;

    kira_dyld_subcache_table_t subtab;
    if (kira_dyld_parse_subcaches(ext, sizeof(ext), &hdr, &subtab) != KIRA_DYLD_OK ||
        !subtab.is_v2 || !subtab.has_symbols_subcache || subtab.count != 2u ||
        strcmp(subtab.entries[1].file_suffix, ".02") != 0) {
        return -18;
    }

    int32_t sc_idx = -99;
    uint64_t rel_off = 0u;
    if (kira_dyld_resolve_subcache_vm(&hdr, &subtab, 0x180005000ULL, &sc_idx, &rel_off) != KIRA_DYLD_OK ||
        sc_idx != -1 || rel_off != 0x5000ULL) {
        return -19;
    }
    if (kira_dyld_resolve_subcache_vm(&hdr, &subtab, 0x181500000ULL, &sc_idx, &rel_off) != KIRA_DYLD_OK ||
        sc_idx != 0 || rel_off != 0x500000ULL) {
        return -20;
    }

    /* Non-increasing or zero subcache vm_offset must fail closed */
    put_le64(ext + 0x280u + 56u + 16u, 0x1000000ULL);
    if (kira_dyld_parse_subcaches(ext, sizeof(ext), &hdr, &subtab) != KIRA_DYLD_ERR_OVERLAP) {
        return -21;
    }
    put_le64(ext + 0x280u + 16u, 0ULL);
    if (kira_dyld_parse_subcaches(ext, sizeof(ext), &hdr, &subtab) != KIRA_DYLD_ERR_OVERLAP) {
        return -25;
    }

    /* Unbounded >16 mappings and >2 MiB HugePage multi-subcache arena test */
    const uint32_t big_maps = 32u;
    const uint32_t big_subcaches = 40000u; /* 40000 * sizeof(entry) > 2 MiB MADV_HUGEPAGE */
    const size_t big_map_off = DYLD_WATERMARK_SUBCACHE_V1;
    const size_t big_sub_off = big_map_off + (size_t)big_maps * DYLD_MAPPING_ENTRY_SIZE;
    const size_t big_len = big_sub_off + (size_t)big_subcaches * DYLD_SUBCACHE_V1_ENTRY_SIZE;

    kira_huge_buf_t big_buf;
    if (!kira_huge_alloc(big_len, true, &big_buf)) {
        return -26;
    }
    uint8_t *big = (uint8_t *)big_buf.ptr;
    memcpy(big, "dyld_v1  arm64e", 15u);
    put_le32(big + DYLD_OFF_MAP_OFFSET, (uint32_t)big_map_off);
    put_le32(big + DYLD_OFF_MAP_COUNT, big_maps);
    put_le64(big + DYLD_OFF_BASE_ADDR, 0x180000000ULL);
    put_le32(big + DYLD_OFF_SUBCACHE_OFF, (uint32_t)big_sub_off);
    put_le32(big + DYLD_OFF_SUBCACHE_CNT, big_subcaches);

    for (uint32_t i = 0; i < big_maps; i++) {
        uint8_t *mp = big + big_map_off + (size_t)i * DYLD_MAPPING_ENTRY_SIZE;
        put_le64(mp + 0u, 0x180000000ULL + (uint64_t)i * 0x100000ULL);
        put_le64(mp + 8u, 0x10000ULL);
        put_le32(mp + 24u, 5u);
        put_le32(mp + 28u, 5u);
    }
    for (uint32_t i = 0; i < big_subcaches; i++) {
        uint8_t *sp = big + big_sub_off + (size_t)i * DYLD_SUBCACHE_V1_ENTRY_SIZE;
        sp[0] = (uint8_t)((i & 0xFFu) | 1u);
        put_le64(sp + 16u, (uint64_t)(i + 1u) * 0x100000ULL);
    }

    if (kira_dyld_parse_header_ex(big, big_len, KIRA_DYLD_PARSE_STRICT_WX, &hdr, maps, 4u) != KIRA_DYLD_OK ||
        hdr.mapping_count != big_maps) {
        kira_huge_free(&big_buf);
        return -27;
    }

    kira_dyld_subcache_arena_t sc_arena;
    if (kira_dyld_parse_subcaches_arena(big, big_len, &hdr, &sc_arena) != KIRA_DYLD_OK ||
        sc_arena.count != big_subcaches) {
        kira_dyld_free_subcaches_arena(&sc_arena);
        kira_huge_free(&big_buf);
        return -28;
    }
    if (kira_dyld_resolve_subcache_vm_arena(&hdr, &sc_arena,
                                            0x180000000ULL + 39999ULL * 0x100000ULL + 0x1234ULL,
                                            &sc_idx, &rel_off) != KIRA_DYLD_OK ||
        sc_idx != 39998 || rel_off != 0x1234ULL) {
        kira_dyld_free_subcaches_arena(&sc_arena);
        kira_huge_free(&big_buf);
        return -29;
    }
    kira_dyld_free_subcaches_arena(&sc_arena);
    kira_huge_free(&big_buf);

    /* Bad magic must fail closed */
    img[0] = 'X';
    if (kira_dyld_parse_header(img, sizeof(img), &hdr, maps, 4u) != KIRA_DYLD_ERR_MAGIC) {
        return -22;
    }
    return 0;
}
