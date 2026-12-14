#include "kira_dyld_cache.h"

#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_dyld_cache_module
 *   requires:   non-NULL dyld_shared_cache header and bounded len.
 *   ensures:    validates cache magic, mappingCount, and imageCount bounds.
 *   terminates: bounded by mapping/image header counts.
 *   effects:    writes cache metadata struct only.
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

#define VM_PROT_WRITE 0x02u
#define VM_PROT_EXEC  0x04u
#define VM_PROT_WX    (VM_PROT_WRITE | VM_PROT_EXEC)

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4u) << 32);
}

static bool add_overflow_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a > UINT64_MAX - b) {
        return true;
    }
    if (out) {
        *out = a + b;
    }
    return false;
}

static bool range_within_u64(uint64_t off, uint64_t size, uint64_t limit) {
    if (off > limit) {
        return false;
    }
    return size <= (limit - off);
}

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

const char *kira_dyld_arch_name(kira_dyld_arch_t arch) {
    switch (arch) {
        case KIRA_DYLD_ARCH_X86_64:  return "x86_64";
        case KIRA_DYLD_ARCH_X86_64H: return "x86_64h";
        case KIRA_DYLD_ARCH_ARM64:   return "arm64";
        case KIRA_DYLD_ARCH_ARM64E:  return "arm64e";
        default:                     return "unknown";
    }
}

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

    if (hdr.mapping_count == 0u || hdr.mapping_count > KIRA_DYLD_MAX_MAPPINGS) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    if (hdr.images_count > KIRA_DYLD_MAX_IMAGES) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    uint64_t buf_len = (uint64_t)len;
    uint64_t map_off = (uint64_t)hdr.mapping_offset;
    uint64_t map_bytes = (uint64_t)hdr.mapping_count * (uint64_t)DYLD_MAPPING_ENTRY_SIZE;
    if (map_off < KIRA_DYLD_MIN_HEADER_SIZE || !range_within_u64(map_off, map_bytes, buf_len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    if (hdr.images_count > 0u) {
        uint64_t img_off = (uint64_t)hdr.images_offset;
        uint64_t img_bytes = (uint64_t)hdr.images_count * (uint64_t)DYLD_IMAGE_ENTRY_SIZE;
        if (img_off < KIRA_DYLD_MIN_HEADER_SIZE || !range_within_u64(img_off, img_bytes, buf_len)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        uint64_t map_end = map_off + map_bytes;
        uint64_t img_end = img_off + img_bytes;
        if (map_off < img_end && img_off < map_end) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }

    kira_dyld_mapping_t local_maps[KIRA_DYLD_MAX_MAPPINGS];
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
                return KIRA_DYLD_ERR_OVERLAP;
            }
        }
        local_maps[i] = m;
    }

    if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u && hdr.has_wx_violation) {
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

    return KIRA_DYLD_OK;
}

int kira_dyld_parse_header(const uint8_t *buf, size_t len,
                           kira_dyld_header_t *out_hdr,
                           kira_dyld_mapping_t *out_maps,
                           size_t max_maps) {
    return kira_dyld_parse_header_ex(buf, len, KIRA_DYLD_PARSE_DEFAULT, out_hdr, out_maps, max_maps);
}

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

int kira_dyld_parse_subcaches(const uint8_t *buf, size_t len,
                              const kira_dyld_header_t *hdr,
                              kira_dyld_subcache_table_t *out_table) {
    if (!buf || !hdr || !out_table) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_table, 0, sizeof(*out_table));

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
    if (count > KIRA_DYLD_MAX_SUBCACHES) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    out_table->is_v2 = is_v2;
    memcpy(out_table->symbol_file_uuid, buf + DYLD_OFF_SYM_UUID, KIRA_DYLD_UUID_LEN);
    for (size_t k = 0; k < KIRA_DYLD_UUID_LEN; k++) {
        if (out_table->symbol_file_uuid[k] != 0u) {
            out_table->has_symbols_subcache = true;
            break;
        }
    }

    if (count == 0u) {
        return KIRA_DYLD_OK;
    }

    uint64_t entry_sz = is_v2 ? (uint64_t)DYLD_SUBCACHE_V2_ENTRY_SIZE
                              : (uint64_t)DYLD_SUBCACHE_V1_ENTRY_SIZE;
    uint64_t table_bytes = (uint64_t)count * entry_sz;
    if ((uint64_t)arr_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64((uint64_t)arr_off, table_bytes, (uint64_t)len)) {
        memset(out_table, 0, sizeof(*out_table));
        return KIRA_DYLD_ERR_BOUNDS;
    }

    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *p = buf + (size_t)((uint64_t)arr_off + (uint64_t)i * entry_sz);
        kira_dyld_subcache_entry_t *e = &out_table->entries[i];
        memcpy(e->uuid, p, KIRA_DYLD_UUID_LEN);
        e->vm_offset = read_le64(p + 16u);

        if (i > 0u && e->vm_offset <= out_table->entries[i - 1u].vm_offset) {
            memset(out_table, 0, sizeof(*out_table));
            return KIRA_DYLD_ERR_OVERLAP;
        }

        if (is_v2) {
            memcpy(e->file_suffix, p + 24u, KIRA_DYLD_SUBCACHE_SUFFIX_LEN);
            int rc = kira_dyld_validate_subcache_suffix(e->file_suffix, KIRA_DYLD_SUBCACHE_SUFFIX_LEN);
            if (rc != KIRA_DYLD_OK) {
                memset(out_table, 0, sizeof(*out_table));
                return rc;
            }
            e->has_explicit_suffix = true;
        } else {
            (void)snprintf(e->file_suffix, sizeof(e->file_suffix), ".%02u", (unsigned)(i + 1u));
            e->has_explicit_suffix = false;
        }
    }

    out_table->count = count;
    return KIRA_DYLD_OK;
}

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
    if (cnt > KIRA_DYLD_MAX_MAPPINGS) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    uint64_t off = (uint64_t)hdr->mapping_with_slide_offset;
    uint64_t bytes = (uint64_t)cnt * (uint64_t)DYLD_SLIDE_MAPPING_ENTRY_SIZE;
    if (off < KIRA_DYLD_MIN_HEADER_SIZE || !range_within_u64(off, bytes, (uint64_t)len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    kira_dyld_slide_mapping_t local_maps[KIRA_DYLD_MAX_MAPPINGS];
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
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u &&
            ((m.init_prot & VM_PROT_WX) == VM_PROT_WX ||
             (m.max_prot & VM_PROT_WX) == VM_PROT_WX)) {
            return KIRA_DYLD_ERR_WX_VIOLATION;
        }
        for (uint32_t j = 0; j < i; j++) {
            uint64_t a0 = local_maps[j].address;
            uint64_t a1 = a0 + local_maps[j].size;
            uint64_t b0 = m.address;
            if (a0 < b1 && b0 < a1) {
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
    *out_count = cnt;
    return KIRA_DYLD_OK;
}

int kira_dyld_resolve_subcache_vm(const kira_dyld_header_t *hdr,
                                  const kira_dyld_subcache_table_t *table,
                                  uint64_t vm_addr,
                                  int32_t *out_subcache_idx,
                                  uint64_t *out_rel_vm_offset) {
    if (!hdr || !table || !out_subcache_idx || !out_rel_vm_offset) {
        return KIRA_DYLD_ERR_ARG;
    }
    *out_subcache_idx = -1;
    *out_rel_vm_offset = 0u;

    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    if (table->count > KIRA_DYLD_MAX_SUBCACHES) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    if (vm_addr < hdr->dyld_base_address) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    uint64_t rel = vm_addr - hdr->dyld_base_address;
    if (table->count == 0u || rel < table->entries[0].vm_offset) {
        *out_subcache_idx = -1;
        *out_rel_vm_offset = rel;
        return KIRA_DYLD_OK;
    }

    uint32_t match = 0u;
    for (uint32_t i = 1u; i < table->count; i++) {
        if (table->entries[i].vm_offset <= rel) {
            match = i;
        } else {
            break;
        }
    }
    *out_subcache_idx = (int32_t)match;
    *out_rel_vm_offset = rel - table->entries[match].vm_offset;
    return KIRA_DYLD_OK;
}

int kira_dyld_find_image(const uint8_t *buf, size_t len,
                         const kira_dyld_header_t *hdr,
                         const char *target_path,
                         uint64_t *out_vm_addr) {
    if (!buf || !hdr || !target_path || !target_path[0] || !out_vm_addr) {
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;

    if (len < KIRA_DYLD_MIN_HEADER_SIZE) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }
    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    if (hdr->images_count > KIRA_DYLD_MAX_IMAGES) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    if (hdr->images_count == 0u) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    uint64_t buf_len = (uint64_t)len;
    uint64_t img_off = (uint64_t)hdr->images_offset;
    uint64_t img_bytes = (uint64_t)hdr->images_count * (uint64_t)DYLD_IMAGE_ENTRY_SIZE;
    if (img_off < KIRA_DYLD_MIN_HEADER_SIZE || !range_within_u64(img_off, img_bytes, buf_len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    size_t target_len = strlen(target_path);

    for (uint32_t i = 0; i < hdr->images_count; i++) {
        size_t entry_off = (size_t)(img_off + (uint64_t)i * (uint64_t)DYLD_IMAGE_ENTRY_SIZE);
        const uint8_t *e = buf + entry_off;
        uint64_t vm_addr = read_le64(e + 0u);
        uint32_t path_off = read_le32(e + 24u);
        if (path_off < KIRA_DYLD_MIN_HEADER_SIZE || (uint64_t)path_off >= buf_len) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t max_rem = (size_t)(buf_len - (uint64_t)path_off);
        const uint8_t *path_ptr = buf + (size_t)path_off;
        const uint8_t *nul = (const uint8_t *)memchr(path_ptr, '\0', max_rem);
        if (!nul) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t path_len = (size_t)(nul - path_ptr);
        if (path_len == target_len && memcmp(path_ptr, target_path, target_len) == 0) {
            *out_vm_addr = vm_addr;
            return KIRA_DYLD_OK;
        }
    }
    return KIRA_DYLD_ERR_BOUNDS;
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    put_le32(p + 4u, (uint32_t)(v >> 32));
}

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
    if (kira_dyld_find_image(img, sizeof(img), &forged, lib, &vm_addr) != KIRA_DYLD_ERR_LIMIT) {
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
    put_le32(ext + DYLD_OFF_SUBCACHE_OFF, 0x240u);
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

    /* Subcache v2 entries at 0x240 (56B each) */
    ext[0x240u] = 0x11u;
    put_le64(ext + 0x240u + 16u, 0x1000000ULL);
    memcpy(ext + 0x240u + 24u, ".01", 4u);
    ext[0x240u + 56u] = 0x22u;
    put_le64(ext + 0x240u + 56u + 16u, 0x2000000ULL);
    memcpy(ext + 0x240u + 56u + 24u, ".02", 4u);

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

    /* Non-increasing subcache vm_offset must fail closed */
    put_le64(ext + 0x240u + 56u + 16u, 0x1000000ULL);
    if (kira_dyld_parse_subcaches(ext, sizeof(ext), &hdr, &subtab) != KIRA_DYLD_ERR_OVERLAP) {
        return -21;
    }

    /* Bad magic must fail closed */
    img[0] = 'X';
    if (kira_dyld_parse_header(img, sizeof(img), &hdr, maps, 4u) != KIRA_DYLD_ERR_MAGIC) {
        return -22;
    }
    return 0;
}
