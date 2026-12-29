#if !defined(_DEFAULT_SOURCE) && defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif
#include "kira_dyld_cache.h"

#include <stdio.h>
#include <string.h>

/*
 * Contract: kira_dyld_cache_module
 *   requires:   non-NULL dyld_shared_cache header and bounded len.
 *   ensures:    validates cache magic, mappingInfo, imagesOffset/imagesCount, slideInfo,
 *               subcaches, and bounds-checked offset-to-vmaddr translation.
 *   terminates: bounded by validated header counts and buffer length.
 *   effects:    writes caller-provided metadata structs and size-matched mTHP arenas.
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
#define DYLD_OFF_IMG_OFFSET_V4        0x1E0u
#define DYLD_OFF_IMG_COUNT_V4         0x1E4u

#define DYLD_WATERMARK_UUID           0x68u
#define DYLD_WATERMARK_SLIDE_MAP      0x140u
#define DYLD_WATERMARK_SUBCACHE_V1    0x1C8u
#define DYLD_WATERMARK_SUBCACHE_V2    0x1D0u
#define DYLD_WATERMARK_IMAGES_V4      0x1E8u

#define DYLD_MAPPING_ENTRY_SIZE       32u
#define DYLD_IMAGE_ENTRY_SIZE         32u
#define DYLD_SLIDE_MAPPING_ENTRY_SIZE 56u
#define DYLD_SUBCACHE_V1_ENTRY_SIZE   24u
#define DYLD_SUBCACHE_V2_ENTRY_SIZE   56u

#define DYLD_SLIDE_INFO_V1_HDR_SIZE   24u
#define DYLD_SLIDE_INFO_V2_HDR_SIZE   40u
#define DYLD_SLIDE_INFO_V3_HDR_SIZE   24u
#define DYLD_SLIDE_INFO_V5_HDR_SIZE   24u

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
 * requires:   none.
 * ensures:    returns true iff v >= 4096 and v is an exact power of two.
 * terminates: O(1).
 * effects:    none (pure).
 */
static bool is_valid_page_size(uint32_t v) {
    return (v >= 4096u) && ((v & (v - 1u)) == 0u);
}

/*
 * requires:   bytes > 0, out != NULL.
 * ensures:    on KIRA_DYLD_OK, *out holds a valid buffer allocated via
 *             kira_huge_alloc_tier_policy(bytes, kira_huge_select_tier(bytes), ...)
 *             satisfying kira_huge_truss_buf_valid(out, bytes) and trim verification
 *             when mmap-backed; on error, *out is freed/zeroed.
 * terminates: O(1).
 * effects:    allocates size-matched mTHP/heap backing storage into *out
 *             (caller frees with kira_huge_free).
 */
static int kira_dyld_alloc_tier_arena(size_t bytes, bool zero_init, kira_huge_buf_t *out) {
    if (bytes == 0u || !out) {
        return KIRA_DYLD_ERR_ARG;
    }
    kira_huge_tier_t tier = kira_huge_select_tier(bytes);
    kira_huge_alloc_meta_t meta;
    if (!kira_huge_alloc_tier_policy(bytes, tier, zero_init,
                                     KIRA_HUGE_FORK_BEST_EFFORT, out, &meta) ||
        !kira_huge_truss_buf_valid(out, bytes) ||
        (out->mapped_len > 0u && !meta.trim_verified)) {
        kira_huge_free(out);
        return KIRA_DYLD_ERR_LIMIT;
    }
    return KIRA_DYLD_OK;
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

typedef struct {
    uint64_t start;
    uint64_t end;
} kira_dyld_interval_t;

/*
 * requires:   none.
 * ensures:    returns true iff a precedes b lexicographically by (start, end).
 * terminates: O(1).
 * effects:    none (pure).
 */
static bool interval_less(kira_dyld_interval_t a, kira_dyld_interval_t b) {
    return (a.start < b.start) || (a.start == b.start && a.end < b.end);
}

/*
 * requires:   arr != NULL, root < n, n > 0.
 * ensures:    restores max-heap property rooted at root within arr[0..n-1].
 * terminates: O(log n).
 * effects:    permutes elements of arr[0..n-1].
 */
static void sift_down_intervals(kira_dyld_interval_t *arr, uint32_t root, uint32_t n) {
    while (root < n / 2u) {
        uint32_t left = 2u * root + 1u;
        uint32_t best = left;
        uint32_t right = left + 1u;
        if (right < n && interval_less(arr[best], arr[right])) {
            best = right;
        }
        if (!interval_less(arr[root], arr[best])) {
            break;
        }
        kira_dyld_interval_t tmp = arr[root];
        arr[root] = arr[best];
        arr[best] = tmp;
        root = best;
    }
}

/*
 * requires:   arr != NULL || n == 0.
 * ensures:    arr[0..n-1] is sorted in non-decreasing (start, end) order.
 * terminates: O(n log n) worst-case, O(1) stack.
 * effects:    sorts arr[0..n-1] in place.
 */
static void heapsort_intervals(kira_dyld_interval_t *arr, uint32_t n) {
    if (!arr || n <= 1u) {
        return;
    }
    for (uint32_t i = n / 2u; i > 0u; i--) {
        sift_down_intervals(arr, i - 1u, n);
    }
    for (uint32_t end = n - 1u; end > 0u; end--) {
        kira_dyld_interval_t tmp = arr[0];
        arr[0] = arr[end];
        arr[end] = tmp;
        sift_down_intervals(arr, 0u, end);
    }
}

/*
 * requires:   ivs != NULL || count == 0.
 * ensures:    returns KIRA_DYLD_OK iff all intervals in ivs[0..count-1] are pairwise disjoint;
 *             returns KIRA_DYLD_ERR_OVERLAP if any two overlap; KIRA_DYLD_ERR_LIMIT on OOM.
 * terminates: O(count log count).
 * effects:    sorts ivs[0..count-1] in place.
 */
static int check_sorted_intervals_disjoint(kira_dyld_interval_t *ivs, uint32_t count) {
    if (count <= 1u) {
        return KIRA_DYLD_OK;
    }
    if (!ivs) {
        return KIRA_DYLD_ERR_ARG;
    }
    heapsort_intervals(ivs, count);
    for (uint32_t i = 1u; i < count; i++) {
        if (ivs[i - 1u].end > ivs[i].start) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, hdr != NULL, local_maps != NULL, hdr->mapping_count > 0,
 *             [hdr->mapping_offset, hdr->mapping_offset + hdr->mapping_count * 32) within len.
 * ensures:    on KIRA_DYLD_OK, local_maps[0..hdr->mapping_count-1] are populated with
 *             overflow-safe, non-zero, non-overlapping mappings and hdr->has_wx_violation updated.
 * terminates: O(mapping_count * log(mapping_count)).
 * effects:    writes local_maps[0..hdr->mapping_count-1], hdr->has_wx_violation,
 *             and temporary arena alloc/free when mapping_count > 32.
 */
static int parse_and_validate_mappings(const uint8_t *buf, size_t len,
                                       uint32_t flags,
                                       kira_dyld_header_t *hdr,
                                       kira_dyld_mapping_t *local_maps) {
    if (!buf || !hdr || !local_maps || hdr->mapping_count == 0u) {
        return KIRA_DYLD_ERR_ARG;
    }
    uint64_t map_off = (uint64_t)hdr->mapping_offset;
    uint64_t map_bytes = 0u;
    if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
        map_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(map_off, map_bytes, (uint64_t)len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    kira_dyld_interval_t stack_ivs[32];
    kira_huge_buf_t iv_arena = {0};
    kira_dyld_interval_t *ivs = stack_ivs;
    if (hdr->mapping_count > 32u) {
        uint64_t iv_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)sizeof(kira_dyld_interval_t), &iv_bytes) ||
            iv_bytes > (uint64_t)SIZE_MAX) {
            return KIRA_DYLD_ERR_LIMIT;
        }
        if (kira_dyld_alloc_tier_arena((size_t)iv_bytes, false, &iv_arena) != KIRA_DYLD_OK) {
            return KIRA_DYLD_ERR_LIMIT;
        }
        ivs = (kira_dyld_interval_t *)iv_arena.ptr;
    }

    for (uint32_t i = 0; i < hdr->mapping_count; i++) {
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
            kira_huge_free(&iv_arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if ((m.init_prot & VM_PROT_WX) == VM_PROT_WX ||
            (m.max_prot & VM_PROT_WX) == VM_PROT_WX) {
            hdr->has_wx_violation = true;
        }
        if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u &&
            (m.init_prot & ~m.max_prot) != 0u) {
            kira_huge_free(&iv_arena);
            return KIRA_DYLD_ERR_WX_VIOLATION;
        }
        ivs[i].start = m.address;
        ivs[i].end   = b1;
        local_maps[i] = m;
    }

    int ov_rc = check_sorted_intervals_disjoint(ivs, hdr->mapping_count);
    if (ov_rc == KIRA_DYLD_OK && hdr->mapping_count > 1u) {
        for (uint32_t i = 0u; i < hdr->mapping_count; i++) {
            ivs[i].start = local_maps[i].file_offset;
            ivs[i].end   = local_maps[i].file_offset + local_maps[i].size;
        }
        ov_rc = check_sorted_intervals_disjoint(ivs, hdr->mapping_count);
    }
    kira_huge_free(&iv_arena);
    if (ov_rc != KIRA_DYLD_OK) {
        return ov_rc;
    }

    if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u && hdr->has_wx_violation) {
        return KIRA_DYLD_ERR_WX_VIOLATION;
    }
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, out_hdr != NULL.
 * ensures:    on KIRA_DYLD_OK, out_hdr is populated and mapping/image table bounds are validated.
 * terminates: O(1).
 * effects:    writes *out_hdr.
 */
static int parse_header_fields(const uint8_t *buf, size_t len, kira_dyld_header_t *out_hdr) {
    if (!buf || !out_hdr) {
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
    if (hdr.images_count == 0u &&
        hdr.mapping_offset >= DYLD_WATERMARK_IMAGES_V4 &&
        len >= DYLD_WATERMARK_IMAGES_V4) {
        uint32_t v4_off = read_le32(buf + DYLD_OFF_IMG_OFFSET_V4);
        uint32_t v4_cnt = read_le32(buf + DYLD_OFF_IMG_COUNT_V4);
        if (v4_cnt > 0u) {
            hdr.images_offset = v4_off;
            hdr.images_count  = v4_cnt;
        }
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

    *out_hdr = hdr;
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, out_hdr != NULL, (out_maps != NULL || max_maps == 0).
 * ensures:    on KIRA_DYLD_OK, out_hdr is populated and up to max_maps mappings are copied;
 *             on error, out_hdr is zeroed.
 * terminates: O(mapping_count * log(mapping_count)) bounded by buf length.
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

    kira_dyld_header_t hdr;
    int rc = parse_header_fields(buf, len, &hdr);
    if (rc != KIRA_DYLD_OK) {
        return rc;
    }

    uint64_t arena_bytes = 0u;
    if (mul_overflow_u64((uint64_t)hdr.mapping_count, (uint64_t)sizeof(kira_dyld_mapping_t), &arena_bytes) ||
        arena_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    kira_huge_buf_t arena = {0};
    if (kira_dyld_alloc_tier_arena((size_t)arena_bytes, false, &arena) != KIRA_DYLD_OK) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    kira_dyld_mapping_t *local_maps = (kira_dyld_mapping_t *)arena.ptr;

    rc = parse_and_validate_mappings(buf, len, flags, &hdr, local_maps);
    if (rc != KIRA_DYLD_OK) {
        kira_huge_free(&arena);
        memset(out_hdr, 0, sizeof(*out_hdr));
        return rc;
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
 * terminates: O(mapping_count * log(mapping_count)) bounded by buf length.
 * effects:    writes out_hdr, writes up to max_maps of out_maps, temporary arena alloc/free.
 */
int kira_dyld_parse_header(const uint8_t *buf, size_t len,
                           kira_dyld_header_t *out_hdr,
                           kira_dyld_mapping_t *out_maps,
                           size_t max_maps) {
    return kira_dyld_parse_header_ex(buf, len, KIRA_DYLD_PARSE_DEFAULT, out_hdr, out_maps, max_maps);
}

/*
 * requires:   maps != NULL, map_count > 0, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the translated VM address for file_offset;
 *             returns KIRA_DYLD_ERR_NOT_FOUND if unmapped; on error, *out_vm_addr is 0.
 * terminates: O(map_count).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_offset_to_vmaddr(const kira_dyld_mapping_t *maps, uint32_t map_count,
                               uint64_t file_offset, uint64_t *out_vm_addr) {
    if (!maps || map_count == 0u || !out_vm_addr) {
        if (out_vm_addr) {
            *out_vm_addr = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;

    for (uint32_t i = 0; i < map_count; i++) {
        const kira_dyld_mapping_t *m = &maps[i];
        uint64_t file_end = 0u;
        if (m->size == 0u ||
            add_overflow_u64(m->file_offset, m->size, &file_end) ||
            add_overflow_u64(m->address, m->size, NULL)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (file_offset >= m->file_offset && file_offset < file_end) {
            uint64_t delta = file_offset - m->file_offset;
            *out_vm_addr = m->address + delta;
            return KIRA_DYLD_OK;
        }
    }
    return KIRA_DYLD_ERR_NOT_FOUND;
}

/*
 * requires:   maps != NULL, map_count > 0, range_size > 0, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, [file_offset, file_offset + range_size) fits within a single
 *             mapping and *out_vm_addr holds its start VM address; on error, *out_vm_addr is 0.
 * terminates: O(map_count).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_translate_range_to_vmaddr(const kira_dyld_mapping_t *maps, uint32_t map_count,
                                        uint64_t file_offset, uint64_t range_size,
                                        uint64_t *out_vm_addr) {
    if (!maps || map_count == 0u || range_size == 0u || !out_vm_addr) {
        if (out_vm_addr) {
            *out_vm_addr = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;

    uint64_t req_end = 0u;
    if (add_overflow_u64(file_offset, range_size, &req_end)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    for (uint32_t i = 0; i < map_count; i++) {
        const kira_dyld_mapping_t *m = &maps[i];
        uint64_t file_end = 0u;
        if (m->size == 0u ||
            add_overflow_u64(m->file_offset, m->size, &file_end) ||
            add_overflow_u64(m->address, m->size, NULL)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (file_offset >= m->file_offset && req_end <= file_end) {
            uint64_t delta = file_offset - m->file_offset;
            *out_vm_addr = m->address + delta;
            return KIRA_DYLD_OK;
        }
    }
    return KIRA_DYLD_ERR_NOT_FOUND;
}

/*
 * requires:   maps != NULL, map_count > 0, out_file_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_file_offset holds the translated file offset for vm_addr;
 *             returns KIRA_DYLD_ERR_NOT_FOUND if unmapped; on error, *out_file_offset is 0.
 * terminates: O(map_count).
 * effects:    writes *out_file_offset.
 */
int kira_dyld_vmaddr_to_offset(const kira_dyld_mapping_t *maps, uint32_t map_count,
                               uint64_t vm_addr, uint64_t *out_file_offset) {
    if (!maps || map_count == 0u || !out_file_offset) {
        if (out_file_offset) {
            *out_file_offset = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_file_offset = 0u;

    for (uint32_t i = 0; i < map_count; i++) {
        const kira_dyld_mapping_t *m = &maps[i];
        uint64_t vm_end = 0u;
        if (m->size == 0u ||
            add_overflow_u64(m->address, m->size, &vm_end) ||
            add_overflow_u64(m->file_offset, m->size, NULL)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (vm_addr >= m->address && vm_addr < vm_end) {
            uint64_t delta = vm_addr - m->address;
            *out_file_offset = m->file_offset + delta;
            return KIRA_DYLD_OK;
        }
    }
    return KIRA_DYLD_ERR_NOT_FOUND;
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
 * requires:   buf != NULL, entries != NULL, count > 0,
 *             [arr_off, arr_off + count * entry_sz) is within caller's validated buffer.
 * ensures:    populates entries[0..count-1] with strictly increasing non-zero vm_offset values,
 *             overflow-safe (base_addr + vm_offset), and validated suffixes (v2) or ".NN" (v1).
 * terminates: O(count).
 * effects:    writes entries[0..count-1].
 */
static int parse_subcache_entries(const uint8_t *buf, uint32_t arr_off,
                                  uint32_t count, bool is_v2,
                                  uint64_t base_addr,
                                  kira_dyld_subcache_entry_t *entries) {
    if (!buf || !entries || count == 0u) {
        return KIRA_DYLD_ERR_ARG;
    }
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
        if (add_overflow_u64(base_addr, e->vm_offset, NULL)) {
            return KIRA_DYLD_ERR_BOUNDS;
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
    if (!buf || !hdr || !out_arr_off || !out_count ||
        !out_is_v2 || !out_has_syms || !out_sym_uuid) {
        return KIRA_DYLD_ERR_ARG;
    }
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
        (uint64_t)arr_off < (uint64_t)watermark ||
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
    if (hdr->mapping_with_slide_count > 0u) {
        uint64_t slide_bytes = 0u;
        if (mul_overflow_u64((uint64_t)hdr->mapping_with_slide_count, (uint64_t)DYLD_SLIDE_MAPPING_ENTRY_SIZE, &slide_bytes) ||
            ranges_overlap_u64((uint64_t)arr_off, table_bytes, (uint64_t)hdr->mapping_with_slide_offset, slide_bytes)) {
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

    rc = parse_subcache_entries(buf, arr_off, count, is_v2,
                                hdr->dyld_base_address, out_table->entries);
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

    if (kira_dyld_alloc_tier_arena((size_t)arena_bytes, true, &out_arena->arena) != KIRA_DYLD_OK) {
        memset(out_arena, 0, sizeof(*out_arena));
        return KIRA_DYLD_ERR_LIMIT;
    }
    out_arena->entries = (kira_dyld_subcache_entry_t *)out_arena->arena.ptr;

    rc = parse_subcache_entries(buf, arr_off, count, is_v2,
                                hdr->dyld_base_address, out_arena->entries);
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
 * terminates: O(mapping_with_slide_count * log(mapping_with_slide_count)) bounded by buf length.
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

    uint64_t map_bytes = 0u;
    if (hdr->mapping_count > 0u) {
        if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
            ranges_overlap_u64(off, bytes, (uint64_t)hdr->mapping_offset, map_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }
    uint64_t img_bytes = 0u;
    if (hdr->images_count > 0u) {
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

    kira_huge_buf_t arena = {0};
    if (kira_dyld_alloc_tier_arena((size_t)arena_bytes, false, &arena) != KIRA_DYLD_OK) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    kira_dyld_slide_mapping_t *local_maps = (kira_dyld_slide_mapping_t *)arena.ptr;

    kira_dyld_interval_t stack_ivs[32];
    kira_huge_buf_t iv_arena = {0};
    kira_dyld_interval_t *ivs = stack_ivs;
    if (cnt > 32u) {
        uint64_t iv_bytes = 0u;
        if (mul_overflow_u64((uint64_t)cnt, (uint64_t)sizeof(kira_dyld_interval_t), &iv_bytes) ||
            iv_bytes > (uint64_t)SIZE_MAX) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_LIMIT;
        }
        if (kira_dyld_alloc_tier_arena((size_t)iv_bytes, false, &iv_arena) != KIRA_DYLD_OK) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_LIMIT;
        }
        ivs = (kira_dyld_interval_t *)iv_arena.ptr;
    }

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
            kira_huge_free(&iv_arena);
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (m.slide_info_size > 0u) {
            if (m.slide_info_off < KIRA_DYLD_MIN_HEADER_SIZE) {
                kira_huge_free(&iv_arena);
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_BOUNDS;
            }
            if (ranges_overlap_u64(m.slide_info_off, m.slide_info_size, off, bytes) ||
                (map_bytes > 0u &&
                 ranges_overlap_u64(m.slide_info_off, m.slide_info_size,
                                    (uint64_t)hdr->mapping_offset, map_bytes)) ||
                (img_bytes > 0u &&
                 ranges_overlap_u64(m.slide_info_off, m.slide_info_size,
                                    (uint64_t)hdr->images_offset, img_bytes))) {
                kira_huge_free(&iv_arena);
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_OVERLAP;
            }
        }
        if ((flags & KIRA_DYLD_PARSE_STRICT_WX) != 0u &&
            ((m.init_prot & VM_PROT_WX) == VM_PROT_WX ||
             (m.max_prot & VM_PROT_WX) == VM_PROT_WX ||
             (m.init_prot & ~m.max_prot) != 0u)) {
            kira_huge_free(&iv_arena);
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_WX_VIOLATION;
        }
        ivs[i].start = m.address;
        ivs[i].end   = b1;
        local_maps[i] = m;
    }

    int ov_rc = check_sorted_intervals_disjoint(ivs, cnt);
    if (ov_rc != KIRA_DYLD_OK) {
        kira_huge_free(&iv_arena);
        kira_huge_free(&arena);
        return ov_rc;
    }

    if (cnt > 1u) {
        for (uint32_t i = 0u; i < cnt; i++) {
            ivs[i].start = local_maps[i].file_offset;
            ivs[i].end   = local_maps[i].file_offset + local_maps[i].size;
        }
        ov_rc = check_sorted_intervals_disjoint(ivs, cnt);
        if (ov_rc != KIRA_DYLD_OK) {
            kira_huge_free(&iv_arena);
            kira_huge_free(&arena);
            return ov_rc;
        }

        uint32_t slide_cnt = 0u;
        for (uint32_t i = 0; i < cnt; i++) {
            if (local_maps[i].slide_info_size > 0u) {
                ivs[slide_cnt].start = local_maps[i].slide_info_off;
                ivs[slide_cnt].end   = local_maps[i].slide_info_off + local_maps[i].slide_info_size;
                slide_cnt++;
            }
        }
        ov_rc = check_sorted_intervals_disjoint(ivs, slide_cnt);
        if (ov_rc != KIRA_DYLD_OK) {
            kira_huge_free(&iv_arena);
            kira_huge_free(&arena);
            return ov_rc;
        }
    }
    kira_huge_free(&iv_arena);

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
 * requires:   buf != NULL, smap != NULL, out_info != NULL.
 * ensures:    on KIRA_DYLD_OK, out_info holds validated slide_info v1..v5 header fields
 *             and all sub-tables fit within [smap->slide_info_off, smap->slide_info_off + smap->slide_info_size);
 *             on error, out_info is zeroed.
 * terminates: O(1).
 * effects:    writes *out_info.
 */
int kira_dyld_parse_slide_info(const uint8_t *buf, size_t len,
                               const kira_dyld_slide_mapping_t *smap,
                               kira_dyld_slide_info_t *out_info) {
    if (!buf || !smap || !out_info) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));

    if (smap->slide_info_size == 0u ||
        smap->slide_info_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(smap->slide_info_off, smap->slide_info_size, (uint64_t)len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    uint64_t ssz = smap->slide_info_size;
    if (ssz < 4u) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }

    const uint8_t *p = buf + (size_t)smap->slide_info_off;
    uint32_t version = read_le32(p + 0u);
    kira_dyld_slide_info_t info;
    memset(&info, 0, sizeof(info));
    info.version = version;

    if (version == 1u) {
        if (ssz < DYLD_SLIDE_INFO_V1_HDR_SIZE) {
            return KIRA_DYLD_ERR_TRUNCATED;
        }
        uint32_t toc_off     = read_le32(p + 4u);
        uint32_t toc_cnt     = read_le32(p + 8u);
        uint32_t entries_off = read_le32(p + 12u);
        uint32_t entries_cnt = read_le32(p + 16u);
        uint32_t entries_sz  = read_le32(p + 20u);

        if (entries_cnt > 0u && entries_sz == 0u) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        uint64_t toc_bytes = 0u;
        uint64_t ent_bytes = 0u;
        if (mul_overflow_u64((uint64_t)toc_cnt, 2u, &toc_bytes) ||
            mul_overflow_u64((uint64_t)entries_cnt, (uint64_t)entries_sz, &ent_bytes) ||
            (toc_cnt > 0u && (toc_off < DYLD_SLIDE_INFO_V1_HDR_SIZE || !range_within_u64((uint64_t)toc_off, toc_bytes, ssz))) ||
            (entries_cnt > 0u && (entries_off < DYLD_SLIDE_INFO_V1_HDR_SIZE || !range_within_u64((uint64_t)entries_off, ent_bytes, ssz)))) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (toc_cnt > 0u && entries_cnt > 0u &&
            ranges_overlap_u64((uint64_t)toc_off, toc_bytes, (uint64_t)entries_off, ent_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
        info.page_size = 4096u;
        info.page_starts_offset = toc_off;
        info.page_starts_count  = toc_cnt;
        info.page_extras_offset = entries_off;
        info.page_extras_count  = entries_cnt;
    } else if (version == 2u || version == 4u) {
        if (ssz < DYLD_SLIDE_INFO_V2_HDR_SIZE) {
            return KIRA_DYLD_ERR_TRUNCATED;
        }
        uint32_t page_size          = read_le32(p + 4u);
        uint32_t page_starts_offset = read_le32(p + 8u);
        uint32_t page_starts_count  = read_le32(p + 12u);
        uint32_t page_extras_offset = read_le32(p + 16u);
        uint32_t page_extras_count  = read_le32(p + 20u);
        uint64_t delta_mask         = read_le64(p + 24u);
        uint64_t value_add          = read_le64(p + 32u);

        if (!is_valid_page_size(page_size)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        uint64_t starts_bytes = 0u;
        uint64_t extras_bytes = 0u;
        if (mul_overflow_u64((uint64_t)page_starts_count, 2u, &starts_bytes) ||
            mul_overflow_u64((uint64_t)page_extras_count, 2u, &extras_bytes) ||
            (page_starts_count > 0u && (page_starts_offset < DYLD_SLIDE_INFO_V2_HDR_SIZE || !range_within_u64((uint64_t)page_starts_offset, starts_bytes, ssz))) ||
            (page_extras_count > 0u && (page_extras_offset < DYLD_SLIDE_INFO_V2_HDR_SIZE || !range_within_u64((uint64_t)page_extras_offset, extras_bytes, ssz)))) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (page_starts_count > 0u && page_extras_count > 0u &&
            ranges_overlap_u64((uint64_t)page_starts_offset, starts_bytes,
                               (uint64_t)page_extras_offset, extras_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
        info.page_size = page_size;
        info.page_starts_offset = page_starts_offset;
        info.page_starts_count  = page_starts_count;
        info.page_extras_offset = page_extras_offset;
        info.page_extras_count  = page_extras_count;
        info.delta_mask = delta_mask;
        info.value_add  = value_add;
    } else if (version == 3u || version == 5u) {
        size_t hdr_sz = (version == 3u) ? DYLD_SLIDE_INFO_V3_HDR_SIZE : DYLD_SLIDE_INFO_V5_HDR_SIZE;
        if (ssz < hdr_sz) {
            return KIRA_DYLD_ERR_TRUNCATED;
        }
        uint32_t page_size         = read_le32(p + 4u);
        uint32_t page_starts_count = read_le32(p + 8u);
        uint64_t value_add         = read_le64(p + 16u);

        if (!is_valid_page_size(page_size)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        uint64_t starts_bytes = 0u;
        if (mul_overflow_u64((uint64_t)page_starts_count, 2u, &starts_bytes) ||
            !range_within_u64((uint64_t)hdr_sz, starts_bytes, ssz)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        info.page_size = page_size;
        info.page_starts_offset = (uint32_t)hdr_sz;
        info.page_starts_count  = page_starts_count;
        info.value_add = value_add;
    } else {
        return KIRA_DYLD_ERR_MAGIC;
    }

    *out_info = info;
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
    if (!hdr || !out_subcache_idx || !out_rel_vm_offset || (count > 0u && !entries)) {
        return KIRA_DYLD_ERR_ARG;
    }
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

static bool kira_dyld_path_has_traversal(const uint8_t *path, size_t len);

/*
 * requires:   path != NULL, out_len != NULL.
 * ensures:    returns true iff path is non-empty, <= KIRA_DYLD_MAX_PATH_LEN,
 *             contains no ASCII control characters (< 0x20 or 0x7F),
 *             and contains no ".." path traversal segment.
 * terminates: O(min(strlen(path), KIRA_DYLD_MAX_PATH_LEN + 1)).
 * effects:    writes *out_len.
 */
static bool validate_target_path(const char *path, size_t *out_len) {
    if (!path || !out_len) {
        return false;
    }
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
    if (kira_dyld_path_has_traversal((const uint8_t *)path, plen)) {
        return false;
    }
    *out_len = plen;
    return true;
}

/*
 * requires:   buf != NULL, hdr != NULL, target_path != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the matched image VM address; returns
 *             KIRA_DYLD_ERR_NOT_FOUND if absent, KIRA_DYLD_ERR_OVERLAP if a path aliases
 *             the mapping or image entry tables, or KIRA_DYLD_ERR_BOUNDS on corrupt paths/tables.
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

    uint64_t map_off = (uint64_t)hdr->mapping_offset;
    uint64_t map_bytes = 0u;
    if (hdr->mapping_count > 0u) {
        if (mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
            ranges_overlap_u64(img_off, img_bytes, map_off, map_bytes)) {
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
        if (max_rem > (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u) {
            max_rem = (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u;
        }
        const uint8_t *path_ptr = buf + (size_t)path_off;
        const uint8_t *nul = (const uint8_t *)memchr(path_ptr, '\0', max_rem);
        if (!nul) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t path_len = (size_t)(nul - path_ptr);
        if (path_len == 0u || path_len > KIRA_DYLD_MAX_PATH_LEN) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (ranges_overlap_u64((uint64_t)path_off, (uint64_t)path_len + 1u, img_off, img_bytes) ||
            (map_bytes > 0u &&
             ranges_overlap_u64((uint64_t)path_off, (uint64_t)path_len + 1u, map_off, map_bytes))) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
        for (size_t k = 0u; k < path_len; k++) {
            unsigned char c = (unsigned char)path_ptr[k];
            if (c < 0x20u || c == 0x7Fu) {
                return KIRA_DYLD_ERR_BOUNDS;
            }
        }
        if (kira_dyld_path_has_traversal(path_ptr, path_len)) {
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
 * requires:   none (NULL-safe).
 * ensures:    all arenas owned by index are freed and *index is zeroed.
 * terminates: O(1).
 * effects:    frees mappings_arena, images_arena, slide_arena, subcaches, and zeroes *index.
 */
void kira_dyld_free_index(kira_dyld_cache_index_t *index) {
    if (!index) {
        return;
    }
    kira_huge_free(&index->mappings_arena);
    kira_huge_free(&index->images_arena);
    kira_huge_free(&index->slide_arena);
    kira_dyld_free_subcaches_arena(&index->subcaches);
    memset(index, 0, sizeof(*index));
}

#define KIRA_DYLD_IMG_HT_MAGIC   0x4B49524148543031ULL
#define KIRA_DYLD_IMG_HT_EMPTY   UINT32_MAX
#define KIRA_DYLD_MAP_IDX_MAGIC  0x4B4952414D493031ULL
#define KIRA_TRUSS_APPLE_MAGIC   0x4B545241U
#define KIRA_TRUSS_APPLE_VER     1U
#define KIRA_TRUSS_DOM_CACHE     1U

typedef struct {
    uint64_t magic;
    uint32_t count;
    uint32_t mask;
} kira_dyld_img_ht_hdr_t;

typedef struct {
    uint64_t magic;
    uint32_t count;
    uint32_t reserved;
} kira_dyld_map_idx_hdr_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t domain;
    uint32_t item_count;
    uint64_t flags_mask;
    uint64_t digest_lo;
    uint64_t digest_hi;
    uint32_t crc32c;
    uint32_t reserved;
} kira_truss_apple_proof_t;

/*
 * requires:   data != NULL when len > 0.
 * ensures:    updates and returns running CRC32C (Castagnoli, reflected poly 0x82F63B78)
 *             over data[0..len-1] with zero mutable static state and zero floating point.
 * terminates: O(len).
 * effects:    none (pure).
 */
static uint32_t kira_dyld_crc32c_update(uint32_t crc, const uint8_t *data, size_t len) {
    uint32_t c = crc;
    for (size_t i = 0u; i < len; i++) {
        c ^= (uint32_t)data[i];
        for (uint32_t b = 0u; b < 8u; b++) {
            uint32_t mask = (uint32_t)-(int32_t)(c & 1u);
            c = (c >> 1u) ^ (0x82F63B78u & mask);
        }
    }
    return c;
}

/*
 * requires:   data != NULL when len > 0.
 * ensures:    returns finalized CRC32C (Castagnoli) checksum of data[0..len-1].
 * terminates: O(len).
 * effects:    none (pure).
 */
static uint32_t kira_dyld_crc32c(const uint8_t *data, size_t len) {
    return ~kira_dyld_crc32c_update(0xFFFFFFFFu, data, len);
}

/*
 * requires:   data != NULL when len > 0.
 * ensures:    returns deterministic 64-bit FNV-1a hash of data[0..len-1].
 * terminates: O(len).
 * effects:    none (pure).
 */
static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0u; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

/*
 * requires:   a < map_count, b < map_count, maps != NULL.
 * ensures:    returns true iff mapping a precedes mapping b by key (address if by_addr, else file_offset).
 * terminates: O(1).
 * effects:    none (pure).
 */
static bool map_idx_less(const kira_dyld_mapping_t *maps, uint32_t a, uint32_t b, bool by_addr) {
    uint64_t ka = by_addr ? maps[a].address : maps[a].file_offset;
    uint64_t kb = by_addr ? maps[b].address : maps[b].file_offset;
    return (ka < kb) || (ka == kb && a < b);
}

/*
 * requires:   idx != NULL, maps != NULL, root < n, n > 0.
 * ensures:    restores max-heap property for mapping index array idx[0..n-1].
 * terminates: O(log n).
 * effects:    permutes idx[0..n-1].
 */
static void sift_down_map_idx(uint32_t *idx, const kira_dyld_mapping_t *maps,
                              uint32_t root, uint32_t n, bool by_addr) {
    while (root < n / 2u) {
        uint32_t left = 2u * root + 1u;
        uint32_t best = left;
        uint32_t right = left + 1u;
        if (right < n && map_idx_less(maps, idx[best], idx[right], by_addr)) {
            best = right;
        }
        if (!map_idx_less(maps, idx[root], idx[best], by_addr)) {
            break;
        }
        uint32_t tmp = idx[root];
        idx[root] = idx[best];
        idx[best] = tmp;
        root = best;
    }
}

/*
 * requires:   (idx != NULL && maps != NULL) || n <= 1.
 * ensures:    idx[0..n-1] is sorted in non-decreasing order of address (by_addr) or file_offset.
 * terminates: O(n log n) worst-case, O(1) stack.
 * effects:    sorts idx[0..n-1] in place.
 */
static void heapsort_map_idx(uint32_t *idx, const kira_dyld_mapping_t *maps,
                             uint32_t n, bool by_addr) {
    if (!idx || !maps || n <= 1u) {
        return;
    }
    for (uint32_t i = n / 2u; i > 0u; i--) {
        sift_down_map_idx(idx, maps, i - 1u, n, by_addr);
    }
    for (uint32_t end = n - 1u; end > 0u; end--) {
        uint32_t tmp = idx[0];
        idx[0] = idx[end];
        idx[end] = tmp;
        sift_down_map_idx(idx, maps, 0u, end, by_addr);
    }
}

/*
 * requires:   index != NULL, out_proof != NULL.
 * ensures:    emits a deterministic, replayable 128-bit digest + CRC32C proof record binding
 *             index header, counts, flags, validated mappings, and hugepage arena state.
 * terminates: O(index->mapping_count).
 * effects:    writes *out_proof.
 */
static int kira_dyld_cache_emit_proof(const kira_dyld_cache_index_t *index,
                                      uint64_t flags_mask,
                                      kira_truss_apple_proof_t *out_proof) {
    if (!index || !out_proof) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_proof, 0, sizeof(*out_proof));
    uint64_t h_lo = 0xCBF29CE484222325ULL ^ (uint64_t)index->hdr.arch;
    uint64_t h_hi = 0x9E3779B97F4A7C15ULL ^ flags_mask;
    h_lo = (h_lo ^ (uint64_t)index->mapping_count) * 0x100000001B3ULL;
    h_lo = (h_lo ^ (uint64_t)index->image_count) * 0x100000001B3ULL;
    h_lo = (h_lo ^ (uint64_t)index->subcaches.count) * 0x100000001B3ULL;
    h_lo = (h_lo ^ (uint64_t)index->slide_mapping_count) * 0x100000001B3ULL;
    h_lo = (h_lo ^ index->hdr.dyld_base_address) * 0x100000001B3ULL;

    uint32_t crc = 0xFFFFFFFFu;
    uint8_t meta[36];
    memset(meta, 0, sizeof(meta));
    meta[0] = (uint8_t)(index->hdr.arch & 0xFFu);
    meta[1] = (uint8_t)((index->hdr.arch >> 8) & 0xFFu);
    meta[2] = (uint8_t)((index->hdr.arch >> 16) & 0xFFu);
    meta[3] = (uint8_t)((index->hdr.arch >> 24) & 0xFFu);
    uint32_t counts[4];
    counts[0] = index->mapping_count;
    counts[1] = index->image_count;
    counts[2] = index->subcaches.count;
    counts[3] = index->slide_mapping_count;
    memcpy(meta + 4u, counts, sizeof(counts));
    memcpy(meta + 20u, &index->hdr.dyld_base_address, sizeof(uint64_t));
    memcpy(meta + 28u, &flags_mask, sizeof(uint64_t));
    crc = kira_dyld_crc32c_update(crc, meta, sizeof(meta));
    if (index->mappings && index->mapping_count > 0u) {
        uint64_t map_bytes = 0u;
        if (!mul_overflow_u64((uint64_t)index->mapping_count,
                              (uint64_t)sizeof(kira_dyld_mapping_t), &map_bytes) &&
            map_bytes <= (uint64_t)SIZE_MAX) {
            crc = kira_dyld_crc32c_update(crc, (const uint8_t *)index->mappings, (size_t)map_bytes);
        } else {
            return KIRA_DYLD_ERR_LIMIT;
        }
    }
    crc = ~crc;

    h_hi = (h_hi ^ h_lo ^ (uint64_t)crc) * 0xBF58476D1CE4E5B9ULL;
    h_hi ^= (h_hi >> 27);

    out_proof->magic      = KIRA_TRUSS_APPLE_MAGIC;
    out_proof->version    = KIRA_TRUSS_APPLE_VER;
    out_proof->domain     = KIRA_TRUSS_DOM_CACHE;
    out_proof->item_count = index->image_count;
    out_proof->flags_mask = flags_mask;
    out_proof->digest_lo  = h_lo;
    out_proof->digest_hi  = h_hi;
    out_proof->crc32c     = crc;
    out_proof->reserved   = 0u;
    return KIRA_DYLD_OK;
}

/*
 * requires:   index != NULL, proof != NULL.
 * ensures:    returns KIRA_DYLD_OK iff proof matches recomputed deterministic digest and CRC32C.
 * terminates: O(index->mapping_count).
 * effects:    none (pure).
 */
static int kira_dyld_cache_verify_proof(const kira_dyld_cache_index_t *index,
                                        const kira_truss_apple_proof_t *proof) {
    if (!index || !proof) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (proof->magic != KIRA_TRUSS_APPLE_MAGIC ||
        proof->version != KIRA_TRUSS_APPLE_VER ||
        proof->domain != KIRA_TRUSS_DOM_CACHE) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    kira_truss_apple_proof_t expected;
    int rc = kira_dyld_cache_emit_proof(index, proof->flags_mask, &expected);
    if (rc != KIRA_DYLD_OK) {
        return rc;
    }
    uint64_t diff = (expected.digest_lo ^ proof->digest_lo) |
                    (expected.digest_hi ^ proof->digest_hi) |
                    (uint64_t)(expected.crc32c ^ proof->crc32c) |
                    (uint64_t)(expected.reserved ^ proof->reserved) |
                    (uint64_t)(expected.item_count ^ proof->item_count);
    return (diff == 0ULL) ? KIRA_DYLD_OK : KIRA_DYLD_ERR_BOUNDS;
}

/*
 * requires:   buf != NULL, out_index != NULL.
 * ensures:    on KIRA_DYLD_OK, out_index holds validated header, 2 MiB HugePage arena-backed
 *             mappings (with sorted O(log M) lookup tables), O(1) hashed image index,
 *             subcaches, and slide mappings; on error, out_index is zeroed with no leaked arenas.
 * terminates: O(mapping_count * log(mapping_count) + images_count * path_len + subcache_count + slide_count * log(slide_count)).
 * effects:    writes *out_index and allocates HugePage-capable arenas via kira_huge_alloc.
 */
int kira_dyld_build_index(const uint8_t *buf, size_t len, uint32_t flags,
                          kira_dyld_cache_index_t *out_index) {
    if (!buf || !out_index) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_index, 0, sizeof(*out_index));

    int rc = parse_header_fields(buf, len, &out_index->hdr);
    if (rc != KIRA_DYLD_OK) {
        memset(out_index, 0, sizeof(*out_index));
        return rc;
    }

    uint64_t map_entries_bytes = 0u;
    uint64_t map_idx_arr_bytes = 0u;
    uint64_t map_arena_bytes = 0u;
    if (mul_overflow_u64((uint64_t)out_index->hdr.mapping_count,
                         (uint64_t)sizeof(kira_dyld_mapping_t), &map_entries_bytes) ||
        mul_overflow_u64((uint64_t)out_index->hdr.mapping_count,
                         2ULL * (uint64_t)sizeof(uint32_t), &map_idx_arr_bytes) ||
        add_overflow_u64(map_entries_bytes, (uint64_t)sizeof(kira_dyld_map_idx_hdr_t), &map_arena_bytes) ||
        add_overflow_u64(map_arena_bytes, map_idx_arr_bytes, &map_arena_bytes) ||
        map_arena_bytes > (uint64_t)SIZE_MAX) {
        memset(out_index, 0, sizeof(*out_index));
        return KIRA_DYLD_ERR_LIMIT;
    }
    if (kira_dyld_alloc_tier_arena((size_t)map_arena_bytes, false, &out_index->mappings_arena) != KIRA_DYLD_OK) {
        kira_dyld_free_index(out_index);
        return KIRA_DYLD_ERR_LIMIT;
    }
    out_index->mappings = (kira_dyld_mapping_t *)out_index->mappings_arena.ptr;
    out_index->mapping_count = out_index->hdr.mapping_count;

    rc = parse_and_validate_mappings(buf, len, flags, &out_index->hdr, out_index->mappings);
    if (rc != KIRA_DYLD_OK) {
        kira_dyld_free_index(out_index);
        return rc;
    }

    {
        uint8_t *m_tail = (uint8_t *)(out_index->mappings + out_index->mapping_count);
        kira_dyld_map_idx_hdr_t mhdr;
        mhdr.magic = KIRA_DYLD_MAP_IDX_MAGIC;
        mhdr.count = out_index->mapping_count;
        mhdr.reserved = 0u;
        memcpy(m_tail, &mhdr, sizeof(mhdr));
        uint32_t *addr_idx = (uint32_t *)(m_tail + sizeof(mhdr));
        uint32_t *file_idx = addr_idx + out_index->mapping_count;
        for (uint32_t i = 0; i < out_index->mapping_count; i++) {
            addr_idx[i] = i;
            file_idx[i] = i;
        }
        heapsort_map_idx(addr_idx, out_index->mappings, out_index->mapping_count, true);
        heapsort_map_idx(file_idx, out_index->mappings, out_index->mapping_count, false);
    }

    if (out_index->hdr.images_count > 0u) {
        uint32_t img_cnt = out_index->hdr.images_count;
        uint32_t ht_cap = 16u;
        uint64_t target_cap = (uint64_t)img_cnt * 2ULL;
        while ((uint64_t)ht_cap < target_cap) {
            if (ht_cap > (UINT32_MAX >> 1u)) {
                kira_dyld_free_index(out_index);
                return KIRA_DYLD_ERR_LIMIT;
            }
            ht_cap <<= 1u;
        }

        uint64_t img_entries_bytes = 0u;
        uint64_t ht_slots_bytes = 0u;
        uint64_t img_arena_bytes = 0u;
        if (mul_overflow_u64((uint64_t)img_cnt,
                             (uint64_t)sizeof(kira_dyld_image_entry_t), &img_entries_bytes) ||
            mul_overflow_u64((uint64_t)ht_cap, (uint64_t)sizeof(uint32_t), &ht_slots_bytes) ||
            add_overflow_u64(img_entries_bytes, (uint64_t)sizeof(kira_dyld_img_ht_hdr_t), &img_arena_bytes) ||
            add_overflow_u64(img_arena_bytes, ht_slots_bytes, &img_arena_bytes) ||
            img_arena_bytes > (uint64_t)SIZE_MAX) {
            kira_dyld_free_index(out_index);
            return KIRA_DYLD_ERR_LIMIT;
        }
        if (kira_dyld_alloc_tier_arena((size_t)img_arena_bytes, false, &out_index->images_arena) != KIRA_DYLD_OK) {
            kira_dyld_free_index(out_index);
            return KIRA_DYLD_ERR_LIMIT;
        }
        out_index->images = (kira_dyld_image_entry_t *)out_index->images_arena.ptr;
        out_index->image_count = img_cnt;

        uint8_t *ht_tail = (uint8_t *)(out_index->images + img_cnt);
        kira_dyld_img_ht_hdr_t hhdr;
        hhdr.magic = KIRA_DYLD_IMG_HT_MAGIC;
        hhdr.count = img_cnt;
        hhdr.mask  = ht_cap - 1u;
        memcpy(ht_tail, &hhdr, sizeof(hhdr));
        uint32_t *ht_slots = (uint32_t *)(ht_tail + sizeof(hhdr));
        memset(ht_slots, 0xFF, (size_t)ht_slots_bytes);

        uint64_t img_off = (uint64_t)out_index->hdr.images_offset;
        uint64_t img_table_bytes = 0u;
        uint64_t map_off_u64 = (uint64_t)out_index->hdr.mapping_offset;
        uint64_t map_table_bytes = 0u;
        if (mul_overflow_u64((uint64_t)out_index->image_count,
                             (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_table_bytes) ||
            (out_index->mapping_count > 0u &&
             mul_overflow_u64((uint64_t)out_index->mapping_count,
                              (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_table_bytes))) {
            kira_dyld_free_index(out_index);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        uint64_t buf_len = (uint64_t)len;
        uint32_t last_path_off = 0u;
        size_t last_path_len = 0u;
        uint64_t last_hash = 0u;
        bool has_last_path = false;
        for (uint32_t i = 0; i < out_index->image_count; i++) {
            const uint8_t *e = buf + (size_t)(img_off + (uint64_t)i * (uint64_t)DYLD_IMAGE_ENTRY_SIZE);
            uint64_t vm_addr  = read_le64(e + 0u);
            uint64_t mod_time = read_le64(e + 8u);
            uint64_t inode    = read_le64(e + 16u);
            uint32_t path_off = read_le32(e + 24u);

            if (path_off < KIRA_DYLD_MIN_HEADER_SIZE || (uint64_t)path_off >= buf_len) {
                kira_dyld_free_index(out_index);
                return KIRA_DYLD_ERR_BOUNDS;
            }
            if (out_index->hdr.dyld_base_address != 0u && vm_addr < out_index->hdr.dyld_base_address) {
                kira_dyld_free_index(out_index);
                return KIRA_DYLD_ERR_BOUNDS;
            }
            const uint8_t *path_ptr = buf + (size_t)path_off;
            size_t path_len = 0u;
            uint64_t h = 0u;
            if (has_last_path && path_off == last_path_off) {
                path_len = last_path_len;
                h = last_hash;
            } else {
                size_t max_rem = (size_t)(buf_len - (uint64_t)path_off);
                if (max_rem > (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u) {
                    max_rem = (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u;
                }
                const uint8_t *nul = (const uint8_t *)memchr(path_ptr, '\0', max_rem);
                if (!nul) {
                    kira_dyld_free_index(out_index);
                    return KIRA_DYLD_ERR_BOUNDS;
                }
                path_len = (size_t)(nul - path_ptr);
                if (path_len == 0u || path_len > KIRA_DYLD_MAX_PATH_LEN) {
                    kira_dyld_free_index(out_index);
                    return KIRA_DYLD_ERR_BOUNDS;
                }
                /* Reject path ranges aliasing mapping or image entry tables (cycle guard). */
                if (ranges_overlap_u64((uint64_t)path_off, (uint64_t)path_len + 1u, img_off, img_table_bytes) ||
                    (map_table_bytes > 0u &&
                     ranges_overlap_u64((uint64_t)path_off, (uint64_t)path_len + 1u, map_off_u64, map_table_bytes))) {
                    kira_dyld_free_index(out_index);
                    return KIRA_DYLD_ERR_OVERLAP;
                }
                for (size_t k = 0u; k < path_len; k++) {
                    unsigned char c = (unsigned char)path_ptr[k];
                    if (c < 0x20u || c == 0x7Fu) {
                        kira_dyld_free_index(out_index);
                        return KIRA_DYLD_ERR_BOUNDS;
                    }
                }
                if (kira_dyld_path_has_traversal(path_ptr, path_len)) {
                    kira_dyld_free_index(out_index);
                    return KIRA_DYLD_ERR_BOUNDS;
                }
                h = fnv1a_64(path_ptr, path_len);
                last_path_off = path_off;
                last_path_len = path_len;
                last_hash = h;
                has_last_path = true;
            }

            out_index->images[i].vm_addr     = vm_addr;
            out_index->images[i].mod_time    = mod_time;
            out_index->images[i].inode       = inode;
            out_index->images[i].path_offset = path_off;
            out_index->images[i].path_len    = (uint32_t)path_len;

            uint32_t pos = (uint32_t)(h & hhdr.mask);
            bool slot_settled = false;
            for (uint32_t probes = 0u; probes < ht_cap; probes++) {
                uint32_t cur = ht_slots[pos];
                if (cur == KIRA_DYLD_IMG_HT_EMPTY) {
                    ht_slots[pos] = i;
                    slot_settled = true;
                    break;
                }
                const kira_dyld_image_entry_t *prev = &out_index->images[cur];
                if (prev->path_offset == path_off ||
                    ((size_t)prev->path_len == path_len &&
                     memcmp(buf + (size_t)prev->path_offset, path_ptr, path_len) == 0)) {
                    slot_settled = true;
                    break;
                }
                pos = (pos + 1u) & hhdr.mask;
            }
            if (!slot_settled) {
                kira_dyld_free_index(out_index);
                return KIRA_DYLD_ERR_LIMIT;
            }
        }
    }

    rc = kira_dyld_parse_subcaches_arena(buf, len, &out_index->hdr, &out_index->subcaches);
    if (rc != KIRA_DYLD_OK) {
        kira_dyld_free_index(out_index);
        return rc;
    }

    if (out_index->hdr.mapping_with_slide_count > 0u) {
        uint64_t slide_arena_bytes = 0u;
        if (mul_overflow_u64((uint64_t)out_index->hdr.mapping_with_slide_count,
                             (uint64_t)sizeof(kira_dyld_slide_mapping_t), &slide_arena_bytes) ||
            slide_arena_bytes > (uint64_t)SIZE_MAX) {
            kira_dyld_free_index(out_index);
            return KIRA_DYLD_ERR_LIMIT;
        }
        if (kira_dyld_alloc_tier_arena((size_t)slide_arena_bytes, false, &out_index->slide_arena) != KIRA_DYLD_OK) {
            kira_dyld_free_index(out_index);
            return KIRA_DYLD_ERR_LIMIT;
        }
        out_index->slide_mappings = (kira_dyld_slide_mapping_t *)out_index->slide_arena.ptr;
        uint32_t scnt = 0u;
        rc = kira_dyld_parse_slide_mappings(buf, len, &out_index->hdr, flags,
                                            out_index->slide_mappings,
                                            (size_t)out_index->hdr.mapping_with_slide_count,
                                            &scnt);
        if (rc != KIRA_DYLD_OK) {
            kira_dyld_free_index(out_index);
            return rc;
        }
        out_index->slide_mapping_count = scnt;
    }

    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, index != NULL, target_path != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the matched image VM address;
 *             returns KIRA_DYLD_ERR_NOT_FOUND if absent; on error, *out_vm_addr is 0.
 * terminates: O(1) expected via HugePage open-addressed hash table (fallback O(image_count)).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_index_find_image(const uint8_t *buf, size_t len,
                               const kira_dyld_cache_index_t *index,
                               const char *target_path,
                               uint64_t *out_vm_addr) {
    if (!buf || !index || !target_path || !out_vm_addr) {
        if (out_vm_addr) {
            *out_vm_addr = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;

    size_t target_len = 0u;
    if (!validate_target_path(target_path, &target_len)) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (index->image_count == 0u || !index->images) {
        return KIRA_DYLD_ERR_NOT_FOUND;
    }

    uint64_t buf_len = (uint64_t)len;
    if (index->images_arena.ptr == (const void *)index->images) {
        uint64_t img_entries_bytes = 0u;
        uint64_t ht_hdr_end = 0u;
        bool arena_ok = !mul_overflow_u64((uint64_t)index->image_count,
                                          (uint64_t)sizeof(kira_dyld_image_entry_t),
                                          &img_entries_bytes) &&
                        !add_overflow_u64(img_entries_bytes,
                                          (uint64_t)sizeof(kira_dyld_img_ht_hdr_t),
                                          &ht_hdr_end) &&
                        (index->images_arena.mapped_len == 0u ||
                         ht_hdr_end <= (uint64_t)index->images_arena.mapped_len);
        if (arena_ok) {
            const uint8_t *ht_tail = (const uint8_t *)(index->images + index->image_count);
            kira_dyld_img_ht_hdr_t hhdr;
            memcpy(&hhdr, ht_tail, sizeof(hhdr));
            if (hhdr.magic == KIRA_DYLD_IMG_HT_MAGIC &&
                hhdr.count == index->image_count &&
                hhdr.mask != 0u &&
                hhdr.mask < UINT32_MAX &&
                ((hhdr.mask + 1u) & hhdr.mask) == 0u) {
                uint64_t ht_slots_bytes = 0u;
                uint64_t ht_total_bytes = 0u;
                bool slots_ok = !mul_overflow_u64((uint64_t)(hhdr.mask + 1u),
                                                  (uint64_t)sizeof(uint32_t),
                                                  &ht_slots_bytes) &&
                                !add_overflow_u64(ht_hdr_end, ht_slots_bytes, &ht_total_bytes) &&
                                (index->images_arena.mapped_len == 0u ||
                                 ht_total_bytes <= (uint64_t)index->images_arena.mapped_len);
                if (slots_ok) {
                    const uint32_t *ht_slots = (const uint32_t *)(ht_tail + sizeof(hhdr));
                    uint64_t h = fnv1a_64((const uint8_t *)target_path, target_len);
                    uint32_t pos = (uint32_t)(h & hhdr.mask);
                    for (uint32_t probes = 0u; probes <= hhdr.mask; probes++) {
                        uint32_t idx_i = ht_slots[pos];
                        if (idx_i == KIRA_DYLD_IMG_HT_EMPTY) {
                            return KIRA_DYLD_ERR_NOT_FOUND;
                        }
                        if (idx_i < index->image_count) {
                            const kira_dyld_image_entry_t *ent = &index->images[idx_i];
                            if ((size_t)ent->path_len == target_len) {
                                if (!range_within_u64((uint64_t)ent->path_offset, (uint64_t)ent->path_len + 1u, buf_len)) {
                                    return KIRA_DYLD_ERR_BOUNDS;
                                }
                                if (buf[(size_t)ent->path_offset + target_len] != '\0') {
                                    return KIRA_DYLD_ERR_BOUNDS;
                                }
                                if (memcmp(buf + (size_t)ent->path_offset, target_path, target_len) == 0) {
                                    *out_vm_addr = ent->vm_addr;
                                    return KIRA_DYLD_OK;
                                }
                            }
                        }
                        pos = (pos + 1u) & hhdr.mask;
                    }
                    return KIRA_DYLD_ERR_NOT_FOUND;
                }
            }
        }
    }

    for (uint32_t i = 0; i < index->image_count; i++) {
        const kira_dyld_image_entry_t *ent = &index->images[i];
        if ((size_t)ent->path_len != target_len) {
            continue;
        }
        if (!range_within_u64((uint64_t)ent->path_offset, (uint64_t)ent->path_len + 1u, buf_len)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (buf[(size_t)ent->path_offset + target_len] != '\0') {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (memcmp(buf + (size_t)ent->path_offset, target_path, target_len) == 0) {
            *out_vm_addr = ent->vm_addr;
            return KIRA_DYLD_OK;
        }
    }
    return KIRA_DYLD_ERR_NOT_FOUND;
}

/*
 * requires:   index != NULL, out_vm_addr != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_vm_addr holds the mapped VM address; on error, *out_vm_addr is 0.
 * terminates: O(log(index->mapping_count)) when indexed (fallback O(index->mapping_count)).
 * effects:    writes *out_vm_addr.
 */
int kira_dyld_index_offset_to_vmaddr(const kira_dyld_cache_index_t *index,
                                     uint64_t file_offset,
                                     uint64_t *out_vm_addr) {
    if (!index || !out_vm_addr) {
        if (out_vm_addr) {
            *out_vm_addr = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;
    if (index->mappings && index->mapping_count > 0u &&
        index->mappings_arena.ptr == (const void *)index->mappings) {
        uint64_t map_entries_bytes = 0u;
        uint64_t map_idx_bytes = 0u;
        uint64_t map_hdr_end = 0u;
        uint64_t map_total_bytes = 0u;
        bool arena_ok = !mul_overflow_u64((uint64_t)index->mapping_count,
                                          (uint64_t)sizeof(kira_dyld_mapping_t),
                                          &map_entries_bytes) &&
                        !mul_overflow_u64((uint64_t)index->mapping_count,
                                          2ULL * (uint64_t)sizeof(uint32_t),
                                          &map_idx_bytes) &&
                        !add_overflow_u64(map_entries_bytes,
                                          (uint64_t)sizeof(kira_dyld_map_idx_hdr_t),
                                          &map_hdr_end) &&
                        !add_overflow_u64(map_hdr_end, map_idx_bytes, &map_total_bytes) &&
                        (index->mappings_arena.mapped_len == 0u ||
                         map_total_bytes <= (uint64_t)index->mappings_arena.mapped_len);
        if (arena_ok) {
            const uint8_t *m_tail = (const uint8_t *)(index->mappings + index->mapping_count);
            kira_dyld_map_idx_hdr_t mhdr;
            memcpy(&mhdr, m_tail, sizeof(mhdr));
            if (mhdr.magic == KIRA_DYLD_MAP_IDX_MAGIC && mhdr.count == index->mapping_count) {
                const uint32_t *file_idx = (const uint32_t *)(m_tail + sizeof(mhdr)) + index->mapping_count;
                uint32_t lo = 0u;
                uint32_t hi = index->mapping_count - 1u;
                while (lo <= hi) {
                    uint32_t mid = lo + (hi - lo) / 2u;
                    uint32_t m_i = file_idx[mid];
                    if (m_i >= index->mapping_count) {
                        return KIRA_DYLD_ERR_BOUNDS;
                    }
                    const kira_dyld_mapping_t *m = &index->mappings[m_i];
                    uint64_t file_end = 0u;
                    if (m->size == 0u ||
                        add_overflow_u64(m->file_offset, m->size, &file_end) ||
                        add_overflow_u64(m->address, m->size, NULL)) {
                        return KIRA_DYLD_ERR_BOUNDS;
                    }
                    if (file_offset < m->file_offset) {
                        if (mid == 0u) {
                            break;
                        }
                        hi = mid - 1u;
                    } else if (file_offset >= file_end) {
                        lo = mid + 1u;
                    } else {
                        *out_vm_addr = m->address + (file_offset - m->file_offset);
                        return KIRA_DYLD_OK;
                    }
                }
                return KIRA_DYLD_ERR_NOT_FOUND;
            }
        }
    }
    return kira_dyld_offset_to_vmaddr(index->mappings, index->mapping_count,
                                      file_offset, out_vm_addr);
}

/*
 * requires:   index != NULL, out_file_offset != NULL.
 * ensures:    on KIRA_DYLD_OK, *out_file_offset holds the file offset; on error, *out_file_offset is 0.
 * terminates: O(log(index->mapping_count)) when indexed (fallback O(index->mapping_count)).
 * effects:    writes *out_file_offset.
 */
int kira_dyld_index_vmaddr_to_offset(const kira_dyld_cache_index_t *index,
                                     uint64_t vm_addr,
                                     uint64_t *out_file_offset) {
    if (!index || !out_file_offset) {
        if (out_file_offset) {
            *out_file_offset = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_file_offset = 0u;
    if (index->mappings && index->mapping_count > 0u &&
        index->mappings_arena.ptr == (const void *)index->mappings) {
        uint64_t map_entries_bytes = 0u;
        uint64_t map_idx_bytes = 0u;
        uint64_t map_hdr_end = 0u;
        uint64_t map_total_bytes = 0u;
        bool arena_ok = !mul_overflow_u64((uint64_t)index->mapping_count,
                                          (uint64_t)sizeof(kira_dyld_mapping_t),
                                          &map_entries_bytes) &&
                        !mul_overflow_u64((uint64_t)index->mapping_count,
                                          2ULL * (uint64_t)sizeof(uint32_t),
                                          &map_idx_bytes) &&
                        !add_overflow_u64(map_entries_bytes,
                                          (uint64_t)sizeof(kira_dyld_map_idx_hdr_t),
                                          &map_hdr_end) &&
                        !add_overflow_u64(map_hdr_end, map_idx_bytes, &map_total_bytes) &&
                        (index->mappings_arena.mapped_len == 0u ||
                         map_total_bytes <= (uint64_t)index->mappings_arena.mapped_len);
        if (arena_ok) {
            const uint8_t *m_tail = (const uint8_t *)(index->mappings + index->mapping_count);
            kira_dyld_map_idx_hdr_t mhdr;
            memcpy(&mhdr, m_tail, sizeof(mhdr));
            if (mhdr.magic == KIRA_DYLD_MAP_IDX_MAGIC && mhdr.count == index->mapping_count) {
                const uint32_t *addr_idx = (const uint32_t *)(m_tail + sizeof(mhdr));
                uint32_t lo = 0u;
                uint32_t hi = index->mapping_count - 1u;
                while (lo <= hi) {
                    uint32_t mid = lo + (hi - lo) / 2u;
                    uint32_t m_i = addr_idx[mid];
                    if (m_i >= index->mapping_count) {
                        return KIRA_DYLD_ERR_BOUNDS;
                    }
                    const kira_dyld_mapping_t *m = &index->mappings[m_i];
                    uint64_t vm_end = 0u;
                    if (m->size == 0u ||
                        add_overflow_u64(m->address, m->size, &vm_end) ||
                        add_overflow_u64(m->file_offset, m->size, NULL)) {
                        return KIRA_DYLD_ERR_BOUNDS;
                    }
                    if (vm_addr < m->address) {
                        if (mid == 0u) {
                            break;
                        }
                        hi = mid - 1u;
                    } else if (vm_addr >= vm_end) {
                        lo = mid + 1u;
                    } else {
                        *out_file_offset = m->file_offset + (vm_addr - m->address);
                        return KIRA_DYLD_OK;
                    }
                }
                return KIRA_DYLD_ERR_NOT_FOUND;
            }
        }
    }
    return kira_dyld_vmaddr_to_offset(index->mappings, index->mapping_count,
                                      vm_addr, out_file_offset);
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
 * ensures:    returns 0-float INT8 quantized anomaly score clamped to [0, 127].
 * terminates: O(1).
 * effects:    none (pure).
 */
static uint8_t kira_dyld_cache_int8_anomaly_score(uint32_t wx_violations,
                                                  uint32_t overlap_errors,
                                                  uint32_t bounds_errors,
                                                  uint32_t magic_errors) {
    if (wx_violations >= 4U || overlap_errors >= 6U ||
        bounds_errors >= 8U || magic_errors >= 8U) {
        return 127U;
    }
    uint32_t s = wx_violations * 32U + overlap_errors * 24U +
                 bounds_errors * 16U + magic_errors * 16U;
    return (s > 127U) ? 127U : (uint8_t)s;
}

/*
 * requires:   maps != NULL, map_count > 0.
 * ensures:    returns KIRA_DYLD_OK iff every mapping has non-zero size, subtraction-safe
 *             [file_offset, file_offset + size) within [0, cache_file_size] (no 4 MiB cap;
 *             supports multi-GiB 64-bit offsets), non-overflowing [address, address + size),
 *             and both VM-address and file-offset intervals are pairwise disjoint after sorting.
 * terminates: O(map_count * log(map_count)).
 * effects:    temporary arena alloc/free when map_count > 32; stack usage < 1 KiB.
 */
static int kira_dyld_validate_mapping_table_bounds(const kira_dyld_mapping_t *maps,
                                                   uint32_t map_count,
                                                   uint64_t cache_file_size) {
    if (!maps || map_count == 0u) {
        return KIRA_DYLD_ERR_ARG;
    }

    kira_dyld_interval_t stack_ivs[32];
    kira_huge_buf_t iv_arena = {0};
    kira_dyld_interval_t *ivs = stack_ivs;
    if (map_count > 32u) {
        uint64_t iv_bytes = 0u;
        if (mul_overflow_u64((uint64_t)map_count, (uint64_t)sizeof(kira_dyld_interval_t), &iv_bytes) ||
            iv_bytes > (uint64_t)SIZE_MAX) {
            return KIRA_DYLD_ERR_LIMIT;
        }
        if (kira_dyld_alloc_tier_arena((size_t)iv_bytes, false, &iv_arena) != KIRA_DYLD_OK) {
            return KIRA_DYLD_ERR_LIMIT;
        }
        ivs = (kira_dyld_interval_t *)iv_arena.ptr;
    }

    /* Validate per-entry subtraction-safe 64-bit bounds and check VM disjointness. */
    for (uint32_t i = 0u; i < map_count; i++) {
        const kira_dyld_mapping_t *m = &maps[i];
        uint64_t vm_end = 0u;
        if (m->size == 0u ||
            add_overflow_u64(m->address, m->size, &vm_end) ||
            !range_within_u64(m->file_offset, m->size, cache_file_size)) {
            kira_huge_free(&iv_arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        ivs[i].start = m->address;
        ivs[i].end   = vm_end;
    }

    int rc = check_sorted_intervals_disjoint(ivs, map_count);
    if (rc != KIRA_DYLD_OK) {
        kira_huge_free(&iv_arena);
        return rc;
    }

    /* Re-use interval buffer to verify file-offset disjointness across multi-GiB caches. */
    for (uint32_t i = 0u; i < map_count; i++) {
        const kira_dyld_mapping_t *m = &maps[i];
        ivs[i].start = m->file_offset;
        ivs[i].end   = m->file_offset + m->size;
    }

    rc = check_sorted_intervals_disjoint(ivs, map_count);
    kira_huge_free(&iv_arena);
    return rc;
}

/*
 * requires:   none.
 * ensures:    returns KIRA_DYLD_OK iff the image-list table (when img_count > 0) sits at or
 *             past KIRA_DYLD_MIN_HEADER_SIZE, fits within [0, cache_len] via subtraction-safe
 *             64-bit checks (supporting multi-GiB offsets with no 4 MiB cap), and does not
 *             overlap the mapping table when map_count > 0.
 * terminates: O(1).
 * effects:    none (pure).
 */
static int kira_dyld_validate_image_list_bounds(uint64_t img_table_off,
                                                uint32_t img_count,
                                                uint64_t map_table_off,
                                                uint32_t map_count,
                                                uint64_t cache_len) {
    if (img_count == 0u) {
        return KIRA_DYLD_OK;
    }
    uint64_t img_bytes = 0u;
    if (mul_overflow_u64((uint64_t)img_count, (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes) ||
        img_table_off < (uint64_t)KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(img_table_off, img_bytes, cache_len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    if (map_count > 0u) {
        uint64_t map_bytes = 0u;
        if (mul_overflow_u64((uint64_t)map_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes) ||
            map_table_off < (uint64_t)KIRA_DYLD_MIN_HEADER_SIZE ||
            !range_within_u64(map_table_off, map_bytes, cache_len)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (ranges_overlap_u64(map_table_off, map_bytes, img_table_off, img_bytes)) {
            return KIRA_DYLD_ERR_OVERLAP;
        }
    }
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, hdr != NULL.
 * ensures:    validates every image entry path in [hdr->images_offset, hdr->images_offset +
 *             hdr->images_count * 32) using a 2 MiB HugePage-tier open-addressed hash table
 *             (no 4 MiB cap): rejects out-of-bounds/unterminated paths, ASCII control bytes,
 *             paths aliasing the mapping or image entry tables (cycle guard), and duplicate
 *             path offsets or duplicate path strings (KIRA_DYLD_ERR_OVERLAP).
 * terminates: O(images_count * path_len) bounded by buf length and hash-table probe count.
 * effects:    allocates and frees temporary 2 MiB tier arena(s) when images_count > 0.
 */
static int kira_dyld_validate_image_paths_strict(const uint8_t *buf, size_t len,
                                                 const kira_dyld_header_t *hdr) {
    if (!buf || !hdr) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (hdr->images_count == 0u) {
        return KIRA_DYLD_OK;
    }
    if (len < KIRA_DYLD_MIN_HEADER_SIZE) {
        return KIRA_DYLD_ERR_TRUNCATED;
    }
    if (hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        return KIRA_DYLD_ERR_MAGIC;
    }
    int list_rc = kira_dyld_validate_image_list_bounds((uint64_t)hdr->images_offset,
                                                       hdr->images_count,
                                                       (uint64_t)hdr->mapping_offset,
                                                       hdr->mapping_count,
                                                       (uint64_t)len);
    if (list_rc != KIRA_DYLD_OK) {
        return list_rc;
    }

    uint32_t img_cnt = hdr->images_count;
    uint32_t ht_cap = 16u;
    uint64_t target_cap = (uint64_t)img_cnt * 2ULL;
    while ((uint64_t)ht_cap < target_cap) {
        if (ht_cap > (UINT32_MAX >> 1u)) {
            return KIRA_DYLD_ERR_LIMIT;
        }
        ht_cap <<= 1u;
    }

    uint64_t meta_bytes = 0u;
    uint64_t slot_bytes = 0u;
    uint64_t total_bytes = 0u;
    if (mul_overflow_u64((uint64_t)img_cnt, (uint64_t)sizeof(kira_dyld_image_entry_t), &meta_bytes) ||
        mul_overflow_u64((uint64_t)ht_cap, (uint64_t)sizeof(uint32_t), &slot_bytes) ||
        add_overflow_u64(meta_bytes, slot_bytes, &total_bytes) ||
        total_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_DYLD_ERR_LIMIT;
    }

    kira_huge_buf_t arena = {0};
    if (kira_dyld_alloc_tier_arena((size_t)total_bytes, false, &arena) != KIRA_DYLD_OK) {
        return KIRA_DYLD_ERR_LIMIT;
    }
    kira_dyld_image_entry_t *entries = (kira_dyld_image_entry_t *)arena.ptr;
    uint32_t *slots = (uint32_t *)((uint8_t *)arena.ptr + (size_t)meta_bytes);
    memset(slots, 0xFF, (size_t)slot_bytes);

    uint32_t mask = ht_cap - 1u;
    uint64_t img_off = (uint64_t)hdr->images_offset;
    uint64_t img_bytes = 0u;
    uint64_t map_off = (uint64_t)hdr->mapping_offset;
    uint64_t map_bytes = 0u;
    if (mul_overflow_u64((uint64_t)img_cnt, (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes) ||
        (hdr->mapping_count > 0u &&
         mul_overflow_u64((uint64_t)hdr->mapping_count, (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes))) {
        kira_huge_free(&arena);
        return KIRA_DYLD_ERR_BOUNDS;
    }
    uint64_t buf_len = (uint64_t)len;

    for (uint32_t i = 0u; i < img_cnt; i++) {
        const uint8_t *e = buf + (size_t)(img_off + (uint64_t)i * (uint64_t)DYLD_IMAGE_ENTRY_SIZE);
        uint64_t vm_addr  = read_le64(e + 0u);
        uint32_t path_off = read_le32(e + 24u);
        if (path_off < KIRA_DYLD_MIN_HEADER_SIZE || (uint64_t)path_off >= buf_len) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (hdr->dyld_base_address != 0u && vm_addr < hdr->dyld_base_address) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t max_rem = (size_t)(buf_len - (uint64_t)path_off);
        if (max_rem > (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u) {
            max_rem = (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u;
        }
        const uint8_t *path_ptr = buf + (size_t)path_off;
        const uint8_t *nul = (const uint8_t *)memchr(path_ptr, '\0', max_rem);
        if (!nul) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        size_t path_len = (size_t)(nul - path_ptr);
        if (path_len == 0u || path_len > KIRA_DYLD_MAX_PATH_LEN) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (ranges_overlap_u64((uint64_t)path_off, (uint64_t)path_len + 1u, img_off, img_bytes) ||
            (map_bytes > 0u &&
             ranges_overlap_u64((uint64_t)path_off, (uint64_t)path_len + 1u, map_off, map_bytes))) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_OVERLAP;
        }
        for (size_t k = 0u; k < path_len; k++) {
            unsigned char c = (unsigned char)path_ptr[k];
            if (c < 0x20u || c == 0x7Fu) {
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_BOUNDS;
            }
        }
        if (kira_dyld_path_has_traversal(path_ptr, path_len)) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_BOUNDS;
        }
        entries[i].vm_addr     = vm_addr;
        entries[i].mod_time    = 0u;
        entries[i].inode       = 0u;
        entries[i].path_offset = path_off;
        entries[i].path_len    = (uint32_t)path_len;

        uint64_t h = fnv1a_64(path_ptr, path_len);
        uint32_t pos = (uint32_t)(h & mask);
        bool inserted = false;
        for (uint32_t probes = 0u; probes < ht_cap; probes++) {
            uint32_t cur = slots[pos];
            if (cur == KIRA_DYLD_IMG_HT_EMPTY) {
                slots[pos] = i;
                inserted = true;
                break;
            }
            const kira_dyld_image_entry_t *prev = &entries[cur];
            if (prev->path_offset == path_off ||
                ((size_t)prev->path_len == path_len &&
                 memcmp(buf + (size_t)prev->path_offset, path_ptr, path_len) == 0)) {
                kira_huge_free(&arena);
                return KIRA_DYLD_ERR_OVERLAP;
            }
            pos = (pos + 1u) & mask;
        }
        if (!inserted) {
            kira_huge_free(&arena);
            return KIRA_DYLD_ERR_LIMIT;
        }
    }

    kira_huge_free(&arena);
    return KIRA_DYLD_OK;
}

/*
 * requires:   out_aligned_end is NULL or points to writable uint64_t.
 * ensures:    returns KIRA_DYLD_OK iff size > 0, offset is 2 MiB (KIRA_HUGEPAGE_SIZE) aligned,
 *             aligned_size = kira_huge_align_up(size, KIRA_HUGEPAGE_SIZE) does not overflow,
 *             and [offset, offset + aligned_size) fits within [0, cache_limit] (no 4 MiB cap).
 *             Writes offset + aligned_size to *out_aligned_end on success; 0 on error.
 * terminates: O(1).
 * effects:    writes *out_aligned_end when non-NULL.
 */
static int kira_dyld_validate_hugepage_extent(uint64_t offset,
                                              uint64_t size,
                                              uint64_t cache_limit,
                                              uint64_t *out_aligned_end) {
    if (out_aligned_end) {
        *out_aligned_end = 0u;
    }
    uint64_t hp = (uint64_t)KIRA_HUGEPAGE_SIZE;
    if (size == 0u || size > (uint64_t)SIZE_MAX) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    if ((offset & (hp - 1u)) != 0u) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    size_t aligned_sz_t = kira_huge_align_up((size_t)size, KIRA_HUGEPAGE_SIZE);
    if (aligned_sz_t == 0u) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    uint64_t aligned_size = (uint64_t)aligned_sz_t;
    if (!range_within_u64(offset, aligned_size, cache_limit)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    if (out_aligned_end) {
        *out_aligned_end = offset + aligned_size;
    }
    return KIRA_DYLD_OK;
}

/*
 * requires:   none.
 * ensures:    returns an integer-only (0-float) hotness score in [0, 1000] for a cached
 *             image mapping. Higher score means hotter (keep resident); lower means colder
 *             (evict first).
 * terminates: O(1).
 * effects:    none (pure).
 */
static uint32_t kira_dyld_mapping_hotness_score(uint32_t hit_count,
                                                uint32_t age_ticks,
                                                uint32_t prot_flags,
                                                uint64_t size_bytes) {
    uint64_t hit_term = (uint64_t)hit_count * 12u;
    if (hit_term > 700u) {
        hit_term = 700u;
    }
    uint64_t exec_bonus = ((prot_flags & VM_PROT_EXEC) != 0u) ? 150u : 0u;
    uint64_t base_score = hit_term + exec_bonus;

    uint64_t age_penalty = (uint64_t)age_ticks * 4u;
    if (age_penalty > 600u) {
        age_penalty = 600u;
    }

    uint64_t size_penalty = 0u;
    uint64_t hp = (uint64_t)KIRA_HUGEPAGE_SIZE;
    if (size_bytes > hp) {
        uint64_t extra_blocks = (size_bytes - hp) / hp;
        size_penalty = extra_blocks * 2u;
        if (size_penalty > 150u) {
            size_penalty = 150u;
        }
    }

    uint64_t total_penalty = age_penalty + size_penalty;
    if (total_penalty >= base_score) {
        return 0u;
    }
    uint64_t score = base_score - total_penalty;
    return (score > 1000u) ? 1000u : (uint32_t)score;
}

/*
 * requires:   none.
 * ensures:    verifies valid multi-mapping cache directory lookup via kira_dyld_build_index
 *             (2 MiB HugePage tier arena), rejection of overlapping VM/fileOffset mappings,
 *             rejection of out-of-range image path offsets, and rejection of overlapping
 *             slide-mapping fileOffset ranges; returns 0 on pass.
 * terminates: bounded.
 * effects:    allocates and frees temporary tier arenas; stack usage < 1 KiB.
 */
static int kira_dyld_selftest_overlap_and_dir(void) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));

    memcpy(buf, "dyld_v1  arm64e", 15u);
    put_le32(buf + DYLD_OFF_MAP_OFFSET, 64u);
    put_le32(buf + DYLD_OFF_MAP_COUNT, 2u);
    put_le32(buf + DYLD_OFF_IMG_OFFSET, 128u);
    put_le32(buf + DYLD_OFF_IMG_COUNT, 2u);
    put_le64(buf + DYLD_OFF_BASE_ADDR, 0x180000000ULL);

    /* Mapping 0 (64..95): RX text segment */
    put_le64(buf + 64u + 0u,  0x180000000ULL);
    put_le64(buf + 64u + 8u,  0x10000ULL);
    put_le64(buf + 64u + 16u, 0x0ULL);
    put_le32(buf + 64u + 24u, 5u);
    put_le32(buf + 64u + 28u, 5u);

    /* Mapping 1 (96..127): RW data segment */
    put_le64(buf + 96u + 0u,  0x180010000ULL);
    put_le64(buf + 96u + 8u,  0x10000ULL);
    put_le64(buf + 96u + 16u, 0x10000ULL);
    put_le32(buf + 96u + 24u, 3u);
    put_le32(buf + 96u + 28u, 3u);

    /* Image directory (128..191) and path strings (256..312) */
    const char *p0 = "/usr/lib/libSystem.B.dylib";
    const char *p1 = "/usr/lib/libobjc.A.dylib";
    memcpy(buf + 256u, p0, strlen(p0) + 1u);
    memcpy(buf + 288u, p1, strlen(p1) + 1u);

    put_le64(buf + 128u + 0u,  0x180001000ULL);
    put_le32(buf + 128u + 24u, 256u);
    put_le64(buf + 160u + 0u,  0x180011000ULL);
    put_le32(buf + 160u + 24u, 288u);

    /* Valid cache directory lookup via 2 MiB HugePage tier arena index */
    kira_dyld_cache_index_t idx = {0};
    if (kira_dyld_build_index(buf, sizeof(buf), KIRA_DYLD_PARSE_STRICT_WX, &idx) != KIRA_DYLD_OK) {
        return -101;
    }
    uint64_t vm = 0u;
    if (kira_dyld_index_find_image(buf, sizeof(buf), &idx, p0, &vm) != KIRA_DYLD_OK ||
        vm != 0x180001000ULL ||
        kira_dyld_index_find_image(buf, sizeof(buf), &idx, p1, &vm) != KIRA_DYLD_OK ||
        vm != 0x180011000ULL ||
        kira_dyld_index_find_image(buf, sizeof(buf), &idx, "/usr/lib/absent.dylib", &vm) != KIRA_DYLD_ERR_NOT_FOUND ||
        vm != 0u) {
        kira_dyld_free_index(&idx);
        return -102;
    }
    kira_dyld_free_index(&idx);

    /* Reject overlapping VM address mappings */
    kira_dyld_header_t hdr;
    kira_dyld_mapping_t maps[2];
    put_le64(buf + 96u + 0u, 0x180008000ULL);
    if (kira_dyld_parse_header(buf, sizeof(buf), &hdr, maps, 2u) != KIRA_DYLD_ERR_OVERLAP) {
        return -103;
    }

    /* Reject overlapping fileOffset mappings with disjoint VM addresses */
    put_le64(buf + 96u + 0u,  0x180010000ULL);
    put_le64(buf + 96u + 16u, 0x8000ULL);
    if (kira_dyld_parse_header(buf, sizeof(buf), &hdr, maps, 2u) != KIRA_DYLD_ERR_OVERLAP) {
        return -104;
    }
    put_le64(buf + 96u + 16u, 0x10000ULL);

    /* Reject out-of-range image path offsets (>= len and < header min size) */
    put_le32(buf + 160u + 24u, (uint32_t)sizeof(buf));
    if (kira_dyld_build_index(buf, sizeof(buf), KIRA_DYLD_PARSE_DEFAULT, &idx) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_free_index(&idx);
        return -105;
    }
    put_le32(buf + 160u + 24u, 16u);
    if (kira_dyld_build_index(buf, sizeof(buf), KIRA_DYLD_PARSE_DEFAULT, &idx) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_free_index(&idx);
        return -106;
    }

    /* Reject overlapping slide-mapping fileOffset ranges even with disjoint VM & slide_info */
    memset(buf, 0, sizeof(buf));
    memset(&hdr, 0, sizeof(hdr));
    hdr.arch = KIRA_DYLD_ARCH_ARM64E;
    hdr.mapping_with_slide_offset = 64u;
    hdr.mapping_with_slide_count  = 2u;

    put_le64(buf + 64u + 0u,  0x180000000ULL);
    put_le64(buf + 64u + 8u,  0x10000ULL);
    put_le64(buf + 64u + 16u, 0x0ULL);
    put_le64(buf + 64u + 24u, 0x200ULL);
    put_le64(buf + 64u + 32u, 0x40ULL);
    put_le32(buf + 64u + 48u, 5u);
    put_le32(buf + 64u + 52u, 5u);

    put_le64(buf + 120u + 0u,  0x180020000ULL);
    put_le64(buf + 120u + 8u,  0x10000ULL);
    put_le64(buf + 120u + 16u, 0x8000ULL);
    put_le64(buf + 120u + 24u, 0x300ULL);
    put_le64(buf + 120u + 32u, 0x40ULL);
    put_le32(buf + 120u + 48u, 5u);
    put_le32(buf + 120u + 52u, 5u);

    kira_dyld_slide_mapping_t smaps[2];
    uint32_t scnt = 0u;
    if (kira_dyld_parse_slide_mappings(buf, sizeof(buf), &hdr, KIRA_DYLD_PARSE_STRICT_WX,
                                       smaps, 2u, &scnt) != KIRA_DYLD_ERR_OVERLAP) {
        return -107;
    }
    return 0;
}

/*
 * requires:   buf != NULL, out_hdr != NULL, (expected_uuid == NULL || points to 16 readable bytes).
 * ensures:    validates cache magic/arch, overflow-safe mapping and image table bounds,
 *             and non-overlap against buf len. When expected_uuid != NULL, requires
 *             hdr.has_uuid and performs a full 16-byte constant-time-style equality check
 *             (no early exit on mismatch). On error, *out_hdr is zeroed.
 * terminates: O(1).
 * effects:    writes *out_hdr.
 */
static int kira_dyld_verify_cache_identity_and_bounds(const uint8_t *buf,
                                                      size_t len,
                                                      const uint8_t *expected_uuid,
                                                      kira_dyld_header_t *out_hdr) {
    if (!buf || !out_hdr) {
        return KIRA_DYLD_ERR_ARG;
    }
    int rc = parse_header_fields(buf, len, out_hdr);
    if (rc != KIRA_DYLD_OK) {
        return rc;
    }
    if (out_hdr->arch == KIRA_DYLD_ARCH_UNKNOWN) {
        memset(out_hdr, 0, sizeof(*out_hdr));
        return KIRA_DYLD_ERR_MAGIC;
    }

    uint64_t map_bytes = 0u;
    if (mul_overflow_u64((uint64_t)out_hdr->mapping_count,
                         (uint64_t)DYLD_MAPPING_ENTRY_SIZE,
                         &map_bytes) ||
        !range_within_u64((uint64_t)out_hdr->mapping_offset, map_bytes, (uint64_t)len)) {
        memset(out_hdr, 0, sizeof(*out_hdr));
        return KIRA_DYLD_ERR_BOUNDS;
    }

    if (out_hdr->images_count > 0u) {
        uint64_t img_bytes = 0u;
        if (mul_overflow_u64((uint64_t)out_hdr->images_count,
                             (uint64_t)DYLD_IMAGE_ENTRY_SIZE,
                             &img_bytes) ||
            !range_within_u64((uint64_t)out_hdr->images_offset, img_bytes, (uint64_t)len) ||
            ranges_overlap_u64((uint64_t)out_hdr->mapping_offset, map_bytes,
                               (uint64_t)out_hdr->images_offset, img_bytes)) {
            memset(out_hdr, 0, sizeof(*out_hdr));
            return KIRA_DYLD_ERR_BOUNDS;
        }
    }

    if (expected_uuid != NULL) {
        if (!out_hdr->has_uuid) {
            memset(out_hdr, 0, sizeof(*out_hdr));
            return KIRA_DYLD_ERR_BOUNDS;
        }
        uint8_t diff = 0u;
        for (size_t i = 0u; i < KIRA_DYLD_UUID_LEN; i++) {
            diff |= (uint8_t)(out_hdr->uuid[i] ^ expected_uuid[i]);
        }
        if (diff != 0u) {
            memset(out_hdr, 0, sizeof(*out_hdr));
            return KIRA_DYLD_ERR_MAGIC;
        }
    }

    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, smap != NULL, out_info != NULL, out_stage != NULL.
 * ensures:    validates smap slide-info header/sub-table bounds via kira_dyld_parse_slide_info,
 *             verifies overflow-safe page-count coverage against smap->size (when > 0),
 *             allocates a 2 MiB MADV_HUGEPAGE staging buffer via kira_huge_alloc_tier
 *             with zero 4 MiB cap (at least KIRA_HUGEPAGE_SIZE bytes), copies the verified
 *             slide-info payload into out_stage->ptr, and validates buffer postconditions.
 *             On error, *out_info is zeroed and *out_stage is freed/zeroed.
 * terminates: O(smap->slide_info_size).
 * effects:    writes *out_info and allocates *out_stage (caller frees via kira_huge_free).
 */
static int kira_dyld_stage_slide_info_hugepage(const uint8_t *buf,
                                               size_t len,
                                               const kira_dyld_slide_mapping_t *smap,
                                               kira_dyld_slide_info_t *out_info,
                                               kira_huge_buf_t *out_stage) {
    if (!buf || !smap || !out_info || !out_stage) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_info, 0, sizeof(*out_info));
    kira_huge_buf_zero(out_stage);

    if (smap->slide_info_size == 0u ||
        smap->slide_info_size > (uint64_t)SIZE_MAX ||
        smap->slide_info_off < KIRA_DYLD_MIN_HEADER_SIZE ||
        !range_within_u64(smap->slide_info_off, smap->slide_info_size, (uint64_t)len)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }

    kira_dyld_slide_info_t info;
    int rc = kira_dyld_parse_slide_info(buf, len, smap, &info);
    if (rc != KIRA_DYLD_OK) {
        return rc;
    }

    /* Validate page-bounds coverage against the target mapping's size when present. */
    if (!is_valid_page_size(info.page_size)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    if (smap->size > 0u) {
        uint64_t covered_bytes = 0u;
        if (mul_overflow_u64((uint64_t)info.page_starts_count,
                             (uint64_t)info.page_size,
                             &covered_bytes)) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
        if (covered_bytes > smap->size) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
    }

    size_t payload_bytes = (size_t)smap->slide_info_size;
    size_t stage_bytes = (payload_bytes < KIRA_HUGEPAGE_SIZE)
                             ? KIRA_HUGEPAGE_SIZE
                             : payload_bytes;

    kira_huge_alloc_meta_t meta;
    if (!kira_huge_alloc_tier_policy(stage_bytes, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, out_stage, &meta) ||
        !kira_huge_truss_buf_valid(out_stage, stage_bytes) ||
        (out_stage->mapped_len > 0u && !meta.trim_verified)) {
        kira_huge_free(out_stage);
        return KIRA_DYLD_ERR_LIMIT;
    }

    memcpy(out_stage->ptr, buf + (size_t)smap->slide_info_off, payload_bytes);
    *out_info = info;
    return KIRA_DYLD_OK;
}

/*
 * requires:   none.
 * ensures:    verifies kira_dyld_verify_cache_identity_and_bounds (magic, UUID match/mismatch,
 *             missing UUID) and kira_dyld_stage_slide_info_hugepage (valid v3 staging into
 *             a 2 MiB MADV_HUGEPAGE arena, page-bounds overflow rejection, out-of-bounds
 *             slide_info rejection); returns 0 on pass.
 * terminates: bounded.
 * effects:    allocates and frees temporary 2 MiB tier staging arena; stack usage < 1 KiB.
 */
static int kira_dyld_selftest_slide_staging(void) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));

    memcpy(buf, "dyld_v1  arm64e", 15u);
    put_le32(buf + DYLD_OFF_MAP_OFFSET, DYLD_WATERMARK_UUID);
    put_le32(buf + DYLD_OFF_MAP_COUNT, 1u);
    put_le32(buf + DYLD_OFF_IMG_OFFSET, 160u);
    put_le32(buf + DYLD_OFF_IMG_COUNT, 1u);
    put_le64(buf + DYLD_OFF_BASE_ADDR, 0x180000000ULL);

    uint8_t expected_uuid[KIRA_DYLD_UUID_LEN];
    uint8_t wrong_uuid[KIRA_DYLD_UUID_LEN];
    for (size_t i = 0u; i < KIRA_DYLD_UUID_LEN; i++) {
        expected_uuid[i] = (uint8_t)(0xA0u + i);
        wrong_uuid[i] = expected_uuid[i];
    }
    wrong_uuid[KIRA_DYLD_UUID_LEN - 1u] ^= 0x01u;
    memcpy(buf + DYLD_OFF_UUID, expected_uuid, KIRA_DYLD_UUID_LEN);

    put_le64(buf + DYLD_WATERMARK_UUID + 0u,  0x180000000ULL);
    put_le64(buf + DYLD_WATERMARK_UUID + 8u,  0x10000ULL);
    put_le64(buf + DYLD_WATERMARK_UUID + 16u, 0x0ULL);
    put_le32(buf + DYLD_WATERMARK_UUID + 24u, 5u);
    put_le32(buf + DYLD_WATERMARK_UUID + 28u, 5u);

    kira_dyld_header_t hdr;
    if (kira_dyld_verify_cache_identity_and_bounds(buf, sizeof(buf), expected_uuid, &hdr) != KIRA_DYLD_OK ||
        !hdr.has_uuid) {
        return -201;
    }
    if (kira_dyld_verify_cache_identity_and_bounds(buf, sizeof(buf), wrong_uuid, &hdr) != KIRA_DYLD_ERR_MAGIC) {
        return -202;
    }

    /* Slide-info v3 payload at offset 256, size 32 (header 24 + 2 page starts * 2 bytes = 28 <= 32). */
    put_le32(buf + 256u + 0u, 3u);      /* version = 3 */
    put_le32(buf + 256u + 4u, 16384u);  /* page_size = 16 KiB */
    put_le32(buf + 256u + 8u, 2u);      /* page_starts_count = 2 (covers 32 KiB <= 64 KiB) */
    put_le64(buf + 256u + 16u, 0ULL);   /* auth_value_add */

    kira_dyld_slide_mapping_t smap;
    memset(&smap, 0, sizeof(smap));
    smap.address = 0x180000000ULL;
    smap.size = 0x10000ULL; /* 64 KiB */
    smap.file_offset = 0x0ULL;
    smap.slide_info_off = 256u;
    smap.slide_info_size = 32u;

    kira_dyld_slide_info_t info;
    kira_huge_buf_t stage = {0};
    if (kira_dyld_stage_slide_info_hugepage(buf, sizeof(buf), &smap, &info, &stage) != KIRA_DYLD_OK) {
        kira_huge_free(&stage);
        return -203;
    }
    bool stage_ok = kira_huge_truss_buf_valid(&stage, KIRA_HUGEPAGE_SIZE) &&
                    info.version == 3u &&
                    info.page_size == 16384u &&
                    memcmp(stage.ptr, buf + 256u, 32u) == 0;
    kira_huge_free(&stage);
    if (!stage_ok || stage.ptr != NULL) {
        return -204;
    }

    /* Reject slide-info whose page_starts_count * page_size exceeds smap.size. */
    smap.size = 16384ULL; /* 16 KiB < 2 * 16 KiB */
    if (kira_dyld_stage_slide_info_hugepage(buf, sizeof(buf), &smap, &info, &stage) != KIRA_DYLD_ERR_BOUNDS) {
        kira_huge_free(&stage);
        return -205;
    }

    /* Reject out-of-bounds slide-info offset. */
    smap.size = 0x10000ULL;
    smap.slide_info_off = sizeof(buf);
    if (kira_dyld_stage_slide_info_hugepage(buf, sizeof(buf), &smap, &info, &stage) != KIRA_DYLD_ERR_BOUNDS) {
        kira_huge_free(&stage);
        return -206;
    }

    return 0;
}

typedef struct {
    uint64_t vm_addr;
    uint32_t path_offset;
    uint32_t path_len;
    uint64_t path_hash;
} kira_dyld_hardened_img_slot_t;

typedef struct {
    kira_dyld_header_t            hdr;
    kira_huge_buf_t               mapping_arena;
    kira_dyld_mapping_t          *mappings;
    uint32_t                      mapping_count;
    kira_huge_buf_t               image_arena;
    kira_dyld_hardened_img_slot_t *images;
    uint32_t                      image_count;
    bool                          initialized;
} kira_dyld_hardened_index_t;

/*
 * requires:   path != NULL || len == 0.
 * ensures:    returns true iff path[0..len-1] contains a ".." path traversal segment
 *             bounded by start/end of string or '/' / '\\' separators.
 * terminates: O(len).
 * effects:    none (pure).
 */
static bool kira_dyld_path_has_traversal(const uint8_t *path, size_t len) {
    if (!path || len < 2u) {
        return false;
    }
    size_t i = 0u;
    while (i < len) {
        while (i < len && (path[i] == '/' || path[i] == '\\')) {
            i++;
        }
        size_t seg_start = i;
        while (i < len && path[i] != '/' && path[i] != '\\') {
            i++;
        }
        size_t seg_len = i - seg_start;
        if (seg_len == 2u && path[seg_start] == '.' && path[seg_start + 1u] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * requires:   buf != NULL, out_len != NULL.
 * ensures:    on KIRA_DYLD_OK, [path_off, path_off + *out_len + 1) lies strictly within
 *             [KIRA_DYLD_MIN_HEADER_SIZE, buf_len], is NUL-terminated within
 *             KIRA_DYLD_MAX_PATH_LEN, contains no ASCII control bytes, contains no ".."
 *             traversal segment, and does not alias the mapping or image tables.
 * terminates: O(min(buf_len - path_off, KIRA_DYLD_MAX_PATH_LEN + 1)).
 * effects:    writes *out_len on success; sets *out_len = 0 on failure.
 */
static int kira_dyld_validate_image_path_bytes(const uint8_t *buf, size_t buf_len,
                                               uint32_t path_off,
                                               uint64_t map_off, uint64_t map_bytes,
                                               uint64_t img_off, uint64_t img_bytes,
                                               size_t *out_len) {
    if (!buf || !out_len) {
        return KIRA_DYLD_ERR_ARG;
    }
    *out_len = 0u;
    if (path_off < KIRA_DYLD_MIN_HEADER_SIZE || (uint64_t)path_off >= (uint64_t)buf_len) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    size_t max_rem = (size_t)((uint64_t)buf_len - (uint64_t)path_off);
    if (max_rem > (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u) {
        max_rem = (size_t)KIRA_DYLD_MAX_PATH_LEN + 1u;
    }
    const uint8_t *path_ptr = buf + (size_t)path_off;
    const uint8_t *nul = (const uint8_t *)memchr(path_ptr, '\0', max_rem);
    if (!nul) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    size_t plen = (size_t)(nul - path_ptr);
    if (plen == 0u || plen > KIRA_DYLD_MAX_PATH_LEN) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    if ((img_bytes > 0u &&
         ranges_overlap_u64((uint64_t)path_off, (uint64_t)plen + 1u, img_off, img_bytes)) ||
        (map_bytes > 0u &&
         ranges_overlap_u64((uint64_t)path_off, (uint64_t)plen + 1u, map_off, map_bytes))) {
        return KIRA_DYLD_ERR_OVERLAP;
    }
    for (size_t k = 0u; k < plen; k++) {
        unsigned char c = (unsigned char)path_ptr[k];
        if (c < 0x20u || c == 0x7Fu) {
            return KIRA_DYLD_ERR_BOUNDS;
        }
    }
    if (kira_dyld_path_has_traversal(path_ptr, plen)) {
        return KIRA_DYLD_ERR_BOUNDS;
    }
    *out_len = plen;
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, a != NULL, b != NULL, both path ranges valid in buf.
 * ensures:    defines a strict total order by (path_hash, path_len, path_bytes, path_offset).
 * terminates: O(min(a->path_len, b->path_len)).
 * effects:    none (pure).
 */
static int kira_dyld_img_slot_cmp(const uint8_t *buf,
                                  const kira_dyld_hardened_img_slot_t *a,
                                  const kira_dyld_hardened_img_slot_t *b) {
    if (a->path_hash != b->path_hash) {
        return (a->path_hash < b->path_hash) ? -1 : 1;
    }
    if (a->path_len != b->path_len) {
        return (a->path_len < b->path_len) ? -1 : 1;
    }
    int m = memcmp(buf + (size_t)a->path_offset, buf + (size_t)b->path_offset, (size_t)a->path_len);
    if (m != 0) {
        return m;
    }
    if (a->path_offset != b->path_offset) {
        return (a->path_offset < b->path_offset) ? -1 : 1;
    }
    return 0;
}

/*
 * requires:   buf != NULL, arr != NULL, root < n, n > 0.
 * ensures:    restores max-heap property rooted at root under kira_dyld_img_slot_cmp.
 * terminates: O(log n * max_path_len).
 * effects:    permutes elements of arr[0..n-1].
 */
static void kira_dyld_sift_down_img_slots(const uint8_t *buf,
                                          kira_dyld_hardened_img_slot_t *arr,
                                          uint32_t root, uint32_t n) {
    while (root < n / 2u) {
        uint32_t left = 2u * root + 1u;
        uint32_t best = left;
        uint32_t right = left + 1u;
        if (right < n && kira_dyld_img_slot_cmp(buf, &arr[best], &arr[right]) < 0) {
            best = right;
        }
        if (kira_dyld_img_slot_cmp(buf, &arr[root], &arr[best]) >= 0) {
            break;
        }
        kira_dyld_hardened_img_slot_t tmp = arr[root];
        arr[root] = arr[best];
        arr[best] = tmp;
        root = best;
    }
}

/*
 * requires:   buf != NULL, (arr != NULL || n == 0).
 * ensures:    arr[0..n-1] is sorted in non-decreasing kira_dyld_img_slot_cmp order.
 * terminates: O(n log n * max_path_len) worst-case, O(1) stack.
 * effects:    sorts arr[0..n-1] in place.
 */
static void kira_dyld_heapsort_img_slots(const uint8_t *buf,
                                         kira_dyld_hardened_img_slot_t *arr,
                                         uint32_t n) {
    if (!buf || !arr || n <= 1u) {
        return;
    }
    for (uint32_t i = n / 2u; i > 0u; i--) {
        kira_dyld_sift_down_img_slots(buf, arr, i - 1u, n);
    }
    for (uint32_t end = n - 1u; end > 0u; end--) {
        kira_dyld_hardened_img_slot_t tmp = arr[0];
        arr[0] = arr[end];
        arr[end] = tmp;
        kira_dyld_sift_down_img_slots(buf, arr, 0u, end);
    }
}

/*
 * requires:   none (NULL-safe).
 * ensures:    releases mapping_arena and image_arena and zeroes *idx.
 * terminates: O(1).
 * effects:    frees HugePage arenas owned by idx and zeroes *idx.
 */
static void kira_dyld_hardened_index_free(kira_dyld_hardened_index_t *idx) {
    if (!idx) {
        return;
    }
    kira_huge_free(&idx->mapping_arena);
    kira_huge_free(&idx->image_arena);
    memset(idx, 0, sizeof(*idx));
}

/*
 * requires:   buf != NULL, out_idx != NULL.
 * ensures:    on KIRA_DYLD_OK, out_idx holds validated header, non-overlapping overflow-safe
 *             strict-W^X mappings, and sorted image slots backed by
 *             kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...) with no 4 MiB cap;
 *             on error, all temporary arenas are freed and out_idx is zeroed.
 * terminates: O(mapping_count * log(mapping_count) + images_count * log(images_count) * path_len).
 * effects:    writes *out_idx and allocates 2 MiB-tier arenas via kira_huge_alloc_tier.
 */
static int kira_dyld_hardened_index_build(const uint8_t *buf, size_t len,
                                          kira_dyld_hardened_index_t *out_idx) {
    if (!buf || !out_idx) {
        return KIRA_DYLD_ERR_ARG;
    }
    memset(out_idx, 0, sizeof(*out_idx));

    int rc = parse_header_fields(buf, len, &out_idx->hdr);
    if (rc != KIRA_DYLD_OK) {
        memset(out_idx, 0, sizeof(*out_idx));
        return rc;
    }

    uint64_t map_arena_bytes = 0u;
    if (mul_overflow_u64((uint64_t)out_idx->hdr.mapping_count,
                         (uint64_t)sizeof(kira_dyld_mapping_t), &map_arena_bytes) ||
        map_arena_bytes > (uint64_t)SIZE_MAX) {
        memset(out_idx, 0, sizeof(*out_idx));
        return KIRA_DYLD_ERR_LIMIT;
    }
    kira_huge_alloc_meta_t map_meta;
    if (!kira_huge_alloc_tier_policy((size_t)map_arena_bytes, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, &out_idx->mapping_arena, &map_meta) ||
        !kira_huge_truss_buf_valid(&out_idx->mapping_arena, (size_t)map_arena_bytes) ||
        (out_idx->mapping_arena.mapped_len > 0u && !map_meta.trim_verified)) {
        kira_dyld_hardened_index_free(out_idx);
        return KIRA_DYLD_ERR_LIMIT;
    }
    out_idx->mappings = (kira_dyld_mapping_t *)out_idx->mapping_arena.ptr;
    out_idx->mapping_count = out_idx->hdr.mapping_count;

    rc = parse_and_validate_mappings(buf, len, KIRA_DYLD_PARSE_STRICT_WX,
                                     &out_idx->hdr, out_idx->mappings);
    if (rc != KIRA_DYLD_OK) {
        kira_dyld_hardened_index_free(out_idx);
        return rc;
    }

    if (out_idx->hdr.images_count > 0u) {
        uint32_t img_cnt = out_idx->hdr.images_count;
        uint64_t img_arena_bytes = 0u;
        if (mul_overflow_u64((uint64_t)img_cnt,
                             (uint64_t)sizeof(kira_dyld_hardened_img_slot_t), &img_arena_bytes) ||
            img_arena_bytes > (uint64_t)SIZE_MAX) {
            kira_dyld_hardened_index_free(out_idx);
            return KIRA_DYLD_ERR_LIMIT;
        }
        kira_huge_alloc_meta_t img_meta;
        if (!kira_huge_alloc_tier_policy((size_t)img_arena_bytes, KIRA_HUGE_TIER_2M, true,
                                         KIRA_HUGE_FORK_BEST_EFFORT, &out_idx->image_arena, &img_meta) ||
            !kira_huge_truss_buf_valid(&out_idx->image_arena, (size_t)img_arena_bytes) ||
            (out_idx->image_arena.mapped_len > 0u && !img_meta.trim_verified)) {
            kira_dyld_hardened_index_free(out_idx);
            return KIRA_DYLD_ERR_LIMIT;
        }
        out_idx->images = (kira_dyld_hardened_img_slot_t *)out_idx->image_arena.ptr;
        out_idx->image_count = img_cnt;

        uint64_t map_off = (uint64_t)out_idx->hdr.mapping_offset;
        uint64_t map_bytes = 0u;
        uint64_t img_off = (uint64_t)out_idx->hdr.images_offset;
        uint64_t img_bytes = 0u;
        if ((out_idx->mapping_count > 0u &&
             mul_overflow_u64((uint64_t)out_idx->mapping_count,
                              (uint64_t)DYLD_MAPPING_ENTRY_SIZE, &map_bytes)) ||
            mul_overflow_u64((uint64_t)img_cnt,
                             (uint64_t)DYLD_IMAGE_ENTRY_SIZE, &img_bytes)) {
            kira_dyld_hardened_index_free(out_idx);
            return KIRA_DYLD_ERR_BOUNDS;
        }

        for (uint32_t i = 0u; i < img_cnt; i++) {
            const uint8_t *e = buf + (size_t)(img_off + (uint64_t)i * (uint64_t)DYLD_IMAGE_ENTRY_SIZE);
            uint64_t vm_addr  = read_le64(e + 0u);
            uint32_t path_off = read_le32(e + 24u);
            if (out_idx->hdr.dyld_base_address != 0u && vm_addr < out_idx->hdr.dyld_base_address) {
                kira_dyld_hardened_index_free(out_idx);
                return KIRA_DYLD_ERR_BOUNDS;
            }
            size_t path_len = 0u;
            rc = kira_dyld_validate_image_path_bytes(buf, len, path_off,
                                                     map_off, map_bytes,
                                                     img_off, img_bytes,
                                                     &path_len);
            if (rc != KIRA_DYLD_OK) {
                kira_dyld_hardened_index_free(out_idx);
                return rc;
            }
            out_idx->images[i].vm_addr     = vm_addr;
            out_idx->images[i].path_offset = path_off;
            out_idx->images[i].path_len    = (uint32_t)path_len;
            out_idx->images[i].path_hash   = fnv1a_64(buf + (size_t)path_off, path_len);
        }

        kira_dyld_heapsort_img_slots(buf, out_idx->images, img_cnt);
    }

    out_idx->initialized = true;
    return KIRA_DYLD_OK;
}

/*
 * requires:   buf != NULL, idx != NULL, idx->initialized == true,
 *             target_path != NULL, out_vm_addr != NULL.
 * ensures:    rejects invalid or ".." traversal target paths; performs O(log image_count)
 *             binary search over idx->images with bounds and NUL-termination re-verification;
 *             writes *out_vm_addr on KIRA_DYLD_OK and zeroes it on error.
 * terminates: O(log(idx->image_count) * target_len).
 * effects:    writes *out_vm_addr.
 */
static int kira_dyld_hardened_index_lookup(const uint8_t *buf, size_t len,
                                           const kira_dyld_hardened_index_t *idx,
                                           const char *target_path,
                                           uint64_t *out_vm_addr) {
    if (!buf || !idx || !idx->initialized || !target_path || !out_vm_addr) {
        if (out_vm_addr) {
            *out_vm_addr = 0u;
        }
        return KIRA_DYLD_ERR_ARG;
    }
    *out_vm_addr = 0u;

    size_t target_len = 0u;
    if (!validate_target_path(target_path, &target_len) ||
        kira_dyld_path_has_traversal((const uint8_t *)target_path, target_len)) {
        return KIRA_DYLD_ERR_ARG;
    }
    if (idx->image_count == 0u || !idx->images) {
        return KIRA_DYLD_ERR_NOT_FOUND;
    }

    uint64_t target_hash = fnv1a_64((const uint8_t *)target_path, target_len);
    uint32_t lo = 0u;
    uint32_t hi = idx->image_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2u;
        const kira_dyld_hardened_img_slot_t *slot = &idx->images[mid];
        int cmp = 0;
        if (slot->path_hash != target_hash) {
            cmp = (slot->path_hash < target_hash) ? -1 : 1;
        } else if ((size_t)slot->path_len != target_len) {
            cmp = ((size_t)slot->path_len < target_len) ? -1 : 1;
        } else {
            if (!range_within_u64((uint64_t)slot->path_offset, (uint64_t)slot->path_len + 1u, (uint64_t)len) ||
                buf[(size_t)slot->path_offset + target_len] != '\0') {
                return KIRA_DYLD_ERR_BOUNDS;
            }
            cmp = memcmp(buf + (size_t)slot->path_offset, target_path, target_len);
        }
        if (cmp == 0) {
            *out_vm_addr = slot->vm_addr;
            return KIRA_DYLD_OK;
        }
        if (cmp < 0) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return KIRA_DYLD_ERR_NOT_FOUND;
}

/*
 * requires:   none.
 * ensures:    returns 0 iff hardened 2 MiB-tier index positive lookup and negative
 *             rejection cases (overlapping mapping, W^X violation, ".." traversal,
 *             unterminated image path) all behave as specified.
 * terminates: bounded.
 * effects:    allocates and frees temporary stack buffer and HugePage arenas.
 */
static int kira_dyld_selftest_hardened_index(void) {
    uint8_t buf[512];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, "dyld_v1  arm64e", 15u);
    put_le32(buf + DYLD_OFF_MAP_OFFSET, 64u);
    put_le32(buf + DYLD_OFF_MAP_COUNT, 2u);
    put_le32(buf + DYLD_OFF_IMG_OFFSET, 128u);
    put_le32(buf + DYLD_OFF_IMG_COUNT, 3u);
    put_le64(buf + DYLD_OFF_BASE_ADDR, 0x180000000ULL);

    /* Mapping 0: R-X [0x180000000, 0x180010000), file [0, 0x10000) */
    put_le64(buf + 64u + 0u,  0x180000000ULL);
    put_le64(buf + 64u + 8u,  0x10000ULL);
    put_le64(buf + 64u + 16u, 0x0ULL);
    put_le32(buf + 64u + 24u, 5u);
    put_le32(buf + 64u + 28u, 5u);
    /* Mapping 1: RW- [0x180010000, 0x180020000), file [0x10000, 0x20000) */
    put_le64(buf + 96u + 0u,  0x180010000ULL);
    put_le64(buf + 96u + 8u,  0x10000ULL);
    put_le64(buf + 96u + 16u, 0x10000ULL);
    put_le32(buf + 96u + 24u, 3u);
    put_le32(buf + 96u + 28u, 3u);

    const char *p0 = "/usr/lib/libSystem.B.dylib";
    const char *p1 = "/usr/lib/libobjc.A.dylib";
    const char *p2 = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    memcpy(buf + 256u, p0, strlen(p0) + 1u);
    memcpy(buf + 300u, p1, strlen(p1) + 1u);
    memcpy(buf + 340u, p2, strlen(p2) + 1u);

    put_le64(buf + 128u + 0u,  0x180001000ULL);
    put_le32(buf + 128u + 24u, 256u);
    put_le64(buf + 160u + 0u,  0x180002000ULL);
    put_le32(buf + 160u + 24u, 300u);
    put_le64(buf + 192u + 0u,  0x180003000ULL);
    put_le32(buf + 192u + 24u, 340u);

    /* Positive: valid index build + O(log n) lookup */
    kira_dyld_hardened_index_t hidx = {0};
    if (kira_dyld_hardened_index_build(buf, sizeof(buf), &hidx) != KIRA_DYLD_OK) {
        return -70;
    }
    uint64_t vm = 0u;
    if (kira_dyld_hardened_index_lookup(buf, sizeof(buf), &hidx, p0, &vm) != KIRA_DYLD_OK ||
        vm != 0x180001000ULL ||
        kira_dyld_hardened_index_lookup(buf, sizeof(buf), &hidx, p1, &vm) != KIRA_DYLD_OK ||
        vm != 0x180002000ULL ||
        kira_dyld_hardened_index_lookup(buf, sizeof(buf), &hidx, p2, &vm) != KIRA_DYLD_OK ||
        vm != 0x180003000ULL ||
        kira_dyld_hardened_index_lookup(buf, sizeof(buf), &hidx, "/usr/lib/missing.dylib", &vm) != KIRA_DYLD_ERR_NOT_FOUND ||
        kira_dyld_hardened_index_lookup(buf, sizeof(buf), &hidx, "/usr/lib/../etc/passwd", &vm) != KIRA_DYLD_ERR_ARG) {
        kira_dyld_hardened_index_free(&hidx);
        return -71;
    }
    kira_dyld_hardened_index_free(&hidx);

    /* Negative: overlapping vmaddr/size mapping */
    put_le64(buf + 96u + 0u, 0x180008000ULL);
    if (kira_dyld_hardened_index_build(buf, sizeof(buf), &hidx) != KIRA_DYLD_ERR_OVERLAP) {
        kira_dyld_hardened_index_free(&hidx);
        return -72;
    }
    put_le64(buf + 96u + 0u, 0x180010000ULL);

    /* Negative: W^X violation (R|W|X) */
    put_le32(buf + 96u + 28u, 7u);
    if (kira_dyld_hardened_index_build(buf, sizeof(buf), &hidx) != KIRA_DYLD_ERR_WX_VIOLATION) {
        kira_dyld_hardened_index_free(&hidx);
        return -73;
    }
    put_le32(buf + 96u + 28u, 3u);

    /* Negative: ".." path traversal in image entry */
    const char *bad_trav = "/usr/lib/../evil.dylib";
    memcpy(buf + 300u, bad_trav, strlen(bad_trav) + 1u);
    if (kira_dyld_hardened_index_build(buf, sizeof(buf), &hidx) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_hardened_index_free(&hidx);
        return -74;
    }
    memcpy(buf + 300u, p1, strlen(p1) + 1u);

    /* Negative: unterminated image path string at end of buffer */
    put_le32(buf + 160u + 24u, 504u);
    memset(buf + 504u, 'A', 8u);
    if (kira_dyld_hardened_index_build(buf, sizeof(buf), &hidx) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_hardened_index_free(&hidx);
        return -75;
    }
    return 0;
}

/*
 * requires:   none.
 * ensures:    exercises unbounded mappings, >4 MiB 2 MiB HugePage image/subcache arenas,
 *             slideInfo v1..v5, offset<->vmaddr translation, and fail-closed error paths;
 *             returns 0 on pass.
 * terminates: bounded.
 * effects:    allocates and frees temporary HugePage arenas.
 */
int kira_dyld_cache_selftest(void) {
    int focused_rc = kira_dyld_selftest_overlap_and_dir();
    if (focused_rc != 0) {
        return focused_rc;
    }
    int staging_rc = kira_dyld_selftest_slide_staging();
    if (staging_rc != 0) {
        return staging_rc;
    }
    int hardened_rc = kira_dyld_selftest_hardened_index();
    if (hardened_rc != 0) {
        return hardened_rc;
    }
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

    /* Bounds-checked offset <-> vmaddr translation */
    uint64_t tr_vm = 0u;
    uint64_t tr_off = 0u;
    if (kira_dyld_offset_to_vmaddr(maps, 1u, 0x1234ULL, &tr_vm) != KIRA_DYLD_OK ||
        tr_vm != 0x180001234ULL) {
        return -30;
    }
    if (kira_dyld_vmaddr_to_offset(maps, 1u, 0x180001234ULL, &tr_off) != KIRA_DYLD_OK ||
        tr_off != 0x1234ULL) {
        return -31;
    }
    if (kira_dyld_translate_range_to_vmaddr(maps, 1u, 0xFF000ULL, 0x1000ULL, &tr_vm) != KIRA_DYLD_OK ||
        tr_vm != 0x1800FF000ULL) {
        return -32;
    }
    if (kira_dyld_translate_range_to_vmaddr(maps, 1u, 0xFF000ULL, 0x1001ULL, &tr_vm) != KIRA_DYLD_ERR_NOT_FOUND ||
        kira_dyld_translate_range_to_vmaddr(maps, 1u, UINT64_MAX - 8ULL, 16ULL, &tr_vm) != KIRA_DYLD_ERR_BOUNDS) {
        return -33;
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

    /* SlideInfo v2 and v3 header validation */
    uint8_t sbuf[256];
    memset(sbuf, 0, sizeof(sbuf));
    kira_dyld_slide_mapping_t sm_local = smaps[0];
    sm_local.slide_info_off = 64u;
    sm_local.slide_info_size = 64u;
    put_le32(sbuf + 64u + 0u, 2u);
    put_le32(sbuf + 64u + 4u, 4096u);
    put_le32(sbuf + 64u + 8u, 40u);
    put_le32(sbuf + 64u + 12u, 4u);
    put_le64(sbuf + 64u + 24u, 0xFFFF000000000000ULL);
    put_le64(sbuf + 64u + 32u, 0x180000000ULL);
    kira_dyld_slide_info_t sinfo;
    if (kira_dyld_parse_slide_info(sbuf, sizeof(sbuf), &sm_local, &sinfo) != KIRA_DYLD_OK ||
        sinfo.version != 2u || sinfo.page_size != 4096u || sinfo.page_starts_count != 4u) {
        return -34;
    }
    put_le32(sbuf + 64u + 4u, 3000u); /* invalid non-power-of-two page size */
    if (kira_dyld_parse_slide_info(sbuf, sizeof(sbuf), &sm_local, &sinfo) != KIRA_DYLD_ERR_BOUNDS) {
        return -35;
    }
    put_le32(sbuf + 64u + 0u, 3u);
    put_le32(sbuf + 64u + 4u, 16384u);
    put_le32(sbuf + 64u + 8u, 8u);
    put_le64(sbuf + 64u + 16u, 0x180000000ULL);
    if (kira_dyld_parse_slide_info(sbuf, sizeof(sbuf), &sm_local, &sinfo) != KIRA_DYLD_OK ||
        sinfo.version != 3u || sinfo.page_size != 16384u || sinfo.page_starts_count != 8u) {
        return -36;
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
    put_le64(ext + 0x280u + 16u, UINT64_MAX - 0x1000ULL);
    if (kira_dyld_parse_subcaches(ext, sizeof(ext), &hdr, &subtab) != KIRA_DYLD_ERR_BOUNDS) {
        return -41;
    }

    /* Unbounded >32 mappings, >4 MiB image index, and >2 MiB HugePage multi-subcache arena test */
    const uint32_t big_maps = 64u;
    const uint32_t big_images = 150000u;  /* 150000 * sizeof(image_entry) = 4.8 MB (> 4 MiB) */
    const uint32_t big_subcaches = 40000u; /* 40000 * sizeof(subcache_entry) > 2 MiB */
    const size_t big_map_off = DYLD_WATERMARK_SUBCACHE_V1;
    const size_t big_img_off = big_map_off + (size_t)big_maps * DYLD_MAPPING_ENTRY_SIZE;
    const size_t big_sub_off = big_img_off + (size_t)big_images * DYLD_IMAGE_ENTRY_SIZE;
    const size_t big_str_off = big_sub_off + (size_t)big_subcaches * DYLD_SUBCACHE_V1_ENTRY_SIZE;
    const char *big_lib = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    const size_t big_lib_len = strlen(big_lib) + 1u;
    const size_t big_len = big_str_off + big_lib_len;

    kira_huge_buf_t big_buf = {0};
    if (!kira_huge_alloc(big_len, true, &big_buf)) {
        return -26;
    }
    uint8_t *big = (uint8_t *)big_buf.ptr;
    memcpy(big, "dyld_v1  arm64e", 15u);
    put_le32(big + DYLD_OFF_MAP_OFFSET, (uint32_t)big_map_off);
    put_le32(big + DYLD_OFF_MAP_COUNT, big_maps);
    put_le32(big + DYLD_OFF_IMG_OFFSET, (uint32_t)big_img_off);
    put_le32(big + DYLD_OFF_IMG_COUNT, big_images);
    put_le64(big + DYLD_OFF_BASE_ADDR, 0x180000000ULL);
    put_le32(big + DYLD_OFF_SUBCACHE_OFF, (uint32_t)big_sub_off);
    put_le32(big + DYLD_OFF_SUBCACHE_CNT, big_subcaches);

    for (uint32_t i = 0; i < big_maps; i++) {
        uint8_t *mp = big + big_map_off + (size_t)i * DYLD_MAPPING_ENTRY_SIZE;
        put_le64(mp + 0u, 0x180000000ULL + (uint64_t)i * 0x100000ULL);
        put_le64(mp + 8u, 0x10000ULL);
        put_le64(mp + 16u, (uint64_t)i * 0x10000ULL);
        put_le32(mp + 24u, 5u);
        put_le32(mp + 28u, 5u);
    }
    memcpy(big + big_str_off, big_lib, big_lib_len);
    for (uint32_t i = 0; i < big_images; i++) {
        uint8_t *ip = big + big_img_off + (size_t)i * DYLD_IMAGE_ENTRY_SIZE;
        put_le64(ip + 0u, 0x180000000ULL + (uint64_t)i * 0x1000ULL);
        put_le32(ip + 24u, (uint32_t)big_str_off);
    }
    for (uint32_t i = 0; i < big_subcaches; i++) {
        uint8_t *sp = big + big_sub_off + (size_t)i * DYLD_SUBCACHE_V1_ENTRY_SIZE;
        sp[0] = (uint8_t)((i & 0xFFu) | 1u);
        put_le64(sp + 16u, (uint64_t)(i + 1u) * 0x100000ULL);
    }

    kira_dyld_cache_index_t idx = {0};
    if (kira_dyld_build_index(big, big_len, KIRA_DYLD_PARSE_STRICT_WX, &idx) != KIRA_DYLD_OK ||
        idx.mapping_count != big_maps ||
        idx.image_count != big_images ||
        idx.subcaches.count != big_subcaches) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -27;
    }
    if (kira_dyld_index_find_image(big, big_len, &idx, big_lib, &vm_addr) != KIRA_DYLD_OK ||
        vm_addr != 0x180000000ULL) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -28;
    }
    if (kira_dyld_index_find_image(big, big_len, &idx, "/usr/lib/libNotInCache.dylib", &vm_addr) != KIRA_DYLD_ERR_NOT_FOUND ||
        vm_addr != 0ULL) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -38;
    }
    kira_truss_apple_proof_t proof;
    if (kira_dyld_cache_emit_proof(&idx, (uint64_t)KIRA_DYLD_PARSE_STRICT_WX, &proof) != KIRA_DYLD_OK ||
        kira_dyld_cache_verify_proof(&idx, &proof) != KIRA_DYLD_OK) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -39;
    }
    proof.digest_lo ^= 1ULL;
    if (kira_dyld_cache_verify_proof(&idx, &proof) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -40;
    }
    if (kira_dyld_index_offset_to_vmaddr(&idx, 0x1F0100ULL, &tr_vm) != KIRA_DYLD_OK ||
        tr_vm != 0x181F00100ULL ||
        kira_dyld_index_vmaddr_to_offset(&idx, 0x181F00100ULL, &tr_off) != KIRA_DYLD_OK ||
        tr_off != 0x1F0100ULL) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -37;
    }
    if (kira_dyld_resolve_subcache_vm_arena(&idx.hdr, &idx.subcaches,
                                            0x180000000ULL + 39999ULL * 0x100000ULL + 0x1234ULL,
                                            &sc_idx, &rel_off) != KIRA_DYLD_OK ||
        sc_idx != 39998 || rel_off != 0x1234ULL) {
        kira_dyld_free_index(&idx);
        kira_huge_free(&big_buf);
        return -29;
    }
    kira_dyld_free_index(&idx);
    kira_huge_free(&big_buf);

    /* Bad magic must fail closed */
    img[0] = 'X';
    if (kira_dyld_parse_header(img, sizeof(img), &hdr, maps, 4u) != KIRA_DYLD_ERR_MAGIC) {
        return -22;
    }
    if (kira_dyld_cache_int8_anomaly_score(0U, 0U, 0U, 0U) != 0U ||
        kira_dyld_cache_int8_anomaly_score(1U, 1U, 1U, 1U) == 0U ||
        kira_dyld_cache_int8_anomaly_score(50U, 50U, 50U, 50U) != 127U) {
        return -23;
    }

    /* Multi-GiB (>4 MiB) mapping bounds, sorted disjointness, and overlap rejection */
    const uint64_t cache_8g = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    const uint64_t off_4g   = 4ULL * 1024ULL * 1024ULL * 1024ULL;
    const uint64_t off_6g   = 6ULL * 1024ULL * 1024ULL * 1024ULL;
    kira_dyld_mapping_t mg_maps[2];
    memset(mg_maps, 0, sizeof(mg_maps));
    mg_maps[0].address     = 0x200000000ULL;
    mg_maps[0].size        = 0x04000000ULL; /* 64 MiB */
    mg_maps[0].file_offset = off_6g;
    mg_maps[0].max_prot    = 5u;
    mg_maps[0].init_prot   = 5u;
    mg_maps[1].address     = 0x180000000ULL;
    mg_maps[1].size        = 0x08000000ULL; /* 128 MiB */
    mg_maps[1].file_offset = off_4g;
    mg_maps[1].max_prot    = 1u;
    mg_maps[1].init_prot   = 1u;
    if (kira_dyld_validate_mapping_table_bounds(mg_maps, 2u, cache_8g) != KIRA_DYLD_OK) {
        return -42;
    }
    /* Negative: VM range overlap */
    mg_maps[0].address = 0x184000000ULL;
    if (kira_dyld_validate_mapping_table_bounds(mg_maps, 2u, cache_8g) != KIRA_DYLD_ERR_OVERLAP) {
        return -43;
    }
    /* Negative: file-offset overlap with disjoint VM ranges */
    mg_maps[0].address     = 0x200000000ULL;
    mg_maps[0].file_offset = off_4g + 0x02000000ULL;
    if (kira_dyld_validate_mapping_table_bounds(mg_maps, 2u, cache_8g) != KIRA_DYLD_ERR_OVERLAP) {
        return -44;
    }
    /* Negative: mapping exceeds cache_file_size or overflows uint64_t */
    mg_maps[0].file_offset = cache_8g - 0x01000000ULL;
    if (kira_dyld_validate_mapping_table_bounds(mg_maps, 2u, cache_8g) != KIRA_DYLD_ERR_BOUNDS) {
        return -45;
    }

    /* Multi-GiB image-list bounds and overlap rejection */
    if (kira_dyld_validate_image_list_bounds(off_6g, 1024u, off_4g, 64u, cache_8g) != KIRA_DYLD_OK ||
        kira_dyld_validate_image_list_bounds(off_4g + 64u, 16u, off_4g, 64u, cache_8g) != KIRA_DYLD_ERR_OVERLAP ||
        kira_dyld_validate_image_list_bounds(cache_8g - 16u, 1u, off_4g, 64u, cache_8g) != KIRA_DYLD_ERR_BOUNDS) {
        return -46;
    }

    /* 2 MiB HugePage extent validator using kira_huge_align_up */
    uint64_t aligned_end = 0u;
    if (kira_dyld_validate_hugepage_extent(off_4g, 0x00201000ULL, cache_8g, &aligned_end) != KIRA_DYLD_OK ||
        aligned_end != off_4g + 0x00400000ULL ||
        kira_dyld_validate_hugepage_extent(off_4g + 4096ULL, 0x00200000ULL, cache_8g, &aligned_end) != KIRA_DYLD_ERR_BOUNDS ||
        kira_dyld_validate_hugepage_extent(off_4g, 0u, cache_8g, &aligned_end) != KIRA_DYLD_ERR_BOUNDS ||
        kira_dyld_validate_hugepage_extent(cache_8g - 0x00200000ULL, 0x00201000ULL, cache_8g, &aligned_end) != KIRA_DYLD_ERR_BOUNDS) {
        return -47;
    }

    /* Integer-only hotness/eviction score monotonicity and clamping */
    uint32_t s_hot_rx  = kira_dyld_mapping_hotness_score(40u, 2u, VM_PROT_EXEC, 0x00200000ULL);
    uint32_t s_cold_rw = kira_dyld_mapping_hotness_score(2u, 40u, VM_PROT_WRITE, 0x08000000ULL);
    uint32_t s_max     = kira_dyld_mapping_hotness_score(1000u, 0u, VM_PROT_EXEC, 0x00100000ULL);
    if (s_hot_rx <= s_cold_rw || s_cold_rw != 0u || s_max > 1000u) {
        return -48;
    }

    /* CRC32C (Castagnoli) standard check vector: "123456789" -> 0xE3069283 */
    static const uint8_t crc_vec[9] = { '1','2','3','4','5','6','7','8','9' };
    if (kira_dyld_crc32c(crc_vec, sizeof(crc_vec)) != 0xE3069283u) {
        return -49;
    }

    /* Strict W^X: init_prot granting bits absent from max_prot must fail closed */
    uint8_t esc[256];
    memset(esc, 0, sizeof(esc));
    memcpy(esc, "dyld_v1  arm64e", 15u);
    put_le32(esc + DYLD_OFF_MAP_OFFSET, 64u);
    put_le32(esc + DYLD_OFF_MAP_COUNT, 1u);
    put_le64(esc + DYLD_OFF_BASE_ADDR, 0x180000000ULL);
    put_le64(esc + 64u + 0u, 0x180000000ULL);
    put_le64(esc + 64u + 8u, 0x10000ULL);
    put_le32(esc + 64u + 24u, 1u); /* max_prot = R */
    put_le32(esc + 64u + 28u, 5u); /* init_prot = R|X (escalates max_prot) */
    if (kira_dyld_parse_header_ex(esc, sizeof(esc), KIRA_DYLD_PARSE_STRICT_WX, &hdr, maps, 4u) != KIRA_DYLD_ERR_WX_VIOLATION) {
        return -50;
    }

    /* Proof CRC32C tamper detection (both crc32c flip and mapping mutation) */
    put_le32(esc + 64u + 24u, 5u);
    put_le32(esc + 64u + 28u, 5u);
    kira_dyld_cache_index_t esc_idx = {0};
    if (kira_dyld_build_index(esc, sizeof(esc), KIRA_DYLD_PARSE_STRICT_WX, &esc_idx) != KIRA_DYLD_OK) {
        return -51;
    }
    kira_truss_apple_proof_t esc_proof;
    if (kira_dyld_cache_emit_proof(&esc_idx, (uint64_t)KIRA_DYLD_PARSE_STRICT_WX, &esc_proof) != KIRA_DYLD_OK ||
        kira_dyld_cache_verify_proof(&esc_idx, &esc_proof) != KIRA_DYLD_OK) {
        kira_dyld_free_index(&esc_idx);
        return -52;
    }
    esc_proof.crc32c ^= 0x1u;
    if (kira_dyld_cache_verify_proof(&esc_idx, &esc_proof) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_free_index(&esc_idx);
        return -53;
    }
    esc_proof.crc32c ^= 0x1u;
    esc_idx.mappings[0].init_prot ^= 0x2u;
    if (kira_dyld_cache_verify_proof(&esc_idx, &esc_proof) != KIRA_DYLD_ERR_BOUNDS) {
        kira_dyld_free_index(&esc_idx);
        return -54;
    }
    kira_dyld_free_index(&esc_idx);

    /* Strict image path validation: distinct OK, dup offset, dup content, alias/cycle, control byte */
    uint8_t ubuf[512];
    memset(ubuf, 0, sizeof(ubuf));
    memcpy(ubuf, "dyld_v1  arm64e", 15u);
    put_le32(ubuf + DYLD_OFF_MAP_OFFSET, 64u);
    put_le32(ubuf + DYLD_OFF_MAP_COUNT, 1u);
    put_le32(ubuf + DYLD_OFF_IMG_OFFSET, 128u);
    put_le32(ubuf + DYLD_OFF_IMG_COUNT, 2u);
    put_le64(ubuf + DYLD_OFF_BASE_ADDR, 0x180000000ULL);
    put_le64(ubuf + 64u + 0u, 0x180000000ULL);
    put_le64(ubuf + 64u + 8u, 0x20000ULL);
    put_le32(ubuf + 64u + 24u, 5u);
    put_le32(ubuf + 64u + 28u, 5u);
    const char *u0 = "/usr/lib/a.dylib";
    const char *u1 = "/usr/lib/b.dylib";
    memcpy(ubuf + 256u, u0, strlen(u0) + 1u);
    memcpy(ubuf + 320u, u1, strlen(u1) + 1u);
    put_le64(ubuf + 128u + 0u, 0x180001000ULL);
    put_le32(ubuf + 128u + 24u, 256u);
    put_le64(ubuf + 160u + 0u, 0x180002000ULL);
    put_le32(ubuf + 160u + 24u, 320u);
    kira_dyld_header_t uhdr;
    if (kira_dyld_parse_header(ubuf, sizeof(ubuf), &uhdr, maps, 4u) != KIRA_DYLD_OK ||
        kira_dyld_validate_image_paths_strict(ubuf, sizeof(ubuf), &uhdr) != KIRA_DYLD_OK) {
        return -55;
    }
    /* Duplicate path string content at different offset */
    memcpy(ubuf + 320u, u0, strlen(u0) + 1u);
    if (kira_dyld_validate_image_paths_strict(ubuf, sizeof(ubuf), &uhdr) != KIRA_DYLD_ERR_OVERLAP) {
        return -56;
    }
    /* Duplicate path offset */
    put_le32(ubuf + 160u + 24u, 256u);
    if (kira_dyld_validate_image_paths_strict(ubuf, sizeof(ubuf), &uhdr) != KIRA_DYLD_ERR_OVERLAP) {
        return -57;
    }
    /* Path aliasing image entry table (cycle guard) */
    memcpy(ubuf + 320u, u1, strlen(u1) + 1u);
    ubuf[140u] = 'X';
    put_le32(ubuf + 160u + 24u, 140u);
    if (kira_dyld_validate_image_paths_strict(ubuf, sizeof(ubuf), &uhdr) != KIRA_DYLD_ERR_OVERLAP) {
        return -58;
    }
    ubuf[140u] = 0u;
    /* Control character in image path */
    put_le32(ubuf + 160u + 24u, 320u);
    ubuf[322u] = '\n';
    if (kira_dyld_validate_image_paths_strict(ubuf, sizeof(ubuf), &uhdr) != KIRA_DYLD_ERR_BOUNDS) {
        return -59;
    }

    /* kira_dyld_find_image must reject control bytes and image-table path aliasing */
    if (kira_dyld_find_image(ubuf, sizeof(ubuf), &uhdr, "/usr/lib/absent.dylib", &vm_addr) != KIRA_DYLD_ERR_BOUNDS) {
        return -60;
    }
    ubuf[322u] = 's';
    ubuf[140u] = 'X';
    put_le32(ubuf + 160u + 24u, 140u);
    if (kira_dyld_find_image(ubuf, sizeof(ubuf), &uhdr, "/usr/lib/absent.dylib", &vm_addr) != KIRA_DYLD_ERR_OVERLAP) {
        return -61;
    }
    ubuf[140u] = 0u;
    memcpy(ubuf + 320u, u1, strlen(u1) + 1u);
    put_le32(ubuf + 160u + 24u, 320u);
    if (kira_dyld_find_image(ubuf, sizeof(ubuf), &uhdr, u1, &vm_addr) != KIRA_DYLD_OK ||
        vm_addr != 0x180002000ULL) {
        return -62;
    }

    /* Slide mapping whose slide_info overlaps the slide-mapping table or overflows must fail closed */
    uint8_t slb[256];
    memset(slb, 0, sizeof(slb));
    kira_dyld_header_t slh;
    memset(&slh, 0, sizeof(slh));
    slh.arch = KIRA_DYLD_ARCH_ARM64E;
    slh.mapping_with_slide_offset = 64u;
    slh.mapping_with_slide_count  = 1u;
    put_le64(slb + 64u + 0u,  0x180000000ULL);
    put_le64(slb + 64u + 8u,  0x10000ULL);
    put_le64(slb + 64u + 16u, 0x0ULL);
    put_le64(slb + 64u + 24u, 80u);   /* overlaps slide-mapping table [64, 120) */
    put_le64(slb + 64u + 32u, 32u);
    put_le32(slb + 64u + 48u, 5u);
    put_le32(slb + 64u + 52u, 5u);
    kira_dyld_slide_mapping_t sl_out[1];
    uint32_t sl_cnt = 0u;
    if (kira_dyld_parse_slide_mappings(slb, sizeof(slb), &slh, KIRA_DYLD_PARSE_STRICT_WX,
                                       sl_out, 1u, &sl_cnt) != KIRA_DYLD_ERR_OVERLAP) {
        return -63;
    }
    put_le64(slb + 64u + 24u, UINT64_MAX - 16ULL);
    if (kira_dyld_parse_slide_mappings(slb, sizeof(slb), &slh, KIRA_DYLD_PARSE_STRICT_WX,
                                       sl_out, 1u, &sl_cnt) != KIRA_DYLD_ERR_BOUNDS) {
        return -64;
    }

    /* 2 MiB HugePage tier arena allocation with > 4 MiB request (no 4 MiB cap) */
    const size_t slab_5m = (size_t)5u * 1024u * 1024u;
    kira_huge_buf_t slab_arena = {0};
    if (kira_dyld_alloc_tier_arena(slab_5m, false, &slab_arena) != KIRA_DYLD_OK ||
        !kira_huge_truss_buf_valid(&slab_arena, slab_5m)) {
        kira_huge_free(&slab_arena);
        return -65;
    }
    kira_huge_free(&slab_arena);

    return 0;
}
