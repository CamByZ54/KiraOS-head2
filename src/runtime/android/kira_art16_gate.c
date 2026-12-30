/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Kira-ART16Gate Implementation
 * Android 15-17 16 KiB ELF/RELRO + APK .so + .dm/.vdex/.odex + gbm_gralloc Gate
 *
 * Pure ISO C11, 0 B static .bss, 2 MiB MADV_HUGEPAGE arenas for scan tables
 * and large payloads, unbounded payload sizing, overflow-checked.
 */

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_art16_gate.h"

#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/*
 * Contract: kira_art16_gate_module
 *   requires:   non-NULL ELF/APK/.dm/.vdex/.odex buffer and valid bounds.
 *   ensures:    verifies 16 KiB page alignment (p_align >= 16384), full p_align
 *               congruence, cross-segment 16 KiB non-overlap, hardened RELRO
 *               bounds, APK .so 16 KiB alignment, and .dm/.vdex/.odex headers.
 *   terminates: bounded by program header count, section count, and ZIP length.
 *   effects:    writes output gate result or caller-owned scan table (0 B .bss).
 */

/* Clean-room ELF64 constants (no <elf.h> dependency) */
#define KIRA_ELF64_HDR_SIZE    64U
#define KIRA_ELF64_PHDR_MIN    56U
#define KIRA_ELF_CLASS_64      2U
#define KIRA_ELF_DATA_LSB      1U
#define KIRA_ELF_VER_CURRENT   1U
#define KIRA_PT_LOAD           1U
#define KIRA_PT_GNU_STACK      0x6474E551U
#define KIRA_PT_GNU_RELRO      0x6474E552U
#define KIRA_PF_X              1U
#define KIRA_PF_W              2U
#define KIRA_PF_R              4U

_Static_assert((size_t)KIRA_ART16_MAX_PHNUM * sizeof(uint64_t) * 2U < KIRA_ART16_STACK_FRAME_LIMIT,
               "ELF64 program header stack arrays must remain below 64 KiB");
_Static_assert(sizeof(kira_art16_lsm_event_t) + sizeof(kira_art16_lsm_verdict_t) < 256U,
               "LSM syscall guard stack structs must remain compact");

/* Clean-room ZIP Local File Header constants */
#define KIRA_ZIP_LFH_MAGIC     0x04034B50U
#define KIRA_ZIP_LFH_SIZE      30U
#define KIRA_ZIP_METHOD_STORED 0U
#define KIRA_ZIP_METHOD_DEFLAT 8U
#define KIRA_ZIP_FLAG_DATA_DSC 0x0008U

/* Clean-room ART VDEX / OAT / DEX constants */
#define KIRA_VDEX_SEC_CHECKSUM 0U
#define KIRA_VDEX_SEC_DEX      1U
#define KIRA_ART_ISA_MIN       1U
#define KIRA_ART_ISA_MAX       6U
#define KIRA_DEX_HEADER_SIZE   0x70U
#define KIRA_DEX_ENDIAN_TAG    0x12345678U
#define KIRA_DEX_VER_MIN       35U
#define KIRA_DEX_VER_MAX       41U
#define KIRA_DEX_STR_ID_SIZE   4U
#define KIRA_DEX_TYPE_ID_SIZE  4U
#define KIRA_DEX_PROTO_ID_SIZE 12U
#define KIRA_DEX_FIELD_ID_SIZE 8U
#define KIRA_DEX_METH_ID_SIZE  8U
#define KIRA_DEX_CLASS_DEF_SZ  32U

/*
 * Contract: art16_open_nofollow_ro
 *   requires:   path != NULL and non-empty NUL-terminated filesystem path.
 *   ensures:    rejects "..", '\\', and ASCII control chars; opens path
 *               read-only with O_NOFOLLOW (failing closed if unavailable),
 *               O_CLOEXEC, and O_NONBLOCK when defined; verifies regular file
 *               via fstat, or returns -1 on any validation/security failure.
 *   terminates: O(strlen(path)) scan + O(1) syscall bound.
 *   effects:    none on failure; returns an open read-only fd on success.
 */
static int art16_open_nofollow_ro(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    const char *seg = path;
    for (const char *p = path; ; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '\0' || c == '/') {
            if ((size_t)(p - seg) == 2U && seg[0] == '.' && seg[1] == '.') {
                return -1;
            }
            if (c == '\0') {
                break;
            }
            seg = p + 1;
            continue;
        }
        if (c == '\\' || c < 0x20U || c == 0x7FU) {
            return -1;
        }
    }
#if (defined(__unix__) || defined(__APPLE__)) && defined(O_NOFOLLOW)
    int flags = O_RDONLY | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    int fd = open(path, flags);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -1;
    }
    return fd;
#else
    (void)path;
    return -1;
#endif
}

/*
 * Contract: art16_rd16le
 *   requires:   p != NULL and at least 2 readable bytes at p.
 *   ensures:    returns little-endian uint16_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint16_t art16_rd16le(const uint8_t *p) {
    if (p == NULL) {
        return 0U;
    }
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: art16_rd32le
 *   requires:   p != NULL and at least 4 readable bytes at p.
 *   ensures:    returns little-endian uint32_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t art16_rd32le(const uint8_t *p) {
    if (p == NULL) {
        return 0U;
    }
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: art16_rd64le
 *   requires:   p != NULL and at least 8 readable bytes at p.
 *   ensures:    returns little-endian uint64_t without unaligned cast.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint64_t art16_rd64le(const uint8_t *p) {
    if (p == NULL) {
        return 0ULL;
    }
    return (uint64_t)art16_rd32le(p) | ((uint64_t)art16_rd32le(p + 4) << 32);
}

/*
 * Contract: art16_wr16le
 *   requires:   p != NULL and at least 2 writable bytes at p.
 *   ensures:    writes v in little-endian byte order to p[0..1].
 *   terminates: O(1).
 *   effects:    writes p[0..1].
 */
static void art16_wr16le(uint8_t *p, uint16_t v) {
    if (p == NULL) {
        return;
    }
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: art16_wr32le
 *   requires:   p != NULL and at least 4 writable bytes at p.
 *   ensures:    writes v in little-endian byte order to p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void art16_wr32le(uint8_t *p, uint32_t v) {
    if (p == NULL) {
        return;
    }
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: art16_wr64le
 *   requires:   p != NULL and at least 8 writable bytes at p.
 *   ensures:    writes v in little-endian byte order to p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void art16_wr64le(uint8_t *p, uint64_t v) {
    if (p == NULL) {
        return;
    }
    art16_wr32le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    art16_wr32le(p + 4, (uint32_t)(v >> 32));
}

/*
 * Contract: art16_is_pow2_u64
 *   requires:   none.
 *   ensures:    returns true iff v != 0 and v is an exact power of two.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool art16_is_pow2_u64(uint64_t v) {
    return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

/*
 * Contract: art16_parse_ascii_ver3
 *   requires:   p != NULL with at least 4 readable bytes, out_num != NULL.
 *   ensures:    returns true iff p[0..2] are ASCII digits '0'..'9' and p[3] == 0,
 *               storing the parsed integer in *out_num.
 *   terminates: O(1).
 *   effects:    writes *out_num on success.
 */
static bool art16_parse_ascii_ver3(const uint8_t *p, uint32_t *out_num) {
    if (p == NULL || out_num == NULL) {
        return false;
    }
    if (p[3] != 0U) {
        return false;
    }
    uint32_t val = 0U;
    for (size_t i = 0U; i < 3U; ++i) {
        if (p[i] < (uint8_t)'0' || p[i] > (uint8_t)'9') {
            return false;
        }
        val = val * 10U + (uint32_t)(p[i] - (uint8_t)'0');
    }
    *out_num = val;
    return true;
}

/*
 * Contract: kira_art16_crc32
 *   requires:   data != NULL when len > 0 (returns 0 if data == NULL).
 *   ensures:    returns standard IEEE 802.3 CRC32 over data[0..len).
 *   terminates: O(len).
 *   effects:    none (pure, 0 B .bss).
 */
uint32_t kira_art16_crc32(const uint8_t *data, size_t len) {
    static const uint32_t crc32_tbl[256] = {
        0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU, 0x076DC419U, 0x706AF48FU, 0xE963A535U, 0x9E6495A3U,
        0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U, 0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U,
        0x1DB71064U, 0x6AB020F2U, 0xF3B97148U, 0x84BE41DEU, 0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
        0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU, 0x14015C4FU, 0x63066CD9U, 0xFA0F3D63U, 0x8D080DF5U,
        0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U, 0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU,
        0x35B5A8FAU, 0x42B2986CU, 0xDBBBC9D6U, 0xACBCF940U, 0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
        0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U, 0x21B4F4B5U, 0x56B3C423U, 0xCFBA9599U, 0xB8BDA50FU,
        0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U, 0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU,
        0x76DC4190U, 0x01DB7106U, 0x98D220BCU, 0xEFD5102AU, 0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
        0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U, 0x7F6A0DBBU, 0x086D3D2DU, 0x91646C97U, 0xE6635C01U,
        0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU, 0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U,
        0x65B0D9C6U, 0x12B7E950U, 0x8BBEB8EAU, 0xFCB9887CU, 0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
        0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U, 0x4ADFA541U, 0x3DD895D7U, 0xA4D1C46DU, 0xD3D6F4FBU,
        0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U, 0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U,
        0x5005713CU, 0x270241AAU, 0xBE0B1010U, 0xC90C2086U, 0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
        0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U, 0x59B33D17U, 0x2EB40D81U, 0xB7BD5C3BU, 0xC0BA6CADU,
        0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU, 0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U,
        0xE3630B12U, 0x94643B84U, 0x0D6D6A3EU, 0x7A6A5AA8U, 0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
        0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU, 0xF762575DU, 0x806567CBU, 0x196C3671U, 0x6E6B06E7U,
        0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU, 0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U,
        0xD6D6A3E8U, 0xA1D1937EU, 0x38D8C2C4U, 0x4FDFF252U, 0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
        0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U, 0xDF60EFC3U, 0xA867DF55U, 0x316E8EEFU, 0x4669BE79U,
        0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U, 0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU,
        0xC5BA3BBEU, 0xB2BD0B28U, 0x2BB45A92U, 0x5CB36A04U, 0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
        0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU, 0x9C0906A9U, 0xEB0E363FU, 0x72076785U, 0x05005713U,
        0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U, 0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U,
        0x86D3D2D4U, 0xF1D4E242U, 0x68DDB3F8U, 0x1FDA836EU, 0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
        0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU, 0x8F659EFFU, 0xF862AE69U, 0x616BFFD3U, 0x166CCF45U,
        0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U, 0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU,
        0xAED16A4AU, 0xD9D65ADCU, 0x40DF0B66U, 0x37D83BF0U, 0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
        0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U, 0xBAD03605U, 0xCDD70693U, 0x54DE5729U, 0x23D967BFU,
        0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U, 0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
    };
    uint32_t crc = 0xFFFFFFFFU;
    if (data == NULL) {
        return 0U;
    }
    for (size_t i = 0U; i < len; ++i) {
        crc = (crc >> 8) ^ crc32_tbl[(crc ^ (uint32_t)data[i]) & 0xFFU];
    }
    return ~crc;
}

/*
 * Contract: art16_is_safe_zip_name
 *   requires:   name != NULL when name_len > 0.
 *   ensures:    returns true iff name_len in [1, 256], non-absolute, no control
 *               chars or backslashes, and no ".." path traversal segments.
 *   terminates: O(name_len), bounded by 256.
 *   effects:    none (pure).
 */
static bool art16_is_safe_zip_name(const uint8_t *name, size_t name_len) {
    if (name == NULL || name_len == 0U || name_len > 256U) {
        return false;
    }
    if (name[0] == (uint8_t)'/' || name[0] == (uint8_t)'\\') {
        return false;
    }
    if (name_len >= 2U &&
        (((name[0] >= (uint8_t)'A' && name[0] <= (uint8_t)'Z') ||
          (name[0] >= (uint8_t)'a' && name[0] <= (uint8_t)'z')) &&
         name[1] == (uint8_t)':')) {
        return false;
    }
    for (size_t i = 0U; i < name_len; ++i) {
        uint8_t c = name[i];
        if (c == 0U || c == (uint8_t)'\\' || c < 0x20U || c == 0x7FU) {
            return false;
        }
        if (c == (uint8_t)'/' && i + 1U < name_len && name[i + 1U] == (uint8_t)'/') {
            return false;
        }
        if (c == (uint8_t)'.') {
            if (i + 1U < name_len && name[i + 1U] == (uint8_t)'.') {
                bool prev_sep = (i == 0U || name[i - 1U] == (uint8_t)'/');
                bool next_sep = (i + 2U == name_len || name[i + 2U] == (uint8_t)'/');
                if (prev_sep && next_sep) {
                    return false;
                }
            }
            bool seg_start = (i == 0U || name[i - 1U] == (uint8_t)'/');
            bool seg_end = (i + 1U == name_len || name[i + 1U] == (uint8_t)'/');
            if (seg_start && seg_end) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: art16_suffix_eq
 *   requires:   s != NULL when slen > 0; lit != NULL with at least llen bytes.
 *   ensures:    returns true iff slen >= llen and tail of s matches lit[0..llen).
 *   terminates: O(llen).
 *   effects:    none (pure).
 */
static bool art16_suffix_eq(const uint8_t *s, size_t slen, const char *lit, size_t llen) {
    if (s == NULL || lit == NULL || slen < llen) {
        return false;
    }
    const uint8_t *tail = s + (slen - llen);
    for (size_t i = 0U; i < llen; ++i) {
        if (tail[i] != (uint8_t)lit[i]) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: art16_valid_prof_magic
 *   requires:   buf != NULL when len > 0.
 *   ensures:    returns true iff len >= 8 and buf[0..7] matches ART profile
 *               magic "pro\0" + version "009\0" / "010\0" / "015\0".
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool art16_valid_prof_magic(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 8U) {
        return false;
    }
    if (buf[0] != (uint8_t)'p' || buf[1] != (uint8_t)'r' ||
        buf[2] != (uint8_t)'o' || buf[3] != 0U) {
        return false;
    }
    if (buf[7] != 0U) {
        return false;
    }
    /* Accept ART binary profile versions: 009 (O/P), 010 (P/Baseline), 015 (Android 12-17) */
    if (buf[4] == (uint8_t)'0' && buf[5] == (uint8_t)'1' && buf[6] == (uint8_t)'5') {
        return true;
    }
    if (buf[4] == (uint8_t)'0' && buf[5] == (uint8_t)'1' && buf[6] == (uint8_t)'0') {
        return true;
    }
    if (buf[4] == (uint8_t)'0' && buf[5] == (uint8_t)'0' && buf[6] == (uint8_t)'9') {
        return true;
    }
    return false;
}

/*
 * Contract: art16_scan_table_push
 *   requires:   table != NULL, table->entries != NULL, table->capacity > 0.
 *   ensures:    appends entry to *table if table->count < table->capacity;
 *               returns true iff appended.
 *   terminates: O(1).
 *   effects:    mutates table->entries[table->count] and increments table->count.
 */
static bool art16_scan_table_push(kira_art16_scan_table_t *table,
                                  const kira_art16_scan_entry_t *entry) {
    if (table == NULL || entry == NULL || table->entries == NULL) {
        return false;
    }
    if (table->count >= table->capacity) {
        return false;
    }
    table->entries[table->count] = *entry;
    table->count++;
    return true;
}

/*
 * Contract: art16_buf_is_2m_16k_tiered
 *   requires:   buf may be NULL; min_bytes >= 0.
 *   ensures:    returns true iff buf passes kira_huge_truss_buf_valid(buf, min_bytes),
 *               is backed by an mmap region >= KIRA_HUGEPAGE_SIZE (2 MiB) selecting
 *               KIRA_HUGE_TIER_2M, and is aligned to both 2 MiB and 16 KiB boundaries.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss).
 */
static bool art16_buf_is_2m_16k_tiered(const kira_huge_buf_t *buf, size_t min_bytes) {
    if (!kira_huge_truss_buf_valid(buf, min_bytes)) {
        return false;
    }
    if (buf->mapped_len < KIRA_HUGEPAGE_SIZE) {
        return false;
    }
    if (kira_huge_select_tier(buf->mapped_len) != KIRA_HUGE_TIER_2M) {
        return false;
    }
    return kira_huge_truss_is_aligned(buf->ptr, KIRA_HUGEPAGE_SIZE) &&
           kira_huge_truss_is_aligned(buf->ptr, (size_t)KIRA_ART16_PAGE_SIZE);
}

/*
 * Contract: art16_sat_add_score
 *   requires:   none.
 *   ensures:    returns (base + delta) saturated to [0, 127] without signed
 *               overflow (0 float, 0 B .bss).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int32_t art16_sat_add_score(int32_t base, int32_t delta) {
    if (base <= 0) {
        base = 0;
    } else if (base >= 127) {
        return 127;
    }
    if (delta <= 0) {
        return (delta < -base) ? 0 : (base + delta);
    }
    if (delta > 127 - base) {
        return 127;
    }
    return base + delta;
}

/*
 * Contract: art16_huge_latency_risk_i8
 *   requires:   buf may be NULL; min_bytes >= 0.
 *   ensures:    returns 0-float INT8 TLB/alignment latency risk score in [0, 127]:
 *               127 (fail-closed) if buf is NULL or fails truss validation;
 *               +48 if not 16 KiB-aligned; +32 if min_bytes >= 2 MiB and not
 *               2 MiB-tiered mmap; +16 if min_bytes >= 2 MiB and MADV_HUGEPAGE
 *               advisory did not succeed.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
static int8_t art16_huge_latency_risk_i8(const kira_huge_buf_t *buf, size_t min_bytes) {
    if (buf == NULL || !kira_huge_truss_buf_valid(buf, min_bytes)) {
        return 127;
    }
    int32_t risk = 0;
    if (!kira_huge_truss_is_aligned(buf->ptr, (size_t)KIRA_ART16_PAGE_SIZE)) {
        risk = art16_sat_add_score(risk, 48);
    }
    if (min_bytes >= KIRA_HUGEPAGE_SIZE) {
        if (!art16_buf_is_2m_16k_tiered(buf, min_bytes)) {
            risk = art16_sat_add_score(risk, 32);
        }
        if (!buf->hugepage_hint) {
            risk = art16_sat_add_score(risk, 16);
        }
    }
    return (int8_t)risk;
}

/*
 * Contract: kira_art16_scan_table_init
 *   requires:   table != NULL, min_entries > 0.
 *   ensures:    allocates a 2 MiB MADV_HUGEPAGE-tiered arena for at least
 *               max(min_entries, KIRA_ART16_SCAN_MIN_ENTRIES) scan records
 *               with unbounded arena sizing.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    initializes *table and maps/allocates table->arena.
 */
bool kira_art16_scan_table_init(kira_art16_scan_table_t *table,
                                size_t min_entries) {
    if (table == NULL) {
        return false;
    }
    memset(table, 0, sizeof(*table));
    if (min_entries == 0U) {
        return false;
    }

    size_t target_entries =
        (min_entries > KIRA_ART16_SCAN_MIN_ENTRIES) ? min_entries : KIRA_ART16_SCAN_MIN_ENTRIES;
    size_t entry_sz = sizeof(kira_art16_scan_entry_t);
    if (target_entries > SIZE_MAX / entry_sz) {
        return false;
    }
    size_t alloc_bytes = target_entries * entry_sz;
    if (alloc_bytes < KIRA_HUGEPAGE_SIZE) {
        alloc_bytes = KIRA_HUGEPAGE_SIZE;
    }

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &table->arena)) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(&table->arena, alloc_bytes)) {
        kira_huge_free(&table->arena);
        memset(table, 0, sizeof(*table));
        return false;
    }

    size_t actual_bytes =
        (table->arena.mapped_len >= alloc_bytes) ? table->arena.mapped_len : alloc_bytes;
    table->entries = (kira_art16_scan_entry_t *)table->arena.ptr;
    table->count = 0U;
    table->capacity = actual_bytes / entry_sz;
    table->hugepage_backed =
        art16_buf_is_2m_16k_tiered(&table->arena, alloc_bytes);
    return true;
}

/*
 * Contract: kira_art16_scan_table_free
 *   requires:   table may be NULL or initialized by kira_art16_scan_table_init.
 *   ensures:    releases arena backing and zeroes *table.
 *   terminates: O(1).
 *   effects:    unmaps or frees arena memory and resets *table.
 */
void kira_art16_scan_table_free(kira_art16_scan_table_t *table) {
    if (table == NULL) {
        return;
    }
    kira_huge_free(&table->arena);
    memset(table, 0, sizeof(*table));
}

/*
 * Contract: kira_art16_verify_elf64
 *   requires:   elf != NULL, len >= KIRA_ELF64_HDR_SIZE, out may be NULL.
 *   ensures:    validates ELF64 LE magic, phdr bounds (phoff >= 64), PT_LOAD
 *               16 KiB alignment/congruence/non-overlap, and hardened PT_GNU_RELRO
 *               containment/page-boundary/file-offset invariants.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_elf64(const uint8_t *elf,
                                            size_t len,
                                            kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (elf == NULL || len < KIRA_ELF64_HDR_SIZE) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    /* ELF64 little-endian header validation */
    if (elf[0] != 0x7FU || elf[1] != (uint8_t)'E' ||
        elf[2] != (uint8_t)'L' || elf[3] != (uint8_t)'F' ||
        elf[4] != KIRA_ELF_CLASS_64 || elf[5] != KIRA_ELF_DATA_LSB ||
        elf[6] != KIRA_ELF_VER_CURRENT) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    uint64_t phoff   = art16_rd64le(elf + 32U);
    uint16_t ehsize  = art16_rd16le(elf + 52U);
    uint16_t phentsz = art16_rd16le(elf + 54U);
    uint16_t phnum   = art16_rd16le(elf + 56U);

    if (ehsize != 0U && ehsize < KIRA_ELF64_HDR_SIZE) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (phentsz < KIRA_ELF64_PHDR_MIN || phnum == 0U || phnum > KIRA_ART16_MAX_PHNUM) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (phoff < (uint64_t)KIRA_ELF64_HDR_SIZE ||
        phoff > (uint64_t)len ||
        (uint64_t)phnum * (uint64_t)phentsz > (uint64_t)len - phoff) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    bool     load_align_ok = true;
    bool     has_relro     = false;
    bool     has_stack     = false;
    bool     wx_ok         = true;
    bool     bounds_ok     = true;
    uint64_t relro_offset  = 0ULL;
    uint64_t relro_start   = 0ULL;
    uint64_t relro_filesz  = 0ULL;
    uint64_t relro_end     = 0ULL;
    uint64_t load_starts[KIRA_ART16_MAX_PHNUM];
    uint64_t load_ends[KIRA_ART16_MAX_PHNUM];
    uint32_t load_range_count = 0U;

    rep.p_align_congruent     = true;
    rep.cross_segment_overlap = false;
    rep.wx_compliant          = true;
    rep.stack_heap_bounds_ok  = true;

    /* Pass 1: inspect PT_LOAD (16 KiB + congruence + overlap + W^X + VA bounds), PT_GNU_STACK, and PT_GNU_RELRO */
    for (uint16_t i = 0U; i < phnum; ++i) {
        const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
        uint32_t p_type   = art16_rd32le(ph + 0U);
        uint32_t p_flags  = art16_rd32le(ph + 4U);
        uint64_t p_offset = art16_rd64le(ph + 8U);
        uint64_t p_vaddr  = art16_rd64le(ph + 16U);
        uint64_t p_filesz = art16_rd64le(ph + 32U);
        uint64_t p_memsz  = art16_rd64le(ph + 40U);
        uint64_t p_align  = art16_rd64le(ph + 48U);

        if (p_type == KIRA_PT_LOAD) {
            if (p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz) {
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_INVAL;
            }
            if ((p_flags & (KIRA_PF_W | KIRA_PF_X)) == (KIRA_PF_W | KIRA_PF_X)) {
                wx_ok = false;
            }
            if (p_vaddr + p_memsz > KIRA_ART16_MAX_USER_VA) {
                bounds_ok = false;
            }
            if (rep.pt_load_count == 0U || p_align < rep.min_load_align) {
                rep.min_load_align = p_align;
            }
            rep.pt_load_count++;

            bool pow2_16k = (p_align >= (uint64_t)KIRA_ART16_PAGE_SIZE) && art16_is_pow2_u64(p_align);
            if (!pow2_16k) {
                load_align_ok = false;
                rep.p_align_congruent = false;
            } else {
                if ((p_offset & (p_align - 1ULL)) != (p_vaddr & (p_align - 1ULL))) {
                    rep.p_align_congruent = false;
                }
            }
            if ((p_offset % (uint64_t)KIRA_ART16_PAGE_SIZE) !=
                (p_vaddr % (uint64_t)KIRA_ART16_PAGE_SIZE)) {
                rep.p_align_congruent = false;
                load_align_ok = false;
            }

            if (p_memsz > 0ULL) {
                uint64_t raw_end = p_vaddr + p_memsz;
                if (raw_end > UINT64_MAX - (uint64_t)KIRA_ART16_PAGE_MASK) {
                    if (out != NULL) {
                        *out = rep;
                    }
                    return KIRA_ART16_ERR_INVAL;
                }
                uint64_t va_start = p_vaddr & ~(uint64_t)KIRA_ART16_PAGE_MASK;
                uint64_t va_end   = (raw_end + (uint64_t)KIRA_ART16_PAGE_MASK) & ~(uint64_t)KIRA_ART16_PAGE_MASK;

                for (uint32_t k = 0U; k < load_range_count; ++k) {
                    if (va_start < load_ends[k] && load_starts[k] < va_end) {
                        rep.cross_segment_overlap = true;
                        load_align_ok = false;
                        break;
                    }
                }
                if (load_range_count < KIRA_ART16_MAX_PHNUM) {
                    load_starts[load_range_count] = va_start;
                    load_ends[load_range_count]   = va_end;
                    load_range_count++;
                }
            }
        } else if (p_type == KIRA_PT_GNU_STACK) {
            if (has_stack) {
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_INVAL;
            }
            has_stack = true;
            if ((p_flags & KIRA_PF_X) != 0U) {
                wx_ok = false;
            }
            if (p_memsz > KIRA_ART16_MAX_STACK_BYTES) {
                bounds_ok = false;
            }
        } else if (p_type == KIRA_PT_GNU_RELRO) {
            if (has_relro || p_memsz == 0ULL ||
                p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz) {
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_INVAL;
            }
            has_relro    = true;
            relro_offset = p_offset;
            relro_start  = p_vaddr;
            relro_filesz = p_filesz;
            relro_end    = p_vaddr + p_memsz;
        }
    }

    if (rep.pt_load_count == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    /* Pass 2: verify PT_GNU_RELRO lies within a PT_LOAD and obeys 16 KiB boundary & offset rules */
    rep.relro_aligned = true;
    if (has_relro) {
        bool contained = false;
        for (uint16_t i = 0U; i < phnum; ++i) {
            const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
            uint32_t p_type   = art16_rd32le(ph + 0U);
            uint32_t p_flags  = art16_rd32le(ph + 4U);
            uint64_t p_offset = art16_rd64le(ph + 8U);
            uint64_t p_vaddr  = art16_rd64le(ph + 16U);
            uint64_t p_filesz = art16_rd64le(ph + 32U);
            uint64_t p_memsz  = art16_rd64le(ph + 40U);

            if (p_type != KIRA_PT_LOAD) {
                continue;
            }
            uint64_t load_end = p_vaddr + p_memsz;
            if (relro_start >= p_vaddr && relro_end <= load_end) {
                contained = true;
                if (relro_filesz > 0ULL) {
                    if (relro_offset < p_offset ||
                        (relro_offset - p_offset) != (relro_start - p_vaddr)) {
                        rep.relro_aligned = false;
                    } else {
                        uint64_t relro_off_delta = relro_offset - p_offset;
                        if (relro_off_delta > p_filesz ||
                            relro_filesz > p_filesz - relro_off_delta) {
                            rep.relro_aligned = false;
                        }
                    }
                }
                if ((p_flags & KIRA_PF_X) != 0U) {
                    rep.relro_aligned = false;
                }
                /*
                 * On 16 KiB kernels, Bionic rounds mprotect(PROT_READ) of RELRO down at
                 * the start and up at the end to 16 KiB page boundaries. If RELRO begins
                 * or ends mid-page inside a writable PT_LOAD with adjacent writable data,
                 * live .data/.bss becomes read-only.
                 */
                if ((p_flags & KIRA_PF_W) != 0U) {
                    if (relro_start > p_vaddr &&
                        (relro_start & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) {
                        rep.relro_aligned = false;
                    }
                    if ((relro_end & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL &&
                        relro_end < load_end) {
                        rep.relro_aligned = false;
                    }
                }
                break;
            }
        }
        if (!contained) {
            rep.relro_aligned = false;
        }
    }

    rep.wx_compliant         = wx_ok;
    rep.stack_heap_bounds_ok = bounds_ok;

    if (!load_align_ok) {
        rep.status = KIRA_ART16_ERR_ALIGN_LOAD;
    } else if (!rep.relro_aligned) {
        rep.status = KIRA_ART16_ERR_ALIGN_RELRO;
    } else if (!wx_ok) {
        rep.status = KIRA_ART16_ERR_WX_VIOLATION;
    } else if (!bounds_ok) {
        rep.status = KIRA_ART16_ERR_BOUNDS;
    } else {
        rep.status = KIRA_ART16_OK;
    }

    if (out != NULL) {
        *out = rep;
    }
    return rep.status;
}

/*
 * Contract: kira_art16_verify_elf64_strict
 *   requires:   elf != NULL, len >= KIRA_ELF64_HDR_SIZE, out may be NULL.
 *   ensures:    runs kira_art16_verify_elf64 and rejects any segment where
 *               (p_offset % p_align) != (p_vaddr % p_align).
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_elf64_strict(const uint8_t *elf,
                                                   size_t len,
                                                   kira_art16_report_t *out) {
    kira_art16_report_t rep;
    kira_art16_status_t rc = kira_art16_verify_elf64(elf, len, &rep);
    if (rc == KIRA_ART16_OK && !rep.p_align_congruent) {
        rep.status = KIRA_ART16_ERR_ALIGN_LOAD;
        rc = KIRA_ART16_ERR_ALIGN_LOAD;
    }
    if (out != NULL) {
        *out = rep;
    }
    return rc;
}

/*
 * Contract: kira_art16_verify_apk_so_offset
 *   requires:   page_size > 0 and exact power of two.
 *   ensures:    returns KIRA_ART16_OK iff compression_method == 0 (STORED) and
 *               (zip_data_offset % page_size) == 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_apk_so_offset(uint64_t zip_data_offset,
                                                    uint32_t compression_method,
                                                    uint32_t page_size) {
    if (page_size == 0U || (page_size & (page_size - 1U)) != 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (compression_method != KIRA_ZIP_METHOD_STORED) {
        return KIRA_ART16_ERR_ZIP_OFFSET;
    }
    if ((zip_data_offset % (uint64_t)page_size) != 0ULL) {
        return KIRA_ART16_ERR_ZIP_OFFSET;
    }
    return KIRA_ART16_OK;
}

static kira_art16_status_t art16_verify_dex_header(const uint8_t *dex, size_t len);

/*
 * Contract: kira_art16_verify_apk_with_table
 *   requires:   apk != NULL, len >= KIRA_ZIP_LFH_SIZE, table may be NULL, out may be NULL.
 *   ensures:    walks ZIP Local File Headers without arbitrary size caps, rejects unsafe
 *               paths/truncated/Zip64-streaming entries, verifies every .so is
 *               STORED, 16 KiB-aligned, CRC32-valid, and passes kira_art16_verify_elf64_strict,
 *               validates embedded .dex (4-byte aligned, CRC32-valid, full DEX header &
 *               optional Adler32 when STORED; non-encrypted bounded DEFLAT otherwise) and
 *               STORED .vdex/.odex entries, and records entries into *table if non-NULL.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if non-NULL; appends records to *table if non-NULL.
 */
kira_art16_status_t kira_art16_verify_apk_with_table(const uint8_t *apk,
                                                     size_t len,
                                                     kira_art16_scan_table_t *table,
                                                     kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (apk == NULL || len == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }
    if (len < KIRA_ZIP_LFH_SIZE || art16_rd32le(apk) != KIRA_ZIP_LFH_MAGIC) {
        rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_ZIP_OFFSET;
    }

    rep.relro_aligned        = true;
    rep.zip_offset_aligned   = true;
    rep.p_align_congruent    = true;
    rep.wx_compliant         = true;
    rep.stack_heap_bounds_ok = true;
    if (table != NULL) {
        rep.hugepage_backed = table->hugepage_backed;
    }

    size_t pos = 0U;
    uint32_t entry = 0U;
    for (; entry < KIRA_ART16_APK_MAX_ENTRIES &&
           pos <= len && (len - pos) >= KIRA_ZIP_LFH_SIZE;
         ++entry) {
        uint32_t sig = art16_rd32le(apk + pos);
        if (sig != KIRA_ZIP_LFH_MAGIC) {
            break;
        }

        uint16_t gp_flags  = art16_rd16le(apk + pos + 6U);
        uint16_t method    = art16_rd16le(apk + pos + 8U);
        uint32_t lfh_crc32 = art16_rd32le(apk + pos + 14U);
        uint32_t comp_sz   = art16_rd32le(apk + pos + 18U);
        uint32_t uncomp_sz = art16_rd32le(apk + pos + 22U);
        uint16_t name_len  = art16_rd16le(apk + pos + 26U);
        uint16_t extra_len = art16_rd16le(apk + pos + 28U);

        if (comp_sz == 0xFFFFFFFFU || uncomp_sz == 0xFFFFFFFFU ||
            (gp_flags & KIRA_ZIP_FLAG_DATA_DSC) != 0U) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }

        size_t meta_len = (size_t)name_len + (size_t)extra_len;
        if (meta_len > len - (pos + KIRA_ZIP_LFH_SIZE)) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }
        size_t data_off = pos + KIRA_ZIP_LFH_SIZE + meta_len;
        if ((size_t)comp_sz > len - data_off) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }

        const uint8_t *name = apk + pos + KIRA_ZIP_LFH_SIZE;
        if (!art16_is_safe_zip_name(name, (size_t)name_len)) {
            rep.zip_offset_aligned = false;
            rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
            if (out != NULL) {
                *out = rep;
            }
            return KIRA_ART16_ERR_ZIP_OFFSET;
        }

        if (art16_suffix_eq(name, (size_t)name_len, ".so", 3U)) {
            rep.apk_so_count++;
            bool so_offset_ok =
                ((gp_flags & 0x0001U) == 0U) &&
                (comp_sz == uncomp_sz) &&
                (kira_art16_verify_apk_so_offset((uint64_t)data_off,
                                                 (uint32_t)method,
                                                 KIRA_ART16_PAGE_SIZE) == KIRA_ART16_OK) &&
                (kira_art16_crc32(apk + data_off, (size_t)comp_sz) == lfh_crc32);

            if (!so_offset_ok) {
                rep.zip_offset_aligned = false;
                rep.status = KIRA_ART16_ERR_ZIP_OFFSET;
                if (table != NULL) {
                    kira_art16_scan_entry_t rec;
                    memset(&rec, 0, sizeof(rec));
                    rec.data_offset = (uint64_t)data_off;
                    rec.uncomp_size = (uint64_t)uncomp_sz;
                    rec.comp_size   = comp_sz;
                    rec.method      = method;
                    rec.kind        = (uint8_t)KIRA_ART16_ENTRY_SO;
                    rec.aligned_16k = 0U;
                    rec.status      = KIRA_ART16_ERR_ZIP_OFFSET;
                    (void)art16_scan_table_push(table, &rec);
                }
                if (out != NULL) {
                    *out = rep;
                }
                return KIRA_ART16_ERR_ZIP_OFFSET;
            }

            kira_art16_report_t so_rep;
            memset(&so_rep, 0, sizeof(so_rep));
            kira_art16_status_t so_rc = kira_art16_verify_elf64_strict(
                apk + data_off, (size_t)comp_sz, &so_rep);
            if (so_rep.pt_load_count <= UINT32_MAX - rep.pt_load_count) {
                rep.pt_load_count += so_rep.pt_load_count;
            } else {
                rep.pt_load_count = UINT32_MAX;
            }
            if (so_rep.min_load_align > 0ULL &&
                (rep.min_load_align == 0ULL || so_rep.min_load_align < rep.min_load_align)) {
                rep.min_load_align = so_rep.min_load_align;
            }
            rep.relro_aligned         = rep.relro_aligned && so_rep.relro_aligned;
            rep.p_align_congruent     = rep.p_align_congruent && so_rep.p_align_congruent;
            rep.cross_segment_overlap = rep.cross_segment_overlap || so_rep.cross_segment_overlap;
            rep.wx_compliant          = rep.wx_compliant && so_rep.wx_compliant;
            rep.stack_heap_bounds_ok  = rep.stack_heap_bounds_ok && so_rep.stack_heap_bounds_ok;

            if (table != NULL) {
                kira_art16_scan_entry_t rec;
                memset(&rec, 0, sizeof(rec));
                rec.data_offset = (uint64_t)data_off;
                rec.uncomp_size = (uint64_t)uncomp_sz;
                rec.comp_size   = comp_sz;
                rec.method      = method;
                rec.kind        = (uint8_t)KIRA_ART16_ENTRY_SO;
                rec.aligned_16k = (so_rc == KIRA_ART16_OK) ? 1U : 0U;
                rec.status      = so_rc;
                (void)art16_scan_table_push(table, &rec);
            }

            if (so_rc != KIRA_ART16_OK) {
                rep.status = so_rc;
                if (out != NULL) {
                    *out = rep;
                }
                return so_rc;
            }
        } else if (art16_suffix_eq(name, (size_t)name_len, ".dex", 4U)) {
            kira_art16_status_t dex_rc = KIRA_ART16_ERR_ODEX_CORRUPT;
            if ((gp_flags & 0x0001U) == 0U) {
                if (method == KIRA_ZIP_METHOD_STORED) {
                    if (comp_sz == uncomp_sz &&
                        comp_sz >= KIRA_DEX_HEADER_SIZE &&
                        ((data_off & 3U) == 0U) &&
                        kira_art16_crc32(apk + data_off, (size_t)comp_sz) == lfh_crc32) {
                        dex_rc = art16_verify_dex_header(apk + data_off, (size_t)comp_sz);
                    }
                } else if (method == KIRA_ZIP_METHOD_DEFLAT) {
                    if (comp_sz > 0U && uncomp_sz >= KIRA_DEX_HEADER_SIZE) {
                        dex_rc = KIRA_ART16_OK;
                    }
                }
            }
            if (table != NULL) {
                kira_art16_scan_entry_t rec;
                memset(&rec, 0, sizeof(rec));
                rec.data_offset = (uint64_t)data_off;
                rec.uncomp_size = (uint64_t)uncomp_sz;
                rec.comp_size   = comp_sz;
                rec.method      = method;
                rec.kind        = (uint8_t)KIRA_ART16_ENTRY_ODEX;
                rec.aligned_16k = (((uint64_t)data_off & (uint64_t)KIRA_ART16_PAGE_MASK) == 0ULL) ? 1U : 0U;
                rec.status      = dex_rc;
                (void)art16_scan_table_push(table, &rec);
            }
            if (dex_rc != KIRA_ART16_OK) {
                rep.status = dex_rc;
                if (out != NULL) {
                    *out = rep;
                }
                return dex_rc;
            }
        } else if (art16_suffix_eq(name, (size_t)name_len, ".vdex", 5U)) {
            kira_art16_status_t vdex_rc = KIRA_ART16_ERR_VDEX_CORRUPT;
            if ((gp_flags & 0x0001U) == 0U) {
                if (method == KIRA_ZIP_METHOD_STORED) {
                    if (comp_sz == uncomp_sz &&
                        comp_sz >= KIRA_ART16_VDEX_HEADER_SIZE &&
                        kira_art16_crc32(apk + data_off, (size_t)comp_sz) == lfh_crc32) {
                        vdex_rc = kira_art16_verify_vdex_header(apk + data_off, (size_t)comp_sz, NULL);
                    }
                } else if (method == KIRA_ZIP_METHOD_DEFLAT) {
                    if (comp_sz > 0U && uncomp_sz >= KIRA_ART16_VDEX_HEADER_SIZE) {
                        vdex_rc = KIRA_ART16_OK;
                    }
                }
            }
            if (table != NULL) {
                kira_art16_scan_entry_t rec;
                memset(&rec, 0, sizeof(rec));
                rec.data_offset = (uint64_t)data_off;
                rec.uncomp_size = (uint64_t)uncomp_sz;
                rec.comp_size   = comp_sz;
                rec.method      = method;
                rec.kind        = (uint8_t)KIRA_ART16_ENTRY_VDEX;
                rec.aligned_16k = (((uint64_t)data_off & (uint64_t)KIRA_ART16_PAGE_MASK) == 0ULL) ? 1U : 0U;
                rec.status      = vdex_rc;
                (void)art16_scan_table_push(table, &rec);
            }
            if (vdex_rc != KIRA_ART16_OK) {
                rep.status = vdex_rc;
                if (out != NULL) {
                    *out = rep;
                }
                return vdex_rc;
            }
        } else if (art16_suffix_eq(name, (size_t)name_len, ".odex", 5U)) {
            kira_art16_status_t odex_rc = KIRA_ART16_ERR_ODEX_CORRUPT;
            if ((gp_flags & 0x0001U) == 0U) {
                if (method == KIRA_ZIP_METHOD_STORED) {
                    if (comp_sz == uncomp_sz &&
                        comp_sz >= KIRA_ART16_OAT_HEADER_SIZE &&
                        kira_art16_crc32(apk + data_off, (size_t)comp_sz) == lfh_crc32) {
                        odex_rc = kira_art16_verify_odex_header(apk + data_off, (size_t)comp_sz, NULL);
                    }
                } else if (method == KIRA_ZIP_METHOD_DEFLAT) {
                    if (comp_sz > 0U && uncomp_sz >= KIRA_ART16_OAT_HEADER_SIZE) {
                        odex_rc = KIRA_ART16_OK;
                    }
                }
            }
            if (table != NULL) {
                kira_art16_scan_entry_t rec;
                memset(&rec, 0, sizeof(rec));
                rec.data_offset = (uint64_t)data_off;
                rec.uncomp_size = (uint64_t)uncomp_sz;
                rec.comp_size   = comp_sz;
                rec.method      = method;
                rec.kind        = (uint8_t)KIRA_ART16_ENTRY_ODEX;
                rec.aligned_16k = (((uint64_t)data_off & (uint64_t)KIRA_ART16_PAGE_MASK) == 0ULL) ? 1U : 0U;
                rec.status      = odex_rc;
                (void)art16_scan_table_push(table, &rec);
            }
            if (odex_rc != KIRA_ART16_OK) {
                rep.status = odex_rc;
                if (out != NULL) {
                    *out = rep;
                }
                return odex_rc;
            }
        } else if (table != NULL) {
            uint8_t kind = (uint8_t)KIRA_ART16_ENTRY_OTHER;
            if (art16_suffix_eq(name, (size_t)name_len, ".dm", 3U)) {
                kind = (uint8_t)KIRA_ART16_ENTRY_DM;
            } else if (art16_suffix_eq(name, (size_t)name_len, ".vdex", 5U)) {
                kind = (uint8_t)KIRA_ART16_ENTRY_VDEX;
            } else if (art16_suffix_eq(name, (size_t)name_len, ".odex", 5U)) {
                kind = (uint8_t)KIRA_ART16_ENTRY_ODEX;
            }
            kira_art16_scan_entry_t rec;
            memset(&rec, 0, sizeof(rec));
            rec.data_offset = (uint64_t)data_off;
            rec.uncomp_size = (uint64_t)uncomp_sz;
            rec.comp_size   = comp_sz;
            rec.method      = method;
            rec.kind        = kind;
            rec.aligned_16k = (((uint64_t)data_off & (uint64_t)KIRA_ART16_PAGE_MASK) == 0ULL) ? 1U : 0U;
            rec.status      = KIRA_ART16_OK;
            (void)art16_scan_table_push(table, &rec);
        }

        pos = data_off + (size_t)comp_sz;
    }

    if (entry == KIRA_ART16_APK_MAX_ENTRIES &&
        pos <= len && (len - pos) >= KIRA_ZIP_LFH_SIZE &&
        art16_rd32le(apk + pos) == KIRA_ZIP_LFH_MAGIC) {
        rep.zip_offset_aligned = false;
        rep.status = KIRA_ART16_ERR_BOUNDS;
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_BOUNDS;
    }

    rep.status = KIRA_ART16_OK;
    if (out != NULL) {
        *out = rep;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_verify_apk
 *   requires:   apk != NULL, len >= KIRA_ZIP_LFH_SIZE, out may be NULL.
 *   ensures:    walks ZIP Local File Headers without arbitrary size caps, rejects unsafe
 *               paths/truncated/Zip64-streaming entries, and verifies every .so
 *               is STORED, 16 KiB-aligned, and passes kira_art16_verify_elf64_strict.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_apk(const uint8_t *apk,
                                          size_t len,
                                          kira_art16_report_t *out) {
    return kira_art16_verify_apk_with_table(apk, len, NULL, out);
}

/*
 * Contract: kira_art16_verify_dm_header
 *   requires:   dm != NULL, len > 0.
 *   ensures:    bounds-checks ZIP Local File Headers, rejects path traversal and
 *               uncompressed totals > KIRA_ART16_DM_MAX_UNCOMP, validates ART
 *               profile magic ("pro\0" + 009/010/015) and IEEE 802.3 CRC32.
 *   terminates: bounded by KIRA_ART16_DM_MAX_ENTRIES and len.
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_dm_header(const uint8_t *dm,
                                                size_t len,
                                                uint32_t expected_dex_crc32) {
    if (dm == NULL || len == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (len < KIRA_ZIP_LFH_SIZE) {
        return KIRA_ART16_ERR_DM_CORRUPT;
    }
    if (art16_rd32le(dm) != KIRA_ZIP_LFH_MAGIC) {
        return KIRA_ART16_ERR_DM_CORRUPT;
    }

    size_t   pos             = 0U;
    bool     found_prof      = false;
    uint64_t total_uncomp    = 0ULL;
    uint32_t entry           = 0U;

    for (; entry < KIRA_ART16_DM_MAX_ENTRIES &&
           pos <= len && (len - pos) >= KIRA_ZIP_LFH_SIZE;
         ++entry) {
        uint32_t sig = art16_rd32le(dm + pos);
        if (sig != KIRA_ZIP_LFH_MAGIC) {
            break;
        }

        uint16_t gp_flags  = art16_rd16le(dm + pos + 6U);
        uint16_t method    = art16_rd16le(dm + pos + 8U);
        uint32_t lfh_crc32 = art16_rd32le(dm + pos + 14U);
        uint32_t comp_sz   = art16_rd32le(dm + pos + 18U);
        uint32_t uncomp_sz = art16_rd32le(dm + pos + 22U);
        uint16_t name_len  = art16_rd16le(dm + pos + 26U);
        uint16_t extra_len = art16_rd16le(dm + pos + 28U);

        if (comp_sz == 0xFFFFFFFFU || uncomp_sz == 0xFFFFFFFFU ||
            (gp_flags & KIRA_ZIP_FLAG_DATA_DSC) != 0U) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }

        size_t meta_len = (size_t)name_len + (size_t)extra_len;
        if (meta_len > len - (pos + KIRA_ZIP_LFH_SIZE)) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }
        size_t data_off = pos + KIRA_ZIP_LFH_SIZE + meta_len;
        if ((size_t)comp_sz > len - data_off) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }

        const uint8_t *name = dm + pos + KIRA_ZIP_LFH_SIZE;
        if (!art16_is_safe_zip_name(name, (size_t)name_len)) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }

        /* Zip-bomb cap */
        if ((uint64_t)uncomp_sz > (uint64_t)KIRA_ART16_DM_MAX_UNCOMP ||
            total_uncomp > (uint64_t)KIRA_ART16_DM_MAX_UNCOMP - (uint64_t)uncomp_sz) {
            return KIRA_ART16_ERR_DM_CORRUPT;
        }
        total_uncomp += (uint64_t)uncomp_sz;

        if (art16_suffix_eq(name, (size_t)name_len, "primary.prof", 12U) ||
            art16_suffix_eq(name, (size_t)name_len, "baseline.prof", 13U)) {
            if ((gp_flags & 0x0001U) != 0U) {
                return KIRA_ART16_ERR_DM_CORRUPT;
            }
            if (method == KIRA_ZIP_METHOD_STORED) {
                if (comp_sz != uncomp_sz || comp_sz < 8U) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                const uint8_t *payload = dm + data_off;
                if (!art16_valid_prof_magic(payload, (size_t)comp_sz)) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                uint32_t actual_crc = kira_art16_crc32(payload, (size_t)comp_sz);
                if (actual_crc != lfh_crc32) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                if (expected_dex_crc32 != 0U && actual_crc != expected_dex_crc32) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
            } else if (method == KIRA_ZIP_METHOD_DEFLAT) {
                if (comp_sz == 0U || uncomp_sz < 8U) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
                if (expected_dex_crc32 != 0U && lfh_crc32 != expected_dex_crc32) {
                    return KIRA_ART16_ERR_DM_CORRUPT;
                }
            } else {
                return KIRA_ART16_ERR_DM_CORRUPT;
            }
            found_prof = true;
        }

        pos = data_off + (size_t)comp_sz;
    }

    if (entry == KIRA_ART16_DM_MAX_ENTRIES &&
        pos <= len && (len - pos) >= KIRA_ZIP_LFH_SIZE &&
        art16_rd32le(dm + pos) == KIRA_ZIP_LFH_MAGIC) {
        return KIRA_ART16_ERR_DM_CORRUPT;
    }

    return found_prof ? KIRA_ART16_OK : KIRA_ART16_ERR_DM_CORRUPT;
}

/*
 * Contract: art16_adler32
 *   requires:   data != NULL when len > 0 (returns 1 if len == 0).
 *   ensures:    returns standard RFC 1950 / DEX Adler32 checksum over data[0..len).
 *   terminates: O(len).
 *   effects:    none (pure, 0 B .bss).
 */
static uint32_t art16_adler32(const uint8_t *data, size_t len) {
    if (data == NULL || len == 0U) {
        return 1U;
    }
    uint32_t s1 = 1U;
    uint32_t s2 = 0U;
    for (size_t i = 0U; i < len; ++i) {
        s1 = (s1 + (uint32_t)data[i]) % 65521U;
        s2 = (s2 + s1) % 65521U;
    }
    return (s2 << 16) | s1;
}

/*
 * Contract: art16_dex_table_bounds_ok
 *   requires:   file_size >= KIRA_DEX_HEADER_SIZE, elem_size > 0.
 *   ensures:    returns true if count == 0, or if off >= KIRA_DEX_HEADER_SIZE,
 *               4-byte aligned, count * elem_size does not overflow uint32_t,
 *               and [off, off + count * elem_size) lies within file_size.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool art16_dex_table_bounds_ok(uint32_t file_size,
                                      uint32_t count,
                                      uint32_t off,
                                      uint32_t elem_size) {
    if (count == 0U) {
        return true;
    }
    if (elem_size == 0U ||
        off < KIRA_DEX_HEADER_SIZE ||
        (off & 3U) != 0U ||
        off > file_size) {
        return false;
    }
    if (count > (file_size - off) / elem_size) {
        return false;
    }
    return true;
}

/*
 * Contract: art16_verify_dex_header
 *   requires:   dex != NULL, len > 0.
 *   ensures:    validates "dex\n" magic, 3-digit ASCII version in [035, 041],
 *               header_size == 0x70, little-endian tag 0x12345678,
 *               overflow-safe file_size/link/map/directory/data bounds within len,
 *               and Adler32 checksum over dex[12..file_size) when non-zero.
 *   terminates: O(file_size) when checksum != 0, O(1) otherwise.
 *   effects:    none (pure).
 */
static kira_art16_status_t art16_verify_dex_header(const uint8_t *dex, size_t len) {
    if (dex == NULL || len == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (len < KIRA_DEX_HEADER_SIZE) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (dex[0] != (uint8_t)'d' || dex[1] != (uint8_t)'e' ||
        dex[2] != (uint8_t)'x' || dex[3] != (uint8_t)'\n') {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    uint32_t dex_ver = 0U;
    if (!art16_parse_ascii_ver3(dex + 4U, &dex_ver) ||
        dex_ver < KIRA_DEX_VER_MIN || dex_ver > KIRA_DEX_VER_MAX) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    uint32_t checksum      = art16_rd32le(dex + 8U);
    uint32_t file_size     = art16_rd32le(dex + 32U);
    uint32_t header_size   = art16_rd32le(dex + 36U);
    uint32_t endian_tag    = art16_rd32le(dex + 40U);
    uint32_t link_size     = art16_rd32le(dex + 44U);
    uint32_t link_off      = art16_rd32le(dex + 48U);
    uint32_t map_off       = art16_rd32le(dex + 52U);
    uint32_t str_ids_sz    = art16_rd32le(dex + 56U);
    uint32_t str_ids_off   = art16_rd32le(dex + 60U);
    uint32_t type_ids_sz   = art16_rd32le(dex + 64U);
    uint32_t type_ids_off  = art16_rd32le(dex + 68U);
    uint32_t proto_ids_sz  = art16_rd32le(dex + 72U);
    uint32_t proto_ids_off = art16_rd32le(dex + 76U);
    uint32_t field_ids_sz  = art16_rd32le(dex + 80U);
    uint32_t field_ids_off = art16_rd32le(dex + 84U);
    uint32_t meth_ids_sz   = art16_rd32le(dex + 88U);
    uint32_t meth_ids_off  = art16_rd32le(dex + 92U);
    uint32_t class_defs_sz = art16_rd32le(dex + 96U);
    uint32_t class_defs_of = art16_rd32le(dex + 100U);
    uint32_t data_size     = art16_rd32le(dex + 104U);
    uint32_t data_off      = art16_rd32le(dex + 108U);

    if (header_size != KIRA_DEX_HEADER_SIZE ||
        endian_tag != KIRA_DEX_ENDIAN_TAG ||
        file_size < KIRA_DEX_HEADER_SIZE ||
        (size_t)file_size > len) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (link_size != 0U &&
        (link_off < KIRA_DEX_HEADER_SIZE || link_off > file_size ||
         link_size > file_size - link_off)) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (map_off != 0U &&
        (map_off < KIRA_DEX_HEADER_SIZE || map_off > file_size ||
         file_size - map_off < 4U || (map_off & 3U) != 0U)) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (!art16_dex_table_bounds_ok(file_size, str_ids_sz, str_ids_off, KIRA_DEX_STR_ID_SIZE) ||
        !art16_dex_table_bounds_ok(file_size, type_ids_sz, type_ids_off, KIRA_DEX_TYPE_ID_SIZE) ||
        !art16_dex_table_bounds_ok(file_size, proto_ids_sz, proto_ids_off, KIRA_DEX_PROTO_ID_SIZE) ||
        !art16_dex_table_bounds_ok(file_size, field_ids_sz, field_ids_off, KIRA_DEX_FIELD_ID_SIZE) ||
        !art16_dex_table_bounds_ok(file_size, meth_ids_sz, meth_ids_off, KIRA_DEX_METH_ID_SIZE) ||
        !art16_dex_table_bounds_ok(file_size, class_defs_sz, class_defs_of, KIRA_DEX_CLASS_DEF_SZ)) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (data_size != 0U &&
        (data_off < KIRA_DEX_HEADER_SIZE || data_off > file_size ||
         (data_off & 3U) != 0U || (data_size & 3U) != 0U ||
         data_size > file_size - data_off)) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (checksum != 0U &&
        art16_adler32(dex + 12U, (size_t)(file_size - 12U)) != checksum) {
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_verify_vdex_header
 *   requires:   vdex != NULL, len > 0, out may be NULL.
 *   ensures:    validates "vdex" magic, 4-byte ASCII version, section count <=
 *               KIRA_ART16_VDEX_MAX_SECTIONS, overflow-safe section bounds, and
 *               pairwise non-overlap of non-empty section payloads.
 *   terminates: O(num_sections^2), bounded by KIRA_ART16_VDEX_MAX_SECTIONS.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_vdex_header(const uint8_t *vdex,
                                                  size_t len,
                                                  kira_art16_vdex_info_t *out) {
    kira_art16_vdex_info_t info;
    memset(&info, 0, sizeof(info));
    info.status = KIRA_ART16_ERR_INVAL;

    if (vdex == NULL || len == 0U) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    info.status = KIRA_ART16_ERR_VDEX_CORRUPT;
    if (len < KIRA_ART16_VDEX_HEADER_SIZE) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_VDEX_CORRUPT;
    }
    if (vdex[0] != (uint8_t)'v' || vdex[1] != (uint8_t)'d' ||
        vdex[2] != (uint8_t)'e' || vdex[3] != (uint8_t)'x') {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_VDEX_CORRUPT;
    }
    if (!art16_parse_ascii_ver3(vdex + 4U, &info.verifier_version)) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_VDEX_CORRUPT;
    }

    uint32_t num_sections = art16_rd32le(vdex + 8U);
    if (num_sections > KIRA_ART16_VDEX_MAX_SECTIONS) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_VDEX_CORRUPT;
    }

    size_t dir_bytes = (size_t)num_sections * (size_t)KIRA_ART16_VDEX_SECTION_SIZE;
    if (dir_bytes > len - KIRA_ART16_VDEX_HEADER_SIZE) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_VDEX_CORRUPT;
    }

    size_t sec_starts[KIRA_ART16_VDEX_MAX_SECTIONS];
    size_t sec_ends[KIRA_ART16_VDEX_MAX_SECTIONS];
    uint32_t sec_range_count = 0U;

    size_t dir_end = KIRA_ART16_VDEX_HEADER_SIZE + dir_bytes;
    for (uint32_t i = 0U; i < num_sections; ++i) {
        const uint8_t *sec = vdex + KIRA_ART16_VDEX_HEADER_SIZE +
                             ((size_t)i * (size_t)KIRA_ART16_VDEX_SECTION_SIZE);
        uint32_t kind   = art16_rd32le(sec + 0U);
        uint32_t offset = art16_rd32le(sec + 4U);
        uint32_t size   = art16_rd32le(sec + 8U);

        if ((size_t)offset > len || (size_t)size > len - (size_t)offset) {
            if (out != NULL) {
                *out = info;
            }
            return KIRA_ART16_ERR_VDEX_CORRUPT;
        }
        if (size > 0U) {
            size_t s_start = (size_t)offset;
            size_t s_end   = s_start + (size_t)size;
            if (s_start < dir_end) {
                if (out != NULL) {
                    *out = info;
                }
                return KIRA_ART16_ERR_VDEX_CORRUPT;
            }
            for (uint32_t k = 0U; k < sec_range_count; ++k) {
                if (s_start < sec_ends[k] && sec_starts[k] < s_end) {
                    if (out != NULL) {
                        *out = info;
                    }
                    return KIRA_ART16_ERR_VDEX_CORRUPT;
                }
            }
            sec_starts[sec_range_count] = s_start;
            sec_ends[sec_range_count]   = s_end;
            sec_range_count++;
        }
        if (kind == KIRA_VDEX_SEC_CHECKSUM) {
            info.has_checksum_section = true;
        } else if (kind == KIRA_VDEX_SEC_DEX) {
            info.has_dex_section = true;
        }
    }

    info.num_sections = num_sections;
    info.status = KIRA_ART16_OK;
    if (out != NULL) {
        *out = info;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_verify_odex_header
 *   requires:   odex != NULL, len > 0, out may be NULL.
 *   ensures:    validates raw "oat\n" OAT header (ISA, key-value store bounds,
 *               16 KiB executable_offset alignment) or ELF64-wrapped .odex
 *               via kira_art16_verify_elf64_strict.
 *   terminates: O(phnum^2) for ELF64 .odex or O(1) for raw OAT header.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_odex_header(const uint8_t *odex,
                                                  size_t len,
                                                  kira_art16_odex_info_t *out) {
    kira_art16_odex_info_t info;
    memset(&info, 0, sizeof(info));
    info.status = KIRA_ART16_ERR_INVAL;

    if (odex == NULL || len == 0U) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    /* ELF64-wrapped .odex container: enforce 16 KiB PT_LOAD & RELRO alignment */
    if (len >= KIRA_ELF64_HDR_SIZE &&
        odex[0] == 0x7FU && odex[1] == (uint8_t)'E' &&
        odex[2] == (uint8_t)'L' && odex[3] == (uint8_t)'F') {
        kira_art16_report_t elf_rep;
        kira_art16_status_t rc = kira_art16_verify_elf64_strict(odex, len, &elf_rep);
        info.elf_container = true;
        info.exec_16k_aligned = (rc == KIRA_ART16_OK);
        info.status = rc;
        if (out != NULL) {
            *out = info;
        }
        return rc;
    }

    info.status = KIRA_ART16_ERR_ODEX_CORRUPT;
    if (len < KIRA_ART16_OAT_HEADER_SIZE) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (odex[0] != (uint8_t)'o' || odex[1] != (uint8_t)'a' ||
        odex[2] != (uint8_t)'t' || odex[3] != (uint8_t)'\n') {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if (!art16_parse_ascii_ver3(odex + 4U, &info.oat_version)) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }

    uint32_t isa = art16_rd32le(odex + 12U);
    if (isa < KIRA_ART_ISA_MIN || isa > KIRA_ART_ISA_MAX) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }

    uint32_t dex_count   = art16_rd32le(odex + 20U);
    uint32_t dex_off     = art16_rd32le(odex + 24U);
    uint32_t exec_off    = art16_rd32le(odex + 28U);
    uint32_t kvs_size    = art16_rd32le(odex + 60U);

    if ((size_t)kvs_size > len - KIRA_ART16_OAT_HEADER_SIZE) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }

    size_t hdr_end = KIRA_ART16_OAT_HEADER_SIZE + (size_t)kvs_size;
    if ((dex_count > 0U && dex_off == 0U) ||
        (size_t)dex_off > len ||
        (dex_off != 0U && ((size_t)dex_off < hdr_end || (dex_off & 3U) != 0U))) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }
    if ((size_t)exec_off > len ||
        (exec_off != 0U && (size_t)exec_off < hdr_end) ||
        (exec_off != 0U && dex_off != 0U && exec_off < dex_off)) {
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ODEX_CORRUPT;
    }

    info.isa = isa;
    info.dex_file_count = dex_count;
    info.executable_offset = exec_off;
    info.key_value_store_size = kvs_size;

    if (exec_off != 0U && ((exec_off & KIRA_ART16_PAGE_MASK) != 0U)) {
        info.exec_16k_aligned = false;
        info.status = KIRA_ART16_ERR_ALIGN_LOAD;
        if (out != NULL) {
            *out = info;
        }
        return KIRA_ART16_ERR_ALIGN_LOAD;
    }

    info.exec_16k_aligned = true;
    info.status = KIRA_ART16_OK;
    if (out != NULL) {
        *out = info;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_verify_gralloc_stride
 *   requires:   width > 0, height > 0, bpp > 0.
 *   ensures:    verifies overflow-safe stride >= width * bpp, stride % bpp == 0,
 *               and 16 KiB-aligned alloc_size >= align_up_16k(stride * height).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_gralloc_stride(uint32_t width,
                                                     uint32_t height,
                                                     uint32_t bpp,
                                                     uint32_t stride_bytes,
                                                     uint64_t alloc_size) {
    if (width == 0U || height == 0U || bpp == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (stride_bytes == 0U || alloc_size == 0ULL) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }

    uint64_t min_row_bytes = (uint64_t)width * (uint64_t)bpp;
    if ((uint64_t)stride_bytes < min_row_bytes) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }
    if ((stride_bytes % bpp) != 0U) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }

    uint64_t required_bytes = (uint64_t)stride_bytes * (uint64_t)height;
    if (required_bytes > UINT64_MAX - (uint64_t)KIRA_ART16_PAGE_MASK) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }
    uint64_t aligned_required =
        (required_bytes + (uint64_t)KIRA_ART16_PAGE_MASK) & ~(uint64_t)KIRA_ART16_PAGE_MASK;

    if ((alloc_size & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }
    if (alloc_size < aligned_required) {
        return KIRA_ART16_ERR_GRALLOC_STRIDE;
    }

    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_alloc_huge_buffer
 *   requires:   len > 0, out != NULL.
 *   ensures:    allocates backing via kira_huge_alloc (2 MiB MADV_HUGEPAGE mmap
 *               for len >= 2 MiB, unbounded sizing) and satisfies
 *               kira_huge_truss_buf_valid(out, len) on true return.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    populates *out.
 */
bool kira_art16_alloc_huge_buffer(size_t len,
                                  bool zero_init,
                                  kira_huge_buf_t *out) {
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (len == 0U) {
        return false;
    }
    if (!kira_huge_alloc(len, zero_init, out)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    if (!kira_huge_truss_buf_valid(out, len)) {
        kira_huge_free(out);
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

/*
 * Contract: kira_art16_free_huge_buffer
 *   requires:   buf may be NULL or a valid kira_huge_buf_t.
 *   ensures:    releases mapping/heap backing and zeroes *buf.
 *   terminates: O(1).
 *   effects:    unmaps or frees buffer memory and resets *buf.
 */
void kira_art16_free_huge_buffer(kira_huge_buf_t *buf) {
    kira_huge_free(buf);
}

/*
 * Contract: kira_art16_verify_apk_huge
 *   requires:   buf != NULL, len > 0, kira_huge_truss_buf_valid(buf, len), out may be NULL.
 *   ensures:    verifies APK and embedded ELF64 .so entries inside hugepage-backed
 *               buffer and sets out->hugepage_backed when out != NULL.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if out != NULL.
 */
kira_art16_status_t kira_art16_verify_apk_huge(const kira_huge_buf_t *buf,
                                               size_t len,
                                               kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (!kira_huge_truss_buf_valid(buf, len) || len == 0U) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    kira_art16_status_t rc = kira_art16_verify_apk((const uint8_t *)buf->ptr, len, &rep);
    rep.hugepage_backed = art16_buf_is_2m_16k_tiered(buf, len);
    if (out != NULL) {
        *out = rep;
    }
    return rc;
}

/*
 * Contract: kira_art16_verify_elf64_huge
 *   requires:   buf != NULL, len >= KIRA_ELF64_HDR_SIZE, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    runs kira_art16_verify_elf64_strict on hugepage-backed buffer
 *               and sets out->hugepage_backed when out != NULL.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL.
 */
kira_art16_status_t kira_art16_verify_elf64_huge(const kira_huge_buf_t *buf,
                                                 size_t len,
                                                 kira_art16_report_t *out) {
    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
    rep.status = KIRA_ART16_ERR_INVAL;

    if (!kira_huge_truss_buf_valid(buf, len) || len < KIRA_ELF64_HDR_SIZE) {
        if (out != NULL) {
            *out = rep;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    kira_art16_status_t rc = kira_art16_verify_elf64_strict((const uint8_t *)buf->ptr, len, &rep);
    rep.hugepage_backed = art16_buf_is_2m_16k_tiered(buf, len);
    if (out != NULL) {
        *out = rep;
    }
    return rc;
}

/*
 * Contract: kira_art16_verify_dm_huge
 *   requires:   buf != NULL, len > 0, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    runs kira_art16_verify_dm_header on hugepage-backed buffer.
 *   terminates: bounded by KIRA_ART16_DM_MAX_ENTRIES and len.
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_dm_huge(const kira_huge_buf_t *buf,
                                              size_t len,
                                              uint32_t expected_dex_crc32) {
    if (!kira_huge_truss_buf_valid(buf, len) || len == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }
    return kira_art16_verify_dm_header((const uint8_t *)buf->ptr, len, expected_dex_crc32);
}

/*
 * Contract: art16_build_selftest_elf
 *   requires:   buf != NULL with at least 256 writable bytes.
 *   ensures:    writes synthetic ELF64 LE header with 2 PT_LOAD + 1 PT_GNU_RELRO.
 *   terminates: O(1).
 *   effects:    writes buf[0..255].
 */
static void art16_build_selftest_elf(uint8_t buf[256],
                                     uint64_t load_align,
                                     uint64_t relro_memsz) {
    if (buf == NULL) {
        return;
    }
    memset(buf, 0, 256U);
    buf[0] = 0x7FU;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[4] = KIRA_ELF_CLASS_64;
    buf[5] = KIRA_ELF_DATA_LSB;
    buf[6] = KIRA_ELF_VER_CURRENT;
    art16_wr64le(buf + 32U, 64ULL); /* e_phoff */
    art16_wr16le(buf + 54U, 56U);   /* e_phentsize */
    art16_wr16le(buf + 56U, 3U);    /* e_phnum */

    /* PHDR 0: RX PT_LOAD */
    uint8_t *ph0 = buf + 64U;
    art16_wr32le(ph0 + 0U,  KIRA_PT_LOAD);
    art16_wr32le(ph0 + 4U,  5U);            /* PF_R | PF_X */
    art16_wr64le(ph0 + 8U,  0ULL);          /* p_offset */
    art16_wr64le(ph0 + 16U, 0ULL);          /* p_vaddr */
    art16_wr64le(ph0 + 32U, 0x4000ULL);     /* p_filesz */
    art16_wr64le(ph0 + 40U, 0x4000ULL);     /* p_memsz */
    art16_wr64le(ph0 + 48U, load_align);    /* p_align */

    /* PHDR 1: RW PT_LOAD */
    uint8_t *ph1 = buf + 120U;
    art16_wr32le(ph1 + 0U,  KIRA_PT_LOAD);
    art16_wr32le(ph1 + 4U,  6U);            /* PF_R | PF_W */
    art16_wr64le(ph1 + 8U,  0x4000ULL);     /* p_offset */
    art16_wr64le(ph1 + 16U, 0x8000ULL);     /* p_vaddr (congruent mod 16 KiB) */
    art16_wr64le(ph1 + 32U, 0x6000ULL);     /* p_filesz */
    art16_wr64le(ph1 + 40U, 0x8000ULL);     /* p_memsz */
    art16_wr64le(ph1 + 48U, load_align);    /* p_align */

    /* PHDR 2: PT_GNU_RELRO inside PHDR 1 */
    uint8_t *ph2 = buf + 176U;
    art16_wr32le(ph2 + 0U,  KIRA_PT_GNU_RELRO);
    art16_wr32le(ph2 + 4U,  4U);            /* PF_R */
    art16_wr64le(ph2 + 8U,  0x4000ULL);     /* p_offset */
    art16_wr64le(ph2 + 16U, 0x8000ULL);     /* p_vaddr */
    art16_wr64le(ph2 + 32U, relro_memsz);   /* p_filesz */
    art16_wr64le(ph2 + 40U, relro_memsz);   /* p_memsz */
    art16_wr64le(ph2 + 48U, 1ULL);
}

/*
 * Contract: art16_write_zip_lfh
 *   requires:   dst != NULL, name != NULL, payload != NULL when payload_len > 0.
 *   ensures:    writes a valid STORED ZIP Local File Header + name + extra + payload
 *               and returns total written bytes.
 *   terminates: O(name_len + payload_len).
 *   effects:    writes dst[0 .. 30 + name_len + extra_len + payload_len).
 */
static size_t art16_write_zip_lfh(uint8_t *dst,
                                  const char *name,
                                  uint16_t name_len,
                                  uint16_t extra_len,
                                  const uint8_t *payload,
                                  uint32_t payload_len) {
    if (dst == NULL || name == NULL) {
        return 0U;
    }
    uint32_t crc = (payload != NULL && payload_len > 0U)
                       ? kira_art16_crc32(payload, (size_t)payload_len)
                       : 0U;
    memset(dst, 0, KIRA_ZIP_LFH_SIZE);
    art16_wr32le(dst + 0U, KIRA_ZIP_LFH_MAGIC);
    art16_wr16le(dst + 4U, 20U);
    art16_wr16le(dst + 8U, KIRA_ZIP_METHOD_STORED);
    art16_wr32le(dst + 14U, crc);
    art16_wr32le(dst + 18U, payload_len);
    art16_wr32le(dst + 22U, payload_len);
    art16_wr16le(dst + 26U, name_len);
    art16_wr16le(dst + 28U, extra_len);
    memcpy(dst + KIRA_ZIP_LFH_SIZE, name, (size_t)name_len);
    if (extra_len > 0U) {
        memset(dst + KIRA_ZIP_LFH_SIZE + (size_t)name_len, 0, (size_t)extra_len);
    }
    if (payload != NULL && payload_len > 0U) {
        memcpy(dst + KIRA_ZIP_LFH_SIZE + (size_t)name_len + (size_t)extra_len,
               payload, (size_t)payload_len);
    }
    return KIRA_ZIP_LFH_SIZE + (size_t)name_len + (size_t)extra_len + (size_t)payload_len;
}

/*
 * Contract: kira_art16_verify_stack_heap_bounds
 *   requires:   stack_size > 0, heap_size > 0.
 *   ensures:    enforces 16 KiB alignment on stack/heap bases and sizes,
 *               stack_size <= KIRA_ART16_MAX_STACK_BYTES, user VA upper bound,
 *               overflow-safe range arithmetic, and non-overlap with guard_bytes.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_stack_heap_bounds(uint64_t stack_base,
                                                        uint64_t stack_size,
                                                        uint64_t heap_base,
                                                        uint64_t heap_size,
                                                        uint64_t guard_bytes) {
    if (stack_size == 0ULL || heap_size == 0ULL) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (stack_base == 0ULL || heap_base == 0ULL) {
        return KIRA_ART16_ERR_BOUNDS;
    }
    if ((stack_base & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL ||
        (stack_size & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL ||
        (heap_base  & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL ||
        (heap_size  & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) {
        return KIRA_ART16_ERR_BOUNDS;
    }
    if (stack_size > KIRA_ART16_MAX_STACK_BYTES) {
        return KIRA_ART16_ERR_BOUNDS;
    }
    if (stack_base > KIRA_ART16_MAX_USER_VA ||
        heap_base  > KIRA_ART16_MAX_USER_VA ||
        stack_size > KIRA_ART16_MAX_USER_VA - stack_base ||
        heap_size  > KIRA_ART16_MAX_USER_VA - heap_base) {
        return KIRA_ART16_ERR_BOUNDS;
    }

    uint64_t eff_guard = (guard_bytes < (uint64_t)KIRA_ART16_PAGE_SIZE)
                             ? (uint64_t)KIRA_ART16_PAGE_SIZE
                             : guard_bytes;
    uint64_t stack_end = stack_base + stack_size;
    uint64_t heap_end  = heap_base + heap_size;

    bool stack_below_heap =
        (eff_guard <= UINT64_MAX - stack_end) && ((stack_end + eff_guard) <= heap_base);
    bool heap_below_stack =
        (eff_guard <= UINT64_MAX - heap_end) && ((heap_end + eff_guard) <= stack_base);

    if (!stack_below_heap && !heap_below_stack) {
        return KIRA_ART16_ERR_BOUNDS;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: kira_art16_score_anomaly_i8
 *   requires:   none (NULL rep fails closed with 127).
 *   ensures:    returns 0-float INT8 anomaly score in [0, 127] evaluating 16 KiB
 *               p_align congruence, power-of-two >= 16 KiB min_load_align,
 *               cross-segment overlap, RELRO, W^X, bounds, and status.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
int8_t kira_art16_score_anomaly_i8(const kira_art16_report_t *rep) {
    if (rep == NULL) {
        return 127;
    }
    int32_t score = 0;
    if (!rep->p_align_congruent) {
        score = art16_sat_add_score(score, 48);
    }
    if (rep->cross_segment_overlap) {
        score = art16_sat_add_score(score, 48);
    }
    if (!rep->relro_aligned) {
        score = art16_sat_add_score(score, 32);
    }
    if (!rep->wx_compliant) {
        score = art16_sat_add_score(score, 48);
    }
    if (!rep->stack_heap_bounds_ok) {
        score = art16_sat_add_score(score, 32);
    }
    if (rep->min_load_align < (uint64_t)KIRA_ART16_PAGE_SIZE ||
        !art16_is_pow2_u64(rep->min_load_align)) {
        score = art16_sat_add_score(score, 32);
    }
    if (rep->status != KIRA_ART16_OK) {
        score = art16_sat_add_score(score, 24);
    }
    return (int8_t)score;
}

/*
 * Contract: art16_score_anomaly_i8
 *   requires:   none (NULL rep fails closed with 127).
 *   ensures:    delegates to kira_art16_score_anomaly_i8.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
static int8_t art16_score_anomaly_i8(const kira_art16_report_t *rep) {
    return kira_art16_score_anomaly_i8(rep);
}

/*
 * Contract: kira_art16_lsm_syscall_guard
 *   requires:   ev != NULL, threshold in [1, 127], rep and out may be NULL.
 *   ensures:    computes 0-float INT8 LSM syscall anomaly score over W^X flags,
 *               unknown prot_flags bits, sub-16 KiB exec mappings, 16 KiB
 *               alignment, domain risk, and optional ELF/APK report; fails
 *               closed if ev == NULL or threshold <= 0.
 *   terminates: O(1).
 *   effects:    writes *out if out != NULL; 0 B .bss, 0 float.
 */
kira_art16_status_t kira_art16_lsm_syscall_guard(const kira_art16_lsm_event_t *ev,
                                                 const kira_art16_report_t *rep,
                                                 int8_t threshold,
                                                 kira_art16_lsm_verdict_t *out) {
    kira_art16_lsm_verdict_t verdict;
    verdict.anomaly_score = 127;
    verdict.allow         = false;
    verdict.status        = KIRA_ART16_ERR_INVAL;

    if (ev == NULL || threshold <= 0) {
        if (out != NULL) {
            *out = verdict;
        }
        return KIRA_ART16_ERR_INVAL;
    }

    int32_t score = 0;
    const uint32_t known_prot_mask =
        KIRA_ART16_PROT_READ | KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC;
    if ((ev->prot_flags & ~known_prot_mask) != 0U) {
        score = art16_sat_add_score(score, 16);
    }
    bool wx_violated =
        ev->wx_transition ||
        ((ev->prot_flags & (KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC)) ==
         (KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC));

    if (wx_violated) {
        score = art16_sat_add_score(score, 64);
    }
    if (ev->addr > KIRA_ART16_MAX_USER_VA ||
        (ev->len > 0ULL &&
         (ev->addr > UINT64_MAX - ev->len ||
          ev->addr + ev->len > KIRA_ART16_MAX_USER_VA))) {
        score = art16_sat_add_score(score, 48);
    }
    if (((ev->prot_flags & KIRA_ART16_PROT_EXEC) != 0U) &&
        ev->addr < (uint64_t)KIRA_ART16_PAGE_SIZE) {
        score = art16_sat_add_score(score, 48);
    }
    if (((ev->prot_flags & KIRA_ART16_PROT_EXEC) != 0U) &&
        (((ev->addr & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) ||
         ((ev->len & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) ||
         (ev->len == 0ULL))) {
        score = art16_sat_add_score(score, 32);
    }
    if (ev->is_untrusted_domain) {
        score = art16_sat_add_score(score, 16);
        if (ev->high_risk_syscall) {
            score = art16_sat_add_score(score, 32);
        }
    } else if (ev->high_risk_syscall) {
        score = art16_sat_add_score(score, 16);
    }
    if (rep != NULL) {
        score = art16_sat_add_score(score, (int32_t)kira_art16_score_anomaly_i8(rep));
    }

    verdict.anomaly_score = (int8_t)score;
    if (wx_violated) {
        verdict.allow  = false;
        verdict.status = KIRA_ART16_ERR_WX_VIOLATION;
    } else if (score >= (int32_t)threshold) {
        verdict.allow  = false;
        verdict.status = KIRA_ART16_ERR_ANOMALY;
    } else {
        verdict.allow  = true;
        verdict.status = KIRA_ART16_OK;
    }

    if (out != NULL) {
        *out = verdict;
    }
    return verdict.status;
}

/*
 * Contract: kira_art16_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff cross-segment overlap, p_align congruence,
 *               hardened RELRO, W^X, stack/heap bounds, .dex/.vdex/.odex,
 *               O_NOFOLLOW/regular-file guard, multi-MiB hugepage arena, and
 *               0-float INT8 LSM guard checks pass.
 *   terminates: O(1) fixed test suite.
 *   effects:    temporary stack and hugepage test allocations (freed before return).
 */
int kira_art16_layer3_selftest(void) {
    uint8_t elf[256];
    kira_art16_report_t rep;

    /* 1. Cross-segment 16 KiB page overlap: PHDR0 [0x0000, 0x2000), PHDR1 [0x3000, 0x7000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr64le(elf + 64U + 32U, 0x2000ULL);  /* ph0 p_filesz */
    art16_wr64le(elf + 64U + 40U, 0x2000ULL);  /* ph0 p_memsz */
    art16_wr64le(elf + 120U + 8U, 0x3000ULL);  /* ph1 p_offset */
    art16_wr64le(elf + 120U + 16U, 0x3000ULL); /* ph1 p_vaddr (same 16 KiB page [0, 0x4000)) */
    art16_wr64le(elf + 120U + 32U, 0x4000ULL);
    art16_wr64le(elf + 120U + 40U, 0x4000ULL);
    art16_wr64le(elf + 176U + 16U, 0x3000ULL); /* relro inside ph1 */
    art16_wr64le(elf + 176U + 40U, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_LOAD ||
        !rep.cross_segment_overlap) {
        return -1;
    }

    /* 2. Full p_align congruence failure: p_align=64 KiB, p_offset=0x4000, p_vaddr=0x8000 */
    art16_build_selftest_elf(elf, 0x10000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64_strict(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_LOAD ||
        rep.p_align_congruent || rep.cross_segment_overlap) {
        return -2;
    }

    /* 3. Valid 64 KiB p_align congruence: p_offset=0x10000, p_vaddr=0x20000 */
    art16_build_selftest_elf(elf, 0x10000ULL, 0x8000ULL);
    art16_wr64le(elf + 120U + 8U, 0x10000ULL);
    art16_wr64le(elf + 120U + 16U, 0x20000ULL);
    art16_wr64le(elf + 176U + 8U, 0x10000ULL);
    art16_wr64le(elf + 176U + 16U, 0x20000ULL);
    art16_wr64le(elf + 176U + 32U, 0x6000ULL); /* relro p_filesz within ph1 p_filesz */
    if (kira_art16_verify_elf64_strict(elf, sizeof(elf), &rep) != KIRA_ART16_OK ||
        !rep.p_align_congruent || rep.cross_segment_overlap ||
        !rep.wx_compliant || !rep.stack_heap_bounds_ok) {
        return -3;
    }

    /* 4. Hardened RELRO start mid-page inside writable PT_LOAD (0x9000..0x10000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr64le(elf + 176U + 8U, 0x5000ULL);
    art16_wr64le(elf + 176U + 16U, 0x9000ULL);
    art16_wr64le(elf + 176U + 32U, 0x5000ULL);
    art16_wr64le(elf + 176U + 40U, 0x7000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -4;
    }

    /* 5. Hardened RELRO file-offset mismatch relative to containing PT_LOAD */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr64le(elf + 176U + 8U, 0x5000ULL); /* mismatched p_offset for p_vaddr 0x8000 */
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -5;
    }

    /* 6. Large (5 MiB) 2 MiB MADV_HUGEPAGE-backed APK + scan table verification */
    const size_t apk_buf_size = 5U * 1024U * 1024U; /* 5 MiB (> 2 MiB THP) */
    kira_huge_buf_t huge;
    if (!kira_art16_alloc_huge_buffer(apk_buf_size, true, &huge)) {
        return -6;
    }
    if (huge.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_art16_free_huge_buffer(&huge);
        return -7;
    }

    kira_art16_scan_table_t scan_tbl;
    /* 163840 * 32 B = 5 MiB scan table arena (2 MiB MADV_HUGEPAGE) */
    if (!kira_art16_scan_table_init(&scan_tbl, 163840U)) {
        kira_art16_free_huge_buffer(&huge);
        return -13;
    }
    if (scan_tbl.arena.mapped_len < 5U * 1024U * 1024U || !scan_tbl.hugepage_backed) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -14;
    }

    uint8_t *apk = (uint8_t *)huge.ptr;
    const char *pad_name = "assets/blob.bin";
    const uint16_t pad_name_len = 15U;
    /* Place blob so next entry's .so payload lands at 0x404000 (16 KiB-aligned) */
    const char *so_name = "lib/arm64-v8a/libkira.so";
    const uint16_t so_name_len = 24U;
    const size_t so_hdr_size = KIRA_ZIP_LFH_SIZE + (size_t)so_name_len;
    const size_t target_so_data_off = 0x404000U;
    const size_t pad_payload_len = target_so_data_off - (KIRA_ZIP_LFH_SIZE + (size_t)pad_name_len) - so_hdr_size;

    size_t off = art16_write_zip_lfh(apk, pad_name, pad_name_len, 0U, NULL, (uint32_t)pad_payload_len);
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    off += art16_write_zip_lfh(apk + off, so_name, so_name_len, 0U, elf, (uint32_t)sizeof(elf));

    if (kira_art16_verify_apk_with_table(apk, off, &scan_tbl, &rep) != KIRA_ART16_OK ||
        rep.apk_so_count != 1U || !rep.zip_offset_aligned ||
        !rep.relro_aligned || !rep.p_align_congruent ||
        !rep.wx_compliant || !rep.stack_heap_bounds_ok ||
        scan_tbl.count != 2U || scan_tbl.entries[1].kind != KIRA_ART16_ENTRY_SO ||
        scan_tbl.entries[1].aligned_16k != 1U) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -8;
    }

    if (kira_art16_verify_apk_huge(&huge, off, &rep) != KIRA_ART16_OK ||
        !rep.hugepage_backed) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -15;
    }

    /* Tamper with the .so entry's LFH CRC32 and verify gate rejects it */
    size_t so_lfh_pos = target_so_data_off - so_hdr_size;
    apk[so_lfh_pos + 14U] ^= 0xFFU;
    if (kira_art16_verify_apk_huge(&huge, off, &rep) != KIRA_ART16_ERR_ZIP_OFFSET ||
        rep.zip_offset_aligned) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -41;
    }

    /* Misalign the .so payload inside the 5 MiB APK by adding 4 bytes of extra_len */
    off = art16_write_zip_lfh(apk, pad_name, pad_name_len, 0U, NULL, (uint32_t)pad_payload_len);
    off += art16_write_zip_lfh(apk + off, so_name, so_name_len, 4U, elf, (uint32_t)sizeof(elf));
    if (kira_art16_verify_apk_huge(&huge, off, &rep) != KIRA_ART16_ERR_ZIP_OFFSET ||
        rep.zip_offset_aligned) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -9;
    }

    /* 7. 0-float INT8 anomaly guard + LSM syscall guard checks */
    if (art16_score_anomaly_i8(NULL) != 127) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -10;
    }
    kira_art16_report_t clean_rep;
    memset(&clean_rep, 0, sizeof(clean_rep));
    clean_rep.status = KIRA_ART16_OK;
    clean_rep.min_load_align = KIRA_ART16_PAGE_SIZE;
    clean_rep.relro_aligned = true;
    clean_rep.p_align_congruent = true;
    clean_rep.wx_compliant = true;
    clean_rep.stack_heap_bounds_ok = true;
    if (art16_score_anomaly_i8(&clean_rep) != 0) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -11;
    }
    if (art16_score_anomaly_i8(&rep) < 48) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -12;
    }

    /* 8. W^X and PT_GNU_STACK + stack/heap bounds checks */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr32le(elf + 64U + 4U, KIRA_PF_R | KIRA_PF_W | KIRA_PF_X); /* RWX PT_LOAD */
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_WX_VIOLATION ||
        rep.wx_compliant) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -16;
    }

    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    art16_wr32le(elf + 176U + 0U, KIRA_PT_GNU_STACK);
    art16_wr32le(elf + 176U + 4U, KIRA_PF_R | KIRA_PF_W | KIRA_PF_X); /* executable stack */
    art16_wr64le(elf + 176U + 40U, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_WX_VIOLATION ||
        rep.wx_compliant) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -17;
    }

    if (kira_art16_verify_stack_heap_bounds(0x100000ULL, 0x10000ULL,
                                            0x200000ULL, 0x40000ULL,
                                            KIRA_ART16_PAGE_SIZE) != KIRA_ART16_OK ||
        kira_art16_verify_stack_heap_bounds(0x100000ULL, 0x10000ULL,
                                            0x110000ULL, 0x40000ULL,
                                            KIRA_ART16_PAGE_SIZE) != KIRA_ART16_ERR_BOUNDS ||
        kira_art16_verify_stack_heap_bounds(0x101000ULL, 0x10000ULL,
                                            0x200000ULL, 0x40000ULL,
                                            KIRA_ART16_PAGE_SIZE) != KIRA_ART16_ERR_BOUNDS) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -18;
    }

    /* 9. 0-float INT8 LSM syscall guard */
    kira_art16_lsm_event_t lsm_ev;
    kira_art16_lsm_verdict_t lsm_verdict;
    memset(&lsm_ev, 0, sizeof(lsm_ev));
    lsm_ev.syscall_nr = 222U; /* mmap */
    lsm_ev.prot_flags = KIRA_ART16_PROT_READ | KIRA_ART16_PROT_EXEC;
    lsm_ev.addr = 0x400000ULL;
    lsm_ev.len = 0x10000ULL;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_OK ||
        !lsm_verdict.allow || lsm_verdict.anomaly_score != 0) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -19;
    }
    lsm_ev.prot_flags = KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_WX_VIOLATION ||
        lsm_verdict.allow || lsm_verdict.anomaly_score < 64) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -20;
    }
    lsm_ev.prot_flags = KIRA_ART16_PROT_READ | KIRA_ART16_PROT_EXEC;
    lsm_ev.addr = 0x401000ULL; /* 4 KiB misaligned */
    lsm_ev.is_untrusted_domain = true;
    lsm_ev.high_risk_syscall = true;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_ANOMALY ||
        lsm_verdict.allow || lsm_verdict.anomaly_score < KIRA_ART16_LSM_DEFAULT_THRESH) {
        kira_art16_scan_table_free(&scan_tbl);
        kira_art16_free_huge_buffer(&huge);
        return -21;
    }

    kira_art16_scan_table_free(&scan_tbl);
    kira_art16_free_huge_buffer(&huge);

    /* 10. Deterministic gate contract receipt chain */
    {
        typedef struct kira_art16_receipt {
            uint32_t magic;
            uint16_t version;
            uint16_t gate_id;
            uint32_t op_code;
            uint32_t status_code;
            uint64_t seq;
            uint64_t subject_hash;
            uint64_t prev_chain;
            uint64_t chain_digest;
            uint32_t crc32;
            uint32_t flags;
            uint64_t reserved;
        } kira_art16_receipt_t;

        _Static_assert(sizeof(kira_art16_receipt_t) == 64U,
                       "kira_art16_receipt_t must be 64 bytes");

        /*
         * Contract: art16_receipt_crc32 (inline via kira_art16_crc32)
         *   requires:   data != NULL when len > 0
         *   ensures:    returns deterministic IEEE 802.3 CRC32 of data[0..len)
         *   terminates: O(len)
         *   effects:    none (pure)
         */
        kira_art16_receipt_t r0, r1, r2;
        memset(&r0, 0, sizeof(r0));
        r0.magic = 0x4B545252U;
        r0.version = 1U;
        r0.gate_id = 2U; /* ART16 Gate */
        r0.op_code = 0x1600U;
        r0.status_code = 0U;
        r0.seq = 0ULL;
        r0.subject_hash = (uint64_t)clean_rep.min_load_align;
        r0.prev_chain = 0ULL;
        r0.chain_digest = 0x9E3779B97F4A7C15ULL ^ r0.subject_hash;
        r0.flags = 0x1U;
        r0.crc32 = kira_art16_crc32((const uint8_t *)&r0, 48U);

        r1 = r0;
        r1.seq = r0.seq + 1ULL;
        r1.op_code = 0x1601U;
        r1.status_code = (uint32_t)KIRA_ART16_OK;
        r1.subject_hash = ((uint64_t)clean_rep.pt_load_count << 32U) |
                          (uint64_t)clean_rep.relro_aligned;
        r1.prev_chain = r0.chain_digest;
        r1.chain_digest = (r1.prev_chain * 1099511628211ULL) ^
                          r1.subject_hash ^ ((uint64_t)r1.op_code << 16U) ^
                          (uint64_t)r1.seq;
        r1.flags = 0x3U;
        r1.crc32 = kira_art16_crc32((const uint8_t *)&r1, 48U);

        r2 = r1;
        r2.seq = r1.seq + 1ULL;
        r2.op_code = 0x1602U;
        r2.status_code = (uint32_t)lsm_verdict.allow;
        r2.subject_hash = (uint64_t)(uint8_t)lsm_verdict.anomaly_score;
        r2.prev_chain = r1.chain_digest;
        r2.chain_digest = (r2.prev_chain * 1099511628211ULL) ^
                          r2.subject_hash ^ ((uint64_t)r2.op_code << 16U) ^
                          (uint64_t)r2.seq;
        r2.flags = 0x7U;
        r2.crc32 = kira_art16_crc32((const uint8_t *)&r2, 48U);

        if (r1.magic != 0x4B545252U || r1.version != 1U ||
            r1.seq != r0.seq + 1ULL || r1.prev_chain != r0.chain_digest ||
            r1.crc32 != kira_art16_crc32((const uint8_t *)&r1, 48U) ||
            r2.seq != r1.seq + 1ULL || r2.prev_chain != r1.chain_digest ||
            r2.crc32 != kira_art16_crc32((const uint8_t *)&r2, 48U)) {
            return -22;
        }
        /* Tamper detection check */
        r2.subject_hash ^= 0xFFULL;
        if (r2.crc32 == kira_art16_crc32((const uint8_t *)&r2, 48U)) {
            return -23;
        }
    }

    /* 11. O_NOFOLLOW/regular-file guard, DEX header, and LSM VA wraparound checks */
    if (art16_open_nofollow_ro(NULL) >= 0 ||
        art16_open_nofollow_ro("") >= 0 ||
        art16_open_nofollow_ro("/dev/null") >= 0 ||
        art16_open_nofollow_ro("../evil.so") >= 0 ||
        art16_open_nofollow_ro("lib\\evil.so") >= 0 ||
        art16_open_nofollow_ro("bad\npath") >= 0) {
        return -24;
    }
    {
        uint8_t dex[KIRA_DEX_HEADER_SIZE];
        memset(dex, 0, sizeof(dex));
        dex[0] = (uint8_t)'d';
        dex[1] = (uint8_t)'e';
        dex[2] = (uint8_t)'x';
        dex[3] = (uint8_t)'\n';
        dex[4] = (uint8_t)'0';
        dex[5] = (uint8_t)'3';
        dex[6] = (uint8_t)'9';
        dex[7] = 0U;
        art16_wr32le(dex + 32U, KIRA_DEX_HEADER_SIZE);
        art16_wr32le(dex + 36U, KIRA_DEX_HEADER_SIZE);
        art16_wr32le(dex + 40U, KIRA_DEX_ENDIAN_TAG);
        if (art16_verify_dex_header(dex, sizeof(dex)) != KIRA_ART16_OK) {
            return -25;
        }
        art16_wr32le(dex + 32U, KIRA_DEX_HEADER_SIZE + 16U); /* exceeds buffer */
        if (art16_verify_dex_header(dex, sizeof(dex)) != KIRA_ART16_ERR_ODEX_CORRUPT) {
            return -26;
        }
    }
    lsm_ev.prot_flags = KIRA_ART16_PROT_READ;
    lsm_ev.addr = UINT64_MAX - 0x4000ULL;
    lsm_ev.len = 0x8000ULL;
    lsm_ev.is_untrusted_domain = false;
    lsm_ev.high_risk_syscall = false;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_ANOMALY ||
        lsm_verdict.allow || lsm_verdict.anomaly_score < KIRA_ART16_LSM_DEFAULT_THRESH) {
        return -27;
    }

    /* 12. NULL/invalid-threshold fail-closed, ZIP path traversal, encrypted .dm, and zero-len VA checks */
    if (kira_art16_verify_elf64(NULL, 64U, &rep) != KIRA_ART16_ERR_INVAL ||
        kira_art16_verify_apk(NULL, 30U, &rep) != KIRA_ART16_ERR_INVAL ||
        kira_art16_verify_dm_header(NULL, 30U, 0U) != KIRA_ART16_ERR_INVAL ||
        kira_art16_verify_vdex_header(NULL, 12U, NULL) != KIRA_ART16_ERR_INVAL ||
        kira_art16_verify_odex_header(NULL, 64U, NULL) != KIRA_ART16_ERR_INVAL ||
        kira_art16_lsm_syscall_guard(NULL, NULL, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_INVAL ||
        lsm_verdict.allow || lsm_verdict.anomaly_score != 127 ||
        kira_art16_lsm_syscall_guard(&lsm_ev, NULL, 0, &lsm_verdict) != KIRA_ART16_ERR_INVAL ||
        lsm_verdict.allow) {
        return -28;
    }

    {
        uint8_t bad_zip[64];
        memset(bad_zip, 0, sizeof(bad_zip));
        size_t zoff = art16_write_zip_lfh(bad_zip, "../evil.so", 10U, 0U, NULL, 0U);
        if (kira_art16_verify_apk(bad_zip, zoff, &rep) != KIRA_ART16_ERR_ZIP_OFFSET ||
            kira_art16_verify_dm_header(bad_zip, zoff, 0U) != KIRA_ART16_ERR_DM_CORRUPT) {
            return -29;
        }
        const uint8_t prof[8] = { 'p', 'r', 'o', 0, '0', '1', '5', 0 };
        zoff = art16_write_zip_lfh(bad_zip, "primary.prof", 12U, 0U, prof, (uint32_t)sizeof(prof));
        art16_wr16le(bad_zip + 6U, 0x0001U); /* encrypted flag */
        if (kira_art16_verify_dm_header(bad_zip, zoff, 0U) != KIRA_ART16_ERR_DM_CORRUPT) {
            return -30;
        }
    }

    lsm_ev.addr = KIRA_ART16_MAX_USER_VA + (uint64_t)KIRA_ART16_PAGE_SIZE;
    lsm_ev.len = 0ULL;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_ANOMALY ||
        lsm_verdict.allow || lsm_verdict.anomaly_score < KIRA_ART16_LSM_DEFAULT_THRESH) {
        return -31;
    }

    /* 13. NULL-page executable mapping must be flagged as an anomaly */
    lsm_ev.prot_flags = KIRA_ART16_PROT_READ | KIRA_ART16_PROT_EXEC;
    lsm_ev.addr = 0ULL;
    lsm_ev.len = (uint64_t)KIRA_ART16_PAGE_SIZE;
    lsm_ev.is_untrusted_domain = false;
    lsm_ev.high_risk_syscall = false;
    lsm_ev.wx_transition = false;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_ANOMALY ||
        lsm_verdict.allow || lsm_verdict.anomaly_score < KIRA_ART16_LSM_DEFAULT_THRESH) {
        return -32;
    }

    /* 14. 2 MiB/16 KiB hugepage tier predicate and 0-float INT8 latency risk guard */
    if (art16_buf_is_2m_16k_tiered(NULL, KIRA_HUGEPAGE_SIZE) ||
        art16_huge_latency_risk_i8(NULL, KIRA_HUGEPAGE_SIZE) != 127) {
        return -33;
    }
    {
        kira_huge_buf_t heap_fake;
        uint8_t stack_byte = 0U;
        heap_fake.ptr = &stack_byte;
        heap_fake.mapped_len = 0U;
        heap_fake.hugepage_hint = true; /* must NOT claim 2 MiB hugepage backing */
        if (art16_buf_is_2m_16k_tiered(&heap_fake, KIRA_HUGEPAGE_SIZE)) {
            return -34;
        }
        int8_t fake_risk = art16_huge_latency_risk_i8(&heap_fake, KIRA_HUGEPAGE_SIZE);
        if (fake_risk < 32) {
            return -35;
        }
        kira_huge_buf_t arena2m;
        if (!kira_art16_alloc_huge_buffer(KIRA_HUGEPAGE_SIZE, false, &arena2m)) {
            return -36;
        }
        bool tiered_ok = art16_buf_is_2m_16k_tiered(&arena2m, KIRA_HUGEPAGE_SIZE);
        int8_t arena_risk = art16_huge_latency_risk_i8(&arena2m, KIRA_HUGEPAGE_SIZE);
        kira_art16_free_huge_buffer(&arena2m);
        if (!tiered_ok || arena_risk > 16) {
            return -37;
        }
    }

    /* 15. Hardened RELRO p_filesz must fit within containing PT_LOAD p_filesz */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x8000ULL);
    art16_wr64le(elf + 176U + 32U, 0x7000ULL); /* relro p_filesz > ph1 p_filesz (0x6000) */
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -38;
    }

    /* 16. Unknown prot_flags bit adds risk; sub-16 KiB exec mapping is blocked */
    lsm_ev.prot_flags = KIRA_ART16_PROT_READ | 0x80U;
    lsm_ev.addr = 0x400000ULL;
    lsm_ev.len = (uint64_t)KIRA_ART16_PAGE_SIZE;
    lsm_ev.is_untrusted_domain = false;
    lsm_ev.high_risk_syscall = false;
    lsm_ev.wx_transition = false;
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_OK ||
        lsm_verdict.anomaly_score < 16) {
        return -39;
    }
    lsm_ev.prot_flags = KIRA_ART16_PROT_READ | KIRA_ART16_PROT_EXEC;
    lsm_ev.addr = 0x1000ULL; /* non-zero sub-16 KiB exec address */
    if (kira_art16_lsm_syscall_guard(&lsm_ev, &clean_rep, KIRA_ART16_LSM_DEFAULT_THRESH, &lsm_verdict) != KIRA_ART16_ERR_ANOMALY ||
        lsm_verdict.allow || lsm_verdict.anomaly_score < KIRA_ART16_LSM_DEFAULT_THRESH) {
        return -40;
    }

    /* 17. DEX link_off header-overlap rejection and non-pow2 min_load_align penalty */
    {
        uint8_t dex_link[KIRA_DEX_HEADER_SIZE];
        memset(dex_link, 0, sizeof(dex_link));
        dex_link[0] = (uint8_t)'d';
        dex_link[1] = (uint8_t)'e';
        dex_link[2] = (uint8_t)'x';
        dex_link[3] = (uint8_t)'\n';
        dex_link[4] = (uint8_t)'0';
        dex_link[5] = (uint8_t)'3';
        dex_link[6] = (uint8_t)'9';
        dex_link[7] = 0U;
        art16_wr32le(dex_link + 32U, KIRA_DEX_HEADER_SIZE);
        art16_wr32le(dex_link + 36U, KIRA_DEX_HEADER_SIZE);
        art16_wr32le(dex_link + 40U, KIRA_DEX_ENDIAN_TAG);
        art16_wr32le(dex_link + 44U, 16U); /* link_size != 0 */
        art16_wr32le(dex_link + 48U, 0U);  /* link_off overlaps header */
        if (art16_verify_dex_header(dex_link, sizeof(dex_link)) != KIRA_ART16_ERR_ODEX_CORRUPT) {
            return -42;
        }
        kira_art16_report_t non_pow2_rep = clean_rep;
        non_pow2_rep.min_load_align = 24576ULL; /* 24 KiB: >= 16 KiB but not power of two */
        if (kira_art16_score_anomaly_i8(&non_pow2_rep) < 32) {
            return -43;
        }
    }

    /* 18. DEX table directory bounds, Adler32 checksum, APK .dex gate, and INT8 saturation */
    {
        uint8_t dex_full[KIRA_DEX_HEADER_SIZE + 16U];
        memset(dex_full, 0, sizeof(dex_full));
        dex_full[0] = (uint8_t)'d';
        dex_full[1] = (uint8_t)'e';
        dex_full[2] = (uint8_t)'x';
        dex_full[3] = (uint8_t)'\n';
        dex_full[4] = (uint8_t)'0';
        dex_full[5] = (uint8_t)'3';
        dex_full[6] = (uint8_t)'9';
        dex_full[7] = 0U;
        art16_wr32le(dex_full + 32U, (uint32_t)sizeof(dex_full));
        art16_wr32le(dex_full + 36U, KIRA_DEX_HEADER_SIZE);
        art16_wr32le(dex_full + 40U, KIRA_DEX_ENDIAN_TAG);
        /* Valid string_ids table: 2 * 4 = 8 bytes at 0x70 */
        art16_wr32le(dex_full + 56U, 2U);
        art16_wr32le(dex_full + 60U, KIRA_DEX_HEADER_SIZE);
        /* Compute and store valid Adler32 */
        uint32_t adler = art16_adler32(dex_full + 12U, sizeof(dex_full) - 12U);
        art16_wr32le(dex_full + 8U, adler);
        if (art16_verify_dex_header(dex_full, sizeof(dex_full)) != KIRA_ART16_OK) {
            return -44;
        }

        /* APK containing valid 4-byte-aligned STORED classes.dex (extra_len = 3 -> 30+11+3=44) */
        uint8_t dex_apk[256];
        memset(dex_apk, 0, sizeof(dex_apk));
        size_t dex_apk_len = art16_write_zip_lfh(dex_apk, "classes.dex", 11U, 3U,
                                                 dex_full, (uint32_t)sizeof(dex_full));
        if (kira_art16_verify_apk(dex_apk, dex_apk_len, &rep) != KIRA_ART16_OK) {
            return -45;
        }

        /* Misaligned (extra_len = 0 -> 30+11=41) STORED classes.dex must be rejected */
        dex_apk_len = art16_write_zip_lfh(dex_apk, "classes.dex", 11U, 0U,
                                          dex_full, (uint32_t)sizeof(dex_full));
        if (kira_art16_verify_apk(dex_apk, dex_apk_len, &rep) != KIRA_ART16_ERR_ODEX_CORRUPT) {
            return -46;
        }

        /* Tampered Adler32 inside valid DEX header must be rejected */
        art16_wr32le(dex_full + 8U, adler ^ 1U);
        if (art16_verify_dex_header(dex_full, sizeof(dex_full)) != KIRA_ART16_ERR_ODEX_CORRUPT) {
            return -47;
        }

        /* Overflowing class_defs_size * 32 must be rejected */
        art16_wr32le(dex_full + 8U, 0U);
        art16_wr32le(dex_full + 96U, 0x10000000U);
        art16_wr32le(dex_full + 100U, KIRA_DEX_HEADER_SIZE);
        if (art16_verify_dex_header(dex_full, sizeof(dex_full)) != KIRA_ART16_ERR_ODEX_CORRUPT) {
            return -48;
        }

        /* Saturating INT8 score helper bounds check */
        if (art16_sat_add_score(100, 50) != 127 ||
            art16_sat_add_score(10, -25) != 0 ||
            art16_sat_add_score(127, INT32_MAX) != 127) {
            return -49;
        }
    }

    return 0;
}

/*
 * Contract: art16_check_elf64_exec_ready_16k
 *   requires:   elf != NULL, len >= KIRA_ELF64_HDR_SIZE; out_exec_loads may be NULL.
 *   ensures:    verifies ELF64 LE magic, phdr table bounds, file-backed PT_LOAD
 *               bounds (p_offset + p_filesz <= len), 16 KiB p_align power-of-two
 *               and congruence, cross-segment 16 KiB non-overlap, W^X on PT_LOAD
 *               and PT_GNU_STACK, non-duplicate file-backed PT_GNU_RELRO
 *               containment/offset/16 KiB page-boundary invariants,
 *               user VA bounds, and at least one executable PT_LOAD segment for
 *               launch readiness.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out_exec_loads when non-NULL; 0 B .bss, 0 heap.
 */
static kira_art16_status_t art16_check_elf64_exec_ready_16k(
    const uint8_t *elf,
    size_t len,
    uint32_t *out_exec_loads) {
    if (out_exec_loads != NULL) {
        *out_exec_loads = 0U;
    }
    if (elf == NULL || len < KIRA_ELF64_HDR_SIZE) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (elf[0] != 0x7FU || elf[1] != (uint8_t)'E' ||
        elf[2] != (uint8_t)'L' || elf[3] != (uint8_t)'F' ||
        elf[4] != KIRA_ELF_CLASS_64 || elf[5] != KIRA_ELF_DATA_LSB ||
        elf[6] != KIRA_ELF_VER_CURRENT) {
        return KIRA_ART16_ERR_INVAL;
    }

    uint64_t phoff   = art16_rd64le(elf + 32U);
    uint16_t ehsize  = art16_rd16le(elf + 52U);
    uint16_t phentsz = art16_rd16le(elf + 54U);
    uint16_t phnum   = art16_rd16le(elf + 56U);

    if ((ehsize != 0U && ehsize < KIRA_ELF64_HDR_SIZE) ||
        phentsz < KIRA_ELF64_PHDR_MIN || phnum == 0U ||
        phnum > KIRA_ART16_MAX_PHNUM) {
        return KIRA_ART16_ERR_INVAL;
    }
    if (phoff < (uint64_t)KIRA_ELF64_HDR_SIZE ||
        phoff > (uint64_t)len ||
        (uint64_t)phnum * (uint64_t)phentsz > (uint64_t)len - phoff) {
        return KIRA_ART16_ERR_INVAL;
    }

    uint32_t pt_load_count = 0U;
    uint32_t exec_loads = 0U;
    bool has_stack = false;
    bool has_relro = false;
    uint64_t relro_offset = 0ULL;
    uint64_t relro_start  = 0ULL;
    uint64_t relro_filesz = 0ULL;
    uint64_t relro_end    = 0ULL;
    uint64_t load_starts[KIRA_ART16_MAX_PHNUM];
    uint64_t load_ends[KIRA_ART16_MAX_PHNUM];
    uint32_t load_range_count = 0U;

    for (uint16_t i = 0U; i < phnum; ++i) {
        const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
        uint32_t p_type   = art16_rd32le(ph + 0U);
        uint32_t p_flags  = art16_rd32le(ph + 4U);
        uint64_t p_offset = art16_rd64le(ph + 8U);
        uint64_t p_vaddr  = art16_rd64le(ph + 16U);
        uint64_t p_filesz = art16_rd64le(ph + 32U);
        uint64_t p_memsz  = art16_rd64le(ph + 40U);
        uint64_t p_align  = art16_rd64le(ph + 48U);

        if (p_type == KIRA_PT_LOAD) {
            if (p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz ||
                p_offset > (uint64_t)len ||
                p_filesz > (uint64_t)len - p_offset) {
                return KIRA_ART16_ERR_INVAL;
            }
            if ((p_flags & (KIRA_PF_W | KIRA_PF_X)) == (KIRA_PF_W | KIRA_PF_X)) {
                return KIRA_ART16_ERR_WX_VIOLATION;
            }
            if (p_vaddr + p_memsz > KIRA_ART16_MAX_USER_VA) {
                return KIRA_ART16_ERR_BOUNDS;
            }
            if (p_align < (uint64_t)KIRA_ART16_PAGE_SIZE ||
                !art16_is_pow2_u64(p_align)) {
                return KIRA_ART16_ERR_ALIGN_LOAD;
            }
            if ((p_offset & (p_align - 1ULL)) != (p_vaddr & (p_align - 1ULL)) ||
                (p_offset & (uint64_t)KIRA_ART16_PAGE_MASK) !=
                    (p_vaddr & (uint64_t)KIRA_ART16_PAGE_MASK)) {
                return KIRA_ART16_ERR_ALIGN_LOAD;
            }
            if (p_memsz > 0ULL) {
                uint64_t raw_end = p_vaddr + p_memsz;
                if (raw_end > UINT64_MAX - (uint64_t)KIRA_ART16_PAGE_MASK) {
                    return KIRA_ART16_ERR_INVAL;
                }
                uint64_t va_start = p_vaddr & ~(uint64_t)KIRA_ART16_PAGE_MASK;
                uint64_t va_end   = (raw_end + (uint64_t)KIRA_ART16_PAGE_MASK) &
                                    ~(uint64_t)KIRA_ART16_PAGE_MASK;
                for (uint32_t k = 0U; k < load_range_count; ++k) {
                    if (va_start < load_ends[k] && load_starts[k] < va_end) {
                        return KIRA_ART16_ERR_ALIGN_LOAD;
                    }
                }
                if (load_range_count < KIRA_ART16_MAX_PHNUM) {
                    load_starts[load_range_count] = va_start;
                    load_ends[load_range_count]   = va_end;
                    load_range_count++;
                }
            }
            pt_load_count++;
            if ((p_flags & KIRA_PF_X) != 0U) {
                exec_loads++;
            }
        } else if (p_type == KIRA_PT_GNU_STACK) {
            if (has_stack) {
                return KIRA_ART16_ERR_INVAL;
            }
            has_stack = true;
            if ((p_flags & KIRA_PF_X) != 0U) {
                return KIRA_ART16_ERR_WX_VIOLATION;
            }
            if (p_memsz > KIRA_ART16_MAX_STACK_BYTES) {
                return KIRA_ART16_ERR_BOUNDS;
            }
        } else if (p_type == KIRA_PT_GNU_RELRO) {
            if (has_relro || p_memsz == 0ULL ||
                p_vaddr > UINT64_MAX - p_memsz ||
                p_offset > UINT64_MAX - p_filesz ||
                p_filesz > p_memsz ||
                p_offset > (uint64_t)len ||
                p_filesz > (uint64_t)len - p_offset) {
                return KIRA_ART16_ERR_INVAL;
            }
            has_relro    = true;
            relro_offset = p_offset;
            relro_start  = p_vaddr;
            relro_filesz = p_filesz;
            relro_end    = p_vaddr + p_memsz;
        }
    }

    if (pt_load_count == 0U || exec_loads == 0U) {
        return KIRA_ART16_ERR_INVAL;
    }

    if (has_relro) {
        bool contained = false;
        for (uint16_t i = 0U; i < phnum; ++i) {
            const uint8_t *ph = elf + (size_t)phoff + (size_t)i * (size_t)phentsz;
            uint32_t p_type   = art16_rd32le(ph + 0U);
            uint32_t p_flags  = art16_rd32le(ph + 4U);
            uint64_t p_offset = art16_rd64le(ph + 8U);
            uint64_t p_vaddr  = art16_rd64le(ph + 16U);
            uint64_t p_filesz = art16_rd64le(ph + 32U);
            uint64_t p_memsz  = art16_rd64le(ph + 40U);

            if (p_type != KIRA_PT_LOAD) {
                continue;
            }
            uint64_t load_end = p_vaddr + p_memsz;
            if (relro_start >= p_vaddr && relro_end <= load_end) {
                contained = true;
                if (relro_filesz > 0ULL) {
                    if (relro_offset < p_offset ||
                        (relro_offset - p_offset) != (relro_start - p_vaddr)) {
                        return KIRA_ART16_ERR_ALIGN_RELRO;
                    }
                    uint64_t relro_off_delta = relro_offset - p_offset;
                    if (relro_off_delta > p_filesz ||
                        relro_filesz > p_filesz - relro_off_delta) {
                        return KIRA_ART16_ERR_ALIGN_RELRO;
                    }
                }
                if ((p_flags & KIRA_PF_X) != 0U) {
                    return KIRA_ART16_ERR_ALIGN_RELRO;
                }
                if ((p_flags & KIRA_PF_W) != 0U) {
                    if (relro_start > p_vaddr &&
                        (relro_start & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) {
                        return KIRA_ART16_ERR_ALIGN_RELRO;
                    }
                    if ((relro_end & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL &&
                        relro_end < load_end) {
                        return KIRA_ART16_ERR_ALIGN_RELRO;
                    }
                }
                break;
            }
        }
        if (!contained) {
            return KIRA_ART16_ERR_ALIGN_RELRO;
        }
    }

    if (out_exec_loads != NULL) {
        *out_exec_loads = exec_loads;
    }
    return KIRA_ART16_OK;
}

/*
 * Contract: art16_alloc_2m_staging_arena
 *   requires:   requested_bytes > 0, out != NULL.
 *   ensures:    allocates a staging arena via kira_huge_alloc_tier with minimum
 *               tier KIRA_HUGE_TIER_2M (2 MiB MADV_HUGEPAGE on Linux POSIX, no
 *               artificial 4 MiB cap) and verifies truss validity and 16 KiB
 *               pointer alignment on success; zeroes *out on failure.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    populates *out with arena mapping/allocation metadata.
 */
static bool art16_alloc_2m_staging_arena(size_t requested_bytes,
                                         bool zero_init,
                                         kira_huge_buf_t *out) {
    if (out == NULL || requested_bytes == 0U) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    size_t target_bytes = (requested_bytes < KIRA_HUGEPAGE_SIZE)
                              ? KIRA_HUGEPAGE_SIZE
                              : requested_bytes;
    if (!kira_huge_alloc_tier(target_bytes, KIRA_HUGE_TIER_2M, zero_init, out)) {
        memset(out, 0, sizeof(*out));
        return false;
    }
    if (!kira_huge_truss_buf_valid(out, target_bytes) ||
        !kira_huge_truss_is_aligned(out->ptr, (size_t)KIRA_ART16_PAGE_SIZE)) {
        kira_huge_free(out);
        memset(out, 0, sizeof(*out));
        return false;
    }
    return true;
}

/*
 * Contract: art16_page_gate_lsm_score_i8
 *   requires:   ev may be NULL (fail-closed 127); rep and staging_buf may be NULL.
 *   ensures:    returns 0-float INT8 anomaly score in [0..126] for valid inputs,
 *               or 127 (fail-closed) when ev is NULL or staging_buf fails truss
 *               validation. Incorporates W^X transitions, unknown prot bits,
 *               16 KiB executable alignment, VA bounds, optional ELF/APK report
 *               score, and optional hugepage staging latency risk.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
static int8_t art16_page_gate_lsm_score_i8(const kira_art16_lsm_event_t *ev,
                                           const kira_art16_report_t *rep,
                                           const kira_huge_buf_t *staging_buf,
                                           size_t min_staging_bytes) {
    if (ev == NULL) {
        return 127;
    }
    int32_t score = 0;
    const uint32_t known_prot = KIRA_ART16_PROT_READ |
                                KIRA_ART16_PROT_WRITE |
                                KIRA_ART16_PROT_EXEC;
    if ((ev->prot_flags & ~known_prot) != 0U) {
        score = art16_sat_add_score(score, 16);
    }
    if (((ev->prot_flags & (KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC)) ==
         (KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC)) ||
        ev->wx_transition) {
        score = art16_sat_add_score(score, 64);
    }
    if (ev->addr > UINT64_MAX - ev->len ||
        ev->addr > KIRA_ART16_MAX_USER_VA ||
        (ev->addr + ev->len) > KIRA_ART16_MAX_USER_VA) {
        score = art16_sat_add_score(score, 56);
    }
    if ((ev->prot_flags & KIRA_ART16_PROT_EXEC) != 0U) {
        if (ev->addr < (uint64_t)KIRA_ART16_PAGE_SIZE) {
            score = art16_sat_add_score(score, 48);
        }
        if (((ev->addr & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) ||
            ((ev->len & (uint64_t)KIRA_ART16_PAGE_MASK) != 0ULL) ||
            (ev->len == 0ULL)) {
            score = art16_sat_add_score(score, 32);
        }
    }
    if (ev->is_untrusted_domain) {
        score = art16_sat_add_score(score, 16);
    }
    if (ev->high_risk_syscall) {
        score = art16_sat_add_score(score, 24);
    }
    if (rep != NULL) {
        int8_t rep_score = art16_score_anomaly_i8(rep);
        score = art16_sat_add_score(score, (int32_t)rep_score);
    }
    if (staging_buf != NULL) {
        int8_t huge_risk = art16_huge_latency_risk_i8(staging_buf, min_staging_bytes);
        if (huge_risk >= 127) {
            return 127;
        }
        score = art16_sat_add_score(score, (int32_t)huge_risk);
    }
    if (score < 0) {
        return 0;
    }
    if (score > 126) {
        return 126;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_art16_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all ELF64, RELRO, APK .so, .dm, .vdex, .odex,
 *               gralloc, hugepage, and scan-table self-tests pass.
 *   terminates: O(1) fixed test suite.
 *   effects:    temporary stack and hugepage test allocations (freed before return).
 */
int kira_art16_selftest(void) {
    uint8_t elf[256];
    kira_art16_report_t rep;

    /* 1. Valid 16 KiB aligned ELF64 + aligned RELRO (0x8000 + 0x4000 = 0xC000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_OK ||
        rep.pt_load_count != 2U || rep.min_load_align != 0x4000ULL || !rep.relro_aligned ||
        !rep.p_align_congruent || rep.cross_segment_overlap) {
        return -1;
    }

    /* 2. Misaligned 4 KiB PT_LOAD */
    art16_build_selftest_elf(elf, 0x1000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_LOAD) {
        return -2;
    }

    /* 3. Misaligned RELRO end inside writable PT_LOAD (0x8000 + 0x1000 = 0x9000 < 0x10000) */
    art16_build_selftest_elf(elf, 0x4000ULL, 0x1000ULL);
    if (kira_art16_verify_elf64(elf, sizeof(elf), &rep) != KIRA_ART16_ERR_ALIGN_RELRO ||
        rep.relro_aligned) {
        return -3;
    }

    /* 4. APK .so ZIP offset gate */
    if (kira_art16_verify_apk_so_offset(0x8000ULL, 0U, KIRA_ART16_PAGE_SIZE) != KIRA_ART16_OK ||
        kira_art16_verify_apk_so_offset(0x1000ULL, 0U, KIRA_ART16_PAGE_SIZE) != KIRA_ART16_ERR_ZIP_OFFSET ||
        kira_art16_verify_apk_so_offset(0x8000ULL, 8U, KIRA_ART16_PAGE_SIZE) != KIRA_ART16_ERR_ZIP_OFFSET) {
        return -4;
    }

    /* 5. Synthetic .dm ZIP with stored primary.prof */
    const uint8_t prof_payload[12] = { 'p', 'r', 'o', 0, '0', '1', '5', 0, 1, 2, 3, 4 };
    uint32_t prof_crc = kira_art16_crc32(prof_payload, sizeof(prof_payload));
    uint8_t dm[64];
    memset(dm, 0, sizeof(dm));
    art16_wr32le(dm + 0U,  KIRA_ZIP_LFH_MAGIC);
    art16_wr16le(dm + 4U,  20U);
    art16_wr16le(dm + 8U,  KIRA_ZIP_METHOD_STORED);
    art16_wr32le(dm + 14U, prof_crc);
    art16_wr32le(dm + 18U, (uint32_t)sizeof(prof_payload));
    art16_wr32le(dm + 22U, (uint32_t)sizeof(prof_payload));
    art16_wr16le(dm + 26U, 12U); /* strlen("primary.prof") */
    art16_wr16le(dm + 28U, 0U);
    memcpy(dm + 30U, "primary.prof", 12U);
    memcpy(dm + 42U, prof_payload, sizeof(prof_payload));

    if (kira_art16_verify_dm_header(dm, 54U, prof_crc) != KIRA_ART16_OK ||
        kira_art16_verify_dm_header(dm, 54U, prof_crc ^ 1U) != KIRA_ART16_ERR_DM_CORRUPT) {
        return -5;
    }

    /* 6. gbm_gralloc 16 KiB stride & buffer alignment check */
    /* 1920x1080 RGBA8888: 7680 * 1080 = 8294400 -> align_up_16k = 8306688 */
    if (kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8306688ULL) != KIRA_ART16_OK ||
        kira_art16_verify_gralloc_stride(1920U, 1080U, 4U, 7680U, 8294400ULL) != KIRA_ART16_ERR_GRALLOC_STRIDE ||
        kira_art16_verify_gralloc_stride(0xFFFFFFFFU, 0xFFFFFFFFU, 4U, 0xFFFFFFFFU, 16384ULL) != KIRA_ART16_ERR_GRALLOC_STRIDE) {
        return -6;
    }

    /* 7. Large (5 MiB) 2 MiB MADV_HUGEPAGE-backed .dm and ELF64 verification */
    const size_t huge_len = 5U * 1024U * 1024U;
    kira_huge_buf_t huge;
    if (!kira_art16_alloc_huge_buffer(huge_len, true, &huge)) {
        return -8;
    }
    uint8_t *huge_bytes = (uint8_t *)huge.ptr;
    size_t dm_off = art16_write_zip_lfh(huge_bytes, "primary.prof", 12U, 0U,
                                        prof_payload, (uint32_t)sizeof(prof_payload));
    if (kira_art16_verify_dm_huge(&huge, dm_off, prof_crc) != KIRA_ART16_OK ||
        kira_art16_verify_dm_huge(&huge, dm_off, prof_crc ^ 1U) != KIRA_ART16_ERR_DM_CORRUPT) {
        kira_art16_free_huge_buffer(&huge);
        return -9;
    }
    art16_build_selftest_elf(huge_bytes, 0x4000ULL, 0x4000ULL);
    if (kira_art16_verify_elf64_huge(&huge, huge_len, &rep) != KIRA_ART16_OK ||
        !rep.hugepage_backed) {
        kira_art16_free_huge_buffer(&huge);
        return -10;
    }
    kira_art16_free_huge_buffer(&huge);

    /* 8. .vdex header validation (valid + overflowing section bounds) */
    uint8_t vdex_buf[48];
    memset(vdex_buf, 0, sizeof(vdex_buf));
    vdex_buf[0] = (uint8_t)'v';
    vdex_buf[1] = (uint8_t)'d';
    vdex_buf[2] = (uint8_t)'e';
    vdex_buf[3] = (uint8_t)'x';
    vdex_buf[4] = (uint8_t)'0';
    vdex_buf[5] = (uint8_t)'2';
    vdex_buf[6] = (uint8_t)'7';
    vdex_buf[7] = 0U;
    art16_wr32le(vdex_buf + 8U, 2U); /* num_sections */
    art16_wr32le(vdex_buf + 12U, KIRA_VDEX_SEC_CHECKSUM);
    art16_wr32le(vdex_buf + 16U, 36U);
    art16_wr32le(vdex_buf + 20U, 4U);
    art16_wr32le(vdex_buf + 24U, KIRA_VDEX_SEC_DEX);
    art16_wr32le(vdex_buf + 28U, 40U);
    art16_wr32le(vdex_buf + 32U, 8U);

    kira_art16_vdex_info_t vdex_info;
    if (kira_art16_verify_vdex_header(vdex_buf, sizeof(vdex_buf), &vdex_info) != KIRA_ART16_OK ||
        vdex_info.verifier_version != 27U || vdex_info.num_sections != 2U ||
        !vdex_info.has_checksum_section || !vdex_info.has_dex_section) {
        return -11;
    }
    art16_wr32le(vdex_buf + 32U, 100U); /* overflows 48-byte buffer */
    if (kira_art16_verify_vdex_header(vdex_buf, sizeof(vdex_buf), &vdex_info) != KIRA_ART16_ERR_VDEX_CORRUPT) {
        return -12;
    }
    art16_wr32le(vdex_buf + 28U, 38U); /* overlaps section 0 [36, 40) */
    art16_wr32le(vdex_buf + 32U, 8U);
    if (kira_art16_verify_vdex_header(vdex_buf, sizeof(vdex_buf), &vdex_info) != KIRA_ART16_ERR_VDEX_CORRUPT) {
        return -17;
    }

    /* 9. .odex (OAT + ELF64) header validation */
    const size_t oat_len = 24576U;
    kira_huge_buf_t oat_huge;
    if (!kira_art16_alloc_huge_buffer(oat_len, true, &oat_huge)) {
        return -16;
    }
    uint8_t *oat_buf = (uint8_t *)oat_huge.ptr;
    oat_buf[0] = (uint8_t)'o';
    oat_buf[1] = (uint8_t)'a';
    oat_buf[2] = (uint8_t)'t';
    oat_buf[3] = (uint8_t)'\n';
    oat_buf[4] = (uint8_t)'2';
    oat_buf[5] = (uint8_t)'3';
    oat_buf[6] = (uint8_t)'8';
    oat_buf[7] = 0U;
    art16_wr32le(oat_buf + 12U, 2U);      /* ARM64 */
    art16_wr32le(oat_buf + 20U, 1U);      /* dex_file_count */
    art16_wr32le(oat_buf + 24U, 128U);    /* oat_dex_files_offset */
    art16_wr32le(oat_buf + 28U, 16384U);  /* executable_offset (16 KiB aligned) */
    art16_wr32le(oat_buf + 60U, 16U);     /* key_value_store_size */

    kira_art16_odex_info_t odex_info;
    if (kira_art16_verify_odex_header(oat_buf, oat_len, &odex_info) != KIRA_ART16_OK ||
        odex_info.oat_version != 238U || !odex_info.exec_16k_aligned || odex_info.elf_container) {
        kira_art16_free_huge_buffer(&oat_huge);
        return -13;
    }
    art16_wr32le(oat_buf + 28U, 4096U); /* 4 KiB misaligned executable_offset */
    if (kira_art16_verify_odex_header(oat_buf, oat_len, &odex_info) != KIRA_ART16_ERR_ALIGN_LOAD ||
        odex_info.exec_16k_aligned) {
        kira_art16_free_huge_buffer(&oat_huge);
        return -14;
    }
    kira_art16_free_huge_buffer(&oat_huge);

    art16_build_selftest_elf(elf, 0x4000ULL, 0x4000ULL);
    if (kira_art16_verify_odex_header(elf, sizeof(elf), &odex_info) != KIRA_ART16_OK ||
        !odex_info.elf_container || !odex_info.exec_16k_aligned) {
        return -15;
    }

    if (kira_art16_layer3_selftest() != 0) {
        return -7;
    }

    /* 10. File-backed ELF64 PT_LOAD readiness, 2 MiB staging arena (>4 MiB), and INT8 LSM/page-gate score */
    {
        const size_t staging_req = 5U * 1024U * 1024U;
        kira_huge_buf_t staging;
        if (!art16_alloc_2m_staging_arena(staging_req, true, &staging)) {
            return -18;
        }
        uint8_t *staged_elf = (uint8_t *)staging.ptr;
        art16_build_selftest_elf(staged_elf, 0x4000ULL, 0x4000ULL);

        uint32_t exec_loads = 0U;
        if (art16_check_elf64_exec_ready_16k(staged_elf, 0xA000U, &exec_loads) != KIRA_ART16_OK ||
            exec_loads != 1U) {
            kira_huge_free(&staging);
            return -19;
        }
        /* Truncated buffer (256 B < p_offset + p_filesz) must fail closed */
        if (art16_check_elf64_exec_ready_16k(staged_elf, 256U, &exec_loads) != KIRA_ART16_ERR_INVAL) {
            kira_huge_free(&staging);
            return -20;
        }
        /* 4 KiB PT_LOAD alignment must fail exec readiness */
        art16_build_selftest_elf(staged_elf, 0x1000ULL, 0x4000ULL);
        if (art16_check_elf64_exec_ready_16k(staged_elf, 0xA000U, &exec_loads) != KIRA_ART16_ERR_ALIGN_LOAD) {
            kira_huge_free(&staging);
            return -21;
        }

        /* 0-float INT8 LSM/page-gate anomaly guard: NULL -> 127, valid -> [0..126] */
        if (art16_page_gate_lsm_score_i8(NULL, NULL, NULL, 0U) != 127) {
            kira_huge_free(&staging);
            return -22;
        }
        kira_art16_lsm_event_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.syscall_nr = 222U;
        ev.prot_flags = KIRA_ART16_PROT_READ | KIRA_ART16_PROT_EXEC;
        ev.addr = 0x400000ULL;
        ev.len = (uint64_t)KIRA_ART16_PAGE_SIZE;
        int8_t clean_score = art16_page_gate_lsm_score_i8(&ev, NULL, &staging, staging_req);
        if (clean_score < 0 || clean_score > 16) {
            kira_huge_free(&staging);
            return -23;
        }
        ev.prot_flags = KIRA_ART16_PROT_WRITE | KIRA_ART16_PROT_EXEC;
        ev.wx_transition = true;
        ev.is_untrusted_domain = true;
        ev.high_risk_syscall = true;
        ev.addr = 0x1000ULL;
        int8_t high_score = art16_page_gate_lsm_score_i8(&ev, NULL, &staging, staging_req);
        kira_huge_free(&staging);
        if (high_score < 64 || high_score > 126) {
            return -24;
        }
    }

    return 0;
}
