#if !defined(_DEFAULT_SOURCE) && defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif
#define _POSIX_C_SOURCE 200809L

#include "kira_dex.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Contract: kira_dex_module
 *   requires:   non-NULL DEX buffer/path and valid output info pointer.
 *   ensures:    validates DEX magic, header, Adler-32, section bounds, and 5-byte ULEB128 without overflow.
 *   terminates: bounded by file_size and KIRA_DEX_ULEB128_MAX_BYTES.
 *   effects:    writes parsed DEX info struct only.
 */

#define KIRA_DEX_ADLER_MOD     65521U
#define KIRA_DEX_ADLER_NMAX    5552U
#define KIRA_DEX_MAP_ITEM_SIZE 12U

static uint32_t rd_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static bool is_ascii_digit(uint8_t c) {
    return (c >= (uint8_t)'0' && c <= (uint8_t)'9');
}

/*
 * Contract: parse_magic_version
 *   requires:   buf != NULL.
 *   ensures:    parses 8-byte DEX magic ("dex\n035\0".."dex\n040\0"), distinguishing
 *               malformed prefix/terminator (KIRA_DEX_ERR_MAGIC) from unsupported
 *               version (KIRA_DEX_ERR_VERSION); writes *out_version on KIRA_DEX_OK if non-NULL.
 *   terminates: O(1).
 *   effects:    writes *out_version if non-NULL and valid.
 */
static int parse_magic_version(const uint8_t *buf, size_t len, uint32_t *out_version) {
    if (len < KIRA_DEX_MAGIC_SIZE) {
        return KIRA_DEX_ERR_TRUNCATED;
    }

    if (buf[0] != (uint8_t)'d' ||
        buf[1] != (uint8_t)'e' ||
        buf[2] != (uint8_t)'x' ||
        buf[3] != (uint8_t)'\n' ||
        buf[7] != 0U) {
        return KIRA_DEX_ERR_MAGIC;
    }

    if (!is_ascii_digit(buf[4]) ||
        !is_ascii_digit(buf[5]) ||
        !is_ascii_digit(buf[6])) {
        return KIRA_DEX_ERR_MAGIC;
    }

    uint32_t version = (uint32_t)(buf[4] - (uint8_t)'0') * 100U +
                       (uint32_t)(buf[5] - (uint8_t)'0') * 10U +
                       (uint32_t)(buf[6] - (uint8_t)'0');

    if (version < KIRA_DEX_VERSION_MIN || version > KIRA_DEX_VERSION_MAX) {
        return KIRA_DEX_ERR_VERSION;
    }

    if (out_version != NULL) {
        *out_version = version;
    }
    return KIRA_DEX_OK;
}

/*
 * Contract: check_table_bounds
 *   requires:   none.
 *   ensures:    returns true iff empty table has off==0, or non-empty table fits within
 *               [header_size, file_size] without integer overflow and satisfies optional 4-byte alignment.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool check_table_bounds(uint32_t count,
                               uint32_t off,
                               uint32_t elem_size,
                               uint32_t header_size,
                               uint32_t file_size,
                               bool require_align4) {
    if (elem_size == 0U || header_size > file_size) {
        return false;
    }

    if (count == 0U) {
        return (off == 0U);
    }

    if (off < header_size || off > file_size) {
        return false;
    }

    if (require_align4 && ((off & 3U) != 0U)) {
        return false;
    }

    uint64_t remaining = (uint64_t)file_size - (uint64_t)off;
    if ((uint64_t)count > remaining / (uint64_t)elem_size) {
        return false;
    }

    return true;
}

/*
 * Contract: validate_section_tables
 *   requires:   out != NULL with header_size and file_size initialized.
 *   ensures:    validates link/ID/class_def/data section bounds and map_off 4-byte header room.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int validate_section_tables(const kira_dex_info_t *out) {
    if (!check_table_bounds(out->link_size, out->link_off, 1U,
                            out->header_size, out->file_size, false) ||
        !check_table_bounds(out->string_ids_size, out->string_ids_off,
                            KIRA_DEX_STRING_ID_ITEM_SIZE,
                            out->header_size, out->file_size, true) ||
        !check_table_bounds(out->type_ids_size, out->type_ids_off,
                            KIRA_DEX_TYPE_ID_ITEM_SIZE,
                            out->header_size, out->file_size, true) ||
        !check_table_bounds(out->proto_ids_size, out->proto_ids_off,
                            KIRA_DEX_PROTO_ID_ITEM_SIZE,
                            out->header_size, out->file_size, true) ||
        !check_table_bounds(out->field_ids_size, out->field_ids_off,
                            KIRA_DEX_FIELD_ID_ITEM_SIZE,
                            out->header_size, out->file_size, true) ||
        !check_table_bounds(out->method_ids_size, out->method_ids_off,
                            KIRA_DEX_METHOD_ID_ITEM_SIZE,
                            out->header_size, out->file_size, true) ||
        !check_table_bounds(out->class_defs_size, out->class_defs_off,
                            KIRA_DEX_CLASS_DEF_ITEM_SIZE,
                            out->header_size, out->file_size, true) ||
        !check_table_bounds(out->data_size, out->data_off, 1U,
                            out->header_size, out->file_size, true)) {
        return KIRA_DEX_ERR_SECTION_BOUNDS;
    }

    if (out->map_off != 0U) {
        if (out->map_off < out->header_size ||
            (out->map_off & 3U) != 0U ||
            out->map_off > out->file_size ||
            (uint64_t)out->file_size - (uint64_t)out->map_off < 4ULL) {
            return KIRA_DEX_ERR_SECTION_BOUNDS;
        }
    }

    return KIRA_DEX_OK;
}

#define KIRA_DEX_PRESSURE_FAIL_CLOSED ((int8_t)127)
#define KIRA_DEX_PRESSURE_MAX_OK      ((int8_t)126)

/*
 * Contract: kira_dex_estimate_table_bytes
 *   requires:   info != NULL, out_bytes != NULL.
 *   ensures:    computes the exact total byte footprint of the six primary DEX
 *               ID/def tables (string_ids, type_ids, proto_ids, field_ids,
 *               method_ids, class_defs) using overflow-checked 64-bit math.
 *   terminates: O(1).
 *   effects:    writes *out_bytes on success; leaves *out_bytes at 0 on error.
 */
static bool kira_dex_estimate_table_bytes(const kira_dex_info_t *info,
                                          uint64_t *out_bytes) {
    if (info == NULL || out_bytes == NULL) {
        return false;
    }
    *out_bytes = 0U;

    const uint64_t sizes[6] = {
        (uint64_t)info->string_ids_size * (uint64_t)KIRA_DEX_STRING_ID_ITEM_SIZE,
        (uint64_t)info->type_ids_size   * (uint64_t)KIRA_DEX_TYPE_ID_ITEM_SIZE,
        (uint64_t)info->proto_ids_size  * (uint64_t)KIRA_DEX_PROTO_ID_ITEM_SIZE,
        (uint64_t)info->field_ids_size  * (uint64_t)KIRA_DEX_FIELD_ID_ITEM_SIZE,
        (uint64_t)info->method_ids_size * (uint64_t)KIRA_DEX_METHOD_ID_ITEM_SIZE,
        (uint64_t)info->class_defs_size * (uint64_t)KIRA_DEX_CLASS_DEF_ITEM_SIZE
    };

    uint64_t total = 0U;
    for (size_t i = 0U; i < 6U; ++i) {
        if (sizes[i] > UINT64_MAX - total) {
            return false;
        }
        total += sizes[i];
    }

    *out_bytes = total;
    return true;
}

/*
 * Contract: kira_dex_rss_pressure_int8
 *   requires:   none (returns 127 fail-closed when info == NULL or budget_bytes == 0).
 *   ensures:    zero-float INT8 class/method RSS pressure guard returning [0..126]
 *               when estimated DEX footprint fits within budget_bytes, or 127
 *               (fail-closed) on overflow, invalid arguments, or budget overrun.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_dex_rss_pressure_int8(const kira_dex_info_t *info,
                                         uint64_t budget_bytes) {
    if (info == NULL || budget_bytes == 0U) {
        return KIRA_DEX_PRESSURE_FAIL_CLOSED;
    }

    uint64_t table_bytes = 0U;
    if (!kira_dex_estimate_table_bytes(info, &table_bytes)) {
        return KIRA_DEX_PRESSURE_FAIL_CLOSED;
    }

    uint64_t footprint = (uint64_t)info->file_size;
    if (table_bytes > footprint) {
        footprint = table_bytes;
    }

    if (footprint > budget_bytes) {
        return KIRA_DEX_PRESSURE_FAIL_CLOSED;
    }

    /*
     * Compute floor(footprint * 126 / budget_bytes) without 64-bit overflow:
     * use direct multiply-divide when safe, or MSB-to-LSB Horner reduction otherwise.
     */
    const uint64_t scale = (uint64_t)KIRA_DEX_PRESSURE_MAX_OK;
    if (footprint == budget_bytes) {
        return (int8_t)scale;
    }

    uint64_t score = 0U;
    if (footprint <= UINT64_MAX / scale) {
        score = (footprint * scale) / budget_bytes;
    } else {
        /*
         * Exact overflow-free floor(footprint * 126 / budget_bytes) for
         * footprint < budget_bytes via 7-step MSB-to-LSB Horner reduction.
         */
        uint64_t q = 0U;
        uint64_t rem = 0U;
        for (int bit = 6; bit >= 0; --bit) {
            q <<= 1U;
            if (rem >= budget_bytes - rem) {
                rem -= (budget_bytes - rem);
                q += 1U;
            } else {
                rem <<= 1U;
            }
            if (((scale >> (unsigned)bit) & 1U) != 0U) {
                if (rem >= budget_bytes - footprint) {
                    rem -= (budget_bytes - footprint);
                    q += 1U;
                } else {
                    rem += footprint;
                }
            }
        }
        score = q;
    }

    if (score > scale) {
        return KIRA_DEX_PRESSURE_MAX_OK;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_dex_stage_table_buffer
 *   requires:   out != NULL, table_bytes > 0.
 *   ensures:    allocates an mTHP-aligned buffer (2 MiB MADV_HUGEPAGE for
 *               table_bytes >= KIRA_HUGEPAGE_SIZE, natural mTHP tier below
 *               2 MiB) via kira_huge_alloc_tier up to KIRA_DEX_MAX_FILE_SIZE,
 *               and verifies buffer postconditions with kira_huge_truss_buf_valid.
 *   terminates: O(1) syscall/allocator call.
 *   effects:    initializes *out; maps anonymous memory or allocates heap.
 */
static int kira_dex_stage_table_buffer(size_t table_bytes, kira_huge_buf_t *out) {
    if (out == NULL || table_bytes == 0U) {
        return KIRA_DEX_ERR_ARGS;
    }
    if ((uint64_t)table_bytes > (uint64_t)KIRA_DEX_MAX_FILE_SIZE) {
        return KIRA_DEX_ERR_TOO_LARGE;
    }

    memset(out, 0, sizeof(*out));
    kira_huge_tier_t tier = (table_bytes >= KIRA_HUGEPAGE_SIZE)
                                ? KIRA_HUGE_TIER_2M
                                : kira_huge_select_tier(table_bytes);

    if (!kira_huge_alloc_tier(table_bytes, tier, false, out) ||
        !kira_huge_truss_buf_valid(out, table_bytes)) {
        kira_huge_free(out);
        return KIRA_DEX_ERR_IO;
    }

    return KIRA_DEX_OK;
}


/*
 * Contract: kira_dex_adler32
 *   requires:   buf != NULL when len > 0.
 *   ensures:    returns standard Adler-32 checksum over buf[0..len-1], or 1 if empty/NULL.
 *   terminates: O(len), chunked by KIRA_DEX_ADLER_NMAX (5552).
 *   effects:    none (pure).
 */
uint32_t kira_dex_adler32(const uint8_t *buf, size_t len) {
    uint32_t a = 1U;
    uint32_t b = 0U;

    if (buf == NULL || len == 0U) {
        return 1U;
    }

    size_t i = 0U;
    while (i < len) {
        size_t chunk = len - i;
        if (chunk > KIRA_DEX_ADLER_NMAX) {
            chunk = KIRA_DEX_ADLER_NMAX;
        }
        size_t end = i + chunk;
        while ((end - i) >= 8U) {
            a += (uint32_t)buf[i];      b += a;
            a += (uint32_t)buf[i + 1U]; b += a;
            a += (uint32_t)buf[i + 2U]; b += a;
            a += (uint32_t)buf[i + 3U]; b += a;
            a += (uint32_t)buf[i + 4U]; b += a;
            a += (uint32_t)buf[i + 5U]; b += a;
            a += (uint32_t)buf[i + 6U]; b += a;
            a += (uint32_t)buf[i + 7U]; b += a;
            i += 8U;
        }
        for (; i < end; ++i) {
            a += (uint32_t)buf[i];
            b += a;
        }
        a %= KIRA_DEX_ADLER_MOD;
        b %= KIRA_DEX_ADLER_MOD;
    }

    return (b << 16) | a;
}

/*
 * Contract: kira_dex_detect
 *   requires:   none (returns false if buf == NULL or len < KIRA_DEX_MAGIC_SIZE).
 *   ensures:    returns true iff buf[0..7] is a valid supported DEX magic/version.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_dex_detect(const uint8_t *buf, size_t len) {
    if (buf == NULL) {
        return false;
    }
    return (parse_magic_version(buf, len, NULL) == KIRA_DEX_OK);
}

/*
 * Contract: kira_dex_decode_uleb128
 *   requires:   buf != NULL, out_val != NULL, off <= len.
 *   ensures:    decodes <= 5-byte ULEB128 without 32-bit overflow or buffer overrun.
 *   terminates: at most KIRA_DEX_ULEB128_MAX_BYTES (5) iterations.
 *   effects:    writes *out_val and optionally *out_consumed.
 */
int kira_dex_decode_uleb128(const uint8_t *buf,
                            size_t len,
                            size_t off,
                            uint32_t *out_val,
                            size_t *out_consumed) {
    if (buf == NULL || out_val == NULL) {
        return KIRA_DEX_ERR_ARGS;
    }

    *out_val = 0U;
    if (out_consumed != NULL) {
        *out_consumed = 0U;
    }

    if (off >= len) {
        return KIRA_DEX_ERR_TRUNCATED;
    }

    uint32_t val = 0U;
    size_t avail = len - off;

    for (size_t i = 0U; i < KIRA_DEX_ULEB128_MAX_BYTES; ++i) {
        if (i >= avail) {
            return KIRA_DEX_ERR_TRUNCATED;
        }

        uint8_t byte = buf[off + i];

        /*
         * A valid 32-bit ULEB128 uses at most 5 bytes, and the 5th byte may
         * only populate bits [28..31] (value <= 0x0F, continuation bit clear).
         * Any higher bit (0xF0) indicates either a >5-byte sequence or 32-bit
         * integer overflow.
         */
        if (i == (KIRA_DEX_ULEB128_MAX_BYTES - 1U) && (byte & 0xF0U) != 0U) {
            return KIRA_DEX_ERR_ULEB128;
        }

        val |= ((uint32_t)(byte & 0x7FU)) << (i * 7U);

        if ((byte & 0x80U) == 0U) {
            *out_val = val;
            if (out_consumed != NULL) {
                *out_consumed = i + 1U;
            }
            return KIRA_DEX_OK;
        }
    }

    return KIRA_DEX_ERR_ULEB128;
}

/*
 * Contract: parse_header_fields
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    validates len >= KIRA_DEX_HEADER_SIZE, magic/version, endian tag,
 *               header_size == KIRA_DEX_HEADER_SIZE, and file_size >= header_size;
 *               populates *out fields without reading past buf[0..111].
 *   terminates: O(1).
 *   effects:    writes *out.
 */
static int parse_header_fields(const uint8_t *buf, size_t len, kira_dex_info_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_DEX_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    if (len < KIRA_DEX_HEADER_SIZE) {
        return KIRA_DEX_ERR_TRUNCATED;
    }

    uint32_t version = 0U;
    int rc = parse_magic_version(buf, len, &version);
    if (rc != KIRA_DEX_OK) {
        return rc;
    }

    memcpy(out->magic, buf, KIRA_DEX_MAGIC_SIZE);
    out->version = version;

    out->checksum = rd_le32(buf + 8U);
    memcpy(out->signature, buf + 12U, KIRA_DEX_SHA1_SIZE);

    out->file_size   = rd_le32(buf + 32U);
    out->header_size = rd_le32(buf + 36U);
    out->endian_tag  = rd_le32(buf + 40U);

    if (out->endian_tag != KIRA_DEX_ENDIAN_CONSTANT) {
        return KIRA_DEX_ERR_ENDIAN;
    }

    if (out->header_size != KIRA_DEX_HEADER_SIZE) {
        return KIRA_DEX_ERR_HEADER_SIZE;
    }

    if (out->file_size < KIRA_DEX_HEADER_SIZE) {
        return KIRA_DEX_ERR_FILE_SIZE;
    }

    out->link_size       = rd_le32(buf + 44U);
    out->link_off        = rd_le32(buf + 48U);
    out->map_off         = rd_le32(buf + 52U);
    out->string_ids_size = rd_le32(buf + 56U);
    out->string_ids_off  = rd_le32(buf + 60U);
    out->type_ids_size   = rd_le32(buf + 64U);
    out->type_ids_off    = rd_le32(buf + 68U);
    out->proto_ids_size  = rd_le32(buf + 72U);
    out->proto_ids_off   = rd_le32(buf + 76U);
    out->field_ids_size  = rd_le32(buf + 80U);
    out->field_ids_off   = rd_le32(buf + 84U);
    out->method_ids_size = rd_le32(buf + 88U);
    out->method_ids_off  = rd_le32(buf + 92U);
    out->class_defs_size = rd_le32(buf + 96U);
    out->class_defs_off  = rd_le32(buf + 100U);
    out->data_size       = rd_le32(buf + 104U);
    out->data_off        = rd_le32(buf + 108U);

    return KIRA_DEX_OK;
}

/*
 * Contract: kira_dex_parse_header_only
 *   requires:   buf != NULL, out != NULL, len >= KIRA_DEX_HEADER_SIZE.
 *   ensures:    validates 112-byte DEX header, endian tag, and section table bounds.
 *   terminates: O(1).
 *   effects:    writes *out.
 */
int kira_dex_parse_header_only(const uint8_t *buf, size_t len, kira_dex_info_t *out) {
    int rc = parse_header_fields(buf, len, out);
    if (rc != KIRA_DEX_OK) {
        return rc;
    }

    return validate_section_tables(out);
}

/*
 * Contract: kira_dex_parse
 *   requires:   buf != NULL, out != NULL, len >= KIRA_DEX_HEADER_SIZE.
 *   ensures:    validates DEX header, file_size <= len, Adler-32 over [12..file_size), section bounds,
 *               and map_list item array bounds when map_off != 0.
 *   terminates: O(file_size).
 *   effects:    writes *out.
 */
int kira_dex_parse(const uint8_t *buf, size_t len, kira_dex_info_t *out) {
    int rc = parse_header_fields(buf, len, out);
    if (rc != KIRA_DEX_OK) {
        return rc;
    }

    if ((uint64_t)out->file_size > (uint64_t)len) {
        return KIRA_DEX_ERR_FILE_SIZE;
    }

    /* Validate Adler-32 checksum over bytes [12..file_size) */
    size_t checksum_len = (size_t)out->file_size - KIRA_DEX_CHECKSUM_START;
    out->computed_checksum = kira_dex_adler32(buf + KIRA_DEX_CHECKSUM_START, checksum_len);
    out->checksum_valid = (out->computed_checksum == out->checksum);
    if (!out->checksum_valid) {
        return KIRA_DEX_ERR_CHECKSUM;
    }

    /* Validate section table bounds against file_size */
    rc = validate_section_tables(out);
    if (rc != KIRA_DEX_OK) {
        return rc;
    }

    /* Validate map_list entry array bounds (4-byte count + count * 12-byte items) */
    if (out->map_off != 0U) {
        uint32_t map_count = rd_le32(buf + out->map_off);
        uint64_t map_avail = (uint64_t)out->file_size - (uint64_t)out->map_off - 4ULL;
        if ((uint64_t)map_count > map_avail / (uint64_t)KIRA_DEX_MAP_ITEM_SIZE) {
            return KIRA_DEX_ERR_SECTION_BOUNDS;
        }
    }

    /* Defense-in-depth: fail-closed INT8 RSS pressure guard on table footprint */
    if (kira_dex_rss_pressure_int8(out, (uint64_t)KIRA_DEX_MAX_FILE_SIZE) ==
        KIRA_DEX_PRESSURE_FAIL_CLOSED) {
        return KIRA_DEX_ERR_TOO_LARGE;
    }

    return KIRA_DEX_OK;
}

/*
 * Contract: is_safe_dex_path
 *   requires:   none (returns false if path == NULL or empty).
 *   ensures:    returns true iff path has no control chars (0x00..0x1F, 0x7F)
 *               and no ".." path traversal segments bounded by '/' or string ends.
 *   terminates: O(strlen(path)).
 *   effects:    none (pure).
 */
static bool is_safe_dex_path(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return false;
    }

    const char *seg = path;
    for (const char *p = path; ; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '\0' || c == '/') {
            size_t seg_len = (size_t)(p - seg);
            if (seg_len == 2U && seg[0] == '.' && seg[1] == '.') {
                return false;
            }
            if (c == '\0') {
                break;
            }
            seg = p + 1;
            continue;
        }
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return false;
        }
    }

    return true;
}

/*
 * Contract: kira_dex_parse_file
 *   requires:   non-NULL, non-empty path without control chars or ".." traversal segments; out != NULL.
 *   ensures:    reads regular file (no symlinks) up to KIRA_DEX_MAX_FILE_SIZE using
 *               2 MiB MADV_HUGEPAGE backing for >= 2 MiB DEX files, then validates DEX.
 *   terminates: bounded by KIRA_DEX_MAX_FILE_SIZE.
 *   effects:    reads file descriptor, maps/frees hugepage buffer, writes *out.
 */
int kira_dex_parse_file(const char *path, kira_dex_info_t *out) {
    if (!is_safe_dex_path(path) || out == NULL) {
        return KIRA_DEX_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));

    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return KIRA_DEX_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_DEX_ERR_IO;
    }

    if (st.st_size < 0) {
        close(fd);
        return KIRA_DEX_ERR_IO;
    }

    if ((uint64_t)st.st_size > (uint64_t)KIRA_DEX_MAX_FILE_SIZE) {
        close(fd);
        return KIRA_DEX_ERR_TOO_LARGE;
    }

    size_t len = (size_t)st.st_size;
    if (len < KIRA_DEX_HEADER_SIZE) {
        close(fd);
        return KIRA_DEX_ERR_TRUNCATED;
    }

#if defined(__unix__) || defined(__APPLE__)
    void *mapped = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped != MAP_FAILED) {
        close(fd);
        if (!kira_huge_truss_range_valid(mapped, len)) {
            (void)munmap(mapped, len);
            return KIRA_DEX_ERR_IO;
        }
        if (len >= KIRA_HUGEPAGE_SIZE) {
            (void)kira_huge_advise_region(mapped, len);
        }
        int rc = kira_dex_parse((const uint8_t *)mapped, len, out);
        (void)munmap(mapped, len);
        return rc;
    }
#endif

    kira_huge_buf_t huge_buf;
    int stage_rc = kira_dex_stage_table_buffer(len, &huge_buf);
    if (stage_rc != KIRA_DEX_OK) {
        close(fd);
        return stage_rc;
    }
    uint8_t *buf = (uint8_t *)huge_buf.ptr;

    size_t total = 0U;
    while (total < len) {
        ssize_t n = read(fd, buf + total, len - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_huge_free(&huge_buf);
            close(fd);
            return KIRA_DEX_ERR_IO;
        }
        if (n == 0) {
            kira_huge_free(&huge_buf);
            close(fd);
            return KIRA_DEX_ERR_IO;
        }
        total += (size_t)n;
    }
    close(fd);

    int rc = kira_dex_parse(buf, len, out);
    kira_huge_free(&huge_buf);
    return rc;
}

/*
 * Contract: kira_dex_min_api_level
 *   requires:   none.
 *   ensures:    returns minimum Android API level for supported DEX version, or 0 if unknown.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
uint32_t kira_dex_min_api_level(uint32_t version) {
    switch (version) {
        case 35U: return 1U;
        case 36U: return 21U;
        case 37U: return 24U;
        case 38U: return 26U;
        case 39U: return 28U;
        case 40U: return 30U;
        default:  return 0U;
    }
}

/*
 * Contract: kira_dex_format_signature
 *   requires:   sig != NULL, buf != NULL, buf_size >= KIRA_DEX_SHA1_SIZE * 2 + 1.
 *   ensures:    writes 40-char lowercase hex SHA-1 string + NUL to buf on KIRA_DEX_OK.
 *   terminates: bounded by KIRA_DEX_SHA1_SIZE (20).
 *   effects:    writes buf[0..40].
 */
int kira_dex_format_signature(const uint8_t sig[KIRA_DEX_SHA1_SIZE],
                              char *buf,
                              size_t buf_size) {
    static const char hex_digits[] = "0123456789abcdef";

    if (sig == NULL || buf == NULL || buf_size < (KIRA_DEX_SHA1_SIZE * 2U + 1U)) {
        return KIRA_DEX_ERR_ARGS;
    }

    for (size_t i = 0U; i < KIRA_DEX_SHA1_SIZE; ++i) {
        buf[i * 2U]      = hex_digits[(sig[i] >> 4) & 0x0FU];
        buf[i * 2U + 1U] = hex_digits[sig[i] & 0x0FU];
    }
    buf[KIRA_DEX_SHA1_SIZE * 2U] = '\0';
    return KIRA_DEX_OK;
}

/*
 * Contract: kira_dex_format_summary
 *   requires:   info != NULL, buf != NULL, buf_size > 0.
 *   ensures:    writes NUL-terminated DEX summary string into buf without truncation.
 *   terminates: O(1).
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_dex_format_summary(const kira_dex_info_t *info, char *buf, size_t buf_size) {
    if (buf != NULL && buf_size > 0U) {
        buf[0] = '\0';
    }
    if (info == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_DEX_ERR_ARGS;
    }

    int n = snprintf(
        buf,
        buf_size,
        "DEX v%03u (API %u+) size=%u adler32=0x%08x (%s) "
        "strings=%u types=%u protos=%u fields=%u methods=%u classes=%u",
        info->version,
        kira_dex_min_api_level(info->version),
        info->file_size,
        info->checksum,
        info->checksum_valid ? "valid" : "invalid",
        info->string_ids_size,
        info->type_ids_size,
        info->proto_ids_size,
        info->field_ids_size,
        info->method_ids_size,
        info->class_defs_size);

    if (n < 0 || (size_t)n >= buf_size) {
        buf[0] = '\0';
        return KIRA_DEX_ERR_ARGS;
    }
    return KIRA_DEX_OK;
}

/*
 * Contract: kira_dex_strerror
 *   requires:   none.
 *   ensures:    returns static NUL-terminated diagnostic string for any err code.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_dex_strerror(int err) {
    switch (err) {
        case KIRA_DEX_OK:                  return "ok";
        case KIRA_DEX_ERR_ARGS:            return "invalid arguments";
        case KIRA_DEX_ERR_TRUNCATED:       return "truncated DEX buffer";
        case KIRA_DEX_ERR_MAGIC:           return "invalid DEX magic";
        case KIRA_DEX_ERR_VERSION:         return "unsupported DEX version";
        case KIRA_DEX_ERR_HEADER_SIZE:     return "invalid DEX header size (expected 112)";
        case KIRA_DEX_ERR_ENDIAN:          return "invalid DEX endian tag (expected 0x12345678)";
        case KIRA_DEX_ERR_FILE_SIZE:       return "invalid or mismatched DEX file size";
        case KIRA_DEX_ERR_CHECKSUM:        return "Adler-32 checksum mismatch";
        case KIRA_DEX_ERR_SECTION_BOUNDS:  return "DEX section table out of bounds or misaligned";
        case KIRA_DEX_ERR_IO:              return "DEX file I/O error";
        case KIRA_DEX_ERR_TOO_LARGE:       return "DEX file exceeds maximum supported size";
        case KIRA_DEX_ERR_ULEB128:         return "malformed or overflowing ULEB128 sequence";
        default:                           return "unknown DEX error";
    }
}
