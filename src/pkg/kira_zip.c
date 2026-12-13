/*
 * KiraOS v0.1.0-alpha Pure-C11 ZIP Archive Builder & Reader Implementation
 * Pure C11, 100% self-contained, zero external libraries.
 */

#include "kira_zip.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Constants ---- */

#define KIRA_ZIP_VERSION_NEEDED     20U
#define KIRA_ZIP_VERSION_MADE_BY    0x0314U /* Unix + ZIP 2.0 */
#define KIRA_ZIP_FLAG_ENCRYPTED     0x0001U
#define KIRA_ZIP_FLAG_DATA_DESC     0x0008U
#define KIRA_ZIP_MAX_UINT16         0xFFFFU
#define KIRA_ZIP_MAX_UINT32         0xFFFFFFFFUL

/* ---- Little-Endian Read / Write Helpers ---- */

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static int is_ascii_alpha(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/* Safe addition check for size_t */
static int add_overflow_size(size_t a, size_t b, size_t *out) {
    if (a > SIZE_MAX - b) {
        return 1;
    }
    *out = a + b;
    return 0;
}

/* ---- IEEE 802.3 CRC-32 ---- */

uint32_t kira_zip_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    if (len == 0U || data == NULL) {
        return crc;
    }
    uint32_t c = crc ^ 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        c ^= (uint32_t)data[i];
        for (unsigned int bit = 0U; bit < 8U; bit++) {
            uint32_t mask = -(c & 1U);
            c = (c >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return c ^ 0xFFFFFFFFU;
}

uint32_t kira_zip_crc32(const uint8_t *data, size_t len) {
    return kira_zip_crc32_update(0U, data, len);
}

/* ---- Path Traversal Validation ---- */

int kira_zip_path_is_safe(const char *path, size_t len) {
    if (path == NULL || len == 0U) {
        return 0;
    }

    /* Reject leading slash or backslash (absolute / UNC paths) */
    if (path[0] == '/' || path[0] == '\\') {
        return 0;
    }

    /* Reject Windows drive-letter prefix (e.g. "C:foo" or "C:/foo") */
    if (len >= 2U && is_ascii_alpha(path[0]) && path[1] == ':') {
        return 0;
    }

    /* Scan for embedded NULs, control chars, or ".." path components */
    size_t comp_start = 0U;
    for (size_t i = 0U; i <= len; i++) {
        if (i < len) {
            unsigned char ch = (unsigned char)path[i];
            if (ch == 0U || ch < 0x20U) {
                return 0;
            }
        }
        if (i == len || path[i] == '/' || path[i] == '\\') {
            size_t comp_len = i - comp_start;
            if (comp_len == 2U && path[comp_start] == '.' && path[comp_start + 1U] == '.') {
                return 0;
            }
            comp_start = i + 1U;
        }
    }

    return 1;
}

/* ---- MS-DOS Date / Time Helper ---- */

void kira_zip_dos_datetime(int year, int month, int day,
                           int hour, int minute, int second,
                           uint16_t *dos_date, uint16_t *dos_time) {
    if (year < 1980) {
        year = 1980;
    } else if (year > 2107) {
        year = 2107;
    }
    if (month < 1) {
        month = 1;
    } else if (month > 12) {
        month = 12;
    }
    if (day < 1) {
        day = 1;
    } else if (day > 31) {
        day = 31;
    }
    if (hour < 0) {
        hour = 0;
    } else if (hour > 23) {
        hour = 23;
    }
    if (minute < 0) {
        minute = 0;
    } else if (minute > 59) {
        minute = 59;
    }
    if (second < 0) {
        second = 0;
    } else if (second > 59) {
        second = 59;
    }

    if (dos_date != NULL) {
        *dos_date = (uint16_t)((((unsigned int)(year - 1980) & 0x7FU) << 9)
                             | (((unsigned int)month & 0x0FU) << 5)
                             | ((unsigned int)day & 0x1FU));
    }
    if (dos_time != NULL) {
        *dos_time = (uint16_t)((((unsigned int)hour & 0x1FU) << 11)
                             | (((unsigned int)minute & 0x3FU) << 5)
                             | (((unsigned int)second / 2U) & 0x1FU));
    }
}

const char *kira_zip_strerror(int err) {
    switch (err) {
        case KIRA_ZIP_OK:              return "OK";
        case KIRA_ZIP_ERR_ARGS:        return "Invalid arguments";
        case KIRA_ZIP_ERR_NOMEM:       return "Out of memory";
        case KIRA_ZIP_ERR_FORMAT:      return "Invalid ZIP format";
        case KIRA_ZIP_ERR_CORRUPT:     return "Corrupt ZIP structure";
        case KIRA_ZIP_ERR_CRC:         return "CRC-32 checksum mismatch";
        case KIRA_ZIP_ERR_UNSUPPORTED: return "Unsupported ZIP feature or compression method";
        case KIRA_ZIP_ERR_UNSAFE_PATH: return "Unsafe or path-traversal entry name rejected";
        case KIRA_ZIP_ERR_NOT_FOUND:   return "Archive entry not found";
        case KIRA_ZIP_ERR_BUFSIZE:     return "Output buffer too small";
        case KIRA_ZIP_ERR_IO:          return "File I/O error";
        case KIRA_ZIP_ERR_STATE:       return "Invalid writer state";
        case KIRA_ZIP_ERR_BOMB:        return "ZIP bomb or resource limit exceeded";
        case KIRA_ZIP_ERR_DUPLICATE:   return "Duplicate normalized archive entry name";
        default:                       return "Unknown error";
    }
}

/* ---- Archive Builder (Writer) ---- */

static int writer_reserve(kira_zip_writer_t *w, size_t extra) {
    size_t needed = 0U;
    if (add_overflow_size(w->len, extra, &needed)) {
        return KIRA_ZIP_ERR_NOMEM;
    }
    if (needed <= w->cap) {
        return KIRA_ZIP_OK;
    }
    size_t new_cap = (w->cap == 0U) ? 256U : w->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = needed;
            break;
        }
        new_cap *= 2U;
    }
    uint8_t *new_buf = (uint8_t *)realloc(w->buf, new_cap);
    if (new_buf == NULL) {
        return KIRA_ZIP_ERR_NOMEM;
    }
    w->buf = new_buf;
    w->cap = new_cap;
    return KIRA_ZIP_OK;
}

static int writer_append(kira_zip_writer_t *w, const void *src, size_t len) {
    if (len == 0U) {
        return KIRA_ZIP_OK;
    }
    int rc = writer_reserve(w, len);
    if (rc != KIRA_ZIP_OK) {
        return rc;
    }
    memcpy(w->buf + w->len, src, len);
    w->len += len;
    return KIRA_ZIP_OK;
}

int kira_zip_writer_init(kira_zip_writer_t *w) {
    if (w == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    memset(w, 0, sizeof(*w));
    return KIRA_ZIP_OK;
}

int kira_zip_writer_add_ex(kira_zip_writer_t *w,
                           const char *name,
                           const uint8_t *data,
                           size_t len,
                           uint16_t dos_date,
                           uint16_t dos_time) {
    if (w == NULL || name == NULL || (len > 0U && data == NULL)) {
        return KIRA_ZIP_ERR_ARGS;
    }
    if (w->finished) {
        return KIRA_ZIP_ERR_STATE;
    }

    size_t name_len = strlen(name);
    if (name_len == 0U || name_len > KIRA_ZIP_MAX_UINT16) {
        return KIRA_ZIP_ERR_ARGS;
    }
    if (!kira_zip_path_is_safe(name, name_len)) {
        return KIRA_ZIP_ERR_UNSAFE_PATH;
    }
    if (w->entry_count >= KIRA_ZIP_MAX_UINT16) {
        return KIRA_ZIP_ERR_UNSUPPORTED;
    }
    if (len > KIRA_ZIP_MAX_UINT32 || w->len > KIRA_ZIP_MAX_UINT32) {
        return KIRA_ZIP_ERR_UNSUPPORTED;
    }

    /* Ensure room in entries array */
    if (w->entry_count == w->entry_cap) {
        size_t new_cap = (w->entry_cap == 0U) ? 8U : w->entry_cap * 2U;
        if (new_cap > KIRA_ZIP_MAX_UINT16) {
            new_cap = KIRA_ZIP_MAX_UINT16;
        }
        kira_zip_writer_entry_t *new_entries = (kira_zip_writer_entry_t *)realloc(
            w->entries, new_cap * sizeof(kira_zip_writer_entry_t));
        if (new_entries == NULL) {
            return KIRA_ZIP_ERR_NOMEM;
        }
        w->entries = new_entries;
        w->entry_cap = new_cap;
    }

    /* Pre-reserve space for LFH + name + data so failure leaves buffer intact */
    size_t total_entry_bytes = 0U;
    if (add_overflow_size((size_t)KIRA_ZIP_LFH_SIZE, name_len, &total_entry_bytes) ||
        add_overflow_size(total_entry_bytes, len, &total_entry_bytes)) {
        return KIRA_ZIP_ERR_NOMEM;
    }
    int rc = writer_reserve(w, total_entry_bytes);
    if (rc != KIRA_ZIP_OK) {
        return rc;
    }

    char *name_copy = (char *)malloc(name_len + 1U);
    if (name_copy == NULL) {
        return KIRA_ZIP_ERR_NOMEM;
    }
    memcpy(name_copy, name, name_len);
    name_copy[name_len] = '\0';

    uint32_t crc = kira_zip_crc32(data, len);
    uint32_t lfh_offset = (uint32_t)w->len;

    uint8_t lfh[KIRA_ZIP_LFH_SIZE];
    memset(lfh, 0, sizeof(lfh));
    write_le32(lfh + 0U,  KIRA_ZIP_SIG_LFH);
    write_le16(lfh + 4U,  KIRA_ZIP_VERSION_NEEDED);
    write_le16(lfh + 6U,  0U); /* flags */
    write_le16(lfh + 8U,  KIRA_ZIP_METHOD_STORE);
    write_le16(lfh + 10U, dos_time);
    write_le16(lfh + 12U, dos_date);
    write_le32(lfh + 14U, crc);
    write_le32(lfh + 18U, (uint32_t)len);
    write_le32(lfh + 22U, (uint32_t)len);
    write_le16(lfh + 26U, (uint16_t)name_len);
    write_le16(lfh + 28U, 0U); /* extra length */

    (void)writer_append(w, lfh, sizeof(lfh));
    (void)writer_append(w, name, name_len);
    if (len > 0U) {
        (void)writer_append(w, data, len);
    }

    kira_zip_writer_entry_t *e = &w->entries[w->entry_count++];
    e->name = name_copy;
    e->name_len = (uint16_t)name_len;
    e->dos_time = dos_time;
    e->dos_date = dos_date;
    e->crc32 = crc;
    e->size = (uint32_t)len;
    e->local_header_offset = lfh_offset;

    return KIRA_ZIP_OK;
}

int kira_zip_writer_add(kira_zip_writer_t *w,
                        const char *name,
                        const uint8_t *data,
                        size_t len) {
    uint16_t dos_date = 0U;
    uint16_t dos_time = 0U;
    kira_zip_dos_datetime(2026, 12, 6, 0, 0, 0, &dos_date, &dos_time);
    return kira_zip_writer_add_ex(w, name, data, len, dos_date, dos_time);
}

int kira_zip_writer_finish(kira_zip_writer_t *w, const char *comment) {
    if (w == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    if (w->finished) {
        return KIRA_ZIP_ERR_STATE;
    }

    size_t comment_len = (comment != NULL) ? strlen(comment) : 0U;
    if (comment_len > KIRA_ZIP_MAX_UINT16) {
        return KIRA_ZIP_ERR_ARGS;
    }
    if (w->len > KIRA_ZIP_MAX_UINT32) {
        return KIRA_ZIP_ERR_UNSUPPORTED;
    }

    size_t cd_start = w->len;

    for (size_t i = 0U; i < w->entry_count; i++) {
        const kira_zip_writer_entry_t *e = &w->entries[i];
        uint8_t cdfh[KIRA_ZIP_CDFH_SIZE];
        memset(cdfh, 0, sizeof(cdfh));

        int is_dir = (e->name_len > 0U && e->name[e->name_len - 1U] == '/');
        uint32_t ext_attr = is_dir ? (0x41ED0000U | 0x10U) : 0x81A40000U;

        write_le32(cdfh + 0U,  KIRA_ZIP_SIG_CDFH);
        write_le16(cdfh + 4U,  KIRA_ZIP_VERSION_MADE_BY);
        write_le16(cdfh + 6U,  KIRA_ZIP_VERSION_NEEDED);
        write_le16(cdfh + 8U,  0U); /* flags */
        write_le16(cdfh + 10U, KIRA_ZIP_METHOD_STORE);
        write_le16(cdfh + 12U, e->dos_time);
        write_le16(cdfh + 14U, e->dos_date);
        write_le32(cdfh + 16U, e->crc32);
        write_le32(cdfh + 20U, e->size);
        write_le32(cdfh + 24U, e->size);
        write_le16(cdfh + 28U, e->name_len);
        write_le16(cdfh + 30U, 0U); /* extra length */
        write_le16(cdfh + 32U, 0U); /* comment length */
        write_le16(cdfh + 34U, 0U); /* disk number start */
        write_le16(cdfh + 36U, 0U); /* internal attributes */
        write_le32(cdfh + 38U, ext_attr);
        write_le32(cdfh + 42U, e->local_header_offset);

        int rc = writer_append(w, cdfh, sizeof(cdfh));
        if (rc != KIRA_ZIP_OK) {
            return rc;
        }
        rc = writer_append(w, e->name, e->name_len);
        if (rc != KIRA_ZIP_OK) {
            return rc;
        }
    }

    size_t cd_size = w->len - cd_start;
    if (cd_size > KIRA_ZIP_MAX_UINT32) {
        return KIRA_ZIP_ERR_UNSUPPORTED;
    }

    uint8_t eocd[KIRA_ZIP_EOCD_SIZE];
    memset(eocd, 0, sizeof(eocd));
    write_le32(eocd + 0U,  KIRA_ZIP_SIG_EOCD);
    write_le16(eocd + 4U,  0U); /* disk number */
    write_le16(eocd + 6U,  0U); /* disk with CD */
    write_le16(eocd + 8U,  (uint16_t)w->entry_count);
    write_le16(eocd + 10U, (uint16_t)w->entry_count);
    write_le32(eocd + 12U, (uint32_t)cd_size);
    write_le32(eocd + 16U, (uint32_t)cd_start);
    write_le16(eocd + 20U, (uint16_t)comment_len);

    int rc = writer_append(w, eocd, sizeof(eocd));
    if (rc != KIRA_ZIP_OK) {
        return rc;
    }
    if (comment_len > 0U) {
        rc = writer_append(w, comment, comment_len);
        if (rc != KIRA_ZIP_OK) {
            return rc;
        }
    }

    w->finished = 1;
    return KIRA_ZIP_OK;
}

const uint8_t *kira_zip_writer_data(const kira_zip_writer_t *w, size_t *out_len) {
    if (w == NULL || !w->finished) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = w->len;
    }
    return w->buf;
}

int kira_zip_writer_write_file(const kira_zip_writer_t *w, const char *filepath) {
    if (w == NULL || filepath == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    if (!w->finished || w->buf == NULL) {
        return KIRA_ZIP_ERR_STATE;
    }
    FILE *fp = fopen(filepath, "wb");
    if (fp == NULL) {
        return KIRA_ZIP_ERR_IO;
    }
    size_t written = fwrite(w->buf, 1U, w->len, fp);
    int close_rc = fclose(fp);
    if (written != w->len || close_rc != 0) {
        return KIRA_ZIP_ERR_IO;
    }
    return KIRA_ZIP_OK;
}

void kira_zip_writer_free(kira_zip_writer_t *w) {
    if (w == NULL) {
        return;
    }
    for (size_t i = 0U; i < w->entry_count; i++) {
        free(w->entries[i].name);
    }
    free(w->entries);
    free(w->buf);
    memset(w, 0, sizeof(*w));
}

/* ---- Archive Reader (Parser & Extractor) ---- */

typedef struct {
    size_t start;
    size_t end;
} zip_lfh_range_t;

static int cmp_lfh_range(const void *a, const void *b) {
    const zip_lfh_range_t *ra = (const zip_lfh_range_t *)a;
    const zip_lfh_range_t *rb = (const zip_lfh_range_t *)b;
    if (ra->start < rb->start) {
        return -1;
    }
    if (ra->start > rb->start) {
        return 1;
    }
    if (ra->end < rb->end) {
        return -1;
    }
    if (ra->end > rb->end) {
        return 1;
    }
    return 0;
}

static int cmp_cstr_ptr(const void *a, const void *b) {
    const char *sa = *(const char * const *)a;
    const char *sb = *(const char * const *)b;
    return strcmp(sa, sb);
}

/*
 * Normalize a safe relative entry name for duplicate detection:
 * - Converts '\' to '/'
 * - Collapses consecutive separators
 * - Removes "." path segments
 * - Strips trailing separators
 * Output length is always <= len; dst must hold at least (len + 1) bytes.
 */
static void normalize_entry_name(const char *src, size_t len, char *dst) {
    size_t out_len = 0U;
    size_t comp_start = 0U;
    for (size_t i = 0U; i <= len; i++) {
        if (i == len || src[i] == '/' || src[i] == '\\') {
            size_t comp_len = i - comp_start;
            if (comp_len > 0U && !(comp_len == 1U && src[comp_start] == '.')) {
                if (out_len > 0U) {
                    dst[out_len++] = '/';
                }
                memcpy(dst + out_len, src + comp_start, comp_len);
                out_len += comp_len;
            }
            comp_start = i + 1U;
        }
    }
    dst[out_len] = '\0';
}

static void free_norm_names(char **names, size_t count) {
    if (names == NULL) {
        return;
    }
    for (size_t i = 0U; i < count; i++) {
        free(names[i]);
    }
    free(names);
}

static int find_eocd(const uint8_t *buf, size_t size, size_t *out_pos) {
    if (size < KIRA_ZIP_EOCD_SIZE) {
        return KIRA_ZIP_ERR_FORMAT;
    }
    size_t max_back = size - KIRA_ZIP_EOCD_SIZE;
    size_t min_pos = (max_back > KIRA_ZIP_MAX_UINT16) ? (max_back - KIRA_ZIP_MAX_UINT16) : 0U;

    for (size_t pos = max_back + 1U; pos > min_pos; pos--) {
        size_t idx = pos - 1U;
        if (read_le32(buf + idx) == KIRA_ZIP_SIG_EOCD) {
            uint16_t comment_len = read_le16(buf + idx + 20U);
            if (idx + KIRA_ZIP_EOCD_SIZE + (size_t)comment_len == size) {
                *out_pos = idx;
                return KIRA_ZIP_OK;
            }
        }
    }
    return KIRA_ZIP_ERR_FORMAT;
}

int kira_zip_reader_open_bounded(kira_zip_reader_t *r,
                                 const uint8_t *buf,
                                 size_t size,
                                 const kira_zip_limits_t *limits) {
    if (r == NULL || buf == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    memset(r, 0, sizeof(*r));

    size_t max_entries = (limits != NULL && limits->max_entries > 0U)
        ? limits->max_entries
        : (size_t)KIRA_ZIP_DEFAULT_MAX_ENTRIES;
    uint64_t max_total_uncomp = (limits != NULL && limits->max_total_uncompressed > 0U)
        ? limits->max_total_uncompressed
        : (uint64_t)KIRA_ZIP_DEFAULT_MAX_TOTAL_UNCOMP;
    size_t max_archive_bytes = (limits != NULL && limits->max_archive_bytes > 0U)
        ? limits->max_archive_bytes
        : (size_t)KIRA_ZIP_DEFAULT_MAX_FILE_BYTES;

    if (size > max_archive_bytes) {
        return KIRA_ZIP_ERR_BOMB;
    }

    size_t eocd_pos = 0U;
    int rc = find_eocd(buf, size, &eocd_pos);
    if (rc != KIRA_ZIP_OK) {
        return rc;
    }

    const uint8_t *eocd = buf + eocd_pos;
    uint16_t disk_num      = read_le16(eocd + 4U);
    uint16_t cd_disk       = read_le16(eocd + 6U);
    uint16_t entries_disk  = read_le16(eocd + 8U);
    uint16_t entries_total = read_le16(eocd + 10U);
    uint32_t cd_size       = read_le32(eocd + 12U);
    uint32_t cd_offset     = read_le32(eocd + 16U);
    uint16_t comment_len   = read_le16(eocd + 20U);

    if (disk_num != 0U || cd_disk != 0U || entries_disk != entries_total) {
        return KIRA_ZIP_ERR_UNSUPPORTED;
    }

    size_t cd_end = 0U;
    if (add_overflow_size((size_t)cd_offset, (size_t)cd_size, &cd_end) || cd_end > eocd_pos) {
        return KIRA_ZIP_ERR_CORRUPT;
    }

    /* Cap entry allocations BEFORE malloc()/calloc() */
    if ((size_t)entries_total > max_entries) {
        return KIRA_ZIP_ERR_BOMB;
    }
    if ((size_t)entries_total > (size_t)cd_size / (size_t)KIRA_ZIP_CDFH_SIZE) {
        return KIRA_ZIP_ERR_CORRUPT;
    }

    r->buf = buf;
    r->size = size;
    r->owns_buf = 0;

    if (comment_len > 0U) {
        r->comment = (char *)malloc((size_t)comment_len + 1U);
        if (r->comment == NULL) {
            kira_zip_reader_close(r);
            return KIRA_ZIP_ERR_NOMEM;
        }
        memcpy(r->comment, eocd + KIRA_ZIP_EOCD_SIZE, comment_len);
        r->comment[comment_len] = '\0';
        r->comment_len = comment_len;
    }

    zip_lfh_range_t *ranges = NULL;
    char **norm_names = NULL;
    size_t norm_count = 0U;

    if (entries_total > 0U) {
        r->entries = (kira_zip_entry_t *)calloc(entries_total, sizeof(kira_zip_entry_t));
        ranges = (zip_lfh_range_t *)calloc(entries_total, sizeof(zip_lfh_range_t));
        norm_names = (char **)calloc(entries_total, sizeof(char *));
        if (r->entries == NULL || ranges == NULL || norm_names == NULL) {
            free(ranges);
            free_norm_names(norm_names, norm_count);
            kira_zip_reader_close(r);
            return KIRA_ZIP_ERR_NOMEM;
        }
    }

    uint64_t total_uncomp = 0U;
    size_t cursor = (size_t)cd_offset;
    for (size_t i = 0U; i < (size_t)entries_total; i++) {
        size_t hdr_end = 0U;
        if (add_overflow_size(cursor, (size_t)KIRA_ZIP_CDFH_SIZE, &hdr_end) || hdr_end > cd_end) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        const uint8_t *cd = buf + cursor;
        if (read_le32(cd) != KIRA_ZIP_SIG_CDFH) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        uint16_t flags       = read_le16(cd + 8U);
        uint16_t method      = read_le16(cd + 10U);
        uint16_t dos_time    = read_le16(cd + 12U);
        uint16_t dos_date    = read_le16(cd + 14U);
        uint32_t crc32       = read_le32(cd + 16U);
        uint32_t comp_size   = read_le32(cd + 20U);
        uint32_t uncomp_size = read_le32(cd + 24U);
        uint16_t name_len    = read_le16(cd + 28U);
        uint16_t extra_len   = read_le16(cd + 30U);
        uint16_t cmt_len     = read_le16(cd + 32U);
        uint32_t lfh_offset  = read_le32(cd + 42U);

        size_t next_cursor = hdr_end;
        if (add_overflow_size(next_cursor, (size_t)name_len, &next_cursor) ||
            add_overflow_size(next_cursor, (size_t)extra_len, &next_cursor) ||
            add_overflow_size(next_cursor, (size_t)cmt_len, &next_cursor) ||
            next_cursor > cd_end) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        if (method != KIRA_ZIP_METHOD_STORE) {
            rc = KIRA_ZIP_ERR_UNSUPPORTED;
            goto fail;
        }
        if (comp_size != uncomp_size) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        const char *cd_name = (const char *)(cd + KIRA_ZIP_CDFH_SIZE);
        if (!kira_zip_path_is_safe(cd_name, (size_t)name_len)) {
            rc = KIRA_ZIP_ERR_UNSAFE_PATH;
            goto fail;
        }

        /* Validate corresponding Local File Header */
        size_t lfh_hdr_end = 0U;
        if (add_overflow_size((size_t)lfh_offset, (size_t)KIRA_ZIP_LFH_SIZE, &lfh_hdr_end) ||
            lfh_hdr_end > (size_t)cd_offset) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        const uint8_t *lfh = buf + lfh_offset;
        if (read_le32(lfh) != KIRA_ZIP_SIG_LFH) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        uint16_t lfh_flags       = read_le16(lfh + 6U);
        uint16_t lfh_method      = read_le16(lfh + 8U);
        uint32_t lfh_crc32       = read_le32(lfh + 14U);
        uint32_t lfh_comp_size   = read_le32(lfh + 18U);
        uint32_t lfh_uncomp_size = read_le32(lfh + 22U);
        uint16_t lfh_name_len    = read_le16(lfh + 26U);
        uint16_t lfh_extra_len   = read_le16(lfh + 28U);

        /* Reject DATA_DESC or encrypted-flag mismatches between CD and LFH */
        if (((flags ^ lfh_flags) & (KIRA_ZIP_FLAG_ENCRYPTED | KIRA_ZIP_FLAG_DATA_DESC)) != 0U) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }
        if ((flags & KIRA_ZIP_FLAG_ENCRYPTED) != 0U) {
            rc = KIRA_ZIP_ERR_UNSUPPORTED;
            goto fail;
        }
        if (lfh_method != KIRA_ZIP_METHOD_STORE) {
            rc = KIRA_ZIP_ERR_UNSUPPORTED;
            goto fail;
        }

        size_t data_offset = lfh_hdr_end;
        size_t data_end = 0U;
        if (add_overflow_size(data_offset, (size_t)lfh_name_len, &data_offset) ||
            add_overflow_size(data_offset, (size_t)lfh_extra_len, &data_offset) ||
            add_overflow_size(data_offset, (size_t)comp_size, &data_end) ||
            data_end > (size_t)cd_offset) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        /* Prevent LFH-vs-CD filename mismatch / spoofing */
        const char *lfh_name = (const char *)(lfh + KIRA_ZIP_LFH_SIZE);
        if (lfh_name_len != name_len || memcmp(lfh_name, cd_name, (size_t)name_len) != 0) {
            rc = KIRA_ZIP_ERR_CORRUPT;
            goto fail;
        }

        if ((lfh_flags & KIRA_ZIP_FLAG_DATA_DESC) == 0U) {
            if (lfh_crc32 != crc32 ||
                lfh_comp_size != comp_size ||
                lfh_uncomp_size != uncomp_size) {
                rc = KIRA_ZIP_ERR_CORRUPT;
                goto fail;
            }
        }

        /* Enforce total uncompressed budget BEFORE entry allocations */
        if ((uint64_t)uncomp_size > max_total_uncomp - total_uncomp) {
            rc = KIRA_ZIP_ERR_BOMB;
            goto fail;
        }
        total_uncomp += (uint64_t)uncomp_size;

        ranges[i].start = (size_t)lfh_offset;
        ranges[i].end   = data_end;

        char *norm_copy = (char *)malloc((size_t)name_len + 1U);
        if (norm_copy == NULL) {
            rc = KIRA_ZIP_ERR_NOMEM;
            goto fail;
        }
        normalize_entry_name(cd_name, (size_t)name_len, norm_copy);
        norm_names[norm_count++] = norm_copy;

        char *name_copy = (char *)malloc((size_t)name_len + 1U);
        if (name_copy == NULL) {
            rc = KIRA_ZIP_ERR_NOMEM;
            goto fail;
        }
        memcpy(name_copy, cd_name, (size_t)name_len);
        name_copy[name_len] = '\0';

        kira_zip_entry_t *e = &r->entries[r->entry_count++];
        e->name                = name_copy;
        e->name_len            = name_len;
        e->method              = method;
        e->flags               = flags;
        e->dos_time            = dos_time;
        e->dos_date            = dos_date;
        e->crc32               = crc32;
        e->compressed_size     = comp_size;
        e->uncompressed_size   = uncomp_size;
        e->local_header_offset = lfh_offset;
        e->data_offset         = data_offset;

        cursor = next_cursor;
    }

    if (entries_total > 1U) {
        /* 1. Detect overlapping Local File Header byte ranges (overlapping-LFH bomb) */
        qsort(ranges, (size_t)entries_total, sizeof(zip_lfh_range_t), cmp_lfh_range);
        for (size_t i = 1U; i < (size_t)entries_total; i++) {
            if (ranges[i].start < ranges[i - 1U].end) {
                rc = KIRA_ZIP_ERR_BOMB;
                goto fail;
            }
        }

        /* 2. Detect duplicate normalized entry names */
        qsort(norm_names, norm_count, sizeof(char *), cmp_cstr_ptr);
        for (size_t i = 1U; i < norm_count; i++) {
            if (strcmp(norm_names[i - 1U], norm_names[i]) == 0) {
                rc = KIRA_ZIP_ERR_DUPLICATE;
                goto fail;
            }
        }
    }

    free(ranges);
    free_norm_names(norm_names, norm_count);
    return KIRA_ZIP_OK;

fail:
    free(ranges);
    free_norm_names(norm_names, norm_count);
    kira_zip_reader_close(r);
    return rc;
}

int kira_zip_reader_open_mem(kira_zip_reader_t *r, const uint8_t *buf, size_t size) {
    return kira_zip_reader_open_bounded(r, buf, size, NULL);
}

int kira_zip_reader_open_file(kira_zip_reader_t *r, const char *filepath) {
    if (r == NULL || filepath == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    memset(r, 0, sizeof(*r));

    FILE *fp = fopen(filepath, "rb");
    if (fp == NULL) {
        return KIRA_ZIP_ERR_IO;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return KIRA_ZIP_ERR_IO;
    }
    long fsize = ftell(fp);
    if (fsize < 0) {
        fclose(fp);
        return KIRA_ZIP_ERR_IO;
    }
    if ((uint64_t)fsize > KIRA_ZIP_DEFAULT_MAX_FILE_BYTES) {
        fclose(fp);
        return KIRA_ZIP_ERR_BOMB;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return KIRA_ZIP_ERR_IO;
    }

    size_t sz = (size_t)fsize;
    uint8_t *file_buf = (uint8_t *)malloc(sz > 0U ? sz : 1U);
    if (file_buf == NULL) {
        fclose(fp);
        return KIRA_ZIP_ERR_NOMEM;
    }
    size_t nread = (sz > 0U) ? fread(file_buf, 1U, sz, fp) : 0U;
    fclose(fp);
    if (nread != sz) {
        free(file_buf);
        return KIRA_ZIP_ERR_IO;
    }

    int rc = kira_zip_reader_open_mem(r, file_buf, sz);
    if (rc != KIRA_ZIP_OK) {
        free(file_buf);
        return rc;
    }
    r->owns_buf = 1;
    return KIRA_ZIP_OK;
}

size_t kira_zip_reader_count(const kira_zip_reader_t *r) {
    return (r != NULL) ? r->entry_count : 0U;
}

const kira_zip_entry_t *kira_zip_reader_entry(const kira_zip_reader_t *r, size_t index) {
    if (r == NULL || index >= r->entry_count) {
        return NULL;
    }
    return &r->entries[index];
}

int kira_zip_reader_find(const kira_zip_reader_t *r, const char *name, size_t *out_index) {
    if (r == NULL || name == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    size_t target_len = strlen(name);
    for (size_t i = 0U; i < r->entry_count; i++) {
        if ((size_t)r->entries[i].name_len == target_len &&
            memcmp(r->entries[i].name, name, target_len) == 0) {
            if (out_index != NULL) {
                *out_index = i;
            }
            return KIRA_ZIP_OK;
        }
    }
    return KIRA_ZIP_ERR_NOT_FOUND;
}

int kira_zip_reader_extract(const kira_zip_reader_t *r,
                            size_t index,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len) {
    if (r == NULL || r->buf == NULL || index >= r->entry_count) {
        return KIRA_ZIP_ERR_ARGS;
    }

    const kira_zip_entry_t *e = &r->entries[index];
    if (!kira_zip_path_is_safe(e->name, (size_t)e->name_len)) {
        return KIRA_ZIP_ERR_UNSAFE_PATH;
    }
    if (e->uncompressed_size > 0U && out_buf == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    if (out_cap < (size_t)e->uncompressed_size) {
        return KIRA_ZIP_ERR_BUFSIZE;
    }

    size_t data_end = 0U;
    if (add_overflow_size(e->data_offset, (size_t)e->uncompressed_size, &data_end) ||
        data_end > r->size) {
        return KIRA_ZIP_ERR_CORRUPT;
    }

    const uint8_t *payload = r->buf + e->data_offset;
    uint32_t actual_crc = kira_zip_crc32(payload, (size_t)e->uncompressed_size);
    if (actual_crc != e->crc32) {
        return KIRA_ZIP_ERR_CRC;
    }

    if (e->uncompressed_size > 0U) {
        memcpy(out_buf, payload, (size_t)e->uncompressed_size);
    }
    if (out_len != NULL) {
        *out_len = (size_t)e->uncompressed_size;
    }
    return KIRA_ZIP_OK;
}

int kira_zip_reader_extract_by_name(const kira_zip_reader_t *r,
                                    const char *name,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len) {
    size_t idx = 0U;
    int rc = kira_zip_reader_find(r, name, &idx);
    if (rc != KIRA_ZIP_OK) {
        return rc;
    }
    return kira_zip_reader_extract(r, idx, out_buf, out_cap, out_len);
}

int kira_zip_reader_verify_all(const kira_zip_reader_t *r) {
    if (r == NULL || r->buf == NULL) {
        return KIRA_ZIP_ERR_ARGS;
    }
    for (size_t i = 0U; i < r->entry_count; i++) {
        const kira_zip_entry_t *e = &r->entries[i];
        if (!kira_zip_path_is_safe(e->name, (size_t)e->name_len)) {
            return KIRA_ZIP_ERR_UNSAFE_PATH;
        }
        size_t data_end = 0U;
        if (add_overflow_size(e->data_offset, (size_t)e->uncompressed_size, &data_end) ||
            data_end > r->size) {
            return KIRA_ZIP_ERR_CORRUPT;
        }
        uint32_t actual_crc = kira_zip_crc32(r->buf + e->data_offset, (size_t)e->uncompressed_size);
        if (actual_crc != e->crc32) {
            return KIRA_ZIP_ERR_CRC;
        }
    }
    return KIRA_ZIP_OK;
}

void kira_zip_reader_close(kira_zip_reader_t *r) {
    if (r == NULL) {
        return;
    }
    if (r->entries != NULL) {
        for (size_t i = 0U; i < r->entry_count; i++) {
            free(r->entries[i].name);
        }
        free(r->entries);
    }
    free(r->comment);
    if (r->owns_buf && r->buf != NULL) {
        free((void *)(uintptr_t)r->buf);
    }
    memset(r, 0, sizeof(*r));
}
