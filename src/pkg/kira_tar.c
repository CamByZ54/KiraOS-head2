#define _POSIX_C_SOURCE 200809L

#include "kira_tar.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* POSIX.1-1988 USTAR header field offsets */
#define TAR_OFF_NAME      0U
#define TAR_OFF_MODE      100U
#define TAR_OFF_UID       108U
#define TAR_OFF_GID       116U
#define TAR_OFF_SIZE      124U
#define TAR_OFF_MTIME     136U
#define TAR_OFF_CHKSUM    148U
#define TAR_OFF_TYPEFLAG  156U
#define TAR_OFF_LINKNAME  157U
#define TAR_OFF_MAGIC     257U
#define TAR_OFF_VERSION   263U
#define TAR_OFF_UNAME     265U
#define TAR_OFF_GNAME     297U
#define TAR_OFF_DEVMAJOR  329U
#define TAR_OFF_DEVMINOR  337U
#define TAR_OFF_PREFIX    345U

#define TAR_LEN_NAME      100U
#define TAR_LEN_MODE      8U
#define TAR_LEN_UID       8U
#define TAR_LEN_GID       8U
#define TAR_LEN_SIZE      12U
#define TAR_LEN_MTIME     12U
#define TAR_LEN_CHKSUM    8U
#define TAR_LEN_LINKNAME  100U
#define TAR_LEN_MAGIC     6U
#define TAR_LEN_VERSION   2U
#define TAR_LEN_UNAME     32U
#define TAR_LEN_GNAME     32U
#define TAR_LEN_DEVMAJOR  8U
#define TAR_LEN_DEVMINOR  8U
#define TAR_LEN_PREFIX    155U

/* --- Internal helpers --- */

static bool block_is_zero(const uint8_t block[KIRA_TAR_BLOCK_SIZE]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < KIRA_TAR_BLOCK_SIZE; ++i) {
        acc |= block[i];
    }
    return acc == 0;
}

static size_t bounded_strnlen(const char *s, size_t max_len) {
    size_t i = 0;
    while (i < max_len && s[i] != '\0') {
        ++i;
    }
    return i;
}

static int format_octal(uint8_t *dst, size_t width, uint64_t val) {
    if (width < 2U) {
        return KIRA_TAR_ERR_ARGS;
    }
    size_t digits = width - 1U;
    dst[digits] = '\0';
    for (size_t i = digits; i > 0U; --i) {
        dst[i - 1U] = (uint8_t)('0' + (val & 7U));
        val >>= 3U;
    }
    if (val != 0U) {
        return KIRA_TAR_ERR_OVERFLOW;
    }
    return KIRA_TAR_OK;
}

static int format_checksum(uint8_t dst[TAR_LEN_CHKSUM], uint32_t sum) {
    /* POSIX USTAR: 6 octal digits, NUL, space */
    if (sum > 0777777U) {
        return KIRA_TAR_ERR_OVERFLOW;
    }
    dst[7] = ' ';
    dst[6] = '\0';
    for (size_t i = 6U; i > 0U; --i) {
        dst[i - 1U] = (uint8_t)('0' + (sum & 7U));
        sum >>= 3U;
    }
    return KIRA_TAR_OK;
}

static int parse_octal(const uint8_t *src, size_t width, bool require_digit, uint64_t *out) {
    size_t i = 0;
    while (i < width && src[i] == ' ') {
        ++i;
    }

    uint64_t val = 0;
    bool has_digit = false;
    while (i < width && src[i] != '\0' && src[i] != ' ') {
        if (src[i] < '0' || src[i] > '7') {
            return KIRA_TAR_ERR_FORMAT;
        }
        if (val > (UINT64_MAX >> 3U)) {
            return KIRA_TAR_ERR_OVERFLOW;
        }
        val = (val << 3U) | (uint64_t)(src[i] - '0');
        has_digit = true;
        ++i;
    }

    /* Remaining bytes up to width must be NUL or space */
    while (i < width) {
        if (src[i] != '\0' && src[i] != ' ') {
            return KIRA_TAR_ERR_FORMAT;
        }
        if (src[i] == '\0') {
            break;
        }
        ++i;
    }

    if (require_digit && !has_digit) {
        return KIRA_TAR_ERR_FORMAT;
    }

    *out = val;
    return KIRA_TAR_OK;
}

static int pad_to_block(uint64_t size, uint64_t *out_padded) {
    if (size > UINT64_MAX - (KIRA_TAR_BLOCK_SIZE - 1U)) {
        return KIRA_TAR_ERR_OVERFLOW;
    }
    *out_padded = ((size + (KIRA_TAR_BLOCK_SIZE - 1U)) / KIRA_TAR_BLOCK_SIZE) * KIRA_TAR_BLOCK_SIZE;
    return KIRA_TAR_OK;
}

static int split_ustar_path(const char *path,
                            char name_out[TAR_LEN_NAME + 1],
                            char prefix_out[TAR_LEN_PREFIX + 1]) {
    size_t len = strlen(path);
    if (len == 0U || len > KIRA_TAR_MAX_PATH) {
        return KIRA_TAR_ERR_PATH_TOO_LONG;
    }

    memset(name_out, 0, TAR_LEN_NAME + 1);
    memset(prefix_out, 0, TAR_LEN_PREFIX + 1);

    if (len <= TAR_LEN_NAME) {
        memcpy(name_out, path, len);
        return KIRA_TAR_OK;
    }

    /* Find a '/' split where prefix <= 155 and name <= 100 */
    size_t split = 0;
    bool found = false;
    for (size_t i = 1U; i < len && i <= TAR_LEN_PREFIX; ++i) {
        if (path[i] == '/') {
            size_t rem = len - i - 1U;
            if (rem > 0U && rem <= TAR_LEN_NAME) {
                split = i;
                found = true;
            }
        }
    }

    if (!found) {
        return KIRA_TAR_ERR_PATH_TOO_LONG;
    }

    memcpy(prefix_out, path, split);
    memcpy(name_out, path + split + 1U, len - split - 1U);
    return KIRA_TAR_OK;
}

/* --- Public validation & utility helpers --- */

int kira_tar_validate_path(const char *path) {
    if (!path || path[0] == '\0') {
        return KIRA_TAR_ERR_UNSAFE_PATH;
    }

    size_t len = strlen(path);
    if (len > KIRA_TAR_MAX_PATH) {
        return KIRA_TAR_ERR_PATH_TOO_LONG;
    }

    /* Reject absolute paths */
    if (path[0] == '/' || path[0] == '\\') {
        return KIRA_TAR_ERR_UNSAFE_PATH;
    }

    /* Inspect every character and path segment */
    size_t seg_start = 0;
    for (size_t i = 0; i <= len; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c == '\\') {
            return KIRA_TAR_ERR_UNSAFE_PATH;
        }
        if (i < len && c < 0x20U) {
            return KIRA_TAR_ERR_UNSAFE_PATH;
        }
        if (i == len || c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
                return KIRA_TAR_ERR_UNSAFE_PATH;
            }
            seg_start = i + 1U;
        }
    }

    return KIRA_TAR_OK;
}

uint32_t kira_tar_header_checksum(const uint8_t header[KIRA_TAR_BLOCK_SIZE]) {
    uint32_t sum = 0;
    for (size_t i = 0; i < KIRA_TAR_BLOCK_SIZE; ++i) {
        if (i >= TAR_OFF_CHKSUM && i < TAR_OFF_CHKSUM + TAR_LEN_CHKSUM) {
            sum += (uint32_t)' ';
        } else {
            sum += (uint32_t)header[i];
        }
    }
    return sum;
}

const char *kira_tar_strerror(int err) {
    switch (err) {
        case KIRA_TAR_OK:                 return "OK";
        case KIRA_TAR_ERR_ARGS:           return "Invalid arguments";
        case KIRA_TAR_ERR_NOMEM:          return "Out of memory";
        case KIRA_TAR_ERR_IO:             return "I/O error";
        case KIRA_TAR_ERR_FORMAT:         return "Invalid USTAR format";
        case KIRA_TAR_ERR_CHECKSUM:       return "Header checksum mismatch";
        case KIRA_TAR_ERR_UNSAFE_PATH:    return "Unsafe path (traversal or absolute)";
        case KIRA_TAR_ERR_PATH_TOO_LONG:  return "Path exceeds USTAR limit";
        case KIRA_TAR_ERR_UNSUPPORTED:    return "Unsupported entry type";
        case KIRA_TAR_ERR_TRUNCATED:      return "Truncated archive";
        case KIRA_TAR_ERR_OVERFLOW:       return "Integer or field overflow";
        case KIRA_TAR_ERR_BUF_TOO_SMALL:  return "Destination buffer too small";
        case KIRA_TAR_ERR_LIMIT:          return "Extraction limit exceeded";
        case KIRA_TAR_ERR_SYMLINK:        return "Symlink rejected at extraction destination";
        default:                          return "Unknown tar error";
    }
}

/* --- Writer internals --- */

static int writer_write_raw(kira_tar_writer_t *w, const uint8_t *data, size_t len) {
    if (len == 0U) {
        return KIRA_TAR_OK;
    }
    if (w->is_mem) {
        if (len > SIZE_MAX - w->len) {
            return KIRA_TAR_ERR_OVERFLOW;
        }
        size_t need = w->len + len;
        if (need > w->cap) {
            size_t new_cap = (w->cap == 0U) ? 4096U : w->cap;
            while (new_cap < need) {
                if (new_cap > SIZE_MAX / 2U) {
                    new_cap = need;
                    break;
                }
                new_cap *= 2U;
            }
            uint8_t *nb = (uint8_t *)realloc(w->buf, new_cap);
            if (!nb) {
                return KIRA_TAR_ERR_NOMEM;
            }
            w->buf = nb;
            w->cap = new_cap;
        }
        memcpy(w->buf + w->len, data, len);
        w->len += len;
        return KIRA_TAR_OK;
    } else {
        if (fwrite(data, 1U, len, w->fp) != len) {
            return KIRA_TAR_ERR_IO;
        }
        w->len += len;
        return KIRA_TAR_OK;
    }
}

static int writer_write_zeros(kira_tar_writer_t *w, size_t count) {
    static const uint8_t zeros[KIRA_TAR_BLOCK_SIZE] = {0};
    while (count > 0U) {
        size_t chunk = (count > KIRA_TAR_BLOCK_SIZE) ? KIRA_TAR_BLOCK_SIZE : count;
        int rc = writer_write_raw(w, zeros, chunk);
        if (rc != KIRA_TAR_OK) {
            return rc;
        }
        count -= chunk;
    }
    return KIRA_TAR_OK;
}

static int build_ustar_header(uint8_t hdr[KIRA_TAR_BLOCK_SIZE],
                              const kira_tar_entry_t *meta) {
    memset(hdr, 0, KIRA_TAR_BLOCK_SIZE);

    char name_part[TAR_LEN_NAME + 1];
    char prefix_part[TAR_LEN_PREFIX + 1];
    int rc = split_ustar_path(meta->path, name_part, prefix_part);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    size_t name_len = strlen(name_part);
    size_t prefix_len = strlen(prefix_part);
    memcpy(hdr + TAR_OFF_NAME, name_part, name_len);
    if (prefix_len > 0U) {
        memcpy(hdr + TAR_OFF_PREFIX, prefix_part, prefix_len);
    }

    uint64_t file_size = (meta->type == KIRA_TAR_TYPE_DIR) ? 0ULL : meta->size;

    if ((rc = format_octal(hdr + TAR_OFF_MODE, TAR_LEN_MODE, meta->mode & 07777U)) != KIRA_TAR_OK ||
        (rc = format_octal(hdr + TAR_OFF_UID, TAR_LEN_UID, meta->uid)) != KIRA_TAR_OK ||
        (rc = format_octal(hdr + TAR_OFF_GID, TAR_LEN_GID, meta->gid)) != KIRA_TAR_OK ||
        (rc = format_octal(hdr + TAR_OFF_SIZE, TAR_LEN_SIZE, file_size)) != KIRA_TAR_OK ||
        (rc = format_octal(hdr + TAR_OFF_MTIME, TAR_LEN_MTIME, meta->mtime)) != KIRA_TAR_OK ||
        (rc = format_octal(hdr + TAR_OFF_DEVMAJOR, TAR_LEN_DEVMAJOR, 0ULL)) != KIRA_TAR_OK ||
        (rc = format_octal(hdr + TAR_OFF_DEVMINOR, TAR_LEN_DEVMINOR, 0ULL)) != KIRA_TAR_OK) {
        return rc;
    }

    hdr[TAR_OFF_TYPEFLAG] = (uint8_t)meta->type;

    /* POSIX USTAR magic "ustar\0" and version "00" */
    memcpy(hdr + TAR_OFF_MAGIC, "ustar", 5U);
    hdr[TAR_OFF_MAGIC + 5U] = '\0';
    hdr[TAR_OFF_VERSION] = '0';
    hdr[TAR_OFF_VERSION + 1U] = '0';

    const char *uname = (meta->uname[0] != '\0') ? meta->uname : "root";
    const char *gname = (meta->gname[0] != '\0') ? meta->gname : "root";
    size_t ulen = bounded_strnlen(uname, TAR_LEN_UNAME - 1U);
    size_t glen = bounded_strnlen(gname, TAR_LEN_GNAME - 1U);
    memcpy(hdr + TAR_OFF_UNAME, uname, ulen);
    memcpy(hdr + TAR_OFF_GNAME, gname, glen);

    uint32_t sum = kira_tar_header_checksum(hdr);
    return format_checksum(hdr + TAR_OFF_CHKSUM, sum);
}

/* --- Public Writer API --- */

int kira_tar_writer_open_mem(kira_tar_writer_t *w, size_t initial_cap) {
    if (!w) {
        return KIRA_TAR_ERR_ARGS;
    }
    memset(w, 0, sizeof(*w));
    size_t cap = (initial_cap == 0U) ? 4096U : initial_cap;
    w->buf = (uint8_t *)malloc(cap);
    if (!w->buf) {
        return KIRA_TAR_ERR_NOMEM;
    }
    w->cap = cap;
    w->is_mem = true;
    w->open = true;
    return KIRA_TAR_OK;
}

int kira_tar_writer_open_file(kira_tar_writer_t *w, const char *filepath) {
    if (!w || !filepath || filepath[0] == '\0') {
        return KIRA_TAR_ERR_ARGS;
    }
    memset(w, 0, sizeof(*w));
    w->fp = fopen(filepath, "wb");
    if (!w->fp) {
        return KIRA_TAR_ERR_IO;
    }
    w->is_mem = false;
    w->open = true;
    return KIRA_TAR_OK;
}

int kira_tar_writer_add_file_ex(kira_tar_writer_t *w,
                                const kira_tar_entry_t *meta,
                                const uint8_t *data) {
    if (!w || !w->open || w->finished || !meta) {
        return KIRA_TAR_ERR_ARGS;
    }
    if (meta->type != KIRA_TAR_TYPE_FILE && meta->type != KIRA_TAR_TYPE_DIR) {
        return KIRA_TAR_ERR_UNSUPPORTED;
    }
    if (meta->type == KIRA_TAR_TYPE_FILE && meta->size > 0U && !data) {
        return KIRA_TAR_ERR_ARGS;
    }

    int rc = kira_tar_validate_path(meta->path);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    /* Normalize directory path to have trailing '/' if space permits */
    kira_tar_entry_t local = *meta;
    if (local.type == KIRA_TAR_TYPE_DIR) {
        local.size = 0;
        size_t plen = strlen(local.path);
        if (plen > 0U && local.path[plen - 1U] != '/') {
            if (plen + 1U > KIRA_TAR_MAX_PATH) {
                return KIRA_TAR_ERR_PATH_TOO_LONG;
            }
            local.path[plen] = '/';
            local.path[plen + 1U] = '\0';
        }
    }

    uint8_t hdr[KIRA_TAR_BLOCK_SIZE];
    rc = build_ustar_header(hdr, &local);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    rc = writer_write_raw(w, hdr, KIRA_TAR_BLOCK_SIZE);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    if (local.type == KIRA_TAR_TYPE_FILE && local.size > 0U) {
        if (local.size > (uint64_t)SIZE_MAX) {
            return KIRA_TAR_ERR_OVERFLOW;
        }
        rc = writer_write_raw(w, data, (size_t)local.size);
        if (rc != KIRA_TAR_OK) {
            return rc;
        }
        size_t rem = (size_t)(local.size % KIRA_TAR_BLOCK_SIZE);
        if (rem != 0U) {
            rc = writer_write_zeros(w, KIRA_TAR_BLOCK_SIZE - rem);
            if (rc != KIRA_TAR_OK) {
                return rc;
            }
        }
    }

    return KIRA_TAR_OK;
}

int kira_tar_writer_add_file(kira_tar_writer_t *w,
                             const char *path,
                             const uint8_t *data,
                             size_t size,
                             uint32_t mode,
                             uint64_t mtime) {
    if (!path) {
        return KIRA_TAR_ERR_ARGS;
    }
    int rc = kira_tar_validate_path(path);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    kira_tar_entry_t meta;
    memset(&meta, 0, sizeof(meta));
    size_t plen = strlen(path);
    memcpy(meta.path, path, plen + 1U);
    meta.type = KIRA_TAR_TYPE_FILE;
    meta.mode = (mode == 0U) ? 0644U : mode;
    meta.size = (uint64_t)size;
    meta.mtime = mtime;
    return kira_tar_writer_add_file_ex(w, &meta, data);
}

int kira_tar_writer_add_dir(kira_tar_writer_t *w,
                            const char *path,
                            uint32_t mode,
                            uint64_t mtime) {
    if (!path) {
        return KIRA_TAR_ERR_ARGS;
    }
    int rc = kira_tar_validate_path(path);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    kira_tar_entry_t meta;
    memset(&meta, 0, sizeof(meta));
    size_t plen = strlen(path);
    memcpy(meta.path, path, plen + 1U);
    meta.type = KIRA_TAR_TYPE_DIR;
    meta.mode = (mode == 0U) ? 0755U : mode;
    meta.size = 0;
    meta.mtime = mtime;
    return kira_tar_writer_add_file_ex(w, &meta, NULL);
}

int kira_tar_writer_finish(kira_tar_writer_t *w) {
    if (!w || !w->open) {
        return KIRA_TAR_ERR_ARGS;
    }
    if (w->finished) {
        return KIRA_TAR_OK;
    }
    /* Two 512-byte all-zero blocks mark end-of-archive */
    int rc = writer_write_zeros(w, KIRA_TAR_BLOCK_SIZE * 2U);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    if (!w->is_mem && w->fp) {
        if (fflush(w->fp) != 0) {
            return KIRA_TAR_ERR_IO;
        }
    }
    w->finished = true;
    return KIRA_TAR_OK;
}

const uint8_t *kira_tar_writer_data(const kira_tar_writer_t *w, size_t *out_size) {
    if (!w || !w->is_mem) {
        if (out_size) {
            *out_size = 0;
        }
        return NULL;
    }
    if (out_size) {
        *out_size = w->len;
    }
    return w->buf;
}

void kira_tar_writer_close(kira_tar_writer_t *w) {
    if (!w) {
        return;
    }
    if (w->is_mem) {
        free(w->buf);
    } else if (w->fp) {
        fclose(w->fp);
    }
    memset(w, 0, sizeof(*w));
}

/* --- Reader internals --- */

/*
 * Read up to `count` bytes from reader at its current `pos`.
 * Returns number of bytes actually read in `*out_read`.
 */
static int reader_read_at(kira_tar_reader_t *r, uint64_t offset,
                          uint8_t *dst, size_t count, size_t *out_read) {
    if (r->is_mem) {
        if (offset >= (uint64_t)r->len) {
            *out_read = 0;
            return KIRA_TAR_OK;
        }
        uint64_t avail = (uint64_t)r->len - offset;
        size_t take = (avail < (uint64_t)count) ? (size_t)avail : count;
        memcpy(dst, r->buf + (size_t)offset, take);
        *out_read = take;
        return KIRA_TAR_OK;
    } else {
        if (offset > (uint64_t)LONG_MAX) {
            return KIRA_TAR_ERR_OVERFLOW;
        }
        if (fseek(r->fp, (long)offset, SEEK_SET) != 0) {
            return KIRA_TAR_ERR_IO;
        }
        size_t n = fread(dst, 1U, count, r->fp);
        if (n < count && ferror(r->fp)) {
            return KIRA_TAR_ERR_IO;
        }
        *out_read = n;
        return KIRA_TAR_OK;
    }
}

static int parse_ustar_header(const uint8_t hdr[KIRA_TAR_BLOCK_SIZE],
                              kira_tar_entry_t *out) {
    /* Verify USTAR magic ("ustar\0") and version ("00") */
    if (memcmp(hdr + TAR_OFF_MAGIC, "ustar", 5U) != 0 ||
        hdr[TAR_OFF_MAGIC + 5U] != '\0' ||
        hdr[TAR_OFF_VERSION] != '0' ||
        hdr[TAR_OFF_VERSION + 1U] != '0') {
        return KIRA_TAR_ERR_FORMAT;
    }

    /* Parse and verify header checksum */
    uint64_t stored_sum = 0;
    int rc = parse_octal(hdr + TAR_OFF_CHKSUM, TAR_LEN_CHKSUM, true, &stored_sum);
    if (rc != KIRA_TAR_OK) {
        return KIRA_TAR_ERR_CHECKSUM;
    }
    uint32_t calc_sum = kira_tar_header_checksum(hdr);
    if ((uint64_t)calc_sum != stored_sum) {
        return KIRA_TAR_ERR_CHECKSUM;
    }

    /* Parse octal numeric fields */
    uint64_t mode = 0, uid = 0, gid = 0, size = 0, mtime = 0;
    if ((rc = parse_octal(hdr + TAR_OFF_MODE, TAR_LEN_MODE, false, &mode)) != KIRA_TAR_OK ||
        (rc = parse_octal(hdr + TAR_OFF_UID, TAR_LEN_UID, false, &uid)) != KIRA_TAR_OK ||
        (rc = parse_octal(hdr + TAR_OFF_GID, TAR_LEN_GID, false, &gid)) != KIRA_TAR_OK ||
        (rc = parse_octal(hdr + TAR_OFF_SIZE, TAR_LEN_SIZE, true, &size)) != KIRA_TAR_OK ||
        (rc = parse_octal(hdr + TAR_OFF_MTIME, TAR_LEN_MTIME, false, &mtime)) != KIRA_TAR_OK) {
        return rc;
    }

    /* Determine typeflag */
    uint8_t tf = hdr[TAR_OFF_TYPEFLAG];
    kira_tar_type_t type;
    if (tf == '0' || tf == '\0') {
        type = KIRA_TAR_TYPE_FILE;
    } else if (tf == '5') {
        type = KIRA_TAR_TYPE_DIR;
        if (size != 0ULL) {
            return KIRA_TAR_ERR_FORMAT;
        }
    } else {
        return KIRA_TAR_ERR_UNSUPPORTED;
    }

    /* Assemble full path from optional prefix + name */
    size_t name_len = bounded_strnlen((const char *)(hdr + TAR_OFF_NAME), TAR_LEN_NAME);
    size_t prefix_len = bounded_strnlen((const char *)(hdr + TAR_OFF_PREFIX), TAR_LEN_PREFIX);

    memset(out, 0, sizeof(*out));
    if (prefix_len > 0U) {
        if (prefix_len + 1U + name_len > KIRA_TAR_MAX_PATH) {
            return KIRA_TAR_ERR_PATH_TOO_LONG;
        }
        memcpy(out->path, hdr + TAR_OFF_PREFIX, prefix_len);
        out->path[prefix_len] = '/';
        memcpy(out->path + prefix_len + 1U, hdr + TAR_OFF_NAME, name_len);
        out->path[prefix_len + 1U + name_len] = '\0';
    } else {
        if (name_len == 0U || name_len > KIRA_TAR_MAX_PATH) {
            return KIRA_TAR_ERR_FORMAT;
        }
        memcpy(out->path, hdr + TAR_OFF_NAME, name_len);
        out->path[name_len] = '\0';
    }

    /* Reject path traversal or absolute paths */
    rc = kira_tar_validate_path(out->path);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    out->type = type;
    out->mode = (uint32_t)(mode & 07777U);
    out->uid = (uint32_t)uid;
    out->gid = (uint32_t)gid;
    out->size = size;
    out->mtime = mtime;

    size_t ulen = bounded_strnlen((const char *)(hdr + TAR_OFF_UNAME), TAR_LEN_UNAME);
    size_t glen = bounded_strnlen((const char *)(hdr + TAR_OFF_GNAME), TAR_LEN_GNAME);
    memcpy(out->uname, hdr + TAR_OFF_UNAME, ulen);
    out->uname[ulen] = '\0';
    memcpy(out->gname, hdr + TAR_OFF_GNAME, glen);
    out->gname[glen] = '\0';

    return KIRA_TAR_OK;
}

/* --- Public Reader API --- */

int kira_tar_reader_open_mem(kira_tar_reader_t *r, const uint8_t *buf, size_t len) {
    if (!r || (!buf && len > 0U)) {
        return KIRA_TAR_ERR_ARGS;
    }
    memset(r, 0, sizeof(*r));
    r->buf = buf;
    r->len = len;
    r->is_mem = true;
    r->open = true;
    return KIRA_TAR_OK;
}

int kira_tar_reader_open_file(kira_tar_reader_t *r, const char *filepath) {
    if (!r || !filepath || filepath[0] == '\0') {
        return KIRA_TAR_ERR_ARGS;
    }
    memset(r, 0, sizeof(*r));
    r->fp = fopen(filepath, "rb");
    if (!r->fp) {
        return KIRA_TAR_ERR_IO;
    }
    if (fseek(r->fp, 0, SEEK_END) != 0) {
        fclose(r->fp);
        memset(r, 0, sizeof(*r));
        return KIRA_TAR_ERR_IO;
    }
    long sz = ftell(r->fp);
    if (sz < 0) {
        fclose(r->fp);
        memset(r, 0, sizeof(*r));
        return KIRA_TAR_ERR_IO;
    }
    if (fseek(r->fp, 0, SEEK_SET) != 0) {
        fclose(r->fp);
        memset(r, 0, sizeof(*r));
        return KIRA_TAR_ERR_IO;
    }
    r->len = (size_t)sz;
    r->is_mem = false;
    r->open = true;
    return KIRA_TAR_OK;
}

int kira_tar_reader_next(kira_tar_reader_t *r, kira_tar_entry_t *out_entry) {
    if (!r || !r->open || !out_entry) {
        return KIRA_TAR_ERR_ARGS;
    }
    if (r->eof) {
        return 0;
    }

    uint8_t hdr[KIRA_TAR_BLOCK_SIZE];
    size_t got = 0;
    int rc = reader_read_at(r, r->pos, hdr, KIRA_TAR_BLOCK_SIZE, &got);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    if (got == 0U) {
        r->eof = true;
        return 0;
    }
    if (got < KIRA_TAR_BLOCK_SIZE) {
        return KIRA_TAR_ERR_TRUNCATED;
    }

    /* Check for end-of-archive zero block(s) */
    if (block_is_zero(hdr)) {
        r->pos += KIRA_TAR_BLOCK_SIZE;
        uint8_t hdr2[KIRA_TAR_BLOCK_SIZE];
        size_t got2 = 0;
        rc = reader_read_at(r, r->pos, hdr2, KIRA_TAR_BLOCK_SIZE, &got2);
        if (rc != KIRA_TAR_OK) {
            return rc;
        }
        if (got2 == KIRA_TAR_BLOCK_SIZE && block_is_zero(hdr2)) {
            r->pos += KIRA_TAR_BLOCK_SIZE;
        } else if (got2 > 0U && got2 < KIRA_TAR_BLOCK_SIZE) {
            return KIRA_TAR_ERR_TRUNCATED;
        }
        r->eof = true;
        return 0;
    }

    rc = parse_ustar_header(hdr, out_entry);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    uint64_t data_off = r->pos + KIRA_TAR_BLOCK_SIZE;
    uint64_t padded = 0;
    rc = pad_to_block(out_entry->size, &padded);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    if (padded > UINT64_MAX - data_off) {
        return KIRA_TAR_ERR_OVERFLOW;
    }
    uint64_t next_pos = data_off + padded;
    if (next_pos > (uint64_t)r->len) {
        return KIRA_TAR_ERR_TRUNCATED;
    }

    out_entry->data_offset = data_off;
    r->pos = next_pos;
    return 1;
}

int kira_tar_reader_read_data(kira_tar_reader_t *r,
                              const kira_tar_entry_t *entry,
                              uint8_t *dst,
                              size_t dst_cap) {
    if (!r || !r->open || !entry) {
        return KIRA_TAR_ERR_ARGS;
    }
    if (entry->type != KIRA_TAR_TYPE_FILE) {
        return KIRA_TAR_ERR_ARGS;
    }
    if (entry->size == 0ULL) {
        return KIRA_TAR_OK;
    }
    if (!dst) {
        return KIRA_TAR_ERR_ARGS;
    }
    if (entry->size > (uint64_t)dst_cap) {
        return KIRA_TAR_ERR_BUF_TOO_SMALL;
    }
    if (entry->data_offset > (uint64_t)r->len ||
        entry->size > (uint64_t)r->len - entry->data_offset) {
        return KIRA_TAR_ERR_TRUNCATED;
    }

    size_t got = 0;
    int rc = reader_read_at(r, entry->data_offset, dst, (size_t)entry->size, &got);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    if (got != (size_t)entry->size) {
        return KIRA_TAR_ERR_TRUNCATED;
    }
    return KIRA_TAR_OK;
}

int kira_tar_reader_rewind(kira_tar_reader_t *r) {
    if (!r || !r->open) {
        return KIRA_TAR_ERR_ARGS;
    }
    r->pos = 0;
    r->eof = false;
    if (!r->is_mem && r->fp) {
        if (fseek(r->fp, 0, SEEK_SET) != 0) {
            return KIRA_TAR_ERR_IO;
        }
    }
    return KIRA_TAR_OK;
}

void kira_tar_reader_close(kira_tar_reader_t *r) {
    if (!r) {
        return;
    }
    if (!r->is_mem && r->fp) {
        fclose(r->fp);
    }
    memset(r, 0, sizeof(*r));
}

/* --- High-level list & extract helpers --- */

static int list_reader(kira_tar_reader_t *r, kira_tar_list_cb cb, void *userdata) {
    kira_tar_entry_t entry;
    int rc;
    while ((rc = kira_tar_reader_next(r, &entry)) == 1) {
        if (cb) {
            int stop = cb(&entry, userdata);
            if (stop != 0) {
                return KIRA_TAR_OK;
            }
        }
    }
    return (rc == 0) ? KIRA_TAR_OK : rc;
}

int kira_tar_list_mem(const uint8_t *buf, size_t len,
                      kira_tar_list_cb cb, void *userdata) {
    kira_tar_reader_t r;
    int rc = kira_tar_reader_open_mem(&r, buf, len);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    rc = list_reader(&r, cb, userdata);
    kira_tar_reader_close(&r);
    return rc;
}

int kira_tar_list_file(const char *tar_path,
                       kira_tar_list_cb cb, void *userdata) {
    kira_tar_reader_t r;
    int rc = kira_tar_reader_open_file(&r, tar_path);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    rc = list_reader(&r, cb, userdata);
    kira_tar_reader_close(&r);
    return rc;
}

static int mkdir_p(const char *path, mode_t mode) {
    if (!path || path[0] == '\0') {
        return KIRA_TAR_ERR_ARGS;
    }
    size_t len = strlen(path);
    char *tmp = (char *)malloc(len + 1U);
    if (!tmp) {
        return KIRA_TAR_ERR_NOMEM;
    }
    memcpy(tmp, path, len + 1U);

    /* Strip trailing slashes (except root "/") */
    while (len > 1U && tmp[len - 1U] == '/') {
        tmp[--len] = '\0';
    }

    for (size_t i = 1U; i < len; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                free(tmp);
                return KIRA_TAR_ERR_IO;
            }
            tmp[i] = '/';
        }
    }

    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        free(tmp);
        return KIRA_TAR_ERR_IO;
    }

    free(tmp);
    return KIRA_TAR_OK;
}

static int open_pinned_dest_dir(const char *dest_dir, int *out_fd) {
    if (!dest_dir || dest_dir[0] == '\0' || !out_fd) {
        return KIRA_TAR_ERR_ARGS;
    }

    size_t len = strlen(dest_dir);
    while (len > 1U && dest_dir[len - 1U] == '/') {
        --len;
    }

    char *clean = (char *)malloc(len + 1U);
    if (!clean) {
        return KIRA_TAR_ERR_NOMEM;
    }
    memcpy(clean, dest_dir, len);
    clean[len] = '\0';

    int fd = open(clean, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) {
        int mrc = mkdir_p(clean, 0755);
        if (mrc != KIRA_TAR_OK) {
            free(clean);
            return mrc;
        }
        fd = open(clean, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }

    if (fd < 0) {
        int saved = errno;
        if (saved == ELOOP) {
            free(clean);
            return KIRA_TAR_ERR_SYMLINK;
        }
        if (saved == ENOTDIR) {
            struct stat st;
            if (lstat(clean, &st) == 0 && S_ISLNK(st.st_mode)) {
                free(clean);
                return KIRA_TAR_ERR_SYMLINK;
            }
        }
        free(clean);
        return KIRA_TAR_ERR_IO;
    }

    free(clean);
    *out_fd = fd;
    return KIRA_TAR_OK;
}

static int open_or_create_subdir_at(int parent_fd,
                                    const char *comp,
                                    mode_t mode,
                                    bool apply_mode,
                                    int *out_fd) {
    if (mkdirat(parent_fd, comp, 0755) != 0 && errno != EEXIST) {
        return KIRA_TAR_ERR_IO;
    }

    int fd = openat(parent_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int saved = errno;
        if (saved == ELOOP) {
            return KIRA_TAR_ERR_SYMLINK;
        }
        if (saved == ENOTDIR) {
            struct stat st;
            if (fstatat(parent_fd, comp, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(st.st_mode)) {
                return KIRA_TAR_ERR_SYMLINK;
            }
        }
        return KIRA_TAR_ERR_IO;
    }

    if (apply_mode) {
        if (fchmod(fd, mode) != 0) {
            close(fd);
            return KIRA_TAR_ERR_IO;
        }
    }

    *out_fd = fd;
    return KIRA_TAR_OK;
}

static int parse_rel_components(const char *rel_path,
                                const char *segs[128],
                                size_t seglens[128],
                                size_t *out_count) {
    size_t plen = strlen(rel_path);
    size_t nsegs = 0;
    size_t i = 0;

    while (i < plen) {
        while (i < plen && rel_path[i] == '/') {
            ++i;
        }
        if (i >= plen) {
            break;
        }
        size_t start = i;
        while (i < plen && rel_path[i] != '/') {
            ++i;
        }
        size_t slen = i - start;
        if (slen == 1U && rel_path[start] == '.') {
            continue;
        }
        if (slen == 2U && rel_path[start] == '.' && rel_path[start + 1U] == '.') {
            return KIRA_TAR_ERR_UNSAFE_PATH;
        }
        if (nsegs >= 128U) {
            return KIRA_TAR_ERR_PATH_TOO_LONG;
        }
        segs[nsegs] = rel_path + start;
        seglens[nsegs] = slen;
        ++nsegs;
    }

    *out_count = nsegs;
    return KIRA_TAR_OK;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_TAR_ERR_IO;
        }
        if (n == 0) {
            return KIRA_TAR_ERR_IO;
        }
        off += (size_t)n;
    }
    return KIRA_TAR_OK;
}

static int extract_dir_at(int root_fd, const char *rel_path, mode_t dmode) {
    const char *segs[128];
    size_t seglens[128];
    size_t nsegs = 0;
    int rc = parse_rel_components(rel_path, segs, seglens, &nsegs);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    if (nsegs == 0U) {
        return (fchmod(root_fd, dmode) == 0) ? KIRA_TAR_OK : KIRA_TAR_ERR_IO;
    }

    int cur_fd = root_fd;
    char comp[KIRA_TAR_MAX_PATH + 1];
    for (size_t s = 0; s < nsegs; ++s) {
        memcpy(comp, segs[s], seglens[s]);
        comp[seglens[s]] = '\0';

        bool is_last = (s + 1U == nsegs);
        int next_fd = -1;
        rc = open_or_create_subdir_at(cur_fd, comp,
                                      is_last ? dmode : (mode_t)0755,
                                      is_last, &next_fd);
        if (cur_fd != root_fd) {
            close(cur_fd);
        }
        if (rc != KIRA_TAR_OK) {
            return rc;
        }
        cur_fd = next_fd;
    }

    if (cur_fd != root_fd) {
        close(cur_fd);
    }
    return KIRA_TAR_OK;
}

static int extract_file_at(kira_tar_reader_t *r,
                           int root_fd,
                           const kira_tar_entry_t *entry,
                           mode_t fmode) {
    size_t plen = strlen(entry->path);
    if (plen == 0U || entry->path[plen - 1U] == '/') {
        return KIRA_TAR_ERR_UNSAFE_PATH;
    }

    const char *segs[128];
    size_t seglens[128];
    size_t nsegs = 0;
    int rc = parse_rel_components(entry->path, segs, seglens, &nsegs);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    if (nsegs == 0U) {
        return KIRA_TAR_ERR_UNSAFE_PATH;
    }

    int cur_fd = root_fd;
    char comp[KIRA_TAR_MAX_PATH + 1];
    for (size_t s = 0; s + 1U < nsegs; ++s) {
        memcpy(comp, segs[s], seglens[s]);
        comp[seglens[s]] = '\0';

        int next_fd = -1;
        rc = open_or_create_subdir_at(cur_fd, comp, (mode_t)0755, false, &next_fd);
        if (cur_fd != root_fd) {
            close(cur_fd);
        }
        if (rc != KIRA_TAR_OK) {
            return rc;
        }
        cur_fd = next_fd;
    }

    memcpy(comp, segs[nsegs - 1U], seglens[nsegs - 1U]);
    comp[seglens[nsegs - 1U]] = '\0';

    int fd = openat(cur_fd, comp,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0600);
    if (fd < 0) {
        int saved = errno;
        int err_rc = KIRA_TAR_ERR_IO;
        if (saved == ELOOP) {
            err_rc = KIRA_TAR_ERR_SYMLINK;
        } else if (saved == EEXIST) {
            struct stat st;
            if (fstatat(cur_fd, comp, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(st.st_mode)) {
                err_rc = KIRA_TAR_ERR_SYMLINK;
            }
        }
        if (cur_fd != root_fd) {
            close(cur_fd);
        }
        return err_rc;
    }

    uint64_t remaining = entry->size;
    uint64_t cur_off = entry->data_offset;
    uint8_t chunk[4096];
    while (remaining > 0ULL) {
        size_t to_read = (remaining > sizeof(chunk)) ? sizeof(chunk) : (size_t)remaining;
        size_t got = 0;
        int rrc = reader_read_at(r, cur_off, chunk, to_read, &got);
        if (rrc != KIRA_TAR_OK || got != to_read) {
            close(fd);
            (void)unlinkat(cur_fd, comp, 0);
            if (cur_fd != root_fd) {
                close(cur_fd);
            }
            return (rrc != KIRA_TAR_OK) ? rrc : KIRA_TAR_ERR_TRUNCATED;
        }
        int wrc = write_all_fd(fd, chunk, to_read);
        if (wrc != KIRA_TAR_OK) {
            close(fd);
            (void)unlinkat(cur_fd, comp, 0);
            if (cur_fd != root_fd) {
                close(cur_fd);
            }
            return wrc;
        }
        cur_off += to_read;
        remaining -= to_read;
    }

    if (fchmod(fd, fmode) != 0) {
        close(fd);
        (void)unlinkat(cur_fd, comp, 0);
        if (cur_fd != root_fd) {
            close(cur_fd);
        }
        return KIRA_TAR_ERR_IO;
    }

    int close_rc = close(fd);
    if (cur_fd != root_fd) {
        close(cur_fd);
    }
    return (close_rc == 0) ? KIRA_TAR_OK : KIRA_TAR_ERR_IO;
}

int kira_tar_extract_bounded(kira_tar_reader_t *r,
                             const char *dest_dir,
                             const kira_tar_extract_limits_t *limits) {
    if (!r || !r->open || !dest_dir || dest_dir[0] == '\0') {
        return KIRA_TAR_ERR_ARGS;
    }

    kira_tar_extract_limits_t eff;
    eff.max_entries = (limits && limits->max_entries > 0U)
                          ? limits->max_entries
                          : KIRA_TAR_DEFAULT_MAX_ENTRIES;
    eff.max_file_bytes = (limits && limits->max_file_bytes > 0ULL)
                             ? limits->max_file_bytes
                             : KIRA_TAR_DEFAULT_MAX_FILE_BYTES;
    eff.max_total_bytes = (limits && limits->max_total_bytes > 0ULL)
                              ? limits->max_total_bytes
                              : KIRA_TAR_DEFAULT_MAX_TOTAL_BYTES;

    int root_fd = -1;
    int rc = open_pinned_dest_dir(dest_dir, &root_fd);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }

    size_t entry_count = 0;
    uint64_t total_bytes = 0;
    kira_tar_entry_t entry;

    while ((rc = kira_tar_reader_next(r, &entry)) == 1) {
        if (entry_count >= eff.max_entries) {
            close(root_fd);
            return KIRA_TAR_ERR_LIMIT;
        }
        ++entry_count;

        /* Defense-in-depth path check */
        int vrc = kira_tar_validate_path(entry.path);
        if (vrc != KIRA_TAR_OK) {
            close(root_fd);
            return vrc;
        }

        if (entry.type == KIRA_TAR_TYPE_DIR) {
            mode_t dmode = (entry.mode != 0U) ? (mode_t)(entry.mode & 0777U) : (mode_t)0755;
            int drc = extract_dir_at(root_fd, entry.path, dmode);
            if (drc != KIRA_TAR_OK) {
                close(root_fd);
                return drc;
            }
        } else if (entry.type == KIRA_TAR_TYPE_FILE) {
            if (entry.size > eff.max_file_bytes) {
                close(root_fd);
                return KIRA_TAR_ERR_LIMIT;
            }
            if (entry.size > eff.max_total_bytes ||
                total_bytes > eff.max_total_bytes - entry.size) {
                close(root_fd);
                return KIRA_TAR_ERR_LIMIT;
            }

            mode_t fmode = (entry.mode != 0U) ? (mode_t)(entry.mode & 0777U) : (mode_t)0644;
            int frc = extract_file_at(r, root_fd, &entry, fmode);
            if (frc != KIRA_TAR_OK) {
                close(root_fd);
                return frc;
            }
            total_bytes += entry.size;
        } else {
            close(root_fd);
            return KIRA_TAR_ERR_UNSUPPORTED;
        }
    }

    close(root_fd);
    return (rc == 0) ? KIRA_TAR_OK : rc;
}

int kira_tar_extract_mem_bounded(const uint8_t *buf, size_t len,
                                 const char *dest_dir,
                                 const kira_tar_extract_limits_t *limits) {
    kira_tar_reader_t r;
    int rc = kira_tar_reader_open_mem(&r, buf, len);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    rc = kira_tar_extract_bounded(&r, dest_dir, limits);
    kira_tar_reader_close(&r);
    return rc;
}

int kira_tar_extract_file_bounded(const char *tar_path,
                                  const char *dest_dir,
                                  const kira_tar_extract_limits_t *limits) {
    kira_tar_reader_t r;
    int rc = kira_tar_reader_open_file(&r, tar_path);
    if (rc != KIRA_TAR_OK) {
        return rc;
    }
    rc = kira_tar_extract_bounded(&r, dest_dir, limits);
    kira_tar_reader_close(&r);
    return rc;
}

int kira_tar_extract_mem(const uint8_t *buf, size_t len, const char *dest_dir) {
    return kira_tar_extract_mem_bounded(buf, len, dest_dir, NULL);
}

int kira_tar_extract_file(const char *tar_path, const char *dest_dir) {
    return kira_tar_extract_file_bounded(tar_path, dest_dir, NULL);
}
