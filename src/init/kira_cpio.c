#include "kira_cpio.h"

#include <string.h>

/*
 * KiraOS v1.7.0 Linux Initramfs CPIO (SVR4 newc "070701") Builder & Parser
 * Pure C11, 100% self-contained, zero external libraries.
 */

static size_t cpio_pad4(size_t n) {
    size_t rem = n & 3U;
    return rem == 0U ? 0U : (4U - rem);
}

static void write_hex8(uint8_t *dst, uint32_t val) {
    static const char hex_digits[17] = "0123456789ABCDEF";
    for (int i = 7; i >= 0; --i) {
        dst[i] = (uint8_t)hex_digits[val & 0x0FU];
        val >>= 4;
    }
}

static int read_hex8(const uint8_t *src, uint32_t *out) {
    uint32_t v = 0U;
    for (size_t i = 0U; i < 8U; ++i) {
        uint8_t c = src[i];
        uint32_t nibble;
        if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
            nibble = (uint32_t)(c - (uint8_t)'0');
        } else if (c >= (uint8_t)'A' && c <= (uint8_t)'F') {
            nibble = (uint32_t)(c - (uint8_t)'A' + 10U);
        } else if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
            nibble = (uint32_t)(c - (uint8_t)'a' + 10U);
        } else {
            return KIRA_CPIO_ERR_HEX;
        }
        v = (v << 4) | nibble;
    }
    *out = v;
    return KIRA_CPIO_OK;
}

static void encode_header(uint8_t *dst, const kira_cpio_header_t *h) {
    memcpy(dst, KIRA_CPIO_MAGIC, KIRA_CPIO_MAGIC_LEN);
    write_hex8(dst + 6U,   h->ino);
    write_hex8(dst + 14U,  h->mode);
    write_hex8(dst + 22U,  h->uid);
    write_hex8(dst + 30U,  h->gid);
    write_hex8(dst + 38U,  h->nlink);
    write_hex8(dst + 46U,  h->mtime);
    write_hex8(dst + 54U,  h->filesize);
    write_hex8(dst + 62U,  h->devmajor);
    write_hex8(dst + 70U,  h->devminor);
    write_hex8(dst + 78U,  h->rdevmajor);
    write_hex8(dst + 86U,  h->rdevminor);
    write_hex8(dst + 94U,  h->namesize);
    write_hex8(dst + 102U, h->check);
}

static int decode_header(const uint8_t *src, kira_cpio_header_t *h) {
    if (memcmp(src, KIRA_CPIO_MAGIC, KIRA_CPIO_MAGIC_LEN) != 0) {
        return KIRA_CPIO_ERR_MAGIC;
    }

    uint32_t *fields[13] = {
        &h->ino,
        &h->mode,
        &h->uid,
        &h->gid,
        &h->nlink,
        &h->mtime,
        &h->filesize,
        &h->devmajor,
        &h->devminor,
        &h->rdevmajor,
        &h->rdevminor,
        &h->namesize,
        &h->check
    };

    for (size_t i = 0U; i < 13U; ++i) {
        int rc = read_hex8(src + KIRA_CPIO_MAGIC_LEN + i * 8U, fields[i]);
        if (rc != KIRA_CPIO_OK) {
            return rc;
        }
    }

    return KIRA_CPIO_OK;
}

int kira_cpio_validate_path(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return KIRA_CPIO_ERR_PATH_TRAVERSAL;
    }

    /* Reject absolute paths */
    if (path[0] == '/') {
        return KIRA_CPIO_ERR_PATH_TRAVERSAL;
    }

    size_t len = 0U;
    size_t seg_start = 0U;

    for (size_t i = 0U;; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c == '\0') {
            len = i;
            size_t seg_len = i - seg_start;
            if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
                return KIRA_CPIO_ERR_PATH_TRAVERSAL;
            }
            break;
        }

        if (i >= KIRA_CPIO_MAX_PATH - 1U) {
            return KIRA_CPIO_ERR_PATH_TRAVERSAL;
        }

        /* Reject backslashes and ASCII control characters */
        if (c == '\\' || c < 0x20U || c == 0x7FU) {
            return KIRA_CPIO_ERR_PATH_TRAVERSAL;
        }

        if (c == '/') {
            size_t seg_len = i - seg_start;
            /* Reject empty segments (double slash "//") or trailing slash?
             * Wait: double slashes are malformed; reject ".." segment. */
            if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
                return KIRA_CPIO_ERR_PATH_TRAVERSAL;
            }
            seg_start = i + 1U;
        }
    }

    if (len == 0U) {
        return KIRA_CPIO_ERR_PATH_TRAVERSAL;
    }

    return KIRA_CPIO_OK;
}

bool kira_cpio_symlink_escapes_root(const char *entry_path, const char *target) {
    if (entry_path == NULL || target == NULL || target[0] == '\0') {
        return true;
    }
    if (target[0] == '/') {
        return true;
    }

    /* Determine starting directory depth of entry_path (excluding filename) */
    int depth = 0;
    size_t seg_start = 0U;
    for (size_t i = 0U; entry_path[i] != '\0'; ++i) {
        if (entry_path[i] == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len > 0U && !(seg_len == 1U && entry_path[seg_start] == '.')) {
                depth++;
            }
            seg_start = i + 1U;
        }
    }

    /* Walk target segments */
    seg_start = 0U;
    for (size_t i = 0U;; ++i) {
        char c = target[i];
        if (c == '\\') {
            return true;
        }
        if (c == '/' || c == '\0') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2U && target[seg_start] == '.' && target[seg_start + 1U] == '.') {
                depth--;
                if (depth < 0) {
                    return true;
                }
            } else if (seg_len > 0U && !(seg_len == 1U && target[seg_start] == '.')) {
                depth++;
            }
            if (c == '\0') {
                break;
            }
            seg_start = i + 1U;
        }
    }

    return false;
}

kira_cpio_type_t kira_cpio_mode_to_type(uint32_t mode) {
    switch (mode & KIRA_CPIO_S_IFMT) {
        case KIRA_CPIO_S_IFREG:
            return KIRA_CPIO_TYPE_REG;
        case KIRA_CPIO_S_IFDIR:
            return KIRA_CPIO_TYPE_DIR;
        case KIRA_CPIO_S_IFLNK:
            return KIRA_CPIO_TYPE_SYMLINK;
        case KIRA_CPIO_S_IFIFO:
        case KIRA_CPIO_S_IFCHR:
        case KIRA_CPIO_S_IFBLK:
        case KIRA_CPIO_S_IFSOCK:
            return KIRA_CPIO_TYPE_OTHER;
        default:
            return KIRA_CPIO_TYPE_UNKNOWN;
    }
}

const char *kira_cpio_type_name(kira_cpio_type_t type) {
    switch (type) {
        case KIRA_CPIO_TYPE_REG:     return "file";
        case KIRA_CPIO_TYPE_DIR:     return "dir";
        case KIRA_CPIO_TYPE_SYMLINK: return "symlink";
        case KIRA_CPIO_TYPE_OTHER:   return "other";
        default:                     return "unknown";
    }
}

const char *kira_cpio_strerror(int err) {
    switch (err) {
        case KIRA_CPIO_OK:                  return "ok";
        case KIRA_CPIO_EOF:                 return "end of archive (TRAILER!!!)";
        case KIRA_CPIO_ERR_ARGS:            return "invalid arguments";
        case KIRA_CPIO_ERR_TRUNCATED:       return "truncated archive";
        case KIRA_CPIO_ERR_MAGIC:           return "invalid CPIO newc magic (expected 070701)";
        case KIRA_CPIO_ERR_HEX:             return "invalid ASCII hex header field";
        case KIRA_CPIO_ERR_NAME:            return "invalid or unterminated entry name";
        case KIRA_CPIO_ERR_PATH_TRAVERSAL:  return "path traversal or unsafe path rejected";
        case KIRA_CPIO_ERR_OVERFLOW:        return "size or offset overflow";
        case KIRA_CPIO_ERR_BUFFER_SMALL:    return "output buffer too small";
        case KIRA_CPIO_ERR_NO_TRAILER:      return "missing TRAILER!!! terminator";
        case KIRA_CPIO_ERR_FINALIZED:       return "builder already finalized";
        case KIRA_CPIO_ERR_BAD_DATA:        return "invalid entry data for file type";
        case KIRA_CPIO_ERR_PADDING:         return "non-NUL alignment padding byte";
        case KIRA_CPIO_ERR_NOT_FOUND:       return "entry not found";
        case KIRA_CPIO_ERR_MAX_ENTRIES:     return "entry array capacity exceeded";
        case KIRA_CPIO_ERR_UNSUPPORTED:     return "unsupported entry mode";
        default:                            return "unknown error";
    }
}

size_t kira_cpio_calc_entry_size(size_t path_len, size_t data_len) {
    size_t namesize = path_len + 1U;
    size_t hdr_name = KIRA_CPIO_HEADER_SIZE + namesize;
    size_t name_pad = cpio_pad4(hdr_name);
    size_t data_pad = cpio_pad4(data_len);
    return hdr_name + name_pad + data_len + data_pad;
}

size_t kira_cpio_calc_trailer_size(void) {
    return kira_cpio_calc_entry_size(KIRA_CPIO_TRAILER_NAMESIZE - 1U, 0U);
}

/* --- Builder Implementation --- */

int kira_cpio_builder_init(kira_cpio_builder_t *b, uint8_t *buf, size_t cap) {
    if (b == NULL || buf == NULL || cap < kira_cpio_calc_trailer_size()) {
        return KIRA_CPIO_ERR_ARGS;
    }
    memset(b, 0, sizeof(*b));
    b->buf = buf;
    b->cap = cap;
    b->next_ino = 1U;
    return KIRA_CPIO_OK;
}

int kira_cpio_builder_add_raw(kira_cpio_builder_t *b,
                              const char *path,
                              uint32_t mode,
                              uint32_t uid,
                              uint32_t gid,
                              uint32_t mtime,
                              const uint8_t *data,
                              uint32_t data_len) {
    if (b == NULL || b->buf == NULL || path == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }
    if (b->finalized) {
        return KIRA_CPIO_ERR_FINALIZED;
    }
    if (data_len > 0U && data == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }

    /* Disallow forging the TRAILER!!! entry via add_raw */
    if (strcmp(path, KIRA_CPIO_TRAILER_NAME) == 0) {
        return KIRA_CPIO_ERR_NAME;
    }

    int path_rc = kira_cpio_validate_path(path);
    if (path_rc != KIRA_CPIO_OK) {
        return path_rc;
    }

    kira_cpio_type_t type = kira_cpio_mode_to_type(mode);
    if (type == KIRA_CPIO_TYPE_UNKNOWN) {
        return KIRA_CPIO_ERR_UNSUPPORTED;
    }
    if (type == KIRA_CPIO_TYPE_DIR && data_len != 0U) {
        return KIRA_CPIO_ERR_BAD_DATA;
    }
    if (type == KIRA_CPIO_TYPE_SYMLINK) {
        if (data_len == 0U || data_len >= KIRA_CPIO_MAX_PATH) {
            return KIRA_CPIO_ERR_BAD_DATA;
        }
        if (memchr(data, '\0', data_len) != NULL) {
            return KIRA_CPIO_ERR_BAD_DATA;
        }
    }

    size_t path_len = strlen(path);
    size_t namesize = path_len + 1U;
    size_t hdr_name = KIRA_CPIO_HEADER_SIZE + namesize;
    size_t name_pad = cpio_pad4(hdr_name);
    size_t data_pad = cpio_pad4((size_t)data_len);

    /* Overflow-safe capacity check, reserving space for TRAILER!!! */
    size_t trailer_sz = kira_cpio_calc_trailer_size();
    if (b->cap - b->len < trailer_sz) {
        return KIRA_CPIO_ERR_BUFFER_SMALL;
    }
    size_t avail = (b->cap - b->len) - trailer_sz;
    if ((size_t)data_len > avail || hdr_name + name_pad + data_pad > avail - (size_t)data_len) {
        return KIRA_CPIO_ERR_BUFFER_SMALL;
    }
    size_t needed = hdr_name + name_pad + (size_t)data_len + data_pad;

    kira_cpio_header_t h;
    memset(&h, 0, sizeof(h));
    h.ino      = b->next_ino++;
    h.mode     = mode;
    h.uid      = uid;
    h.gid      = gid;
    h.nlink    = (type == KIRA_CPIO_TYPE_DIR) ? 2U : 1U;
    h.mtime    = mtime;
    h.filesize = data_len;
    h.namesize = (uint32_t)namesize;
    h.check    = 0U;

    uint8_t *p = b->buf + b->len;
    encode_header(p, &h);
    p += KIRA_CPIO_HEADER_SIZE;

    memcpy(p, path, namesize);
    p += namesize;

    if (name_pad > 0U) {
        memset(p, 0, name_pad);
        p += name_pad;
    }

    if (data_len > 0U) {
        memcpy(p, data, data_len);
        p += data_len;
    }

    if (data_pad > 0U) {
        memset(p, 0, data_pad);
        p += data_pad;
    }

    b->len += needed;
    b->entry_count++;
    return KIRA_CPIO_OK;
}

int kira_cpio_builder_add_file(kira_cpio_builder_t *b,
                               const char *path,
                               uint32_t perm,
                               const uint8_t *data,
                               uint32_t data_len) {
    if (b == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }
    uint32_t mode = KIRA_CPIO_S_IFREG | (perm & KIRA_CPIO_PERM_MASK);
    return kira_cpio_builder_add_raw(b, path, mode, 0U, 0U, b->default_mtime, data, data_len);
}

int kira_cpio_builder_add_dir(kira_cpio_builder_t *b,
                              const char *path,
                              uint32_t perm) {
    if (b == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }
    uint32_t mode = KIRA_CPIO_S_IFDIR | (perm & KIRA_CPIO_PERM_MASK);
    return kira_cpio_builder_add_raw(b, path, mode, 0U, 0U, b->default_mtime, NULL, 0U);
}

int kira_cpio_builder_add_symlink(kira_cpio_builder_t *b,
                                  const char *path,
                                  const char *target) {
    if (b == NULL || target == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }
    size_t target_len = strlen(target);
    if (target_len == 0U || target_len >= KIRA_CPIO_MAX_PATH) {
        return KIRA_CPIO_ERR_BAD_DATA;
    }
    uint32_t mode = KIRA_CPIO_S_IFLNK | 0777U;
    return kira_cpio_builder_add_raw(b,
                                     path,
                                     mode,
                                     0U,
                                     0U,
                                     b->default_mtime,
                                     (const uint8_t *)target,
                                     (uint32_t)target_len);
}

int kira_cpio_builder_finalize(kira_cpio_builder_t *b) {
    if (b == NULL || b->buf == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }
    if (b->finalized) {
        return KIRA_CPIO_ERR_FINALIZED;
    }

    size_t needed = kira_cpio_calc_trailer_size();
    if (needed > b->cap - b->len) {
        return KIRA_CPIO_ERR_BUFFER_SMALL;
    }

    kira_cpio_header_t h;
    memset(&h, 0, sizeof(h));
    h.nlink    = 1U;
    h.namesize = KIRA_CPIO_TRAILER_NAMESIZE;

    uint8_t *p = b->buf + b->len;
    encode_header(p, &h);
    p += KIRA_CPIO_HEADER_SIZE;

    memcpy(p, KIRA_CPIO_TRAILER_NAME, KIRA_CPIO_TRAILER_NAMESIZE);
    p += KIRA_CPIO_TRAILER_NAMESIZE;

    size_t pad = cpio_pad4(KIRA_CPIO_HEADER_SIZE + KIRA_CPIO_TRAILER_NAMESIZE);
    if (pad > 0U) {
        memset(p, 0, pad);
    }

    b->len += needed;
    b->finalized = true;
    return KIRA_CPIO_OK;
}

size_t kira_cpio_builder_size(const kira_cpio_builder_t *b) {
    if (b == NULL) {
        return 0U;
    }
    return b->len;
}

/* --- Parser Implementation --- */

int kira_cpio_parser_init(kira_cpio_parser_t *p, const uint8_t *buf, size_t len) {
    if (p == NULL || (buf == NULL && len > 0U)) {
        return KIRA_CPIO_ERR_ARGS;
    }
    memset(p, 0, sizeof(*p));
    p->buf = buf;
    p->len = len;
    p->strict_padding = true;
    return KIRA_CPIO_OK;
}

int kira_cpio_parser_next(kira_cpio_parser_t *p, kira_cpio_entry_t *out) {
    if (p == NULL || out == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }
    if (p->reached_trailer) {
        return KIRA_CPIO_EOF;
    }
    if (p->offset == p->len) {
        return KIRA_CPIO_ERR_NO_TRAILER;
    }
    if (p->len - p->offset < KIRA_CPIO_HEADER_SIZE) {
        return KIRA_CPIO_ERR_TRUNCATED;
    }

    size_t start_off = p->offset;
    kira_cpio_header_t h;
    int rc = decode_header(p->buf + start_off, &h);
    if (rc != KIRA_CPIO_OK) {
        return rc;
    }

    /* newc (070701) checksum must be 0 */
    if (h.check != 0U) {
        return KIRA_CPIO_ERR_BAD_DATA;
    }

    if (h.namesize == 0U || h.namesize > KIRA_CPIO_MAX_PATH) {
        return KIRA_CPIO_ERR_NAME;
    }

    size_t name_off = start_off + KIRA_CPIO_HEADER_SIZE;
    size_t name_pad = cpio_pad4(KIRA_CPIO_HEADER_SIZE + (size_t)h.namesize);
    size_t name_total = (size_t)h.namesize + name_pad;

    if (name_total > p->len - name_off) {
        return KIRA_CPIO_ERR_TRUNCATED;
    }

    const uint8_t *name_ptr = p->buf + name_off;
    /* Must be NUL-terminated at exact namesize - 1 with no interior NULs */
    if (name_ptr[h.namesize - 1U] != '\0') {
        return KIRA_CPIO_ERR_NAME;
    }
    if (h.namesize > 1U && memchr(name_ptr, '\0', (size_t)h.namesize - 1U) != NULL) {
        return KIRA_CPIO_ERR_NAME;
    }

    if (p->strict_padding) {
        for (size_t i = 0U; i < name_pad; ++i) {
            if (name_ptr[h.namesize + i] != 0U) {
                return KIRA_CPIO_ERR_PADDING;
            }
        }
    }

    size_t data_off = name_off + name_total;

    /* Check for TRAILER!!! terminator */
    if (h.namesize == KIRA_CPIO_TRAILER_NAMESIZE &&
        memcmp(name_ptr, KIRA_CPIO_TRAILER_NAME, KIRA_CPIO_TRAILER_NAMESIZE) == 0) {
        if (h.filesize != 0U) {
            return KIRA_CPIO_ERR_BAD_DATA;
        }
        p->offset = data_off;
        p->reached_trailer = true;
        return KIRA_CPIO_EOF;
    }

    /* Validate path against traversal attacks */
    rc = kira_cpio_validate_path((const char *)name_ptr);
    if (rc != KIRA_CPIO_OK) {
        return rc;
    }

    /* Overflow-safe data bounds check */
    size_t data_pad = cpio_pad4((size_t)h.filesize);
    if ((size_t)h.filesize > p->len - data_off) {
        return KIRA_CPIO_ERR_TRUNCATED;
    }
    if (data_pad > (p->len - data_off) - (size_t)h.filesize) {
        return KIRA_CPIO_ERR_TRUNCATED;
    }

    const uint8_t *data_ptr = p->buf + data_off;
    if (p->strict_padding) {
        for (size_t i = 0U; i < data_pad; ++i) {
            if (data_ptr[(size_t)h.filesize + i] != 0U) {
                return KIRA_CPIO_ERR_PADDING;
            }
        }
    }

    kira_cpio_type_t type = kira_cpio_mode_to_type(h.mode);
    if (type == KIRA_CPIO_TYPE_UNKNOWN) {
        return KIRA_CPIO_ERR_UNSUPPORTED;
    }
    if (type == KIRA_CPIO_TYPE_DIR && h.filesize != 0U) {
        return KIRA_CPIO_ERR_BAD_DATA;
    }
    if (type == KIRA_CPIO_TYPE_SYMLINK) {
        if (h.filesize == 0U || h.filesize >= KIRA_CPIO_MAX_PATH) {
            return KIRA_CPIO_ERR_BAD_DATA;
        }
        if (memchr(data_ptr, '\0', (size_t)h.filesize) != NULL) {
            return KIRA_CPIO_ERR_BAD_DATA;
        }
    }

    size_t next_off = data_off + (size_t)h.filesize + data_pad;

    memset(out, 0, sizeof(*out));
    out->hdr           = h;
    out->type          = type;
    memcpy(out->path, name_ptr, h.namesize);
    out->data          = (h.filesize > 0U) ? data_ptr : NULL;
    out->data_len      = h.filesize;
    out->header_offset = start_off;
    out->next_offset   = next_off;

    p->offset = next_off;
    p->entry_count++;
    return KIRA_CPIO_OK;
}

int kira_cpio_parse_all(const uint8_t *buf,
                        size_t len,
                        kira_cpio_entry_t *entries,
                        size_t max_entries,
                        size_t *out_count) {
    if (buf == NULL || out_count == NULL || (max_entries > 0U && entries == NULL)) {
        return KIRA_CPIO_ERR_ARGS;
    }

    kira_cpio_parser_t p;
    int rc = kira_cpio_parser_init(&p, buf, len);
    if (rc != KIRA_CPIO_OK) {
        return rc;
    }

    size_t count = 0U;
    for (;;) {
        kira_cpio_entry_t entry;
        rc = kira_cpio_parser_next(&p, &entry);
        if (rc == KIRA_CPIO_EOF) {
            *out_count = count;
            return KIRA_CPIO_OK;
        }
        if (rc != KIRA_CPIO_OK) {
            *out_count = count;
            return rc;
        }
        if (count >= max_entries) {
            *out_count = count;
            return KIRA_CPIO_ERR_MAX_ENTRIES;
        }
        entries[count++] = entry;
    }
}

int kira_cpio_find(const uint8_t *buf,
                   size_t len,
                   const char *path,
                   kira_cpio_entry_t *out) {
    if (buf == NULL || path == NULL || out == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }

    kira_cpio_parser_t p;
    int rc = kira_cpio_parser_init(&p, buf, len);
    if (rc != KIRA_CPIO_OK) {
        return rc;
    }

    kira_cpio_entry_t entry;
    for (;;) {
        rc = kira_cpio_parser_next(&p, &entry);
        if (rc == KIRA_CPIO_EOF) {
            return KIRA_CPIO_ERR_NOT_FOUND;
        }
        if (rc != KIRA_CPIO_OK) {
            return rc;
        }
        if (strcmp(entry.path, path) == 0) {
            *out = entry;
            return KIRA_CPIO_OK;
        }
    }
}

int kira_cpio_validate(const uint8_t *buf,
                       size_t len,
                       size_t *out_entry_count,
                       size_t *out_archive_bytes) {
    if (buf == NULL) {
        return KIRA_CPIO_ERR_ARGS;
    }

    kira_cpio_parser_t p;
    int rc = kira_cpio_parser_init(&p, buf, len);
    if (rc != KIRA_CPIO_OK) {
        return rc;
    }

    kira_cpio_entry_t entry;
    for (;;) {
        rc = kira_cpio_parser_next(&p, &entry);
        if (rc == KIRA_CPIO_EOF) {
            if (out_entry_count != NULL) {
                *out_entry_count = p.entry_count;
            }
            if (out_archive_bytes != NULL) {
                *out_archive_bytes = p.offset;
            }
            return KIRA_CPIO_OK;
        }
        if (rc != KIRA_CPIO_OK) {
            return rc;
        }
    }
}
