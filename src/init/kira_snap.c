#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_snap.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#define KIRA_SNAP_IO_BUF_SIZE   65536U
#define KIRA_SNAP_INIT_CAP      32U
#define KIRA_SNAP_MAX_DEPTH     128U
#define KIRA_SNAP_LINE_BUF_SIZE 4096U

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

static char *snap_strdup(const char *s) {
    if (!s) {
        return NULL;
    }
    size_t len = strlen(s);
    char *copy = (char *)malloc(len + 1U);
    if (!copy) {
        return NULL;
    }
    memcpy(copy, s, len + 1U);
    return copy;
}

static int snap_entry_cmp(const void *a, const void *b) {
    const kira_snap_entry_t *ea = (const kira_snap_entry_t *)a;
    const kira_snap_entry_t *eb = (const kira_snap_entry_t *)b;
    return strcmp(ea->rel_path, eb->rel_path);
}

static int snap_manifest_push(kira_snap_manifest_t *manifest,
                              const char *rel_path,
                              uint64_t size,
                              int64_t mtime,
                              uint64_t hash) {
    if (manifest->count == manifest->capacity) {
        size_t new_cap = manifest->capacity == 0U ? KIRA_SNAP_INIT_CAP : manifest->capacity * 2U;
        if (new_cap < manifest->capacity || new_cap > SIZE_MAX / sizeof(kira_snap_entry_t)) {
            return KIRA_SNAP_ERR_NOMEM;
        }
        kira_snap_entry_t *grown = (kira_snap_entry_t *)realloc(
            manifest->entries, new_cap * sizeof(kira_snap_entry_t));
        if (!grown) {
            return KIRA_SNAP_ERR_NOMEM;
        }
        manifest->entries = grown;
        manifest->capacity = new_cap;
    }

    char *path_copy = snap_strdup(rel_path);
    if (!path_copy) {
        return KIRA_SNAP_ERR_NOMEM;
    }

    kira_snap_entry_t *slot = &manifest->entries[manifest->count++];
    slot->rel_path = path_copy;
    slot->size = size;
    slot->mtime = mtime;
    slot->hash = hash;
    manifest->total_bytes += size;
    return KIRA_SNAP_OK;
}

static int snap_diff_push(kira_snap_diff_t *diff,
                          const char *rel_path,
                          kira_snap_status_t status,
                          uint32_t change_flags,
                          uint64_t old_size,
                          uint64_t new_size,
                          int64_t old_mtime,
                          int64_t new_mtime,
                          uint64_t old_hash,
                          uint64_t new_hash) {
    if (diff->count == diff->capacity) {
        size_t new_cap = diff->capacity == 0U ? KIRA_SNAP_INIT_CAP : diff->capacity * 2U;
        if (new_cap < diff->capacity || new_cap > SIZE_MAX / sizeof(kira_snap_diff_entry_t)) {
            return KIRA_SNAP_ERR_NOMEM;
        }
        kira_snap_diff_entry_t *grown = (kira_snap_diff_entry_t *)realloc(
            diff->entries, new_cap * sizeof(kira_snap_diff_entry_t));
        if (!grown) {
            return KIRA_SNAP_ERR_NOMEM;
        }
        diff->entries = grown;
        diff->capacity = new_cap;
    }

    char *path_copy = snap_strdup(rel_path);
    if (!path_copy) {
        return KIRA_SNAP_ERR_NOMEM;
    }

    kira_snap_diff_entry_t *slot = &diff->entries[diff->count++];
    slot->rel_path = path_copy;
    slot->status = status;
    slot->change_flags = change_flags;
    slot->old_size = old_size;
    slot->new_size = new_size;
    slot->old_mtime = old_mtime;
    slot->new_mtime = new_mtime;
    slot->old_hash = old_hash;
    slot->new_hash = new_hash;

    switch (status) {
        case KIRA_SNAP_ADDED:
            diff->added_count++;
            diff->bytes_added += new_size;
            break;
        case KIRA_SNAP_MODIFIED:
            diff->modified_count++;
            diff->bytes_modified += new_size;
            break;
        case KIRA_SNAP_DELETED:
            diff->deleted_count++;
            diff->bytes_deleted += old_size;
            break;
        case KIRA_SNAP_UNCHANGED:
            diff->unchanged_count++;
            break;
    }
    return KIRA_SNAP_OK;
}

static int snap_join_path(char *dst, size_t dst_size, const char *base, const char *name) {
    if (!base || base[0] == '\0') {
        int n = snprintf(dst, dst_size, "%s", name);
        if (n < 0 || (size_t)n >= dst_size) {
            return KIRA_SNAP_ERR_PATH_LONG;
        }
        return KIRA_SNAP_OK;
    }
    size_t base_len = strlen(base);
    bool has_slash = (base_len > 0U && base[base_len - 1U] == '/');
    int n = snprintf(dst, dst_size, has_slash ? "%s%s" : "%s/%s", base, name);
    if (n < 0 || (size_t)n >= dst_size) {
        return KIRA_SNAP_ERR_PATH_LONG;
    }
    return KIRA_SNAP_OK;
}

/* Escape \, \t, \n, \r for single-line lossless manifest storage */
static int snap_write_escaped(FILE *fp, const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (*p == '\\') {
            if (fputs("\\\\", fp) == EOF) {
                return KIRA_SNAP_ERR_IO;
            }
        } else if (*p == '\t') {
            if (fputs("\\t", fp) == EOF) {
                return KIRA_SNAP_ERR_IO;
            }
        } else if (*p == '\n') {
            if (fputs("\\n", fp) == EOF) {
                return KIRA_SNAP_ERR_IO;
            }
        } else if (*p == '\r') {
            if (fputs("\\r", fp) == EOF) {
                return KIRA_SNAP_ERR_IO;
            }
        } else {
            if (fputc((int)*p, fp) == EOF) {
                return KIRA_SNAP_ERR_IO;
            }
        }
    }
    return KIRA_SNAP_OK;
}

static int snap_unescape(const char *src, char *dst, size_t dst_size) {
    size_t out = 0U;
    for (size_t i = 0U; src[i] != '\0'; ++i) {
        char ch = src[i];
        if (ch == '\\') {
            ++i;
            if (src[i] == '\0') {
                return KIRA_SNAP_ERR_PARSE;
            }
            switch (src[i]) {
                case '\\': ch = '\\'; break;
                case 't':  ch = '\t'; break;
                case 'n':  ch = '\n'; break;
                case 'r':  ch = '\r'; break;
                default:   return KIRA_SNAP_ERR_PARSE;
            }
        }
        if (out + 1U >= dst_size) {
            return KIRA_SNAP_ERR_PATH_LONG;
        }
        dst[out++] = ch;
    }
    dst[out] = '\0';
    return KIRA_SNAP_OK;
}

static int snap_parse_u64(const char *s, int base, uint64_t *out) {
    if (!s || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return KIRA_SNAP_ERR_PARSE;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, base);
    if (errno != 0 || end == s || *end != '\0') {
        return KIRA_SNAP_ERR_PARSE;
    }
    *out = (uint64_t)v;
    return KIRA_SNAP_OK;
}

static int snap_parse_i64(const char *s, int64_t *out) {
    if (!s || s[0] == '\0') {
        return KIRA_SNAP_ERR_PARSE;
    }
    errno = 0;
    char *end = NULL;
    long long v = strtoll(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return KIRA_SNAP_ERR_PARSE;
    }
    *out = (int64_t)v;
    return KIRA_SNAP_OK;
}

static void snap_strip_eol(char *line) {
    size_t len = strlen(line);
    while (len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) {
        line[--len] = '\0';
    }
}

/* ------------------------------------------------------------------------- */
/* Lifecycle                                                                 */
/* ------------------------------------------------------------------------- */

void kira_snap_manifest_init(kira_snap_manifest_t *manifest) {
    if (!manifest) {
        return;
    }
    memset(manifest, 0, sizeof(*manifest));
    manifest->format_version = KIRA_SNAP_FORMAT_VERSION;
}

void kira_snap_manifest_free(kira_snap_manifest_t *manifest) {
    if (!manifest) {
        return;
    }
    for (size_t i = 0U; i < manifest->count; ++i) {
        free(manifest->entries[i].rel_path);
    }
    free(manifest->entries);
    memset(manifest, 0, sizeof(*manifest));
}

void kira_snap_diff_init(kira_snap_diff_t *diff) {
    if (!diff) {
        return;
    }
    memset(diff, 0, sizeof(*diff));
}

void kira_snap_diff_free(kira_snap_diff_t *diff) {
    if (!diff) {
        return;
    }
    for (size_t i = 0U; i < diff->count; ++i) {
        free(diff->entries[i].rel_path);
    }
    free(diff->entries);
    memset(diff, 0, sizeof(*diff));
}

/* ------------------------------------------------------------------------- */
/* 64-bit FNV-1a hashing                                                     */
/* ------------------------------------------------------------------------- */

uint64_t kira_snap_fnv1a_init(void) {
    return KIRA_SNAP_FNV1A_OFFSET;
}

uint64_t kira_snap_fnv1a_update(uint64_t hash, const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    if (!bytes || len == 0U) {
        return hash;
    }
    for (size_t i = 0U; i < len; ++i) {
        hash ^= (uint64_t)bytes[i];
        hash *= KIRA_SNAP_FNV1A_PRIME;
    }
    return hash;
}

uint64_t kira_snap_fnv1a_buffer(const void *data, size_t len) {
    return kira_snap_fnv1a_update(kira_snap_fnv1a_init(), data, len);
}

int kira_snap_hash_file(const char *path, uint64_t *out_hash, uint64_t *out_size) {
    if (!path || path[0] == '\0' || !out_hash) {
        return KIRA_SNAP_ERR_ARGS;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        return KIRA_SNAP_ERR_IO;
    }

    uint8_t *buf = (uint8_t *)malloc(KIRA_SNAP_IO_BUF_SIZE);
    if (!buf) {
        fclose(fp);
        return KIRA_SNAP_ERR_NOMEM;
    }

    uint64_t hash = kira_snap_fnv1a_init();
    uint64_t total = 0U;

    for (;;) {
        size_t nread = fread(buf, 1U, KIRA_SNAP_IO_BUF_SIZE, fp);
        if (nread > 0U) {
            hash = kira_snap_fnv1a_update(hash, buf, nread);
            total += (uint64_t)nread;
        }
        if (nread < KIRA_SNAP_IO_BUF_SIZE) {
            if (ferror(fp)) {
                free(buf);
                fclose(fp);
                return KIRA_SNAP_ERR_IO;
            }
            break;
        }
    }

    free(buf);
    if (fclose(fp) != 0) {
        return KIRA_SNAP_ERR_IO;
    }

    *out_hash = hash;
    if (out_size) {
        *out_size = total;
    }
    return KIRA_SNAP_OK;
}

/* ------------------------------------------------------------------------- */
/* Recursive directory scan                                                  */
/* ------------------------------------------------------------------------- */

static int snap_scan_recursive(const char *root_dir,
                               const char *rel_prefix,
                               unsigned int depth,
                               kira_snap_manifest_t *manifest) {
    if (depth > KIRA_SNAP_MAX_DEPTH) {
        return KIRA_SNAP_ERR_PATH_LONG;
    }

    char dir_path[KIRA_SNAP_PATH_MAX];
    int rc = snap_join_path(dir_path, sizeof(dir_path), root_dir, rel_prefix);
    if (rc != KIRA_SNAP_OK) {
        return rc;
    }

    DIR *dir = opendir(dir_path);
    if (!dir) {
        return KIRA_SNAP_ERR_IO;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        char child_full[KIRA_SNAP_PATH_MAX];
        char child_rel[KIRA_SNAP_PATH_MAX];

        rc = snap_join_path(child_full, sizeof(child_full), dir_path, ent->d_name);
        if (rc != KIRA_SNAP_OK) {
            closedir(dir);
            return rc;
        }
        rc = snap_join_path(child_rel, sizeof(child_rel), rel_prefix, ent->d_name);
        if (rc != KIRA_SNAP_OK) {
            closedir(dir);
            return rc;
        }

        struct stat st;
        if (lstat(child_full, &st) != 0) {
            closedir(dir);
            return KIRA_SNAP_ERR_IO;
        }

        if (S_ISDIR(st.st_mode)) {
            rc = snap_scan_recursive(root_dir, child_rel, depth + 1U, manifest);
            if (rc != KIRA_SNAP_OK) {
                closedir(dir);
                return rc;
            }
        } else if (S_ISREG(st.st_mode)) {
            uint64_t hash = 0U;
            uint64_t bytes_read = 0U;
            rc = kira_snap_hash_file(child_full, &hash, &bytes_read);
            if (rc != KIRA_SNAP_OK) {
                closedir(dir);
                return rc;
            }
            rc = snap_manifest_push(manifest,
                                    child_rel,
                                    bytes_read,
                                    (int64_t)st.st_mtime,
                                    hash);
            if (rc != KIRA_SNAP_OK) {
                closedir(dir);
                return rc;
            }
        }
        /* Non-regular entries (symlinks, FIFOs, sockets, devices) are skipped safely */
    }

    closedir(dir);
    return KIRA_SNAP_OK;
}

int kira_snap_scan(const char *root_dir, kira_snap_manifest_t *out_manifest) {
    if (!root_dir || root_dir[0] == '\0' || !out_manifest) {
        return KIRA_SNAP_ERR_ARGS;
    }

    struct stat st;
    if (stat(root_dir, &st) != 0) {
        return KIRA_SNAP_ERR_IO;
    }
    if (!S_ISDIR(st.st_mode)) {
        return KIRA_SNAP_ERR_NOT_DIR;
    }

    size_t root_len = strlen(root_dir);
    if (root_len >= KIRA_SNAP_PATH_MAX) {
        return KIRA_SNAP_ERR_PATH_LONG;
    }

    kira_snap_manifest_t tmp;
    kira_snap_manifest_init(&tmp);
    tmp.created_at = (int64_t)time(NULL);
    memcpy(tmp.root_path, root_dir, root_len + 1U);

    /* Strip trailing slashes except for "/" */
    while (root_len > 1U && tmp.root_path[root_len - 1U] == '/') {
        tmp.root_path[--root_len] = '\0';
    }

    int rc = snap_scan_recursive(tmp.root_path, "", 0U, &tmp);
    if (rc != KIRA_SNAP_OK) {
        kira_snap_manifest_free(&tmp);
        return rc;
    }

    if (tmp.count > 1U) {
        qsort(tmp.entries, tmp.count, sizeof(kira_snap_entry_t), snap_entry_cmp);
    }

    *out_manifest = tmp;
    return KIRA_SNAP_OK;
}

const kira_snap_entry_t *kira_snap_find(const kira_snap_manifest_t *manifest,
                                        const char *rel_path) {
    if (!manifest || !rel_path || manifest->count == 0U) {
        return NULL;
    }

    size_t lo = 0U;
    size_t hi = manifest->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        int cmp = strcmp(manifest->entries[mid].rel_path, rel_path);
        if (cmp == 0) {
            return &manifest->entries[mid];
        }
        if (cmp < 0) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

uint64_t kira_snap_manifest_checksum(const kira_snap_manifest_t *manifest) {
    if (!manifest) {
        return 0U;
    }

    uint64_t h = kira_snap_fnv1a_init();
    char hdr[128];
    int n = snprintf(hdr, sizeof(hdr), "%u|%" PRId64 "|%zu|",
                     manifest->format_version,
                     manifest->created_at,
                     manifest->count);
    if (n > 0) {
        h = kira_snap_fnv1a_update(h, hdr, (size_t)n);
    }
    h = kira_snap_fnv1a_update(h, manifest->root_path, strlen(manifest->root_path));

    for (size_t i = 0U; i < manifest->count; ++i) {
        const kira_snap_entry_t *e = &manifest->entries[i];
        char meta[96];
        int m = snprintf(meta, sizeof(meta), "|%" PRIu64 "|%" PRId64 "|%016" PRIx64 "|",
                         e->size, e->mtime, e->hash);
        if (m > 0) {
            h = kira_snap_fnv1a_update(h, meta, (size_t)m);
        }
        h = kira_snap_fnv1a_update(h, e->rel_path, strlen(e->rel_path));
    }
    return h;
}

/* ------------------------------------------------------------------------- */
/* Snapshot comparison (O(N + M) sorted merge)                               */
/* ------------------------------------------------------------------------- */

int kira_snap_diff(const kira_snap_manifest_t *old_manifest,
                   const kira_snap_manifest_t *new_manifest,
                   kira_snap_diff_t *out_diff) {
    if (!old_manifest || !new_manifest || !out_diff) {
        return KIRA_SNAP_ERR_ARGS;
    }

    kira_snap_diff_t tmp;
    kira_snap_diff_init(&tmp);

    size_t i = 0U;
    size_t j = 0U;
    int rc = KIRA_SNAP_OK;

    while (i < old_manifest->count && j < new_manifest->count) {
        const kira_snap_entry_t *oe = &old_manifest->entries[i];
        const kira_snap_entry_t *ne = &new_manifest->entries[j];
        int cmp = strcmp(oe->rel_path, ne->rel_path);

        if (cmp < 0) {
            rc = snap_diff_push(&tmp, oe->rel_path, KIRA_SNAP_DELETED,
                                KIRA_SNAP_CHG_NONE,
                                oe->size, 0U, oe->mtime, 0, oe->hash, 0U);
            i++;
        } else if (cmp > 0) {
            rc = snap_diff_push(&tmp, ne->rel_path, KIRA_SNAP_ADDED,
                                KIRA_SNAP_CHG_NONE,
                                0U, ne->size, 0, ne->mtime, 0U, ne->hash);
            j++;
        } else {
            uint32_t flags = KIRA_SNAP_CHG_NONE;
            if (oe->size != ne->size) {
                flags |= KIRA_SNAP_CHG_SIZE;
            }
            if (oe->hash != ne->hash) {
                flags |= KIRA_SNAP_CHG_HASH;
            }
            if (oe->mtime != ne->mtime) {
                flags |= KIRA_SNAP_CHG_MTIME;
            }

            kira_snap_status_t st =
                ((flags & (KIRA_SNAP_CHG_SIZE | KIRA_SNAP_CHG_HASH)) != 0U)
                    ? KIRA_SNAP_MODIFIED
                    : KIRA_SNAP_UNCHANGED;

            rc = snap_diff_push(&tmp, ne->rel_path, st, flags,
                                oe->size, ne->size,
                                oe->mtime, ne->mtime,
                                oe->hash, ne->hash);
            i++;
            j++;
        }

        if (rc != KIRA_SNAP_OK) {
            kira_snap_diff_free(&tmp);
            return rc;
        }
    }

    while (i < old_manifest->count) {
        const kira_snap_entry_t *oe = &old_manifest->entries[i++];
        rc = snap_diff_push(&tmp, oe->rel_path, KIRA_SNAP_DELETED,
                            KIRA_SNAP_CHG_NONE,
                            oe->size, 0U, oe->mtime, 0, oe->hash, 0U);
        if (rc != KIRA_SNAP_OK) {
            kira_snap_diff_free(&tmp);
            return rc;
        }
    }

    while (j < new_manifest->count) {
        const kira_snap_entry_t *ne = &new_manifest->entries[j++];
        rc = snap_diff_push(&tmp, ne->rel_path, KIRA_SNAP_ADDED,
                            KIRA_SNAP_CHG_NONE,
                            0U, ne->size, 0, ne->mtime, 0U, ne->hash);
        if (rc != KIRA_SNAP_OK) {
            kira_snap_diff_free(&tmp);
            return rc;
        }
    }

    *out_diff = tmp;
    return KIRA_SNAP_OK;
}

/* ------------------------------------------------------------------------- */
/* Atomic manifest serialization & validated load                            */
/* ------------------------------------------------------------------------- */

int kira_snap_save(const kira_snap_manifest_t *manifest, const char *file_path) {
    if (!manifest || !file_path || file_path[0] == '\0') {
        return KIRA_SNAP_ERR_ARGS;
    }

    char tmp_path[KIRA_SNAP_PATH_MAX + 8U];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", file_path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        return KIRA_SNAP_ERR_PATH_LONG;
    }

    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) {
        return KIRA_SNAP_ERR_IO;
    }

    if (fprintf(fp, "%s\n", KIRA_SNAP_MAGIC) < 0 ||
        fprintf(fp, "VERSION %u\n", manifest->format_version) < 0 ||
        fprintf(fp, "CREATED %" PRId64 "\n", manifest->created_at) < 0 ||
        fprintf(fp, "ROOT ") < 0 ||
        snap_write_escaped(fp, manifest->root_path) != KIRA_SNAP_OK ||
        fputc('\n', fp) == EOF ||
        fprintf(fp, "COUNT %zu\n", manifest->count) < 0) {
        fclose(fp);
        (void)remove(tmp_path);
        return KIRA_SNAP_ERR_IO;
    }

    for (size_t i = 0U; i < manifest->count; ++i) {
        const kira_snap_entry_t *e = &manifest->entries[i];
        if (fprintf(fp, "ENTRY\t%" PRIu64 "\t%" PRId64 "\t%016" PRIx64 "\t",
                    e->size, e->mtime, e->hash) < 0 ||
            snap_write_escaped(fp, e->rel_path) != KIRA_SNAP_OK ||
            fputc('\n', fp) == EOF) {
            fclose(fp);
            (void)remove(tmp_path);
            return KIRA_SNAP_ERR_IO;
        }
    }

    uint64_t csum = kira_snap_manifest_checksum(manifest);
    if (fprintf(fp, "CHECKSUM %016" PRIx64 "\n", csum) < 0 || fflush(fp) != 0) {
        fclose(fp);
        (void)remove(tmp_path);
        return KIRA_SNAP_ERR_IO;
    }

    if (fclose(fp) != 0) {
        (void)remove(tmp_path);
        return KIRA_SNAP_ERR_IO;
    }

    if (rename(tmp_path, file_path) != 0) {
        (void)remove(tmp_path);
        return KIRA_SNAP_ERR_IO;
    }

    return KIRA_SNAP_OK;
}

int kira_snap_load(const char *file_path, kira_snap_manifest_t *out_manifest) {
    if (!file_path || file_path[0] == '\0' || !out_manifest) {
        return KIRA_SNAP_ERR_ARGS;
    }

    FILE *fp = fopen(file_path, "rb");
    if (!fp) {
        return KIRA_SNAP_ERR_IO;
    }

    char line[KIRA_SNAP_LINE_BUF_SIZE];
    kira_snap_manifest_t tmp;
    kira_snap_manifest_init(&tmp);

    /* Line 1: Magic */
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    snap_strip_eol(line);
    if (strcmp(line, KIRA_SNAP_MAGIC) != 0) {
        fclose(fp);
        return KIRA_SNAP_ERR_CORRUPT;
    }

    /* Line 2: VERSION */
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    snap_strip_eol(line);
    if (strncmp(line, "VERSION ", 8U) != 0) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    uint64_t ver = 0U;
    if (snap_parse_u64(line + 8U, 10, &ver) != KIRA_SNAP_OK || ver != KIRA_SNAP_FORMAT_VERSION) {
        fclose(fp);
        return KIRA_SNAP_ERR_CORRUPT;
    }
    tmp.format_version = (uint32_t)ver;

    /* Line 3: CREATED */
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    snap_strip_eol(line);
    if (strncmp(line, "CREATED ", 8U) != 0 ||
        snap_parse_i64(line + 8U, &tmp.created_at) != KIRA_SNAP_OK) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }

    /* Line 4: ROOT */
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    snap_strip_eol(line);
    if (strncmp(line, "ROOT ", 5U) != 0) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    int rc = snap_unescape(line + 5U, tmp.root_path, sizeof(tmp.root_path));
    if (rc != KIRA_SNAP_OK) {
        fclose(fp);
        return rc;
    }

    /* Line 5: COUNT */
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    snap_strip_eol(line);
    if (strncmp(line, "COUNT ", 6U) != 0) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }
    uint64_t expected_count = 0U;
    if (snap_parse_u64(line + 6U, 10, &expected_count) != KIRA_SNAP_OK) {
        fclose(fp);
        return KIRA_SNAP_ERR_PARSE;
    }

    /* Entries */
    for (uint64_t idx = 0U; idx < expected_count; ++idx) {
        if (!fgets(line, sizeof(line), fp)) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return KIRA_SNAP_ERR_CORRUPT;
        }
        snap_strip_eol(line);
        if (strncmp(line, "ENTRY\t", 6U) != 0) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return KIRA_SNAP_ERR_PARSE;
        }

        char *p_size = line + 6U;
        char *tab1 = strchr(p_size, '\t');
        if (!tab1) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return KIRA_SNAP_ERR_PARSE;
        }
        *tab1 = '\0';

        char *p_mtime = tab1 + 1;
        char *tab2 = strchr(p_mtime, '\t');
        if (!tab2) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return KIRA_SNAP_ERR_PARSE;
        }
        *tab2 = '\0';

        char *p_hash = tab2 + 1;
        char *tab3 = strchr(p_hash, '\t');
        if (!tab3) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return KIRA_SNAP_ERR_PARSE;
        }
        *tab3 = '\0';

        char *p_path = tab3 + 1;
        uint64_t sz = 0U;
        int64_t mt = 0;
        uint64_t hs = 0U;
        if (snap_parse_u64(p_size, 10, &sz) != KIRA_SNAP_OK ||
            snap_parse_i64(p_mtime, &mt) != KIRA_SNAP_OK ||
            snap_parse_u64(p_hash, 16, &hs) != KIRA_SNAP_OK) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return KIRA_SNAP_ERR_PARSE;
        }

        char unescaped[KIRA_SNAP_PATH_MAX];
        rc = snap_unescape(p_path, unescaped, sizeof(unescaped));
        if (rc != KIRA_SNAP_OK || unescaped[0] == '\0') {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return (rc != KIRA_SNAP_OK) ? rc : KIRA_SNAP_ERR_PARSE;
        }

        rc = snap_manifest_push(&tmp, unescaped, sz, mt, hs);
        if (rc != KIRA_SNAP_OK) {
            fclose(fp);
            kira_snap_manifest_free(&tmp);
            return rc;
        }
    }

    /* Footer: CHECKSUM */
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        kira_snap_manifest_free(&tmp);
        return KIRA_SNAP_ERR_CORRUPT;
    }
    snap_strip_eol(line);
    if (strncmp(line, "CHECKSUM ", 9U) != 0) {
        fclose(fp);
        kira_snap_manifest_free(&tmp);
        return KIRA_SNAP_ERR_CORRUPT;
    }

    uint64_t file_csum = 0U;
    if (snap_parse_u64(line + 9U, 16, &file_csum) != KIRA_SNAP_OK) {
        fclose(fp);
        kira_snap_manifest_free(&tmp);
        return KIRA_SNAP_ERR_PARSE;
    }

    fclose(fp);

    /* Verify integrity checksum before sorting */
    if (kira_snap_manifest_checksum(&tmp) != file_csum) {
        kira_snap_manifest_free(&tmp);
        return KIRA_SNAP_ERR_CORRUPT;
    }

    /* Guarantee sorted invariant even if externally crafted with matching checksum */
    if (tmp.count > 1U) {
        qsort(tmp.entries, tmp.count, sizeof(kira_snap_entry_t), snap_entry_cmp);
    }

    *out_manifest = tmp;
    return KIRA_SNAP_OK;
}

/* ------------------------------------------------------------------------- */
/* Human-readable helpers                                                    */
/* ------------------------------------------------------------------------- */

const char *kira_snap_status_name(kira_snap_status_t status) {
    switch (status) {
        case KIRA_SNAP_UNCHANGED: return "UNCHANGED";
        case KIRA_SNAP_ADDED:     return "ADDED";
        case KIRA_SNAP_MODIFIED:  return "MODIFIED";
        case KIRA_SNAP_DELETED:   return "DELETED";
        default:                  return "UNKNOWN";
    }
}

const char *kira_snap_strerror(int err) {
    switch (err) {
        case KIRA_SNAP_OK:            return "ok";
        case KIRA_SNAP_ERR_ARGS:      return "invalid arguments";
        case KIRA_SNAP_ERR_NOMEM:     return "out of memory";
        case KIRA_SNAP_ERR_IO:        return "I/O error";
        case KIRA_SNAP_ERR_PATH_LONG: return "path too long";
        case KIRA_SNAP_ERR_PARSE:     return "manifest parse error";
        case KIRA_SNAP_ERR_CORRUPT:   return "corrupt manifest";
        case KIRA_SNAP_ERR_NOT_DIR:   return "target is not a directory";
        case KIRA_SNAP_ERR_FULL:      return "snapshot ring full";
        case KIRA_SNAP_ERR_QUOTA:     return "diff-pool quota exceeded";
        case KIRA_SNAP_ERR_NOT_FOUND: return "snapshot generation not found";
        case KIRA_SNAP_ERR_PROTECTED: return "snapshot is pinned or WORM-locked";
        case KIRA_SNAP_ERR_STATE:     return "invalid snapshot vault state";
        case KIRA_SNAP_ERR_TIMEOUT:   return "write-quiesce watchdog expired";
        case KIRA_SNAP_ERR_CHAIN:     return "snapshot parent-chain integrity error";
        default:                      return "unknown error";
    }
}

/* ========================================================================= */
/* Kira-SnapVault: Atomic Copy-on-Write Snapshot Ring & Rollback Planner     */
/* Zero heap allocations, zero static .bss, caller-owned state               */
/* ========================================================================= */

static uint64_t sv_pct_of(uint64_t total, uint32_t pct) {
    return (total / 100ULL) * (uint64_t)pct + ((total % 100ULL) * (uint64_t)pct) / 100ULL;
}

static uint64_t sv_add_sat(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

static bool sv_is_worm_active(const kira_snapvault_record_t *rec, uint64_t now_mono_ms) {
    if (!rec || !rec->in_use) {
        return false;
    }
    if ((rec->flags & KIRA_SV_FLAG_WORM_LOCKED) == 0U) {
        return false;
    }
    return now_mono_ms < rec->worm_until_mono_ms;
}

static bool sv_is_pinned(const kira_snapvault_record_t *rec) {
    if (!rec || !rec->in_use) {
        return false;
    }
    return (rec->flags & (KIRA_SV_FLAG_PINNED | KIRA_SV_FLAG_BOOT_GOOD)) != 0U;
}

static bool sv_is_evictable(const kira_snapvault_t *vault,
                            const kira_snapvault_record_t *rec,
                            uint64_t now_mono_ms) {
    if (!vault || !rec || !rec->in_use) {
        return false;
    }
    if (sv_is_pinned(rec) || sv_is_worm_active(rec, now_mono_ms)) {
        return false;
    }
    if (vault->tx_state == KIRA_SV_TX_PREPARED &&
        rec->gen_id == vault->pending_plan.target_gen_id) {
        return false;
    }
    return true;
}

static int sv_find_index(const kira_snapvault_t *vault, uint64_t gen_id) {
    if (!vault || gen_id == 0ULL) {
        return -1;
    }
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (vault->slots[i].in_use && vault->slots[i].gen_id == gen_id) {
            return (int)i;
        }
    }
    return -1;
}

static uint64_t sv_compute_digest(const kira_snapvault_record_t *rec, uint64_t parent_digest) {
    uint64_t h = kira_snap_fnv1a_init();
    uint64_t fields[8];
    fields[0] = rec->gen_id;
    fields[1] = rec->parent_gen_id;
    fields[2] = rec->created_mono_ms;
    fields[3] = rec->worm_until_mono_ms;
    fields[4] = rec->cow_bytes;
    fields[5] = rec->manifest_checksum;
    fields[6] = (uint64_t)rec->flags;
    fields[7] = parent_digest;
    h = kira_snap_fnv1a_update(h, fields, sizeof(fields));

    size_t label_len = 0U;
    while (label_len < KIRA_SV_LABEL_MAX && rec->label[label_len] != '\0') {
        ++label_len;
    }
    h = kira_snap_fnv1a_update(h, rec->label, label_len);
    return h;
}

static uint32_t sv_collect_sorted_indices(const kira_snapvault_t *vault,
                                          uint32_t out_indices[KIRA_SV_MAX_SNAPSHOTS]) {
    uint32_t n = 0U;
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (vault->slots[i].in_use) {
            out_indices[n++] = i;
        }
    }
    /* Insertion sort by ascending gen_id (bounded <= 32 slots, zero heap) */
    for (uint32_t i = 1U; i < n; ++i) {
        uint32_t key_idx = out_indices[i];
        uint64_t key_gen = vault->slots[key_idx].gen_id;
        uint32_t j = i;
        while (j > 0U && vault->slots[out_indices[j - 1U]].gen_id > key_gen) {
            out_indices[j] = out_indices[j - 1U];
            --j;
        }
        out_indices[j] = key_idx;
    }
    return n;
}

static void sv_rehash_all_chains(kira_snapvault_t *vault) {
    uint32_t order[KIRA_SV_MAX_SNAPSHOTS];
    uint32_t n = sv_collect_sorted_indices(vault, order);
    for (uint32_t i = 0U; i < n; ++i) {
        kira_snapvault_record_t *rec = &vault->slots[order[i]];
        uint64_t parent_digest = 0ULL;
        if (rec->parent_gen_id != 0ULL) {
            int pidx = sv_find_index(vault, rec->parent_gen_id);
            if (pidx >= 0) {
                parent_digest = vault->slots[pidx].chain_digest;
            }
        }
        rec->chain_digest = sv_compute_digest(rec, parent_digest);
    }
}

static void sv_remove_slot(kira_snapvault_t *vault, uint32_t idx) {
    uint64_t del_gen = vault->slots[idx].gen_id;
    uint64_t del_parent = vault->slots[idx].parent_gen_id;
    uint64_t del_cow = vault->slots[idx].cow_bytes;

    if (vault->used_cow_bytes >= del_cow) {
        vault->used_cow_bytes -= del_cow;
    } else {
        vault->used_cow_bytes = 0ULL;
    }
    if (vault->count > 0U) {
        vault->count--;
    }

    memset(&vault->slots[idx], 0, sizeof(vault->slots[idx]));

    /* Coalesce direct children onto the deleted snapshot's parent */
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (vault->slots[i].in_use && vault->slots[i].parent_gen_id == del_gen) {
            vault->slots[i].parent_gen_id = del_parent;
        }
    }

    if (vault->active_gen_id == del_gen) {
        vault->active_gen_id = del_parent;
    }

    sv_rehash_all_chains(vault);
}

static int sv_find_oldest_evictable(const kira_snapvault_t *vault, uint64_t now_mono_ms) {
    int best_idx = -1;
    uint64_t best_gen = UINT64_MAX;
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (sv_is_evictable(vault, &vault->slots[i], now_mono_ms)) {
            if (vault->slots[i].gen_id < best_gen) {
                best_gen = vault->slots[i].gen_id;
                best_idx = (int)i;
            }
        }
    }
    return best_idx;
}

void kira_snapvault_config_default(kira_snapvault_config_t *cfg,
                                   uint64_t volume_free_bytes) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    uint64_t ten_pct = volume_free_bytes / 10ULL;
    cfg->diff_pool_budget_bytes = (ten_pct >= KIRA_SV_BLOCK_SIZE)
                                      ? ten_pct
                                      : (uint64_t)KIRA_SV_BLOCK_SIZE;
    cfg->warn_watermark_pct = KIRA_SV_WARN_PCT_DEFAULT;
    cfg->hard_watermark_pct = KIRA_SV_HARD_PCT_DEFAULT;
    cfg->quiesce_timeout_ms = KIRA_SV_QUIESCE_MAX_MS;
    cfg->swap_exempt_quiesce = true;
}

int kira_snapvault_init(kira_snapvault_t *vault,
                        const kira_snapvault_config_t *cfg) {
    if (!vault || !cfg) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (cfg->diff_pool_budget_bytes == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (cfg->warn_watermark_pct == 0U || cfg->warn_watermark_pct >= 100U ||
        cfg->hard_watermark_pct < cfg->warn_watermark_pct ||
        cfg->hard_watermark_pct > 100U) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (cfg->quiesce_timeout_ms == 0U) {
        return KIRA_SNAP_ERR_ARGS;
    }

    memset(vault, 0, sizeof(*vault));
    vault->cfg = *cfg;
    vault->next_gen_id = 1ULL;
    vault->active_gen_id = 0ULL;
    vault->superblock_epoch = 1ULL;
    vault->active_sb_slot = 0U;
    vault->tx_state = KIRA_SV_TX_IDLE;
    vault->last_tx_result = KIRA_SV_TX_IDLE;
    return KIRA_SNAP_OK;
}

int kira_snapvault_create(kira_snapvault_t *vault,
                          const char *label,
                          uint64_t manifest_checksum,
                          uint64_t cow_bytes,
                          uint32_t flags,
                          uint64_t now_mono_ms,
                          uint64_t worm_lease_ms,
                          uint64_t *out_gen_id) {
    if (!vault || !label || label[0] == '\0' || vault->cfg.diff_pool_budget_bytes == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_IDLE) {
        return KIRA_SNAP_ERR_STATE;
    }

    uint64_t warn_bytes = sv_pct_of(vault->cfg.diff_pool_budget_bytes,
                                    vault->cfg.warn_watermark_pct);
    uint64_t hard_bytes = sv_pct_of(vault->cfg.diff_pool_budget_bytes,
                                    vault->cfg.hard_watermark_pct);

    /* Reject immediately if the single snapshot exceeds the hard quota cap */
    if (cow_bytes > hard_bytes) {
        return KIRA_SNAP_ERR_QUOTA;
    }

    /* Pre-flight feasibility check before mutating any existing snapshots */
    uint32_t evictable_count = 0U;
    uint64_t reclaimable_bytes = 0ULL;
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (sv_is_evictable(vault, &vault->slots[i], now_mono_ms)) {
            evictable_count++;
            reclaimable_bytes = sv_add_sat(reclaimable_bytes, vault->slots[i].cow_bytes);
        }
    }

    if (vault->count >= KIRA_SV_MAX_SNAPSHOTS && evictable_count == 0U) {
        return KIRA_SNAP_ERR_FULL;
    }

    uint64_t min_after_prune = (vault->used_cow_bytes >= reclaimable_bytes)
                                   ? (vault->used_cow_bytes - reclaimable_bytes)
                                   : 0ULL;
    if (sv_add_sat(min_after_prune, cow_bytes) > hard_bytes) {
        return KIRA_SNAP_ERR_QUOTA;
    }

    /* Auto-prune oldest unpinned/non-WORM snapshots for ring room and watermark thinning */
    while (vault->count >= KIRA_SV_MAX_SNAPSHOTS ||
           sv_add_sat(vault->used_cow_bytes, cow_bytes) > warn_bytes) {
        int victim = sv_find_oldest_evictable(vault, now_mono_ms);
        if (victim < 0) {
            break;
        }
        sv_remove_slot(vault, (uint32_t)victim);
        vault->pruned_total++;
    }

    /* Final fail-closed guard after thinning */
    if (vault->count >= KIRA_SV_MAX_SNAPSHOTS) {
        return KIRA_SNAP_ERR_FULL;
    }
    if (sv_add_sat(vault->used_cow_bytes, cow_bytes) > hard_bytes) {
        return KIRA_SNAP_ERR_QUOTA;
    }

    int free_idx = -1;
    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        if (!vault->slots[i].in_use) {
            free_idx = (int)i;
            break;
        }
    }
    if (free_idx < 0) {
        return KIRA_SNAP_ERR_FULL;
    }

    uint32_t norm_flags = flags;
    if ((norm_flags & KIRA_SV_FLAG_BOOT_GOOD) != 0U) {
        norm_flags |= KIRA_SV_FLAG_PINNED;
    }
    uint64_t worm_until = 0ULL;
    if (worm_lease_ms > 0ULL) {
        norm_flags |= KIRA_SV_FLAG_WORM_LOCKED;
        worm_until = sv_add_sat(now_mono_ms, worm_lease_ms);
    }

    uint64_t parent_gen = vault->active_gen_id;
    uint64_t parent_digest = 0ULL;
    if (parent_gen != 0ULL) {
        int pidx = sv_find_index(vault, parent_gen);
        if (pidx >= 0) {
            parent_digest = vault->slots[pidx].chain_digest;
        } else {
            parent_gen = 0ULL;
        }
    }

    kira_snapvault_record_t *rec = &vault->slots[free_idx];
    memset(rec, 0, sizeof(*rec));
    rec->in_use = true;
    rec->gen_id = vault->next_gen_id++;
    rec->parent_gen_id = parent_gen;
    rec->created_mono_ms = now_mono_ms;
    rec->worm_until_mono_ms = worm_until;
    rec->cow_bytes = cow_bytes;
    rec->manifest_checksum = manifest_checksum;
    rec->flags = norm_flags;

    size_t copy_len = strlen(label);
    if (copy_len >= KIRA_SV_LABEL_MAX) {
        copy_len = KIRA_SV_LABEL_MAX - 1U;
    }
    memcpy(rec->label, label, copy_len);
    rec->label[copy_len] = '\0';

    rec->chain_digest = sv_compute_digest(rec, parent_digest);

    vault->count++;
    vault->used_cow_bytes += cow_bytes;
    vault->active_gen_id = rec->gen_id;

    if (out_gen_id) {
        *out_gen_id = rec->gen_id;
    }
    return KIRA_SNAP_OK;
}

const kira_snapvault_record_t *kira_snapvault_find(const kira_snapvault_t *vault,
                                                   uint64_t gen_id) {
    int idx = sv_find_index(vault, gen_id);
    if (idx < 0) {
        return NULL;
    }
    return &vault->slots[idx];
}

int kira_snapvault_set_pin(kira_snapvault_t *vault,
                           uint64_t gen_id,
                           bool pinned) {
    if (!vault || gen_id == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_IDLE) {
        return KIRA_SNAP_ERR_STATE;
    }

    int idx = sv_find_index(vault, gen_id);
    if (idx < 0) {
        return KIRA_SNAP_ERR_NOT_FOUND;
    }

    if (pinned) {
        vault->slots[idx].flags |= KIRA_SV_FLAG_PINNED;
    } else {
        vault->slots[idx].flags &= ~(KIRA_SV_FLAG_PINNED | KIRA_SV_FLAG_BOOT_GOOD);
    }

    sv_rehash_all_chains(vault);
    return KIRA_SNAP_OK;
}

int kira_snapvault_delete(kira_snapvault_t *vault,
                          uint64_t gen_id,
                          uint64_t now_mono_ms,
                          bool physical_presence_override) {
    if (!vault || gen_id == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_IDLE) {
        return KIRA_SNAP_ERR_STATE;
    }

    int idx = sv_find_index(vault, gen_id);
    if (idx < 0) {
        return KIRA_SNAP_ERR_NOT_FOUND;
    }

    const kira_snapvault_record_t *rec = &vault->slots[idx];
    if (sv_is_pinned(rec)) {
        return KIRA_SNAP_ERR_PROTECTED;
    }
    if (sv_is_worm_active(rec, now_mono_ms) && !physical_presence_override) {
        return KIRA_SNAP_ERR_PROTECTED;
    }

    sv_remove_slot(vault, (uint32_t)idx);
    return KIRA_SNAP_OK;
}

int kira_snapvault_prune(kira_snapvault_t *vault,
                         uint64_t now_mono_ms,
                         uint32_t *out_pruned) {
    if (!vault || vault->cfg.diff_pool_budget_bytes == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_IDLE) {
        return KIRA_SNAP_ERR_STATE;
    }

    uint64_t warn_bytes = sv_pct_of(vault->cfg.diff_pool_budget_bytes,
                                    vault->cfg.warn_watermark_pct);
    uint32_t pruned = 0U;

    while (vault->used_cow_bytes > warn_bytes) {
        int victim = sv_find_oldest_evictable(vault, now_mono_ms);
        if (victim < 0) {
            break;
        }
        sv_remove_slot(vault, (uint32_t)victim);
        vault->pruned_total++;
        pruned++;
    }

    if (out_pruned) {
        *out_pruned = pruned;
    }
    return KIRA_SNAP_OK;
}

int kira_snapvault_verify_chain(const kira_snapvault_t *vault) {
    if (!vault || vault->cfg.diff_pool_budget_bytes == 0ULL || vault->next_gen_id == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }

    uint32_t order[KIRA_SV_MAX_SNAPSHOTS];
    uint32_t n = sv_collect_sorted_indices(vault, order);
    if (n != vault->count) {
        return KIRA_SNAP_ERR_CHAIN;
    }

    uint64_t cow_sum = 0ULL;
    uint64_t prev_gen = 0ULL;
    bool active_found = (vault->active_gen_id == 0ULL);

    for (uint32_t i = 0U; i < n; ++i) {
        const kira_snapvault_record_t *rec = &vault->slots[order[i]];
        if (rec->gen_id == 0ULL || rec->gen_id >= vault->next_gen_id) {
            return KIRA_SNAP_ERR_CHAIN;
        }
        if (rec->gen_id <= prev_gen) {
            return KIRA_SNAP_ERR_CHAIN;
        }
        prev_gen = rec->gen_id;

        if (rec->gen_id == vault->active_gen_id) {
            active_found = true;
        }

        /* Ensure label is NUL-terminated within bounds */
        bool has_nul = false;
        for (size_t k = 0U; k < KIRA_SV_LABEL_MAX; ++k) {
            if (rec->label[k] == '\0') {
                has_nul = true;
                break;
            }
        }
        if (!has_nul) {
            return KIRA_SNAP_ERR_CHAIN;
        }

        if (cow_sum > UINT64_MAX - rec->cow_bytes) {
            return KIRA_SNAP_ERR_CHAIN;
        }
        cow_sum += rec->cow_bytes;

        uint64_t parent_digest = 0ULL;
        if (rec->parent_gen_id != 0ULL) {
            if (rec->parent_gen_id >= rec->gen_id) {
                return KIRA_SNAP_ERR_CHAIN;
            }
            int pidx = sv_find_index(vault, rec->parent_gen_id);
            if (pidx < 0) {
                return KIRA_SNAP_ERR_CHAIN;
            }
            parent_digest = vault->slots[pidx].chain_digest;
        }

        uint64_t expected_digest = sv_compute_digest(rec, parent_digest);
        if (rec->chain_digest != expected_digest) {
            return KIRA_SNAP_ERR_CHAIN;
        }
    }

    if (!active_found || cow_sum != vault->used_cow_bytes) {
        return KIRA_SNAP_ERR_CHAIN;
    }

    return KIRA_SNAP_OK;
}

int kira_snapvault_quiesce_begin(kira_snapvault_t *vault, uint64_t now_mono_ms) {
    if (!vault || vault->cfg.quiesce_timeout_ms == 0U) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->quiesce_active) {
        return KIRA_SNAP_ERR_STATE;
    }
    vault->quiesce_active = true;
    vault->quiesce_start_mono_ms = now_mono_ms;
    return KIRA_SNAP_OK;
}

int kira_snapvault_quiesce_check(kira_snapvault_t *vault, uint64_t now_mono_ms) {
    if (!vault) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!vault->quiesce_active) {
        return KIRA_SNAP_ERR_STATE;
    }
    if (now_mono_ms < vault->quiesce_start_mono_ms ||
        (now_mono_ms - vault->quiesce_start_mono_ms) > (uint64_t)vault->cfg.quiesce_timeout_ms) {
        vault->quiesce_active = false;
        vault->quiesce_aborts_total++;
        return KIRA_SNAP_ERR_TIMEOUT;
    }
    return KIRA_SNAP_OK;
}

int kira_snapvault_quiesce_end(kira_snapvault_t *vault, uint64_t now_mono_ms) {
    int rc = kira_snapvault_quiesce_check(vault, now_mono_ms);
    if (rc != KIRA_SNAP_OK) {
        return rc;
    }
    vault->quiesce_active = false;
    return KIRA_SNAP_OK;
}

int kira_snapvault_rollback_prepare(kira_snapvault_t *vault,
                                    uint64_t target_gen_id,
                                    uint64_t now_mono_ms,
                                    kira_snapvault_rollback_plan_t *out_plan) {
    if (!vault || target_gen_id == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_IDLE) {
        return KIRA_SNAP_ERR_STATE;
    }

    int vrc = kira_snapvault_verify_chain(vault);
    if (vrc != KIRA_SNAP_OK) {
        return vrc;
    }

    int tidx = sv_find_index(vault, target_gen_id);
    if (tidx < 0) {
        return KIRA_SNAP_ERR_NOT_FOUND;
    }

    kira_snapvault_rollback_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    plan.target_gen_id = target_gen_id;
    plan.from_gen_id = vault->active_gen_id;
    plan.prepared_mono_ms = now_mono_ms;
    plan.target_superblock_slot = vault->active_sb_slot ^ 1U;
    plan.chain_verified = true;

    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        const kira_snapvault_record_t *rec = &vault->slots[i];
        if (rec->in_use && rec->gen_id > target_gen_id) {
            if (!sv_is_pinned(rec) && !sv_is_worm_active(rec, now_mono_ms)) {
                plan.snapshots_superseded++;
                plan.reclaimable_cow_bytes = sv_add_sat(plan.reclaimable_cow_bytes, rec->cow_bytes);
            }
        }
    }

    vault->pending_plan = plan;
    vault->tx_state = KIRA_SV_TX_PREPARED;

    if (out_plan) {
        *out_plan = plan;
    }
    return KIRA_SNAP_OK;
}

int kira_snapvault_rollback_commit(kira_snapvault_t *vault,
                                   uint64_t now_mono_ms) {
    if (!vault) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_PREPARED) {
        return KIRA_SNAP_ERR_STATE;
    }

    int vrc = kira_snapvault_verify_chain(vault);
    if (vrc != KIRA_SNAP_OK) {
        return vrc;
    }

    uint64_t target_gen = vault->pending_plan.target_gen_id;
    if (sv_find_index(vault, target_gen) < 0) {
        return KIRA_SNAP_ERR_NOT_FOUND;
    }

    /* Atomic dual-superblock head flip */
    vault->active_gen_id = target_gen;
    vault->active_sb_slot = vault->pending_plan.target_superblock_slot;
    vault->superblock_epoch++;

    /* Reclaim superseded unpinned, non-WORM snapshots newer than target */
    for (;;) {
        int victim = -1;
        for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
            const kira_snapvault_record_t *rec = &vault->slots[i];
            if (rec->in_use && rec->gen_id > target_gen &&
                !sv_is_pinned(rec) && !sv_is_worm_active(rec, now_mono_ms)) {
                victim = (int)i;
                break;
            }
        }
        if (victim < 0) {
            break;
        }
        sv_remove_slot(vault, (uint32_t)victim);
        vault->pruned_total++;
    }

    memset(&vault->pending_plan, 0, sizeof(vault->pending_plan));
    vault->tx_state = KIRA_SV_TX_IDLE;
    vault->last_tx_result = KIRA_SV_TX_COMMITTED;
    vault->commits_total++;
    return KIRA_SNAP_OK;
}

int kira_snapvault_rollback_abort(kira_snapvault_t *vault,
                                  uint64_t now_mono_ms) {
    (void)now_mono_ms;
    if (!vault) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (vault->tx_state != KIRA_SV_TX_PREPARED) {
        return KIRA_SNAP_ERR_STATE;
    }

    memset(&vault->pending_plan, 0, sizeof(vault->pending_plan));
    vault->tx_state = KIRA_SV_TX_IDLE;
    vault->last_tx_result = KIRA_SV_TX_ABORTED;
    vault->aborts_total++;
    return KIRA_SNAP_OK;
}

int kira_snapvault_stats(const kira_snapvault_t *vault,
                         uint64_t now_mono_ms,
                         kira_snapvault_stats_t *out_stats) {
    if (!vault || !out_stats || vault->cfg.diff_pool_budget_bytes == 0ULL) {
        return KIRA_SNAP_ERR_ARGS;
    }

    kira_snapvault_stats_t st;
    memset(&st, 0, sizeof(st));
    st.count = vault->count;
    st.used_cow_bytes = vault->used_cow_bytes;
    st.budget_bytes = vault->cfg.diff_pool_budget_bytes;
    st.active_gen_id = vault->active_gen_id;
    st.next_gen_id = vault->next_gen_id;
    st.superblock_epoch = vault->superblock_epoch;
    st.active_sb_slot = vault->active_sb_slot;
    st.pruned_total = vault->pruned_total;
    st.commits_total = vault->commits_total;
    st.aborts_total = vault->aborts_total;
    st.quiesce_aborts_total = vault->quiesce_aborts_total;

    for (uint32_t i = 0U; i < KIRA_SV_MAX_SNAPSHOTS; ++i) {
        const kira_snapvault_record_t *rec = &vault->slots[i];
        if (!rec->in_use) {
            continue;
        }
        if (sv_is_pinned(rec)) {
            st.pinned_count++;
        }
        if (sv_is_worm_active(rec, now_mono_ms)) {
            st.worm_active_count++;
        }
    }

    uint64_t warn_bytes = sv_pct_of(st.budget_bytes, vault->cfg.warn_watermark_pct);
    uint64_t hard_bytes = sv_pct_of(st.budget_bytes, vault->cfg.hard_watermark_pct);

    /* Overflow-safe percentage calculation */
    if (st.used_cow_bytes >= st.budget_bytes) {
        st.utilization_pct = 100U;
    } else if (st.used_cow_bytes <= UINT64_MAX / 100ULL) {
        st.utilization_pct = (uint32_t)((st.used_cow_bytes * 100ULL) / st.budget_bytes);
    } else {
        st.utilization_pct = (uint32_t)(st.used_cow_bytes / (st.budget_bytes / 100ULL));
    }

    if (st.used_cow_bytes >= hard_bytes) {
        st.pressure = KIRA_SV_PRESSURE_CRITICAL;
    } else if (st.used_cow_bytes >= warn_bytes) {
        st.pressure = KIRA_SV_PRESSURE_WARN;
    } else {
        st.pressure = KIRA_SV_PRESSURE_OK;
    }

    *out_stats = st;
    return KIRA_SNAP_OK;
}

const char *kira_snapvault_tx_state_name(kira_snapvault_tx_state_t state) {
    switch (state) {
        case KIRA_SV_TX_IDLE:      return "IDLE";
        case KIRA_SV_TX_PREPARED:  return "PREPARED";
        case KIRA_SV_TX_COMMITTED: return "COMMITTED";
        case KIRA_SV_TX_ABORTED:   return "ABORTED";
        default:                   return "UNKNOWN";
    }
}
