#define _XOPEN_SOURCE 700

#include "kira_fs.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>

#define KIRA_FS_MAX_SEGMENTS 256

static bool is_pseudo_fstype(const char *fstype) {
    static const char *const k_pseudo_types[] = {
        "autofs",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "pipefs",
        "proc",
        "pstore",
        "rpc_pipefs",
        "securityfs",
        "selinuxfs",
        "sockfs",
        "sysfs",
        "tracefs"
    };

    if (fstype == NULL || fstype[0] == '\0') {
        return true;
    }

    size_t n = sizeof(k_pseudo_types) / sizeof(k_pseudo_types[0]);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(fstype, k_pseudo_types[i]) == 0) {
            return true;
        }
    }
    return false;
}

/* Decodes /proc/mounts octal escapes such as \040 (space), \011 (tab),
 * \012 (newline), and \134 (backslash). */
static void unescape_mount_field(const char *src, char *dst, size_t dst_cap) {
    if (dst == NULL || dst_cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }

    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_cap; i++) {
        if (src[i] == '\\' &&
            src[i + 1] >= '0' && src[i + 1] <= '3' &&
            src[i + 2] >= '0' && src[i + 2] <= '7' &&
            src[i + 3] >= '0' && src[i + 3] <= '7') {
            unsigned int val = (unsigned int)(src[i + 1] - '0') * 64u +
                               (unsigned int)(src[i + 2] - '0') * 8u +
                               (unsigned int)(src[i + 3] - '0');
            dst[j++] = (char)(val & 0xFFu);
            i += 3;
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
}

static bool mount_opts_has_ro(const char *opts) {
    if (opts == NULL) {
        return false;
    }
    const char *p = opts;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        if (len == 2 && p[0] == 'r' && p[1] == 'o') {
            return true;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }
    return false;
}

static bool extract_token(const char **cursor, char *buf, size_t buf_cap) {
    const char *p = *cursor;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0' || *p == '\n' || *p == '\r') {
        *cursor = p;
        return false;
    }

    size_t i = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
        if (i + 1 < buf_cap) {
            buf[i++] = *p;
        }
        p++;
    }
    buf[i] = '\0';
    *cursor = p;
    return true;
}

static bool join_dir_and_name(const char *dir,
                              size_t dir_len,
                              bool has_trailing_slash,
                              const char *name,
                              char *dst,
                              size_t dst_cap) {
    size_t name_len = strlen(name);
    size_t sep_len = has_trailing_slash ? 0u : 1u;
    if (dir_len + sep_len + name_len + 1u > dst_cap) {
        return false;
    }
    memcpy(dst, dir, dir_len);
    size_t pos = dir_len;
    if (!has_trailing_slash) {
        dst[pos++] = '/';
    }
    memcpy(dst + pos, name, name_len);
    dst[pos + name_len] = '\0';
    return true;
}

int kira_fs_stat_volume(const char *mountpoint, kira_fs_volume_t *out) {
    if (mountpoint == NULL || mountpoint[0] == '\0' || out == NULL) {
        return KIRA_FS_ERR_INVALID;
    }

    struct statvfs st;
    if (statvfs(mountpoint, &st) != 0) {
        out->total_bytes = 0;
        out->free_bytes = 0;
        out->avail_bytes = 0;
        out->used_bytes = 0;
        out->used_percent = 0.0;
        out->stat_ok = false;
        return KIRA_FS_ERR_IO;
    }

    uint64_t block_size = (st.f_frsize > 0) ? (uint64_t)st.f_frsize
                                            : (uint64_t)st.f_bsize;
    uint64_t total = (uint64_t)st.f_blocks * block_size;
    uint64_t free_b = (uint64_t)st.f_bfree * block_size;
    uint64_t avail_b = (uint64_t)st.f_bavail * block_size;
    uint64_t used = (total >= free_b) ? (total - free_b) : 0;

    out->total_bytes = total;
    out->free_bytes = free_b;
    out->avail_bytes = avail_b;
    out->used_bytes = used;
    if (total > 0) {
        out->used_percent = ((double)used * 100.0) / (double)total;
    } else {
        out->used_percent = 0.0;
    }
    if ((st.f_flag & ST_RDONLY) != 0) {
        out->is_readonly = true;
    }
    out->stat_ok = true;
    return KIRA_FS_OK;
}

int kira_fs_scan_volumes_from(const char *proc_mounts_path,
                              kira_fs_volume_list_t *out,
                              bool include_pseudo) {
    if (proc_mounts_path == NULL || out == NULL) {
        return KIRA_FS_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    FILE *fp = fopen(proc_mounts_path, "r");
    if (fp == NULL) {
        return KIRA_FS_ERR_IO;
    }

    char line[4096];
    while (fgets(line, sizeof(line), fp) != NULL) {
        /* If a mount line exceeded our buffer (e.g., long overlay2 lowerdir),
         * drain the remaining characters up to the newline so the next fgets
         * starts cleanly on the following entry. */
        size_t line_len = strlen(line);
        if (line_len > 0 && line[line_len - 1] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
                /* discard remainder of overlong options */
            }
        }

        if (out->count >= KIRA_FS_MAX_VOLUMES) {
            break;
        }

        char raw_dev[KIRA_FS_DEV_MAX];
        char raw_mnt[KIRA_FS_PATH_MAX];
        char raw_fstype[KIRA_FS_FSTYPE_MAX];
        char raw_opts[512];

        const char *cursor = line;
        if (!extract_token(&cursor, raw_dev, sizeof(raw_dev))) {
            continue;
        }
        if (raw_dev[0] == '#') {
            continue;
        }
        if (!extract_token(&cursor, raw_mnt, sizeof(raw_mnt))) {
            continue;
        }
        if (!extract_token(&cursor, raw_fstype, sizeof(raw_fstype))) {
            continue;
        }
        if (!extract_token(&cursor, raw_opts, sizeof(raw_opts))) {
            raw_opts[0] = '\0';
        }

        bool pseudo = is_pseudo_fstype(raw_fstype);
        if (pseudo && !include_pseudo) {
            continue;
        }

        kira_fs_volume_t *vol = &out->volumes[out->count];
        memset(vol, 0, sizeof(*vol));
        unescape_mount_field(raw_dev, vol->device, sizeof(vol->device));
        unescape_mount_field(raw_mnt, vol->mountpoint, sizeof(vol->mountpoint));
        snprintf(vol->fstype, sizeof(vol->fstype), "%s", raw_fstype);
        vol->is_pseudo = pseudo;
        vol->is_readonly = mount_opts_has_ro(raw_opts);

        (void)kira_fs_stat_volume(vol->mountpoint, vol);

        if (!vol->is_pseudo) {
            out->real_count++;
            if (vol->stat_ok) {
                out->aggregate_total_bytes += vol->total_bytes;
                out->aggregate_used_bytes += vol->used_bytes;
                out->aggregate_free_bytes += vol->free_bytes;
            }
        }
        out->count++;
    }

    fclose(fp);
    return KIRA_FS_OK;
}

int kira_fs_scan_volumes(kira_fs_volume_list_t *out, bool include_pseudo) {
    return kira_fs_scan_volumes_from("/proc/mounts", out, include_pseudo);
}

/* Normalizes an absolute root path (collapsing '/', '.', and '..').
 * Returns KIRA_FS_OK on success or negative error code. */
static int normalize_root_path(const char *root, char *out_buf, size_t out_cap) {
    if (root == NULL || root[0] != '/' || out_buf == NULL || out_cap < 2) {
        return KIRA_FS_ERR_INVALID;
    }

    const char *seg_ptrs[KIRA_FS_MAX_SEGMENTS];
    size_t seg_lens[KIRA_FS_MAX_SEGMENTS];
    size_t depth = 0;

    const char *p = root;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t len = (size_t)(p - start);

        if (len == 1 && start[0] == '.') {
            continue;
        }
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            if (depth > 0) {
                depth--;
            }
            continue;
        }
        if (depth >= KIRA_FS_MAX_SEGMENTS) {
            return KIRA_FS_ERR_OVERFLOW;
        }
        seg_ptrs[depth] = start;
        seg_lens[depth] = len;
        depth++;
    }

    if (depth == 0) {
        out_buf[0] = '/';
        out_buf[1] = '\0';
        return KIRA_FS_OK;
    }

    size_t pos = 0;
    for (size_t i = 0; i < depth; i++) {
        if (pos + 1 + seg_lens[i] >= out_cap) {
            return KIRA_FS_ERR_OVERFLOW;
        }
        out_buf[pos++] = '/';
        memcpy(out_buf + pos, seg_ptrs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out_buf[pos] = '\0';
    return KIRA_FS_OK;
}

int kira_fs_normalize_path(const char *root,
                           const char *input_path,
                           char *out_buf,
                           size_t out_cap) {
    if (out_buf == NULL || out_cap < 2) {
        return KIRA_FS_ERR_INVALID;
    }
    out_buf[0] = '\0';

    if (root == NULL || root[0] != '/') {
        return KIRA_FS_ERR_INVALID;
    }

    char norm_root[KIRA_FS_PATH_MAX];
    int rc = normalize_root_path(root, norm_root, sizeof(norm_root));
    if (rc != KIRA_FS_OK) {
        return rc;
    }

    size_t root_len = strlen(norm_root);
    bool root_is_slash = (root_len == 1 && norm_root[0] == '/');

    /* Determine the relative portion to walk beneath norm_root. */
    const char *rel = "";
    if (input_path == NULL || input_path[0] == '\0') {
        rel = "";
    } else if (input_path[0] == '/') {
        if (root_is_slash) {
            rel = input_path + 1;
        } else {
            if (strncmp(input_path, norm_root, root_len) != 0) {
                return KIRA_FS_ERR_TRAVERSAL;
            }
            char next_ch = input_path[root_len];
            if (next_ch != '\0' && next_ch != '/') {
                /* Rejects sibling prefix attacks like /sandbox_evil vs /sandbox. */
                return KIRA_FS_ERR_TRAVERSAL;
            }
            rel = input_path + root_len;
            while (*rel == '/') {
                rel++;
            }
        }
    } else {
        rel = input_path;
    }

    const char *seg_ptrs[KIRA_FS_MAX_SEGMENTS];
    size_t seg_lens[KIRA_FS_MAX_SEGMENTS];
    size_t depth = 0;

    const char *p = rel;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t len = (size_t)(p - start);

        if (len == 1 && start[0] == '.') {
            continue;
        }
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            if (depth == 0) {
                /* Attempted to escape above root. */
                return KIRA_FS_ERR_TRAVERSAL;
            }
            depth--;
            continue;
        }
        if (depth >= KIRA_FS_MAX_SEGMENTS) {
            return KIRA_FS_ERR_OVERFLOW;
        }
        seg_ptrs[depth] = start;
        seg_lens[depth] = len;
        depth++;
    }

    /* Assemble normalized result: norm_root + '/' + joined segments. */
    if (root_len >= out_cap) {
        return KIRA_FS_ERR_OVERFLOW;
    }
    memcpy(out_buf, norm_root, root_len);
    size_t pos = root_len;

    for (size_t i = 0; i < depth; i++) {
        bool need_slash = !(root_is_slash && i == 0);
        size_t add_len = (need_slash ? 1u : 0u) + seg_lens[i];
        if (pos + add_len >= out_cap) {
            out_buf[0] = '\0';
            return KIRA_FS_ERR_OVERFLOW;
        }
        if (need_slash) {
            out_buf[pos++] = '/';
        }
        memcpy(out_buf + pos, seg_ptrs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out_buf[pos] = '\0';
    return KIRA_FS_OK;
}

static kira_fs_entry_type_t mode_to_entry_type(mode_t mode) {
    if (S_ISDIR(mode))  return KIRA_FS_TYPE_DIR;
    if (S_ISREG(mode))  return KIRA_FS_TYPE_FILE;
    if (S_ISLNK(mode))  return KIRA_FS_TYPE_SYMLINK;
    if (S_ISFIFO(mode)) return KIRA_FS_TYPE_FIFO;
    if (S_ISSOCK(mode)) return KIRA_FS_TYPE_SOCKET;
    if (S_ISCHR(mode))  return KIRA_FS_TYPE_CHARDEV;
    if (S_ISBLK(mode))  return KIRA_FS_TYPE_BLKDEV;
    return KIRA_FS_TYPE_UNKNOWN;
}

static int ascii_strcasecmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int compare_entries(const void *lhs, const void *rhs) {
    const kira_fs_entry_t *a = (const kira_fs_entry_t *)lhs;
    const kira_fs_entry_t *b = (const kira_fs_entry_t *)rhs;

    /* Directories always sort before non-directories. */
    if (a->is_dir != b->is_dir) {
        return a->is_dir ? -1 : 1;
    }

    int cmp = ascii_strcasecmp(a->name, b->name);
    if (cmp != 0) {
        return cmp;
    }
    return strcmp(a->name, b->name);
}

int kira_fs_list_dir(const char *dir_path,
                     bool include_hidden,
                     kira_fs_dir_list_t *out) {
    if (dir_path == NULL || dir_path[0] == '\0' || out == NULL) {
        return KIRA_FS_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    int written = snprintf(out->dir_path, sizeof(out->dir_path), "%s", dir_path);
    if (written < 0 || (size_t)written >= sizeof(out->dir_path)) {
        return KIRA_FS_ERR_OVERFLOW;
    }

    DIR *dir = opendir(dir_path);
    if (dir == NULL) {
        return KIRA_FS_ERR_IO;
    }

    size_t dir_len = (size_t)written;
    size_t capacity = 0;
    bool has_trailing_slash = (out->dir_path[dir_len - 1] == '/');

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        bool hidden = (name[0] == '.');
        if (hidden && !include_hidden) {
            continue;
        }

        if (out->count == capacity) {
            size_t new_cap = (capacity == 0) ? 32 : capacity * 2;
            kira_fs_entry_t *grown = (kira_fs_entry_t *)realloc(
                out->entries, new_cap * sizeof(kira_fs_entry_t));
            if (grown == NULL) {
                closedir(dir);
                kira_fs_dir_list_free(out);
                return KIRA_FS_ERR_NOMEM;
            }
            out->entries = grown;
            capacity = new_cap;
        }

        kira_fs_entry_t *entry = &out->entries[out->count];
        memset(entry, 0, sizeof(*entry));
        snprintf(entry->name, sizeof(entry->name), "%s", name);
        if (!join_dir_and_name(out->dir_path, dir_len, has_trailing_slash,
                               name, entry->full_path, sizeof(entry->full_path))) {
            closedir(dir);
            kira_fs_dir_list_free(out);
            return KIRA_FS_ERR_OVERFLOW;
        }
        entry->is_hidden = hidden;

        struct stat lst;
        if (lstat(entry->full_path, &lst) == 0) {
            entry->is_symlink = S_ISLNK(lst.st_mode);
            entry->type = mode_to_entry_type(lst.st_mode);
            entry->mode = (uint32_t)(lst.st_mode & 07777u);
            entry->size_bytes = (lst.st_size > 0) ? (uint64_t)lst.st_size : 0;
            entry->mtime_sec = (int64_t)lst.st_mtime;

            if (entry->is_symlink) {
                struct stat target_st;
                if (stat(entry->full_path, &target_st) == 0) {
                    entry->is_dir = S_ISDIR(target_st.st_mode);
                    if (!entry->is_dir && target_st.st_size > 0) {
                        entry->size_bytes = (uint64_t)target_st.st_size;
                    }
                }
            } else {
                entry->is_dir = S_ISDIR(lst.st_mode);
            }
        } else {
            entry->type = KIRA_FS_TYPE_UNKNOWN;
        }

        if (entry->is_dir) {
            out->dir_count++;
        } else {
            out->file_count++;
            out->total_size_bytes += entry->size_bytes;
        }
        out->count++;
    }

    closedir(dir);

    if (out->count > 1) {
        qsort(out->entries, out->count, sizeof(kira_fs_entry_t), compare_entries);
    }

    return KIRA_FS_OK;
}

int kira_fs_list_dir_rooted(const char *root_dir,
                            const char *input_path,
                            bool include_hidden,
                            kira_fs_dir_list_t *out) {
    if (out == NULL) {
        return KIRA_FS_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    char safe_path[KIRA_FS_PATH_MAX];
    int rc = kira_fs_normalize_path(root_dir, input_path, safe_path, sizeof(safe_path));
    if (rc != KIRA_FS_OK) {
        return rc;
    }

    return kira_fs_list_dir(safe_path, include_hidden, out);
}

void kira_fs_dir_list_free(kira_fs_dir_list_t *list) {
    if (list == NULL) {
        return;
    }
    free(list->entries);
    memset(list, 0, sizeof(*list));
}

const char *kira_fs_type_name(kira_fs_entry_type_t type) {
    switch (type) {
        case KIRA_FS_TYPE_DIR:     return "DIR";
        case KIRA_FS_TYPE_FILE:    return "FILE";
        case KIRA_FS_TYPE_SYMLINK: return "LINK";
        case KIRA_FS_TYPE_FIFO:    return "FIFO";
        case KIRA_FS_TYPE_SOCKET:  return "SOCK";
        case KIRA_FS_TYPE_CHARDEV: return "CHAR";
        case KIRA_FS_TYPE_BLKDEV:  return "BLK";
        default:                   return "UNK";
    }
}

int kira_fs_format_bytes(uint64_t bytes, char *buf, size_t buf_cap) {
    static const char *const k_units[] = { "B", "KB", "MB", "GB", "TB", "PB" };
    if (buf == NULL || buf_cap == 0) {
        return KIRA_FS_ERR_INVALID;
    }

    if (bytes < 1024u) {
        int n = snprintf(buf, buf_cap, "%llu B", (unsigned long long)bytes);
        return (n >= 0 && (size_t)n < buf_cap) ? n : KIRA_FS_ERR_OVERFLOW;
    }

    double val = (double)bytes;
    size_t unit = 0;
    while (val >= 1024.0 && unit + 1 < sizeof(k_units) / sizeof(k_units[0])) {
        val /= 1024.0;
        unit++;
    }

    int n = snprintf(buf, buf_cap, "%.1f %s", val, k_units[unit]);
    return (n >= 0 && (size_t)n < buf_cap) ? n : KIRA_FS_ERR_OVERFLOW;
}

int kira_fs_format_mode(uint32_t mode, char *buf, size_t buf_cap) {
    if (buf == NULL || buf_cap < 10) {
        return KIRA_FS_ERR_INVALID;
    }

    buf[0] = (mode & 0400u) ? 'r' : '-';
    buf[1] = (mode & 0200u) ? 'w' : '-';
    buf[2] = (mode & 0100u) ? 'x' : '-';
    buf[3] = (mode & 0040u) ? 'r' : '-';
    buf[4] = (mode & 0020u) ? 'w' : '-';
    buf[5] = (mode & 0010u) ? 'x' : '-';
    buf[6] = (mode & 0004u) ? 'r' : '-';
    buf[7] = (mode & 0002u) ? 'w' : '-';
    buf[8] = (mode & 0001u) ? 'x' : '-';
    buf[9] = '\0';
    return 9;
}

int kira_fs_enforce_quota(const kira_quota_cfg_t *cfg,
                          const char *root_path,
                          char *mount_opts_out,
                          size_t opts_cap,
                          int *out_root_ok) {
    if (out_root_ok != NULL) {
        *out_root_ok = 0;
    }
    if (mount_opts_out != NULL && opts_cap > 0) {
        mount_opts_out[0] = '\0';
    }
    if (cfg == NULL || mount_opts_out == NULL || opts_cap == 0) {
        return KIRA_FS_ERR_INVALID;
    }

    if (cfg->max_mb < KIRA_QUOTA_MIN_MB || cfg->max_mb > KIRA_QUOTA_MAX_MB ||
        cfg->max_inodes < KIRA_QUOTA_MIN_INODES ||
        cfg->max_inodes > KIRA_QUOTA_MAX_INODES) {
        return KIRA_FS_ERR_INVALID;
    }

    int n = snprintf(mount_opts_out,
                     opts_cap,
                     "size=%uM,nr_inodes=%u,mode=0700%s",
                     (unsigned int)cfg->max_mb,
                     (unsigned int)cfg->max_inodes,
                     (cfg->kernel_ge_6_4 != 0) ? ",noswap" : "");
    if (n < 0 || (size_t)n >= opts_cap) {
        mount_opts_out[0] = '\0';
        return KIRA_FS_ERR_OVERFLOW;
    }

    if (root_path != NULL) {
        struct statvfs sv;
        if (statvfs(root_path, &sv) != 0) {
            return KIRA_FS_ERR_IO;
        }
        uint64_t min_pct = (cfg->min_root_free_pct != 0)
                               ? (uint64_t)cfg->min_root_free_pct
                               : (uint64_t)KIRA_QUOTA_DEFAULT_MIN_ROOT_FREE_PCT;
        int root_ok = 0;
        if (sv.f_blocks > 0 &&
            ((uint64_t)sv.f_bavail * 100ULL) >= ((uint64_t)sv.f_blocks * min_pct)) {
            root_ok = 1;
        }
        if (out_root_ok != NULL) {
            *out_root_ok = root_ok;
        }
    }

    return KIRA_FS_OK;
}

int kira_fs_check_projinherit_eligible(int protected_hardlinks,
                                       int is_ext4_or_xfs) {
    return (protected_hardlinks == 1 && is_ext4_or_xfs == 1) ? 1 : 0;
}
