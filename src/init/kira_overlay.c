#define _POSIX_C_SOURCE 200809L

#include "kira_overlay.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#if defined(__linux__)
#include <linux/fs.h>
#endif

static int copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t len = strlen(src);
    if (len + 1U > dst_cap) {
        return KIRA_OVERLAY_ERR_OVERFLOW;
    }
    memcpy(dst, src, len + 1U);
    return KIRA_OVERLAY_OK;
}

static int join_root_vpath(char *out,
                           size_t out_cap,
                           const char *root,
                           const char *norm_vpath) {
    size_t rlen = strlen(root);
    size_t vlen = strlen(norm_vpath);

    if (strcmp(norm_vpath, "/") == 0) {
        return copy_str(out, out_cap, root);
    }

    if (rlen == 1U && root[0] == '/') {
        return copy_str(out, out_cap, norm_vpath);
    }

    if (rlen + vlen + 1U > out_cap) {
        return KIRA_OVERLAY_ERR_OVERFLOW;
    }

    memcpy(out, root, rlen);
    memcpy(out + rlen, norm_vpath, vlen + 1U);
    return KIRA_OVERLAY_OK;
}

static int join_dir_name(char *out,
                         size_t out_cap,
                         const char *dir,
                         const char *name) {
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    bool need_slash = (dlen > 0U && dir[dlen - 1U] != '/');
    size_t total = dlen + (need_slash ? 1U : 0U) + nlen;

    if (total + 1U > out_cap) {
        return KIRA_OVERLAY_ERR_OVERFLOW;
    }

    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (need_slash) {
        out[pos++] = '/';
    }
    memcpy(out + pos, name, nlen + 1U);
    return KIRA_OVERLAY_OK;
}

static int make_whiteout_filename(char *out, size_t out_cap, const char *name) {
    size_t nlen = strlen(name);
    if (KIRA_OVERLAY_WH_PREFIX_LEN + nlen + 1U > out_cap) {
        return KIRA_OVERLAY_ERR_OVERFLOW;
    }
    memcpy(out, KIRA_OVERLAY_WH_PREFIX, KIRA_OVERLAY_WH_PREFIX_LEN);
    memcpy(out + KIRA_OVERLAY_WH_PREFIX_LEN, name, nlen + 1U);
    return KIRA_OVERLAY_OK;
}

static int make_whiteout_path(const kira_overlay_t *ov,
                              const char *parent_vpath,
                              const char *name,
                              char *out,
                              size_t out_cap) {
    char parent_host[KIRA_OVERLAY_PATH_MAX];
    char wh_name[KIRA_OVERLAY_NAME_MAX + KIRA_OVERLAY_WH_PREFIX_LEN];

    int rc = join_root_vpath(parent_host, sizeof(parent_host),
                             ov->upper_root, parent_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    rc = make_whiteout_filename(wh_name, sizeof(wh_name), name);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    return join_dir_name(out, out_cap, parent_host, wh_name);
}

static int make_opaque_path(const kira_overlay_t *ov,
                            const char *dir_vpath,
                            char *out,
                            size_t out_cap) {
    char dir_host[KIRA_OVERLAY_PATH_MAX];
    int rc = join_root_vpath(dir_host, sizeof(dir_host),
                             ov->upper_root, dir_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    return join_dir_name(out, out_cap, dir_host, KIRA_OVERLAY_WH_OPAQUE);
}

static bool stat_entry(const char *path,
                       kira_overlay_entry_type_t *type_out,
                       uint64_t *size_out,
                       mode_t *mode_out) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return false;
    }
    if (type_out != NULL) {
        if (S_ISREG(st.st_mode)) {
            *type_out = KIRA_OVERLAY_ENTRY_FILE;
        } else if (S_ISDIR(st.st_mode)) {
            *type_out = KIRA_OVERLAY_ENTRY_DIR;
        } else if (S_ISLNK(st.st_mode)) {
            *type_out = KIRA_OVERLAY_ENTRY_SYMLINK;
        } else {
            *type_out = KIRA_OVERLAY_ENTRY_UNKNOWN;
        }
    }
    if (size_out != NULL) {
        *size_out = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    }
    if (mode_out != NULL) {
        *mode_out = st.st_mode;
    }
    return true;
}

static bool path_exists_lstat(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static int split_parent_base(const char *norm_vpath,
                             char *parent_out,
                             size_t parent_cap,
                             char *base_out,
                             size_t base_cap) {
    if (strcmp(norm_vpath, "/") == 0) {
        return KIRA_OVERLAY_ERR_INVALID;
    }
    const char *last_slash = strrchr(norm_vpath, '/');
    if (last_slash == NULL) {
        return KIRA_OVERLAY_ERR_INVALID;
    }
    if (last_slash == norm_vpath) {
        int rc = copy_str(parent_out, parent_cap, "/");
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
    } else {
        size_t plen = (size_t)(last_slash - norm_vpath);
        if (plen + 1U > parent_cap) {
            return KIRA_OVERLAY_ERR_OVERFLOW;
        }
        memcpy(parent_out, norm_vpath, plen);
        parent_out[plen] = '\0';
    }
    return copy_str(base_out, base_cap, last_slash + 1);
}

static bool is_lower_masked_norm(const kira_overlay_t *ov,
                                 const char *norm_vpath) {
    if (strcmp(norm_vpath, "/") == 0) {
        return false;
    }

    char parent_vpath[KIRA_OVERLAY_PATH_MAX];
    parent_vpath[0] = '/';
    parent_vpath[1] = '\0';

    const char *p = norm_vpath + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = (slash != NULL) ? (size_t)(slash - p) : strlen(p);
        bool is_last = (slash == NULL);

        if (clen >= KIRA_OVERLAY_NAME_MAX) {
            return true;
        }

        char comp[KIRA_OVERLAY_NAME_MAX];
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        /* Check if parent directory is marked opaque in upper. */
        char opq_path[KIRA_OVERLAY_PATH_MAX];
        if (make_opaque_path(ov, parent_vpath, opq_path, sizeof(opq_path)) ==
                KIRA_OVERLAY_OK &&
            path_exists_lstat(opq_path)) {
            return true;
        }

        /* Check if this component is whiteout-masked in upper. */
        char wh_path[KIRA_OVERLAY_PATH_MAX];
        if (make_whiteout_path(ov, parent_vpath, comp, wh_path,
                               sizeof(wh_path)) == KIRA_OVERLAY_OK &&
            path_exists_lstat(wh_path)) {
            return true;
        }

        /* Build next prefix and check for upper non-directory shadowing a dir. */
        char next_vpath[KIRA_OVERLAY_PATH_MAX];
        if (join_dir_name(next_vpath, sizeof(next_vpath), parent_vpath, comp) !=
            KIRA_OVERLAY_OK) {
            return true;
        }

        if (!is_last) {
            char upper_prefix[KIRA_OVERLAY_PATH_MAX];
            kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
            if (join_root_vpath(upper_prefix, sizeof(upper_prefix),
                                ov->upper_root, next_vpath) == KIRA_OVERLAY_OK &&
                stat_entry(upper_prefix, &utype, NULL, NULL) &&
                utype != KIRA_OVERLAY_ENTRY_DIR) {
                return true;
            }
        }

        if (copy_str(parent_vpath, sizeof(parent_vpath), next_vpath) !=
            KIRA_OVERLAY_OK) {
            return true;
        }

        p = is_last ? (p + clen) : (slash + 1);
    }

    return false;
}

static bool has_non_dir_ancestor(const kira_overlay_t *ov,
                                 const char *norm_vpath) {
    if (strcmp(norm_vpath, "/") == 0) {
        return false;
    }

    char prefix[KIRA_OVERLAY_PATH_MAX];
    prefix[0] = '/';
    prefix[1] = '\0';

    const char *p = norm_vpath + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        if (slash == NULL) {
            break;
        }
        size_t clen = (size_t)(slash - p);
        if (clen >= KIRA_OVERLAY_NAME_MAX) {
            return true;
        }
        char comp[KIRA_OVERLAY_NAME_MAX];
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        char next_vpath[KIRA_OVERLAY_PATH_MAX];
        if (join_dir_name(next_vpath, sizeof(next_vpath), prefix, comp) !=
            KIRA_OVERLAY_OK) {
            return true;
        }

        char upper_p[KIRA_OVERLAY_PATH_MAX];
        kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
        if (join_root_vpath(upper_p, sizeof(upper_p), ov->upper_root,
                            next_vpath) == KIRA_OVERLAY_OK &&
            stat_entry(upper_p, &utype, NULL, NULL)) {
            if (utype != KIRA_OVERLAY_ENTRY_DIR) {
                return true;
            }
        } else if (!is_lower_masked_norm(ov, next_vpath)) {
            char lower_p[KIRA_OVERLAY_PATH_MAX];
            kira_overlay_entry_type_t ltype = KIRA_OVERLAY_ENTRY_UNKNOWN;
            if (join_root_vpath(lower_p, sizeof(lower_p), ov->lower_root,
                                next_vpath) == KIRA_OVERLAY_OK &&
                stat_entry(lower_p, &ltype, NULL, NULL) &&
                ltype != KIRA_OVERLAY_ENTRY_DIR) {
                return true;
            }
        }

        if (copy_str(prefix, sizeof(prefix), next_vpath) != KIRA_OVERLAY_OK) {
            return true;
        }
        p = slash + 1;
    }

    return false;
}

static int ensure_upper_dirs(const kira_overlay_t *ov, const char *dir_vpath) {
    if (strcmp(dir_vpath, "/") == 0) {
        return KIRA_OVERLAY_OK;
    }

    char prefix[KIRA_OVERLAY_PATH_MAX];
    prefix[0] = '/';
    prefix[1] = '\0';

    const char *p = dir_vpath + 1;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = (slash != NULL) ? (size_t)(slash - p) : strlen(p);
        if (clen >= KIRA_OVERLAY_NAME_MAX) {
            return KIRA_OVERLAY_ERR_OVERFLOW;
        }
        char comp[KIRA_OVERLAY_NAME_MAX];
        memcpy(comp, p, clen);
        comp[clen] = '\0';

        char next_vpath[KIRA_OVERLAY_PATH_MAX];
        int rc = join_dir_name(next_vpath, sizeof(next_vpath), prefix, comp);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        char upper_p[KIRA_OVERLAY_PATH_MAX];
        rc = join_root_vpath(upper_p, sizeof(upper_p), ov->upper_root,
                             next_vpath);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
        if (stat_entry(upper_p, &utype, NULL, NULL)) {
            if (utype != KIRA_OVERLAY_ENTRY_DIR) {
                return KIRA_OVERLAY_ERR_NOT_DIR;
            }
        } else {
            mode_t dir_mode = 0755;
            char lower_p[KIRA_OVERLAY_PATH_MAX];
            mode_t lmode = 0;
            if (join_root_vpath(lower_p, sizeof(lower_p), ov->lower_root,
                                next_vpath) == KIRA_OVERLAY_OK &&
                stat_entry(lower_p, NULL, NULL, &lmode) && S_ISDIR(lmode)) {
                dir_mode = (lmode & 0777) | S_IRWXU;
            }
            if (mkdir(upper_p, dir_mode) != 0 && errno != EEXIST) {
                return KIRA_OVERLAY_ERR_IO;
            }
        }

        rc = copy_str(prefix, sizeof(prefix), next_vpath);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        p = (slash != NULL) ? (slash + 1) : (p + clen);
    }

    return KIRA_OVERLAY_OK;
}

static _Atomic uint64_t g_copyup_seq = 0;

static int parent_dir_of_path(const char *path, char *out, size_t out_cap) {
    const char *last_slash = strrchr(path, '/');
    if (last_slash == NULL) {
        return copy_str(out, out_cap, ".");
    }
    if (last_slash == path) {
        return copy_str(out, out_cap, "/");
    }
    size_t plen = (size_t)(last_slash - path);
    if (plen + 1U > out_cap) {
        return KIRA_OVERLAY_ERR_OVERFLOW;
    }
    memcpy(out, path, plen);
    out[plen] = '\0';
    return KIRA_OVERLAY_OK;
}

static int fsync_parent_dir(const char *path) {
    char parent[KIRA_OVERLAY_PATH_MAX];
    int rc = parent_dir_of_path(path, parent, sizeof(parent));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    int dir_fd = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        return KIRA_OVERLAY_ERR_IO;
    }
    int fsync_rc = fsync(dir_fd);
    int fsync_err = errno;
    int close_rc = close(dir_fd);
    if (fsync_rc != 0 && fsync_err != EINVAL && fsync_err != EROFS) {
        return KIRA_OVERLAY_ERR_IO;
    }
    if (close_rc != 0) {
        return KIRA_OVERLAY_ERR_IO;
    }
    return KIRA_OVERLAY_OK;
}

static int make_sibling_tmp_path(const char *dst_path,
                                 char *tmp_path,
                                 size_t tmp_cap) {
    char parent[KIRA_OVERLAY_PATH_MAX];
    int rc = parent_dir_of_path(dst_path, parent, sizeof(parent));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    uint64_t seq = atomic_fetch_add_explicit(&g_copyup_seq, 1ULL,
                                             memory_order_relaxed);
    char tmp_name[KIRA_OVERLAY_NAME_MAX];
    int n = snprintf(tmp_name, sizeof(tmp_name), ".tmp.%lu.%llu",
                     (unsigned long)getpid(), (unsigned long long)seq);
    if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
        return KIRA_OVERLAY_ERR_OVERFLOW;
    }
    return join_dir_name(tmp_path, tmp_cap, parent, tmp_name);
}

static int create_empty_marker_file(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return KIRA_OVERLAY_ERR_IO;
    }
    int fsync_rc = fsync(fd);
    int close_rc = close(fd);
    if (fsync_rc != 0 || close_rc != 0) {
        return KIRA_OVERLAY_ERR_IO;
    }
    return fsync_parent_dir(path);
}

static int copy_up_entry(const char *src_path,
                         const char *dst_path,
                         mode_t src_mode) {
    char tmp_path[KIRA_OVERLAY_PATH_MAX];
    int tmp_rc = make_sibling_tmp_path(dst_path, tmp_path, sizeof(tmp_path));
    if (tmp_rc != KIRA_OVERLAY_OK) {
        return tmp_rc;
    }

    if (S_ISLNK(src_mode)) {
        char link_target[KIRA_OVERLAY_PATH_MAX];
        ssize_t n = readlink(src_path, link_target, sizeof(link_target));
        if (n < 0) {
            return KIRA_OVERLAY_ERR_IO;
        }
        if (n >= (ssize_t)sizeof(link_target)) {
            return KIRA_OVERLAY_ERR_OVERFLOW;
        }
        link_target[n] = '\0';
        if (symlink(link_target, tmp_path) != 0) {
            return KIRA_OVERLAY_ERR_IO;
        }
        if (rename(tmp_path, dst_path) != 0) {
            (void)unlink(tmp_path);
            return KIRA_OVERLAY_ERR_IO;
        }
        return fsync_parent_dir(dst_path);
    }

    int src_fd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (src_fd < 0) {
        return KIRA_OVERLAY_ERR_IO;
    }

    mode_t dst_mode = (src_mode & 0777) | S_IRUSR | S_IWUSR;
    int tmp_fd = open(tmp_path,
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      0600);
    if (tmp_fd < 0) {
        close(src_fd);
        return KIRA_OVERLAY_ERR_IO;
    }

    bool cloned = false;
#ifdef FICLONE
    if (ioctl(tmp_fd, FICLONE, src_fd) == 0) {
        cloned = true;
    }
#endif

    int result = KIRA_OVERLAY_OK;
    if (!cloned) {
        unsigned char buf[8192];
        for (;;) {
            ssize_t r = read(src_fd, buf, sizeof(buf));
            if (r < 0) {
                if (errno == EINTR) {
                    continue;
                }
                result = KIRA_OVERLAY_ERR_IO;
                break;
            }
            if (r == 0) {
                break;
            }
            ssize_t written = 0;
            while (written < r) {
                ssize_t w = write(tmp_fd, buf + written, (size_t)(r - written));
                if (w < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    result = KIRA_OVERLAY_ERR_IO;
                    break;
                }
                written += w;
            }
            if (result != KIRA_OVERLAY_OK) {
                break;
            }
        }
    }

    if (result == KIRA_OVERLAY_OK && fchmod(tmp_fd, dst_mode) != 0) {
        result = KIRA_OVERLAY_ERR_IO;
    }
    if (result == KIRA_OVERLAY_OK && fsync(tmp_fd) != 0) {
        result = KIRA_OVERLAY_ERR_IO;
    }

    int close_src = close(src_fd);
    int close_tmp = close(tmp_fd);
    if (result != KIRA_OVERLAY_OK || close_src != 0 || close_tmp != 0) {
        (void)unlink(tmp_path);
        return KIRA_OVERLAY_ERR_IO;
    }

    if (rename(tmp_path, dst_path) != 0) {
        (void)unlink(tmp_path);
        return KIRA_OVERLAY_ERR_IO;
    }

    return fsync_parent_dir(dst_path);
}

static int compare_dirents(const void *a, const void *b) {
    const kira_overlay_dirent_t *da = (const kira_overlay_dirent_t *)a;
    const kira_overlay_dirent_t *db = (const kira_overlay_dirent_t *)b;
    return strcmp(da->name, db->name);
}

static int remove_upper_empty_dir(const char *upper_dir) {
    DIR *d = opendir(upper_dir);
    if (d == NULL) {
        return KIRA_OVERLAY_ERR_IO;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (!kira_overlay_is_whiteout_name(ent->d_name)) {
            closedir(d);
            return KIRA_OVERLAY_ERR_EXISTS;
        }
        char wh_file[KIRA_OVERLAY_PATH_MAX];
        if (join_dir_name(wh_file, sizeof(wh_file), upper_dir, ent->d_name) !=
                KIRA_OVERLAY_OK ||
            unlink(wh_file) != 0) {
            closedir(d);
            return KIRA_OVERLAY_ERR_IO;
        }
    }
    closedir(d);

    if (rmdir(upper_dir) != 0) {
        return KIRA_OVERLAY_ERR_IO;
    }
    return KIRA_OVERLAY_OK;
}

bool kira_overlay_is_whiteout_name(const char *name) {
    if (name == NULL) {
        return false;
    }
    return strncmp(name, KIRA_OVERLAY_WH_PREFIX, KIRA_OVERLAY_WH_PREFIX_LEN) ==
           0;
}

int kira_overlay_normalize_path(const char *vpath, char *out, size_t out_cap) {
    if (vpath == NULL || out == NULL || out_cap < 2U || vpath[0] == '\0') {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    /* Reject backslashes anywhere in the path. */
    for (const char *scan = vpath; *scan != '\0'; ++scan) {
        if (*scan == '\\') {
            return KIRA_OVERLAY_ERR_TRAVERSAL;
        }
    }

    size_t out_len = 0U;
    out[out_len++] = '/';
    out[out_len] = '\0';

    const char *p = vpath;
    while (*p != '\0') {
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }

        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t seg_len = (size_t)(p - seg_start);

        if (seg_len == 1U && seg_start[0] == '.') {
            continue;
        }
        if (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.') {
            return KIRA_OVERLAY_ERR_TRAVERSAL;
        }
        if (seg_len >= KIRA_OVERLAY_NAME_MAX) {
            return KIRA_OVERLAY_ERR_OVERFLOW;
        }
        if (seg_len >= KIRA_OVERLAY_WH_PREFIX_LEN &&
            memcmp(seg_start, KIRA_OVERLAY_WH_PREFIX,
                   KIRA_OVERLAY_WH_PREFIX_LEN) == 0) {
            return KIRA_OVERLAY_ERR_INVALID;
        }

        if (out_len > 1U) {
            if (out_len + 1U >= out_cap) {
                return KIRA_OVERLAY_ERR_OVERFLOW;
            }
            out[out_len++] = '/';
        }

        if (out_len + seg_len + 1U > out_cap) {
            return KIRA_OVERLAY_ERR_OVERFLOW;
        }
        memcpy(out + out_len, seg_start, seg_len);
        out_len += seg_len;
        out[out_len] = '\0';
    }

    return KIRA_OVERLAY_OK;
}

static bool overlay_is_valid(const kira_overlay_t *ov) {
    return ov != NULL && ov->initialized && ov->lower_fd >= 0 &&
           ov->upper_fd >= 0;
}

static bool is_same_or_descendant_dir(int child_fd, const struct stat *anc_st) {
    struct stat cur_st;
    if (fstat(child_fd, &cur_st) != 0) {
        return false;
    }
    if (cur_st.st_dev == anc_st->st_dev && cur_st.st_ino == anc_st->st_ino) {
        return true;
    }

    int cur_fd = fcntl(child_fd, F_DUPFD_CLOEXEC, 0);
    if (cur_fd < 0) {
        return false;
    }

    for (int depth = 0; depth < 256; ++depth) {
        int parent_fd =
            openat(cur_fd, "..", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (parent_fd < 0) {
            close(cur_fd);
            return false;
        }
        struct stat parent_st;
        if (fstat(parent_fd, &parent_st) != 0) {
            close(parent_fd);
            close(cur_fd);
            return false;
        }
        if (parent_st.st_dev == anc_st->st_dev &&
            parent_st.st_ino == anc_st->st_ino) {
            close(parent_fd);
            close(cur_fd);
            return true;
        }
        if (parent_st.st_dev == cur_st.st_dev &&
            parent_st.st_ino == cur_st.st_ino) {
            close(parent_fd);
            close(cur_fd);
            return false;
        }
        close(cur_fd);
        cur_fd = parent_fd;
        cur_st = parent_st;
    }

    close(cur_fd);
    return false;
}

int kira_overlay_init(kira_overlay_t *ov,
                      const char *lower_root,
                      const char *upper_root) {
    if (ov == NULL || lower_root == NULL || upper_root == NULL ||
        lower_root[0] == '\0' || upper_root[0] == '\0') {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    memset(ov, 0, sizeof(*ov));
    ov->lower_fd = -1;
    ov->upper_fd = -1;

    char clean_lower[KIRA_OVERLAY_PATH_MAX];
    char clean_upper[KIRA_OVERLAY_PATH_MAX];
    int rc = copy_str(clean_lower, sizeof(clean_lower), lower_root);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    rc = copy_str(clean_upper, sizeof(clean_upper), upper_root);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    /* Strip trailing slashes before open(..., O_NOFOLLOW) so symlinked roots
     * with trailing slashes cannot bypass O_NOFOLLOW. */
    size_t llen = strlen(clean_lower);
    while (llen > 1U && clean_lower[llen - 1U] == '/') {
        clean_lower[--llen] = '\0';
    }
    size_t ulen = strlen(clean_upper);
    while (ulen > 1U && clean_upper[ulen - 1U] == '/') {
        clean_upper[--ulen] = '\0';
    }

    int lfd = open(clean_lower, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (lfd < 0) {
        int lerr = errno;
        struct stat st_chk;
        if (lerr == ELOOP ||
            (lerr == ENOTDIR && lstat(clean_lower, &st_chk) == 0 &&
             S_ISLNK(st_chk.st_mode))) {
            return KIRA_OVERLAY_ERR_INVALID;
        }
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    int ufd = open(clean_upper, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ufd < 0) {
        int uerr = errno;
        (void)close(lfd);
        struct stat st_chk;
        if (uerr == ELOOP ||
            (uerr == ENOTDIR && lstat(clean_upper, &st_chk) == 0 &&
             S_ISLNK(st_chk.st_mode))) {
            return KIRA_OVERLAY_ERR_INVALID;
        }
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    struct stat lst;
    struct stat ust;
    if (fstat(lfd, &lst) != 0 || !S_ISDIR(lst.st_mode) ||
        fstat(ufd, &ust) != 0 || !S_ISDIR(ust.st_mode)) {
        (void)close(lfd);
        (void)close(ufd);
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    /* Reject identical or nested lower/upper roots. */
    if (is_same_or_descendant_dir(ufd, &lst) ||
        is_same_or_descendant_dir(lfd, &ust)) {
        (void)close(lfd);
        (void)close(ufd);
        return KIRA_OVERLAY_ERR_INVALID;
    }

    memcpy(ov->lower_root, clean_lower, llen + 1U);
    memcpy(ov->upper_root, clean_upper, ulen + 1U);
    ov->lower_fd = lfd;
    ov->upper_fd = ufd;
    ov->initialized = true;
    return KIRA_OVERLAY_OK;
}

void kira_overlay_close(kira_overlay_t *ov) {
    if (ov == NULL) {
        return;
    }
    if (ov->initialized) {
        if (ov->lower_fd >= 0) {
            (void)close(ov->lower_fd);
        }
        if (ov->upper_fd >= 0) {
            (void)close(ov->upper_fd);
        }
        ov->initialized = false;
    }
    ov->lower_fd = -1;
    ov->upper_fd = -1;
}

bool kira_overlay_is_masked(const kira_overlay_t *ov, const char *vpath) {
    if (!overlay_is_valid(ov) || vpath == NULL) {
        return false;
    }
    char norm[KIRA_OVERLAY_PATH_MAX];
    if (kira_overlay_normalize_path(vpath, norm, sizeof(norm)) !=
        KIRA_OVERLAY_OK) {
        return false;
    }
    return is_lower_masked_norm(ov, norm);
}

int kira_overlay_resolve_read(const kira_overlay_t *ov,
                              const char *vpath,
                              kira_overlay_resolution_t *out) {
    if (!overlay_is_valid(ov) || vpath == NULL || out == NULL) {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    int rc = kira_overlay_normalize_path(vpath, out->normalized_vpath,
                                         sizeof(out->normalized_vpath));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    if (strcmp(out->normalized_vpath, "/") == 0) {
        rc = copy_str(out->resolved_path, sizeof(out->resolved_path),
                      ov->upper_root);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
        out->layer = KIRA_OVERLAY_LAYER_MERGED;
        out->type = KIRA_OVERLAY_ENTRY_DIR;
        out->exists = true;
        return KIRA_OVERLAY_OK;
    }

    if (has_non_dir_ancestor(ov, out->normalized_vpath)) {
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    char upper_path[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(upper_path, sizeof(upper_path), ov->upper_root,
                         out->normalized_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
    uint64_t usize = 0ULL;
    if (stat_entry(upper_path, &utype, &usize, NULL)) {
        rc = copy_str(out->resolved_path, sizeof(out->resolved_path),
                      upper_path);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
        out->layer = KIRA_OVERLAY_LAYER_UPPER;
        out->type = utype;
        out->exists = true;
        out->size_bytes = usize;
        return KIRA_OVERLAY_OK;
    }

    if (is_lower_masked_norm(ov, out->normalized_vpath)) {
        out->masked_by_whiteout = true;
        out->layer = KIRA_OVERLAY_LAYER_NONE;
        out->exists = false;
        return KIRA_OVERLAY_ERR_NOT_FOUND;
    }

    char lower_path[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(lower_path, sizeof(lower_path), ov->lower_root,
                         out->normalized_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    kira_overlay_entry_type_t ltype = KIRA_OVERLAY_ENTRY_UNKNOWN;
    uint64_t lsize = 0ULL;
    if (stat_entry(lower_path, &ltype, &lsize, NULL)) {
        rc = copy_str(out->resolved_path, sizeof(out->resolved_path),
                      lower_path);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
        out->layer = KIRA_OVERLAY_LAYER_LOWER;
        out->type = ltype;
        out->exists = true;
        out->size_bytes = lsize;
        return KIRA_OVERLAY_OK;
    }

    out->layer = KIRA_OVERLAY_LAYER_NONE;
    out->exists = false;
    return KIRA_OVERLAY_ERR_NOT_FOUND;
}

int kira_overlay_resolve_write(const kira_overlay_t *ov,
                               const char *vpath,
                               bool create_if_missing,
                               kira_overlay_resolution_t *out) {
    if (!overlay_is_valid(ov) || vpath == NULL || out == NULL) {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    int rc = kira_overlay_normalize_path(vpath, out->normalized_vpath,
                                         sizeof(out->normalized_vpath));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    if (strcmp(out->normalized_vpath, "/") == 0) {
        return KIRA_OVERLAY_ERR_IS_DIR;
    }

    char parent_vpath[KIRA_OVERLAY_PATH_MAX];
    char base_name[KIRA_OVERLAY_NAME_MAX];
    rc = split_parent_base(out->normalized_vpath, parent_vpath,
                           sizeof(parent_vpath), base_name, sizeof(base_name));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    /* Parent directory must exist in the merged view and be a directory. */
    kira_overlay_resolution_t parent_res;
    rc = kira_overlay_resolve_read(ov, parent_vpath, &parent_res);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    if (parent_res.type != KIRA_OVERLAY_ENTRY_DIR) {
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    char upper_path[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(upper_path, sizeof(upper_path), ov->upper_root,
                         out->normalized_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    /* Case 1: Entry already exists in upper layer. */
    kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
    uint64_t usize = 0ULL;
    if (stat_entry(upper_path, &utype, &usize, NULL)) {
        if (utype == KIRA_OVERLAY_ENTRY_DIR) {
            return KIRA_OVERLAY_ERR_IS_DIR;
        }
        rc = copy_str(out->resolved_path, sizeof(out->resolved_path),
                      upper_path);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
        out->layer = KIRA_OVERLAY_LAYER_UPPER;
        out->type = utype;
        out->exists = true;
        out->copied_up = false;
        out->size_bytes = usize;
        return KIRA_OVERLAY_OK;
    }

    /* Case 2: Entry exists in lower layer and is not masked -> copy-up. */
    bool masked = is_lower_masked_norm(ov, out->normalized_vpath);
    if (!masked) {
        char lower_path[KIRA_OVERLAY_PATH_MAX];
        rc = join_root_vpath(lower_path, sizeof(lower_path), ov->lower_root,
                             out->normalized_vpath);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        kira_overlay_entry_type_t ltype = KIRA_OVERLAY_ENTRY_UNKNOWN;
        uint64_t lsize = 0ULL;
        mode_t lmode = 0;
        if (stat_entry(lower_path, &ltype, &lsize, &lmode)) {
            if (ltype == KIRA_OVERLAY_ENTRY_DIR) {
                return KIRA_OVERLAY_ERR_IS_DIR;
            }
            rc = ensure_upper_dirs(ov, parent_vpath);
            if (rc != KIRA_OVERLAY_OK) {
                return rc;
            }
            rc = copy_up_entry(lower_path, upper_path, lmode);
            if (rc != KIRA_OVERLAY_OK) {
                return rc;
            }
            rc = copy_str(out->resolved_path, sizeof(out->resolved_path),
                          upper_path);
            if (rc != KIRA_OVERLAY_OK) {
                return rc;
            }
            out->layer = KIRA_OVERLAY_LAYER_UPPER;
            out->type = ltype;
            out->exists = true;
            out->copied_up = true;
            out->size_bytes = lsize;
            return KIRA_OVERLAY_OK;
        }
    }

    /* Case 3: Missing or masked entry. */
    if (!create_if_missing) {
        out->masked_by_whiteout = masked;
        return KIRA_OVERLAY_ERR_NOT_FOUND;
    }

    rc = ensure_upper_dirs(ov, parent_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    /* Clear any whiteout marker for this exact entry so new writes are visible. */
    char wh_path[KIRA_OVERLAY_PATH_MAX];
    rc = make_whiteout_path(ov, parent_vpath, base_name, wh_path,
                            sizeof(wh_path));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    if (path_exists_lstat(wh_path)) {
        if (unlink(wh_path) != 0) {
            return KIRA_OVERLAY_ERR_IO;
        }
    }

    rc = copy_str(out->resolved_path, sizeof(out->resolved_path), upper_path);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    out->layer = KIRA_OVERLAY_LAYER_UPPER;
    out->type = KIRA_OVERLAY_ENTRY_FILE;
    out->exists = false;
    out->copied_up = false;
    out->masked_by_whiteout = false;
    out->size_bytes = 0ULL;
    return KIRA_OVERLAY_OK;
}

int kira_overlay_mkdir(const kira_overlay_t *ov, const char *vpath) {
    if (!overlay_is_valid(ov) || vpath == NULL) {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    char norm[KIRA_OVERLAY_PATH_MAX];
    int rc = kira_overlay_normalize_path(vpath, norm, sizeof(norm));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    if (strcmp(norm, "/") == 0) {
        return KIRA_OVERLAY_ERR_EXISTS;
    }

    kira_overlay_resolution_t existing;
    if (kira_overlay_resolve_read(ov, norm, &existing) == KIRA_OVERLAY_OK) {
        return KIRA_OVERLAY_ERR_EXISTS;
    }

    char parent_vpath[KIRA_OVERLAY_PATH_MAX];
    char base_name[KIRA_OVERLAY_NAME_MAX];
    rc = split_parent_base(norm, parent_vpath, sizeof(parent_vpath),
                           base_name, sizeof(base_name));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    kira_overlay_resolution_t parent_res;
    rc = kira_overlay_resolve_read(ov, parent_vpath, &parent_res);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    if (parent_res.type != KIRA_OVERLAY_ENTRY_DIR) {
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    rc = ensure_upper_dirs(ov, parent_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    char wh_path[KIRA_OVERLAY_PATH_MAX];
    rc = make_whiteout_path(ov, parent_vpath, base_name, wh_path,
                            sizeof(wh_path));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    char upper_path[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(upper_path, sizeof(upper_path), ov->upper_root, norm);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    bool had_whiteout = path_exists_lstat(wh_path);
    if (had_whiteout) {
        /* Stage the replacement opaque directory before unlinking '.wh.<name>'
         * so a mid-operation crash cannot resurrect deleted lower files. */
        char tmp_dir[KIRA_OVERLAY_PATH_MAX];
        rc = make_sibling_tmp_path(upper_path, tmp_dir, sizeof(tmp_dir));
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
        if (mkdir(tmp_dir, 0755) != 0) {
            return KIRA_OVERLAY_ERR_IO;
        }

        char tmp_opq[KIRA_OVERLAY_PATH_MAX];
        rc = join_dir_name(tmp_opq, sizeof(tmp_opq), tmp_dir,
                           KIRA_OVERLAY_WH_OPAQUE);
        if (rc != KIRA_OVERLAY_OK) {
            (void)rmdir(tmp_dir);
            return rc;
        }
        rc = create_empty_marker_file(tmp_opq);
        if (rc != KIRA_OVERLAY_OK) {
            (void)unlink(tmp_opq);
            (void)rmdir(tmp_dir);
            return rc;
        }

        if (rename(tmp_dir, upper_path) != 0) {
            (void)unlink(tmp_opq);
            (void)rmdir(tmp_dir);
            return KIRA_OVERLAY_ERR_IO;
        }

        rc = fsync_parent_dir(upper_path);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        if (unlink(wh_path) != 0 && errno != ENOENT) {
            return KIRA_OVERLAY_ERR_IO;
        }
        return fsync_parent_dir(wh_path);
    }

    if (mkdir(upper_path, 0755) != 0) {
        return KIRA_OVERLAY_ERR_IO;
    }

    return fsync_parent_dir(upper_path);
}

int kira_overlay_unlink(const kira_overlay_t *ov, const char *vpath) {
    if (!overlay_is_valid(ov) || vpath == NULL) {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    char norm[KIRA_OVERLAY_PATH_MAX];
    int rc = kira_overlay_normalize_path(vpath, norm, sizeof(norm));
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    if (strcmp(norm, "/") == 0) {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    kira_overlay_resolution_t res;
    rc = kira_overlay_resolve_read(ov, norm, &res);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    if (res.type == KIRA_OVERLAY_ENTRY_DIR) {
        kira_overlay_dirlist_t *list =
            (kira_overlay_dirlist_t *)calloc(1U, sizeof(*list));
        if (list == NULL) {
            return KIRA_OVERLAY_ERR_IO;
        }
        rc = kira_overlay_list_dir(ov, norm, list);
        size_t child_count = list->count;
        free(list);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
        if (child_count > 0U) {
            return KIRA_OVERLAY_ERR_EXISTS;
        }
    }

    char upper_path[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(upper_path, sizeof(upper_path), ov->upper_root, norm);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
    if (stat_entry(upper_path, &utype, NULL, NULL)) {
        if (utype == KIRA_OVERLAY_ENTRY_DIR) {
            rc = remove_upper_empty_dir(upper_path);
            if (rc != KIRA_OVERLAY_OK) {
                return rc;
            }
        } else {
            if (unlink(upper_path) != 0) {
                return KIRA_OVERLAY_ERR_IO;
            }
        }
    }

    /* Emit a '.wh.<name>' whiteout in upper if a lower entry exists and is not
     * already hidden by an opaque ancestor. Never mutate lower. */
    char lower_path[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(lower_path, sizeof(lower_path), ov->lower_root, norm);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }

    if (path_exists_lstat(lower_path) && !is_lower_masked_norm(ov, norm)) {
        char parent_vpath[KIRA_OVERLAY_PATH_MAX];
        char base_name[KIRA_OVERLAY_NAME_MAX];
        rc = split_parent_base(norm, parent_vpath, sizeof(parent_vpath),
                               base_name, sizeof(base_name));
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        rc = ensure_upper_dirs(ov, parent_vpath);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        char wh_path[KIRA_OVERLAY_PATH_MAX];
        rc = make_whiteout_path(ov, parent_vpath, base_name, wh_path,
                                sizeof(wh_path));
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }

        rc = create_empty_marker_file(wh_path);
        if (rc != KIRA_OVERLAY_OK) {
            return rc;
        }
    }

    return KIRA_OVERLAY_OK;
}

int kira_overlay_list_dir(const kira_overlay_t *ov,
                          const char *vpath,
                          kira_overlay_dirlist_t *out) {
    if (!overlay_is_valid(ov) || vpath == NULL || out == NULL) {
        return KIRA_OVERLAY_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    kira_overlay_resolution_t dir_res;
    int rc = kira_overlay_resolve_read(ov, vpath, &dir_res);
    if (rc != KIRA_OVERLAY_OK) {
        return rc;
    }
    if (dir_res.type != KIRA_OVERLAY_ENTRY_DIR) {
        return KIRA_OVERLAY_ERR_NOT_DIR;
    }

    char (*whiteouts)[KIRA_OVERLAY_NAME_MAX] =
        calloc(KIRA_OVERLAY_MAX_ENTRIES, KIRA_OVERLAY_NAME_MAX);
    if (whiteouts == NULL) {
        return KIRA_OVERLAY_ERR_IO;
    }
    size_t wh_count = 0U;
    bool is_opaque = false;

    /* Step 1: Scan upper directory (if present). */
    char upper_dir[KIRA_OVERLAY_PATH_MAX];
    rc = join_root_vpath(upper_dir, sizeof(upper_dir), ov->upper_root,
                         dir_res.normalized_vpath);
    if (rc != KIRA_OVERLAY_OK) {
        free(whiteouts);
        return rc;
    }

    kira_overlay_entry_type_t utype = KIRA_OVERLAY_ENTRY_UNKNOWN;
    if (stat_entry(upper_dir, &utype, NULL, NULL) &&
        utype == KIRA_OVERLAY_ENTRY_DIR) {
        DIR *ud = opendir(upper_dir);
        if (ud == NULL) {
            free(whiteouts);
            return KIRA_OVERLAY_ERR_IO;
        }

        struct dirent *ent;
        while ((ent = readdir(ud)) != NULL) {
            const char *name = ent->d_name;
            if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
                continue;
            }
            if (strcmp(name, KIRA_OVERLAY_WH_OPAQUE) == 0) {
                is_opaque = true;
                continue;
            }
            if (kira_overlay_is_whiteout_name(name)) {
                const char *target = name + KIRA_OVERLAY_WH_PREFIX_LEN;
                if (target[0] != '\0') {
                    if (wh_count >= KIRA_OVERLAY_MAX_ENTRIES) {
                        closedir(ud);
                        free(whiteouts);
                        return KIRA_OVERLAY_ERR_OVERFLOW;
                    }
                    rc = copy_str(whiteouts[wh_count], KIRA_OVERLAY_NAME_MAX,
                                  target);
                    if (rc != KIRA_OVERLAY_OK) {
                        closedir(ud);
                        free(whiteouts);
                        return rc;
                    }
                    wh_count++;
                }
                continue;
            }

            if (out->count >= KIRA_OVERLAY_MAX_ENTRIES) {
                closedir(ud);
                free(whiteouts);
                return KIRA_OVERLAY_ERR_OVERFLOW;
            }

            char full_p[KIRA_OVERLAY_PATH_MAX];
            if (join_dir_name(full_p, sizeof(full_p), upper_dir, name) !=
                KIRA_OVERLAY_OK) {
                continue;
            }

            kira_overlay_dirent_t *de = &out->entries[out->count];
            if (copy_str(de->name, sizeof(de->name), name) != KIRA_OVERLAY_OK) {
                continue;
            }
            (void)stat_entry(full_p, &de->type, &de->size_bytes, NULL);
            de->layer = KIRA_OVERLAY_LAYER_UPPER;
            de->overrides_lower = false;
            out->count++;
        }
        closedir(ud);
    }

    /* Step 2: Scan lower directory unless opaque or ancestor-masked. */
    bool lower_masked =
        is_opaque || is_lower_masked_norm(ov, dir_res.normalized_vpath);
    if (!lower_masked) {
        char lower_dir[KIRA_OVERLAY_PATH_MAX];
        rc = join_root_vpath(lower_dir, sizeof(lower_dir), ov->lower_root,
                             dir_res.normalized_vpath);
        if (rc != KIRA_OVERLAY_OK) {
            free(whiteouts);
            return rc;
        }

        kira_overlay_entry_type_t ltype = KIRA_OVERLAY_ENTRY_UNKNOWN;
        if (stat_entry(lower_dir, &ltype, NULL, NULL) &&
            ltype == KIRA_OVERLAY_ENTRY_DIR) {
            DIR *ld = opendir(lower_dir);
            if (ld == NULL) {
                free(whiteouts);
                return KIRA_OVERLAY_ERR_IO;
            }

            struct dirent *ent;
            while ((ent = readdir(ld)) != NULL) {
                const char *name = ent->d_name;
                if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
                    kira_overlay_is_whiteout_name(name)) {
                    continue;
                }

                /* Check whiteout list collected from upper. */
                bool is_wh = false;
                for (size_t i = 0U; i < wh_count; ++i) {
                    if (strcmp(whiteouts[i], name) == 0) {
                        is_wh = true;
                        break;
                    }
                }
                if (is_wh) {
                    out->whiteout_hidden_count++;
                    continue;
                }

                /* Check if upper already has an entry with the same name. */
                bool found_upper = false;
                for (size_t i = 0U; i < out->count; ++i) {
                    if (strcmp(out->entries[i].name, name) == 0) {
                        found_upper = true;
                        out->entries[i].overrides_lower = true;
                        out->overridden_count++;

                        char full_lp[KIRA_OVERLAY_PATH_MAX];
                        kira_overlay_entry_type_t lt =
                            KIRA_OVERLAY_ENTRY_UNKNOWN;
                        if (join_dir_name(full_lp, sizeof(full_lp), lower_dir,
                                          name) == KIRA_OVERLAY_OK &&
                            stat_entry(full_lp, &lt, NULL, NULL) &&
                            lt == KIRA_OVERLAY_ENTRY_DIR &&
                            out->entries[i].type == KIRA_OVERLAY_ENTRY_DIR) {
                            out->entries[i].layer = KIRA_OVERLAY_LAYER_MERGED;
                        }
                        break;
                    }
                }
                if (found_upper) {
                    continue;
                }

                if (out->count >= KIRA_OVERLAY_MAX_ENTRIES) {
                    closedir(ld);
                    free(whiteouts);
                    return KIRA_OVERLAY_ERR_OVERFLOW;
                }

                char full_p[KIRA_OVERLAY_PATH_MAX];
                if (join_dir_name(full_p, sizeof(full_p), lower_dir, name) !=
                    KIRA_OVERLAY_OK) {
                    continue;
                }

                kira_overlay_dirent_t *de = &out->entries[out->count];
                if (copy_str(de->name, sizeof(de->name), name) !=
                    KIRA_OVERLAY_OK) {
                    continue;
                }
                (void)stat_entry(full_p, &de->type, &de->size_bytes, NULL);
                de->layer = KIRA_OVERLAY_LAYER_LOWER;
                de->overrides_lower = false;
                out->count++;
                out->lower_only_count++;
            }
            closedir(ld);
        }
    }

    free(whiteouts);

    for (size_t i = 0U; i < out->count; ++i) {
        if (out->entries[i].layer == KIRA_OVERLAY_LAYER_UPPER &&
            !out->entries[i].overrides_lower) {
            out->upper_only_count++;
        }
    }

    if (out->count > 1U) {
        qsort(out->entries, out->count, sizeof(out->entries[0]),
              compare_dirents);
    }

    return KIRA_OVERLAY_OK;
}

const char *kira_overlay_layer_name(kira_overlay_layer_t layer) {
    switch (layer) {
    case KIRA_OVERLAY_LAYER_NONE:
        return "none";
    case KIRA_OVERLAY_LAYER_LOWER:
        return "lower";
    case KIRA_OVERLAY_LAYER_UPPER:
        return "upper";
    case KIRA_OVERLAY_LAYER_MERGED:
        return "merged";
    default:
        return "unknown";
    }
}

const char *kira_overlay_strerror(int err) {
    switch (err) {
    case KIRA_OVERLAY_OK:
        return "ok";
    case KIRA_OVERLAY_ERR_INVALID:
        return "invalid argument or path";
    case KIRA_OVERLAY_ERR_TRAVERSAL:
        return "path traversal rejected";
    case KIRA_OVERLAY_ERR_NOT_FOUND:
        return "entry not found";
    case KIRA_OVERLAY_ERR_EXISTS:
        return "entry already exists or directory not empty";
    case KIRA_OVERLAY_ERR_NOT_DIR:
        return "not a directory";
    case KIRA_OVERLAY_ERR_IS_DIR:
        return "is a directory";
    case KIRA_OVERLAY_ERR_IO:
        return "filesystem I/O error";
    case KIRA_OVERLAY_ERR_OVERFLOW:
        return "path or entry buffer overflow";
    default:
        return "unknown error";
    }
}
