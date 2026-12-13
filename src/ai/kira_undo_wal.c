#define _GNU_SOURCE

#include "kira_undo_wal.h"
#include "kira_ambient_drop.h"
#include "kira_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/fs.h>
#include <sys/syscall.h>
#endif

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif

_Static_assert(sizeof(kira_undo_journal_t) <= 49152U,
               "kira_undo_journal_t must fit within 48 KiB");
_Static_assert(sizeof(kira_m8_diff_stage_t) <= 16384U,
               "kira_m8_diff_stage_t must fit within 16 KiB");

/* Split a path into parent directory and final filename component. */
static int split_parent_and_base(const char *path,
                                 char *parent_out,
                                 size_t parent_cap,
                                 char *base_out,
                                 size_t base_cap) {
    if (!path || !parent_out || !base_out || parent_cap < 2U || base_cap < 2U) {
        return -EINVAL;
    }

    size_t len = strlen(path);
    if (len == 0U || len >= 256U) {
        return -EINVAL;
    }

    /* Strip trailing slashes except for root "/" */
    while (len > 1U && path[len - 1U] == '/') {
        len--;
    }

    /* Find last slash within [0, len) */
    const char *slash = NULL;
    for (size_t i = len; i > 0U; i--) {
        if (path[i - 1U] == '/') {
            slash = &path[i - 1U];
            break;
        }
    }

    const char *base_ptr = NULL;
    size_t base_len = 0U;
    size_t parent_len = 0U;

    if (!slash) {
        parent_out[0] = '.';
        parent_out[1] = '\0';
        base_ptr = path;
        base_len = len;
    } else if (slash == path) {
        parent_out[0] = '/';
        parent_out[1] = '\0';
        base_ptr = slash + 1;
        base_len = len - 1U;
    } else {
        parent_len = (size_t)(slash - path);
        if (parent_len >= parent_cap) {
            return -ENAMETOOLONG;
        }
        memcpy(parent_out, path, parent_len);
        parent_out[parent_len] = '\0';
        base_ptr = slash + 1;
        base_len = len - parent_len - 1U;
    }

    if (base_len == 0U || base_len >= base_cap) {
        return -EINVAL;
    }
    if ((base_len == 1U && base_ptr[0] == '.') ||
        (base_len == 2U && base_ptr[0] == '.' && base_ptr[1] == '.')) {
        return -EINVAL;
    }

    memcpy(base_out, base_ptr, base_len);
    base_out[base_len] = '\0';
    return 0;
}

/* Open a parent directory pinned with O_RDONLY | O_DIRECTORY | O_NOFOLLOW
 * and verify it is not world-writable (mode & 0002). */
static int open_safe_parent_dir(const char *parent_path) {
    int dirfd = open(parent_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return -errno;
    }

    struct stat st;
    if (fstat(dirfd, &st) != 0) {
        int err = -errno;
        close(dirfd);
        return err;
    }

    if (!S_ISDIR(st.st_mode)) {
        close(dirfd);
        return -ENOTDIR;
    }

    if ((st.st_mode & 0002U) != 0U) {
        close(dirfd);
        return -EPERM;
    }

    return dirfd;
}

/* Stream-hash an open regular file descriptor using kira_crypto SHA-256. */
static int hash_fd_sha256(int fd, uint8_t out_digest[KIRA_SHA256_DIGEST_SIZE]) {
    kira_sha256_ctx_t ctx;
    uint8_t buf[4096];

    kira_sha256_init(&ctx);
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            break;
        }
        kira_sha256_update(&ctx, buf, (size_t)n);
    }
    kira_sha256_final(&ctx, out_digest);
    return 0;
}

/* Allocate next ring-buffer slot in the 64-entry undo journal. */
static kira_undo_entry_t *journal_alloc_slot(kira_undo_journal_t *j) {
    if (j->next_seq == 0U) {
        j->next_seq = 1U;
    }
    uint64_t seq = j->next_seq++;
    uint32_t idx = (uint32_t)((seq - 1U) % KIRA_UNDO_MAX_ENTRIES);
    if (j->count < KIRA_UNDO_MAX_ENTRIES) {
        j->count++;
    }
    kira_undo_entry_t *e = &j->entries[idx];
    memset(e, 0, sizeof(*e));
    e->seq = seq;
    return e;
}

static int safe_renameat_noreplace(int olddirfd,
                                   const char *oldpath,
                                   int newdirfd,
                                   const char *newpath) {
    int rc = -1;
#if defined(__linux__) && defined(SYS_renameat2)
    rc = (int)syscall(SYS_renameat2, olddirfd, oldpath, newdirfd, newpath,
                      (unsigned int)RENAME_NOREPLACE);
    if (rc == 0) {
        return 0;
    }
    if (errno != ENOSYS && errno != EINVAL) {
        return -errno;
    }
#endif
    /* Fallback when renameat2 is unavailable: refuse overwrite if target exists. */
    struct stat existing;
    if (fstatat(newdirfd, newpath, &existing, AT_SYMLINK_NOFOLLOW) == 0) {
        return -EEXIST;
    }
    if (errno != ENOENT) {
        return -errno;
    }
    if (renameat(olddirfd, oldpath, newdirfd, newpath) != 0) {
        return -errno;
    }
    return 0;
}

void kira_undo_journal_init(kira_undo_journal_t *j) {
    if (!j) {
        return;
    }
    memset(j, 0, sizeof(*j));
    j->count = 0U;
    j->next_seq = 1U;
}

int kira_undo_record_file_move(kira_undo_journal_t *j,
                               const char *orig_src,
                               const char *new_dst,
                               uint64_t *out_seq) {
    if (!j || !orig_src || !new_dst) {
        return -EINVAL;
    }

    size_t src_len = strlen(orig_src);
    size_t dst_len = strlen(new_dst);
    if (src_len == 0U || dst_len == 0U || src_len >= 256U || dst_len >= 256U) {
        return -EINVAL;
    }

    char dst_parent[256];
    char dst_base[256];
    int rc = split_parent_and_base(new_dst, dst_parent, sizeof(dst_parent),
                                   dst_base, sizeof(dst_base));
    if (rc != 0) {
        return rc;
    }

    int dirfd = open_safe_parent_dir(dst_parent);
    if (dirfd < 0) {
        return dirfd;
    }

    int fd = openat(dirfd, dst_base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = -errno;
        close(dirfd);
        return err;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        close(dirfd);
        return err;
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        close(dirfd);
        return -EINVAL;
    }

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    rc = hash_fd_sha256(fd, digest);
    close(fd);
    close(dirfd);
    if (rc != 0) {
        return rc;
    }

    kira_undo_entry_t *e = journal_alloc_slot(j);
    e->op = (uint32_t)KIRA_UNDO_FILE_MOVE;
    e->txpkg_gen_id = 0U;
    e->st_dev = (uint64_t)st.st_dev;
    e->st_ino = (uint64_t)st.st_ino;
    memcpy(e->content_sha256, digest, sizeof(e->content_sha256));
    memcpy(e->src_path, orig_src, src_len + 1U);
    memcpy(e->dst_path, new_dst, dst_len + 1U);
    e->rolled_back = false;

    if (out_seq) {
        *out_seq = e->seq;
    }
    return 0;
}

int kira_undo_record_pkg_tx(kira_undo_journal_t *j,
                            uint64_t txpkg_gen_id,
                            uint64_t *out_seq) {
    if (!j) {
        return -EINVAL;
    }

    kira_undo_entry_t *e = journal_alloc_slot(j);
    e->op = (uint32_t)KIRA_UNDO_PKG_TX;
    e->txpkg_gen_id = txpkg_gen_id;
    e->rolled_back = false;

    if (out_seq) {
        *out_seq = e->seq;
    }
    return 0;
}

int kira_undo_rollback_file_move(kira_undo_journal_t *j, uint64_t seq) {
    if (!j || seq == 0U) {
        return -EINVAL;
    }

    uint32_t limit = j->count;
    if (limit > KIRA_UNDO_MAX_ENTRIES) {
        limit = KIRA_UNDO_MAX_ENTRIES;
    }

    kira_undo_entry_t *entry = NULL;
    for (uint32_t i = 0U; i < limit; i++) {
        if (j->entries[i].seq == seq) {
            entry = &j->entries[i];
            break;
        }
    }

    if (!entry) {
        return -ENOENT;
    }
    if (entry->op != (uint32_t)KIRA_UNDO_FILE_MOVE) {
        return -EINVAL;
    }
    if (entry->rolled_back) {
        return -EALREADY;
    }

    char dst_parent[256];
    char dst_base[256];
    char src_parent[256];
    char src_base[256];

    int rc = split_parent_and_base(entry->dst_path, dst_parent, sizeof(dst_parent),
                                   dst_base, sizeof(dst_base));
    if (rc != 0) {
        return rc;
    }
    rc = split_parent_and_base(entry->src_path, src_parent, sizeof(src_parent),
                               src_base, sizeof(src_base));
    if (rc != 0) {
        return rc;
    }

    int dst_dirfd = open_safe_parent_dir(dst_parent);
    if (dst_dirfd < 0) {
        return dst_dirfd;
    }

    int src_dirfd = open_safe_parent_dir(src_parent);
    if (src_dirfd < 0) {
        close(dst_dirfd);
        return src_dirfd;
    }

    int fd = openat(dst_dirfd, dst_base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = -errno;
        close(src_dirfd);
        close(dst_dirfd);
        return err;
    }

    struct stat cur_st;
    if (fstat(fd, &cur_st) != 0) {
        int err = -errno;
        close(fd);
        close(src_dirfd);
        close(dst_dirfd);
        return err;
    }

    if (!S_ISREG(cur_st.st_mode) ||
        (uint64_t)cur_st.st_dev != entry->st_dev ||
        (uint64_t)cur_st.st_ino != entry->st_ino) {
        close(fd);
        close(src_dirfd);
        close(dst_dirfd);
        return -EAGAIN;
    }

    uint8_t cur_digest[KIRA_SHA256_DIGEST_SIZE];
    rc = hash_fd_sha256(fd, cur_digest);
    close(fd);
    if (rc != 0) {
        close(src_dirfd);
        close(dst_dirfd);
        return rc;
    }

    if (kira_ct_memcmp(cur_digest, entry->content_sha256,
                       KIRA_SHA256_DIGEST_SIZE) != 0) {
        close(src_dirfd);
        close(dst_dirfd);
        return -EAGAIN;
    }

    rc = safe_renameat_noreplace(dst_dirfd, dst_base, src_dirfd, src_base);
    close(src_dirfd);
    close(dst_dirfd);
    if (rc != 0) {
        return rc;
    }

    entry->rolled_back = true;
    return 0;
}

void kira_recall_policy_init(kira_recall_policy_t *p) {
    if (!p) {
        return;
    }
    memset(p, 0, sizeof(*p));
    p->enabled = false;
    p->dir_count = 0U;
    p->watch_count = 0U;
    p->taint_quarantined = true;
}

static bool path_under_dir(const char *path, const char *dir) {
    size_t dlen = strlen(dir);
    if (dlen == 0U) {
        return false;
    }
    while (dlen > 1U && dir[dlen - 1U] == '/') {
        dlen--;
    }
    if (strncmp(path, dir, dlen) != 0) {
        return false;
    }
    if (dlen == 1U && dir[0] == '/') {
        return path[0] == '/';
    }
    return (path[dlen] == '\0' || path[dlen] == '/');
}

int kira_recall_allow_path(const kira_recall_policy_t *p,
                           const char *path,
                           uint32_t st_nlink,
                           bool is_fuse) {
    if (!p || !path || path[0] == '\0') {
        return -EINVAL;
    }

    if (!p->enabled) {
        return -EACCES;
    }

    if (st_nlink > 1U) {
        return -EPERM;
    }

    if (is_fuse) {
        return -EPERM;
    }

    if (strstr(path, "/.ssh") != NULL ||
        strstr(path, ".env") != NULL ||
        strstr(path, "id_rsa") != NULL ||
        strstr(path, "id_ed25519") != NULL ||
        strstr(path, "..") != NULL) {
        return -EACCES;
    }

    if (p->dir_count > 0U) {
        uint32_t n = p->dir_count;
        if (n > KIRA_RECALL_MAX_DIRS) {
            return -EINVAL;
        }
        bool matched = false;
        for (uint32_t i = 0U; i < n; i++) {
            if (path_under_dir(path, p->dirs[i])) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            return -EACCES;
        }
    }

    return 0;
}

static int selftest_write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(data);
    ssize_t w = write(fd, data, len);
    int err = (w < 0) ? -errno : ((size_t)w == len ? 0 : -EIO);
    close(fd);
    return err;
}

int kira_undo_wal_selftest(void) {
    kira_undo_journal_t j;
    kira_undo_journal_init(&j);
    if (j.count != 0U || j.next_seq != 1U) {
        return -1;
    }

    /* 1. Package transaction recording */
    uint64_t pkg_seq = 0U;
    if (kira_undo_record_pkg_tx(&j, 4242U, &pkg_seq) != 0 ||
        pkg_seq != 1U || j.count != 1U ||
        j.entries[0].op != KIRA_UNDO_PKG_TX ||
        j.entries[0].txpkg_gen_id != 4242U) {
        return -2;
    }

    /* 2. File move record + safe rollback in 0700 temp dir */
    char tmpdir[] = "/tmp/kira_undo_wal_XXXXXX";
    if (!mkdtemp(tmpdir)) {
        return -3;
    }

    int ret = 0;
    char src1[256], dst1[256], src2[256], dst2[256], ww_dir[256], ww_src[256], ww_dst[256];
    snprintf(src1, sizeof(src1), "%s/orig.txt", tmpdir);
    snprintf(dst1, sizeof(dst1), "%s/moved.txt", tmpdir);
    snprintf(src2, sizeof(src2), "%s/orig2.txt", tmpdir);
    snprintf(dst2, sizeof(dst2), "%s/moved2.txt", tmpdir);
    snprintf(ww_dir, sizeof(ww_dir), "%s/ww", tmpdir);
    snprintf(ww_src, sizeof(ww_src), "%s/ww/a.txt", tmpdir);
    snprintf(ww_dst, sizeof(ww_dst), "%s/ww/b.txt", tmpdir);

    if (selftest_write_file(dst1, "kira-wave21-l8-payload") != 0) {
        ret = -4;
        goto cleanup;
    }

    uint64_t mv_seq = 0U;
    if (kira_undo_record_file_move(&j, src1, dst1, &mv_seq) != 0 || mv_seq != 2U) {
        ret = -5;
        goto cleanup;
    }

    if (kira_undo_rollback_file_move(&j, mv_seq) != 0) {
        ret = -6;
        goto cleanup;
    }

    struct stat st;
    if (stat(src1, &st) != 0 || stat(dst1, &st) == 0) {
        ret = -7;
        goto cleanup;
    }

    /* Second rollback of same seq must fail with -EALREADY */
    if (kira_undo_rollback_file_move(&j, mv_seq) != -EALREADY) {
        ret = -8;
        goto cleanup;
    }

    /* 3. SHA-256 content drift must be rejected with -EAGAIN */
    if (selftest_write_file(dst2, "initial-content") != 0) {
        ret = -9;
        goto cleanup;
    }
    uint64_t drift_seq = 0U;
    if (kira_undo_record_file_move(&j, src2, dst2, &drift_seq) != 0) {
        ret = -10;
        goto cleanup;
    }
    if (selftest_write_file(dst2, "mutated-content") != 0) {
        ret = -11;
        goto cleanup;
    }
    if (kira_undo_rollback_file_move(&j, drift_seq) != -EAGAIN) {
        ret = -12;
        goto cleanup;
    }

    /* 4. World-writable parent directory must be rejected with -EPERM */
    if (mkdir(ww_dir, 0777) != 0 || chmod(ww_dir, 0777) != 0) {
        ret = -13;
        goto cleanup;
    }
    if (selftest_write_file(ww_dst, "unsafe-parent") != 0) {
        ret = -14;
        goto cleanup;
    }
    if (kira_undo_record_file_move(&j, ww_src, ww_dst, NULL) != -EPERM) {
        ret = -15;
        goto cleanup;
    }

    /* 5. Recall policy default-OFF and rejection rules */
    kira_recall_policy_t pol;
    kira_recall_policy_init(&pol);
    if (pol.enabled != false || pol.taint_quarantined != true) {
        ret = -16;
        goto cleanup;
    }
    if (kira_recall_allow_path(&pol, "/home/user/notes.md", 1U, false) != -EACCES) {
        ret = -17;
        goto cleanup;
    }

    pol.enabled = true;
    if (kira_recall_allow_path(&pol, "/home/user/notes.md", 1U, false) != 0) {
        ret = -18;
        goto cleanup;
    }
    if (kira_recall_allow_path(&pol, "/home/user/notes.md", 2U, false) != -EPERM) {
        ret = -19;
        goto cleanup;
    }
    if (kira_recall_allow_path(&pol, "/home/user/notes.md", 1U, true) != -EPERM) {
        ret = -20;
        goto cleanup;
    }
    if (kira_recall_allow_path(&pol, "/home/user/.ssh/config", 1U, false) != -EACCES ||
        kira_recall_allow_path(&pol, "/home/user/app/.env", 1U, false) != -EACCES ||
        kira_recall_allow_path(&pol, "/home/user/keys/id_rsa", 1U, false) != -EACCES ||
        kira_recall_allow_path(&pol, "/home/user/keys/id_ed25519", 1U, false) != -EACCES ||
        kira_recall_allow_path(&pol, "/home/user/../etc/passwd", 1U, false) != -EACCES) {
        ret = -21;
        goto cleanup;
    }

cleanup:
    unlink(src1);
    unlink(dst1);
    unlink(src2);
    unlink(dst2);
    unlink(ww_src);
    unlink(ww_dst);
    rmdir(ww_dir);
    rmdir(tmpdir);
    return ret;
}

/* ============================================================================
 * KiraOS Wave 29 T4 M8: kira-ai Side Diff-WAL & Zero-LLM Secret Redactor
 * Pure C11, zero heap, <= 16 KiB scratch.
 * ============================================================================ */

static bool m8_is_alnum(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z');
}

static bool m8_is_secret_char(unsigned char c) {
    return m8_is_alnum(c) || c == '_' || c == '-' || c == '+' || c == '/' || c == '=';
}

static bool m8_is_bearer_char(unsigned char c) {
    return (c > 0x20U && c < 0x7FU &&
            c != '"' && c != '\'' && c != ',' && c != ';' &&
            c != ')' && c != ']' && c != '}');
}

static bool m8_match_lit(const char *in, size_t in_len, size_t pos,
                         const char *lit, size_t lit_len) {
    return (pos + lit_len <= in_len) && (memcmp(in + pos, lit, lit_len) == 0);
}

static bool m8_find_lit(const char *in, size_t in_len, size_t start,
                        const char *lit, size_t lit_len, size_t *out_pos) {
    if (lit_len == 0U || start + lit_len > in_len) {
        return false;
    }
    for (size_t i = start; i + lit_len <= in_len; i++) {
        if (memcmp(in + i, lit, lit_len) == 0) {
            *out_pos = i;
            return true;
        }
    }
    return false;
}

static int m8_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

static int m8_validate_rel_name(const char *rel_name) {
    if (!rel_name) {
        return -EINVAL;
    }
    size_t len = strlen(rel_name);
    if (len == 0U || len >= 128U) {
        return -EINVAL;
    }
    if (len == 1U && rel_name[0] == '.') {
        return -EINVAL;
    }
    if (strchr(rel_name, '/') != NULL ||
        strstr(rel_name, "..") != NULL ||
        strstr(rel_name, ".ssh") != NULL ||
        strstr(rel_name, ".env") != NULL ||
        strstr(rel_name, "etc") != NULL ||
        strstr(rel_name, "shadow") != NULL ||
        strstr(rel_name, "passwd") != NULL ||
        strcmp(rel_name, ".kira_m8.wal") == 0 ||
        strcmp(rel_name, ".kira_m8.tmp") == 0) {
        return -EACCES;
    }
    return 0;
}

int kira_m8_redact_secrets(const char *in, size_t in_len,
                           char *out, size_t out_cap,
                           uint32_t *out_redacted_count) {
    static const char k_redacted[] = "[REDACTED]";
    static const size_t k_redacted_len = sizeof(k_redacted) - 1U;

    if (!in || !out || out_cap == 0U) {
        return -EINVAL;
    }

    size_t i = 0U;
    size_t out_pos = 0U;
    uint32_t count = 0U;

    while (i < in_len) {
        size_t consumed = 0U;
        bool boundary = (i == 0U) || !m8_is_alnum((unsigned char)in[i - 1U]);

        if (m8_match_lit(in, in_len, i, "-----BEGIN", 10U)) {
            size_t end_pos = 0U;
            size_t j = i + 10U;
            if (m8_find_lit(in, in_len, j, "-----END", 8U, &end_pos)) {
                j = end_pos + 8U;
                while (j < in_len && in[j] != '\n' && in[j] != '\r') {
                    j++;
                }
            } else {
                while (j < in_len && in[j] != '\n' && in[j] != '\r') {
                    j++;
                }
            }
            consumed = j - i;
        } else if (boundary && m8_match_lit(in, in_len, i, "Bearer ", 7U)) {
            size_t j = i + 7U;
            while (j < in_len && (in[j] == ' ' || in[j] == '\t')) {
                j++;
            }
            while (j < in_len && m8_is_bearer_char((unsigned char)in[j])) {
                j++;
            }
            consumed = j - i;
        } else if (boundary &&
                   (m8_match_lit(in, in_len, i, "AKIA", 4U) ||
                    m8_match_lit(in, in_len, i, "ghp_", 4U) ||
                    m8_match_lit(in, in_len, i, "sk-", 3U) ||
                    m8_match_lit(in, in_len, i, "eyJ", 3U))) {
            size_t pref = (in[i] == 'A' || in[i] == 'g') ? 4U : 3U;
            size_t j = i + pref;
            while (j < in_len) {
                unsigned char c = (unsigned char)in[j];
                if (m8_is_secret_char(c)) {
                    j++;
                } else if (c == '.' && (j + 1U) < in_len &&
                           m8_is_secret_char((unsigned char)in[j + 1U])) {
                    j++;
                } else {
                    break;
                }
            }
            consumed = j - i;
        }

        if (consumed > 0U) {
            if (out_pos + k_redacted_len >= out_cap) {
                out[out_pos] = '\0';
                if (out_redacted_count) {
                    *out_redacted_count = count;
                }
                return -ENOSPC;
            }
            memcpy(out + out_pos, k_redacted, k_redacted_len);
            out_pos += k_redacted_len;
            count++;
            i += consumed;
        } else {
            if (out_pos + 1U >= out_cap) {
                out[out_pos] = '\0';
                if (out_redacted_count) {
                    *out_redacted_count = count;
                }
                return -ENOSPC;
            }
            out[out_pos++] = in[i++];
        }
    }

    out[out_pos] = '\0';
    if (out_redacted_count) {
        *out_redacted_count = count;
    }
    return 0;
}

int kira_m8_stage_diff_preview(int parent_dirfd, const char *rel_name,
                               const char *raw_diff,
                               kira_m8_diff_stage_t *out) {
    if (parent_dirfd < 0 || !rel_name || !raw_diff || !out) {
        return -EINVAL;
    }

    int rc = m8_validate_rel_name(rel_name);
    if (rc != 0) {
        return rc;
    }

    struct stat dir_st;
    if (fstat(parent_dirfd, &dir_st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(dir_st.st_mode)) {
        return -ENOTDIR;
    }

    int fd = openat(parent_dirfd, rel_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    rc = hash_fd_sha256(fd, digest);
    close(fd);
    if (rc != 0) {
        return rc;
    }

    memset(out, 0, sizeof(*out));
    out->parent_dirfd = parent_dirfd;
    size_t name_len = strlen(rel_name);
    memcpy(out->rel_name, rel_name, name_len + 1U);
    memcpy(out->base_sha256, digest, KIRA_SHA256_DIGEST_SIZE);

    /* Sanitize raw_diff: strip ANSI CSI/OSC and Unicode BiDi overrides
     * (U+202A..U+202E -> E2 80 AA..AE, U+2066..U+2069 -> E2 81 A6..A9),
     * capping at KIRA_M8_DIFF_CAP - 1 (4095 B) + NUL. */
    const unsigned char *src = (const unsigned char *)raw_diff;
    size_t src_len = strlen(raw_diff);
    size_t i = 0U;
    size_t out_len = 0U;
    const size_t max_len = KIRA_M8_DIFF_CAP - 1U;

    while (i < src_len && out_len < max_len) {
        unsigned char c = src[i];

        /* ANSI CSI (ESC '[') */
        if (c == 0x1BU && (i + 1U) < src_len && src[i + 1U] == '[') {
            i += 2U;
            while (i < src_len) {
                unsigned char b = src[i++];
                if (b >= 0x40U && b <= 0x7EU) {
                    break;
                }
            }
            continue;
        }

        /* ANSI OSC (ESC ']') terminated by BEL (0x07) or ST (ESC '\') */
        if (c == 0x1BU && (i + 1U) < src_len && src[i + 1U] == ']') {
            i += 2U;
            while (i < src_len) {
                if (src[i] == 0x07U) {
                    i++;
                    break;
                }
                if (src[i] == 0x1BU && (i + 1U) < src_len && src[i + 1U] == '\\') {
                    i += 2U;
                    break;
                }
                i++;
            }
            continue;
        }

        /* Unicode BiDi overrides: U+202A..U+202E and U+2066..U+2069 */
        if (c == 0xE2U && (i + 2U) < src_len) {
            unsigned char b1 = src[i + 1U];
            unsigned char b2 = src[i + 2U];
            if ((b1 == 0x80U && b2 >= 0xAAU && b2 <= 0xAEU) ||
                (b1 == 0x81U && b2 >= 0xA6U && b2 <= 0xA9U)) {
                i += 3U;
                continue;
            }
        }

        out->clean_diff[out_len++] = (char)c;
        i++;
    }

    out->clean_diff[out_len] = '\0';
    out->diff_len = out_len;
    return 0;
}

int kira_m8_apply_diff_with_wal(const uint8_t k_comp_ai[32],
                                const kira_m8_diff_stage_t *stage,
                                const kira_intent_approval_t *approval,
                                uint64_t expected_epoch,
                                uint64_t now_ns) {
    if (!k_comp_ai || !stage || !approval) {
        return -EINVAL;
    }
    if (stage->parent_dirfd < 0 || stage->diff_len >= KIRA_M8_DIFF_CAP) {
        return -EINVAL;
    }

    int rc = m8_validate_rel_name(stage->rel_name);
    if (rc != 0) {
        return rc;
    }

    /* 1. Verify IntentGate (350 ms arming delay + HMAC + epoch + expiry) */
    rc = kira_intent_gate_verify(k_comp_ai, approval, expected_epoch, now_ns);
    if (rc != 0) {
        return rc;
    }

    /* 2. Open pinned target and verify base SHA-256 against TOCTOU drift */
    int orig_fd = openat(stage->parent_dirfd, stage->rel_name,
                         O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (orig_fd < 0) {
        return -errno;
    }

    struct stat st;
    if (fstat(orig_fd, &st) != 0) {
        int err = -errno;
        close(orig_fd);
        return err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(orig_fd);
        return -EINVAL;
    }

    uint8_t cur_sha256[KIRA_SHA256_DIGEST_SIZE];
    rc = hash_fd_sha256(orig_fd, cur_sha256);
    if (rc != 0) {
        close(orig_fd);
        return rc;
    }

    if (kira_ct_memcmp(cur_sha256, stage->base_sha256,
                       KIRA_SHA256_DIGEST_SIZE) != 0) {
        close(orig_fd);
        return -EAGAIN;
    }

    /* 3. Write durable .kira_m8.wal backup in parent_dirfd */
    if (lseek(orig_fd, 0, SEEK_SET) != 0) {
        int err = -errno;
        close(orig_fd);
        return err;
    }

    int wal_fd = openat(stage->parent_dirfd, ".kira_m8.wal",
                        O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                        0600);
    if (wal_fd < 0) {
        int err = -errno;
        close(orig_fd);
        return err;
    }

    uint8_t copy_buf[4096];
    for (;;) {
        ssize_t n = read(orig_fd, copy_buf, sizeof(copy_buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            close(wal_fd);
            close(orig_fd);
            return rc;
        }
        if (n == 0) {
            break;
        }
        rc = m8_write_all(wal_fd, copy_buf, (size_t)n);
        if (rc != 0) {
            close(wal_fd);
            close(orig_fd);
            return rc;
        }
    }

    if (fsync(wal_fd) != 0) {
        int err = -errno;
        close(wal_fd);
        close(orig_fd);
        return err;
    }
    close(wal_fd);
    close(orig_fd);
    (void)fsync(stage->parent_dirfd);

    /* 4. Atomically commit stage->clean_diff into rel_name via temp + renameat */
    int tmp_fd = openat(stage->parent_dirfd, ".kira_m8.tmp",
                        O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                        0600);
    if (tmp_fd < 0) {
        return -errno;
    }

    rc = m8_write_all(tmp_fd, stage->clean_diff, stage->diff_len);
    if (rc != 0) {
        close(tmp_fd);
        (void)unlinkat(stage->parent_dirfd, ".kira_m8.tmp", 0);
        return rc;
    }

    if (fsync(tmp_fd) != 0) {
        int err = -errno;
        close(tmp_fd);
        (void)unlinkat(stage->parent_dirfd, ".kira_m8.tmp", 0);
        return err;
    }
    close(tmp_fd);

    if (renameat(stage->parent_dirfd, ".kira_m8.tmp",
                 stage->parent_dirfd, stage->rel_name) != 0) {
        int err = -errno;
        (void)unlinkat(stage->parent_dirfd, ".kira_m8.tmp", 0);
        return err;
    }

    (void)fsync(stage->parent_dirfd);
    return 0;
}

int kira_m8_ai_w29_selftest(void) {
    /* 1. Zero-LLM secret redactor covering all 6 token families */
    static const char sample[] =
        "aws=AKIAIOSFODNN7EXAMPLE "
        "gh=ghp_1234567890abcdef "
        "oai=sk-proj-secret999 "
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig "
        "auth=Bearer tok_abc123 "
        "pem=-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
        "ok=disk-0";
    char redacted[512];
    uint32_t red_cnt = 0U;
    if (kira_m8_redact_secrets(sample, strlen(sample),
                               redacted, sizeof(redacted), &red_cnt) != 0) {
        return -1;
    }
    if (red_cnt != 6U ||
        strstr(redacted, "AKIA") != NULL ||
        strstr(redacted, "ghp_") != NULL ||
        strstr(redacted, "sk-proj") != NULL ||
        strstr(redacted, "eyJ") != NULL ||
        strstr(redacted, "Bearer ") != NULL ||
        strstr(redacted, "-----BEGIN") != NULL ||
        strstr(redacted, "ok=disk-0") == NULL) {
        return -2;
    }

    /* 2. Stage diff preview & path/ANSI/BiDi sanitization */
    char tmpdir[] = "/tmp/kira_m8_ai_XXXXXX";
    if (!mkdtemp(tmpdir)) {
        return -3;
    }

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        rmdir(tmpdir);
        return -4;
    }

    int ret = 0;
    kira_m8_diff_stage_t stage;

    if (kira_m8_stage_diff_preview(-1, "note.txt", "x", &stage) != -EINVAL) {
        ret = -5;
        goto cleanup;
    }
    if (kira_m8_stage_diff_preview(dirfd, "..", "x", &stage) != -EACCES ||
        kira_m8_stage_diff_preview(dirfd, "a/b", "x", &stage) != -EACCES ||
        kira_m8_stage_diff_preview(dirfd, ".ssh", "x", &stage) != -EACCES ||
        kira_m8_stage_diff_preview(dirfd, ".env", "x", &stage) != -EACCES ||
        kira_m8_stage_diff_preview(dirfd, "etc", "x", &stage) != -EACCES ||
        kira_m8_stage_diff_preview(dirfd, "shadow", "x", &stage) != -EACCES ||
        kira_m8_stage_diff_preview(dirfd, "passwd", "x", &stage) != -EACCES) {
        ret = -6;
        goto cleanup;
    }

    /* Create target file */
    const char *base_text = "base-v1\n";
    int fd = openat(dirfd, "note.txt",
                    O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0 || m8_write_all(fd, base_text, strlen(base_text)) != 0) {
        if (fd >= 0) {
            close(fd);
        }
        ret = -7;
        goto cleanup;
    }
    close(fd);

    const char *dirty_diff =
        "\x1b[31mhello\x1b[0m \x1b]0;evil\x07\xE2\x80\xAEworld\xE2\x81\xA6!\n";
    if (kira_m8_stage_diff_preview(dirfd, "note.txt", dirty_diff, &stage) != 0) {
        ret = -8;
        goto cleanup;
    }
    if (strcmp(stage.clean_diff, "hello world!\n") != 0 ||
        stage.diff_len != strlen("hello world!\n")) {
        ret = -9;
        goto cleanup;
    }

    /* 3. IntentGate + TOCTOU + durable WAL + atomic commit */
    uint8_t k_comp_ai[32];
    for (size_t i = 0U; i < sizeof(k_comp_ai); i++) {
        k_comp_ai[i] = (uint8_t)(0x5AU + i);
    }

    kira_intent_approval_t appr;
    memset(&appr, 0, sizeof(appr));
    memcpy(appr.capsule_sha256, stage.base_sha256, 32U);
    appr.tool_id = 8U;
    appr.session_epoch = 29ULL;
    appr.shown_mono_ns = 1000000000ULL;
    appr.approve_mono_ns = 1350000000ULL; /* exact 350 ms */
    appr.exp_mono_ns = 5000000000ULL;
    appr.input_serial = 1ULL;
    kira_sha256((const uint8_t *)stage.clean_diff, stage.diff_len, appr.args_sha256);

    if (kira_intent_gate_sign(k_comp_ai, &appr) != 0) {
        ret = -10;
        goto cleanup;
    }

    /* Wrong epoch rejected */
    if (kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 30ULL, 1500000000ULL) != -EACCES) {
        ret = -11;
        goto cleanup;
    }

    /* TOCTOU drift rejected */
    fd = openat(dirfd, "note.txt", O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || m8_write_all(fd, "drifted\n", 8U) != 0) {
        if (fd >= 0) {
            close(fd);
        }
        ret = -12;
        goto cleanup;
    }
    close(fd);
    if (kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 29ULL, 1500000000ULL) != -EAGAIN) {
        ret = -13;
        goto cleanup;
    }

    /* Restore base content and apply cleanly */
    fd = openat(dirfd, "note.txt", O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || m8_write_all(fd, base_text, strlen(base_text)) != 0) {
        if (fd >= 0) {
            close(fd);
        }
        ret = -14;
        goto cleanup;
    }
    close(fd);

    if (kira_m8_apply_diff_with_wal(k_comp_ai, &stage, &appr, 29ULL, 1500000000ULL) != 0) {
        ret = -15;
        goto cleanup;
    }

    /* Verify .kira_m8.wal backup has original base_text */
    char readbuf[64];
    fd = openat(dirfd, ".kira_m8.wal", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        ret = -16;
        goto cleanup;
    }
    ssize_t n = read(fd, readbuf, sizeof(readbuf) - 1U);
    close(fd);
    if (n < 0) {
        ret = -17;
        goto cleanup;
    }
    readbuf[(size_t)n] = '\0';
    if (strcmp(readbuf, base_text) != 0) {
        ret = -18;
        goto cleanup;
    }

    /* Verify note.txt has committed clean_diff */
    fd = openat(dirfd, "note.txt", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        ret = -19;
        goto cleanup;
    }
    n = read(fd, readbuf, sizeof(readbuf) - 1U);
    close(fd);
    if (n < 0) {
        ret = -20;
        goto cleanup;
    }
    readbuf[(size_t)n] = '\0';
    if (strcmp(readbuf, "hello world!\n") != 0) {
        ret = -21;
        goto cleanup;
    }

cleanup:
    (void)unlinkat(dirfd, "note.txt", 0);
    (void)unlinkat(dirfd, ".kira_m8.wal", 0);
    (void)unlinkat(dirfd, ".kira_m8.tmp", 0);
    close(dirfd);
    rmdir(tmpdir);
    return ret;
}
