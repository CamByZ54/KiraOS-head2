/*
 * KiraOS v0.1.0-alpha — Crash-Consistent Atomic Storage Primitives
 * Clean-room C11 implementation.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fs_atomic.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#include <dirent.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif

#define KIRA_FS_TMP_RETRIES 64
#define KIRA_FS_COPY_BUFSZ  65536U

static _Atomic uint64_t g_kira_fs_tmp_seq = 0;

static int kira_fs_is_dir_fsync_benign(int err)
{
    return (err == EINVAL || err == EOPNOTSUPP || err == EROFS);
}

static int kira_fs_close_retry(int fd)
{
    int rc;
    do {
        rc = close(fd);
    } while (rc < 0 && errno == EINTR);
    return rc;
}

static int kira_fs_path_has_dotdot(const char *path)
{
    const char *p = path;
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
        size_t comp_len = (size_t)(p - start);
        if (comp_len == 2 && start[0] == '.' && start[1] == '.') {
            return 1;
        }
    }
    return 0;
}

static int kira_fs_validate_path_common(const char *path)
{
    if (path == NULL || path[0] == '\0' || kira_fs_path_has_dotdot(path)) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static int kira_fs_validate_file_path(const char *path)
{
    if (kira_fs_validate_path_common(path) < 0) {
        return -1;
    }
    size_t len = strlen(path);
    if (path[len - 1] == '/') {
        errno = EISDIR;
        return -1;
    }
    return 0;
}

static int kira_fs_check_target_nofollow(const char *path, int must_exist)
{
    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd >= 0) {
        (void)kira_fs_close_retry(fd);
        return 0;
    }
    if (errno == ENOENT && !must_exist) {
        return 0;
    }
    if (errno == EACCES) {
        struct stat st;
        if (lstat(path, &st) == 0) {
            if (S_ISLNK(st.st_mode)) {
                errno = ELOOP;
                return -1;
            }
            return 0;
        }
        return -1;
    }
    return -1;
}

static int kira_fs_extract_parent_dir(const char *path, char *out_buf, size_t out_sz)
{
    if (kira_fs_validate_path_common(path) < 0 || out_buf == NULL || out_sz < 2) {
        errno = EINVAL;
        return -1;
    }

    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }

    if (len == 1 && path[0] == '/') {
        out_buf[0] = '/';
        out_buf[1] = '\0';
        return 0;
    }

    size_t slash = len;
    while (slash > 0 && path[slash - 1] != '/') {
        slash--;
    }

    if (slash == 0) {
        out_buf[0] = '.';
        out_buf[1] = '\0';
        return 0;
    }

    /* Strip repeated slashes before the basename, keeping at least "/" */
    while (slash > 1 && path[slash - 1] == '/') {
        slash--;
    }

    if (slash >= out_sz) {
        errno = ENAMETOOLONG;
        return -1;
    }

    memcpy(out_buf, path, slash);
    out_buf[slash] = '\0';
    return 0;
}

static int kira_fs_open_sibling_tmp(const char *parent_dir,
                                    char *out_tmp_path,
                                    size_t out_sz)
{
    pid_t pid = getpid();
    for (int attempt = 0; attempt < KIRA_FS_TMP_RETRIES; attempt++) {
        uint64_t seq = atomic_fetch_add_explicit(&g_kira_fs_tmp_seq, 1U,
                                                 memory_order_relaxed) + 1U;
        int n;
        if (strcmp(parent_dir, "/") == 0) {
            n = snprintf(out_tmp_path, out_sz, "/.tmp.%ld.%llu",
                         (long)pid, (unsigned long long)seq);
        } else {
            n = snprintf(out_tmp_path, out_sz, "%s/.tmp.%ld.%llu",
                         parent_dir, (long)pid, (unsigned long long)seq);
        }
        if (n < 0 || (size_t)n >= out_sz) {
            errno = ENAMETOOLONG;
            return -1;
        }

        int fd;
        do {
            fd = open(out_tmp_path,
                      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                      (mode_t)0600);
        } while (fd < 0 && errno == EINTR);

        if (fd >= 0) {
            return fd;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }

    errno = EEXIST;
    return -1;
}

static int kira_fs_write_all(int fd, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t remaining = len;

    while (remaining > 0) {
        ssize_t w = write(fd, p, remaining);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        p += (size_t)w;
        remaining -= (size_t)w;
    }
    return 0;
}

static int kira_fs_publish_tmp(const char *tmp_path,
                               const char *dst_path,
                               unsigned int flags)
{
    if (flags & KIRA_FS_WRITE_EXCL) {
        if (linkat(AT_FDCWD, tmp_path, AT_FDCWD, dst_path, 0) < 0) {
            int saved = errno;
            (void)unlink(tmp_path);
            errno = saved;
            return -1;
        }
        if (unlink(tmp_path) < 0) {
            int saved = errno;
            errno = saved;
            return -1;
        }
        return 0;
    }

    if (rename(tmp_path, dst_path) < 0) {
        int saved = errno;
        (void)unlink(tmp_path);
        errno = saved;
        return -1;
    }
    return 0;
}

static int kira_fs_sync_dir_fd(int dirfd)
{
    for (;;) {
        if (fsync(dirfd) == 0) {
            return 0;
        }
        if (errno == EINTR) {
            continue;
        }
        if (kira_fs_is_dir_fsync_benign(errno)) {
            return 0;
        }
        return -1;
    }
}

static int kira_fs_open_dir_fd(const char *dir_path, int nofollow)
{
    int oflags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (nofollow) {
        oflags |= O_NOFOLLOW;
    }

    int fd;
    do {
        fd = open(dir_path, oflags);
    } while (fd < 0 && errno == EINTR);

    return fd;
}

int kira_fs_sync_fd(int fd)
{
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    for (;;) {
        if (fsync(fd) == 0) {
            return 0;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
}

int kira_fs_sync_dir(const char *dir_path, unsigned int flags)
{
    if (kira_fs_validate_path_common(dir_path) < 0) {
        return -1;
    }

    int fd = kira_fs_open_dir_fd(dir_path, (flags & KIRA_FS_SYNC_NOFOLLOW) != 0);
    if (fd < 0) {
        return -1;
    }

    int rc = kira_fs_sync_dir_fd(fd);
    int saved = errno;
    (void)kira_fs_close_retry(fd);
    if (rc < 0) {
        errno = saved;
        return -1;
    }
    return 0;
}

int kira_fs_sync_parent_dir(const char *path, unsigned int flags)
{
    char parent[PATH_MAX];
    if (kira_fs_extract_parent_dir(path, parent, sizeof(parent)) < 0) {
        return -1;
    }
    return kira_fs_sync_dir(parent, flags);
}

int kira_fs_write_atomic(const char *dst_path, const void *data, size_t len,
                         mode_t mode, unsigned int flags)
{
    if (kira_fs_validate_file_path(dst_path) < 0) {
        return -1;
    }
    if (len > 0 && data == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (kira_fs_check_target_nofollow(dst_path, 0) < 0) {
        return -1;
    }

    char parent[PATH_MAX];
    if (kira_fs_extract_parent_dir(dst_path, parent, sizeof(parent)) < 0) {
        return -1;
    }

    char tmp_path[PATH_MAX];
    int fd = kira_fs_open_sibling_tmp(parent, tmp_path, sizeof(tmp_path));
    if (fd < 0) {
        return -1;
    }

    int saved = 0;

    if (fchmod(fd, mode & 07777) < 0) {
        saved = errno;
        goto fail_fd;
    }

    if (len > 0 && kira_fs_write_all(fd, data, len) < 0) {
        saved = errno;
        goto fail_fd;
    }

    if (kira_fs_sync_fd(fd) < 0) {
        saved = errno;
        goto fail_fd;
    }

    if (kira_fs_close_retry(fd) < 0) {
        saved = errno;
        (void)unlink(tmp_path);
        errno = saved;
        return -1;
    }
    fd = -1;

    if (kira_fs_publish_tmp(tmp_path, dst_path, flags) < 0) {
        return -1;
    }

    if (kira_fs_sync_parent_dir(dst_path, flags & KIRA_FS_SYNC_NOFOLLOW) < 0) {
        return -1;
    }

    return 0;

fail_fd:
    (void)kira_fs_close_retry(fd);
    (void)unlink(tmp_path);
    errno = saved;
    return -1;
}

int kira_fs_symlink_swap_atomic(const char *dir_path, const char *name,
                                const char *target, unsigned int flags)
{
    if (kira_fs_validate_path_common(dir_path) < 0 ||
        name == NULL || name[0] == '\0' ||
        target == NULL || target[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    if (strchr(name, '/') != NULL ||
        strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0) {
        errno = EINVAL;
        return -1;
    }

    int dirfd = kira_fs_open_dir_fd(dir_path, (flags & KIRA_FS_SYNC_NOFOLLOW) != 0);
    if (dirfd < 0) {
        return -1;
    }

    pid_t pid = getpid();
    char tmp_name[128];
    int created = 0;

    for (int attempt = 0; attempt < KIRA_FS_TMP_RETRIES; attempt++) {
        uint64_t seq = atomic_fetch_add_explicit(&g_kira_fs_tmp_seq, 1U,
                                                 memory_order_relaxed) + 1U;
        int n = snprintf(tmp_name, sizeof(tmp_name), ".tmp.%ld.%llu",
                         (long)pid, (unsigned long long)seq);
        if (n < 0 || (size_t)n >= sizeof(tmp_name)) {
            (void)kira_fs_close_retry(dirfd);
            errno = ENAMETOOLONG;
            return -1;
        }

        if (symlinkat(target, dirfd, tmp_name) == 0) {
            created = 1;
            break;
        }
        if (errno != EEXIST) {
            int saved = errno;
            (void)kira_fs_close_retry(dirfd);
            errno = saved;
            return -1;
        }
    }

    if (!created) {
        (void)kira_fs_close_retry(dirfd);
        errno = EEXIST;
        return -1;
    }

    if (renameat(dirfd, tmp_name, dirfd, name) < 0) {
        int saved = errno;
        (void)unlinkat(dirfd, tmp_name, 0);
        (void)kira_fs_close_retry(dirfd);
        errno = saved;
        return -1;
    }

    int rc = kira_fs_sync_dir_fd(dirfd);
    int saved = errno;
    (void)kira_fs_close_retry(dirfd);
    if (rc < 0) {
        errno = saved;
        return -1;
    }
    return 0;
}

static int kira_fs_try_hardlink_atomic(const char *src_path,
                                       const char *dst_path,
                                       const char *parent_dir,
                                       unsigned int flags)
{
    int link_flags = (flags & KIRA_FS_SYNC_NOFOLLOW) ? 0 : AT_SYMLINK_FOLLOW;

    if (flags & KIRA_FS_WRITE_EXCL) {
        if (linkat(AT_FDCWD, src_path, AT_FDCWD, dst_path, link_flags) == 0) {
            return 0;
        }
        return -1;
    }

    pid_t pid = getpid();
    char tmp_path[PATH_MAX];

    for (int attempt = 0; attempt < KIRA_FS_TMP_RETRIES; attempt++) {
        uint64_t seq = atomic_fetch_add_explicit(&g_kira_fs_tmp_seq, 1U,
                                                 memory_order_relaxed) + 1U;
        int n;
        if (strcmp(parent_dir, "/") == 0) {
            n = snprintf(tmp_path, sizeof(tmp_path), "/.tmp.%ld.%llu",
                         (long)pid, (unsigned long long)seq);
        } else {
            n = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp.%ld.%llu",
                         parent_dir, (long)pid, (unsigned long long)seq);
        }
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            errno = ENAMETOOLONG;
            return -1;
        }

        if (linkat(AT_FDCWD, src_path, AT_FDCWD, tmp_path, link_flags) == 0) {
            if (rename(tmp_path, dst_path) == 0) {
                return 0;
            }
            int saved = errno;
            (void)unlink(tmp_path);
            errno = saved;
            return -1;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }

    errno = EEXIST;
    return -1;
}

int kira_fs_clone_or_copy_atomic(const char *src_path, const char *dst_path,
                                 mode_t mode, unsigned int flags, int *out_method)
{
    if (kira_fs_validate_path_common(src_path) < 0 ||
        kira_fs_validate_file_path(dst_path) < 0) {
        return -1;
    }
    if (kira_fs_check_target_nofollow(dst_path, 0) < 0) {
        return -1;
    }

    char parent[PATH_MAX];
    if (kira_fs_extract_parent_dir(dst_path, parent, sizeof(parent)) < 0) {
        return -1;
    }

    int src_oflags = O_RDONLY | O_CLOEXEC;
    if (flags & KIRA_FS_SYNC_NOFOLLOW) {
        src_oflags |= O_NOFOLLOW;
    }

    int src_fd;
    do {
        src_fd = open(src_path, src_oflags);
    } while (src_fd < 0 && errno == EINTR);

    if (src_fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(src_fd, &st) < 0) {
        int saved = errno;
        (void)kira_fs_close_retry(src_fd);
        errno = saved;
        return -1;
    }

    if (!S_ISREG(st.st_mode)) {
        (void)kira_fs_close_retry(src_fd);
        errno = EINVAL;
        return -1;
    }

    mode_t eff_mode = (mode != 0) ? (mode & 07777) : (st.st_mode & 07777);

    char tmp_path[PATH_MAX];
    int dst_fd = -1;
    int method = KIRA_FS_METHOD_COPY;
    int saved = 0;

#ifdef FICLONE
    dst_fd = kira_fs_open_sibling_tmp(parent, tmp_path, sizeof(tmp_path));
    if (dst_fd < 0) {
        saved = errno;
        (void)kira_fs_close_retry(src_fd);
        errno = saved;
        return -1;
    }

    if (ioctl(dst_fd, FICLONE, src_fd) == 0) {
        method = KIRA_FS_METHOD_FICLONE;
        goto finalize_dst_fd;
    }

    /* FICLONE not supported or failed: if hardlink fallback is allowed, try it */
    if (flags & KIRA_FS_CLONE_ALLOW_LINK) {
        (void)kira_fs_close_retry(dst_fd);
        (void)unlink(tmp_path);
        dst_fd = -1;
    }
#endif

    if (flags & KIRA_FS_CLONE_ALLOW_LINK) {
        if (kira_fs_try_hardlink_atomic(src_path, dst_path, parent, flags) == 0) {
            (void)kira_fs_close_retry(src_fd);
            if (kira_fs_sync_parent_dir(dst_path, flags & KIRA_FS_SYNC_NOFOLLOW) < 0) {
                return -1;
            }
            if (out_method != NULL) {
                *out_method = KIRA_FS_METHOD_HARDLINK;
            }
            return 0;
        }
        /* Preserve hard EXCL collision rather than falling back to copy */
        if ((flags & KIRA_FS_WRITE_EXCL) && errno == EEXIST) {
            saved = errno;
            (void)kira_fs_close_retry(src_fd);
            errno = saved;
            return -1;
        }
    }

    /* Buffered copy fallback */
    if (dst_fd < 0) {
        dst_fd = kira_fs_open_sibling_tmp(parent, tmp_path, sizeof(tmp_path));
        if (dst_fd < 0) {
            saved = errno;
            (void)kira_fs_close_retry(src_fd);
            errno = saved;
            return -1;
        }
    }

    uint8_t *buf = (uint8_t *)malloc(KIRA_FS_COPY_BUFSZ);
    if (buf == NULL) {
        saved = ENOMEM;
        goto fail_both;
    }
    for (;;) {
        ssize_t r = read(src_fd, buf, KIRA_FS_COPY_BUFSZ);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            saved = errno;
            free(buf);
            goto fail_both;
        }
        if (r == 0) {
            break;
        }
        if (kira_fs_write_all(dst_fd, buf, (size_t)r) < 0) {
            saved = errno;
            free(buf);
            goto fail_both;
        }
    }
    free(buf);

    method = KIRA_FS_METHOD_COPY;

#ifdef FICLONE
finalize_dst_fd:
#endif
    if (fchmod(dst_fd, eff_mode) < 0) {
        saved = errno;
        goto fail_both;
    }

    if (kira_fs_sync_fd(dst_fd) < 0) {
        saved = errno;
        goto fail_both;
    }

    if (kira_fs_close_retry(dst_fd) < 0) {
        saved = errno;
        dst_fd = -1;
        (void)unlink(tmp_path);
        (void)kira_fs_close_retry(src_fd);
        errno = saved;
        return -1;
    }
    dst_fd = -1;

    (void)kira_fs_close_retry(src_fd);
    src_fd = -1;

    if (kira_fs_publish_tmp(tmp_path, dst_path, flags) < 0) {
        return -1;
    }

    if (kira_fs_sync_parent_dir(dst_path, flags & KIRA_FS_SYNC_NOFOLLOW) < 0) {
        return -1;
    }

    if (out_method != NULL) {
        *out_method = method;
    }
    return 0;

fail_both:
    if (dst_fd >= 0) {
        (void)kira_fs_close_retry(dst_fd);
        (void)unlink(tmp_path);
    }
    if (src_fd >= 0) {
        (void)kira_fs_close_retry(src_fd);
    }
    errno = saved;
    return -1;
}

static int kira_fs_renameat2_exchange(const char *path_a, const char *path_b)
{
#if defined(__linux__) && defined(__GLIBC__) && \
    (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 28))
    if (renameat2(AT_FDCWD, path_a, AT_FDCWD, path_b, RENAME_EXCHANGE) == 0) {
        return 0;
    }
    int err = errno;
    if (err == ENOSYS) {
        errno = ENOSYS;
        return -ENOSYS;
    }
    if (err == EXDEV) {
        errno = EXDEV;
        return -EXDEV;
    }
    errno = err;
    return -err;
#elif defined(__linux__) && defined(SYS_renameat2)
    if (syscall(SYS_renameat2, AT_FDCWD, path_a, AT_FDCWD, path_b,
                (unsigned int)RENAME_EXCHANGE) == 0) {
        return 0;
    }
    int err = errno;
    if (err == ENOSYS) {
        errno = ENOSYS;
        return -ENOSYS;
    }
    if (err == EXDEV) {
        errno = EXDEV;
        return -EXDEV;
    }
    errno = err;
    return -err;
#else
    (void)path_a;
    (void)path_b;
    errno = ENOSYS;
    return -ENOSYS;
#endif
}

int kira_fs_atomic_exchange(const char *path_a, const char *path_b)
{
    if (kira_fs_validate_file_path(path_a) < 0) {
        return -errno;
    }
    if (kira_fs_validate_file_path(path_b) < 0) {
        return -errno;
    }

    char parent_a[PATH_MAX];
    char parent_b[PATH_MAX];
    if (kira_fs_extract_parent_dir(path_a, parent_a, sizeof(parent_a)) < 0) {
        return -errno;
    }
    if (kira_fs_extract_parent_dir(path_b, parent_b, sizeof(parent_b)) < 0) {
        return -errno;
    }

    /* Open parent directories upfront with O_NOFOLLOW | O_CLOEXEC */
    int dirfd_a = kira_fs_open_dir_fd(parent_a, 1);
    if (dirfd_a < 0) {
        return -errno;
    }

    int dirfd_b = -1;
    if (strcmp(parent_a, parent_b) != 0) {
        dirfd_b = kira_fs_open_dir_fd(parent_b, 1);
        if (dirfd_b < 0) {
            int saved = errno;
            (void)kira_fs_close_retry(dirfd_a);
            errno = saved;
            return -saved;
        }
    }

    /* Verify both targets exist and are not symlinks (O_NOFOLLOW | O_CLOEXEC) */
    if (kira_fs_check_target_nofollow(path_a, 1) < 0) {
        int saved = errno;
        if (dirfd_b >= 0) {
            (void)kira_fs_close_retry(dirfd_b);
        }
        (void)kira_fs_close_retry(dirfd_a);
        errno = saved;
        return -saved;
    }
    if (kira_fs_check_target_nofollow(path_b, 1) < 0) {
        int saved = errno;
        if (dirfd_b >= 0) {
            (void)kira_fs_close_retry(dirfd_b);
        }
        (void)kira_fs_close_retry(dirfd_a);
        errno = saved;
        return -saved;
    }

    int rc = kira_fs_renameat2_exchange(path_a, path_b);
    if (rc < 0) {
        int saved = -rc;
        if (dirfd_b >= 0) {
            (void)kira_fs_close_retry(dirfd_b);
        }
        (void)kira_fs_close_retry(dirfd_a);
        errno = saved;
        return rc;
    }

    int sync_err = 0;
    if (kira_fs_sync_dir_fd(dirfd_a) < 0) {
        sync_err = errno;
    }
    if (dirfd_b >= 0) {
        if (kira_fs_sync_dir_fd(dirfd_b) < 0 && sync_err == 0) {
            sync_err = errno;
        }
        (void)kira_fs_close_retry(dirfd_b);
    }
    (void)kira_fs_close_retry(dirfd_a);

    if (sync_err != 0) {
        errno = sync_err;
        return -sync_err;
    }
    return 0;
}

/* =========================================================================
 * RFC-W23-T1 N19 KiraTxConfig — 2-Barrier Atomic State Commit w/ External
 * Monotonic Epoch Floor
 * ========================================================================= */

uint32_t kira_tx_crc32c(const void *data, size_t len)
{
    if (data == NULL || len == 0U) {
        return 0U;
    }

    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (int b = 0; b < 8; b++) {
            uint32_t poly = (crc & 1U) ? 0x82F63B78U : 0U;
            crc = (crc >> 1) ^ poly;
        }
    }
    return ~crc;
}

static inline uint32_t kira_tx_rotr32(uint32_t x, unsigned int n)
{
    return (x >> n) | (x << (32U - n));
}

static void kira_tx_sha256_compress(uint32_t state[8], const uint8_t block[64])
{
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };

    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = kira_tx_rotr32(w[i - 15], 7U) ^
                      kira_tx_rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3);
        uint32_t s1 = kira_tx_rotr32(w[i - 2], 17U) ^
                      kira_tx_rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = kira_tx_rotr32(e, 6U) ^ kira_tx_rotr32(e, 11U) ^
                      kira_tx_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = kira_tx_rotr32(a, 2U) ^ kira_tx_rotr32(a, 13U) ^
                      kira_tx_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static void kira_tx_sha256(const void *data, size_t len, uint8_t out_digest[32])
{
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };

    const uint8_t *p = (const uint8_t *)data;
    size_t offset = 0;

    while (len - offset >= 64U) {
        kira_tx_sha256_compress(state, p + offset);
        offset += 64U;
    }

    uint8_t tail[64];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - offset;
    if (rem > 0U && p != NULL) {
        memcpy(tail, p + offset, rem);
    }
    tail[rem] = 0x80U;

    if (rem >= 56U) {
        kira_tx_sha256_compress(state, tail);
        memset(tail, 0, sizeof(tail));
    }

    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        tail[56 + i] = (uint8_t)(bit_len >> (56 - i * 8));
    }
    kira_tx_sha256_compress(state, tail);

    for (int i = 0; i < 8; i++) {
        out_digest[i * 4]     = (uint8_t)(state[i] >> 24);
        out_digest[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        out_digest[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        out_digest[i * 4 + 3] = (uint8_t)(state[i]);
    }
}

static int kira_tx_read_exact(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t remaining = len;

    while (remaining > 0U) {
        ssize_t r = read(fd, p, remaining);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (r == 0) {
            errno = EBADMSG;
            return -EBADMSG;
        }
        p += (size_t)r;
        remaining -= (size_t)r;
    }
    return 0;
}

int kira_tx_commit(const char *target_path, const void *payload, size_t len,
                   uint64_t epoch_u64, uint64_t min_floor)
{
    if (kira_fs_validate_file_path(target_path) < 0) {
        return -errno;
    }
    if (len > KIRA_TX_MAX_PAYLOAD || (len > 0U && payload == NULL)) {
        errno = EINVAL;
        return -EINVAL;
    }
    if (epoch_u64 < min_floor) {
        errno = ESTALE;
        return -ESTALE;
    }
    if (kira_fs_check_target_nofollow(target_path, 0) < 0) {
        return -errno;
    }

    char parent[PATH_MAX];
    if (kira_fs_extract_parent_dir(target_path, parent, sizeof(parent)) < 0) {
        return -errno;
    }

    int dirfd = kira_fs_open_dir_fd(parent, 1);
    if (dirfd < 0) {
        return -errno;
    }

    kira_tx_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = KIRA_TX_MAGIC;
    hdr.flags = 0U;
    hdr.epoch_u64 = epoch_u64;
    hdr.len = (uint32_t)len;
    hdr.crc32c_hdr = 0U;
    kira_tx_sha256(payload, len, hdr.sha256);
    hdr.crc32c_hdr = kira_tx_crc32c(&hdr, sizeof(hdr));

    char tmp_path[PATH_MAX];
    int fd = kira_fs_open_sibling_tmp(parent, tmp_path, sizeof(tmp_path));
    if (fd < 0) {
        int saved = errno;
        (void)kira_fs_close_retry(dirfd);
        errno = saved;
        return -saved;
    }

    int saved = 0;

    if (kira_fs_write_all(fd, &hdr, sizeof(hdr)) < 0) {
        saved = errno;
        goto fail_fd;
    }
    if (len > 0U && kira_fs_write_all(fd, payload, len) < 0) {
        saved = errno;
        goto fail_fd;
    }

    /* Barrier 1: persist temp file data & metadata before rename */
    if (kira_fs_sync_fd(fd) < 0) {
        saved = errno;
        goto fail_fd;
    }

    if (kira_fs_close_retry(fd) < 0) {
        saved = errno;
        fd = -1;
        (void)unlink(tmp_path);
        (void)kira_fs_close_retry(dirfd);
        errno = saved;
        return -saved;
    }
    fd = -1;

    /* Atomic swap over target_path */
    if (rename(tmp_path, target_path) < 0) {
        saved = errno;
        (void)unlink(tmp_path);
        (void)kira_fs_close_retry(dirfd);
        errno = saved;
        return -saved;
    }

    /* Barrier 2: persist parent directory entry */
    if (kira_fs_sync_dir_fd(dirfd) < 0) {
        saved = errno;
        (void)kira_fs_close_retry(dirfd);
        errno = saved;
        return -saved;
    }

    (void)kira_fs_close_retry(dirfd);
    return 0;

fail_fd:
    (void)kira_fs_close_retry(fd);
    (void)unlink(tmp_path);
    (void)kira_fs_close_retry(dirfd);
    errno = saved;
    return -saved;
}

int kira_tx_load(const char *target_path, void *out_buf, size_t out_cap,
                 size_t *out_len, uint64_t min_floor, uint64_t *out_epoch)
{
    if (kira_fs_validate_file_path(target_path) < 0) {
        return -errno;
    }

    int fd;
    do {
        fd = open(target_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        return -errno;
    }

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int saved = errno;
        (void)kira_fs_close_retry(fd);
        errno = saved;
        return -saved;
    }

    if (!S_ISREG(st.st_mode)) {
        (void)kira_fs_close_retry(fd);
        errno = EINVAL;
        return -EINVAL;
    }

    if (st.st_size < (off_t)sizeof(kira_tx_hdr_t) ||
        (uint64_t)st.st_size > (uint64_t)sizeof(kira_tx_hdr_t) + (uint64_t)KIRA_TX_MAX_PAYLOAD) {
        (void)kira_fs_close_retry(fd);
        errno = EBADMSG;
        return -EBADMSG;
    }

    kira_tx_hdr_t hdr;
    int rc = kira_tx_read_exact(fd, &hdr, sizeof(hdr));
    if (rc < 0) {
        int saved = -rc;
        (void)kira_fs_close_retry(fd);
        errno = saved;
        return rc;
    }

    if (hdr.magic != KIRA_TX_MAGIC || hdr.len > KIRA_TX_MAX_PAYLOAD) {
        (void)kira_fs_close_retry(fd);
        errno = EBADMSG;
        return -EBADMSG;
    }

    if ((uint64_t)st.st_size != (uint64_t)sizeof(kira_tx_hdr_t) + (uint64_t)hdr.len) {
        (void)kira_fs_close_retry(fd);
        errno = EBADMSG;
        return -EBADMSG;
    }

    kira_tx_hdr_t hdr_chk = hdr;
    hdr_chk.crc32c_hdr = 0U;
    if (kira_tx_crc32c(&hdr_chk, sizeof(hdr_chk)) != hdr.crc32c_hdr) {
        (void)kira_fs_close_retry(fd);
        errno = EBADMSG;
        return -EBADMSG;
    }

    if (hdr.epoch_u64 < min_floor) {
        (void)kira_fs_close_retry(fd);
        errno = ESTALE;
        return -ESTALE;
    }

    if (hdr.len > 0U) {
        if (out_buf == NULL) {
            (void)kira_fs_close_retry(fd);
            errno = EINVAL;
            return -EINVAL;
        }
        if (out_cap < (size_t)hdr.len) {
            (void)kira_fs_close_retry(fd);
            errno = ENOBUFS;
            return -ENOBUFS;
        }
        rc = kira_tx_read_exact(fd, out_buf, (size_t)hdr.len);
        if (rc < 0) {
            memset(out_buf, 0, (size_t)hdr.len);
            int saved = -rc;
            (void)kira_fs_close_retry(fd);
            errno = saved;
            return rc;
        }
    }

    /* Ensure no unexpected trailing bytes appeared during read */
    uint8_t extra = 0;
    ssize_t tail_r;
    do {
        tail_r = read(fd, &extra, 1U);
    } while (tail_r < 0 && errno == EINTR);

    (void)kira_fs_close_retry(fd);

    if (tail_r != 0) {
        if (hdr.len > 0U) {
            memset(out_buf, 0, (size_t)hdr.len);
        }
        errno = EBADMSG;
        return -EBADMSG;
    }

    uint8_t digest[32];
    kira_tx_sha256((hdr.len > 0U) ? out_buf : NULL, (size_t)hdr.len, digest);

    uint8_t diff = 0U;
    for (size_t i = 0; i < 32U; i++) {
        diff |= (uint8_t)(digest[i] ^ hdr.sha256[i]);
    }
    if (diff != 0U) {
        if (hdr.len > 0U) {
            memset(out_buf, 0, (size_t)hdr.len);
        }
        errno = EBADMSG;
        return -EBADMSG;
    }

    if (out_len != NULL) {
        *out_len = (size_t)hdr.len;
    }
    if (out_epoch != NULL) {
        *out_epoch = hdr.epoch_u64;
    }
    return 0;
}

/* =========================================================================
 * RFC-W30-T1 N71 Kira-ObjPin — Trimmed Inode/Content-Pinned Identity
 * 0 B BSS, 0 B heap, no global ring.
 * ========================================================================= */

#ifndef AT_HANDLE_FID
#define AT_HANDLE_FID 0x200
#endif

#define KIRA_OBJPIN_HEAL_MAX_CANDS 8U
#define KIRA_OBJPIN_HEAL_MAX_SIZE  65536U

#ifdef __linux__
struct kira_objpin_dirent64 {
    uint64_t       d_ino;
    int64_t        d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char           d_name[];
};
#endif

static uint64_t kira_objpin_fnv1a64(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int kira_objpin_sha256_fd(int fd, uint8_t out_digest[32])
{
    uint32_t state[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    uint8_t buf[4096], blk[64];
    size_t blk_len = 0U;
    uint64_t total = 0ULL;
    off_t off = 0;

    for (;;) {
        ssize_t n;
        do {
            n = pread(fd, buf, sizeof(buf), off);
        } while (n < 0 && errno == EINTR);
        if (n < 0) return -errno;
        if (n == 0) break;
        off += n;
        total += (uint64_t)n;
        size_t pos = 0U, un = (size_t)n;
        while (pos < un) {
            if (blk_len == 0U && un - pos >= 64U) {
                kira_tx_sha256_compress(state, buf + pos);
                pos += 64U;
            } else {
                size_t take = 64U - blk_len;
                if (take > un - pos) take = un - pos;
                memcpy(blk + blk_len, buf + pos, take);
                blk_len += take;
                pos += take;
                if (blk_len == 64U) {
                    kira_tx_sha256_compress(state, blk);
                    blk_len = 0U;
                }
            }
        }
    }

    memset(blk + blk_len, 0, 64U - blk_len);
    blk[blk_len] = 0x80U;
    if (blk_len >= 56U) {
        kira_tx_sha256_compress(state, blk);
        memset(blk, 0, 64U);
    }
    uint64_t bits = total * 8ULL;
    for (int i = 0; i < 8; i++) {
        blk[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    }
    kira_tx_sha256_compress(state, blk);
    for (int i = 0; i < 8; i++) {
        out_digest[i * 4]     = (uint8_t)(state[i] >> 24);
        out_digest[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        out_digest[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        out_digest[i * 4 + 3] = (uint8_t)(state[i]);
    }
    return 0;
}

static int kira_objpin_stat_fd(int fd, kira_objpin_t *meta)
{
    memset(meta, 0, sizeof(*meta));
#if defined(__linux__) && defined(STATX_BASIC_STATS)
    struct statx stx;
    memset(&stx, 0, sizeof(stx));
    unsigned int mask = STATX_BASIC_STATS | STATX_BTIME;
#ifdef STATX_MNT_ID
    mask |= STATX_MNT_ID;
#endif
    if (statx(fd, "", AT_EMPTY_PATH, mask, &stx) == 0) {
        if (!S_ISREG(stx.stx_mode)) return -EINVAL;
        meta->dev_u64 = (uint64_t)makedev(stx.stx_dev_major, stx.stx_dev_minor);
        meta->ino_u64 = (uint64_t)stx.stx_ino;
        meta->size_u64 = (uint64_t)stx.stx_size;
        if (stx.stx_mask & STATX_BTIME) {
            meta->btime_ns = (uint64_t)stx.stx_btime.tv_sec * 1000000000ULL +
                             (uint64_t)stx.stx_btime.tv_nsec;
            meta->flags |= KIRA_PIN_HAS_BTIME;
        }
#ifdef STATX_MNT_ID
        if (stx.stx_mask & STATX_MNT_ID) {
            meta->mnt_id_u64 = (uint64_t)stx.stx_mnt_id;
            meta->flags |= KIRA_PIN_HAS_MNTID;
        }
#endif
    } else if (errno != ENOSYS && errno != EPERM) {
        return -errno;
    } else
#endif
    {
        struct stat st;
        if (fstat(fd, &st) < 0) return -errno;
        if (!S_ISREG(st.st_mode)) return -EINVAL;
        meta->dev_u64 = (uint64_t)st.st_dev;
        meta->ino_u64 = (uint64_t)st.st_ino;
        meta->size_u64 = (uint64_t)st.st_size;
    }
#if defined(__linux__) && defined(FS_IOC_GETVERSION)
    long gen = 0;
    if (ioctl(fd, FS_IOC_GETVERSION, &gen) == 0) {
        meta->gen_u32 = (uint32_t)gen;
        meta->flags |= KIRA_PIN_HAS_GEN;
    }
#endif
    return 0;
}

int kira_objpin_capture_fd(int fd, kira_objpin_t *out)
{
    if (fd < 0 || out == NULL) {
        errno = EINVAL;
        return -EINVAL;
    }
    int rc = kira_objpin_stat_fd(fd, out);
    if (rc < 0) {
        errno = -rc;
        return rc;
    }
#ifdef __linux__
    union {
        struct file_handle fh;
        uint8_t raw[sizeof(struct file_handle) + 128U];
    } u;
    memset(&u, 0, sizeof(u));
    u.fh.handle_bytes = 128U;
    int mnt_id = 0;
    if (name_to_handle_at(fd, "", &u.fh, &mnt_id,
                          AT_EMPTY_PATH | AT_HANDLE_FID) == 0) {
        size_t hlen = u.fh.handle_bytes <= 128U ? u.fh.handle_bytes : 128U;
        uint64_t h = kira_objpin_fnv1a64(&u.fh.handle_type, sizeof(u.fh.handle_type));
        h ^= kira_objpin_fnv1a64(u.fh.f_handle, hlen) * 1099511628211ULL;
        out->fid_hash64 = h;
        out->flags |= KIRA_PIN_HAS_FID;
    }
#endif
    rc = kira_objpin_sha256_fd(fd, out->sha256);
    if (rc < 0) {
        memset(out, 0, sizeof(*out));
        errno = -rc;
        return rc;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        out->pinned_at_ns = (uint64_t)ts.tv_sec * 1000000000ULL +
                            (uint64_t)ts.tv_nsec;
    }
    return 0;
}

int kira_objpin_verify_fd(int fd, const kira_objpin_t *pin, uint32_t policy)
{
    if (fd < 0 || pin == NULL) {
        errno = EINVAL;
        return -EINVAL;
    }
    kira_objpin_t cur;
    int rc = kira_objpin_stat_fd(fd, &cur);
    if (rc < 0) {
        errno = -rc;
        return rc;
    }
    if (cur.dev_u64 != pin->dev_u64 || cur.ino_u64 != pin->ino_u64 ||
        cur.size_u64 != pin->size_u64 ||
        ((pin->flags & KIRA_PIN_HAS_GEN) && (cur.flags & KIRA_PIN_HAS_GEN) &&
         cur.gen_u32 != pin->gen_u32)) {
        errno = ESTALE;
        return -ESTALE;
    }
    if (policy & KIRA_PIN_POL_VERIFY_SHA) {
        uint8_t digest[32];
        rc = kira_objpin_sha256_fd(fd, digest);
        if (rc < 0) {
            errno = -rc;
            return rc;
        }
        uint8_t diff = 0U;
        for (size_t i = 0; i < 32U; i++) {
            diff |= (uint8_t)(digest[i] ^ pin->sha256[i]);
        }
        if (diff != 0U) {
            errno = EILSEQ;
            return -EILSEQ;
        }
    }
    return 0;
}

int kira_objpin_open_pinned(int dirfd, const char *rel, const kira_objpin_t *pin,
                            int oflags, uint32_t pol)
{
    if ((dirfd < 0 && dirfd != AT_FDCWD) || rel == NULL || rel[0] == '\0' ||
        rel[0] == '/' || pin == NULL || kira_fs_path_has_dotdot(rel) ||
        (oflags & O_CREAT)) {
        errno = EINVAL;
        return -EINVAL;
    }
    int fd;
    do {
        fd = openat(dirfd, rel, oflags | O_NOFOLLOW | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -errno;
    int rc = kira_objpin_verify_fd(fd, pin, pol);
    if (rc < 0) {
        int saved = -rc;
        (void)kira_fs_close_retry(fd);
        errno = saved;
        return rc;
    }
    return fd;
}

int kira_objpin_heal_in_dir(int dirfd, const kira_objpin_t *pin,
                            uint32_t max_entries, char *out_name,
                            size_t out_cap, int *out_fd)
{
    if ((dirfd < 0 && dirfd != AT_FDCWD) || pin == NULL ||
        out_name == NULL || out_cap == 0U || out_fd == NULL) {
        errno = EINVAL;
        return -EINVAL;
    }
    *out_fd = -1;
    out_name[0] = '\0';
    if (max_entries == 0U) max_entries = 4096U;

#ifndef __linux__
    errno = ENOSYS;
    return -ENOSYS;
#else
    int scan_fd = openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan_fd < 0) return -errno;

    uint8_t dbuf[2048];
    uint32_t seen = 0U;

    /* Pass 1: exact (dev, ino[, gen]) match, checking DT_UNKNOWN too */
    while (seen < max_entries) {
        long nread = syscall(SYS_getdents64, scan_fd, dbuf, sizeof(dbuf));
        if (nread < 0) {
            int err = errno;
            (void)kira_fs_close_retry(scan_fd);
            errno = err;
            return -err;
        }
        if (nread == 0) break;
        for (long bpos = 0; bpos < nread && seen < max_entries; ) {
            const struct kira_objpin_dirent64 *d =
                (const struct kira_objpin_dirent64 *)(dbuf + bpos);
            bpos += d->d_reclen;
            if (strcmp(d->d_name, ".") == 0 || strcmp(d->d_name, "..") == 0) continue;
            seen++;
            if (d->d_type != DT_REG && d->d_type != DT_UNKNOWN) continue;
            int cfd = openat(dirfd, d->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (cfd < 0) continue;
            kira_objpin_t st;
            if (kira_objpin_stat_fd(cfd, &st) == 0 &&
                st.dev_u64 == pin->dev_u64 && st.ino_u64 == pin->ino_u64 &&
                !((pin->flags & KIRA_PIN_HAS_GEN) && (st.flags & KIRA_PIN_HAS_GEN) &&
                  st.gen_u32 != pin->gen_u32)) {
                size_t nlen = strlen(d->d_name);
                (void)kira_fs_close_retry(scan_fd);
                if (nlen + 1U > out_cap) {
                    (void)kira_fs_close_retry(cfd);
                    errno = ENAMETOOLONG;
                    return -ENAMETOOLONG;
                }
                memcpy(out_name, d->d_name, nlen + 1U);
                *out_fd = cfd;
                return 0;
            }
            (void)kira_fs_close_retry(cfd);
        }
    }

    /* Pass 2: hash healing when enabled, bounded to 8 candidates <= 64 KiB */
    if ((pin->flags & KIRA_PIN_POL_HEAL_HASH) &&
        pin->size_u64 <= KIRA_OBJPIN_HEAL_MAX_SIZE &&
        lseek(scan_fd, 0, SEEK_SET) == 0) {
        uint32_t checked = 0U, matches = 0U;
        int match_fd = -1;
        char match_name[NAME_MAX + 1];
        match_name[0] = '\0';
        seen = 0U;

        while (seen < max_entries && checked < KIRA_OBJPIN_HEAL_MAX_CANDS) {
            long nread = syscall(SYS_getdents64, scan_fd, dbuf, sizeof(dbuf));
            if (nread <= 0) break;
            for (long bpos = 0; bpos < nread && seen < max_entries &&
                 checked < KIRA_OBJPIN_HEAL_MAX_CANDS; ) {
                const struct kira_objpin_dirent64 *d =
                    (const struct kira_objpin_dirent64 *)(dbuf + bpos);
                bpos += d->d_reclen;
                if (strcmp(d->d_name, ".") == 0 || strcmp(d->d_name, "..") == 0) continue;
                seen++;
                if (d->d_type != DT_REG && d->d_type != DT_UNKNOWN) continue;
                int cfd = openat(dirfd, d->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (cfd < 0) continue;
                kira_objpin_t st;
                uint8_t digest[32];
                if (kira_objpin_stat_fd(cfd, &st) == 0 &&
                    st.size_u64 == pin->size_u64) {
                    checked++;
                    if (kira_objpin_sha256_fd(cfd, digest) == 0) {
                        uint8_t diff = 0U;
                        for (size_t i = 0; i < 32U; i++) {
                            diff |= (uint8_t)(digest[i] ^ pin->sha256[i]);
                        }
                        if (diff == 0U) {
                            matches++;
                            if (matches >= 2U) {
                                (void)kira_fs_close_retry(cfd);
                                if (match_fd >= 0) (void)kira_fs_close_retry(match_fd);
                                (void)kira_fs_close_retry(scan_fd);
                                errno = EEXIST;
                                return -EEXIST;
                            }
                            size_t nlen = strlen(d->d_name);
                            if (nlen <= NAME_MAX) {
                                memcpy(match_name, d->d_name, nlen + 1U);
                                match_fd = cfd;
                                cfd = -1;
                            }
                        }
                    }
                }
                if (cfd >= 0) (void)kira_fs_close_retry(cfd);
            }
        }
        if (matches == 1U && match_fd >= 0) {
            size_t nlen = strlen(match_name);
            (void)kira_fs_close_retry(scan_fd);
            if (nlen + 1U > out_cap) {
                (void)kira_fs_close_retry(match_fd);
                errno = ENAMETOOLONG;
                return -ENAMETOOLONG;
            }
            memcpy(out_name, match_name, nlen + 1U);
            *out_fd = match_fd;
            return 0;
        }
        if (match_fd >= 0) (void)kira_fs_close_retry(match_fd);
    }

    (void)kira_fs_close_retry(scan_fd);
    errno = ENOENT;
    return -ENOENT;
#endif
}

int kira_objpin_w30_selftest(void)
{
    char dir[] = "/tmp/kira_objpin_XXXXXX";
    if (mkdtemp(dir) == NULL) return -errno;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        int err = errno;
        (void)rmdir(dir);
        return -err;
    }

    static const char payload[] = "KiraOS-W30-ObjPin-Payload-Test!";
    int fd = openat(dfd, "a.bin", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    int rc = 0;
    if (fd < 0) { rc = -errno; goto cleanup; }
    if (write(fd, payload, sizeof(payload) - 1U) != (ssize_t)(sizeof(payload) - 1U) ||
        lseek(fd, 5, SEEK_SET) != 5) {
        rc = -EIO;
        goto cleanup;
    }

    kira_objpin_t pin;
    if ((rc = kira_objpin_capture_fd(fd, &pin)) < 0) goto cleanup;
    if (lseek(fd, 0, SEEK_CUR) != 5) { rc = -EIO; goto cleanup; }
    if ((rc = kira_objpin_verify_fd(fd, &pin, KIRA_PIN_POL_VERIFY_SHA)) < 0) goto cleanup;

    /* Pinned open + symlink & traversal rejection */
    int pfd = kira_objpin_open_pinned(dfd, "a.bin", &pin, O_RDONLY, KIRA_PIN_POL_VERIFY_SHA);
    if (pfd < 0) { rc = pfd; goto cleanup; }
    (void)kira_fs_close_retry(pfd);
    if (symlinkat("a.bin", dfd, "sym.bin") == 0) {
        if (kira_objpin_open_pinned(dfd, "sym.bin", &pin, O_RDONLY, 0U) != -ELOOP) {
            rc = -EFAULT; goto cleanup;
        }
    }
    if (kira_objpin_open_pinned(dfd, "../a.bin", &pin, O_RDONLY, 0U) != -EINVAL ||
        kira_objpin_open_pinned(dfd, "/etc/hosts", &pin, O_RDONLY, 0U) != -EINVAL) {
        rc = -EFAULT; goto cleanup;
    }

    /* Pass 1 rename healing by (dev, ino) */
    if (renameat(dfd, "a.bin", dfd, "b.bin") < 0) { rc = -errno; goto cleanup; }
    char healed[64];
    int hfd = -1;
    if ((rc = kira_objpin_heal_in_dir(dfd, &pin, 64U, healed, sizeof(healed), &hfd)) < 0 ||
        strcmp(healed, "b.bin") != 0 || hfd < 0) {
        if (hfd >= 0) (void)kira_fs_close_retry(hfd);
        if (rc == 0) rc = -EFAULT;
        goto cleanup;
    }
    (void)kira_fs_close_retry(hfd);

    /* Same-size content tamper -> -EILSEQ */
    if (pwrite(fd, "X", 1U, 0) != 1) { rc = -EIO; goto cleanup; }
    if (kira_objpin_verify_fd(fd, &pin, KIRA_PIN_POL_VERIFY_SHA) != -EILSEQ) {
        rc = -EFAULT; goto cleanup;
    }
    (void)kira_fs_close_retry(fd);
    fd = -1;
    (void)unlinkat(dfd, "b.bin", 0);

    /* Pass 2 hash healing + ambiguity (-EEXIST) */
    int cfd = openat(dfd, "c.bin", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (cfd < 0 || write(cfd, payload, sizeof(payload) - 1U) != (ssize_t)(sizeof(payload) - 1U)) {
        if (cfd >= 0) (void)kira_fs_close_retry(cfd);
        rc = -EIO; goto cleanup;
    }
    (void)kira_fs_close_retry(cfd);
    pin.flags |= KIRA_PIN_POL_HEAL_HASH;
    hfd = -1;
    if ((rc = kira_objpin_heal_in_dir(dfd, &pin, 64U, healed, sizeof(healed), &hfd)) < 0 ||
        strcmp(healed, "c.bin") != 0 || hfd < 0) {
        if (hfd >= 0) (void)kira_fs_close_retry(hfd);
        if (rc == 0) rc = -EFAULT;
        goto cleanup;
    }
    (void)kira_fs_close_retry(hfd);

    int cfd2 = openat(dfd, "d.bin", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (cfd2 < 0 || write(cfd2, payload, sizeof(payload) - 1U) != (ssize_t)(sizeof(payload) - 1U)) {
        if (cfd2 >= 0) (void)kira_fs_close_retry(cfd2);
        rc = -EIO; goto cleanup;
    }
    (void)kira_fs_close_retry(cfd2);
    hfd = -1;
    if (kira_objpin_heal_in_dir(dfd, &pin, 64U, healed, sizeof(healed), &hfd) != -EEXIST) {
        if (hfd >= 0) (void)kira_fs_close_retry(hfd);
        rc = -EFAULT;
    }

cleanup:
    if (fd >= 0) (void)kira_fs_close_retry(fd);
    (void)unlinkat(dfd, "a.bin", 0);
    (void)unlinkat(dfd, "b.bin", 0);
    (void)unlinkat(dfd, "c.bin", 0);
    (void)unlinkat(dfd, "d.bin", 0);
    (void)unlinkat(dfd, "sym.bin", 0);
    (void)kira_fs_close_retry(dfd);
    (void)rmdir(dir);
    return rc;
}
