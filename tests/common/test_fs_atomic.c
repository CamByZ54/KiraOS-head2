/*
 * KiraOS v0.1.0-alpha — Unit Tests for kira_fs_atomic
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fs_atomic.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_pass++;                                                         \
        } else {                                                              \
            g_fail++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (errno=%d: %s)\n",              \
                    __FILE__, __LINE__, (msg), errno, strerror(errno));       \
        }                                                                     \
    } while (0)

static void join_path(char *dst, size_t dst_sz, const char *base, const char *suffix)
{
    int n = snprintf(dst, dst_sz, "%s%s", base, suffix);
    if (n < 0 || (size_t)n >= dst_sz) {
        fprintf(stderr, "FATAL: path overflow\n");
        exit(2);
    }
}

static int read_entire_file(const char *path, char *buf, size_t cap, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0;
    while (total < cap) {
        ssize_t r = read(fd, buf + total, cap - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
    }
    close(fd);
    if (out_len) {
        *out_len = total;
    }
    return 0;
}

static int count_tmp_entries(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) {
        return -1;
    }
    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, ".tmp.", 5) == 0) {
            count++;
        }
    }
    closedir(d);
    return count;
}

static void rm_rf_simple(const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (!d) {
        return;
    }
    struct dirent *ent;
    char child[PATH_MAX];
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(child)) {
            continue;
        }
        struct stat st;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_rf_simple(child);
            (void)rmdir(child);
        } else {
            (void)unlink(child);
        }
    }
    closedir(d);
    (void)rmdir(dir_path);
}

static void test_sync_fd(const char *root)
{
    char p[PATH_MAX];
    join_path(p, sizeof(p), root, "/sync_fd_test.bin");

    int fd = open(p, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "open sync_fd_test.bin");
    if (fd >= 0) {
        const char msg[] = "sync-fd-payload";
        CHECK(write(fd, msg, sizeof(msg) - 1) == (ssize_t)(sizeof(msg) - 1),
              "write sync_fd_test.bin");
        CHECK(kira_fs_sync_fd(fd) == 0, "kira_fs_sync_fd succeeds on regular fd");
        close(fd);
    }

    errno = 0;
    CHECK(kira_fs_sync_fd(-1) == -1 && errno == EBADF,
          "kira_fs_sync_fd rejects invalid fd with EBADF");
}

static void test_sync_dir_and_parent(const char *root)
{
    char real_dir[PATH_MAX];
    char link_dir[PATH_MAX];
    char file_in_real[PATH_MAX];
    char file_in_link[PATH_MAX];

    join_path(real_dir, sizeof(real_dir), root, "/real_dir");
    join_path(link_dir, sizeof(link_dir), root, "/link_dir");
    join_path(file_in_real, sizeof(file_in_real), real_dir, "/child.txt");
    join_path(file_in_link, sizeof(file_in_link), link_dir, "/child.txt");

    CHECK(mkdir(real_dir, 0755) == 0, "mkdir real_dir");
    CHECK(symlink(real_dir, link_dir) == 0, "symlink link_dir -> real_dir");

    CHECK(kira_fs_sync_dir(real_dir, 0) == 0, "kira_fs_sync_dir succeeds on real_dir");
    CHECK(kira_fs_sync_dir(real_dir, KIRA_FS_SYNC_NOFOLLOW) == 0,
          "kira_fs_sync_dir NOFOLLOW succeeds on real_dir");

    CHECK(kira_fs_sync_dir(link_dir, 0) == 0,
          "kira_fs_sync_dir follows symlink without NOFOLLOW");

    errno = 0;
    CHECK(kira_fs_sync_dir(link_dir, KIRA_FS_SYNC_NOFOLLOW) == -1 &&
          (errno == ELOOP || errno == ENOTDIR),
          "kira_fs_sync_dir rejects symlink with KIRA_FS_SYNC_NOFOLLOW");

    CHECK(kira_fs_sync_parent_dir(file_in_real, KIRA_FS_SYNC_NOFOLLOW) == 0,
          "kira_fs_sync_parent_dir succeeds on real parent");

    errno = 0;
    CHECK(kira_fs_sync_parent_dir(file_in_link, KIRA_FS_SYNC_NOFOLLOW) == -1 &&
          (errno == ELOOP || errno == ENOTDIR),
          "kira_fs_sync_parent_dir rejects symlinked parent with NOFOLLOW");

    CHECK(kira_fs_sync_parent_dir("relative_file.dat", 0) == 0,
          "kira_fs_sync_parent_dir handles relative filename (.)");

    /* Verify sync_dir on tmpfs (/dev/shm or /tmp) treats EINVAL/EOPNOTSUPP/EROFS as 0 */
    if (access("/dev/shm", R_OK | X_OK) == 0) {
        CHECK(kira_fs_sync_dir("/dev/shm", 0) == 0,
              "kira_fs_sync_dir succeeds on tmpfs (/dev/shm)");
    } else {
        CHECK(kira_fs_sync_dir("/tmp", 0) == 0,
              "kira_fs_sync_dir succeeds on /tmp");
    }

    errno = 0;
    CHECK(kira_fs_sync_dir(NULL, 0) == -1 && errno == EINVAL,
          "kira_fs_sync_dir rejects NULL");
    errno = 0;
    CHECK(kira_fs_sync_dir("", 0) == -1 && errno == EINVAL,
          "kira_fs_sync_dir rejects empty path");

    char dotdot_dir[PATH_MAX];
    join_path(dotdot_dir, sizeof(dotdot_dir), real_dir, "/../real_dir");
    errno = 0;
    CHECK(kira_fs_sync_dir(dotdot_dir, 0) == -1 && errno == EINVAL,
          "kira_fs_sync_dir rejects '..' traversal");
    errno = 0;
    CHECK(kira_fs_sync_parent_dir("../escape.txt", 0) == -1 && errno == EINVAL,
          "kira_fs_sync_parent_dir rejects '..' traversal");
}

static void test_write_atomic(const char *root)
{
    char dir[PATH_MAX];
    char dst[PATH_MAX];
    join_path(dir, sizeof(dir), root, "/write_dir");
    join_path(dst, sizeof(dst), dir, "/config.json");

    CHECK(mkdir(dir, 0755) == 0, "mkdir write_dir");

    const char *v1 = "{\"version\":\"0.1.0-alpha\",\"seq\":1}\n";
    CHECK(kira_fs_write_atomic(dst, v1, strlen(v1), 0640, 0) == 0,
          "kira_fs_write_atomic initial write");

    char buf[256];
    size_t n = 0;
    CHECK(read_entire_file(dst, buf, sizeof(buf), &n) == 0, "read initial file");
    CHECK(n == strlen(v1) && memcmp(buf, v1, n) == 0, "initial content matches");

    struct stat st1;
    CHECK(stat(dst, &st1) == 0 && (st1.st_mode & 0777) == 0640,
          "initial mode is 0640");
    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files after write");

    /* Atomic overwrite */
    const char *v2 = "{\"version\":\"0.1.0-alpha\",\"seq\":2,\"updated\":true}\n";
    CHECK(kira_fs_write_atomic(dst, v2, strlen(v2), 0600, 0) == 0,
          "kira_fs_write_atomic overwrite");
    CHECK(read_entire_file(dst, buf, sizeof(buf), &n) == 0, "read overwritten file");
    CHECK(n == strlen(v2) && memcmp(buf, v2, n) == 0, "overwritten content matches");

    struct stat st2;
    CHECK(stat(dst, &st2) == 0 && (st2.st_mode & 0777) == 0600,
          "overwritten mode is 0600");
    CHECK(st2.st_ino != st1.st_ino, "atomic overwrite replaced inode via rename");

    /* EXCL collision */
    const char *v3 = "should-not-overwrite";
    errno = 0;
    CHECK(kira_fs_write_atomic(dst, v3, strlen(v3), 0600, KIRA_FS_WRITE_EXCL) == -1 &&
          errno == EEXIST,
          "kira_fs_write_atomic EXCL fails with EEXIST on collision");
    CHECK(read_entire_file(dst, buf, sizeof(buf), &n) == 0, "read file after EXCL collision");
    CHECK(n == strlen(v2) && memcmp(buf, v2, n) == 0,
          "existing file preserved after EXCL collision");
    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files after EXCL collision");

    /* EXCL creation on brand new file */
    char excl_new[PATH_MAX];
    join_path(excl_new, sizeof(excl_new), dir, "/exclusive_new.dat");
    CHECK(kira_fs_write_atomic(excl_new, v3, strlen(v3), 0644, KIRA_FS_WRITE_EXCL) == 0,
          "kira_fs_write_atomic EXCL succeeds on new file");
    CHECK(read_entire_file(excl_new, buf, sizeof(buf), &n) == 0 &&
          n == strlen(v3) && memcmp(buf, v3, n) == 0,
          "EXCL new file content matches");
    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files after EXCL create");

    /* Zero-byte atomic write */
    char empty_file[PATH_MAX];
    join_path(empty_file, sizeof(empty_file), dir, "/empty.dat");
    CHECK(kira_fs_write_atomic(empty_file, NULL, 0, 0644, 0) == 0,
          "kira_fs_write_atomic allows 0-byte write with NULL data");

    /* Invalid args & hardening */
    errno = 0;
    CHECK(kira_fs_write_atomic(empty_file, NULL, 10, 0644, 0) == -1 && errno == EINVAL,
          "kira_fs_write_atomic rejects NULL data with len > 0");
    errno = 0;
    CHECK(kira_fs_write_atomic("", "x", 1, 0644, 0) == -1 && errno == EINVAL,
          "kira_fs_write_atomic rejects empty path");
    char dir_slash[PATH_MAX];
    join_path(dir_slash, sizeof(dir_slash), dir, "/");
    errno = 0;
    CHECK(kira_fs_write_atomic(dir_slash, "x", 1, 0644, 0) == -1 && errno == EISDIR,
          "kira_fs_write_atomic rejects trailing slash");

    char dotdot_dst[PATH_MAX];
    join_path(dotdot_dst, sizeof(dotdot_dst), dir, "/../escape.json");
    errno = 0;
    CHECK(kira_fs_write_atomic(dotdot_dst, "x", 1, 0644, 0) == -1 && errno == EINVAL,
          "kira_fs_write_atomic rejects '..' traversal");

    /* Symlink target rejection (O_NOFOLLOW | O_CLOEXEC) */
    char sym_dst[PATH_MAX];
    join_path(sym_dst, sizeof(sym_dst), dir, "/sym_target.json");
    CHECK(symlink(dst, sym_dst) == 0, "symlink sym_target.json -> config.json");
    errno = 0;
    CHECK(kira_fs_write_atomic(sym_dst, "overwrite", 9, 0644, 0) == -1 &&
          errno == ELOOP,
          "kira_fs_write_atomic rejects symlink target with ELOOP");
    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files after symlink target rejection");
}

static void test_symlink_swap_atomic(const char *root)
{
    char dir[PATH_MAX];
    char link_dir[PATH_MAX];
    char sym_path[PATH_MAX];
    join_path(dir, sizeof(dir), root, "/sym_dir");
    join_path(link_dir, sizeof(link_dir), root, "/sym_dir_link");
    join_path(sym_path, sizeof(sym_path), dir, "/current");

    CHECK(mkdir(dir, 0755) == 0, "mkdir sym_dir");
    CHECK(symlink(dir, link_dir) == 0, "symlink sym_dir_link -> sym_dir");

    CHECK(kira_fs_symlink_swap_atomic(dir, "current", "release-0.1.0-alpha-1",
                                      KIRA_FS_SYNC_NOFOLLOW) == 0,
          "symlink_swap_atomic initial create");

    char target[256];
    ssize_t len = readlink(sym_path, target, sizeof(target) - 1);
    CHECK(len > 0, "readlink initial current");
    if (len > 0) {
        target[len] = '\0';
        CHECK(strcmp(target, "release-0.1.0-alpha-1") == 0,
              "initial symlink target matches");
    }

    CHECK(kira_fs_symlink_swap_atomic(dir, "current", "release-0.1.0-alpha-2",
                                      KIRA_FS_SYNC_NOFOLLOW) == 0,
          "symlink_swap_atomic atomic swap");

    len = readlink(sym_path, target, sizeof(target) - 1);
    CHECK(len > 0, "readlink swapped current");
    if (len > 0) {
        target[len] = '\0';
        CHECK(strcmp(target, "release-0.1.0-alpha-2") == 0,
              "swapped symlink target matches");
    }
    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp symlinks after swap");

    /* NOFOLLOW rejection on symlinked dir_path */
    errno = 0;
    CHECK(kira_fs_symlink_swap_atomic(link_dir, "current", "release-3",
                                      KIRA_FS_SYNC_NOFOLLOW) == -1 &&
          (errno == ELOOP || errno == ENOTDIR),
          "symlink_swap_atomic rejects symlinked dir_path with NOFOLLOW");

    /* Invalid names & path traversal */
    errno = 0;
    CHECK(kira_fs_symlink_swap_atomic(dir, "a/b", "target", 0) == -1 && errno == EINVAL,
          "symlink_swap_atomic rejects slash in name");
    errno = 0;
    CHECK(kira_fs_symlink_swap_atomic(dir, "..", "target", 0) == -1 && errno == EINVAL,
          "symlink_swap_atomic rejects '..' name");

    char dotdot_dir[PATH_MAX];
    join_path(dotdot_dir, sizeof(dotdot_dir), dir, "/../sym_dir");
    errno = 0;
    CHECK(kira_fs_symlink_swap_atomic(dotdot_dir, "current", "target", 0) == -1 &&
          errno == EINVAL,
          "symlink_swap_atomic rejects '..' traversal in dir_path");
}

static void test_clone_or_copy_atomic(const char *root)
{
    char dir[PATH_MAX];
    char src[PATH_MAX];
    char src_link[PATH_MAX];
    char dst_cow[PATH_MAX];
    char dst_link[PATH_MAX];
    join_path(dir, sizeof(dir), root, "/clone_dir");
    join_path(src, sizeof(src), dir, "/source.bin");
    join_path(src_link, sizeof(src_link), dir, "/source_link.bin");
    join_path(dst_cow, sizeof(dst_cow), dir, "/dst_cow.bin");
    join_path(dst_link, sizeof(dst_link), dir, "/dst_link.bin");

    CHECK(mkdir(dir, 0755) == 0, "mkdir clone_dir");

    /* Create a 128 KiB source file to exercise multi-chunk copy loop as well */
    size_t payload_sz = 131072U;
    unsigned char *payload = (unsigned char *)malloc(payload_sz);
    CHECK(payload != NULL, "malloc 128 KiB payload");
    if (!payload) {
        return;
    }
    for (size_t i = 0; i < payload_sz; i++) {
        payload[i] = (unsigned char)((i * 31U + 7U) & 0xFFU);
    }

    CHECK(kira_fs_write_atomic(src, payload, payload_sz, 0644, 0) == 0,
          "write source.bin");
    CHECK(symlink(src, src_link) == 0, "symlink source_link.bin -> source.bin");

    /* 1. Copy-only / CoW isolation (no KIRA_FS_CLONE_ALLOW_LINK) */
    int method_cow = -1;
    CHECK(kira_fs_clone_or_copy_atomic(src, dst_cow, 0640, 0, &method_cow) == 0,
          "clone_or_copy_atomic copy/CoW mode succeeds");
    CHECK(method_cow == KIRA_FS_METHOD_FICLONE || method_cow == KIRA_FS_METHOD_COPY,
          "copy/CoW mode never uses hardlink (method is 0 or 2)");

    struct stat st_src, st_cow;
    CHECK(stat(src, &st_src) == 0 && stat(dst_cow, &st_cow) == 0,
          "stat src and dst_cow");
    CHECK(st_cow.st_size == (off_t)payload_sz, "dst_cow size matches");
    CHECK((st_cow.st_mode & 0777) == 0640, "dst_cow mode is 0640");
    CHECK(st_cow.st_ino != st_src.st_ino, "dst_cow has distinct inode from src");

    /* Mutate dst_cow in-place and verify src is completely isolated (CoW / copy) */
    int wfd = open(dst_cow, O_RDWR | O_CLOEXEC);
    CHECK(wfd >= 0, "open dst_cow for CoW mutation check");
    if (wfd >= 0) {
        const unsigned char patch[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE};
        CHECK(pwrite(wfd, patch, sizeof(patch), 0) == (ssize_t)sizeof(patch),
              "mutate first 8 bytes of dst_cow");
        close(wfd);
    }
    unsigned char src_head[8];
    int rfd = open(src, O_RDONLY | O_CLOEXEC);
    CHECK(rfd >= 0 && pread(rfd, src_head, sizeof(src_head), 0) == (ssize_t)sizeof(src_head),
          "read src head after dst_cow mutation");
    if (rfd >= 0) {
        close(rfd);
    }
    CHECK(memcmp(src_head, payload, sizeof(src_head)) == 0,
          "src unchanged after mutating dst_cow (CoW isolation verified)");

    /* 2. FICLONE / Hardlink allowed (KIRA_FS_CLONE_ALLOW_LINK) */
    int method_link = -1;
    CHECK(kira_fs_clone_or_copy_atomic(src, dst_link, 0644,
                                       KIRA_FS_CLONE_ALLOW_LINK, &method_link) == 0,
          "clone_or_copy_atomic with CLONE_ALLOW_LINK succeeds");
    CHECK(method_link == KIRA_FS_METHOD_FICLONE || method_link == KIRA_FS_METHOD_HARDLINK,
          "CLONE_ALLOW_LINK uses ficlone (0) or hardlink (1) on same fs");

    struct stat st_link;
    CHECK(stat(dst_link, &st_link) == 0 && st_link.st_size == (off_t)payload_sz,
          "dst_link size matches");
    if (method_link == KIRA_FS_METHOD_HARDLINK) {
        CHECK(st_link.st_ino == st_src.st_ino,
              "hardlink method shares inode with source");
    }

    /* 3. EXCL collision with CLONE_ALLOW_LINK */
    int method_excl = -1;
    errno = 0;
    CHECK(kira_fs_clone_or_copy_atomic(src, dst_link, 0644,
                                       KIRA_FS_CLONE_ALLOW_LINK | KIRA_FS_WRITE_EXCL,
                                       &method_excl) == -1 && errno == EEXIST,
          "clone_or_copy_atomic EXCL + ALLOW_LINK fails with EEXIST on collision");

    /* 4. O_NOFOLLOW rejection on symlink src_path and symlink dst_path */
    char dst_nf[PATH_MAX];
    join_path(dst_nf, sizeof(dst_nf), dir, "/dst_nf.bin");
    errno = 0;
    CHECK(kira_fs_clone_or_copy_atomic(src_link, dst_nf, 0644,
                                       KIRA_FS_SYNC_NOFOLLOW, NULL) == -1 &&
          errno == ELOOP,
          "clone_or_copy_atomic rejects symlink src with KIRA_FS_SYNC_NOFOLLOW");

    errno = 0;
    CHECK(kira_fs_clone_or_copy_atomic(src, src_link, 0644, 0, NULL) == -1 &&
          errno == ELOOP,
          "clone_or_copy_atomic rejects symlink dst with ELOOP");

    /* 5. Reject non-regular source (directory) and '..' traversal */
    errno = 0;
    CHECK(kira_fs_clone_or_copy_atomic(dir, dst_nf, 0644, 0, NULL) == -1 &&
          errno == EINVAL,
          "clone_or_copy_atomic rejects directory source with EINVAL");

    char dotdot_path[PATH_MAX];
    join_path(dotdot_path, sizeof(dotdot_path), dir, "/../clone_dir/source.bin");
    errno = 0;
    CHECK(kira_fs_clone_or_copy_atomic(dotdot_path, dst_nf, 0644, 0, NULL) == -1 &&
          errno == EINVAL,
          "clone_or_copy_atomic rejects '..' traversal in src_path");
    errno = 0;
    CHECK(kira_fs_clone_or_copy_atomic(src, dotdot_path, 0644, 0, NULL) == -1 &&
          errno == EINVAL,
          "clone_or_copy_atomic rejects '..' traversal in dst_path");

    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files in clone_dir");
    free(payload);
}

static void test_atomic_exchange(const char *root)
{
    char dir_a[PATH_MAX];
    char dir_b[PATH_MAX];
    char link_dir[PATH_MAX];
    char file_a[PATH_MAX];
    char file_b[PATH_MAX];
    char file_c[PATH_MAX];
    char sym_a[PATH_MAX];
    char missing[PATH_MAX];

    join_path(dir_a, sizeof(dir_a), root, "/exchange_a");
    join_path(dir_b, sizeof(dir_b), root, "/exchange_b");
    join_path(link_dir, sizeof(link_dir), root, "/exchange_link_dir");
    join_path(file_a, sizeof(file_a), dir_a, "/slot_a.bin");
    join_path(file_b, sizeof(file_b), dir_a, "/slot_b.bin");
    join_path(file_c, sizeof(file_c), dir_b, "/slot_c.bin");
    join_path(sym_a, sizeof(sym_a), dir_a, "/sym_slot.bin");
    join_path(missing, sizeof(missing), dir_a, "/does_not_exist.bin");

    CHECK(mkdir(dir_a, 0755) == 0, "mkdir exchange_a");
    CHECK(mkdir(dir_b, 0755) == 0, "mkdir exchange_b");
    CHECK(symlink(dir_a, link_dir) == 0, "symlink exchange_link_dir -> exchange_a");

    const char *payload_a = "SLOT-A-PAYLOAD-ALPHA";
    const char *payload_b = "SLOT-B-PAYLOAD-BETA-1234";
    const char *payload_c = "SLOT-C-CROSS-SUBDIR";

    CHECK(kira_fs_write_atomic(file_a, payload_a, strlen(payload_a), 0640, 0) == 0,
          "write slot_a.bin");
    CHECK(kira_fs_write_atomic(file_b, payload_b, strlen(payload_b), 0600, 0) == 0,
          "write slot_b.bin");
    CHECK(kira_fs_write_atomic(file_c, payload_c, strlen(payload_c), 0644, 0) == 0,
          "write slot_c.bin");
    CHECK(symlink(file_a, sym_a) == 0, "symlink sym_slot.bin -> slot_a.bin");

    struct stat st_a_before, st_b_before, st_c_before;
    CHECK(stat(file_a, &st_a_before) == 0 &&
          stat(file_b, &st_b_before) == 0 &&
          stat(file_c, &st_c_before) == 0,
          "stat initial exchange files");

    /* 1. Same-directory atomic A/B exchange */
    int rc = kira_fs_atomic_exchange(file_a, file_b);
    if (rc == -ENOSYS) {
        CHECK(errno == ENOSYS, "kira_fs_atomic_exchange sets errno=ENOSYS on -ENOSYS");
    } else {
        CHECK(rc == 0, "kira_fs_atomic_exchange same-dir A/B succeeds");

        char buf[128];
        size_t n = 0;
        CHECK(read_entire_file(file_a, buf, sizeof(buf), &n) == 0 &&
              n == strlen(payload_b) && memcmp(buf, payload_b, n) == 0,
              "slot_a.bin now holds payload_b");
        CHECK(read_entire_file(file_b, buf, sizeof(buf), &n) == 0 &&
              n == strlen(payload_a) && memcmp(buf, payload_a, n) == 0,
              "slot_b.bin now holds payload_a");

        struct stat st_a_after, st_b_after;
        CHECK(stat(file_a, &st_a_after) == 0 && stat(file_b, &st_b_after) == 0,
              "stat swapped A/B files");
        CHECK(st_a_after.st_ino == st_b_before.st_ino &&
              st_b_after.st_ino == st_a_before.st_ino,
              "inodes atomically exchanged between slot_a and slot_b");

        /* 2. Cross-subdirectory exchange on same filesystem (both parent dirs fsynced) */
        CHECK(kira_fs_atomic_exchange(file_a, file_c) == 0,
              "kira_fs_atomic_exchange cross-subdir succeeds");
        CHECK(read_entire_file(file_a, buf, sizeof(buf), &n) == 0 &&
              n == strlen(payload_c) && memcmp(buf, payload_c, n) == 0,
              "slot_a.bin now holds payload_c after cross-subdir exchange");
        CHECK(read_entire_file(file_c, buf, sizeof(buf), &n) == 0 &&
              n == strlen(payload_b) && memcmp(buf, payload_b, n) == 0,
              "slot_c.bin now holds payload_b after cross-subdir exchange");

        struct stat st_a_cross, st_c_cross;
        CHECK(stat(file_a, &st_a_cross) == 0 && stat(file_c, &st_c_cross) == 0,
              "stat cross-subdir swapped files");
        CHECK(st_a_cross.st_ino == st_c_before.st_ino &&
              st_c_cross.st_ino == st_b_before.st_ino,
              "inodes atomically exchanged across subdirectories");
    }

    /* 3. Symlink target rejection (O_NOFOLLOW | O_CLOEXEC) */
    errno = 0;
    CHECK(kira_fs_atomic_exchange(sym_a, file_b) == -ELOOP && errno == ELOOP,
          "kira_fs_atomic_exchange rejects symlink path_a with -ELOOP");
    errno = 0;
    CHECK(kira_fs_atomic_exchange(file_b, sym_a) == -ELOOP && errno == ELOOP,
          "kira_fs_atomic_exchange rejects symlink path_b with -ELOOP");

    /* 4. Symlinked parent directory rejection */
    char file_in_link[PATH_MAX];
    join_path(file_in_link, sizeof(file_in_link), link_dir, "/slot_b.bin");
    errno = 0;
    rc = kira_fs_atomic_exchange(file_in_link, file_c);
    CHECK((rc == -ELOOP || rc == -ENOTDIR) && (errno == ELOOP || errno == ENOTDIR),
          "kira_fs_atomic_exchange rejects symlinked parent dir");

    /* 5. Missing target rejection */
    errno = 0;
    CHECK(kira_fs_atomic_exchange(file_a, missing) == -ENOENT && errno == ENOENT,
          "kira_fs_atomic_exchange rejects missing target with -ENOENT");

    /* 6. Empty, NULL, trailing slash, and '..' path traversal rejection */
    errno = 0;
    CHECK(kira_fs_atomic_exchange(NULL, file_b) == -EINVAL && errno == EINVAL,
          "kira_fs_atomic_exchange rejects NULL path_a");
    errno = 0;
    CHECK(kira_fs_atomic_exchange(file_a, "") == -EINVAL && errno == EINVAL,
          "kira_fs_atomic_exchange rejects empty path_b");

    char dotdot_a[PATH_MAX];
    join_path(dotdot_a, sizeof(dotdot_a), dir_a, "/../exchange_a/slot_a.bin");
    errno = 0;
    CHECK(kira_fs_atomic_exchange(dotdot_a, file_b) == -EINVAL && errno == EINVAL,
          "kira_fs_atomic_exchange rejects '..' traversal in path_a");
    errno = 0;
    CHECK(kira_fs_atomic_exchange(file_a, "../slot_b.bin") == -EINVAL && errno == EINVAL,
          "kira_fs_atomic_exchange rejects '..' traversal in path_b");

    char slash_a[PATH_MAX];
    join_path(slash_a, sizeof(slash_a), dir_a, "/");
    errno = 0;
    CHECK(kira_fs_atomic_exchange(slash_a, file_b) == -EISDIR && errno == EISDIR,
          "kira_fs_atomic_exchange rejects trailing slash with -EISDIR");

    /* 7. Cross-filesystem EXDEV reporting (when /dev/shm is a distinct mount) */
    struct stat st_root, st_shm;
    if (stat(dir_a, &st_root) == 0 && stat("/dev/shm", &st_shm) == 0 &&
        st_root.st_dev != st_shm.st_dev) {
        char shm_file[PATH_MAX];
        snprintf(shm_file, sizeof(shm_file), "/dev/shm/kira_exdev_%ld.tmp", (long)getpid());
        if (kira_fs_write_atomic(shm_file, "exdev", 5, 0600, 0) == 0) {
            errno = 0;
            int ex_rc = kira_fs_atomic_exchange(file_a, shm_file);
            CHECK((ex_rc == -EXDEV && errno == EXDEV) ||
                  (ex_rc == -ENOSYS && errno == ENOSYS),
                  "kira_fs_atomic_exchange reports -EXDEV across mounts");
            (void)unlink(shm_file);
        }
    }
}


static void test_tx_config(const char *root)
{
    char dir[PATH_MAX];
    char tx_path[PATH_MAX];
    char tx_empty[PATH_MAX];
    char tx_corrupt[PATH_MAX];
    char tx_sym[PATH_MAX];

    join_path(dir, sizeof(dir), root, "/tx_dir");
    join_path(tx_path, sizeof(tx_path), dir, "/policy.ktx");
    join_path(tx_empty, sizeof(tx_empty), dir, "/empty.ktx");
    join_path(tx_corrupt, sizeof(tx_corrupt), dir, "/corrupt.ktx");
    join_path(tx_sym, sizeof(tx_sym), dir, "/sym.ktx");

    CHECK(mkdir(dir, 0755) == 0, "mkdir tx_dir");

    /* 1. Header size and CRC32C standard test vectors */
    CHECK(sizeof(kira_tx_hdr_t) == 64U, "sizeof(kira_tx_hdr_t) == 64");
    CHECK(KIRA_TX_MAGIC == 0x4B545831U, "KIRA_TX_MAGIC == 0x4B545831U");
    CHECK(kira_tx_crc32c("123456789", 9U) == 0xE3069283U,
          "kira_tx_crc32c matches Castagnoli check value 0xE3069283");
    CHECK(kira_tx_crc32c("", 0U) == 0U, "kira_tx_crc32c empty returns 0");
    CHECK(kira_tx_crc32c(NULL, 0U) == 0U, "kira_tx_crc32c NULL returns 0");

    /* 2. Valid commit + load (also verifies FIPS 180-4 SHA-256 of "abc") */
    const char *p_abc = "abc";
    CHECK(kira_tx_commit(tx_path, p_abc, 3U, 100ULL, 100ULL) == 0,
          "kira_tx_commit succeeds at epoch == min_floor");
    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files after kira_tx_commit");

    struct stat st1;
    CHECK(stat(tx_path, &st1) == 0 && (st1.st_mode & 0777) == 0600,
          "kira_tx_commit creates file with mode 0600");
    CHECK(st1.st_size == (off_t)(sizeof(kira_tx_hdr_t) + 3U),
          "committed file size is 64 + payload_len");

    /* Inspect on-disk header SHA-256 against NIST "abc" vector */
    kira_tx_hdr_t disk_hdr;
    int hfd = open(tx_path, O_RDONLY | O_CLOEXEC);
    CHECK(hfd >= 0 && read(hfd, &disk_hdr, sizeof(disk_hdr)) == (ssize_t)sizeof(disk_hdr),
          "read raw kira_tx_hdr_t from disk");
    if (hfd >= 0) {
        close(hfd);
    }
    const uint8_t sha256_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    CHECK(disk_hdr.magic == KIRA_TX_MAGIC &&
          disk_hdr.epoch_u64 == 100ULL &&
          disk_hdr.len == 3U &&
          memcmp(disk_hdr.sha256, sha256_abc, 32U) == 0,
          "on-disk header magic/epoch/len/sha256 match expected values");

    char out_buf[128];
    size_t out_len = 0;
    uint64_t out_epoch = 0;
    CHECK(kira_tx_load(tx_path, out_buf, sizeof(out_buf), &out_len, 100ULL, &out_epoch) == 0,
          "kira_tx_load succeeds with min_floor == epoch");
    CHECK(out_len == 3U && memcmp(out_buf, p_abc, 3U) == 0 && out_epoch == 100ULL,
          "kira_tx_load returns exact payload, len, and epoch");

    /* 3. Atomic overwrite to higher epoch */
    const char *p_v2 = "{\"policy\":\"strict\",\"epoch\":205}";
    CHECK(kira_tx_commit(tx_path, p_v2, strlen(p_v2), 205ULL, 100ULL) == 0,
          "kira_tx_commit atomic overwrite to epoch 205");
    struct stat st2;
    CHECK(stat(tx_path, &st2) == 0 && st2.st_ino != st1.st_ino,
          "kira_tx_commit atomic overwrite replaced inode");
    CHECK(kira_tx_load(tx_path, out_buf, sizeof(out_buf), &out_len, 200ULL, &out_epoch) == 0 &&
          out_len == strlen(p_v2) && memcmp(out_buf, p_v2, out_len) == 0 && out_epoch == 205ULL,
          "kira_tx_load reads updated v2 payload and epoch 205");

    /* 4. Zero-byte payload commit and load */
    CHECK(kira_tx_commit(tx_empty, NULL, 0U, 42ULL, 1ULL) == 0,
          "kira_tx_commit allows 0-byte payload");
    out_len = 999U;
    out_epoch = 0ULL;
    CHECK(kira_tx_load(tx_empty, NULL, 0U, &out_len, 42ULL, &out_epoch) == 0 &&
          out_len == 0U && out_epoch == 42ULL,
          "kira_tx_load handles 0-byte payload with NULL buffer");

    /* 5. Monotonic epoch floor rejection (commit & load downgrade protection) */
    errno = 0;
    CHECK(kira_tx_commit(tx_path, "downgrade", 9U, 204ULL, 205ULL) == -ESTALE && errno == ESTALE,
          "kira_tx_commit rejects epoch_u64 < min_floor with -ESTALE");
    CHECK(kira_tx_load(tx_path, out_buf, sizeof(out_buf), &out_len, 205ULL, &out_epoch) == 0 &&
          out_len == strlen(p_v2) && memcmp(out_buf, p_v2, out_len) == 0,
          "existing state preserved after rejected downgrade commit");

    errno = 0;
    CHECK(kira_tx_load(tx_path, out_buf, sizeof(out_buf), &out_len, 206ULL, &out_epoch) == -ESTALE &&
          errno == ESTALE,
          "kira_tx_load rejects silent policy downgrade (epoch 205 < min_floor 206)");

    /* 6. Commit payload size limit (> 1 MiB) and invalid args */
    errno = 0;
    CHECK(kira_tx_commit(tx_path, p_v2, (1024U * 1024U) + 1U, 300ULL, 205ULL) == -EINVAL &&
          errno == EINVAL,
          "kira_tx_commit rejects payload > 1 MiB with -EINVAL");
    errno = 0;
    CHECK(kira_tx_commit(tx_path, NULL, 4U, 300ULL, 205ULL) == -EINVAL && errno == EINVAL,
          "kira_tx_commit rejects NULL payload with len > 0");
    errno = 0;
    CHECK(kira_tx_load(tx_path, out_buf, 4U, &out_len, 200ULL, &out_epoch) == -ENOBUFS &&
          errno == ENOBUFS,
          "kira_tx_load rejects undersized out_cap with -ENOBUFS");

    /* 7. Corrupt byte rejection (payload bit-flip, header bit-flip, bad magic, truncation, trailing byte) */
    CHECK(kira_tx_commit(tx_corrupt, "integrity-check-payload", 23U, 500ULL, 500ULL) == 0,
          "commit clean file for corruption tests");

    /* 7a. Flip 1 byte in payload -> SHA-256 mismatch */
    int cfd = open(tx_corrupt, O_RDWR | O_CLOEXEC);
    CHECK(cfd >= 0, "open tx_corrupt for payload flip");
    if (cfd >= 0) {
        uint8_t b = 0;
        CHECK(pread(cfd, &b, 1U, (off_t)(sizeof(kira_tx_hdr_t) + 5U)) == 1, "read payload byte");
        b ^= 0x01U;
        CHECK(pwrite(cfd, &b, 1U, (off_t)(sizeof(kira_tx_hdr_t) + 5U)) == 1, "flip payload byte");
        close(cfd);
    }
    memset(out_buf, 0xAA, sizeof(out_buf));
    errno = 0;
    CHECK(kira_tx_load(tx_corrupt, out_buf, sizeof(out_buf), &out_len, 500ULL, &out_epoch) == -EBADMSG &&
          errno == EBADMSG,
          "kira_tx_load rejects single flipped payload byte with -EBADMSG");
    CHECK((unsigned char)out_buf[0] == 0U && (unsigned char)out_buf[5] == 0U,
          "kira_tx_load zeroes output buffer after payload digest failure");

    /* 7b. Flip 1 byte in header (epoch_u64) -> CRC32C header mismatch */
    CHECK(kira_tx_commit(tx_corrupt, "integrity-check-payload", 23U, 500ULL, 500ULL) == 0,
          "re-commit clean file for header flip");
    cfd = open(tx_corrupt, O_RDWR | O_CLOEXEC);
    CHECK(cfd >= 0, "open tx_corrupt for header flip");
    if (cfd >= 0) {
        uint8_t b = 0;
        CHECK(pread(cfd, &b, 1U, 8) == 1, "read header epoch byte");
        b ^= 0x80U;
        CHECK(pwrite(cfd, &b, 1U, 8) == 1, "flip header epoch byte");
        close(cfd);
    }
    errno = 0;
    CHECK(kira_tx_load(tx_corrupt, out_buf, sizeof(out_buf), &out_len, 1ULL, &out_epoch) == -EBADMSG &&
          errno == EBADMSG,
          "kira_tx_load rejects corrupted header byte with -EBADMSG");

    /* 7c. Corrupt magic */
    CHECK(kira_tx_commit(tx_corrupt, "integrity-check-payload", 23U, 500ULL, 500ULL) == 0,
          "re-commit clean file for magic flip");
    cfd = open(tx_corrupt, O_RDWR | O_CLOEXEC);
    if (cfd >= 0) {
        uint32_t bad_magic = 0xDEADBEEFU;
        CHECK(pwrite(cfd, &bad_magic, sizeof(bad_magic), 0) == (ssize_t)sizeof(bad_magic),
              "corrupt magic");
        close(cfd);
    }
    errno = 0;
    CHECK(kira_tx_load(tx_corrupt, out_buf, sizeof(out_buf), &out_len, 1ULL, &out_epoch) == -EBADMSG &&
          errno == EBADMSG,
          "kira_tx_load rejects bad magic with -EBADMSG");

    /* 7d. Truncated file */
    CHECK(kira_tx_commit(tx_corrupt, "integrity-check-payload", 23U, 500ULL, 500ULL) == 0,
          "re-commit clean file for truncation test");
    CHECK(truncate(tx_corrupt, (off_t)(sizeof(kira_tx_hdr_t) + 10U)) == 0, "truncate payload");
    errno = 0;
    CHECK(kira_tx_load(tx_corrupt, out_buf, sizeof(out_buf), &out_len, 1ULL, &out_epoch) == -EBADMSG &&
          errno == EBADMSG,
          "kira_tx_load rejects truncated payload with -EBADMSG");

    /* 7e. Trailing garbage byte */
    CHECK(kira_tx_commit(tx_corrupt, "integrity-check-payload", 23U, 500ULL, 500ULL) == 0,
          "re-commit clean file for trailing byte test");
    cfd = open(tx_corrupt, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (cfd >= 0) {
        uint8_t junk = 0x42U;
        CHECK(write(cfd, &junk, 1U) == 1, "append trailing byte");
        close(cfd);
    }
    errno = 0;
    CHECK(kira_tx_load(tx_corrupt, out_buf, sizeof(out_buf), &out_len, 1ULL, &out_epoch) == -EBADMSG &&
          errno == EBADMSG,
          "kira_tx_load rejects trailing garbage byte with -EBADMSG");

    /* 8. Symlink target rejection */
    CHECK(symlink(tx_path, tx_sym) == 0, "symlink sym.ktx -> policy.ktx");
    errno = 0;
    CHECK(kira_tx_commit(tx_sym, "x", 1U, 999ULL, 1ULL) == -ELOOP && errno == ELOOP,
          "kira_tx_commit rejects symlink target with -ELOOP");
    errno = 0;
    CHECK(kira_tx_load(tx_sym, out_buf, sizeof(out_buf), &out_len, 1ULL, &out_epoch) == -ELOOP &&
          errno == ELOOP,
          "kira_tx_load rejects symlink target with -ELOOP");

    CHECK(count_tmp_entries(dir) == 0, "no leftover .tmp files in tx_dir");
}

int main(void)
{
    char tmpl[] = "/tmp/kira_fs_atomic_test.XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) {
        perror("mkdtemp");
        return 1;
    }

    test_sync_fd(root);
    test_sync_dir_and_parent(root);
    test_write_atomic(root);
    test_symlink_swap_atomic(root);
    test_clone_or_copy_atomic(root);
    test_atomic_exchange(root);
    test_tx_config(root);

    rm_rf_simple(root);

    printf("test_fs_atomic: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
