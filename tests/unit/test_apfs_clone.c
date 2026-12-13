/*
 * KiraOS v0.1.0-alpha — N165 Kira-APFSClone Unit & Adversarial Edge-Case Tests
 *
 * Pure ISO C11, 0 B static .bss, GCC 15 clean (-Wall -Wextra -Werror).
 */
#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_apfs_clone.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static int join_path(char *out, size_t cap, const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    if (dlen + 1U + nlen >= cap) {
        return -1;
    }
    memcpy(out, dir, dlen);
    out[dlen] = '/';
    memcpy(out + dlen + 1U, name, nlen + 1U);
    return 0;
}

static int write_file_bytes(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -1;
    }
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

static int read_file_bytes(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t total = 0U;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    *out_len = total;
    return 0;
}

static int test_path_validation(void) {
    CHECK(kira_apfs_validate_path(NULL, false) == KIRA_APFS_ERR_INVALID);
    CHECK(kira_apfs_validate_path("", false) == KIRA_APFS_ERR_INVALID);
    CHECK(kira_apfs_validate_path("rel/path", true) == KIRA_APFS_ERR_INVALID);
    CHECK(kira_apfs_validate_path("rel/path", false) == KIRA_APFS_OK);
    CHECK(kira_apfs_validate_path("/abs/path", true) == KIRA_APFS_OK);

    /* Traversal components must be rejected */
    CHECK(kira_apfs_validate_path("..", false) == KIRA_APFS_ERR_TRAVERSAL);
    CHECK(kira_apfs_validate_path("../secret", false) == KIRA_APFS_ERR_TRAVERSAL);
    CHECK(kira_apfs_validate_path("/a/b/../c", true) == KIRA_APFS_ERR_TRAVERSAL);
    CHECK(kira_apfs_validate_path("/a/b/..", true) == KIRA_APFS_ERR_TRAVERSAL);
    CHECK(kira_apfs_validate_path("/../etc/passwd", true) == KIRA_APFS_ERR_TRAVERSAL);

    /* Benign double-dot filenames (not ".." segment) remain allowed */
    CHECK(kira_apfs_validate_path("/tmp/..hidden", true) == KIRA_APFS_OK);
    CHECK(kira_apfs_validate_path("/tmp/file..bak", true) == KIRA_APFS_OK);

    /* Oversized path must be rejected */
    char long_path[KIRA_APFS_PATH_MAX + 8U];
    long_path[0] = '/';
    memset(long_path + 1U, 'a', KIRA_APFS_PATH_MAX + 6U);
    long_path[KIRA_APFS_PATH_MAX + 7U] = '\0';
    CHECK(kira_apfs_validate_path(long_path, true) == KIRA_APFS_ERR_PATH_TOO_LONG);
    return 0;
}

static int test_clone_and_adversarial_fs(void) {
    char tmp_dir[] = "/tmp/kira_apfs_test_XXXXXX";
    CHECK(mkdtemp(tmp_dir) != NULL);

    char src_file[256];
    char dst_file[256];
    char sub_dir[256];
    char sub_dir_slash[300];
    char fifo_path[256];
    char sock_path[256];
    char leaf_link[256];
    char dir_link[256];
    char via_link_src[300];
    char via_link_dst[300];
    char dst_link[256];
    char real_in_sub[300];

    CHECK(join_path(src_file, sizeof(src_file), tmp_dir, "src.bin") == 0);
    CHECK(join_path(dst_file, sizeof(dst_file), tmp_dir, "dst.bin") == 0);
    CHECK(join_path(sub_dir, sizeof(sub_dir), tmp_dir, "subdir") == 0);
    CHECK(join_path(sub_dir_slash, sizeof(sub_dir_slash), sub_dir, "") == 0);
    CHECK(join_path(fifo_path, sizeof(fifo_path), tmp_dir, "pipe.fifo") == 0);
    CHECK(join_path(sock_path, sizeof(sock_path), tmp_dir, "ipc.sock") == 0);
    CHECK(join_path(leaf_link, sizeof(leaf_link), tmp_dir, "src.lnk") == 0);
    CHECK(join_path(dir_link, sizeof(dir_link), tmp_dir, "dir.lnk") == 0);
    CHECK(join_path(real_in_sub, sizeof(real_in_sub), sub_dir, "nested.bin") == 0);
    CHECK(join_path(via_link_src, sizeof(via_link_src), dir_link, "nested.bin") == 0);
    CHECK(join_path(via_link_dst, sizeof(via_link_dst), dir_link, "cloned.bin") == 0);
    CHECK(join_path(dst_link, sizeof(dst_link), tmp_dir, "dst.lnk") == 0);

    const char payload[] = "KiraOS APFS clonefile(2) CoW / FICLONE test payload 0123456789";
    CHECK(write_file_bytes(src_file, payload, sizeof(payload) - 1U) == 0);
    CHECK(mkdir(sub_dir, 0755) == 0);
    CHECK(write_file_bytes(real_in_sub, payload, sizeof(payload) - 1U) == 0);
    CHECK(mkfifo(fifo_path, 0600) == 0);
    CHECK(symlink(src_file, leaf_link) == 0);
    CHECK(symlink(sub_dir, dir_link) == 0);
    CHECK(symlink(src_file, dst_link) == 0);

    /* Create Unix domain socket for special-file rejection test */
    int sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(sock_fd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t sock_len = strlen(sock_path);
    CHECK(sock_len < sizeof(addr.sun_path));
    memcpy(addr.sun_path, sock_path, sock_len + 1U);
    CHECK(bind(sock_fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);

    /* 1. Valid clone with KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY */
    kira_apfs_clone_result_t res;
    int rc = kira_apfs_clone_file(src_file, dst_file,
                                  KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                                  &res);
    CHECK(rc == KIRA_APFS_OK);
    CHECK(res.method == KIRA_APFS_METHOD_FICLONE || res.method == KIRA_APFS_METHOD_COPY);
    CHECK(res.bytes_cloned == (uint64_t)(sizeof(payload) - 1U));
    CHECK(res.dst_ino != 0ULL && res.dst_ino != res.src_ino);

    uint8_t verify_buf[128];
    size_t verify_len = 0U;
    CHECK(read_file_bytes(dst_file, verify_buf, sizeof(verify_buf), &verify_len) == 0);
    CHECK(verify_len == sizeof(payload) - 1U);
    CHECK(memcmp(verify_buf, payload, verify_len) == 0);

    /* 2. Existing destination must return KIRA_APFS_ERR_EXISTS */
    CHECK(kira_apfs_clone_file(src_file, dst_file,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               &res) == KIRA_APFS_ERR_EXISTS);

    /* 3. Unknown flag bits must be rejected */
    CHECK(kira_apfs_clone_file(src_file, dst_file, (1U << 20), NULL) == KIRA_APFS_ERR_INVALID);

    /* 4. Directories must be rejected */
    char unused_dst[256];
    CHECK(join_path(unused_dst, sizeof(unused_dst), tmp_dir, "never_created.bin") == 0);
    CHECK(kira_apfs_clone_file(sub_dir, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_IS_DIR);
    CHECK(kira_apfs_clone_file(sub_dir_slash, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_IS_DIR);

    /* 5. Special files (FIFO and Unix socket) must be rejected without hanging */
    CHECK(kira_apfs_clone_file(fifo_path, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SPECIAL_FILE);
    CHECK(kira_apfs_clone_file(sock_path, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SPECIAL_FILE);

    /* 6. Symlinks on leaf and intermediate parent dirs rejected under NOFOLLOW_ANY */
    CHECK(kira_apfs_clone_file(leaf_link, unused_dst,
                               KIRA_CLONE_NOFOLLOW | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SYMLINK);
    CHECK(kira_apfs_clone_file(leaf_link, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SYMLINK);
    CHECK(kira_apfs_clone_file(via_link_src, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SYMLINK);
    CHECK(kira_apfs_clone_file(src_file, via_link_dst,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SYMLINK);
    CHECK(kira_apfs_clone_file(src_file, dst_link,
                               KIRA_CLONE_NOFOLLOW_ANY | KIRA_CLONE_FALLBACK_COPY,
                               NULL) == KIRA_APFS_ERR_SYMLINK);

    /* 7. Traversal in src or dst rejected */
    char trav_src[300];
    CHECK(join_path(trav_src, sizeof(trav_src), sub_dir, "../src.bin") == 0);
    CHECK(kira_apfs_clone_file(trav_src, unused_dst,
                               KIRA_CLONE_NOFOLLOW_ANY, NULL) == KIRA_APFS_ERR_TRAVERSAL);

    /* Cleanup temp directory */
    close(sock_fd);
    (void)unlink(sock_path);
    (void)unlink(fifo_path);
    (void)unlink(leaf_link);
    (void)unlink(dir_link);
    (void)unlink(dst_link);
    (void)unlink(dst_file);
    (void)unlink(src_file);
    (void)unlink(real_in_sub);
    (void)unlink(unused_dst);
    (void)rmdir(sub_dir);
    (void)rmdir(tmp_dir);
    return 0;
}

static int test_ssv_merkle_and_immutable_mounts(void) {
    /* Build 4-leaf Merkle tree */
    const uint8_t *leaves[4] = {
        (const uint8_t *)"block-0-kernel",
        (const uint8_t *)"block-1-init",
        (const uint8_t *)"block-2-libc",
        (const uint8_t *)"block-3-policy"
    };
    uint8_t h[4][KIRA_SSV_DIGEST_LEN];
    for (size_t i = 0U; i < 4U; ++i) {
        kira_ssv_hash_leaf(leaves[i], strlen((const char *)leaves[i]), h[i]);
    }
    uint8_t n01[KIRA_SSV_DIGEST_LEN];
    uint8_t n23[KIRA_SSV_DIGEST_LEN];
    uint8_t root[KIRA_SSV_DIGEST_LEN];
    kira_ssv_hash_node(h[0], h[1], n01);
    kira_ssv_hash_node(h[2], h[3], n23);
    kira_ssv_hash_node(n01, n23, root);

    /* Digest length validation */
    kira_ssv_seal_t seal;
    CHECK(kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_APFS_SSV, 4096U, 42ULL,
                             root, 0U) == KIRA_APFS_ERR_BAD_DIGEST_LEN);
    CHECK(kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_APFS_SSV, 4096U, 42ULL,
                             root, 31U) == KIRA_APFS_ERR_BAD_DIGEST_LEN);
    CHECK(kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_APFS_SSV, 4096U, 42ULL,
                             root, 33U) == KIRA_APFS_ERR_BAD_DIGEST_LEN);

    /* All-zero digest and bad block size / backend rejected */
    uint8_t zeros[KIRA_SSV_DIGEST_LEN];
    memset(zeros, 0, sizeof(zeros));
    CHECK(kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_APFS_SSV, 4096U, 1ULL,
                             zeros, KIRA_SSV_DIGEST_LEN) == KIRA_APFS_ERR_INVALID_SEAL);
    CHECK(kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_EROFS_FSVERITY, 3000U, 1ULL,
                             root, KIRA_SSV_DIGEST_LEN) == KIRA_APFS_ERR_INVALID);
    CHECK(kira_ssv_seal_init(&seal, (kira_ssv_backend_t)99, 4096U, 1ULL,
                             root, KIRA_SSV_DIGEST_LEN) == KIRA_APFS_ERR_INVALID);

    /* Initialize valid EROFS fs-verity seal */
    CHECK(kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_EROFS_FSVERITY, 4096U, 7ULL,
                             root, KIRA_SSV_DIGEST_LEN) == KIRA_APFS_OK);
    CHECK((seal.flags & KIRA_SSV_FLAG_FSVERITY) != 0U);
    CHECK(kira_ssv_verify_root_digest(&seal, root, KIRA_SSV_DIGEST_LEN) == KIRA_APFS_OK);
    CHECK(kira_ssv_verify_root_digest(&seal, root, 16U) == KIRA_APFS_ERR_BAD_DIGEST_LEN);

    /* Verify depth-2 proof for leaf 2 (sibling h[3] on right, n01 on left) */
    kira_ssv_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    proof.depth = 2U;
    memcpy(proof.steps[0].sibling, h[3], KIRA_SSV_DIGEST_LEN);
    proof.steps[0].is_right_sibling = 1U;
    memcpy(proof.steps[1].sibling, n01, KIRA_SSV_DIGEST_LEN);
    proof.steps[1].is_right_sibling = 0U;
    CHECK(kira_ssv_verify_merkle_proof(&seal, leaves[2], strlen((const char *)leaves[2]),
                                       &proof) == KIRA_APFS_OK);

    /* Wrong sibling side must fail */
    proof.steps[1].is_right_sibling = 1U;
    CHECK(kira_ssv_verify_merkle_proof(&seal, leaves[2], strlen((const char *)leaves[2]),
                                       &proof) == KIRA_APFS_ERR_DIGEST_MISMATCH);

    /* Invalid sibling flag (> 1) and excessive depth (> 32) rejected */
    proof.steps[1].is_right_sibling = 2U;
    CHECK(kira_ssv_verify_merkle_proof(&seal, leaves[2], strlen((const char *)leaves[2]),
                                       &proof) == KIRA_APFS_ERR_INVALID);
    proof.depth = KIRA_SSV_MAX_PROOF_DEPTH + 1U;
    CHECK(kira_ssv_verify_merkle_proof(&seal, leaves[2], strlen((const char *)leaves[2]),
                                       &proof) == KIRA_APFS_ERR_INVALID);

    /* Immutable mount verification */
    CHECK(kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot/lib/libc.so",
                                          KIRA_SSV_MNT_RDONLY | KIRA_SSV_MNT_EROFS) == KIRA_APFS_OK);
    CHECK(kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot",
                                          KIRA_SSV_MNT_RDONLY) == KIRA_APFS_OK);
    CHECK(kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot_alt/x",
                                          KIRA_SSV_MNT_RDONLY) == KIRA_APFS_ERR_OUT_OF_ROOT);
    CHECK(kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot/../etc/shadow",
                                          KIRA_SSV_MNT_RDONLY) == KIRA_APFS_ERR_TRAVERSAL);
    CHECK(kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot/bin",
                                          KIRA_SSV_MNT_RDONLY | KIRA_SSV_MNT_UNSIGNED) == KIRA_APFS_ERR_NOT_IMMUTABLE);
    return 0;
}

static int test_firmlink_resolver(void) {
    kira_firmlink_table_t tbl;
    /* Distinct RO and RW roots required */
    CHECK(kira_firmlink_table_init(&tbl, "/", "/") == KIRA_APFS_ERR_INVALID);
    CHECK(kira_firmlink_table_init(&tbl, "/", "/var/lib/kira/data") == KIRA_APFS_OK);

    /* Cannot remap "/" directly or point outside RW root */
    CHECK(kira_firmlink_add(&tbl, "/", "/var/lib/kira/data/root",
                            KIRA_FIRMLINK_ALLOW_WRITE) == KIRA_APFS_ERR_INVALID);
    CHECK(kira_firmlink_add(&tbl, "/Users", "/etc/outside",
                            KIRA_FIRMLINK_ALLOW_WRITE) == KIRA_APFS_ERR_OUT_OF_ROOT);

    /* Add nested firmlinks to test longest-prefix matching */
    CHECK(kira_firmlink_add(&tbl, "/Users", "/var/lib/kira/data/Users",
                            KIRA_FIRMLINK_ALLOW_WRITE | KIRA_FIRMLINK_CROSS_VOL) == KIRA_APFS_OK);
    CHECK(kira_firmlink_add(&tbl, "/Users/Shared", "/var/lib/kira/data/Shared",
                            KIRA_FIRMLINK_CROSS_VOL) == KIRA_APFS_OK);
    /* Duplicate prefix rejected */
    CHECK(kira_firmlink_add(&tbl, "/Users", "/var/lib/kira/data/Users2",
                            KIRA_FIRMLINK_ALLOW_WRITE) == KIRA_APFS_ERR_EXISTS);

    kira_firmlink_resolved_t res;
    CHECK(kira_firmlink_resolve(&tbl, "/Users/alice/app", true, &res) == KIRA_APFS_OK);
    CHECK(res.matched_firmlink == 1U && res.is_writable == 1U);
    CHECK(strcmp(res.resolved_path, "/var/lib/kira/data/Users/alice/app") == 0);

    /* Longest-prefix /Users/Shared is read-only (no ALLOW_WRITE flag) */
    CHECK(kira_firmlink_resolve(&tbl, "/Users/Shared/pkg", false, &res) == KIRA_APFS_OK);
    CHECK(res.matched_firmlink == 1U && res.is_writable == 0U);
    CHECK(strcmp(res.resolved_path, "/var/lib/kira/data/Shared/pkg") == 0);
    CHECK(kira_firmlink_resolve(&tbl, "/Users/Shared/pkg", true, &res) == KIRA_APFS_ERR_RO_VOLUME);

    /* Path boundary check: /Users2 must NOT match /Users */
    CHECK(kira_firmlink_resolve(&tbl, "/Users2/file", false, &res) == KIRA_APFS_OK);
    CHECK(res.matched_firmlink == 0U && res.is_writable == 0U);
    CHECK(strcmp(res.resolved_path, "/Users2/file") == 0);
    CHECK(kira_firmlink_resolve(&tbl, "/Users2/file", true, &res) == KIRA_APFS_ERR_RO_VOLUME);

    /* Traversal rejected */
    CHECK(kira_firmlink_resolve(&tbl, "/Users/../etc/passwd", false, &res) == KIRA_APFS_ERR_TRAVERSAL);

    /* Fill remaining slots and verify TABLE_FULL */
    for (uint32_t i = tbl.count; i < KIRA_FIRMLINK_MAX_ENTRIES; ++i) {
        char ro_p[64];
        char rw_p[64];
        CHECK(snprintf(ro_p, sizeof(ro_p), "/opt/slot_%u", i) > 0);
        CHECK(snprintf(rw_p, sizeof(rw_p), "/var/lib/kira/data/slot_%u", i) > 0);
        CHECK(kira_firmlink_add(&tbl, ro_p, rw_p, KIRA_FIRMLINK_ALLOW_WRITE) == KIRA_APFS_OK);
    }
    CHECK(kira_firmlink_add(&tbl, "/opt/overflow", "/var/lib/kira/data/overflow",
                            KIRA_FIRMLINK_ALLOW_WRITE) == KIRA_APFS_ERR_TABLE_FULL);
    return 0;
}

int main(void) {
    CHECK(kira_apfs_clone_selftest() == 0);
    CHECK(test_path_validation() == 0);
    CHECK(test_clone_and_adversarial_fs() == 0);
    CHECK(test_ssv_merkle_and_immutable_mounts() == 0);
    CHECK(test_firmlink_resolver() == 0);
    printf("[test_kira_apfs_clone] ALL PASS\n");
    return 0;
}
