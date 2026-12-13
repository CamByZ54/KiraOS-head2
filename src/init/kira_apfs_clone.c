/*
 * KiraOS v0.1.0-alpha — N165 Kira-APFSClone Implementation
 *
 * Clean-room macOS APFS clonefile(2) CoW, Sealed System Volume (SSV)
 * Merkle/Root verifier, firmlink RO/RW volume resolver, and Linux
 * FICLONE/EROFS/composefs immutable-root & TOCTOU/symlink guard.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */
#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_apfs_clone.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#endif

/* -------------------------------------------------------------------------
 * Internal Pure C11 SHA-256 (0 B static .bss; only const .rodata K table)
 * ------------------------------------------------------------------------- */

static const uint32_t k_sha256_k[64] = {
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

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} kira_sha256_ctx_t;

static inline uint32_t sha256_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0U; i < 16U; ++i) {
        size_t j = i * 4U;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1U] << 16) |
               ((uint32_t)block[j + 2U] << 8) |
               ((uint32_t)block[j + 3U]);
    }
    for (size_t i = 16U; i < 64U; ++i) {
        uint32_t s0 = sha256_rotr(w[i - 15U], 7U) ^
                      sha256_rotr(w[i - 15U], 18U) ^
                      (w[i - 15U] >> 3);
        uint32_t s1 = sha256_rotr(w[i - 2U], 17U) ^
                      sha256_rotr(w[i - 2U], 19U) ^
                      (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0U; i < 64U; ++i) {
        uint32_t s1 = sha256_rotr(e, 6U) ^ sha256_rotr(e, 11U) ^ sha256_rotr(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + k_sha256_k[i] + w[i];
        uint32_t s0 = sha256_rotr(a, 2U) ^ sha256_rotr(a, 13U) ^ sha256_rotr(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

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

static void sha256_init(kira_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitlen = 0ULL;
    ctx->buflen = 0U;
    memset(ctx->buf, 0, sizeof(ctx->buf));
}

static void sha256_update(kira_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (data == NULL || len == 0U) {
        return;
    }
    size_t offset = 0U;
    while (offset < len) {
        size_t take = 64U - ctx->buflen;
        if (take > (len - offset)) {
            take = len - offset;
        }
        memcpy(ctx->buf + ctx->buflen, data + offset, take);
        ctx->buflen += take;
        offset += take;
        if (ctx->buflen == 64U) {
            sha256_transform(ctx->state, ctx->buf);
            ctx->bitlen += 512ULL;
            ctx->buflen = 0U;
        }
    }
}

static void sha256_final(kira_sha256_ctx_t *ctx, uint8_t out[KIRA_SSV_DIGEST_LEN]) {
    ctx->bitlen += (uint64_t)ctx->buflen * 8ULL;
    ctx->buf[ctx->buflen] = 0x80U;
    ctx->buflen += 1U;

    if (ctx->buflen > 56U) {
        memset(ctx->buf + ctx->buflen, 0, 64U - ctx->buflen);
        sha256_transform(ctx->state, ctx->buf);
        ctx->buflen = 0U;
    }
    memset(ctx->buf + ctx->buflen, 0, 56U - ctx->buflen);

    for (size_t i = 0U; i < 8U; ++i) {
        ctx->buf[56U + i] = (uint8_t)(ctx->bitlen >> (56U - (i * 8U)));
    }
    sha256_transform(ctx->state, ctx->buf);

    for (size_t i = 0U; i < 8U; ++i) {
        out[i * 4U]      = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4U + 1U] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4U + 2U] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4U + 3U] = (uint8_t)(ctx->state[i]);
    }
}

void kira_ssv_sha256(const uint8_t *data, size_t len,
                     uint8_t out_digest[KIRA_SSV_DIGEST_LEN]) {
    if (out_digest == NULL) {
        return;
    }
    kira_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out_digest);
}

void kira_ssv_hash_leaf(const uint8_t *data, size_t len,
                        uint8_t out_digest[KIRA_SSV_DIGEST_LEN]) {
    if (out_digest == NULL) {
        return;
    }
    const uint8_t domain_leaf = 0x00U;
    kira_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, &domain_leaf, 1U);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out_digest);
}

void kira_ssv_hash_node(const uint8_t left[KIRA_SSV_DIGEST_LEN],
                        const uint8_t right[KIRA_SSV_DIGEST_LEN],
                        uint8_t out_digest[KIRA_SSV_DIGEST_LEN]) {
    if (left == NULL || right == NULL || out_digest == NULL) {
        return;
    }
    const uint8_t domain_node = 0x01U;
    kira_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, &domain_node, 1U);
    sha256_update(&ctx, left, KIRA_SSV_DIGEST_LEN);
    sha256_update(&ctx, right, KIRA_SSV_DIGEST_LEN);
    sha256_final(&ctx, out_digest);
}

/* -------------------------------------------------------------------------
 * Internal Helpers (Constant-Time Checks, Bounds-Safe Strings & Paths)
 * ------------------------------------------------------------------------- */

static bool ct_memeq_32(const uint8_t a[KIRA_SSV_DIGEST_LEN],
                        const uint8_t b[KIRA_SSV_DIGEST_LEN]) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < KIRA_SSV_DIGEST_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static bool is_all_zero_32(const uint8_t d[KIRA_SSV_DIGEST_LEN]) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < KIRA_SSV_DIGEST_LEN; ++i) {
        acc |= d[i];
    }
    return acc == 0U;
}

static bool is_power_of_two_u32(uint32_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static int safe_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || src == NULL || dst_cap == 0U) {
        return KIRA_APFS_ERR_INVALID;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        return KIRA_APFS_ERR_PATH_TOO_LONG;
    }
    memcpy(dst, src, len + 1U);
    return KIRA_APFS_OK;
}

static size_t trimmed_prefix_len(const char *path) {
    size_t len = strlen(path);
    while (len > 1U && path[len - 1U] == '/') {
        len -= 1U;
    }
    return len;
}

static bool path_within_prefix(const char *path, const char *prefix,
                               size_t *out_prefix_len) {
    if (path == NULL || prefix == NULL || path[0] != '/' || prefix[0] != '/') {
        return false;
    }
    size_t plen = trimmed_prefix_len(prefix);
    if (plen == 1U && prefix[0] == '/') {
        if (out_prefix_len != NULL) {
            *out_prefix_len = 1U;
        }
        return true;
    }
    if (strncmp(path, prefix, plen) != 0) {
        return false;
    }
    if (path[plen] != '\0' && path[plen] != '/') {
        return false;
    }
    if (out_prefix_len != NULL) {
        *out_prefix_len = plen;
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Path Validation & TOCTOU-Safe Component-by-Component Directory Walk
 * ------------------------------------------------------------------------- */

int kira_apfs_validate_path(const char *path, bool require_absolute) {
    if (path == NULL || path[0] == '\0') {
        return KIRA_APFS_ERR_INVALID;
    }
    size_t len = strlen(path);
    if (len >= KIRA_APFS_PATH_MAX) {
        return KIRA_APFS_ERR_PATH_TOO_LONG;
    }
    if (require_absolute && path[0] != '/') {
        return KIRA_APFS_ERR_INVALID;
    }

    size_t i = 0U;
    while (i < len) {
        while (i < len && path[i] == '/') {
            i += 1U;
        }
        size_t seg_start = i;
        while (i < len && path[i] != '/') {
            i += 1U;
        }
        size_t seg_len = i - seg_start;
        if (seg_len == 2U && path[seg_start] == '.' && path[seg_start + 1U] == '.') {
            return KIRA_APFS_ERR_TRAVERSAL;
        }
    }
    return KIRA_APFS_OK;
}

static int classify_stat_mode(mode_t mode) {
    if (S_ISDIR(mode)) {
        return KIRA_APFS_ERR_IS_DIR;
    }
    if (S_ISLNK(mode)) {
        return KIRA_APFS_ERR_SYMLINK;
    }
    if (!S_ISREG(mode)) {
        return KIRA_APFS_ERR_SPECIAL_FILE;
    }
    return KIRA_APFS_OK;
}

static int open_parent_dir_guarded(const char *path, bool nofollow_any,
                                   int *out_dirfd, char *out_leaf,
                                   size_t leaf_cap, int *out_errno) {
    if (out_dirfd == NULL || out_leaf == NULL || leaf_cap < 2U) {
        return KIRA_APFS_ERR_INVALID;
    }
    *out_dirfd = -1;

    int vrc = kira_apfs_validate_path(path, false);
    if (vrc != KIRA_APFS_OK) {
        return vrc;
    }

    size_t len = strlen(path);
    if (path[len - 1U] == '/') {
        return KIRA_APFS_ERR_IS_DIR;
    }

    const char *last_slash = strrchr(path, '/');
    const char *leaf = (last_slash != NULL) ? (last_slash + 1) : path;
    size_t leaf_len = strlen(leaf);
    if (leaf_len == 0U || (leaf_len == 1U && leaf[0] == '.')) {
        return KIRA_APFS_ERR_IS_DIR;
    }
    if (leaf_len == 2U && leaf[0] == '.' && leaf[1] == '.') {
        return KIRA_APFS_ERR_TRAVERSAL;
    }
    if (leaf_len >= leaf_cap) {
        return KIRA_APFS_ERR_PATH_TOO_LONG;
    }
    memcpy(out_leaf, leaf, leaf_len + 1U);

    int cur_fd = -1;
    size_t walk_pos = 0U;
    size_t dir_end = (last_slash != NULL) ? (size_t)(last_slash - path) : 0U;

    if (path[0] == '/') {
        cur_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        walk_pos = 1U;
    } else {
        cur_fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        walk_pos = 0U;
    }
    if (cur_fd < 0) {
        if (out_errno != NULL) {
            *out_errno = errno;
        }
        return KIRA_APFS_ERR_IO;
    }

    while (walk_pos < dir_end) {
        while (walk_pos < dir_end && path[walk_pos] == '/') {
            walk_pos += 1U;
        }
        if (walk_pos >= dir_end) {
            break;
        }
        size_t comp_start = walk_pos;
        while (walk_pos < dir_end && path[walk_pos] != '/') {
            walk_pos += 1U;
        }
        size_t comp_len = walk_pos - comp_start;
        if (comp_len == 0U || (comp_len == 1U && path[comp_start] == '.')) {
            continue;
        }
        if (comp_len >= 256U) {
            close(cur_fd);
            return KIRA_APFS_ERR_PATH_TOO_LONG;
        }

        char comp[256];
        memcpy(comp, path + comp_start, comp_len);
        comp[comp_len] = '\0';

        int dir_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        if (nofollow_any) {
            dir_flags |= O_NOFOLLOW;
        }
        int next_fd = openat(cur_fd, comp, dir_flags);
        if (next_fd < 0) {
            int saved = errno;
            if (out_errno != NULL) {
                *out_errno = saved;
            }
            struct stat st;
            memset(&st, 0, sizeof(st));
            if (nofollow_any &&
                fstatat(cur_fd, comp, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(st.st_mode)) {
                close(cur_fd);
                return KIRA_APFS_ERR_SYMLINK;
            }
            close(cur_fd);
            if (saved == ELOOP) {
                return KIRA_APFS_ERR_SYMLINK;
            }
            if (saved == ENOENT) {
                return KIRA_APFS_ERR_NOT_FOUND;
            }
            if (saved == ENOTDIR) {
                return KIRA_APFS_ERR_INVALID;
            }
            return KIRA_APFS_ERR_IO;
        }
        close(cur_fd);
        cur_fd = next_fd;
    }

    *out_dirfd = cur_fd;
    return KIRA_APFS_OK;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len, int *out_errno) {
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, buf + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (out_errno != NULL) {
                *out_errno = errno;
            }
            return KIRA_APFS_ERR_IO;
        }
        written += (size_t)n;
    }
    return KIRA_APFS_OK;
}

static int copy_fd_bounded(int src_fd, int dst_fd, uint64_t *out_bytes,
                           int *out_errno) {
    uint8_t buf[4096];
    uint64_t total = 0ULL;

    for (;;) {
        ssize_t n = read(src_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (out_errno != NULL) {
                *out_errno = errno;
            }
            return KIRA_APFS_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        int wrc = write_all_fd(dst_fd, buf, (size_t)n, out_errno);
        if (wrc != KIRA_APFS_OK) {
            return wrc;
        }
        total += (uint64_t)n;
    }

    if (out_bytes != NULL) {
        *out_bytes = total;
    }
    return KIRA_APFS_OK;
}

/* -------------------------------------------------------------------------
 * APFS clonefile(2) CoW + Linux FICLONE & TOCTOU/Symlink Guard
 * ------------------------------------------------------------------------- */

int kira_apfs_clone_file(const char *src_path, const char *dst_path,
                         uint32_t flags, kira_apfs_clone_result_t *out_res) {
    if (out_res != NULL) {
        memset(out_res, 0, sizeof(*out_res));
    }
    if ((flags & ~KIRA_CLONE_ALL_FLAGS) != 0U) {
        return KIRA_APFS_ERR_INVALID;
    }

    int rc = kira_apfs_validate_path(src_path, false);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    rc = kira_apfs_validate_path(dst_path, false);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }

    bool nofollow_any = (flags & KIRA_CLONE_NOFOLLOW_ANY) != 0U;
    bool nofollow_leaf = nofollow_any || ((flags & KIRA_CLONE_NOFOLLOW) != 0U);

    int src_dir_fd = -1;
    int dst_dir_fd = -1;
    int src_fd = -1;
    int dst_fd = -1;
    int sys_err = 0;
    char src_leaf[256];
    char dst_leaf[256];
    bool dst_created = false;

    rc = open_parent_dir_guarded(src_path, nofollow_any, &src_dir_fd,
                                 src_leaf, sizeof(src_leaf), &sys_err);
    if (rc != KIRA_APFS_OK) {
        goto cleanup;
    }

    /* Pre-check lstat on source leaf to catch symlinks/sockets/FIFOs cleanly */
    struct stat pre_st;
    memset(&pre_st, 0, sizeof(pre_st));
    if (fstatat(src_dir_fd, src_leaf, &pre_st, AT_SYMLINK_NOFOLLOW) < 0) {
        sys_err = errno;
        rc = (sys_err == ENOENT) ? KIRA_APFS_ERR_NOT_FOUND : KIRA_APFS_ERR_IO;
        goto cleanup;
    }
    if (S_ISLNK(pre_st.st_mode)) {
        if (nofollow_leaf) {
            rc = KIRA_APFS_ERR_SYMLINK;
            goto cleanup;
        }
    } else {
        rc = classify_stat_mode(pre_st.st_mode);
        if (rc != KIRA_APFS_OK) {
            goto cleanup;
        }
    }

    int src_open_flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (nofollow_leaf) {
        src_open_flags |= O_NOFOLLOW;
    }
    src_fd = openat(src_dir_fd, src_leaf, src_open_flags);
    if (src_fd < 0) {
        sys_err = errno;
        if (sys_err == ELOOP) {
            rc = KIRA_APFS_ERR_SYMLINK;
        } else if (sys_err == ENOENT) {
            rc = KIRA_APFS_ERR_NOT_FOUND;
        } else if (sys_err == EISDIR) {
            rc = KIRA_APFS_ERR_IS_DIR;
        } else {
            rc = KIRA_APFS_ERR_IO;
        }
        goto cleanup;
    }

    /* Post-open fstat closes TOCTOU window between fstatat and openat */
    struct stat src_st;
    memset(&src_st, 0, sizeof(src_st));
    if (fstat(src_fd, &src_st) < 0) {
        sys_err = errno;
        rc = KIRA_APFS_ERR_IO;
        goto cleanup;
    }
    rc = classify_stat_mode(src_st.st_mode);
    if (rc != KIRA_APFS_OK) {
        goto cleanup;
    }

    rc = open_parent_dir_guarded(dst_path, nofollow_any, &dst_dir_fd,
                                 dst_leaf, sizeof(dst_leaf), &sys_err);
    if (rc != KIRA_APFS_OK) {
        goto cleanup;
    }

    mode_t dst_mode = (mode_t)(src_st.st_mode & 0777U);
    dst_fd = openat(dst_dir_fd, dst_leaf,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    dst_mode);
    if (dst_fd < 0) {
        sys_err = errno;
        if (sys_err == EEXIST) {
            struct stat existing_st;
            memset(&existing_st, 0, sizeof(existing_st));
            if (nofollow_any &&
                fstatat(dst_dir_fd, dst_leaf, &existing_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(existing_st.st_mode)) {
                rc = KIRA_APFS_ERR_SYMLINK;
            } else {
                rc = KIRA_APFS_ERR_EXISTS;
            }
        } else if (sys_err == ELOOP) {
            rc = KIRA_APFS_ERR_SYMLINK;
        } else if (sys_err == EISDIR) {
            rc = KIRA_APFS_ERR_IS_DIR;
        } else {
            rc = KIRA_APFS_ERR_IO;
        }
        goto cleanup;
    }
    dst_created = true;

    uint32_t method = KIRA_APFS_METHOD_NONE;
    uint8_t cow_shared = 0U;
    uint64_t bytes_cloned = 0ULL;
    bool did_ficlone = false;

#if defined(__linux__) && defined(FICLONE)
    if (ioctl(dst_fd, FICLONE, src_fd) == 0) {
        did_ficlone = true;
        method = KIRA_APFS_METHOD_FICLONE;
        cow_shared = 1U;
        bytes_cloned = (src_st.st_size > 0) ? (uint64_t)src_st.st_size : 0ULL;
    } else {
        sys_err = errno;
    }
#else
    sys_err = ENOSYS;
#endif

    if (!did_ficlone) {
        if ((flags & KIRA_CLONE_FALLBACK_COPY) == 0U) {
            rc = KIRA_APFS_ERR_UNSUPPORTED;
            goto cleanup;
        }
        rc = copy_fd_bounded(src_fd, dst_fd, &bytes_cloned, &sys_err);
        if (rc != KIRA_APFS_OK) {
            goto cleanup;
        }
        method = KIRA_APFS_METHOD_COPY;
        cow_shared = 0U;
    }

    (void)fchmod(dst_fd, dst_mode);
    if (fsync(dst_fd) < 0) {
        sys_err = errno;
        rc = KIRA_APFS_ERR_IO;
        goto cleanup;
    }
    (void)fsync(dst_dir_fd);

    struct stat dst_st;
    memset(&dst_st, 0, sizeof(dst_st));
    if (fstat(dst_fd, &dst_st) < 0) {
        sys_err = errno;
        rc = KIRA_APFS_ERR_IO;
        goto cleanup;
    }

    if (out_res != NULL) {
        out_res->method = method;
        out_res->flags_applied = flags;
        out_res->bytes_cloned = bytes_cloned;
        out_res->src_dev = (uint64_t)src_st.st_dev;
        out_res->src_ino = (uint64_t)src_st.st_ino;
        out_res->dst_dev = (uint64_t)dst_st.st_dev;
        out_res->dst_ino = (uint64_t)dst_st.st_ino;
        out_res->sys_errno = 0;
        out_res->cow_shared = cow_shared;
    }
    rc = KIRA_APFS_OK;

cleanup:
    if (rc != KIRA_APFS_OK && dst_created && dst_dir_fd >= 0) {
        (void)unlinkat(dst_dir_fd, dst_leaf, 0);
    }
    if (dst_fd >= 0) {
        close(dst_fd);
    }
    if (src_fd >= 0) {
        close(src_fd);
    }
    if (dst_dir_fd >= 0) {
        close(dst_dir_fd);
    }
    if (src_dir_fd >= 0) {
        close(src_dir_fd);
    }
    if (out_res != NULL && rc != KIRA_APFS_OK) {
        out_res->sys_errno = sys_err;
    }
    return rc;
}

/* -------------------------------------------------------------------------
 * Sealed System Volume (SSV) / EROFS / composefs Root & Merkle Verifier
 * ------------------------------------------------------------------------- */

int kira_ssv_seal_init(kira_ssv_seal_t *seal, kira_ssv_backend_t backend,
                       uint32_t block_size, uint64_t volume_gen,
                       const uint8_t *root_digest, size_t digest_len) {
    if (seal == NULL || root_digest == NULL) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (digest_len != KIRA_SSV_DIGEST_LEN) {
        return KIRA_APFS_ERR_BAD_DIGEST_LEN;
    }
    if (backend != KIRA_SSV_BACKEND_APFS_SSV &&
        backend != KIRA_SSV_BACKEND_EROFS_FSVERITY &&
        backend != KIRA_SSV_BACKEND_COMPOSEFS) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (block_size < KIRA_SSV_MIN_BLOCK_SIZE ||
        block_size > KIRA_SSV_MAX_BLOCK_SIZE ||
        !is_power_of_two_u32(block_size)) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (is_all_zero_32(root_digest)) {
        return KIRA_APFS_ERR_INVALID_SEAL;
    }

    memset(seal, 0, sizeof(*seal));
    seal->magic = KIRA_SSV_MAGIC;
    seal->backend = (uint32_t)backend;
    seal->flags = KIRA_SSV_FLAG_SEALED | KIRA_SSV_FLAG_RO_ROOT;
    if (backend == KIRA_SSV_BACKEND_EROFS_FSVERITY ||
        backend == KIRA_SSV_BACKEND_COMPOSEFS) {
        seal->flags |= KIRA_SSV_FLAG_FSVERITY;
    }
    seal->digest_len = KIRA_SSV_DIGEST_LEN;
    seal->block_size = block_size;
    seal->tree_depth = 0U;
    seal->volume_gen = volume_gen;
    memcpy(seal->root_digest, root_digest, KIRA_SSV_DIGEST_LEN);
    return KIRA_APFS_OK;
}

int kira_ssv_seal_validate(const kira_ssv_seal_t *seal) {
    if (seal == NULL) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (seal->magic != KIRA_SSV_MAGIC) {
        return KIRA_APFS_ERR_INVALID_SEAL;
    }
    if (seal->digest_len != KIRA_SSV_DIGEST_LEN) {
        return KIRA_APFS_ERR_BAD_DIGEST_LEN;
    }
    if ((seal->flags & KIRA_SSV_FLAG_SEALED) == 0U ||
        (seal->flags & KIRA_SSV_FLAG_RO_ROOT) == 0U) {
        return KIRA_APFS_ERR_NOT_IMMUTABLE;
    }
    if (seal->backend != (uint32_t)KIRA_SSV_BACKEND_APFS_SSV &&
        seal->backend != (uint32_t)KIRA_SSV_BACKEND_EROFS_FSVERITY &&
        seal->backend != (uint32_t)KIRA_SSV_BACKEND_COMPOSEFS) {
        return KIRA_APFS_ERR_INVALID_SEAL;
    }
    if (seal->block_size < KIRA_SSV_MIN_BLOCK_SIZE ||
        seal->block_size > KIRA_SSV_MAX_BLOCK_SIZE ||
        !is_power_of_two_u32(seal->block_size)) {
        return KIRA_APFS_ERR_INVALID_SEAL;
    }
    if (is_all_zero_32(seal->root_digest)) {
        return KIRA_APFS_ERR_INVALID_SEAL;
    }
    return KIRA_APFS_OK;
}

int kira_ssv_verify_root_digest(const kira_ssv_seal_t *seal,
                                const uint8_t *expected_root,
                                size_t expected_len) {
    int vrc = kira_ssv_seal_validate(seal);
    if (vrc != KIRA_APFS_OK) {
        return vrc;
    }
    if (expected_root == NULL) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (expected_len != KIRA_SSV_DIGEST_LEN) {
        return KIRA_APFS_ERR_BAD_DIGEST_LEN;
    }
    if (!ct_memeq_32(seal->root_digest, expected_root)) {
        return KIRA_APFS_ERR_DIGEST_MISMATCH;
    }
    return KIRA_APFS_OK;
}

int kira_ssv_verify_merkle_proof(const kira_ssv_seal_t *seal,
                                 const uint8_t *leaf_data, size_t leaf_len,
                                 const kira_ssv_proof_t *proof) {
    int vrc = kira_ssv_seal_validate(seal);
    if (vrc != KIRA_APFS_OK) {
        return vrc;
    }
    if ((leaf_data == NULL && leaf_len > 0U) || proof == NULL) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (proof->depth > KIRA_SSV_MAX_PROOF_DEPTH) {
        return KIRA_APFS_ERR_INVALID;
    }

    uint8_t cur[KIRA_SSV_DIGEST_LEN];
    uint8_t next[KIRA_SSV_DIGEST_LEN];
    kira_ssv_hash_leaf(leaf_data, leaf_len, cur);

    for (uint32_t i = 0U; i < proof->depth; ++i) {
        if (proof->steps[i].is_right_sibling > 1U) {
            return KIRA_APFS_ERR_INVALID;
        }
        if (proof->steps[i].is_right_sibling == 1U) {
            kira_ssv_hash_node(cur, proof->steps[i].sibling, next);
        } else {
            kira_ssv_hash_node(proof->steps[i].sibling, cur, next);
        }
        memcpy(cur, next, KIRA_SSV_DIGEST_LEN);
    }

    if (!ct_memeq_32(cur, seal->root_digest)) {
        return KIRA_APFS_ERR_DIGEST_MISMATCH;
    }
    return KIRA_APFS_OK;
}

int kira_ssv_verify_immutable_mount(const kira_ssv_seal_t *seal,
                                    const char *mount_root,
                                    const char *target_path,
                                    uint32_t mount_flags) {
    int vrc = kira_ssv_seal_validate(seal);
    if (vrc != KIRA_APFS_OK) {
        return vrc;
    }
    if ((mount_flags & KIRA_SSV_MNT_RDONLY) == 0U ||
        (mount_flags & KIRA_SSV_MNT_RW) != 0U ||
        (mount_flags & KIRA_SSV_MNT_UNSIGNED) != 0U) {
        return KIRA_APFS_ERR_NOT_IMMUTABLE;
    }

    vrc = kira_apfs_validate_path(mount_root, true);
    if (vrc != KIRA_APFS_OK) {
        return vrc;
    }
    vrc = kira_apfs_validate_path(target_path, true);
    if (vrc != KIRA_APFS_OK) {
        return vrc;
    }
    if (!path_within_prefix(target_path, mount_root, NULL)) {
        return KIRA_APFS_ERR_OUT_OF_ROOT;
    }
    return KIRA_APFS_OK;
}

/* -------------------------------------------------------------------------
 * Firmlink RO/RW Volume Mapping Resolver
 * ------------------------------------------------------------------------- */

int kira_firmlink_table_init(kira_firmlink_table_t *tbl,
                             const char *ro_root, const char *rw_root) {
    if (tbl == NULL || ro_root == NULL || rw_root == NULL) {
        return KIRA_APFS_ERR_INVALID;
    }
    int rc = kira_apfs_validate_path(ro_root, true);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    rc = kira_apfs_validate_path(rw_root, true);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }

    size_t ro_len = trimmed_prefix_len(ro_root);
    size_t rw_len = trimmed_prefix_len(rw_root);
    if (ro_len == rw_len && strncmp(ro_root, rw_root, ro_len) == 0) {
        return KIRA_APFS_ERR_INVALID;
    }

    memset(tbl, 0, sizeof(*tbl));
    rc = safe_copy_str(tbl->ro_volume_root, sizeof(tbl->ro_volume_root), ro_root);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    rc = safe_copy_str(tbl->rw_volume_root, sizeof(tbl->rw_volume_root), rw_root);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    tbl->magic = KIRA_FIRMLINK_MAGIC;
    tbl->count = 0U;
    return KIRA_APFS_OK;
}

int kira_firmlink_add(kira_firmlink_table_t *tbl,
                      const char *ro_prefix, const char *rw_target,
                      uint32_t flags) {
    if (tbl == NULL || tbl->magic != KIRA_FIRMLINK_MAGIC) {
        return KIRA_APFS_ERR_INVALID;
    }
    if (tbl->count >= KIRA_FIRMLINK_MAX_ENTRIES) {
        return KIRA_APFS_ERR_TABLE_FULL;
    }

    int rc = kira_apfs_validate_path(ro_prefix, true);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    rc = kira_apfs_validate_path(rw_target, true);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }

    /* Firmlink cannot remap the entire root "/" directly */
    if (trimmed_prefix_len(ro_prefix) <= 1U) {
        return KIRA_APFS_ERR_INVALID;
    }
    /* RO prefix must belong to the RO volume root */
    if (!path_within_prefix(ro_prefix, tbl->ro_volume_root, NULL)) {
        return KIRA_APFS_ERR_OUT_OF_ROOT;
    }
    /* RW target must reside strictly within the RW data volume root */
    if (!path_within_prefix(rw_target, tbl->rw_volume_root, NULL)) {
        return KIRA_APFS_ERR_OUT_OF_ROOT;
    }

    size_t new_plen = trimmed_prefix_len(ro_prefix);
    for (uint32_t i = 0U; i < tbl->count; ++i) {
        size_t existing_plen = trimmed_prefix_len(tbl->entries[i].ro_prefix);
        if (existing_plen == new_plen &&
            strncmp(tbl->entries[i].ro_prefix, ro_prefix, new_plen) == 0) {
            return KIRA_APFS_ERR_EXISTS;
        }
    }

    kira_firmlink_entry_t *ent = &tbl->entries[tbl->count];
    memset(ent, 0, sizeof(*ent));
    rc = safe_copy_str(ent->ro_prefix, sizeof(ent->ro_prefix), ro_prefix);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    rc = safe_copy_str(ent->rw_target, sizeof(ent->rw_target), rw_target);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    ent->flags = flags | KIRA_FIRMLINK_ACTIVE;
    tbl->count += 1U;
    return KIRA_APFS_OK;
}

int kira_firmlink_resolve(const kira_firmlink_table_t *tbl,
                          const char *logical_path, bool require_write,
                          kira_firmlink_resolved_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
        out->entry_index = -1;
    }
    if (tbl == NULL || tbl->magic != KIRA_FIRMLINK_MAGIC || out == NULL) {
        return KIRA_APFS_ERR_INVALID;
    }

    int rc = kira_apfs_validate_path(logical_path, true);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }

    /* Longest-prefix firmlink match on path segment boundary */
    int32_t best_idx = -1;
    size_t best_plen = 0U;
    for (uint32_t i = 0U; i < tbl->count; ++i) {
        if ((tbl->entries[i].flags & KIRA_FIRMLINK_ACTIVE) == 0U) {
            continue;
        }
        size_t plen = 0U;
        if (path_within_prefix(logical_path, tbl->entries[i].ro_prefix, &plen)) {
            if (plen > best_plen) {
                best_plen = plen;
                best_idx = (int32_t)i;
            }
        }
    }

    if (best_idx >= 0) {
        const kira_firmlink_entry_t *ent = &tbl->entries[(uint32_t)best_idx];
        size_t rw_len = trimmed_prefix_len(ent->rw_target);
        const char *suffix = logical_path + best_plen;
        size_t suffix_len = strlen(suffix);

        if (rw_len + suffix_len >= sizeof(out->resolved_path)) {
            return KIRA_APFS_ERR_PATH_TOO_LONG;
        }
        memcpy(out->resolved_path, ent->rw_target, rw_len);
        memcpy(out->resolved_path + rw_len, suffix, suffix_len + 1U);

        out->entry_index = best_idx;
        out->matched_firmlink = 1U;
        out->is_writable = ((ent->flags & KIRA_FIRMLINK_ALLOW_WRITE) != 0U) ? 1U : 0U;

        if (require_write && out->is_writable == 0U) {
            return KIRA_APFS_ERR_RO_VOLUME;
        }
        return KIRA_APFS_OK;
    }

    /* No firmlink matched: remains on sealed RO volume */
    rc = safe_copy_str(out->resolved_path, sizeof(out->resolved_path), logical_path);
    if (rc != KIRA_APFS_OK) {
        return rc;
    }
    out->entry_index = -1;
    out->matched_firmlink = 0U;
    out->is_writable = 0U;

    if (require_write) {
        return KIRA_APFS_ERR_RO_VOLUME;
    }
    return KIRA_APFS_OK;
}

/* -------------------------------------------------------------------------
 * Built-in Self-Test (Zero Heap, Zero Static .bss, Read-Only FS Safe)
 * ------------------------------------------------------------------------- */

int kira_apfs_clone_selftest(void) {
    /* 1. Verify FIPS 180-4 SHA-256("abc") */
    static const uint8_t k_abc_expected[KIRA_SSV_DIGEST_LEN] = {
        0xbaU, 0x78U, 0x16U, 0xbfU, 0x8fU, 0x01U, 0xcfU, 0xeaU,
        0x41U, 0x41U, 0x40U, 0xdeU, 0x5dU, 0xaeU, 0x22U, 0x23U,
        0xb0U, 0x03U, 0x61U, 0xa3U, 0x96U, 0x17U, 0x7aU, 0x9cU,
        0xb4U, 0x10U, 0xffU, 0x61U, 0xf2U, 0x00U, 0x15U, 0xadU
    };
    uint8_t digest[KIRA_SSV_DIGEST_LEN];
    kira_ssv_sha256((const uint8_t *)"abc", 3U, digest);
    if (!ct_memeq_32(digest, k_abc_expected)) {
        return -1;
    }

    /* 2. Build a 2-leaf Merkle tree and verify SSV seal + proof */
    const uint8_t leaf0[] = "kira-ssv-block-0";
    const uint8_t leaf1[] = "kira-ssv-block-1";
    uint8_t h0[KIRA_SSV_DIGEST_LEN];
    uint8_t h1[KIRA_SSV_DIGEST_LEN];
    uint8_t root[KIRA_SSV_DIGEST_LEN];
    kira_ssv_hash_leaf(leaf0, sizeof(leaf0) - 1U, h0);
    kira_ssv_hash_leaf(leaf1, sizeof(leaf1) - 1U, h1);
    kira_ssv_hash_node(h0, h1, root);

    kira_ssv_seal_t seal;
    if (kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_COMPOSEFS, 4096U, 1ULL,
                           root, 16U) != KIRA_APFS_ERR_BAD_DIGEST_LEN) {
        return -2;
    }
    if (kira_ssv_seal_init(&seal, KIRA_SSV_BACKEND_COMPOSEFS, 4096U, 1ULL,
                           root, KIRA_SSV_DIGEST_LEN) != KIRA_APFS_OK) {
        return -3;
    }
    if (kira_ssv_verify_root_digest(&seal, root, KIRA_SSV_DIGEST_LEN) != KIRA_APFS_OK) {
        return -4;
    }

    kira_ssv_proof_t proof;
    memset(&proof, 0, sizeof(proof));
    proof.depth = 1U;
    memcpy(proof.steps[0].sibling, h1, KIRA_SSV_DIGEST_LEN);
    proof.steps[0].is_right_sibling = 1U;
    if (kira_ssv_verify_merkle_proof(&seal, leaf0, sizeof(leaf0) - 1U, &proof) != KIRA_APFS_OK) {
        return -5;
    }

    /* Tampered leaf must fail */
    const uint8_t bad_leaf[] = "kira-ssv-block-X";
    if (kira_ssv_verify_merkle_proof(&seal, bad_leaf, sizeof(bad_leaf) - 1U,
                                     &proof) != KIRA_APFS_ERR_DIGEST_MISMATCH) {
        return -6;
    }

    /* 3. Immutable mount boundary check */
    if (kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot/usr/bin/init",
                                        KIRA_SSV_MNT_RDONLY | KIRA_SSV_MNT_COMPOSEFS) != KIRA_APFS_OK) {
        return -7;
    }
    if (kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot2/evil",
                                        KIRA_SSV_MNT_RDONLY) != KIRA_APFS_ERR_OUT_OF_ROOT) {
        return -8;
    }
    if (kira_ssv_verify_immutable_mount(&seal, "/sysroot", "/sysroot/etc",
                                        KIRA_SSV_MNT_RW) != KIRA_APFS_ERR_NOT_IMMUTABLE) {
        return -9;
    }

    /* 4. Firmlink RO/RW volume mapping */
    kira_firmlink_table_t tbl;
    if (kira_firmlink_table_init(&tbl, "/", "/System/Volumes/Data") != KIRA_APFS_OK) {
        return -10;
    }
    if (kira_firmlink_add(&tbl, "/Users", "/System/Volumes/Data/Users",
                          KIRA_FIRMLINK_ALLOW_WRITE | KIRA_FIRMLINK_CROSS_VOL) != KIRA_APFS_OK) {
        return -11;
    }
    /* Firmlink escaping outside RW root must fail */
    if (kira_firmlink_add(&tbl, "/Apps", "/etc/evil",
                          KIRA_FIRMLINK_ALLOW_WRITE) != KIRA_APFS_ERR_OUT_OF_ROOT) {
        return -12;
    }

    kira_firmlink_resolved_t res;
    if (kira_firmlink_resolve(&tbl, "/Users/kira/docs", true, &res) != KIRA_APFS_OK ||
        res.matched_firmlink != 1U || res.is_writable != 1U ||
        strcmp(res.resolved_path, "/System/Volumes/Data/Users/kira/docs") != 0) {
        return -13;
    }
    /* Non-firmlink RO path must reject writes */
    if (kira_firmlink_resolve(&tbl, "/System/Library/Core", true, &res) != KIRA_APFS_ERR_RO_VOLUME) {
        return -14;
    }

    /* 5. Path traversal rejection on clone API */
    if (kira_apfs_clone_file("/tmp/../etc/passwd", "/tmp/out",
                             KIRA_CLONE_NOFOLLOW_ANY, NULL) != KIRA_APFS_ERR_TRAVERSAL) {
        return -15;
    }

    return 0;
}
