#define _GNU_SOURCE

#include "kira_txpkg.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <linux/fsverity.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1U << 1)
#endif

#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

#ifndef FS_VERITY_FL
#define FS_VERITY_FL 0x00100000
#endif

#define TXPKG_DIR_FLAGS       (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define TXPKG_MAX_REL         512U
#define TXPKG_IO_BUF_LEN      16384U
#define TXPKG_WALK_MAX_DEPTH  16U
#define TXPKG_MANIFEST_NAME   ".kira_manifest"
#define TXPKG_TRAIN_STATE_FN  ".kira_train.state"

/* Optional link-time Ed25519 hooks from src/common/kira_ed25519.c.
 * Weak linkage preserves standalone compilation for unit tests that do not
 * link kira_ed25519.c; commit_manifest_swap() fails closed (-ENOSYS) if absent. */
extern int kira_ed25519_verify(const uint8_t pk[32], const uint8_t *msg,
                               size_t msg_len, const uint8_t sig[64]) __attribute__((weak));
extern void kira_ed25519_derive_public(const uint8_t seed[32],
                                       uint8_t pk[32]) __attribute__((weak));
extern void kira_ed25519_sign(const uint8_t seed[32], const uint8_t pk[32],
                              const uint8_t *msg, size_t msg_len,
                              uint8_t sig[64]) __attribute__((weak));

/* =========================================================================
 * Self-contained pure C11 FIPS 180-4 SHA-256 & Constant-Time Helpers
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
} tx_sha256_ctx_t;

static const uint32_t k_sha256[64] = {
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

static inline uint32_t tx_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static int tx_ct_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (int)diff;
}

static bool tx_is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0U;
}

static void tx_put_le32(uint8_t dst[4], uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void tx_put_le64(uint8_t dst[8], uint64_t v) {
    for (size_t i = 0U; i < 8U; i++) {
        dst[i] = (uint8_t)((v >> (i * 8U)) & 0xFFU);
    }
}

static void tx_bytes_to_hex(const uint8_t digest[32], char out_hex[65]) {
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0U; i < 32U; i++) {
        out_hex[i * 2U]      = k_hex[(digest[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = k_hex[digest[i] & 0x0FU];
    }
    out_hex[64] = '\0';
}

static void tx_sha256_transform(tx_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16U; i++) {
        w[i] = ((uint32_t)block[i * 4U] << 24) |
               ((uint32_t)block[i * 4U + 1U] << 16) |
               ((uint32_t)block[i * 4U + 2U] << 8) |
               ((uint32_t)block[i * 4U + 3U]);
    }
    for (size_t i = 16U; i < 64U; i++) {
        uint32_t s0 = tx_rotr32(w[i - 15U], 7U) ^ tx_rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3);
        uint32_t s1 = tx_rotr32(w[i - 2U], 17U) ^ tx_rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64U; i++) {
        uint32_t S1 = tx_rotr32(e, 6U) ^ tx_rotr32(e, 11U) ^ tx_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + k_sha256[i] + w[i];
        uint32_t S0 = tx_rotr32(a, 2U) ^ tx_rotr32(a, 13U) ^ tx_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void tx_sha256_init(tx_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0U;
    ctx->buflen = 0U;
}

static void tx_sha256_update(tx_sha256_ctx_t *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0U) {
        size_t take = 64U - ctx->buflen;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        ctx->bitcount += (uint64_t)take * 8U;
        p += take;
        len -= take;
        if (ctx->buflen == 64U) {
            tx_sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0U;
        }
    }
}

static void tx_sha256_final_raw(tx_sha256_ctx_t *ctx, uint8_t out_digest[32]) {
    uint64_t total_bits = ctx->bitcount;

    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        while (ctx->buflen < 64U) {
            ctx->buf[ctx->buflen++] = 0x00U;
        }
        tx_sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0U;
    }
    while (ctx->buflen < 56U) {
        ctx->buf[ctx->buflen++] = 0x00U;
    }
    for (int i = 7; i >= 0; i--) {
        ctx->buf[56U + (size_t)(7 - i)] = (uint8_t)((total_bits >> (i * 8)) & 0xffU);
    }
    tx_sha256_transform(ctx, ctx->buf);

    for (size_t i = 0U; i < 8U; i++) {
        uint32_t v = ctx->state[i];
        out_digest[i * 4U]      = (uint8_t)((v >> 24U) & 0xFFU);
        out_digest[i * 4U + 1U] = (uint8_t)((v >> 16U) & 0xFFU);
        out_digest[i * 4U + 2U] = (uint8_t)((v >> 8U) & 0xFFU);
        out_digest[i * 4U + 3U] = (uint8_t)(v & 0xFFU);
    }
}

static void tx_sha256_buf_raw(const void *data, size_t len, uint8_t out_digest[32]) {
    tx_sha256_ctx_t ctx;
    tx_sha256_init(&ctx);
    if (len > 0U && data != NULL) {
        tx_sha256_update(&ctx, data, len);
    }
    tx_sha256_final_raw(&ctx, out_digest);
}

static void tx_sha256_buf_hex(const void *data, size_t len, char out_hex[65]) {
    uint8_t digest[32];
    tx_sha256_buf_raw(data, len, digest);
    tx_bytes_to_hex(digest, out_hex);
}

static int tx_sha256_fd_raw(int fd, uint8_t out_digest[32]) {
    tx_sha256_ctx_t ctx;
    uint8_t buf[TXPKG_IO_BUF_LEN];
    tx_sha256_init(&ctx);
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
        tx_sha256_update(&ctx, buf, (size_t)n);
    }
    tx_sha256_final_raw(&ctx, out_digest);
    return 0;
}

static int tx_sha256_fd_hex(int fd, char out_hex[65]) {
    uint8_t digest[32];
    int rc = tx_sha256_fd_raw(fd, digest);
    if (rc < 0) {
        return rc;
    }
    tx_bytes_to_hex(digest, out_hex);
    return 0;
}

/* =========================================================================
 * Validation & Low-Level Syscall Helpers
 * ========================================================================= */

static bool tx_is_valid_sha256_hex(const char *hex) {
    if (hex == NULL) {
        return false;
    }
    for (size_t i = 0; i < KIRA_TXPKG_HASH_HEX_LEN; i++) {
        char c = hex[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return false;
        }
    }
    return hex[KIRA_TXPKG_HASH_HEX_LEN] == '\0';
}

static bool tx_is_valid_rel_name(const char *rel_name) {
    if (rel_name == NULL || rel_name[0] == '\0' || rel_name[0] == '/') {
        return false;
    }
    size_t total = strlen(rel_name);
    if (total == 0U || total > TXPKG_MAX_REL || rel_name[total - 1U] == '/') {
        return false;
    }

    const char *p = rel_name;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t comp_len = (slash != NULL) ? (size_t)(slash - p) : strlen(p);
        if (comp_len == 0U || comp_len > 255U) {
            return false;
        }
        if ((comp_len == 1U && p[0] == '.') ||
            (comp_len == 2U && p[0] == '.' && p[1] == '.')) {
            return false;
        }
        if (slash == NULL) {
            break;
        }
        p = slash + 1;
    }
    return true;
}

static int tx_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0U) {
        ssize_t n = write(fd, p, rem);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        p += (size_t)n;
        rem -= (size_t)n;
    }
    return 0;
}

static int tx_read_exact(int fd, void *buf, size_t len) {
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        ssize_t n = read(fd, dst + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EBADMSG;
        }
        got += (size_t)n;
    }
    return 0;
}

static int tx_renameat2_exchange(int olddirfd, const char *oldpath,
                                 int newdirfd, const char *newpath) {
    long rc = syscall(SYS_renameat2, olddirfd, oldpath, newdirfd, newpath,
                      (unsigned int)RENAME_EXCHANGE);
    if (rc != 0) {
        return -errno;
    }
    return 0;
}

static int tx_open_root_fd(const kira_txpkg_store_t *s) {
    if (s == NULL || s->root_dir[0] == '\0') {
        return -EINVAL;
    }
    int fd = open(s->root_dir, TXPKG_DIR_FLAGS);
    if (fd < 0) {
        return -errno;
    }
    return fd;
}

static int tx_ensure_subdir(int parent_fd, const char *name) {
    if (mkdirat(parent_fd, name, 0755) < 0 && errno != EEXIST) {
        return -errno;
    }
    int sub_fd = openat(parent_fd, name, TXPKG_DIR_FLAGS);
    if (sub_fd < 0) {
        return -errno;
    }
    close(sub_fd);
    return 0;
}

static int tx_fsync_tree_fd(int dir_fd) {
    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return -errno;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        return -err;
    }
    rewinddir(d);

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            rc = -errno;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub_fd = openat(dir_fd, de->d_name, TXPKG_DIR_FLAGS);
            if (sub_fd < 0) {
                rc = -errno;
                break;
            }
            rc = tx_fsync_tree_fd(sub_fd);
            close(sub_fd);
            if (rc < 0) {
                break;
            }
        } else if (S_ISREG(st.st_mode)) {
            int f_fd = openat(dir_fd, de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (f_fd < 0) {
                rc = -errno;
                break;
            }
            if (fsync(f_fd) < 0) {
                rc = -errno;
            }
            close(f_fd);
            if (rc < 0) {
                break;
            }
        }
    }

    closedir(d);
    if (rc == 0 && fsync(dir_fd) < 0) {
        rc = -errno;
    }
    return rc;
}

static int tx_rm_rf_at(int parent_fd, const char *name) {
    struct stat st;
    if (fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
        return (errno == ENOENT) ? 0 : -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (unlinkat(parent_fd, name, 0) < 0) {
            return -errno;
        }
        return 0;
    }

    int sub_fd = openat(parent_fd, name, TXPKG_DIR_FLAGS);
    if (sub_fd < 0) {
        return -errno;
    }
    int dup_fd = fcntl(sub_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        int err = errno;
        close(sub_fd);
        return -err;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        close(sub_fd);
        return -err;
    }

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        rc = tx_rm_rf_at(sub_fd, de->d_name);
        if (rc < 0) {
            break;
        }
    }

    closedir(d);
    close(sub_fd);
    if (rc == 0) {
        if (unlinkat(parent_fd, name, AT_REMOVEDIR) < 0) {
            return -errno;
        }
    }
    return rc;
}

/* =========================================================================
 * Persistent Generation State (.kira_state)
 * ========================================================================= */

static int tx_save_state(int root_fd, uint64_t current_gen, uint64_t previous_gen) {
    char payload[96];
    int n = snprintf(payload, sizeof(payload), "%" PRIu64 " %" PRIu64 "\n",
                     current_gen, previous_gen);
    if (n <= 0 || (size_t)n >= sizeof(payload)) {
        return -EIO;
    }

    (void)unlinkat(root_fd, ".kira_state.tmp", 0);
    int fd = openat(root_fd, ".kira_state.tmp",
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    int rc = tx_write_all(fd, payload, (size_t)n);
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }
    close(fd);
    if (rc < 0) {
        (void)unlinkat(root_fd, ".kira_state.tmp", 0);
        return rc;
    }
    if (renameat(root_fd, ".kira_state.tmp", root_fd, ".kira_state") < 0) {
        int err = errno;
        (void)unlinkat(root_fd, ".kira_state.tmp", 0);
        return -err;
    }
    if (fsync(root_fd) < 0) {
        return -errno;
    }
    return 0;
}

static void tx_load_state(int root_fd, uint64_t *current_gen, uint64_t *previous_gen) {
    *current_gen = 0U;
    *previous_gen = 0U;
    int fd = openat(root_fd, ".kira_state", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return;
    }
    char buf[96];
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (n <= 0) {
        return;
    }
    buf[n] = '\0';
    uint64_t c = 0U;
    uint64_t p = 0U;
    if (sscanf(buf, "%" SCNu64 " %" SCNu64, &c, &p) == 2) {
        *current_gen = c;
        *previous_gen = p;
    }
}

static int tx_count_cas_objects(int cas_fd, uint32_t *out_count) {
    int dup_fd = fcntl(cas_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return -errno;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        return -err;
    }
    uint32_t count = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!tx_is_valid_sha256_hex(de->d_name)) {
            continue;
        }
        struct stat st;
        if (fstatat(cas_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode)) {
            count++;
        }
    }
    closedir(d);
    *out_count = count;
    return 0;
}

static bool tx_probe_fsverity_fd(int fd) {
    struct {
        struct fsverity_digest hdr;
        uint8_t digest[64];
    } meas;
    memset(&meas, 0, sizeof(meas));
    meas.hdr.digest_size = sizeof(meas.digest);
    if (ioctl(fd, FS_IOC_MEASURE_VERITY, &meas) == 0) {
        return true;
    }
    return false;
}

static bool tx_probe_fsverity_support_dir(int root_fd) {
    const char *probe_name = ".kira_verity_probe";
    (void)unlinkat(root_fd, probe_name, 0);
    int fd = openat(root_fd, probe_name,
                    O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    uint8_t byte = 0x5AU;
    (void)tx_write_all(fd, &byte, 1U);
    close(fd);

    bool supported = false;
    int rfd = openat(root_fd, probe_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (rfd >= 0) {
        struct {
            struct fsverity_digest hdr;
            uint8_t digest[64];
        } meas;
        memset(&meas, 0, sizeof(meas));
        meas.hdr.digest_size = sizeof(meas.digest);
        if (ioctl(rfd, FS_IOC_MEASURE_VERITY, &meas) == 0) {
            supported = true;
        } else if (errno == ENODATA) {
            /* ENODATA means filesystem supports fs-verity; file just isn't enabled. */
            supported = true;
        }
        close(rfd);
    }
    (void)unlinkat(root_fd, probe_name, 0);
    return supported;
}

/* =========================================================================
 * Reachable Digest Set (for Mark-and-Sweep GC)
 * ========================================================================= */

typedef struct {
    char (*hashes)[65];
    size_t count;
    size_t cap;
} tx_hash_set_t;

static void tx_hash_set_free(tx_hash_set_t *set) {
    free(set->hashes);
    set->hashes = NULL;
    set->count = 0U;
    set->cap = 0U;
}

static bool tx_hash_set_contains(const tx_hash_set_t *set, const char *hex) {
    for (size_t i = 0; i < set->count; i++) {
        if (memcmp(set->hashes[i], hex, KIRA_TXPKG_HASH_HEX_LEN) == 0) {
            return true;
        }
    }
    return false;
}

static int tx_hash_set_add(tx_hash_set_t *set, const char hex[65]) {
    if (tx_hash_set_contains(set, hex)) {
        return 0;
    }
    if (set->count == set->cap) {
        size_t new_cap = (set->cap == 0U) ? 32U : (set->cap * 2U);
        char (*next)[65] = realloc(set->hashes, new_cap * sizeof(*next));
        if (next == NULL) {
            return -ENOMEM;
        }
        set->hashes = next;
        set->cap = new_cap;
    }
    memcpy(set->hashes[set->count], hex, 65U);
    set->count++;
    return 0;
}

static int tx_mark_tree_fd(int dir_fd, tx_hash_set_t *set) {
    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return -errno;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        return -err;
    }
    rewinddir(d);

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            rc = -errno;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub_fd = openat(dir_fd, de->d_name, TXPKG_DIR_FLAGS);
            if (sub_fd < 0) {
                rc = -errno;
                break;
            }
            rc = tx_mark_tree_fd(sub_fd, set);
            close(sub_fd);
            if (rc < 0) {
                break;
            }
        } else if (S_ISREG(st.st_mode)) {
            int f_fd = openat(dir_fd, de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (f_fd < 0) {
                rc = -errno;
                break;
            }
            char hex[65];
            rc = tx_sha256_fd_hex(f_fd, hex);
            close(f_fd);
            if (rc < 0) {
                break;
            }
            rc = tx_hash_set_add(set, hex);
            if (rc < 0) {
                break;
            }
        }
    }

    closedir(d);
    return rc;
}

/* =========================================================================
 * Sealed Bundle Transaction Manifest Helpers
 * ========================================================================= */

static int tx_train_state_path(const kira_txpkg_store_t *s, char *out, size_t cap) {
    if (s == NULL || s->root_dir[0] == '\0' || out == NULL || cap == 0U) {
        return -EINVAL;
    }
    int n = snprintf(out, cap, "%s/%s", s->root_dir, TXPKG_TRAIN_STATE_FN);
    if (n <= 0 || (size_t)n >= cap) {
        return -ENAMETOOLONG;
    }
    return 0;
}

int kira_txpkg_manifest_compute_root(const kira_btm_header_t *hdr,
                                     const kira_btm_entry_t *entries,
                                     uint8_t out_root[32]) {
    if (hdr == NULL || entries == NULL || out_root == NULL) {
        return -EINVAL;
    }
    if (hdr->magic != KIRA_BTM_MAGIC || hdr->version != KIRA_BTM_VERSION) {
        return -EINVAL;
    }
    if (hdr->gen_id == 0U || hdr->entry_count == 0U || hdr->entry_count > KIRA_BTM_MAX_FILES) {
        return -EINVAL;
    }
    size_t bid_len = strnlen(hdr->bundle_id, sizeof(hdr->bundle_id));
    if (bid_len == 0U || bid_len >= sizeof(hdr->bundle_id)) {
        return -EINVAL;
    }

    static const uint8_t k_btm_domain[12] = {
        'K', 'I', 'R', 'A', '-', 'B', 'T', 'M', '-', 'v', '1', '\0'
    };

    tx_sha256_ctx_t ctx;
    uint8_t u32_buf[4];
    uint8_t u64_buf[8];

    tx_sha256_init(&ctx);
    tx_sha256_update(&ctx, k_btm_domain, sizeof(k_btm_domain));

    tx_put_le32(u32_buf, hdr->magic);
    tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));
    tx_put_le32(u32_buf, hdr->version);
    tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));
    tx_put_le64(u64_buf, hdr->gen_id);
    tx_sha256_update(&ctx, u64_buf, sizeof(u64_buf));
    tx_put_le64(u64_buf, hdr->security_epoch);
    tx_sha256_update(&ctx, u64_buf, sizeof(u64_buf));
    tx_put_le32(u32_buf, (uint32_t)bid_len);
    tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));
    tx_sha256_update(&ctx, hdr->bundle_id, bid_len + 1U);
    tx_sha256_update(&ctx, hdr->publisher_key_fp, sizeof(hdr->publisher_key_fp));
    tx_put_le32(u32_buf, hdr->entry_count);
    tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));

    const uint32_t allowed_flags = KIRA_BTM_FLAG_REQUIRE_FSVERITY | KIRA_BTM_FLAG_EXECUTABLE;

    for (uint32_t i = 0U; i < hdr->entry_count; i++) {
        const kira_btm_entry_t *e = &entries[i];
        size_t rlen = strnlen(e->rel_path, sizeof(e->rel_path));
        if (rlen == 0U || rlen >= sizeof(e->rel_path)) {
            return -EINVAL;
        }
        if (!tx_is_valid_rel_name(e->rel_path)) {
            return -EINVAL;
        }
        if (strcmp(e->rel_path, TXPKG_MANIFEST_NAME) == 0) {
            return -EINVAL;
        }
        if (i > 0U && strcmp(entries[i - 1U].rel_path, e->rel_path) >= 0) {
            return -EINVAL;
        }
        if (tx_is_all_zero(e->sha256, sizeof(e->sha256))) {
            return -EINVAL;
        }
        if (e->mode_bits != 0444U && e->mode_bits != 0555U) {
            return -EINVAL;
        }
        if ((e->flags & ~allowed_flags) != 0U) {
            return -EINVAL;
        }

        tx_put_le32(u32_buf, (uint32_t)rlen);
        tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));
        tx_sha256_update(&ctx, e->rel_path, rlen + 1U);
        tx_sha256_update(&ctx, e->sha256, sizeof(e->sha256));
        tx_put_le64(u64_buf, e->byte_size);
        tx_sha256_update(&ctx, u64_buf, sizeof(u64_buf));
        tx_put_le32(u32_buf, e->mode_bits);
        tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));
        tx_put_le32(u32_buf, e->flags);
        tx_sha256_update(&ctx, u32_buf, sizeof(u32_buf));
    }

    tx_sha256_final_raw(&ctx, out_root);
    return 0;
}

static int tx_btm_find_entry(const kira_btm_entry_t *entries, uint32_t count,
                             const char *rel_path, uint32_t *out_idx) {
    uint32_t lo = 0U;
    uint32_t hi = count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2U;
        int cmp = strcmp(entries[mid].rel_path, rel_path);
        if (cmp == 0) {
            *out_idx = mid;
            return 0;
        }
        if (cmp < 0) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return -ENOENT;
}

static int tx_verify_staged_walk(int dir_fd, const char *prefix, unsigned int depth,
                                 const kira_btm_entry_t *entries, uint32_t entry_count,
                                 bool matched[KIRA_BTM_MAX_FILES]) {
    if (depth > TXPKG_WALK_MAX_DEPTH) {
        return -ELOOP;
    }

    int dup_fd = fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return -errno;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        return -err;
    }
    rewinddir(d);

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }

        char rel[KIRA_BTM_REL_MAX];
        int rn;
        if (prefix[0] == '\0') {
            rn = snprintf(rel, sizeof(rel), "%s", de->d_name);
        } else {
            rn = snprintf(rel, sizeof(rel), "%s/%s", prefix, de->d_name);
        }
        if (rn <= 0 || (size_t)rn >= sizeof(rel)) {
            rc = -ENAMETOOLONG;
            break;
        }

        struct stat st;
        if (fstatat(dir_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
            rc = -errno;
            break;
        }
        if (S_ISLNK(st.st_mode)) {
            rc = -ELOOP;
            break;
        }
        if (S_ISDIR(st.st_mode)) {
            int sub_fd = openat(dir_fd, de->d_name, TXPKG_DIR_FLAGS);
            if (sub_fd < 0) {
                rc = -errno;
                break;
            }
            rc = tx_verify_staged_walk(sub_fd, rel, depth + 1U, entries, entry_count, matched);
            close(sub_fd);
            if (rc < 0) {
                break;
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            rc = -EINVAL;
            break;
        }

        uint32_t idx = 0U;
        if (tx_btm_find_entry(entries, entry_count, rel, &idx) != 0) {
            rc = -EACCES;
            break;
        }
        if (matched[idx]) {
            rc = -EEXIST;
            break;
        }

        int f_fd = openat(dir_fd, de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (f_fd < 0) {
            rc = -errno;
            break;
        }
        struct stat fst1;
        if (fstat(f_fd, &fst1) < 0) {
            rc = -errno;
            close(f_fd);
            break;
        }
        if (!S_ISREG(fst1.st_mode) || fst1.st_size < 0 ||
            (uint64_t)fst1.st_size != entries[idx].byte_size) {
            rc = -EBADMSG;
            close(f_fd);
            break;
        }
        if ((uint32_t)(fst1.st_mode & 07777U) != entries[idx].mode_bits) {
            rc = -EACCES;
            close(f_fd);
            break;
        }
        if ((entries[idx].flags & KIRA_BTM_FLAG_REQUIRE_FSVERITY) != 0U &&
            !tx_probe_fsverity_fd(f_fd)) {
            rc = -EACCES;
            close(f_fd);
            break;
        }

        uint8_t actual_sha256[32];
        rc = tx_sha256_fd_raw(f_fd, actual_sha256);
        if (rc == 0) {
            struct stat fst2;
            if (fstat(f_fd, &fst2) < 0 ||
                fst1.st_dev != fst2.st_dev ||
                fst1.st_ino != fst2.st_ino ||
                fst1.st_size != fst2.st_size) {
                rc = -EIO;
            } else if (tx_ct_memcmp(actual_sha256, entries[idx].sha256, 32U) != 0) {
                rc = -EBADMSG;
            }
        }
        close(f_fd);
        if (rc < 0) {
            break;
        }
        matched[idx] = true;
    }

    closedir(d);
    return rc;
}

static int tx_verify_staged_bijection(int gen_fd, const kira_btm_header_t *hdr,
                                      const kira_btm_entry_t *entries) {
    bool matched[KIRA_BTM_MAX_FILES];
    memset(matched, 0, sizeof(matched));

    int rc = tx_verify_staged_walk(gen_fd, "", 0U, entries, hdr->entry_count, matched);
    if (rc < 0) {
        return rc;
    }
    for (uint32_t i = 0U; i < hdr->entry_count; i++) {
        if (!matched[i]) {
            return -ENOENT;
        }
    }
    return 0;
}

static int tx_write_manifest_fd(int gen_fd, const kira_btm_header_t *hdr,
                                const kira_btm_entry_t *entries) {
    const char *tmp_name = ".kira_manifest.tmp";
    (void)unlinkat(gen_fd, tmp_name, 0);

    int fd = openat(gen_fd, tmp_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }

    int rc = tx_write_all(fd, hdr, sizeof(*hdr));
    if (rc == 0) {
        size_t entries_bytes = (size_t)hdr->entry_count * sizeof(*entries);
        rc = tx_write_all(fd, entries, entries_bytes);
    }
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }
    if (rc == 0 && fchmod(fd, 0444) < 0) {
        rc = -errno;
    }
    close(fd);

    if (rc < 0) {
        (void)unlinkat(gen_fd, tmp_name, 0);
        return rc;
    }
    if (renameat(gen_fd, tmp_name, gen_fd, TXPKG_MANIFEST_NAME) < 0) {
        int err = errno;
        (void)unlinkat(gen_fd, tmp_name, 0);
        return -err;
    }
    if (fsync(gen_fd) < 0) {
        return -errno;
    }
    return 0;
}

static int tx_read_verified_manifest_fd(int gen_fd, kira_btm_header_t *out_hdr,
                                        tx_hash_set_t *mark_set) {
    int fd = openat(gen_fd, TXPKG_MANIFEST_NAME, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat fst;
    if (fstat(fd, &fst) < 0 || !S_ISREG(fst.st_mode)) {
        close(fd);
        return -EBADMSG;
    }
    if (fst.st_size < (off_t)sizeof(kira_btm_header_t)) {
        close(fd);
        return -EBADMSG;
    }

    kira_btm_header_t hdr;
    int rc = tx_read_exact(fd, &hdr, sizeof(hdr));
    if (rc < 0) {
        close(fd);
        return rc;
    }
    if (hdr.magic != KIRA_BTM_MAGIC || hdr.version != KIRA_BTM_VERSION ||
        hdr.entry_count == 0U || hdr.entry_count > KIRA_BTM_MAX_FILES) {
        close(fd);
        return -EBADMSG;
    }

    uint32_t expected_crc = kira_txpkg_crc32c(&hdr, offsetof(kira_btm_header_t, header_crc32c));
    if (expected_crc != hdr.header_crc32c) {
        close(fd);
        return -EBADMSG;
    }

    size_t entries_bytes = (size_t)hdr.entry_count * sizeof(kira_btm_entry_t);
    size_t expected_size = sizeof(kira_btm_header_t) + entries_bytes;
    if ((uint64_t)fst.st_size != (uint64_t)expected_size) {
        close(fd);
        return -EBADMSG;
    }

    kira_btm_entry_t *entries = calloc(hdr.entry_count, sizeof(*entries));
    if (entries == NULL) {
        close(fd);
        return -ENOMEM;
    }

    rc = tx_read_exact(fd, entries, entries_bytes);
    close(fd);
    if (rc < 0) {
        free(entries);
        return rc;
    }

    uint8_t computed_root[32];
    rc = kira_txpkg_manifest_compute_root(&hdr, entries, computed_root);
    if (rc < 0 || tx_ct_memcmp(computed_root, hdr.manifest_root, 32U) != 0) {
        free(entries);
        return -EBADMSG;
    }

    if (mark_set != NULL) {
        for (uint32_t i = 0U; i < hdr.entry_count; i++) {
            char hex[65];
            tx_bytes_to_hex(entries[i].sha256, hex);
            rc = tx_hash_set_add(mark_set, hex);
            if (rc < 0) {
                free(entries);
                return rc;
            }
        }
    }

    free(entries);
    if (out_hdr != NULL) {
        *out_hdr = hdr;
    }
    return 0;
}

static int tx_prune_staging_gens(int staging_fd) {
    int dup_fd = fcntl(staging_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        return -errno;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        return -err;
    }
    rewinddir(d);

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "gen-", 4U) != 0) {
            continue;
        }
        int rm_rc = tx_rm_rf_at(staging_fd, de->d_name);
        if (rm_rc < 0 && rc == 0) {
            rc = rm_rc;
        }
    }
    closedir(d);
    if (rc == 0 && fsync(staging_fd) < 0) {
        rc = -errno;
    }
    return rc;
}

/* =========================================================================
 * Public API Implementation
 * ========================================================================= */

int kira_txpkg_recover(kira_txpkg_store_t *s, kira_train_state_t *train) {
    if (s == NULL || s->root_dir[0] == '\0') {
        return -EINVAL;
    }

    char train_path[320];
    int rc = tx_train_state_path(s, train_path, sizeof(train_path));
    if (rc < 0) {
        return rc;
    }

    kira_train_state_t local_train;
    memset(&local_train, 0, sizeof(local_train));
    kira_train_state_t *st = (train != NULL) ? train : &local_train;

    if (train == NULL || train->magic != KIRA_TRAIN_STATE_MAGIC) {
        rc = kira_txpkg_train_load(train_path, st);
        if (rc == -ENOENT) {
            return 0;
        }
        if (rc < 0) {
            return rc;
        }
    }

    if (st->phase != (uint32_t)KIRA_TRAIN_SWAPPING) {
        return 0;
    }

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }
    int staging_fd = openat(root_fd, "staging", TXPKG_DIR_FLAGS);
    if (staging_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }

    kira_btm_header_t cur_hdr;
    kira_btm_header_t prev_hdr;
    memset(&cur_hdr, 0, sizeof(cur_hdr));
    memset(&prev_hdr, 0, sizeof(prev_hdr));
    bool cur_valid = false;
    bool prev_valid = false;

    int cur_fd = openat(root_fd, "current", TXPKG_DIR_FLAGS);
    if (cur_fd >= 0) {
        cur_valid = (tx_read_verified_manifest_fd(cur_fd, &cur_hdr, NULL) == 0);
        close(cur_fd);
    }
    int prev_fd = openat(root_fd, "previous", TXPKG_DIR_FLAGS);
    if (prev_fd >= 0) {
        prev_valid = (tx_read_verified_manifest_fd(prev_fd, &prev_hdr, NULL) == 0);
        close(prev_fd);
    }

    uint64_t target_gen = st->active_gen;
    uint64_t old_gen = st->prev_gen;

    if (cur_valid && target_gen != 0U && cur_hdr.gen_id == target_gen) {
        /* Barrier 2 (staging/gen-<target> <-> current) already completed. */
        char gen_name[48];
        int gn = snprintf(gen_name, sizeof(gen_name), "gen-%" PRIu64, target_gen);
        if (gn > 0 && (size_t)gn < sizeof(gen_name)) {
            struct stat stg_st;
            bool need_prev_rot = (!prev_valid || prev_hdr.gen_id != old_gen);
            if (need_prev_rot &&
                fstatat(staging_fd, gen_name, &stg_st, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISDIR(stg_st.st_mode)) {
                rc = tx_renameat2_exchange(staging_fd, gen_name, root_fd, "previous");
                if (rc < 0) {
                    close(staging_fd);
                    close(root_fd);
                    return rc;
                }
                (void)fsync(root_fd);
                (void)fsync(staging_fd);
            }
        }
        s->current_gen = target_gen;
        s->previous_gen = old_gen;
        st->phase = (uint32_t)KIRA_TRAIN_PENDING_HEALTH;
    } else {
        /* Crash occurred before Barrier 2; revert cleanly to pre-swap generation. */
        if (cur_valid) {
            s->current_gen = cur_hdr.gen_id;
        } else if (old_gen != 0U) {
            s->current_gen = old_gen;
        }
        if (prev_valid) {
            s->previous_gen = prev_hdr.gen_id;
        }
        st->active_gen = s->current_gen;
        st->prev_gen = s->previous_gen;
        st->phase = (uint32_t)KIRA_TRAIN_IDLE;
    }

    rc = tx_prune_staging_gens(staging_fd);
    int state_rc = tx_save_state(root_fd, s->current_gen, s->previous_gen);
    if (rc == 0 && state_rc < 0) {
        rc = state_rc;
    }

    close(staging_fd);
    close(root_fd);

    int save_rc = kira_txpkg_train_save(train_path, st);
    if (rc == 0 && save_rc < 0) {
        rc = save_rc;
    }
    return rc;
}

int kira_txpkg_init(kira_txpkg_store_t *s, const char *root_dir) {
    if (s == NULL || root_dir == NULL || root_dir[0] == '\0') {
        return -EINVAL;
    }
    size_t rlen = strlen(root_dir);
    if (rlen >= sizeof(s->root_dir)) {
        return -ENAMETOOLONG;
    }

    memset(s, 0, sizeof(*s));
    memcpy(s->root_dir, root_dir, rlen + 1U);

    if (mkdir(root_dir, 0755) < 0 && errno != EEXIST) {
        return -errno;
    }

    int root_fd = open(root_dir, TXPKG_DIR_FLAGS);
    if (root_fd < 0) {
        return -errno;
    }

    int rc = tx_ensure_subdir(root_fd, "cas");
    if (rc == 0) {
        rc = tx_ensure_subdir(root_fd, "staging");
    }
    if (rc == 0) {
        rc = tx_ensure_subdir(root_fd, "current");
    }
    if (rc == 0) {
        rc = tx_ensure_subdir(root_fd, "previous");
    }
    if (rc < 0) {
        close(root_fd);
        return rc;
    }

    int cas_fd = openat(root_fd, "cas", TXPKG_DIR_FLAGS);
    if (cas_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }
    rc = tx_count_cas_objects(cas_fd, &s->cas_objects);
    close(cas_fd);
    if (rc < 0) {
        close(root_fd);
        return rc;
    }

    tx_load_state(root_fd, &s->current_gen, &s->previous_gen);
    s->fsverity_supported = tx_probe_fsverity_support_dir(root_fd);

    if (fsync(root_fd) < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }
    close(root_fd);

    return kira_txpkg_recover(s, NULL);
}

int kira_txpkg_cas_put(kira_txpkg_store_t *s, const void *data, size_t len,
                       char out_sha256_hex[65]) {
    if (s == NULL || out_sha256_hex == NULL || s->root_dir[0] == '\0') {
        return -EINVAL;
    }
    if (len > 0U && data == NULL) {
        return -EINVAL;
    }

    char hex[65];
    tx_sha256_buf_hex(data, len, hex);

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }
    int cas_fd = openat(root_fd, "cas", TXPKG_DIR_FLAGS);
    close(root_fd);
    if (cas_fd < 0) {
        return -errno;
    }

    bool existed = false;
    struct stat st;
    if (fstatat(cas_fd, hex, &st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(st.st_mode)) {
            close(cas_fd);
            return -EINVAL;
        }
        existed = true;
        if (st.st_size >= 0 && (size_t)st.st_size == len) {
            int existing_fd = openat(cas_fd, hex, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (existing_fd >= 0) {
                struct stat fst;
                char disk_hex[65];
                bool intact = false;
                if (fstat(existing_fd, &fst) == 0 && S_ISREG(fst.st_mode) &&
                    fst.st_size >= 0 && (size_t)fst.st_size == len) {
                    (void)tx_probe_fsverity_fd(existing_fd);
                    if (tx_sha256_fd_hex(existing_fd, disk_hex) == 0 &&
                        tx_ct_memcmp(disk_hex, hex, KIRA_TXPKG_HASH_HEX_LEN) == 0) {
                        intact = true;
                    }
                }
                close(existing_fd);
                if (intact) {
                    memcpy(out_sha256_hex, hex, 65U);
                    close(cas_fd);
                    return 0;
                }
            }
        }
    }

    char tmp_name[96];
    int tn = snprintf(tmp_name, sizeof(tmp_name), ".tmp.%ld.%.16s",
                      (long)getpid(), hex);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_name)) {
        close(cas_fd);
        return -EIO;
    }

    (void)unlinkat(cas_fd, tmp_name, 0);
    int tmp_fd = openat(cas_fd, tmp_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (tmp_fd < 0) {
        int err = errno;
        close(cas_fd);
        return -err;
    }

    int rc = 0;
    if (len > 0U) {
        rc = tx_write_all(tmp_fd, data, len);
    }
    if (rc == 0 && fsync(tmp_fd) < 0) {
        rc = -errno;
    }
    if (rc == 0 && fchmod(tmp_fd, 0444) < 0) {
        rc = -errno;
    }
    close(tmp_fd);

    if (rc < 0) {
        (void)unlinkat(cas_fd, tmp_name, 0);
        close(cas_fd);
        return rc;
    }

    if (renameat(cas_fd, tmp_name, cas_fd, hex) < 0) {
        int err = errno;
        (void)unlinkat(cas_fd, tmp_name, 0);
        close(cas_fd);
        return -err;
    }
    if (fsync(cas_fd) < 0) {
        int err = errno;
        close(cas_fd);
        return -err;
    }

    if (!existed) {
        s->cas_objects++;
    }
    memcpy(out_sha256_hex, hex, 65U);
    close(cas_fd);
    return 0;
}

static int tx_materialize_from_cas(int cas_fd, int cas_obj_fd, const char *sha256_hex,
                                   int dst_dir_fd, const char *leaf_name) {
    (void)unlinkat(dst_dir_fd, leaf_name, 0);

    /* 1. Try FICLONE (zero-copy CoW reflink on XFS/Btrfs) */
    int dst_fd = openat(dst_dir_fd, leaf_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dst_fd >= 0) {
        if (ioctl(dst_fd, FICLONE, cas_obj_fd) == 0) {
            int rc = 0;
            if (fchmod(dst_fd, 0444) < 0) {
                rc = -errno;
            }
            if (rc == 0 && fsync(dst_fd) < 0) {
                rc = -errno;
            }
            close(dst_fd);
            if (rc < 0) {
                (void)unlinkat(dst_dir_fd, leaf_name, 0);
            }
            return rc;
        }
        close(dst_fd);
        (void)unlinkat(dst_dir_fd, leaf_name, 0);
    }

    /* 2. Try hardlink (linkat) from CAS */
    if (linkat(cas_fd, sha256_hex, dst_dir_fd, leaf_name, 0) == 0) {
        return 0;
    }

    /* 3. Copy fallback */
    if (lseek(cas_obj_fd, 0, SEEK_SET) < 0) {
        return -errno;
    }
    dst_fd = openat(dst_dir_fd, leaf_name,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dst_fd < 0) {
        return -errno;
    }

    uint8_t buf[TXPKG_IO_BUF_LEN];
    int rc = 0;
    for (;;) {
        ssize_t n = read(cas_obj_fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            rc = -errno;
            break;
        }
        if (n == 0) {
            break;
        }
        rc = tx_write_all(dst_fd, buf, (size_t)n);
        if (rc < 0) {
            break;
        }
    }
    if (rc == 0 && fchmod(dst_fd, 0444) < 0) {
        rc = -errno;
    }
    if (rc == 0 && fsync(dst_fd) < 0) {
        rc = -errno;
    }
    close(dst_fd);
    if (rc < 0) {
        (void)unlinkat(dst_dir_fd, leaf_name, 0);
    }
    return rc;
}

int kira_txpkg_stage_gen(kira_txpkg_store_t *s, uint64_t gen_id,
                         const char *rel_name, const char *sha256_hex) {
    if (s == NULL || gen_id == 0U || !tx_is_valid_rel_name(rel_name) ||
        !tx_is_valid_sha256_hex(sha256_hex)) {
        return -EINVAL;
    }

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }

    int cas_fd = openat(root_fd, "cas", TXPKG_DIR_FLAGS);
    if (cas_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }

    int cas_obj_fd = openat(cas_fd, sha256_hex, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cas_obj_fd < 0) {
        int err = errno;
        close(cas_fd);
        close(root_fd);
        return -err;
    }
    struct stat cas_st;
    if (fstat(cas_obj_fd, &cas_st) < 0 || !S_ISREG(cas_st.st_mode)) {
        close(cas_obj_fd);
        close(cas_fd);
        close(root_fd);
        return -EINVAL;
    }

    int staging_fd = openat(root_fd, "staging", TXPKG_DIR_FLAGS);
    close(root_fd);
    if (staging_fd < 0) {
        int err = errno;
        close(cas_obj_fd);
        close(cas_fd);
        return -err;
    }

    char gen_name[48];
    int gn = snprintf(gen_name, sizeof(gen_name), "gen-%" PRIu64, gen_id);
    if (gn <= 0 || (size_t)gn >= sizeof(gen_name)) {
        close(staging_fd);
        close(cas_obj_fd);
        close(cas_fd);
        return -EIO;
    }

    if (mkdirat(staging_fd, gen_name, 0755) < 0 && errno != EEXIST) {
        int err = errno;
        close(staging_fd);
        close(cas_obj_fd);
        close(cas_fd);
        return -err;
    }

    int cur_dir_fd = openat(staging_fd, gen_name, TXPKG_DIR_FLAGS);
    close(staging_fd);
    if (cur_dir_fd < 0) {
        int err = errno;
        close(cas_obj_fd);
        close(cas_fd);
        return -err;
    }

    /* Walk intermediate directories with pinned dirfds + O_NOFOLLOW */
    char rel_copy[TXPKG_MAX_REL + 1U];
    size_t rel_len = strlen(rel_name);
    memcpy(rel_copy, rel_name, rel_len + 1U);

    char *p = rel_copy;
    char *slash = NULL;
    while ((slash = strchr(p, '/')) != NULL) {
        *slash = '\0';
        if (mkdirat(cur_dir_fd, p, 0755) < 0 && errno != EEXIST) {
            int err = errno;
            close(cur_dir_fd);
            close(cas_obj_fd);
            close(cas_fd);
            return -err;
        }
        int next_fd = openat(cur_dir_fd, p, TXPKG_DIR_FLAGS);
        close(cur_dir_fd);
        if (next_fd < 0) {
            int err = errno;
            close(cas_obj_fd);
            close(cas_fd);
            return -err;
        }
        cur_dir_fd = next_fd;
        p = slash + 1;
    }

    int rc = tx_materialize_from_cas(cas_fd, cas_obj_fd, sha256_hex, cur_dir_fd, p);
    if (rc == 0 && fsync(cur_dir_fd) < 0) {
        rc = -errno;
    }

    close(cur_dir_fd);
    close(cas_obj_fd);
    close(cas_fd);
    return rc;
}

int kira_txpkg_commit_manifest_swap(kira_txpkg_store_t *s,
                                    kira_train_state_t *train,
                                    const kira_btm_header_t *hdr,
                                    const kira_btm_entry_t *entries,
                                    const uint8_t publisher_ed25519_pk[32]) {
    if (s == NULL || train == NULL || hdr == NULL || entries == NULL ||
        publisher_ed25519_pk == NULL || s->root_dir[0] == '\0' || hdr->gen_id == 0U) {
        return -EINVAL;
    }
    if (hdr->magic != KIRA_BTM_MAGIC || hdr->version != KIRA_BTM_VERSION ||
        hdr->entry_count == 0U || hdr->entry_count > KIRA_BTM_MAX_FILES) {
        return -EINVAL;
    }

    uint32_t expected_crc = kira_txpkg_crc32c(hdr, offsetof(kira_btm_header_t, header_crc32c));
    if (expected_crc != hdr->header_crc32c) {
        return -EBADMSG;
    }

    int rc = kira_txpkg_check_epoch_floor(train, hdr->security_epoch, hdr->gen_id);
    if (rc < 0) {
        return rc;
    }

    uint8_t computed_root[32];
    rc = kira_txpkg_manifest_compute_root(hdr, entries, computed_root);
    if (rc < 0) {
        return rc;
    }
    if (tx_ct_memcmp(computed_root, hdr->manifest_root, 32U) != 0) {
        return -EBADMSG;
    }

    uint8_t pk_fp[32];
    tx_sha256_buf_raw(publisher_ed25519_pk, 32U, pk_fp);
    if (tx_ct_memcmp(pk_fp, hdr->publisher_key_fp, 32U) != 0) {
        return -EACCES;
    }

    if (kira_ed25519_verify == NULL) {
        return -ENOSYS;
    }
    if (kira_ed25519_verify(publisher_ed25519_pk, computed_root, 32U, hdr->signature) != 1) {
        return -EACCES;
    }

    char train_path[320];
    rc = tx_train_state_path(s, train_path, sizeof(train_path));
    if (rc < 0) {
        return rc;
    }

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }
    int staging_fd = openat(root_fd, "staging", TXPKG_DIR_FLAGS);
    if (staging_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }

    char gen_name[48];
    int gn = snprintf(gen_name, sizeof(gen_name), "gen-%" PRIu64, hdr->gen_id);
    if (gn <= 0 || (size_t)gn >= sizeof(gen_name)) {
        close(staging_fd);
        close(root_fd);
        return -EIO;
    }

    int gen_fd = openat(staging_fd, gen_name, TXPKG_DIR_FLAGS);
    if (gen_fd < 0) {
        int err = errno;
        close(staging_fd);
        close(root_fd);
        return -err;
    }

    /* FD-pinned 1-to-1 bijection verification against sealed manifest */
    rc = tx_verify_staged_bijection(gen_fd, hdr, entries);
    if (rc < 0) {
        close(gen_fd);
        close(staging_fd);
        close(root_fd);
        return rc;
    }

    /* Seal .kira_manifest (0444) inside staged generation before Barrier 1 */
    rc = tx_write_manifest_fd(gen_fd, hdr, entries);
    if (rc == 0) {
        rc = tx_fsync_tree_fd(gen_fd);
    }
    if (rc == 0 && fsync(staging_fd) < 0) {
        rc = -errno;
    }
    if (rc < 0) {
        (void)unlinkat(gen_fd, TXPKG_MANIFEST_NAME, 0);
        close(gen_fd);
        close(staging_fd);
        close(root_fd);
        return rc;
    }

    /* Record KIRA_TRAIN_SWAPPING WAL state BEFORE Barrier 2 renameat2 */
    kira_train_state_t prev_train = *train;
    train->prev_gen = s->current_gen;
    train->active_gen = hdr->gen_id;
    train->phase = (uint32_t)KIRA_TRAIN_SWAPPING;
    train->boot_attempts = 0U;

    rc = kira_txpkg_train_save(train_path, train);
    if (rc < 0) {
        *train = prev_train;
        (void)unlinkat(gen_fd, TXPKG_MANIFEST_NAME, 0);
        close(gen_fd);
        close(staging_fd);
        close(root_fd);
        return rc;
    }
    close(gen_fd);

    /* Barrier 2: atomic swap staging/gen-<id> <-> current */
    rc = tx_renameat2_exchange(staging_fd, gen_name, root_fd, "current");
    if (rc < 0) {
        *train = prev_train;
        (void)kira_txpkg_train_save(train_path, train);
        close(staging_fd);
        close(root_fd);
        return rc;
    }

    /* Barrier 3: fsync parent dirs after atomic swap */
    if (fsync(root_fd) < 0 || fsync(staging_fd) < 0) {
        int err = errno;
        close(staging_fd);
        close(root_fd);
        return -err;
    }

    /* Rotate old current (now at staging/gen-<id>) into previous atomically */
    rc = tx_renameat2_exchange(staging_fd, gen_name, root_fd, "previous");
    if (rc == 0) {
        (void)fsync(root_fd);
        (void)fsync(staging_fd);
        (void)tx_rm_rf_at(staging_fd, gen_name);
        (void)fsync(staging_fd);
    }

    s->previous_gen = s->current_gen;
    s->current_gen = hdr->gen_id;
    int save_rc = tx_save_state(root_fd, s->current_gen, s->previous_gen);
    if (rc == 0 && save_rc < 0) {
        rc = save_rc;
    }

    close(staging_fd);
    close(root_fd);

    if (rc == 0) {
        train->phase = (uint32_t)KIRA_TRAIN_PENDING_HEALTH;
        rc = kira_txpkg_train_save(train_path, train);
    }
    return rc;
}

int kira_txpkg_commit_swap(kira_txpkg_store_t *s, uint64_t gen_id) {
    if (s == NULL || gen_id == 0U || s->root_dir[0] == '\0') {
        return -EINVAL;
    }

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }
    int staging_fd = openat(root_fd, "staging", TXPKG_DIR_FLAGS);
    if (staging_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }

    char gen_name[48];
    int gn = snprintf(gen_name, sizeof(gen_name), "gen-%" PRIu64, gen_id);
    if (gn <= 0 || (size_t)gn >= sizeof(gen_name)) {
        close(staging_fd);
        close(root_fd);
        return -EIO;
    }

    int gen_fd = openat(staging_fd, gen_name, TXPKG_DIR_FLAGS);
    if (gen_fd < 0) {
        int err = errno;
        close(staging_fd);
        close(root_fd);
        return -err;
    }

    /* Barrier 1: fsync all files and subdirs inside staged generation, then stage dir */
    int rc = tx_fsync_tree_fd(gen_fd);
    close(gen_fd);
    if (rc == 0 && fsync(staging_fd) < 0) {
        rc = -errno;
    }
    if (rc < 0) {
        close(staging_fd);
        close(root_fd);
        return rc;
    }

    /* Barrier 2: atomic swap staging/gen-<id> <-> current */
    rc = tx_renameat2_exchange(staging_fd, gen_name, root_fd, "current");
    if (rc < 0) {
        close(staging_fd);
        close(root_fd);
        return rc;
    }

    /* Barrier 3: fsync parent dirs after atomic swap */
    if (fsync(root_fd) < 0 || fsync(staging_fd) < 0) {
        int err = errno;
        close(staging_fd);
        close(root_fd);
        return -err;
    }

    /* Rotate old current (now at staging/gen-<id>) into previous atomically */
    rc = tx_renameat2_exchange(staging_fd, gen_name, root_fd, "previous");
    if (rc == 0) {
        (void)fsync(root_fd);
        (void)fsync(staging_fd);
        /* Remove obsolete old previous now sitting at staging/gen-<id> */
        (void)tx_rm_rf_at(staging_fd, gen_name);
        (void)fsync(staging_fd);
    }

    s->previous_gen = s->current_gen;
    s->current_gen = gen_id;
    int save_rc = tx_save_state(root_fd, s->current_gen, s->previous_gen);
    if (rc == 0 && save_rc < 0) {
        rc = save_rc;
    }

    close(staging_fd);
    close(root_fd);
    return rc;
}

int kira_txpkg_rollback(kira_txpkg_store_t *s) {
    if (s == NULL || s->root_dir[0] == '\0') {
        return -EINVAL;
    }
    if (s->previous_gen == 0U) {
        return -ENOENT;
    }

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }

    int cur_fd = openat(root_fd, "current", TXPKG_DIR_FLAGS);
    if (cur_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }
    close(cur_fd);

    int prev_fd = openat(root_fd, "previous", TXPKG_DIR_FLAGS);
    if (prev_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }
    close(prev_fd);

    int rc = tx_renameat2_exchange(root_fd, "current", root_fd, "previous");
    if (rc < 0) {
        close(root_fd);
        return rc;
    }
    if (fsync(root_fd) < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }

    uint64_t tmp = s->current_gen;
    s->current_gen = s->previous_gen;
    s->previous_gen = tmp;
    rc = tx_save_state(root_fd, s->current_gen, s->previous_gen);

    close(root_fd);
    return rc;
}

int kira_txpkg_gc_sweep(kira_txpkg_store_t *s, uint32_t *out_removed) {
    if (s == NULL || s->root_dir[0] == '\0') {
        return -EINVAL;
    }

    int root_fd = tx_open_root_fd(s);
    if (root_fd < 0) {
        return root_fd;
    }

    tx_hash_set_t reachable;
    memset(&reachable, 0, sizeof(reachable));

    /* Mark phase: use O(entries) sealed manifests when present and valid;
     * fall back to tree scan (including staging) only for legacy unmanifested generations. */
    int cur_fd = openat(root_fd, "current", TXPKG_DIR_FLAGS);
    if (cur_fd < 0) {
        int err = errno;
        close(root_fd);
        return -err;
    }
    bool cur_manifested = false;
    int rc = tx_read_verified_manifest_fd(cur_fd, NULL, &reachable);
    if (rc == 0) {
        cur_manifested = true;
    } else if (rc == -ENOENT || rc == -EBADMSG) {
        rc = tx_mark_tree_fd(cur_fd, &reachable);
    }
    close(cur_fd);
    if (rc < 0) {
        tx_hash_set_free(&reachable);
        close(root_fd);
        return rc;
    }

    int prev_fd = openat(root_fd, "previous", TXPKG_DIR_FLAGS);
    if (prev_fd < 0) {
        int err = errno;
        tx_hash_set_free(&reachable);
        close(root_fd);
        return -err;
    }
    bool prev_manifested = false;
    rc = tx_read_verified_manifest_fd(prev_fd, NULL, &reachable);
    if (rc == 0) {
        prev_manifested = true;
    } else if (rc == -ENOENT || rc == -EBADMSG) {
        rc = tx_mark_tree_fd(prev_fd, &reachable);
    }
    close(prev_fd);
    if (rc < 0) {
        tx_hash_set_free(&reachable);
        close(root_fd);
        return rc;
    }

    bool all_manifested = cur_manifested && (s->previous_gen == 0U || prev_manifested);
    if (!all_manifested) {
        int staging_fd = openat(root_fd, "staging", TXPKG_DIR_FLAGS);
        if (staging_fd < 0) {
            int err = errno;
            tx_hash_set_free(&reachable);
            close(root_fd);
            return -err;
        }
        rc = tx_mark_tree_fd(staging_fd, &reachable);
        close(staging_fd);
        if (rc < 0) {
            tx_hash_set_free(&reachable);
            close(root_fd);
            return rc;
        }
    }

    /* Sweep phase: unlink unreachable CAS objects */
    int cas_fd = openat(root_fd, "cas", TXPKG_DIR_FLAGS);
    close(root_fd);
    if (cas_fd < 0) {
        int err = errno;
        tx_hash_set_free(&reachable);
        return -err;
    }

    int dup_fd = fcntl(cas_fd, F_DUPFD_CLOEXEC, 0);
    if (dup_fd < 0) {
        int err = errno;
        close(cas_fd);
        tx_hash_set_free(&reachable);
        return -err;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == NULL) {
        int err = errno;
        close(dup_fd);
        close(cas_fd);
        tx_hash_set_free(&reachable);
        return -err;
    }

    uint32_t removed = 0U;
    uint32_t remaining = 0U;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!tx_is_valid_sha256_hex(de->d_name)) {
            continue;
        }
        struct stat st;
        if (fstatat(cas_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (tx_hash_set_contains(&reachable, de->d_name)) {
            remaining++;
        } else {
            if (unlinkat(cas_fd, de->d_name, 0) == 0) {
                removed++;
            } else {
                remaining++;
            }
        }
    }

    closedir(d);
    if (fsync(cas_fd) < 0) {
        rc = -errno;
    }
    close(cas_fd);
    tx_hash_set_free(&reachable);

    if (rc < 0) {
        return rc;
    }

    s->cas_objects = remaining;
    s->gc_reclaimed += removed;
    if (out_removed != NULL) {
        *out_removed = removed;
    }
    return 0;
}

int kira_txpkg_probe_fsverity(const char *file_path, bool *out_enabled) {
    if (file_path == NULL || file_path[0] == '\0' || out_enabled == NULL) {
        return -EINVAL;
    }
    *out_enabled = false;

    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }

    struct {
        struct fsverity_digest hdr;
        uint8_t digest[64];
    } meas;
    memset(&meas, 0, sizeof(meas));
    meas.hdr.digest_size = sizeof(meas.digest);

    if (ioctl(fd, FS_IOC_MEASURE_VERITY, &meas) == 0) {
        *out_enabled = true;
        close(fd);
        return 0;
    }
    if (errno == ENODATA) {
        *out_enabled = false;
        close(fd);
        return 0;
    }

    /* Fallback to FS_IOC_GETFLAGS if FS_IOC_MEASURE_VERITY is unsupported */
    int flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) == 0) {
        *out_enabled = ((flags & FS_VERITY_FL) != 0);
        close(fd);
        return 0;
    }

    if (errno == EOPNOTSUPP || errno == ENOTTY || errno == EINVAL) {
        *out_enabled = false;
        close(fd);
        return 0;
    }

    int err = errno;
    close(fd);
    return -err;
}

/* =========================================================================
 * Built-in Self-Test
 * ========================================================================= */

static int tx_read_small_file(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    ssize_t n = read(fd, out, cap - 1U);
    close(fd);
    if (n < 0) {
        return -errno;
    }
    out[n] = '\0';
    return (int)n;
}

static int tx_selftest_sealed_manifest(const char *root) {
    char mroot[320];
    int mn = snprintf(mroot, sizeof(mroot), "%s/sealed_st", root);
    if (mn <= 0 || (size_t)mn >= sizeof(mroot)) {
        return -20;
    }

    kira_txpkg_store_t s;
    if (kira_txpkg_init(&s, mroot) != 0) {
        return -21;
    }

    const char *app_v1 = "sealed-app-v1";
    const char *cfg_v1 = "mode=enforcing\n";
    const char *app_v2 = "sealed-app-v2";
    const char *abandoned_blob = "abandoned-staging-blob";

    char h_app1[65], h_cfg1[65], h_app2[65], h_abandoned[65];
    if (kira_txpkg_cas_put(&s, app_v1, strlen(app_v1), h_app1) != 0 ||
        kira_txpkg_cas_put(&s, cfg_v1, strlen(cfg_v1), h_cfg1) != 0 ||
        kira_txpkg_cas_put(&s, app_v2, strlen(app_v2), h_app2) != 0 ||
        kira_txpkg_cas_put(&s, abandoned_blob, strlen(abandoned_blob), h_abandoned) != 0) {
        return -22;
    }

    /* Verify CAS same-size bit-rot detection & atomic repair */
    char cas_path[448];
    int cn = snprintf(cas_path, sizeof(cas_path), "%s/cas/%s", mroot, h_app1);
    if (cn <= 0 || (size_t)cn >= sizeof(cas_path)) {
        return -23;
    }
    if (chmod(cas_path, 0644) != 0) {
        return -24;
    }
    int cfd = open(cas_path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
    if (cfd < 0) {
        return -25;
    }
    const char *corrupt = "CORRUPTED-v1!";
    int wrc = tx_write_all(cfd, corrupt, strlen(corrupt));
    close(cfd);
    if (wrc != 0) {
        return -26;
    }
    uint32_t before_count = s.cas_objects;
    char h_app1_healed[65];
    if (kira_txpkg_cas_put(&s, app_v1, strlen(app_v1), h_app1_healed) != 0 ||
        strcmp(h_app1, h_app1_healed) != 0 ||
        s.cas_objects != before_count) {
        return -27;
    }
    char verify_buf[32];
    if (tx_read_small_file(cas_path, verify_buf, sizeof(verify_buf)) < 0 ||
        strcmp(verify_buf, app_v1) != 0) {
        return -28;
    }

    /* Verify manifest_compute_root validation (unsorted, duplicate, traversal, zero hash) */
    kira_btm_header_t hdr;
    kira_btm_entry_t entries[2];
    memset(&hdr, 0, sizeof(hdr));
    memset(entries, 0, sizeof(entries));

    hdr.magic = KIRA_BTM_MAGIC;
    hdr.version = KIRA_BTM_VERSION;
    hdr.gen_id = 10U;
    hdr.security_epoch = 5U;
    snprintf(hdr.bundle_id, sizeof(hdr.bundle_id), "org.kiraos.core");
    hdr.entry_count = 2U;

    snprintf(entries[0].rel_path, sizeof(entries[0].rel_path), "bin/app");
    tx_sha256_buf_raw(app_v1, strlen(app_v1), entries[0].sha256);
    entries[0].byte_size = strlen(app_v1);
    entries[0].mode_bits = 0444U;
    entries[0].flags = 0U;

    snprintf(entries[1].rel_path, sizeof(entries[1].rel_path), "etc/app.conf");
    tx_sha256_buf_raw(cfg_v1, strlen(cfg_v1), entries[1].sha256);
    entries[1].byte_size = strlen(cfg_v1);
    entries[1].mode_bits = 0444U;
    entries[1].flags = 0U;

    uint8_t root_digest[32];
    if (kira_txpkg_manifest_compute_root(&hdr, entries, root_digest) != 0) {
        return -29;
    }

    /* Unsorted entries must be rejected */
    kira_btm_entry_t bad_order[2] = { entries[1], entries[0] };
    if (kira_txpkg_manifest_compute_root(&hdr, bad_order, root_digest) == 0) {
        return -30;
    }
    /* Duplicate entries must be rejected */
    kira_btm_entry_t dup_entries[2] = { entries[0], entries[0] };
    if (kira_txpkg_manifest_compute_root(&hdr, dup_entries, root_digest) == 0) {
        return -31;
    }
    /* Path traversal and all-zero digest must be rejected */
    kira_btm_entry_t bad_path = entries[0];
    snprintf(bad_path.rel_path, sizeof(bad_path.rel_path), "../escape");
    hdr.entry_count = 1U;
    if (kira_txpkg_manifest_compute_root(&hdr, &bad_path, root_digest) == 0) {
        return -32;
    }
    kira_btm_entry_t zero_hash = entries[0];
    memset(zero_hash.sha256, 0, sizeof(zero_hash.sha256));
    if (kira_txpkg_manifest_compute_root(&hdr, &zero_hash, root_digest) == 0) {
        return -33;
    }
    hdr.entry_count = 2U;

    if (kira_ed25519_derive_public != NULL && kira_ed25519_sign != NULL &&
        kira_ed25519_verify != NULL) {
        uint8_t seed[32];
        for (size_t i = 0U; i < sizeof(seed); i++) {
            seed[i] = (uint8_t)(0xA5U ^ (uint8_t)i);
        }
        uint8_t pk[32];
        kira_ed25519_derive_public(seed, pk);
        tx_sha256_buf_raw(pk, sizeof(pk), hdr.publisher_key_fp);

        if (kira_txpkg_manifest_compute_root(&hdr, entries, hdr.manifest_root) != 0) {
            return -34;
        }
        kira_ed25519_sign(seed, pk, hdr.manifest_root, sizeof(hdr.manifest_root), hdr.signature);
        hdr.header_crc32c = kira_txpkg_crc32c(&hdr, offsetof(kira_btm_header_t, header_crc32c));

        if (kira_txpkg_stage_gen(&s, 10U, "bin/app", h_app1) != 0 ||
            kira_txpkg_stage_gen(&s, 10U, "etc/app.conf", h_cfg1) != 0) {
            return -35;
        }

        kira_train_state_t train;
        memset(&train, 0, sizeof(train));
        train.version = 1U;
        train.security_epoch_floor = 5U;

        /* Signed commit must succeed */
        if (kira_txpkg_commit_manifest_swap(&s, &train, &hdr, entries, pk) != 0 ||
            s.current_gen != 10U || train.phase != (uint32_t)KIRA_TRAIN_PENDING_HEALTH) {
            return -36;
        }

        /* Epoch rollback and denylist must fail with -EACCES */
        kira_btm_header_t rollback_hdr = hdr;
        rollback_hdr.gen_id = 11U;
        rollback_hdr.security_epoch = 4U;
        if (kira_txpkg_manifest_compute_root(&rollback_hdr, entries, rollback_hdr.manifest_root) != 0) {
            return -37;
        }
        kira_ed25519_sign(seed, pk, rollback_hdr.manifest_root, 32U, rollback_hdr.signature);
        rollback_hdr.header_crc32c = kira_txpkg_crc32c(&rollback_hdr, offsetof(kira_btm_header_t, header_crc32c));
        if (kira_txpkg_commit_manifest_swap(&s, &train, &rollback_hdr, entries, pk) != -EACCES) {
            return -38;
        }

        if (kira_txpkg_denylist_add(&train, 11U) != 0) {
            return -39;
        }
        rollback_hdr.security_epoch = 6U;
        if (kira_txpkg_manifest_compute_root(&rollback_hdr, entries, rollback_hdr.manifest_root) != 0) {
            return -40;
        }
        kira_ed25519_sign(seed, pk, rollback_hdr.manifest_root, 32U, rollback_hdr.signature);
        rollback_hdr.header_crc32c = kira_txpkg_crc32c(&rollback_hdr, offsetof(kira_btm_header_t, header_crc32c));
        if (kira_txpkg_commit_manifest_swap(&s, &train, &rollback_hdr, entries, pk) != -EACCES) {
            return -41;
        }

        /* Extra unmanifested file in staging/gen-12 must be rejected */
        kira_btm_header_t hdr12 = hdr;
        kira_btm_entry_t e12 = entries[0];
        hdr12.gen_id = 12U;
        hdr12.security_epoch = 6U;
        hdr12.entry_count = 1U;
        tx_sha256_buf_raw(app_v2, strlen(app_v2), e12.sha256);
        e12.byte_size = strlen(app_v2);
        if (kira_txpkg_manifest_compute_root(&hdr12, &e12, hdr12.manifest_root) != 0) {
            return -42;
        }
        kira_ed25519_sign(seed, pk, hdr12.manifest_root, 32U, hdr12.signature);
        hdr12.header_crc32c = kira_txpkg_crc32c(&hdr12, offsetof(kira_btm_header_t, header_crc32c));

        if (kira_txpkg_stage_gen(&s, 12U, "bin/app", h_app2) != 0 ||
            kira_txpkg_stage_gen(&s, 12U, "bin/extra", h_cfg1) != 0) {
            return -43;
        }
        if (kira_txpkg_commit_manifest_swap(&s, &train, &hdr12, &e12, pk) != -EACCES) {
            return -44;
        }

        /* Simulate crash mid-swap (KIRA_TRAIN_SWAPPING after Barrier 2) and recover */
        int rfd = tx_open_root_fd(&s);
        if (rfd < 0) {
            return -45;
        }
        int sfd = openat(rfd, "staging", TXPKG_DIR_FLAGS);
        if (sfd < 0) {
            close(rfd);
            return -46;
        }
        (void)tx_rm_rf_at(sfd, "gen-12");
        if (kira_txpkg_stage_gen(&s, 12U, "bin/app", h_app2) != 0) {
            close(sfd);
            close(rfd);
            return -47;
        }
        int g12_fd = openat(sfd, "gen-12", TXPKG_DIR_FLAGS);
        if (g12_fd < 0 || tx_write_manifest_fd(g12_fd, &hdr12, &e12) != 0) {
            if (g12_fd >= 0) {
                close(g12_fd);
            }
            close(sfd);
            close(rfd);
            return -48;
        }
        close(g12_fd);
        /* Perform Barrier 2 only, leaving old gen-10 at staging/gen-12 */
        if (tx_renameat2_exchange(sfd, "gen-12", rfd, "current") != 0) {
            close(sfd);
            close(rfd);
            return -49;
        }
        close(sfd);
        close(rfd);

        train.prev_gen = 10U;
        train.active_gen = 12U;
        train.phase = (uint32_t)KIRA_TRAIN_SWAPPING;
        char tpath[384];
        if (tx_train_state_path(&s, tpath, sizeof(tpath)) != 0 ||
            kira_txpkg_train_save(tpath, &train) != 0) {
            return -50;
        }

        /* Re-init triggers kira_txpkg_recover() automatically */
        kira_txpkg_store_t recovered;
        if (kira_txpkg_init(&recovered, mroot) != 0 ||
            recovered.current_gen != 12U || recovered.previous_gen != 10U) {
            return -51;
        }
        kira_train_state_t rec_train;
        if (kira_txpkg_train_load(tpath, &rec_train) != 0 ||
            rec_train.phase != (uint32_t)KIRA_TRAIN_PENDING_HEALTH) {
            return -52;
        }

        /* O(entries) GC must reclaim abandoned staging/gen-99 blob */
        if (kira_txpkg_stage_gen(&recovered, 99U, "bin/orphan", h_abandoned) != 0) {
            return -53;
        }
        uint32_t removed = 0U;
        if (kira_txpkg_gc_sweep(&recovered, &removed) != 0 || removed != 1U) {
            return -54;
        }
    }

    return 0;
}

int kira_txpkg_selftest(void) {
    /* 1. Verify FIPS 180-4 SHA-256 test vector ("abc") */
    char digest[65];
    tx_sha256_buf_hex("abc", 3U, digest);
    if (strcmp(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0) {
        return -1;
    }

    char tmpl[] = "/tmp/kira_txpkg_st_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (root == NULL) {
        return -2;
    }

    kira_txpkg_store_t st;
    int rc = kira_txpkg_init(&st, root);
    if (rc != 0) {
        goto fail;
    }

    char h1[65], h2[65], h3[65], h1_dup[65];
    if (kira_txpkg_cas_put(&st, "payload-v1", 10U, h1) != 0 ||
        kira_txpkg_cas_put(&st, "payload-v1", 10U, h1_dup) != 0 ||
        strcmp(h1, h1_dup) != 0 || st.cas_objects != 1U) {
        rc = -3;
        goto fail;
    }
    if (kira_txpkg_cas_put(&st, "payload-v2", 10U, h2) != 0 ||
        kira_txpkg_cas_put(&st, "orphan-blob", 11U, h3) != 0 ||
        st.cas_objects != 3U) {
        rc = -4;
        goto fail;
    }

    /* Path traversal and invalid inputs must be rejected */
    if (kira_txpkg_stage_gen(&st, 1U, "../escape", h1) == 0 ||
        kira_txpkg_stage_gen(&st, 1U, "/etc/passwd", h1) == 0 ||
        kira_txpkg_stage_gen(&st, 1U, "bin/../bad", h1) == 0) {
        rc = -5;
        goto fail;
    }

    /* Stage & commit gen 1 */
    if (kira_txpkg_stage_gen(&st, 1U, "bin/app", h1) != 0 ||
        kira_txpkg_commit_swap(&st, 1U) != 0 ||
        st.current_gen != 1U || st.previous_gen != 0U) {
        rc = -6;
        goto fail;
    }

    /* Stage & commit gen 2 */
    if (kira_txpkg_stage_gen(&st, 2U, "bin/app", h2) != 0 ||
        kira_txpkg_commit_swap(&st, 2U) != 0 ||
        st.current_gen != 2U || st.previous_gen != 1U) {
        rc = -7;
        goto fail;
    }

    char path_buf[320];
    char read_buf[32];
    snprintf(path_buf, sizeof(path_buf), "%s/current/bin/app", root);
    if (tx_read_small_file(path_buf, read_buf, sizeof(read_buf)) < 0 ||
        strcmp(read_buf, "payload-v2") != 0) {
        rc = -8;
        goto fail;
    }

    /* Rollback to gen 1 */
    if (kira_txpkg_rollback(&st) != 0 ||
        st.current_gen != 1U || st.previous_gen != 2U) {
        rc = -9;
        goto fail;
    }
    if (tx_read_small_file(path_buf, read_buf, sizeof(read_buf)) < 0 ||
        strcmp(read_buf, "payload-v1") != 0) {
        rc = -10;
        goto fail;
    }

    /* GC sweep must remove only orphan-blob */
    uint32_t removed = 0U;
    if (kira_txpkg_gc_sweep(&st, &removed) != 0 ||
        removed != 1U || st.cas_objects != 2U || st.gc_reclaimed != 1U) {
        rc = -11;
        goto fail;
    }

    /* Probe fs-verity on active file */
    bool verity_on = true;
    if (kira_txpkg_probe_fsverity(path_buf, &verity_on) != 0 || verity_on) {
        rc = -12;
        goto fail;
    }

    /* Sealed manifest, CAS bit-rot repair, WAL crash recovery & O(entries) GC */
    rc = tx_selftest_sealed_manifest(root);
    if (rc != 0) {
        goto fail;
    }

    rc = 0;

fail:
    {
        int tmp_fd = open("/tmp", TXPKG_DIR_FLAGS);
        if (tmp_fd >= 0) {
            const char *base = strrchr(root, '/');
            if (base != NULL) {
                (void)tx_rm_rf_at(tmp_fd, base + 1);
            }
            close(tmp_fd);
        }
    }
    return rc;
}

/* =========================================================================
 * KiraTrainGuard Journal, Castagnoli CRC32C, Denylist & Epoch Floor
 * ========================================================================= */

#define TXPKG_TRAIN_DENYLIST_CAP 16U
#define TXPKG_TRAIN_PATH_MAX     4096U

uint32_t kira_txpkg_crc32c(const void *data, size_t len) {
    if (data == NULL || len == 0U) {
        return 0U;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)p[i];
        for (unsigned int bit = 0U; bit < 8U; bit++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1U) ^ (0x82F63B78U & mask);
        }
    }
    return ~crc;
}

static void tx_fsync_parent_dir(const char *path) {
    const char *slash = strrchr(path, '/');
    char dir_buf[TXPKG_TRAIN_PATH_MAX];
    const char *dir_path = ".";

    if (slash != NULL) {
        size_t dlen = (size_t)(slash - path);
        if (dlen == 0U) {
            dir_path = "/";
        } else if (dlen < sizeof(dir_buf)) {
            memcpy(dir_buf, path, dlen);
            dir_buf[dlen] = '\0';
            dir_path = dir_buf;
        } else {
            return;
        }
    }

    int dfd = open(dir_path, TXPKG_DIR_FLAGS);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

int kira_txpkg_train_save(const char *path, kira_train_state_t *st) {
    if (path == NULL || path[0] == '\0' || st == NULL) {
        return -EINVAL;
    }

    size_t plen = strlen(path);
    if (plen + 5U > TXPKG_TRAIN_PATH_MAX) {
        return -ENAMETOOLONG;
    }

    char tmp_path[TXPKG_TRAIN_PATH_MAX];
    memcpy(tmp_path, path, plen);
    memcpy(tmp_path + plen, ".tmp", 5U);

    st->magic = KIRA_TRAIN_STATE_MAGIC;
    st->crc32c = kira_txpkg_crc32c(st, offsetof(kira_train_state_t, crc32c));

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -errno;
    }

    int rc = tx_write_all(fd, st, sizeof(*st));
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }
    if (close(fd) < 0 && rc == 0) {
        rc = -errno;
    }
    if (rc < 0) {
        (void)unlink(tmp_path);
        return rc;
    }

    if (rename(tmp_path, path) < 0) {
        int err = errno;
        (void)unlink(tmp_path);
        return -err;
    }

    tx_fsync_parent_dir(path);
    return 0;
}

int kira_txpkg_train_load(const char *path, kira_train_state_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }

    struct stat fst;
    if (fstat(fd, &fst) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (!S_ISREG(fst.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (fst.st_size != (off_t)sizeof(kira_train_state_t)) {
        close(fd);
        return -EBADMSG;
    }

    kira_train_state_t tmp;
    int rc = tx_read_exact(fd, &tmp, sizeof(tmp));
    close(fd);
    if (rc < 0) {
        return rc;
    }

    if (tmp.magic != KIRA_TRAIN_STATE_MAGIC) {
        return -EBADMSG;
    }

    uint32_t expected_crc = kira_txpkg_crc32c(&tmp, offsetof(kira_train_state_t, crc32c));
    if (expected_crc != tmp.crc32c) {
        return -EBADMSG;
    }

    *out = tmp;
    return 0;
}

bool kira_txpkg_denylist_contains(const kira_train_state_t *st, uint64_t gen_id) {
    if (st == NULL || gen_id == 0U) {
        return false;
    }
    uint32_t limit = (st->denylist_count < TXPKG_TRAIN_DENYLIST_CAP)
                     ? st->denylist_count
                     : TXPKG_TRAIN_DENYLIST_CAP;
    for (uint32_t i = 0U; i < limit; i++) {
        if (st->denylist[i] == gen_id) {
            return true;
        }
    }
    return false;
}

int kira_txpkg_denylist_add(kira_train_state_t *st, uint64_t gen_id) {
    if (st == NULL || gen_id == 0U) {
        return -EINVAL;
    }
    if (kira_txpkg_denylist_contains(st, gen_id)) {
        return 0;
    }
    uint32_t slot = st->denylist_count % TXPKG_TRAIN_DENYLIST_CAP;
    st->denylist[slot] = gen_id;
    if (st->denylist_count == UINT32_MAX) {
        st->denylist_count = TXPKG_TRAIN_DENYLIST_CAP + ((slot + 1U) % TXPKG_TRAIN_DENYLIST_CAP);
    } else {
        st->denylist_count++;
    }
    return 0;
}

int kira_txpkg_check_epoch_floor(const kira_train_state_t *st,
                                 uint64_t candidate_epoch,
                                 uint64_t candidate_gen) {
    if (st == NULL) {
        return -EINVAL;
    }
    if (candidate_epoch < st->security_epoch_floor) {
        return -EACCES;
    }
    if (kira_txpkg_denylist_contains(st, candidate_gen)) {
        return -EACCES;
    }
    return 0;
}
