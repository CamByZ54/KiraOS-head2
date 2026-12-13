/*
 * kira-pkg — KiraOS Immutable .kira Bundle Manager + Atomic A/B Store + seccomp-BPF Sandbox
 * Replaces apt/dpkg/rpm with Ed25519-signed, SHA-256-verified .kira v2 bundles,
 * explicit trust-root key pinning, atomic symlink-swapped A/B package slots,
 * atomic removal, and live Linux seccomp-BPF syscall filtering.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/fsverity.h>
#include <linux/seccomp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "kira_crypto.h"
#include "kira_ed25519.h"
#include "kira_x509.h"
#include "kira_ssh_ed25519_cert.h"
#include "kira_txpkg.h"
#include "kira_net_iso.h"
#include "kira_reloccas.h"
#include "kira_kabi612.h"
#include "kira_dlc.h"
#include "kira_t1_daemon_wiring.h"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifndef NAME_MAX
#define NAME_MAX 255
#endif

#define KIRA_PKG_VERSION    2U
#define KIRA_PKG_MAX_BYTES  (16ULL * 1024ULL * 1024ULL)
#define MAX_RM_DEPTH        32U
#define KIRA_CERT_MAX_BYTES 65536U

typedef struct {
    char     magic[4];    /* "KIRA" */
    uint32_t version;     /* 2 */
    char     app_id[48];
    uint64_t payload_len;
    uint32_t flags;       /* bit0=gpu, bit1=net, bit2=audio */
    uint8_t  sha256[32];  /* FIPS 180-4 SHA-256 over payload */
    uint8_t  pubkey[32];  /* RFC 8032 Ed25519 public key */
    uint8_t  sig[64];     /* RFC 8032 Ed25519 signature over [magic .. pubkey] */
} kira_pkg_hdr_t;

_Static_assert(offsetof(kira_pkg_hdr_t, sig) == 4U + 4U + 48U + 8U + 4U + 32U + 32U,
               "kira_pkg_hdr_t signed prefix [magic..pubkey] must have zero internal padding");

_Static_assert(KIRA_ED25519_PUBLIC_KEY_SIZE == KIRA_SHA256_DIGEST_SIZE,
               "Ed25519 public key size must match 32-byte hex encoder");

static int mkdir_p(const char *path, mode_t mode);
static int rm_rf_at(int parent_fd, const char *name, unsigned int depth);
static int rm_rf_dir(const char *path);
static int lock_store_ex(const char *store_root, int flock_op);
static int lock_store(const char *store_root);
static void unlock_store(int lock_fd);
static int pkg_sync_fd(int fd);
static int pkg_sync_dir(const char *dir_path);
static void fprint_json_string(FILE *out, const char *s);

static void pkg_memzero(void *p, size_t n) {
    if (!p || n == 0U) {
        return;
    }
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) {
        *vp++ = 0U;
    }
}

static void load_signing_seed(uint8_t out_seed[KIRA_ED25519_SEED_SIZE]) {
    static const uint8_t k_domain[] = "KiraOS-v2-Ed25519-Bundle-Signing-Seed";
    kira_sha256(k_domain, sizeof(k_domain) - 1U, out_seed);
}

static void kira_ed25519_keypair(const uint8_t seed[KIRA_ED25519_SEED_SIZE],
                                 uint8_t out_pubkey[KIRA_ED25519_PUBLIC_KEY_SIZE]) {
    kira_ed25519_derive_public(seed, out_pubkey);
}

/*
 * Strict relative path-hygiene guard:
 * Rejects NULL/empty strings, leading '/', any ".." path component,
 * backslashes ('\\'), control characters (< 0x20 or 0x7F), or paths >= PATH_MAX.
 */
static bool kira_pkg_is_safe_relpath(const char *p) {
    if (!p || p[0] == '\0' || p[0] == '/') {
        return false;
    }
    size_t len = 0U;
    size_t comp_start = 0U;
    for (size_t i = 0U; p[i] != '\0'; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return false;
        }
        if (c == '/') {
            size_t comp_len = i - comp_start;
            if (comp_len == 2U && p[comp_start] == '.' && p[comp_start + 1U] == '.') {
                return false;
            }
            comp_start = i + 1U;
        }
        len++;
        if (len >= PATH_MAX) {
            return false;
        }
    }
    size_t last_len = len - comp_start;
    if (last_len == 2U && p[comp_start] == '.' && p[comp_start + 1U] == '.') {
        return false;
    }
    return true;
}

static int validate_app_id(const char *app_id) {
    if (!kira_pkg_is_safe_relpath(app_id) ||
        strcmp(app_id, ".") == 0 || strcmp(app_id, "..") == 0 ||
        app_id[0] == '.') {
        return -1;
    }
    size_t len = strnlen(app_id, sizeof(((kira_pkg_hdr_t *)0)->app_id));
    if (len == 0 || len >= sizeof(((kira_pkg_hdr_t *)0)->app_id)) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)app_id[i];
        if (c < 0x20U || c == 0x7FU || c == '/' || c == '\\') {
            return -1;
        }
        int ok = ((c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-');
        if (!ok) {
            return -1;
        }
        if (c == '.' && i + 1 < len && app_id[i + 1] == '.') {
            return -1;
        }
    }
    return 0;
}

static int validate_slot_name(const char *slot_name) {
    if (!kira_pkg_is_safe_relpath(slot_name) ||
        strcmp(slot_name, ".") == 0 || strcmp(slot_name, "..") == 0) {
        return -1;
    }
    size_t len = strnlen(slot_name, NAME_MAX + 1U);
    if (len == 0 || len > NAME_MAX) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)slot_name[i];
        if (c < 0x20U || c == 0x7FU || c == '/' || c == '\\') {
            return -1;
        }
    }
    return 0;
}

static int path_is_within_dir(const char *root_real, const char *candidate_real) {
    if (!root_real || !candidate_real) return 0;
    size_t rlen = strlen(root_real);
    if (rlen == 0) return 0;
    if (rlen == 1 && root_real[0] == '/') {
        return (candidate_real[0] == '/' && candidate_real[1] != '\0');
    }
    return (strncmp(candidate_real, root_real, rlen) == 0 &&
            candidate_real[rlen] == '/' &&
            candidate_real[rlen + 1] != '\0');
}

static int pkg_sync_fd(int fd) {
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    while (fsync(fd) != 0) {
        if (errno == EINTR) continue;
        if (errno == EINVAL || errno == EOPNOTSUPP || errno == EROFS) {
            return 0;
        }
        return -1;
    }
    return 0;
}

static int pkg_sync_dir(const char *dir_path) {
    if (!dir_path || dir_path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return -1;
    }
    int rc = pkg_sync_fd(dfd);
    int saved = errno;
    (void)close(dfd);
    if (rc != 0) {
        errno = saved;
        return -1;
    }
    return 0;
}

static int lock_store_ex(const char *store_root, int flock_op) {
    if (!store_root || store_root[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    char lock_path[PATH_MAX];
    int n = snprintf(lock_path, sizeof(lock_path), "%s/.kira-store.lock", store_root);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int fd = open(lock_path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (flock_op == LOCK_SH && (errno == EACCES || errno == EROFS)) {
            fd = open(lock_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (fd < 0) {
            return -1;
        }
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int saved = errno;
        (void)close(fd);
        errno = (saved != 0) ? saved : EINVAL;
        return -1;
    }
    while (flock(fd, flock_op) != 0) {
        if (errno == EINTR) continue;
        int saved = errno;
        (void)close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int lock_store(const char *store_root) {
    return lock_store_ex(store_root, LOCK_EX);
}

static void unlock_store(int lock_fd) {
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
        (void)close(lock_fd);
    }
}

static int install_kira_seccomp_sandbox(void) {
    /* Deny dangerous syscalls (ptrace=101, mount=165, reboot=169) with EPERM */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        BPF_STMT(BPF_LD  | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mount,  2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_reboot, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return -2;

    /* Stack CVE-2026-99802 io_uring_register(fd=-1) seccomp-BPF mitigation */
    struct sock_filter uring_insns[32];
    size_t uring_count = 0;
    if (kira_kabi_build_uring_cve_filter(uring_insns,
                                         sizeof(uring_insns) / sizeof(uring_insns[0]),
                                         &uring_count) != 0 ||
        uring_count == 0 || uring_count > (size_t)USHRT_MAX) {
        return -3;
    }
    struct sock_fprog uring_prog = {
        .len = (unsigned short)uring_count,
        .filter = uring_insns,
    };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &uring_prog) != 0) {
        if (errno != EPERM && errno != ENOSYS) {
            return -4;
        }
    }
    return 0;
}

static int run_live_sandbox_selftest(void) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (install_kira_seccomp_sandbox() != 0) _exit(10);
        /* Attempt blocked syscall (ptrace) -> kernel MUST reject with EPERM! */
        errno = 0;
        long r = syscall(__NR_ptrace, 0, 0, 0, 0);
        if (r == -1 && errno == EPERM) _exit(0);
        _exit(20);
    }
    int st = 0;
    pid_t w;
    do {
        w = waitpid(pid, &st, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) return -2;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -3;
}

static int write_file_atomic_or_unlink(const char *path, const void *data, size_t len) {
    if (!path || path[0] == '\0') return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -1;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        (void)close(fd);
        return -1;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        (void)fclose(f);
        (void)unlink(path);
        return -2;
    }
    if (fclose(f) != 0) {
        (void)unlink(path);
        return -3;
    }
    return 0;
}

static int write_file_with_mode(const char *path, const void *data, size_t len, mode_t mode, int excl) {
    int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | (excl ? O_EXCL : O_TRUNC);
    int fd = open(path, flags, mode);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -2;
    }

    if (fchmod(fd, mode) != 0) {
        (void)close(fd);
        (void)unlink(path);
        return -2;
    }

    const uint8_t *p = (const uint8_t *)data;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            (void)close(fd);
            (void)unlink(path);
            return -4;
        }
        if (n == 0) {
            (void)close(fd);
            (void)unlink(path);
            return -4;
        }
        written += (size_t)n;
    }

    if (pkg_sync_fd(fd) != 0) {
        (void)close(fd);
        (void)unlink(path);
        return -5;
    }
    if (close(fd) != 0) {
        (void)unlink(path);
        return -5;
    }
    return 0;
}

static int read_exact_key_file_ex(const char *path, uint8_t *out, size_t expected_len,
                                  int require_private_mode) {
    if (!path || path[0] == '\0' || !out || expected_len == 0) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != (off_t)expected_len) {
        (void)close(fd);
        return -2;
    }
    if (require_private_mode && (st.st_mode & 0077) != 0) {
        fprintf(stderr,
                "[kira-pkg] refusing insecure private key '%s' (mode %04o; must not be group/world accessible)\n",
                path, (unsigned int)(st.st_mode & 07777U));
        (void)close(fd);
        return -6;
    }

    size_t got = 0;
    while (got < expected_len) {
        ssize_t n = read(fd, out + got, expected_len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            pkg_memzero(out, expected_len);
            (void)close(fd);
            return -3;
        }
        if (n == 0) {
            pkg_memzero(out, expected_len);
            (void)close(fd);
            return -3;
        }
        got += (size_t)n;
    }

    uint8_t extra = 0;
    ssize_t n_extra;
    do {
        n_extra = read(fd, &extra, 1U);
    } while (n_extra < 0 && errno == EINTR);
    pkg_memzero(&extra, sizeof(extra));
    if (n_extra != 0) {
        pkg_memzero(out, expected_len);
        (void)close(fd);
        return -4;
    }

    if (close(fd) != 0) {
        pkg_memzero(out, expected_len);
        return -5;
    }
    return 0;
}

static int read_exact_key_file(const char *path, uint8_t *out, size_t expected_len) {
    return read_exact_key_file_ex(path, out, expected_len, 0);
}

static int read_private_key_file(const char *path, uint8_t *out, size_t expected_len) {
    return read_exact_key_file_ex(path, out, expected_len, 1);
}

static int hex_nibble_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int decode_hex_exact(const char *hex, size_t hex_len,
                            uint8_t *out, size_t out_len) {
    if (!hex || !out || hex_len != out_len * 2U) {
        return -1;
    }
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble_val(hex[i * 2U]);
        int lo = hex_nibble_val(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            kira_secure_zero(out, out_len);
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/*
 * Load an Ed25519 public key from either:
 *   - an inline 64-character hex string, or
 *   - a regular file opened with O_RDONLY | O_NOFOLLOW | O_CLOEXEC
 *     containing either raw 32-byte key material or 64 hex chars (+ optional newline).
 */
static int load_pubkey_hex_or_file(const char *spec,
                                   uint8_t out_pk[KIRA_ED25519_PUBLIC_KEY_SIZE]) {
    if (!spec || spec[0] == '\0' || !out_pk) {
        return -1;
    }

    size_t slen = strlen(spec);
    if (slen == KIRA_ED25519_PUBLIC_KEY_SIZE * 2U &&
        decode_hex_exact(spec, slen, out_pk, KIRA_ED25519_PUBLIC_KEY_SIZE) == 0) {
        return 0;
    }

    int fd = open(spec, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -2;
    }

    if (st.st_size == (off_t)KIRA_ED25519_PUBLIC_KEY_SIZE) {
        size_t got = 0;
        while (got < KIRA_ED25519_PUBLIC_KEY_SIZE) {
            ssize_t n = read(fd, out_pk + got, KIRA_ED25519_PUBLIC_KEY_SIZE - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                kira_secure_zero(out_pk, KIRA_ED25519_PUBLIC_KEY_SIZE);
                (void)close(fd);
                return -3;
            }
            if (n == 0) {
                kira_secure_zero(out_pk, KIRA_ED25519_PUBLIC_KEY_SIZE);
                (void)close(fd);
                return -3;
            }
            got += (size_t)n;
        }
        uint8_t extra = 0;
        ssize_t n_extra;
        do {
            n_extra = read(fd, &extra, 1U);
        } while (n_extra < 0 && errno == EINTR);
        int close_rc = close(fd);
        if (n_extra != 0 || close_rc != 0) {
            kira_secure_zero(out_pk, KIRA_ED25519_PUBLIC_KEY_SIZE);
            return -4;
        }
        return 0;
    }

    if (st.st_size >= (off_t)(KIRA_ED25519_PUBLIC_KEY_SIZE * 2U) &&
        st.st_size <= (off_t)(KIRA_ED25519_PUBLIC_KEY_SIZE * 2U + 2U)) {
        char buf[KIRA_ED25519_PUBLIC_KEY_SIZE * 2U + 4U];
        size_t want = (size_t)st.st_size;
        size_t got = 0;
        while (got < want) {
            ssize_t n = read(fd, buf + got, want - got);
            if (n < 0) {
                if (errno == EINTR) continue;
                (void)close(fd);
                return -3;
            }
            if (n == 0) {
                (void)close(fd);
                return -3;
            }
            got += (size_t)n;
        }
        uint8_t extra = 0;
        ssize_t n_extra;
        do {
            n_extra = read(fd, &extra, 1U);
        } while (n_extra < 0 && errno == EINTR);
        int close_rc = close(fd);
        if (n_extra != 0 || close_rc != 0) {
            return -4;
        }
        while (got > 0 && (buf[got - 1U] == '\n' || buf[got - 1U] == '\r')) {
            got--;
        }
        return decode_hex_exact(buf, got, out_pk, KIRA_ED25519_PUBLIC_KEY_SIZE);
    }

    (void)close(fd);
    return -2;
}

static int keygen_pair(const char *out_dir) {
    if (!out_dir || out_dir[0] == '\0') {
        return -1;
    }
    if (mkdir(out_dir, 0700) != 0) {
        if (errno == EEXIST) {
            int dfd = open(out_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd < 0) {
                return -2;
            }
            if (fchmod(dfd, 0700) != 0) {
                (void)close(dfd);
                return -2;
            }
            if (close(dfd) != 0) {
                return -2;
            }
        } else if (mkdir_p(out_dir, 0700) != 0) {
            return -2;
        }
    }

    uint8_t seed[KIRA_ED25519_SEED_SIZE];
    uint8_t pubkey[KIRA_ED25519_PUBLIC_KEY_SIZE];

    int rng_fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (rng_fd < 0) {
        pkg_memzero(seed, sizeof(seed));
        return -3;
    }
    size_t got = 0;
    while (got < sizeof(seed)) {
        ssize_t n = read(rng_fd, seed + got, sizeof(seed) - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            pkg_memzero(seed, sizeof(seed));
            (void)close(rng_fd);
            return -4;
        }
        if (n == 0) {
            pkg_memzero(seed, sizeof(seed));
            (void)close(rng_fd);
            return -4;
        }
        got += (size_t)n;
    }
    if (close(rng_fd) != 0) {
        pkg_memzero(seed, sizeof(seed));
        return -5;
    }

    kira_ed25519_keypair(seed, pubkey);

    char key_path[PATH_MAX];
    char pub_path[PATH_MAX];
    int nk = snprintf(key_path, sizeof(key_path), "%s/kira.key", out_dir);
    int np = snprintf(pub_path, sizeof(pub_path), "%s/kira.pub", out_dir);
    if (nk < 0 || (size_t)nk >= sizeof(key_path) ||
        np < 0 || (size_t)np >= sizeof(pub_path)) {
        pkg_memzero(seed, sizeof(seed));
        return -6;
    }

    if (write_file_with_mode(key_path, seed, sizeof(seed), 0600, 1) != 0) {
        if (errno == EEXIST) {
            fprintf(stderr, "[kira-pkg] keygen refused: private key '%s' already exists\n", key_path);
        }
        pkg_memzero(seed, sizeof(seed));
        return -7;
    }
    pkg_memzero(seed, sizeof(seed));

    if (write_file_with_mode(pub_path, pubkey, sizeof(pubkey), 0644, 0) != 0) {
        (void)unlink(key_path);
        return -8;
    }

    printf("[kira-pkg] Generated Ed25519 keypair in %s (dir=0700, kira.key=0600, kira.pub=0644)\n", out_dir);
    return 0;
}

static int pack_bundle(const char *app_id,
                       const char *payload_path,
                       const char *out_path,
                       const char *priv_key_path) {
    if (validate_app_id(app_id) != 0 || !payload_path || !out_path) {
        return -1;
    }

    int in_fd = open(payload_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) return -1;

    struct stat st;
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(in_fd);
        return -2;
    }
    FILE *in = fdopen(in_fd, "rb");
    if (!in) {
        (void)close(in_fd);
        return -1;
    }
    if (fseek(in, 0, SEEK_END) != 0) {
        (void)fclose(in);
        return -2;
    }
    long sz = ftell(in);
    if (fseek(in, 0, SEEK_SET) != 0) {
        (void)fclose(in);
        return -2;
    }
    if (sz <= 0 || (uint64_t)sz > KIRA_PKG_MAX_BYTES || (off_t)sz != st.st_size) {
        (void)fclose(in);
        return -2;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        (void)fclose(in);
        return -3;
    }
    if (fread(buf, 1, (size_t)sz, in) != (size_t)sz) {
        free(buf);
        (void)fclose(in);
        return -4;
    }
    if (fclose(in) != 0) {
        free(buf);
        return -4;
    }

    kira_pkg_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, "KIRA", 4);
    hdr.version = KIRA_PKG_VERSION;
    memcpy(hdr.app_id, app_id, strlen(app_id));
    hdr.payload_len = (uint64_t)sz;
    hdr.flags = 0x7U;

    kira_sha256(buf, (size_t)sz, hdr.sha256);

    uint8_t seed[KIRA_ED25519_SEED_SIZE];
    if (priv_key_path) {
        if (read_private_key_file(priv_key_path, seed, sizeof(seed)) != 0) {
            fprintf(stderr, "[kira-pkg] pack failed: invalid Ed25519 private key '%s'\n", priv_key_path);
            pkg_memzero(seed, sizeof(seed));
            free(buf);
            return -8;
        }
    } else {
        load_signing_seed(seed);
    }
    kira_ed25519_keypair(seed, hdr.pubkey);
    kira_ed25519_sign(seed, hdr.pubkey,
                      (const uint8_t *)&hdr, offsetof(kira_pkg_hdr_t, sig),
                      hdr.sig);
    pkg_memzero(seed, sizeof(seed));

    int out_fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (out_fd < 0) {
        free(buf);
        return -5;
    }
    struct stat st_out;
    if (fstat(out_fd, &st_out) != 0 || !S_ISREG(st_out.st_mode)) {
        (void)close(out_fd);
        free(buf);
        return -5;
    }
    FILE *out = fdopen(out_fd, "wb");
    if (!out) {
        (void)close(out_fd);
        free(buf);
        return -5;
    }
    if (fwrite(&hdr, 1, sizeof(hdr), out) != sizeof(hdr) ||
        fwrite(buf, 1, (size_t)sz, out) != (size_t)sz) {
        (void)fclose(out);
        (void)unlink(out_path);
        free(buf);
        return -6;
    }
    if (fclose(out) != 0) {
        (void)unlink(out_path);
        free(buf);
        return -7;
    }
    free(buf);
    return 0;
}

static int read_and_verify_bundle(const char *path,
                                  const uint8_t *pinned_pubkey,
                                  kira_pkg_hdr_t *out_hdr,
                                  uint8_t **out_payload) {
    if (!path || !out_hdr) return -1;
    if (out_payload) *out_payload = NULL;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return -2;
    }

    FILE *f = fdopen(fd, "rb");
    if (!f) {
        (void)close(fd);
        return -1;
    }

    kira_pkg_hdr_t hdr;
    if (fread(&hdr, 1, sizeof(hdr), f) != sizeof(hdr)) {
        (void)fclose(f);
        return -2;
    }
    if (memcmp(hdr.magic, "KIRA", 4) != 0 ||
        hdr.version != KIRA_PKG_VERSION ||
        hdr.payload_len == 0 ||
        hdr.payload_len > KIRA_PKG_MAX_BYTES ||
        memchr(hdr.app_id, '\0', sizeof(hdr.app_id)) == NULL ||
        !kira_pkg_is_safe_relpath(hdr.app_id) ||
        validate_app_id(hdr.app_id) != 0) {
        (void)fclose(f);
        return -3;
    }

    if ((uint64_t)st.st_size != (uint64_t)sizeof(hdr) + hdr.payload_len) {
        (void)fclose(f);
        return -5;
    }

    uint8_t *buf = (uint8_t *)malloc((size_t)hdr.payload_len);
    if (!buf) {
        (void)fclose(f);
        return -4;
    }
    if (fread(buf, 1, (size_t)hdr.payload_len, f) != (size_t)hdr.payload_len) {
        free(buf);
        (void)fclose(f);
        return -5;
    }

    /* P2-6: Reject any unverified trailing bytes after hdr.payload_len */
    int extra = fgetc(f);
    if (extra != EOF || ferror(f)) {
        free(buf);
        (void)fclose(f);
        return -8;
    }
    if (fclose(f) != 0) {
        free(buf);
        return -9;
    }

    uint8_t calc_sha256[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256(buf, (size_t)hdr.payload_len, calc_sha256);

    if (kira_ct_memcmp(calc_sha256, hdr.sha256, KIRA_SHA256_DIGEST_SIZE) != 0) {
        free(buf);
        return -6;
    }
    if (pinned_pubkey != NULL &&
        kira_ct_memcmp(hdr.pubkey, pinned_pubkey, KIRA_ED25519_PUBLIC_KEY_SIZE) != 0) {
        free(buf);
        return -10;
    }
    if (kira_ed25519_verify(hdr.pubkey,
                            (const uint8_t *)&hdr, offsetof(kira_pkg_hdr_t, sig),
                            hdr.sig) != 1) {
        free(buf);
        return -7;
    }

    *out_hdr = hdr;
    if (out_payload) {
        *out_payload = buf;
    } else {
        free(buf);
    }
    return 0;
}

static const char *verify_bundle_error_reason(int rc) {
    switch (rc) {
        case -1:  return "cannot open bundle (missing, symlink, or unreadable)";
        case -2:  return "bundle is not a regular file or header is truncated";
        case -3:  return "invalid bundle header";
        case -4:  return "out of memory reading bundle";
        case -5:  return "truncated bundle payload";
        case -6:  return "payload sha256 mismatch";
        case -7:  return "ed25519 signature verification failed";
        case -8:  return "trailing unverified bytes after payload";
        case -9:  return "error closing bundle file";
        case -10: return "pinned pubkey mismatch";
        case -11: return "invalid Ed25519 public key";
        default:  return "bundle verification failed";
    }
}

static void emit_verify_json_failure(FILE *out, const char *reason) {
    fputs("{\"version\":\"0.1.0-alpha\",\"ok\":false,\"app_id\":null,\"signature_valid\":false,\"sha256\":null,\"error\":", out);
    fprint_json_string(out, reason ? reason : "bundle verification failed");
    fputs("}\n", out);
}

static int verify_bundle_to_stream(const char *path,
                                   const char *pubkey_spec,
                                   int json_out,
                                   FILE *out) {
    if (!out) out = stdout;

    uint8_t pinned_pk[KIRA_ED25519_PUBLIC_KEY_SIZE];
    const uint8_t *pinned_ptr = NULL;
    if (pubkey_spec) {
        if (load_pubkey_hex_or_file(pubkey_spec, pinned_pk) != 0) {
            if (json_out) {
                emit_verify_json_failure(out, verify_bundle_error_reason(-11));
            } else {
                fprintf(stderr, "[kira-pkg] verify failed: invalid Ed25519 public key '%s'\n", pubkey_spec);
            }
            return -11;
        }
        pinned_ptr = pinned_pk;
    }

    kira_pkg_hdr_t hdr;
    int rc = read_and_verify_bundle(path, pinned_ptr, &hdr, NULL);
    if (rc != 0) {
        if (json_out) {
            emit_verify_json_failure(out, verify_bundle_error_reason(rc));
        }
        return rc;
    }

    char sha_hex[KIRA_SHA256_HEX_SIZE];
    kira_sha256_hex(hdr.sha256, sha_hex);

    if (json_out) {
        char pub_hex[KIRA_SHA256_HEX_SIZE];
        kira_sha256_hex(hdr.pubkey, pub_hex);
        fputs("{\"version\":\"0.1.0-alpha\",\"ok\":true,\"app_id\":", out);
        fprint_json_string(out, hdr.app_id);
        fprintf(out,
                ",\"payload_len\":%llu,\"caps\":%u,\"signature_valid\":true,\"pubkey_pinned\":%s,\"sha256\":\"%s\",\"pubkey\":\"%s\"}\n",
                (unsigned long long)hdr.payload_len,
                hdr.flags,
                pinned_ptr ? "true" : "false",
                sha_hex,
                pub_hex);
    } else {
        fprintf(out, "[kira-pkg] Verified '%.*s' (v%u, %lluB, caps=0x%X, sha256=%.16s..., ed25519=OK%s)\n",
                (int)sizeof(hdr.app_id), hdr.app_id, hdr.version,
                (unsigned long long)hdr.payload_len, hdr.flags, sha_hex,
                pinned_ptr ? ", pubkey=PINNED" : "");
    }
    return 0;
}

static int verify_bundle_ex(const char *path, const char *pubkey_spec, int json_out) {
    return verify_bundle_to_stream(path, pubkey_spec, json_out, stdout);
}

static int verify_bundle(const char *path, const char *pubkey_path) {
    return verify_bundle_ex(path, pubkey_path, 0);
}

static void format_caps_str(uint32_t flags, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    size_t pos = 0;
    out[0] = '\0';
    static const struct {
        uint32_t bit;
        const char *name;
    } k_caps[] = {
        { 0x1U, "gpu" },
        { 0x2U, "net" },
        { 0x4U, "audio" },
    };
    for (size_t i = 0; i < sizeof(k_caps) / sizeof(k_caps[0]); i++) {
        if ((flags & k_caps[i].bit) != 0U) {
            int n = snprintf(out + pos, out_sz - pos, "%s%s",
                             (pos > 0) ? "," : "", k_caps[i].name);
            if (n > 0 && (size_t)n < out_sz - pos) {
                pos += (size_t)n;
            }
        }
    }
    if (pos == 0) {
        (void)snprintf(out, out_sz, "none");
    }
}

static int info_bundle(const char *path, const char *pubkey_path, int json_out) {
    uint8_t pinned_pk[KIRA_ED25519_PUBLIC_KEY_SIZE];
    const uint8_t *pinned_ptr = NULL;
    if (pubkey_path) {
        if (load_pubkey_hex_or_file(pubkey_path, pinned_pk) != 0) {
            if (json_out) {
                emit_verify_json_failure(stdout, verify_bundle_error_reason(-11));
            }
            fprintf(stderr, "[kira-pkg] info failed: invalid Ed25519 public key '%s'\n", pubkey_path);
            return -11;
        }
        pinned_ptr = pinned_pk;
    }

    kira_pkg_hdr_t hdr;
    int rc = read_and_verify_bundle(path, pinned_ptr, &hdr, NULL);
    if (rc != 0) {
        if (json_out) {
            emit_verify_json_failure(stdout, verify_bundle_error_reason(rc));
        }
        fprintf(stderr, "[kira-pkg] info failed: bundle verification failed (rc=%d)\n", rc);
        return rc;
    }

    char sha_hex[KIRA_SHA256_HEX_SIZE];
    kira_sha256_hex(hdr.sha256, sha_hex);

    char pub_hex[KIRA_SHA256_HEX_SIZE];
    kira_sha256_hex(hdr.pubkey, pub_hex);

    if (json_out) {
        fputs("{\"version\":\"0.1.0-alpha\",\"ok\":true,\"app_id\":", stdout);
        fprint_json_string(stdout, hdr.app_id);
        printf(",\"payload_len\":%llu,\"caps\":%u,\"sha256\":\"%s\",\"signature_valid\":true,\"pubkey_pinned\":%s,\"pubkey\":\"%s\"}\n",
               (unsigned long long)hdr.payload_len,
               hdr.flags,
               sha_hex,
               pinned_ptr ? "true" : "false",
               pub_hex);
    } else {
        char caps_str[64];
        format_caps_str(hdr.flags, caps_str, sizeof(caps_str));
        printf("[kira-pkg] Bundle Info (KiraOS 0.1.0-alpha, format v%u)\n"
               "  app_id:          %.*s\n"
               "  payload_len:     %llu bytes\n"
               "  caps:            0x%X (%s)\n"
               "  sha256:          %s\n"
               "  pubkey:          %s\n"
               "  pubkey_pinned:   %s\n"
               "  signature_valid: true (Ed25519%s)\n",
               hdr.version,
               (int)sizeof(hdr.app_id), hdr.app_id,
               (unsigned long long)hdr.payload_len,
               hdr.flags, caps_str,
               sha_hex,
               pub_hex,
               pinned_ptr ? "true" : "false",
               pinned_ptr ? ", pubkey=PINNED" : "");
    }
    return 0;
}

static int mkdir_p(const char *path, mode_t mode) {
    if (!path || path[0] == '\0') return -1;
    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -ENAMETOOLONG;

    size_t len = (size_t)n;
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }

    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                return -1;
            }
            struct stat st;
            if (lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
                return -1;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -1;
    }
    struct stat st;
    if (lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
        return -1;
    }
    return 0;
}

static int atomic_symlink_swap(const char *dir_path, const char *name, const char *target) {
    if (!dir_path || dir_path[0] == '\0' || !target || target[0] == '\0' ||
        !kira_pkg_is_safe_relpath(name) || strchr(name, '/') != NULL) {
        errno = EINVAL;
        return -1;
    }

    int dir_fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        return -1;
    }

    char tmp_name[NAME_MAX + 1U];
    long pid = (long)getpid();
    int created = 0;
    for (unsigned int seq = 0; seq < 1024U; seq++) {
        int n = snprintf(tmp_name, sizeof(tmp_name), ".tmp_%s_%ld_%u",
                         name, pid, seq);
        if (n < 0 || (size_t)n >= sizeof(tmp_name)) {
            (void)close(dir_fd);
            return -ENAMETOOLONG;
        }
        if (symlinkat(target, dir_fd, tmp_name) == 0) {
            created = 1;
            break;
        }
        if (errno != EEXIST) {
            (void)close(dir_fd);
            return -1;
        }
    }
    if (!created) {
        (void)close(dir_fd);
        return -2;
    }

    if (renameat(dir_fd, tmp_name, dir_fd, name) != 0) {
        (void)unlinkat(dir_fd, tmp_name, 0);
        (void)close(dir_fd);
        return -3;
    }
    if (pkg_sync_fd(dir_fd) != 0) {
        (void)close(dir_fd);
        return -4;
    }
    if (close(dir_fd) != 0) {
        return -4;
    }
    return 0;
}

/*
 * RFC-W21-T3-B: Single-syscall A/B slot exchange via renameat2(RENAME_EXCHANGE).
 * Falls back to safe renameat(staged -> active) ONLY on ENOSYS / EINVAL.
 */
static int atomic_exchange_slots(int dirfd, const char *active, const char *staged) {
    if (dirfd < 0 || !kira_pkg_is_safe_relpath(active) || !kira_pkg_is_safe_relpath(staged)) {
        errno = EINVAL;
        return -1;
    }
    if (renameat2(dirfd, active, dirfd, staged, RENAME_EXCHANGE) == 0) {
        return pkg_sync_fd(dirfd);
    }
    int err = errno;
    if (err != ENOSYS && err != EINVAL) {
        errno = err;
        return -1;
    }
    if (renameat(dirfd, staged, dirfd, active) != 0) {
        return -1;
    }
    return pkg_sync_fd(dirfd);
}

/*
 * RFC-W21-T3-B: Seal an immutable CAS object fd (must be opened O_RDONLY) with
 * Linux fs-verity (SHA-256, 4096-byte Merkle blocks) and measure its 32-byte
 * fs-verity digest.
 *
 * Returns:
 *   0  - fs-verity enabled (or already enabled) and digest measured
 *   1  - filesystem does not support fs-verity (EOPNOTSUPP/ENOTTY/EINVAL/ENOSYS)
 *        and require_verity == false (graceful fallback on tmpfs/ext4-no-verity)
 *  -1  - error (or unsupported when require_verity == true)
 */
static int cas_enable_fsverity(int fd, uint8_t out_digest[32], bool require_verity) {
    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (out_digest != NULL) {
        memset(out_digest, 0, 32U);
    }

    struct fsverity_enable_arg arg;
    memset(&arg, 0, sizeof(arg));
    arg.version = 1U;
    arg.hash_algorithm = FS_VERITY_HASH_ALG_SHA256;
    arg.block_size = 4096U;

    if (ioctl(fd, FS_IOC_ENABLE_VERITY, &arg) != 0) {
        int saved = errno;
        if (saved != EEXIST) {
            if (!require_verity &&
                (saved == EOPNOTSUPP || saved == ENOTTY ||
                 saved == EINVAL || saved == ENOSYS)) {
                return 1;
            }
            errno = saved;
            return -1;
        }
    }

    _Alignas(struct fsverity_digest) uint8_t meas_buf[sizeof(struct fsverity_digest) + 32U];
    memset(meas_buf, 0, sizeof(meas_buf));
    struct fsverity_digest *meas = (struct fsverity_digest *)meas_buf;
    meas->digest_size = 32U;

    if (ioctl(fd, FS_IOC_MEASURE_VERITY, meas) != 0) {
        int saved = errno;
        if (!require_verity &&
            (saved == EOPNOTSUPP || saved == ENOTTY ||
             saved == EINVAL || saved == ENOSYS)) {
            return 1;
        }
        errno = saved;
        return -1;
    }

    if (meas->digest_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
        meas->digest_size != 32U) {
        errno = EPROTO;
        return -1;
    }

    if (out_digest != NULL) {
        memcpy(out_digest, meas->digest, 32U);
    }
    return 0;
}

static int hash_payload_fd(int fd, uint64_t *out_bytes, char out_hex[KIRA_SHA256_HEX_SIZE]);
static int read_recorded_sha256_at(int dir_fd,
                                   const char *filename,
                                   char out_hex[KIRA_SHA256_HEX_SIZE]);

static int cas_ensure_blob(const char *objects_dir,
                           const char *sha_hex,
                           const void *data,
                           size_t len,
                           char obj_path[PATH_MAX]) {
    int on = snprintf(obj_path, PATH_MAX, "%s/%s", objects_dir, sha_hex);
    if (on < 0 || (size_t)on >= PATH_MAX) {
        return -1;
    }

    struct stat st;
    if (lstat(obj_path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            return -2;
        }
        if ((uint64_t)st.st_size == (uint64_t)len) {
            int efd = open(obj_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (efd >= 0) {
                uint64_t ebytes = 0;
                char existing_hex[KIRA_SHA256_HEX_SIZE];
                int hrc = hash_payload_fd(efd, &ebytes, existing_hex);
                (void)close(efd);
                if (hrc == 0 && ebytes == (uint64_t)len && strcmp(existing_hex, sha_hex) == 0) {
                    return 0;
                }
            }
        }
    } else if (errno != ENOENT) {
        return -2;
    }

    char tmp_path[PATH_MAX];
    long pid = (long)getpid();
    int wrote = 0;
    for (unsigned int seq = 0; seq < 1024U; seq++) {
        int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp_%s_%ld_%u",
                          objects_dir, sha_hex, pid, seq);
        if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
            return -3;
        }
        if (write_file_with_mode(tmp_path, data, len, 0644, 1) == 0) {
            wrote = 1;
            break;
        }
        if (errno != EEXIST) {
            return -4;
        }
    }
    if (!wrote) {
        return -4;
    }

    if (rename(tmp_path, obj_path) != 0) {
        (void)unlink(tmp_path);
        return -5;
    }
    if (pkg_sync_dir(objects_dir) != 0) {
        return -6;
    }
    {
        int vfd = open(obj_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (vfd >= 0) {
            uint8_t verity_digest[32];
            (void)cas_enable_fsverity(vfd, verity_digest, false);
            (void)close(vfd);
        }
    }
    return 0;
}

static int cas_materialize_payload(const char *obj_path,
                                   const char *payload_out,
                                   const void *fallback_data,
                                   size_t len) {
#ifdef FICLONE
    {
        int src_fd = open(obj_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (src_fd >= 0) {
            struct stat st;
            if (fstat(src_fd, &st) == 0 && S_ISREG(st.st_mode)) {
                int dst_fd = open(payload_out,
                                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                                  0644);
                if (dst_fd >= 0) {
                    if (ioctl(dst_fd, FICLONE, src_fd) == 0) {
                        int ok = (fchmod(dst_fd, 0644) == 0 && pkg_sync_fd(dst_fd) == 0);
                        int c_rc = close(dst_fd);
                        (void)close(src_fd);
                        if (ok && c_rc == 0) {
                            return 0;
                        }
                        (void)unlink(payload_out);
                        return -1;
                    }
                    (void)close(dst_fd);
                    (void)unlink(payload_out);
                }
            }
            (void)close(src_fd);
        }
    }
#endif
    if (linkat(AT_FDCWD, obj_path, AT_FDCWD, payload_out, 0) == 0) {
        return 0;
    }
    return write_file_with_mode(payload_out, fallback_data, len, 0644, 1);
}

static int install_bundle(const char *bundle_path, const char *store_root, const char *pubkey_path) {
    if (!bundle_path || !store_root || store_root[0] == '\0') return -1;

    uint8_t pinned_pk[KIRA_ED25519_PUBLIC_KEY_SIZE];
    const uint8_t *pinned_ptr = NULL;
    if (pubkey_path) {
        if (load_pubkey_hex_or_file(pubkey_path, pinned_pk) != 0) {
            fprintf(stderr, "[kira-pkg] install rejected: invalid Ed25519 public key '%s'\n", pubkey_path);
            return -20;
        }
        pinned_ptr = pinned_pk;
    }

    kira_pkg_hdr_t hdr;
    uint8_t *payload = NULL;
    int rc = read_and_verify_bundle(bundle_path, pinned_ptr, &hdr, &payload);
    if (rc != 0) {
        fprintf(stderr, "[kira-pkg] install rejected: bundle verification failed (rc=%d)\n", rc);
        return rc;
    }
    if (!kira_pkg_is_safe_relpath(hdr.app_id)) {
        fprintf(stderr, "[kira-pkg] install rejected: unsafe app_id relative path\n");
        free(payload);
        return -3;
    }

    char slots_app_dir[PATH_MAX];
    char active_dir[PATH_MAX];
    char prev_dir[PATH_MAX];
    char objects_dir[PATH_MAX];
    int n1 = snprintf(slots_app_dir, sizeof(slots_app_dir), "%s/slots/%s", store_root, hdr.app_id);
    int n2 = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int n3 = snprintf(prev_dir, sizeof(prev_dir), "%s/prev", store_root);
    int n4 = snprintf(objects_dir, sizeof(objects_dir), "%s/objects", store_root);
    if (n1 < 0 || (size_t)n1 >= sizeof(slots_app_dir) ||
        n2 < 0 || (size_t)n2 >= sizeof(active_dir) ||
        n3 < 0 || (size_t)n3 >= sizeof(prev_dir) ||
        n4 < 0 || (size_t)n4 >= sizeof(objects_dir)) {
        free(payload);
        return -10;
    }

    if (mkdir_p(store_root, 0755) != 0) {
        free(payload);
        return -11;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] install failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        free(payload);
        return -21;
    }

    int ret = 0;
    if (mkdir_p(slots_app_dir, 0755) != 0 ||
        mkdir_p(active_dir, 0755) != 0 ||
        mkdir_p(prev_dir, 0755) != 0 ||
        mkdir_p(objects_dir, 0755) != 0) {
        ret = -11;
        goto out_unlock;
    }

    char sha_hex[KIRA_SHA256_HEX_SIZE];
    kira_sha256_hex(hdr.sha256, sha_hex);

    char obj_path[PATH_MAX];
    if (cas_ensure_blob(objects_dir, sha_hex, payload, (size_t)hdr.payload_len, obj_path) != 0) {
        ret = -15;
        goto out_unlock;
    }

    /* Create unique slot directory: slot_<epoch>_<seq> */
    char slot_name[64];
    char slot_dir[PATH_MAX];
    long long now = (long long)time(NULL);
    int slot_created = 0;
    for (unsigned int seq = 0; seq < 10000U; seq++) {
        int sn = snprintf(slot_name, sizeof(slot_name), "slot_%lld_%u", now, seq);
        if (sn < 0 || (size_t)sn >= sizeof(slot_name) || !kira_pkg_is_safe_relpath(slot_name)) {
            ret = -12;
            goto out_unlock;
        }
        int dn = snprintf(slot_dir, sizeof(slot_dir), "%s/%s", slots_app_dir, slot_name);
        if (dn < 0 || (size_t)dn >= sizeof(slot_dir)) {
            ret = -12;
            goto out_unlock;
        }
        if (mkdir(slot_dir, 0755) == 0) {
            slot_created = 1;
            break;
        }
        if (errno != EEXIST) {
            ret = -13;
            goto out_unlock;
        }
    }
    if (!slot_created) {
        ret = -13;
        goto out_unlock;
    }

    char payload_out[PATH_MAX];
    int pn = snprintf(payload_out, sizeof(payload_out), "%s/payload.bin", slot_dir);
    if (pn < 0 || (size_t)pn >= sizeof(payload_out)) {
        (void)rmdir(slot_dir);
        ret = -14;
        goto out_unlock;
    }

    if (cas_materialize_payload(obj_path, payload_out, payload, (size_t)hdr.payload_len) != 0) {
        (void)rmdir(slot_dir);
        ret = -15;
        goto out_unlock;
    }
    free(payload);
    payload = NULL;

    char sha_out[PATH_MAX];
    int shn = snprintf(sha_out, sizeof(sha_out), "%s/payload.sha256", slot_dir);
    if (shn < 0 || (size_t)shn >= sizeof(sha_out)) {
        (void)unlink(payload_out);
        (void)rmdir(slot_dir);
        ret = -14;
        goto out_unlock;
    }
    char sha_line[KIRA_SHA256_HEX_SIZE + 1U];
    memcpy(sha_line, sha_hex, 64U);
    sha_line[64] = '\n';
    sha_line[65] = '\0';
    if (write_file_with_mode(sha_out, sha_line, 65U, 0644, 1) != 0) {
        (void)unlink(payload_out);
        (void)rmdir(slot_dir);
        ret = -15;
        goto out_unlock;
    }

    if (pkg_sync_dir(slot_dir) != 0 || pkg_sync_dir(slots_app_dir) != 0) {
        (void)unlink(sha_out);
        (void)unlink(payload_out);
        (void)rmdir(slot_dir);
        ret = -15;
        goto out_unlock;
    }

    /* Save existing active target (if any) in <store_root>/prev/<app_id> */
    char active_link[PATH_MAX];
    int an = snprintf(active_link, sizeof(active_link), "%s/%s", active_dir, hdr.app_id);
    if (an < 0 || (size_t)an >= sizeof(active_link)) {
        (void)unlink(sha_out);
        (void)unlink(payload_out);
        (void)rmdir(slot_dir);
        ret = -16;
        goto out_unlock;
    }

    char new_target[PATH_MAX];
    int tn = snprintf(new_target, sizeof(new_target), "../slots/%s/%s", hdr.app_id, slot_name);
    if (tn < 0 || (size_t)tn >= sizeof(new_target)) {
        (void)unlink(sha_out);
        (void)unlink(payload_out);
        (void)rmdir(slot_dir);
        ret = -18;
        goto out_unlock;
    }

    char prev_target[PATH_MAX];
    int has_prev = 0;
    ssize_t rlen = readlink(active_link, prev_target, sizeof(prev_target) - 1U);
    if (rlen > 0 && (size_t)rlen < sizeof(prev_target) - 1U) {
        prev_target[rlen] = '\0';
        has_prev = 1;
    }

    if (has_prev) {
        /* Single-syscall A/B exchange: stage new symlink, RENAME_EXCHANGE with active,
         * then move the swapped-out old active symlink into prev/<app_id>. */
        int store_dfd = open(store_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (store_dfd < 0) {
            (void)unlink(sha_out);
            (void)unlink(payload_out);
            (void)rmdir(slot_dir);
            ret = -17;
            goto out_unlock;
        }

        char active_rel[PATH_MAX];
        char prev_rel[PATH_MAX];
        char staged_rel[PATH_MAX];
        int ar = snprintf(active_rel, sizeof(active_rel), "active/%s", hdr.app_id);
        int pr = snprintf(prev_rel, sizeof(prev_rel), "prev/%s", hdr.app_id);
        if (ar < 0 || (size_t)ar >= sizeof(active_rel) ||
            pr < 0 || (size_t)pr >= sizeof(prev_rel) ||
            !kira_pkg_is_safe_relpath(active_rel) ||
            !kira_pkg_is_safe_relpath(prev_rel)) {
            (void)close(store_dfd);
            (void)unlink(sha_out);
            (void)unlink(payload_out);
            (void)rmdir(slot_dir);
            ret = -17;
            goto out_unlock;
        }

        long pid = (long)getpid();
        int staged_ok = 0;
        for (unsigned int seq = 0; seq < 1024U; seq++) {
            int sr = snprintf(staged_rel, sizeof(staged_rel), "active/.tmp_stage_%s_%ld_%u",
                              hdr.app_id, pid, seq);
            if (sr < 0 || (size_t)sr >= sizeof(staged_rel) ||
                !kira_pkg_is_safe_relpath(staged_rel)) {
                break;
            }
            if (symlinkat(new_target, store_dfd, staged_rel) == 0) {
                staged_ok = 1;
                break;
            }
            if (errno != EEXIST) {
                break;
            }
        }
        if (!staged_ok) {
            (void)close(store_dfd);
            (void)unlink(sha_out);
            (void)unlink(payload_out);
            (void)rmdir(slot_dir);
            ret = -19;
            goto out_unlock;
        }

        if (atomic_exchange_slots(store_dfd, active_rel, staged_rel) != 0) {
            (void)unlinkat(store_dfd, staged_rel, 0);
            (void)close(store_dfd);
            (void)unlink(sha_out);
            (void)unlink(payload_out);
            (void)rmdir(slot_dir);
            ret = -19;
            goto out_unlock;
        }

        /* Move the old active symlink (now at staged_rel) into prev/<app_id>.
         * If atomic_exchange_slots fell back to renameat (ENOSYS/EINVAL),
         * staged_rel no longer exists, so fall back to atomic_symlink_swap. */
        if (renameat(store_dfd, staged_rel, store_dfd, prev_rel) != 0) {
            if (errno != ENOENT ||
                atomic_symlink_swap(prev_dir, hdr.app_id, prev_target) != 0) {
                (void)unlinkat(store_dfd, staged_rel, 0);
                (void)close(store_dfd);
                ret = -17;
                goto out_unlock;
            }
        }
        (void)close(store_dfd);
        if (pkg_sync_dir(active_dir) != 0 || pkg_sync_dir(prev_dir) != 0) {
            ret = -19;
            goto out_unlock;
        }
    } else {
        /* First-time install: atomically create <store_root>/active/<app_id> */
        if (atomic_symlink_swap(active_dir, hdr.app_id, new_target) != 0) {
            (void)unlink(sha_out);
            (void)unlink(payload_out);
            (void)rmdir(slot_dir);
            ret = -19;
            goto out_unlock;
        }
    }

    printf("[kira-pkg] Installed '%s' -> %s (prev=%s)\n",
           hdr.app_id, new_target, has_prev ? prev_target : "none");

out_unlock:
    free(payload);
    unlock_store(lock_fd);
    return ret;
}

static int rollback_package(const char *app_id, const char *store_root) {
    if (validate_app_id(app_id) != 0 || !store_root || store_root[0] == '\0') {
        return -1;
    }

    char active_dir[PATH_MAX];
    char prev_dir[PATH_MAX];
    char active_link[PATH_MAX];
    char prev_link[PATH_MAX];

    int n1 = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int n2 = snprintf(prev_dir, sizeof(prev_dir), "%s/prev", store_root);
    int n3 = snprintf(active_link, sizeof(active_link), "%s/active/%s", store_root, app_id);
    int n4 = snprintf(prev_link, sizeof(prev_link), "%s/prev/%s", store_root, app_id);
    if (n1 < 0 || (size_t)n1 >= sizeof(active_dir) ||
        n2 < 0 || (size_t)n2 >= sizeof(prev_dir) ||
        n3 < 0 || (size_t)n3 >= sizeof(active_link) ||
        n4 < 0 || (size_t)n4 >= sizeof(prev_link)) {
        return -2;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] rollback failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        return -6;
    }

    int ret = 0;
    struct stat st_active_dir;
    struct stat st_prev_dir;
    if (lstat(active_dir, &st_active_dir) != 0 || !S_ISDIR(st_active_dir.st_mode) ||
        lstat(prev_dir, &st_prev_dir) != 0 || !S_ISDIR(st_prev_dir.st_mode)) {
        fprintf(stderr, "[kira-pkg] rollback failed: active/prev directory invalid or symlink in '%s'\n",
                store_root);
        ret = -4;
        goto out_unlock;
    }

    char prev_target[PATH_MAX];
    ssize_t plen = readlink(prev_link, prev_target, sizeof(prev_target) - 1U);
    if (plen <= 0 || (size_t)plen >= sizeof(prev_target) - 1U) {
        fprintf(stderr, "[kira-pkg] rollback failed: no previous slot recorded for '%s'\n", app_id);
        ret = -3;
        goto out_unlock;
    }
    prev_target[plen] = '\0';
    if (prev_target[plen - 1] == '/') {
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot target '%s' has trailing slash\n",
                prev_target);
        ret = -4;
        goto out_unlock;
    }
    if (strncmp(prev_target, "../slots/", 9U) != 0 ||
        !kira_pkg_is_safe_relpath(prev_target + 3U)) {
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot target '%s' failed relative path hygiene\n",
                prev_target);
        ret = -4;
        goto out_unlock;
    }

    /* Verify via lstat() that prev target is a real directory (not a symlink escape)
     * confined within <store_root>/slots/<app_id>/ and contains a regular non-symlink payload.bin. */
    char prev_target_path[PATH_MAX];
    int ptn;
    if (prev_target[0] == '/') {
        ptn = snprintf(prev_target_path, sizeof(prev_target_path), "%s", prev_target);
    } else {
        ptn = snprintf(prev_target_path, sizeof(prev_target_path), "%s/%s", prev_dir, prev_target);
    }
    if (ptn < 0 || (size_t)ptn >= sizeof(prev_target_path)) {
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot target path too long for '%s'\n", app_id);
        ret = -4;
        goto out_unlock;
    }

    struct stat st_target;
    if (lstat(prev_target_path, &st_target) != 0 || !S_ISDIR(st_target.st_mode)) {
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot target '%s' is not a real directory\n",
                prev_target);
        ret = -4;
        goto out_unlock;
    }

    char slots_dir[PATH_MAX];
    char slots_real[PATH_MAX];
    char app_slots_dir[PATH_MAX];
    char target_real[PATH_MAX];
    int sn = snprintf(slots_dir, sizeof(slots_dir), "%s/slots", store_root);
    if (sn < 0 || (size_t)sn >= sizeof(slots_dir)) {
        ret = -4;
        goto out_unlock;
    }
    struct stat st_slots;
    if (lstat(slots_dir, &st_slots) != 0 || !S_ISDIR(st_slots.st_mode) ||
        realpath(slots_dir, slots_real) == NULL) {
        fprintf(stderr, "[kira-pkg] rollback failed: slots directory '%s' is invalid or symlink\n",
                slots_dir);
        ret = -4;
        goto out_unlock;
    }
    int asn = snprintf(app_slots_dir, sizeof(app_slots_dir), "%s/%s", slots_real, app_id);
    if (asn < 0 || (size_t)asn >= sizeof(app_slots_dir)) {
        ret = -4;
        goto out_unlock;
    }
    struct stat st_app_slots;
    if (lstat(app_slots_dir, &st_app_slots) != 0 || !S_ISDIR(st_app_slots.st_mode)) {
        fprintf(stderr, "[kira-pkg] rollback failed: app slots directory '%s' is invalid or symlink\n",
                app_slots_dir);
        ret = -4;
        goto out_unlock;
    }
    if (realpath(prev_target_path, target_real) == NULL ||
        !path_is_within_dir(slots_real, target_real) ||
        !path_is_within_dir(app_slots_dir, target_real)) {
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot target '%s' escapes slots/%s/\n",
                prev_target, app_id);
        ret = -4;
        goto out_unlock;
    }
    const char *slot_name = target_real + strlen(app_slots_dir) + 1U;
    if (strchr(slot_name, '/') != NULL || validate_slot_name(slot_name) != 0) {
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot name '%s' invalid\n", slot_name);
        ret = -4;
        goto out_unlock;
    }

    int target_fd = open(target_real, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (target_fd < 0) {
        fprintf(stderr, "[kira-pkg] rollback failed: cannot open previous slot directory '%s' (errno=%d)\n",
                prev_target, errno);
        ret = -4;
        goto out_unlock;
    }
    int payload_fd = openat(target_fd, "payload.bin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (payload_fd < 0) {
        (void)close(target_fd);
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot '%s' missing or symlinked payload.bin (errno=%d)\n",
                prev_target, errno);
        ret = -4;
        goto out_unlock;
    }
    char recorded_sha[KIRA_SHA256_HEX_SIZE];
    int rec_rc = read_recorded_sha256_at(target_fd, "payload.sha256", recorded_sha);
    (void)close(target_fd);
    if (rec_rc != 0) {
        (void)close(payload_fd);
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot '%s' missing or invalid payload.sha256\n",
                prev_target);
        ret = -4;
        goto out_unlock;
    }
    struct stat st_payload;
    if (fstat(payload_fd, &st_payload) != 0 || !S_ISREG(st_payload.st_mode) || st_payload.st_size <= 0) {
        (void)close(payload_fd);
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot '%s' payload.bin is not a regular non-empty file\n",
                prev_target);
        ret = -4;
        goto out_unlock;
    }
    uint64_t rb_payload_bytes = 0;
    char rb_live_sha[KIRA_SHA256_HEX_SIZE];
    if (hash_payload_fd(payload_fd, &rb_payload_bytes, rb_live_sha) != 0 ||
        strcmp(rb_live_sha, recorded_sha) != 0) {
        (void)close(payload_fd);
        fprintf(stderr, "[kira-pkg] rollback failed: previous slot '%s' payload.bin SHA-256 mismatch\n",
                prev_target);
        ret = -4;
        goto out_unlock;
    }
    (void)close(payload_fd);

    char cur_target[PATH_MAX];
    int has_cur = 0;
    ssize_t clen = readlink(active_link, cur_target, sizeof(cur_target) - 1U);
    if (clen > 0 && (size_t)clen < sizeof(cur_target) - 1U) {
        cur_target[clen] = '\0';
        has_cur = 1;
    }

    if (has_cur && strcmp(cur_target, prev_target) != 0) {
        int store_dfd = open(store_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (store_dfd < 0) {
            ret = -5;
            goto out_unlock;
        }
        char active_rel[PATH_MAX];
        char prev_rel[PATH_MAX];
        int ar = snprintf(active_rel, sizeof(active_rel), "active/%s", app_id);
        int pr = snprintf(prev_rel, sizeof(prev_rel), "prev/%s", app_id);
        if (ar < 0 || (size_t)ar >= sizeof(active_rel) ||
            pr < 0 || (size_t)pr >= sizeof(prev_rel) ||
            !kira_pkg_is_safe_relpath(active_rel) ||
            !kira_pkg_is_safe_relpath(prev_rel)) {
            (void)close(store_dfd);
            ret = -5;
            goto out_unlock;
        }
        if (atomic_exchange_slots(store_dfd, active_rel, prev_rel) != 0) {
            (void)close(store_dfd);
            ret = -5;
            goto out_unlock;
        }
        (void)close(store_dfd);

        /* If renameat fallback was used (ENOSYS/EINVAL), prev_link was moved onto
         * active_link; restore prev_link to cur_target so A/B symmetry holds. */
        struct stat st_prev_after;
        if (lstat(prev_link, &st_prev_after) != 0 && errno == ENOENT) {
            if (atomic_symlink_swap(prev_dir, app_id, cur_target) != 0) {
                fprintf(stderr, "[kira-pkg] rollback failed: cannot update previous slot link for '%s'\n", app_id);
                ret = -7;
                goto out_unlock;
            }
        }
        if (pkg_sync_dir(active_dir) != 0 || pkg_sync_dir(prev_dir) != 0) {
            ret = -7;
            goto out_unlock;
        }
    } else {
        if (atomic_symlink_swap(active_dir, app_id, prev_target) != 0) {
            ret = -5;
            goto out_unlock;
        }
    }

    printf("[kira-pkg] Rolled back '%s' -> %s\n", app_id, prev_target);

out_unlock:
    unlock_store(lock_fd);
    return ret;
}

static int remove_package(const char *app_id, const char *store_root) {
    if (validate_app_id(app_id) != 0 || !store_root || store_root[0] == '\0') {
        fprintf(stderr, "[kira-pkg] remove failed: invalid app_id or store_root\n");
        return -1;
    }

    char active_dir[PATH_MAX];
    char prev_dir[PATH_MAX];
    int n1 = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int n2 = snprintf(prev_dir, sizeof(prev_dir), "%s/prev", store_root);
    if (n1 < 0 || (size_t)n1 >= sizeof(active_dir) ||
        n2 < 0 || (size_t)n2 >= sizeof(prev_dir)) {
        return -2;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] remove failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        return -6;
    }

    int ret = 0;
    int removed_active = 0;
    int removed_prev = 0;

    int active_dfd = open(active_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (active_dfd >= 0) {
        if (unlinkat(active_dfd, app_id, 0) == 0) {
            removed_active = 1;
            (void)pkg_sync_fd(active_dfd);
        } else if (errno != ENOENT) {
            int saved = errno;
            (void)close(active_dfd);
            fprintf(stderr, "[kira-pkg] remove failed: cannot unlink '%s/%s' (errno=%d)\n",
                    active_dir, app_id, saved);
            ret = -3;
            goto out_unlock;
        }
        (void)close(active_dfd);
    } else if (errno != ENOENT) {
        fprintf(stderr, "[kira-pkg] remove failed: active dir '%s' invalid or symlink (errno=%d)\n",
                active_dir, errno);
        ret = -3;
        goto out_unlock;
    }

    int prev_dfd = open(prev_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (prev_dfd >= 0) {
        if (unlinkat(prev_dfd, app_id, 0) == 0) {
            removed_prev = 1;
            (void)pkg_sync_fd(prev_dfd);
        } else if (errno != ENOENT) {
            int saved = errno;
            (void)close(prev_dfd);
            fprintf(stderr, "[kira-pkg] remove failed: cannot unlink '%s/%s' (errno=%d)\n",
                    prev_dir, app_id, saved);
            ret = -4;
            goto out_unlock;
        }
        (void)close(prev_dfd);
    } else if (errno != ENOENT) {
        fprintf(stderr, "[kira-pkg] remove failed: prev dir '%s' invalid or symlink (errno=%d)\n",
                prev_dir, errno);
        ret = -4;
        goto out_unlock;
    }

    if (!removed_active && !removed_prev) {
        fprintf(stderr, "[kira-pkg] remove failed: package '%s' not found in %s\n",
                app_id, store_root);
        ret = -5;
        goto out_unlock;
    }

    printf("[kira-pkg] Removed '%s' from %s (active=%s, prev=%s)\n",
           app_id, store_root,
           removed_active ? "removed" : "absent",
           removed_prev ? "removed" : "absent");

out_unlock:
    unlock_store(lock_fd);
    return ret;
}

static int list_packages(const char *store_root) {
    if (!store_root || store_root[0] == '\0') return -1;

    char active_dir[PATH_MAX];
    int n = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    if (n < 0 || (size_t)n >= sizeof(active_dir)) return -2;

    int lock_fd = lock_store_ex(store_root, LOCK_SH);
    if (lock_fd < 0) {
        if (errno == ENOENT) {
            printf("[kira-pkg] 0 installed packages in %s\n", store_root);
            return 0;
        }
        return -3;
    }

    int active_fd = open(active_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (active_fd < 0) {
        int saved = errno;
        unlock_store(lock_fd);
        if (saved == ENOENT) {
            printf("[kira-pkg] 0 installed packages in %s\n", store_root);
            return 0;
        }
        return -3;
    }

    DIR *d = fdopendir(active_fd);
    if (!d) {
        (void)close(active_fd);
        unlock_store(lock_fd);
        return -3;
    }

    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (!kira_pkg_is_safe_relpath(ent->d_name)) continue;

        char target[PATH_MAX];
        ssize_t rlen = readlinkat(active_fd, ent->d_name, target, sizeof(target) - 1U);
        if (rlen <= 0) continue;
        target[rlen] = '\0';

        printf("[kira-pkg] %s -> %s\n", ent->d_name, target);
        count++;
    }
    closedir(d);
    unlock_store(lock_fd);

    printf("[kira-pkg] %d installed package(s) in %s\n", count, store_root);
    return count;
}

static void resolve_slot_ref(const char *link_path,
                             char out_real[PATH_MAX],
                             int *out_has_real,
                             char out_base[NAME_MAX + 1],
                             int *out_has_base) {
    *out_has_real = 0;
    *out_has_base = 0;
    out_real[0] = '\0';
    out_base[0] = '\0';

    char raw_target[PATH_MAX];
    ssize_t rlen = readlink(link_path, raw_target, sizeof(raw_target) - 1U);
    if (rlen > 0) {
        raw_target[rlen] = '\0';
        while (rlen > 1 && raw_target[rlen - 1] == '/') {
            raw_target[--rlen] = '\0';
        }
        const char *slash = strrchr(raw_target, '/');
        const char *base = slash ? (slash + 1) : raw_target;
        if (base[0] != '\0' && strcmp(base, ".") != 0 && strcmp(base, "..") != 0) {
            int bn = snprintf(out_base, NAME_MAX + 1U, "%s", base);
            if (bn > 0 && (size_t)bn < NAME_MAX + 1U) {
                *out_has_base = 1;
            }
        }
    }

    if (realpath(link_path, out_real) != NULL) {
        *out_has_real = 1;
    }
}

static int gc_store(const char *store_root) {
    if (!store_root || store_root[0] == '\0') return -1;

    struct stat st_root;
    if (stat(store_root, &st_root) != 0) {
        if (errno == ENOENT) {
            printf("[kira-pkg] gc: reclaimed 0 stale slot(s) in %s\n", store_root);
            return 0;
        }
        return -3;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] gc failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        return -5;
    }

    int ret = 0;
    char slots_root[PATH_MAX];
    int n = snprintf(slots_root, sizeof(slots_root), "%s/slots", store_root);
    if (n < 0 || (size_t)n >= sizeof(slots_root)) {
        ret = -2;
        goto out_unlock;
    }

    int slots_fd = openat(AT_FDCWD, slots_root,
                          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (slots_fd < 0) {
        if (errno == ENOENT) {
            printf("[kira-pkg] gc: reclaimed 0 stale slot(s) in %s\n", store_root);
            ret = 0;
            goto out_unlock;
        }
        if (errno == ELOOP || errno == ENOTDIR) {
            fprintf(stderr, "[kira-pkg] gc rejected: slots root '%s' is not a real directory\n", slots_root);
        }
        ret = -3;
        goto out_unlock;
    }

    char slots_root_real[PATH_MAX];
    if (realpath(slots_root, slots_root_real) == NULL) {
        (void)close(slots_fd);
        ret = -3;
        goto out_unlock;
    }

    DIR *d_apps = fdopendir(slots_fd);
    if (!d_apps) {
        (void)close(slots_fd);
        ret = -3;
        goto out_unlock;
    }

    int reclaimed = 0;
    int had_error = 0;
    struct dirent *app_ent;
    while ((app_ent = readdir(d_apps)) != NULL) {
        if (strcmp(app_ent->d_name, ".") == 0 ||
            strcmp(app_ent->d_name, "..") == 0) {
            continue;
        }
        if (validate_app_id(app_ent->d_name) != 0) {
            continue;
        }

        struct stat st_app;
        if (fstatat(slots_fd, app_ent->d_name, &st_app, AT_SYMLINK_NOFOLLOW) != 0 ||
            S_ISLNK(st_app.st_mode) || !S_ISDIR(st_app.st_mode)) {
            continue;
        }

        char app_slots_dir[PATH_MAX];
        int an = snprintf(app_slots_dir, sizeof(app_slots_dir), "%s/%s",
                          slots_root, app_ent->d_name);
        if (an < 0 || (size_t)an >= sizeof(app_slots_dir)) {
            had_error = 1;
            continue;
        }

        char app_slots_real[PATH_MAX];
        if (realpath(app_slots_dir, app_slots_real) == NULL ||
            !path_is_within_dir(slots_root_real, app_slots_real)) {
            continue;
        }

        char active_link[PATH_MAX];
        char prev_link[PATH_MAX];
        int na = snprintf(active_link, sizeof(active_link), "%s/active/%s",
                          store_root, app_ent->d_name);
        int np = snprintf(prev_link, sizeof(prev_link), "%s/prev/%s",
                          store_root, app_ent->d_name);
        if (na < 0 || (size_t)na >= sizeof(active_link) ||
            np < 0 || (size_t)np >= sizeof(prev_link)) {
            had_error = 1;
            continue;
        }

        char active_real[PATH_MAX], prev_real[PATH_MAX];
        char active_base[NAME_MAX + 1], prev_base[NAME_MAX + 1];
        int has_active_real = 0, has_prev_real = 0;
        int has_active_base = 0, has_prev_base = 0;
        resolve_slot_ref(active_link, active_real, &has_active_real,
                         active_base, &has_active_base);
        resolve_slot_ref(prev_link, prev_real, &has_prev_real,
                         prev_base, &has_prev_base);

        int app_fd = openat(slots_fd, app_ent->d_name,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (app_fd < 0) {
            if (errno == ELOOP || errno == ENOTDIR || errno == ENOENT) {
                continue;
            }
            had_error = 1;
            continue;
        }

        DIR *d_slots = fdopendir(app_fd);
        if (!d_slots) {
            (void)close(app_fd);
            had_error = 1;
            continue;
        }

        struct dirent *slot_ent;
        while ((slot_ent = readdir(d_slots)) != NULL) {
            if (validate_slot_name(slot_ent->d_name) != 0) {
                continue;
            }

            struct stat st_slot;
            if (fstatat(app_fd, slot_ent->d_name, &st_slot, AT_SYMLINK_NOFOLLOW) != 0 ||
                S_ISLNK(st_slot.st_mode) || !S_ISDIR(st_slot.st_mode)) {
                continue;
            }

            char slot_path[PATH_MAX];
            int sn = snprintf(slot_path, sizeof(slot_path), "%s/%s",
                              app_slots_dir, slot_ent->d_name);
            if (sn < 0 || (size_t)sn >= sizeof(slot_path)) {
                had_error = 1;
                continue;
            }

            char slot_real[PATH_MAX];
            if (realpath(slot_path, slot_real) == NULL ||
                !path_is_within_dir(app_slots_real, slot_real) ||
                !path_is_within_dir(slots_root_real, slot_real)) {
                continue;
            }

            int keep = 0;
            if ((has_active_base && strcmp(slot_ent->d_name, active_base) == 0) ||
                (has_prev_base && strcmp(slot_ent->d_name, prev_base) == 0)) {
                keep = 1;
            }
            if (!keep && (has_active_real || has_prev_real)) {
                if ((has_active_real && strcmp(slot_real, active_real) == 0) ||
                    (has_prev_real && strcmp(slot_real, prev_real) == 0)) {
                    keep = 1;
                }
            }

            if (!keep) {
                if (rm_rf_at(app_fd, slot_ent->d_name, 0U) == 0) {
                    reclaimed++;
                } else {
                    had_error = 1;
                }
            }
        }
        closedir(d_slots);
    }
    closedir(d_apps);

    printf("[kira-pkg] gc: reclaimed %d stale slot(s) in %s\n", reclaimed, store_root);
    ret = had_error ? -4 : reclaimed;

out_unlock:
    unlock_store(lock_fd);
    return ret;
}

static int audit_link_dir(int dir_fd,
                          const char *dir_path,
                          const char *dir_label,
                          int has_slots_real,
                          const char *slots_real,
                          int json_out,
                          int *checked,
                          int *healthy,
                          int *issues) {
    DIR *d = fdopendir(dir_fd);
    if (!d) {
        (void)close(dir_fd);
        return -3;
    }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        (*checked)++;

        if (validate_app_id(ent->d_name) != 0) {
            (*issues)++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] audit issue: %s/'%s' has invalid app_id\n",
                        dir_label, ent->d_name);
            }
            continue;
        }

        struct stat st_ent;
        if (fstatat(dir_fd, ent->d_name, &st_ent, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISLNK(st_ent.st_mode)) {
            (*issues)++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] audit issue: %s/'%s' is not a symlink\n",
                        dir_label, ent->d_name);
            }
            continue;
        }

        char entry_path[PATH_MAX];
        int ep = snprintf(entry_path, sizeof(entry_path), "%s/%s", dir_path, ent->d_name);
        if (ep < 0 || (size_t)ep >= sizeof(entry_path)) {
            (*issues)++;
            continue;
        }

        char app_slots_dir[PATH_MAX];
        int ap = -1;
        if (has_slots_real) {
            ap = snprintf(app_slots_dir, sizeof(app_slots_dir), "%s/%s", slots_real, ent->d_name);
        }

        char target_real[PATH_MAX];
        if (!has_slots_real ||
            ap < 0 || (size_t)ap >= sizeof(app_slots_dir) ||
            realpath(entry_path, target_real) == NULL ||
            !path_is_within_dir(slots_real, target_real) ||
            !path_is_within_dir(app_slots_dir, target_real)) {
            (*issues)++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] audit issue: %s/'%s' resolves outside canonical slots/%s/\n",
                        dir_label, ent->d_name, ent->d_name);
            }
            continue;
        }

        int target_fd = open(target_real, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (target_fd < 0) {
            (*issues)++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] audit issue: %s/'%s' target is not an accessible real directory\n",
                        dir_label, ent->d_name);
            }
            continue;
        }

        struct stat st_payload;
        int payload_ok = (fstatat(target_fd, "payload.bin", &st_payload, AT_SYMLINK_NOFOLLOW) == 0 &&
                          S_ISREG(st_payload.st_mode) &&
                          st_payload.st_size > 0);
        (void)close(target_fd);
        if (!payload_ok) {
            (*issues)++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] audit issue: %s/'%s' missing or empty regular payload.bin\n",
                        dir_label, ent->d_name);
            }
            continue;
        }

        (*healthy)++;
    }
    closedir(d);
    return 0;
}

static int audit_store(const char *store_root, int json_out) {
    if (!store_root || store_root[0] == '\0') return -1;

    struct stat st_root;
    if (stat(store_root, &st_root) != 0 || !S_ISDIR(st_root.st_mode)) {
        fprintf(stderr, "[kira-pkg] audit failed: store root '%s' is not an accessible directory\n",
                store_root);
        return -1;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] audit failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        return -5;
    }

    int ret = 0;
    int checked = 0;
    int healthy = 0;
    int issues = 0;

    char active_dir[PATH_MAX];
    char prev_dir[PATH_MAX];
    char slots_dir[PATH_MAX];
    int na = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int np = snprintf(prev_dir, sizeof(prev_dir), "%s/prev", store_root);
    int ns = snprintf(slots_dir, sizeof(slots_dir), "%s/slots", store_root);
    if (na < 0 || (size_t)na >= sizeof(active_dir) ||
        np < 0 || (size_t)np >= sizeof(prev_dir) ||
        ns < 0 || (size_t)ns >= sizeof(slots_dir)) {
        ret = -2;
        goto out_unlock;
    }

    char slots_real[PATH_MAX];
    struct stat st_slots;
    int has_slots_real = (lstat(slots_dir, &st_slots) == 0 &&
                          S_ISDIR(st_slots.st_mode) &&
                          realpath(slots_dir, slots_real) != NULL);

    int active_fd = openat(AT_FDCWD, active_dir,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (active_fd < 0) {
        if (errno != ENOENT) {
            fprintf(stderr, "[kira-pkg] audit failed: active dir '%s' is not a real directory\n", active_dir);
            ret = -3;
            goto out_unlock;
        }
    } else {
        if (audit_link_dir(active_fd, active_dir, "active",
                           has_slots_real, slots_real, json_out,
                           &checked, &healthy, &issues) != 0) {
            ret = -3;
            goto out_unlock;
        }
    }

    int prev_fd = openat(AT_FDCWD, prev_dir,
                         O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (prev_fd < 0) {
        if (errno != ENOENT) {
            fprintf(stderr, "[kira-pkg] audit failed: prev dir '%s' is not a real directory\n", prev_dir);
            ret = -3;
            goto out_unlock;
        }
    } else {
        if (audit_link_dir(prev_fd, prev_dir, "prev",
                           has_slots_real, slots_real, json_out,
                           &checked, &healthy, &issues) != 0) {
            ret = -3;
            goto out_unlock;
        }
    }

    if (json_out) {
        printf("{\"version\":\"0.1.0-alpha\",\"checked\":%d,\"healthy\":%d,\"issues\":%d}\n",
               checked, healthy, issues);
    } else {
        printf("[kira-pkg] Audit (KiraOS 0.1.0-alpha): checked=%d healthy=%d issues=%d (%s)\n",
               checked, healthy, issues, (issues == 0) ? "OK" : "ISSUES FOUND");
    }
    ret = (issues == 0) ? 0 : 1;

out_unlock:
    unlock_store(lock_fd);
    return ret;
}

typedef struct {
    char     app_id[48];
    char     slot[NAME_MAX + 1];
    uint64_t bytes;
    char     sha256[KIRA_SHA256_HEX_SIZE];
} kira_manifest_entry_t;

static int compare_manifest_entries(const void *a, const void *b) {
    const kira_manifest_entry_t *ea = (const kira_manifest_entry_t *)a;
    const kira_manifest_entry_t *eb = (const kira_manifest_entry_t *)b;
    return strcmp(ea->app_id, eb->app_id);
}

static void fprint_json_string(FILE *out, const char *s) {
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", out); break;
            case '\\': fputs("\\\\", out); break;
            case '\b': fputs("\\b", out); break;
            case '\f': fputs("\\f", out); break;
            case '\n': fputs("\\n", out); break;
            case '\r': fputs("\\r", out); break;
            case '\t': fputs("\\t", out); break;
            default:
                if (*p < 0x20U) {
                    fprintf(out, "\\u%04x", (unsigned int)*p);
                } else {
                    fputc((int)*p, out);
                }
                break;
        }
    }
    fputc('"', out);
}

static int hash_payload_fd(int fd, uint64_t *out_bytes, char out_hex[KIRA_SHA256_HEX_SIZE]) {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || (uint64_t)st.st_size > KIRA_PKG_MAX_BYTES) {
        return -1;
    }

    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);

    uint8_t buf[8192];
    uint64_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -2;
        }
        if (n == 0) {
            break;
        }
        if (total + (uint64_t)n > KIRA_PKG_MAX_BYTES) {
            return -3;
        }
        kira_sha256_update(&ctx, buf, (size_t)n);
        total += (uint64_t)n;
    }

    if (total == 0) {
        return -4;
    }

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256_final(&ctx, digest);
    kira_sha256_hex(digest, out_hex);
    *out_bytes = total;
    return 0;
}

static int collect_manifest_entries(const char *store_root,
                                    kira_manifest_entry_t **out_entries,
                                    size_t *out_count) {
    if (!store_root || store_root[0] == '\0' || !out_entries || !out_count) {
        return -1;
    }
    *out_entries = NULL;
    *out_count = 0;

    struct stat st_root;
    if (stat(store_root, &st_root) != 0 || !S_ISDIR(st_root.st_mode)) {
        fprintf(stderr, "[kira-pkg] export-manifest failed: store root '%s' is not an accessible directory\n",
                store_root);
        return -1;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] export-manifest failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        return -5;
    }

    int ret = 0;
    kira_manifest_entry_t *entries = NULL;
    size_t count = 0;
    size_t cap = 0;

    char active_dir[PATH_MAX];
    char slots_dir[PATH_MAX];
    int na = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int ns = snprintf(slots_dir, sizeof(slots_dir), "%s/slots", store_root);
    if (na < 0 || (size_t)na >= sizeof(active_dir) ||
        ns < 0 || (size_t)ns >= sizeof(slots_dir)) {
        ret = -2;
        goto out_unlock;
    }

    int active_fd = openat(AT_FDCWD, active_dir,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (active_fd < 0) {
        if (errno == ENOENT) {
            ret = 0;
            goto out_unlock;
        }
        fprintf(stderr, "[kira-pkg] export-manifest failed: active dir '%s' is not a real directory\n",
                active_dir);
        ret = -3;
        goto out_unlock;
    }

    char slots_real[PATH_MAX];
    struct stat st_slots;
    int has_slots_real = (lstat(slots_dir, &st_slots) == 0 &&
                          S_ISDIR(st_slots.st_mode) &&
                          realpath(slots_dir, slots_real) != NULL);

    DIR *d = fdopendir(active_fd);
    if (!d) {
        (void)close(active_fd);
        ret = -3;
        goto out_unlock;
    }

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (validate_app_id(ent->d_name) != 0) {
            continue;
        }

        struct stat st_ent;
        if (fstatat(active_fd, ent->d_name, &st_ent, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISLNK(st_ent.st_mode)) {
            continue;
        }

        if (!has_slots_real) {
            continue;
        }

        char entry_path[PATH_MAX];
        char app_slots_dir[PATH_MAX];
        int ep = snprintf(entry_path, sizeof(entry_path), "%s/%s", active_dir, ent->d_name);
        int ap = snprintf(app_slots_dir, sizeof(app_slots_dir), "%s/%s", slots_real, ent->d_name);
        if (ep < 0 || (size_t)ep >= sizeof(entry_path) ||
            ap < 0 || (size_t)ap >= sizeof(app_slots_dir)) {
            continue;
        }

        char target_real[PATH_MAX];
        if (realpath(entry_path, target_real) == NULL ||
            !path_is_within_dir(slots_real, target_real) ||
            !path_is_within_dir(app_slots_dir, target_real)) {
            continue;
        }

        size_t app_slots_len = strlen(app_slots_dir);
        const char *slot_name = target_real + app_slots_len + 1U;
        if (strchr(slot_name, '/') != NULL || validate_slot_name(slot_name) != 0) {
            continue;
        }

        int target_fd = open(target_real, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (target_fd < 0) {
            continue;
        }

        int pfd = openat(target_fd, "payload.bin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        (void)close(target_fd);
        if (pfd < 0) {
            continue;
        }

        uint64_t payload_bytes = 0;
        char sha_hex[KIRA_SHA256_HEX_SIZE];
        int hrc = hash_payload_fd(pfd, &payload_bytes, sha_hex);
        (void)close(pfd);
        if (hrc != 0) {
            continue;
        }

        if (count == cap) {
            size_t new_cap = (cap == 0) ? 8U : (cap * 2U);
            if (new_cap < cap || new_cap > SIZE_MAX / sizeof(*entries)) {
                free(entries);
                entries = NULL;
                count = 0;
                ret = -4;
                break;
            }
            kira_manifest_entry_t *grown =
                (kira_manifest_entry_t *)realloc(entries, new_cap * sizeof(*entries));
            if (!grown) {
                free(entries);
                entries = NULL;
                count = 0;
                ret = -4;
                break;
            }
            entries = grown;
            cap = new_cap;
        }

        size_t app_len = strnlen(ent->d_name, sizeof(entries[count].app_id));
        size_t slot_len = strnlen(slot_name, sizeof(entries[count].slot));
        if (app_len == 0U || app_len >= sizeof(entries[count].app_id) ||
            slot_len == 0U || slot_len >= sizeof(entries[count].slot)) {
            continue;
        }

        kira_manifest_entry_t *item = &entries[count];
        memset(item, 0, sizeof(*item));
        memcpy(item->app_id, ent->d_name, app_len);
        memcpy(item->slot, slot_name, slot_len);
        item->bytes = payload_bytes;
        memcpy(item->sha256, sha_hex, sizeof(item->sha256));
        count++;
    }

    (void)closedir(d);

    if (ret == 0) {
        if (count > 1U) {
            qsort(entries, count, sizeof(*entries), compare_manifest_entries);
        }
        *out_entries = entries;
        *out_count = count;
    }

out_unlock:
    unlock_store(lock_fd);
    return ret;
}

static void write_manifest_json(FILE *out, const kira_manifest_entry_t *entries, size_t count) {
    fprintf(out, "{\"version\":\"0.1.0-alpha\",\"count\":%zu,\"packages\":[", count);
    for (size_t i = 0; i < count; i++) {
        if (i > 0U) fputc(',', out);
        fputs("{\"app_id\":", out);
        fprint_json_string(out, entries[i].app_id);
        fputs(",\"slot\":", out);
        fprint_json_string(out, entries[i].slot);
        fprintf(out, ",\"bytes\":%llu,\"sha256\":\"%s\"}",
                (unsigned long long)entries[i].bytes,
                entries[i].sha256);
    }
    fputs("]}\n", out);
}

static int export_manifest(const char *store_root, int json_out) {
    kira_manifest_entry_t *entries = NULL;
    size_t count = 0;
    int rc = collect_manifest_entries(store_root, &entries, &count);
    if (rc != 0) {
        return rc;
    }

    if (json_out) {
        write_manifest_json(stdout, entries, count);
    } else {
        for (size_t i = 0; i < count; i++) {
            printf("[kira-pkg] %s slot=%s bytes=%llu sha256=%s\n",
                   entries[i].app_id,
                   entries[i].slot,
                   (unsigned long long)entries[i].bytes,
                   entries[i].sha256);
        }
        printf("[kira-pkg] Manifest (KiraOS 0.1.0-alpha): %zu installed package(s) in %s\n",
               count, store_root);
    }

    free(entries);
    return 0;
}

#define KIRA_MANIFEST_MAX_BYTES (1024U * 1024U)
#define KIRA_JSON_MAX_DEPTH     16U

typedef struct {
    const char *p;
    const char *end;
} kira_json_cur_t;

typedef struct {
    char app_id[48];
    char sha256[KIRA_SHA256_HEX_SIZE];
} kira_manifest_req_t;

static int compare_manifest_reqs(const void *a, const void *b) {
    const kira_manifest_req_t *ra = (const kira_manifest_req_t *)a;
    const kira_manifest_req_t *rb = (const kira_manifest_req_t *)b;
    return strcmp(ra->app_id, rb->app_id);
}

static int manifest_reqs_contains(const kira_manifest_req_t *reqs, size_t count, const char *app_id) {
    size_t lo = 0;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        int cmp = strcmp(reqs[mid].app_id, app_id);
        if (cmp == 0) return 1;
        if (cmp < 0) lo = mid + 1U;
        else hi = mid;
    }
    return 0;
}

static void json_skip_ws(kira_json_cur_t *c) {
    while (c->p < c->end) {
        char ch = *c->p;
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            c->p++;
        } else {
            break;
        }
    }
}

static int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

static int json_parse_string(kira_json_cur_t *c, char *out, size_t out_sz, int *out_truncated) {
    if (out_truncated) *out_truncated = 0;
    json_skip_ws(c);
    if (c->p >= c->end || *c->p != '"') {
        return -1;
    }
    c->p++;

    size_t pos = 0;
    while (c->p < c->end) {
        unsigned char ch = (unsigned char)*c->p++;
        if (ch == '"') {
            if (out && out_sz > 0U) {
                out[pos] = '\0';
            }
            return 0;
        }
        if (ch < 0x20U) {
            return -1;
        }
        unsigned char emit = ch;
        if (ch == '\\') {
            if (c->p >= c->end) {
                return -1;
            }
            char esc = *c->p++;
            switch (esc) {
                case '"':  emit = '"';  break;
                case '\\': emit = '\\'; break;
                case '/':  emit = '/';  break;
                case 'b':  emit = '\b'; break;
                case 'f':  emit = '\f'; break;
                case 'n':  emit = '\n'; break;
                case 'r':  emit = '\r'; break;
                case 't':  emit = '\t'; break;
                case 'u': {
                    if ((size_t)(c->end - c->p) < 4U) {
                        return -1;
                    }
                    int d0 = hex_nibble(c->p[0]);
                    int d1 = hex_nibble(c->p[1]);
                    int d2 = hex_nibble(c->p[2]);
                    int d3 = hex_nibble(c->p[3]);
                    if (d0 < 0 || d1 < 0 || d2 < 0 || d3 < 0) {
                        return -1;
                    }
                    c->p += 4;
                    unsigned int cp = ((unsigned int)d0 << 12) | ((unsigned int)d1 << 8) |
                                      ((unsigned int)d2 << 4) | (unsigned int)d3;
                    if (out && out_sz > 0U) {
                        if (cp < 0x20U || cp > 0x7EU) {
                            return -1;
                        }
                        emit = (unsigned char)cp;
                    } else {
                        emit = '?';
                    }
                    break;
                }
                default:
                    return -1;
            }
        }
        if (out && out_sz > 0U) {
            if (pos + 1U < out_sz) {
                out[pos++] = (char)emit;
            } else if (out_truncated) {
                *out_truncated = 1;
            } else {
                return -2;
            }
        }
    }
    return -1;
}

static int json_skip_value(kira_json_cur_t *c, unsigned int depth) {
    if (depth > KIRA_JSON_MAX_DEPTH) {
        return -1;
    }
    json_skip_ws(c);
    if (c->p >= c->end) {
        return -1;
    }

    char ch = *c->p;
    if (ch == '"') {
        return json_parse_string(c, NULL, 0U, NULL);
    }
    if (ch == '{') {
        c->p++;
        json_skip_ws(c);
        if (c->p < c->end && *c->p == '}') {
            c->p++;
            return 0;
        }
        for (;;) {
            if (json_parse_string(c, NULL, 0U, NULL) != 0) return -1;
            json_skip_ws(c);
            if (c->p >= c->end || *c->p != ':') return -1;
            c->p++;
            if (json_skip_value(c, depth + 1U) != 0) return -1;
            json_skip_ws(c);
            if (c->p >= c->end) return -1;
            if (*c->p == '}') {
                c->p++;
                return 0;
            }
            if (*c->p != ',') return -1;
            c->p++;
        }
    }
    if (ch == '[') {
        c->p++;
        json_skip_ws(c);
        if (c->p < c->end && *c->p == ']') {
            c->p++;
            return 0;
        }
        for (;;) {
            if (json_skip_value(c, depth + 1U) != 0) return -1;
            json_skip_ws(c);
            if (c->p >= c->end) return -1;
            if (*c->p == ']') {
                c->p++;
                return 0;
            }
            if (*c->p != ',') return -1;
            c->p++;
        }
    }
    if (ch == 't') {
        if ((size_t)(c->end - c->p) >= 4U && memcmp(c->p, "true", 4U) == 0) {
            c->p += 4;
            return 0;
        }
        return -1;
    }
    if (ch == 'f') {
        if ((size_t)(c->end - c->p) >= 5U && memcmp(c->p, "false", 5U) == 0) {
            c->p += 5;
            return 0;
        }
        return -1;
    }
    if (ch == 'n') {
        if ((size_t)(c->end - c->p) >= 4U && memcmp(c->p, "null", 4U) == 0) {
            c->p += 4;
            return 0;
        }
        return -1;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        if (*c->p == '-') {
            c->p++;
            if (c->p >= c->end) return -1;
        }
        if (*c->p == '0') {
            c->p++;
        } else if (*c->p >= '1' && *c->p <= '9') {
            while (c->p < c->end && *c->p >= '0' && *c->p <= '9') c->p++;
        } else {
            return -1;
        }
        if (c->p < c->end && *c->p == '.') {
            c->p++;
            if (c->p >= c->end || *c->p < '0' || *c->p > '9') return -1;
            while (c->p < c->end && *c->p >= '0' && *c->p <= '9') c->p++;
        }
        if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
            c->p++;
            if (c->p < c->end && (*c->p == '+' || *c->p == '-')) c->p++;
            if (c->p >= c->end || *c->p < '0' || *c->p > '9') return -1;
            while (c->p < c->end && *c->p >= '0' && *c->p <= '9') c->p++;
        }
        return 0;
    }
    return -1;
}

static int parse_hex_sha256(const char *in, char out_lower[KIRA_SHA256_HEX_SIZE]) {
    if (!in || strlen(in) != 64U) {
        return -1;
    }
    for (size_t i = 0; i < 64U; i++) {
        char ch = in[i];
        if ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
            out_lower[i] = ch;
        } else if (ch >= 'A' && ch <= 'F') {
            out_lower[i] = (char)('a' + (ch - 'A'));
        } else {
            return -1;
        }
    }
    out_lower[64] = '\0';
    return 0;
}

static int parse_manifest_package_obj(kira_json_cur_t *c, kira_manifest_req_t *out) {
    memset(out, 0, sizeof(*out));
    json_skip_ws(c);
    if (c->p >= c->end || *c->p != '{') {
        return -1;
    }
    c->p++;
    json_skip_ws(c);
    if (c->p < c->end && *c->p == '}') {
        return -1;
    }

    int has_app_id = 0;
    int has_sha256 = 0;
    for (;;) {
        char key[64];
        int key_trunc = 0;
        if (json_parse_string(c, key, sizeof(key), &key_trunc) != 0) {
            return -1;
        }
        json_skip_ws(c);
        if (c->p >= c->end || *c->p != ':') {
            return -1;
        }
        c->p++;

        if (!key_trunc && strcmp(key, "app_id") == 0) {
            if (has_app_id) return -1;
            if (json_parse_string(c, out->app_id, sizeof(out->app_id), NULL) != 0 ||
                !kira_pkg_is_safe_relpath(out->app_id) ||
                validate_app_id(out->app_id) != 0) {
                return -1;
            }
            has_app_id = 1;
        } else if (!key_trunc && strcmp(key, "slot") == 0) {
            char slot_buf[NAME_MAX + 1U];
            if (json_parse_string(c, slot_buf, sizeof(slot_buf), NULL) != 0 ||
                !kira_pkg_is_safe_relpath(slot_buf) ||
                validate_slot_name(slot_buf) != 0) {
                return -1;
            }
        } else if (!key_trunc && strcmp(key, "sha256") == 0) {
            if (has_sha256) return -1;
            char raw_sha[KIRA_SHA256_HEX_SIZE];
            if (json_parse_string(c, raw_sha, sizeof(raw_sha), NULL) != 0 ||
                parse_hex_sha256(raw_sha, out->sha256) != 0) {
                return -1;
            }
            has_sha256 = 1;
        } else {
            if (json_skip_value(c, 1U) != 0) {
                return -1;
            }
        }

        json_skip_ws(c);
        if (c->p >= c->end) {
            return -1;
        }
        if (*c->p == '}') {
            c->p++;
            break;
        }
        if (*c->p != ',') {
            return -1;
        }
        c->p++;
    }

    return (has_app_id && has_sha256) ? 0 : -1;
}

static int json_parse_nonneg_size(kira_json_cur_t *c, size_t *out) {
    if (!c || !out) return -1;
    json_skip_ws(c);
    if (c->p >= c->end) return -1;
    char ch = *c->p;
    if (ch < '0' || ch > '9') {
        return -1;
    }
    size_t val = 0;
    if (ch == '0') {
        c->p++;
        if (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
            return -1;
        }
    } else {
        while (c->p < c->end && *c->p >= '0' && *c->p <= '9') {
            unsigned int d = (unsigned int)(*c->p - '0');
            if (val > (SIZE_MAX - (size_t)d) / 10U) {
                return -1;
            }
            val = val * 10U + (size_t)d;
            c->p++;
        }
    }
    if (c->p < c->end && (*c->p == '.' || *c->p == 'e' || *c->p == 'E')) {
        return -1;
    }
    *out = val;
    return 0;
}

static int parse_manifest_json(const char *buf,
                               size_t len,
                               kira_manifest_req_t **out_reqs,
                               size_t *out_count) {
    if (!buf || !out_reqs || !out_count) return -1;
    *out_reqs = NULL;
    *out_count = 0;

    if (memchr(buf, '\0', len) != NULL) {
        return -1;
    }

    kira_json_cur_t cur = { .p = buf, .end = buf + len };
    json_skip_ws(&cur);
    if (cur.p >= cur.end || *cur.p != '{') {
        return -1;
    }
    cur.p++;
    json_skip_ws(&cur);
    if (cur.p < cur.end && *cur.p == '}') {
        return -1;
    }

    kira_manifest_req_t *reqs = NULL;
    size_t count = 0;
    size_t cap = 0;
    int has_packages = 0;
    int has_count = 0;
    size_t declared_count = 0;

    for (;;) {
        char key[64];
        int key_trunc = 0;
        if (json_parse_string(&cur, key, sizeof(key), &key_trunc) != 0) {
            free(reqs);
            return -1;
        }
        json_skip_ws(&cur);
        if (cur.p >= cur.end || *cur.p != ':') {
            free(reqs);
            return -1;
        }
        cur.p++;

        if (!key_trunc && strcmp(key, "packages") == 0) {
            if (has_packages) {
                free(reqs);
                return -1;
            }
            has_packages = 1;
            json_skip_ws(&cur);
            if (cur.p >= cur.end || *cur.p != '[') {
                free(reqs);
                return -1;
            }
            cur.p++;
            json_skip_ws(&cur);
            if (cur.p < cur.end && *cur.p == ']') {
                cur.p++;
            } else {
                for (;;) {
                    kira_manifest_req_t item;
                    if (parse_manifest_package_obj(&cur, &item) != 0) {
                        free(reqs);
                        return -1;
                    }
                    if (count == cap) {
                        size_t new_cap = (cap == 0U) ? 8U : (cap * 2U);
                        if (new_cap < cap || new_cap > SIZE_MAX / sizeof(*reqs)) {
                            free(reqs);
                            return -1;
                        }
                        kira_manifest_req_t *grown =
                            (kira_manifest_req_t *)realloc(reqs, new_cap * sizeof(*reqs));
                        if (!grown) {
                            free(reqs);
                            return -1;
                        }
                        reqs = grown;
                        cap = new_cap;
                    }
                    reqs[count++] = item;

                    json_skip_ws(&cur);
                    if (cur.p >= cur.end) {
                        free(reqs);
                        return -1;
                    }
                    if (*cur.p == ']') {
                        cur.p++;
                        break;
                    }
                    if (*cur.p != ',') {
                        free(reqs);
                        return -1;
                    }
                    cur.p++;
                }
            }
        } else if (!key_trunc && strcmp(key, "count") == 0) {
            if (has_count) {
                free(reqs);
                return -1;
            }
            if (json_parse_nonneg_size(&cur, &declared_count) != 0) {
                free(reqs);
                return -1;
            }
            has_count = 1;
        } else {
            if (json_skip_value(&cur, 1U) != 0) {
                free(reqs);
                return -1;
            }
        }

        json_skip_ws(&cur);
        if (cur.p >= cur.end) {
            free(reqs);
            return -1;
        }
        if (*cur.p == '}') {
            cur.p++;
            break;
        }
        if (*cur.p != ',') {
            free(reqs);
            return -1;
        }
        cur.p++;
    }

    json_skip_ws(&cur);
    if (!has_packages || cur.p != cur.end) {
        free(reqs);
        return -1;
    }
    if (has_count && declared_count != count) {
        free(reqs);
        return -1;
    }

    if (count > 1U) {
        qsort(reqs, count, sizeof(*reqs), compare_manifest_reqs);
        for (size_t i = 1U; i < count; i++) {
            if (strcmp(reqs[i - 1U].app_id, reqs[i].app_id) == 0) {
                free(reqs);
                return -1;
            }
        }
    }

    *out_reqs = reqs;
    *out_count = count;
    return 0;
}

static int read_bounded_manifest_file(const char *path, char **out_buf, size_t *out_len) {
    if (!path || path[0] == '\0' || !out_buf || !out_len) {
        return -1;
    }
    if (path[0] != '/' && !kira_pkg_is_safe_relpath(path)) {
        return -1;
    }
    *out_buf = NULL;
    *out_len = 0;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (uint64_t)st.st_size > KIRA_MANIFEST_MAX_BYTES) {
        (void)close(fd);
        return -2;
    }

    size_t cap = (st.st_size > 0) ? (size_t)st.st_size : 64U;
    char *buf = (char *)malloc(cap + 1U);
    if (!buf) {
        (void)close(fd);
        return -3;
    }

    size_t total = 0;
    for (;;) {
        if (total == cap) {
            if (cap == KIRA_MANIFEST_MAX_BYTES) {
                char extra_ch = 0;
                ssize_t n_extra;
                do {
                    n_extra = read(fd, &extra_ch, 1U);
                } while (n_extra < 0 && errno == EINTR);
                if (n_extra != 0) {
                    free(buf);
                    (void)close(fd);
                    return -4;
                }
                break;
            }
            size_t new_cap = cap * 2U;
            if (new_cap > KIRA_MANIFEST_MAX_BYTES) {
                new_cap = KIRA_MANIFEST_MAX_BYTES;
            }
            char *grown = (char *)realloc(buf, new_cap + 1U);
            if (!grown) {
                free(buf);
                (void)close(fd);
                return -3;
            }
            buf = grown;
            cap = new_cap;
        }
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            (void)close(fd);
            return -5;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    if (close(fd) != 0) {
        free(buf);
        return -5;
    }

    buf[total] = '\0';
    *out_buf = buf;
    *out_len = total;
    return 0;
}

static void emit_json_error(const char *reason) {
    fputs("{\"version\":\"0.1.0-alpha\",\"ok\":false,\"error\":", stdout);
    fprint_json_string(stdout, reason ? reason : "unknown error");
    fputs("}\n", stdout);
}

static int verify_manifest(const char *store_root, const char *manifest_path, int json_out) {
    if (!store_root || store_root[0] == '\0' || !manifest_path || manifest_path[0] == '\0') {
        if (json_out) {
            emit_json_error("invalid store_root or manifest_path");
        }
        return 1;
    }

    char *json_buf = NULL;
    size_t json_len = 0;
    if (read_bounded_manifest_file(manifest_path, &json_buf, &json_len) != 0) {
        fprintf(stderr, "[kira-pkg] verify-manifest failed: cannot read bounded manifest '%s'\n",
                manifest_path);
        if (json_out) {
            emit_json_error("cannot read manifest file");
        }
        return 1;
    }

    kira_manifest_req_t *reqs = NULL;
    size_t req_count = 0;
    int prc = parse_manifest_json(json_buf, json_len, &reqs, &req_count);
    free(json_buf);
    if (prc != 0) {
        fprintf(stderr, "[kira-pkg] verify-manifest failed: invalid manifest JSON in '%s'\n",
                manifest_path);
        if (json_out) {
            emit_json_error("invalid manifest JSON");
        }
        return 1;
    }

    struct stat st_root;
    if (stat(store_root, &st_root) != 0 || !S_ISDIR(st_root.st_mode)) {
        fprintf(stderr, "[kira-pkg] verify-manifest failed: store root '%s' is not an accessible directory\n",
                store_root);
        if (json_out) {
            emit_json_error("store root is not an accessible directory");
        }
        free(reqs);
        return 1;
    }

    int lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] verify-manifest failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        if (json_out) {
            emit_json_error("cannot lock store");
        }
        free(reqs);
        return 1;
    }

    int ret = 1;
    int verified = 0;
    int mismatches = 0;
    int missing = 0;
    int extra = 0;

    char active_dir[PATH_MAX];
    char slots_dir[PATH_MAX];
    int na = snprintf(active_dir, sizeof(active_dir), "%s/active", store_root);
    int ns = snprintf(slots_dir, sizeof(slots_dir), "%s/slots", store_root);
    if (na < 0 || (size_t)na >= sizeof(active_dir) ||
        ns < 0 || (size_t)ns >= sizeof(slots_dir)) {
        if (json_out) {
            emit_json_error("store path too long");
        }
        ret = 1;
        goto out_unlock;
    }

    int active_fd = openat(AT_FDCWD, active_dir,
                           O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (active_fd < 0 && errno != ENOENT) {
        fprintf(stderr, "[kira-pkg] verify-manifest failed: active dir '%s' is not a real directory\n",
                active_dir);
        if (json_out) {
            emit_json_error("active dir is not a real directory");
        }
        ret = 1;
        goto out_unlock;
    }

    char slots_real[PATH_MAX];
    struct stat st_slots;
    int has_slots_real = (lstat(slots_dir, &st_slots) == 0 &&
                          S_ISDIR(st_slots.st_mode) &&
                          realpath(slots_dir, slots_real) != NULL);

    for (size_t i = 0; i < req_count; i++) {
        const char *app_id = reqs[i].app_id;
        if (validate_app_id(app_id) != 0) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: invalid app_id '%s'\n", app_id);
            }
            continue;
        }

        if (active_fd < 0) {
            missing++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest missing: '%s'\n", app_id);
            }
            continue;
        }

        struct stat st_ent;
        if (fstatat(active_fd, app_id, &st_ent, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) {
                missing++;
                if (!json_out) {
                    fprintf(stderr, "[kira-pkg] verify-manifest missing: '%s'\n", app_id);
                }
            } else {
                mismatches++;
                if (!json_out) {
                    fprintf(stderr, "[kira-pkg] verify-manifest mismatch: cannot stat active/'%s'\n", app_id);
                }
            }
            continue;
        }
        if (!S_ISLNK(st_ent.st_mode)) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: active/'%s' is not a symlink\n", app_id);
            }
            continue;
        }

        if (!has_slots_real) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: slots dir missing for '%s'\n", app_id);
            }
            continue;
        }

        char entry_path[PATH_MAX];
        char app_slots_dir[PATH_MAX];
        int ep = snprintf(entry_path, sizeof(entry_path), "%s/%s", active_dir, app_id);
        int ap = snprintf(app_slots_dir, sizeof(app_slots_dir), "%s/%s", slots_real, app_id);
        if (ep < 0 || (size_t)ep >= sizeof(entry_path) ||
            ap < 0 || (size_t)ap >= sizeof(app_slots_dir)) {
            mismatches++;
            continue;
        }

        char target_real[PATH_MAX];
        if (realpath(entry_path, target_real) == NULL ||
            !path_is_within_dir(slots_real, target_real) ||
            !path_is_within_dir(app_slots_dir, target_real)) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: active/'%s' resolves outside canonical slots/%s/\n",
                        app_id, app_id);
            }
            continue;
        }

        size_t app_slots_len = strlen(app_slots_dir);
        const char *slot_name = target_real + app_slots_len + 1U;
        if (strchr(slot_name, '/') != NULL || validate_slot_name(slot_name) != 0) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: active/'%s' has invalid slot target\n", app_id);
            }
            continue;
        }

        int target_fd = open(target_real, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (target_fd < 0) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: slot dir inaccessible for '%s'\n", app_id);
            }
            continue;
        }

        int pfd = openat(target_fd, "payload.bin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        (void)close(target_fd);
        if (pfd < 0) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: payload.bin missing for '%s'\n", app_id);
            }
            continue;
        }

        uint64_t payload_bytes = 0;
        char live_sha_hex[KIRA_SHA256_HEX_SIZE];
        int hrc = hash_payload_fd(pfd, &payload_bytes, live_sha_hex);
        (void)close(pfd);
        if (hrc != 0) {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: cannot hash payload.bin for '%s'\n", app_id);
            }
            continue;
        }

        if (kira_ct_memcmp(live_sha_hex, reqs[i].sha256, 64U) == 0) {
            verified++;
        } else {
            mismatches++;
            if (!json_out) {
                fprintf(stderr, "[kira-pkg] verify-manifest mismatch: '%s' expected=%.16s... got=%.16s...\n",
                        app_id, reqs[i].sha256, live_sha_hex);
            }
        }
    }

    if (active_fd >= 0) {
        DIR *d = fdopendir(active_fd);
        if (!d) {
            (void)close(active_fd);
            if (json_out) {
                emit_json_error("cannot open active directory");
            }
            ret = 1;
            goto out_unlock;
        }
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            if (!manifest_reqs_contains(reqs, req_count, ent->d_name)) {
                extra++;
                if (!json_out) {
                    fprintf(stderr, "[kira-pkg] verify-manifest extra: active/'%s' not in manifest\n",
                            ent->d_name);
                }
            }
        }
        (void)closedir(d);
    }

    int ok = (mismatches == 0 && missing == 0 && extra == 0);
    if (json_out) {
        printf("{\"version\":\"0.1.0-alpha\",\"verified\":%d,\"mismatches\":%d,\"missing\":%d,\"extra\":%d,\"ok\":%s}\n",
               verified, mismatches, missing, extra, ok ? "true" : "false");
    } else {
        printf("[kira-pkg] Verify-Manifest (KiraOS 0.1.0-alpha): verified=%d mismatches=%d missing=%d extra=%d (%s)\n",
               verified, mismatches, missing, extra, ok ? "OK" : "FAILED");
    }
    ret = ok ? 0 : 1;

out_unlock:
    unlock_store(lock_fd);
    free(reqs);
    return ret;
}

typedef struct {
    size_t added;
    size_t removed;
    size_t changed;
    size_t unchanged;
    int identical;
} kira_manifest_diff_t;

static int diff_manifest_ex(const char *old_path,
                            const char *new_path,
                            int json_out,
                            kira_manifest_diff_t *out_diff) {
    if (!old_path || old_path[0] == '\0' || !new_path || new_path[0] == '\0') {
        fprintf(stderr, "[kira-pkg] diff-manifest failed: invalid manifest path\n");
        if (json_out) {
            emit_json_error("invalid manifest path");
        }
        return 1;
    }

    char *old_buf = NULL;
    size_t old_len = 0;
    if (read_bounded_manifest_file(old_path, &old_buf, &old_len) != 0) {
        fprintf(stderr, "[kira-pkg] diff-manifest failed: cannot read bounded manifest '%s'\n",
                old_path);
        if (json_out) {
            emit_json_error("cannot read old manifest file");
        }
        return 1;
    }

    kira_manifest_req_t *old_reqs = NULL;
    size_t old_count = 0;
    int old_prc = parse_manifest_json(old_buf, old_len, &old_reqs, &old_count);
    free(old_buf);
    if (old_prc != 0) {
        fprintf(stderr, "[kira-pkg] diff-manifest failed: invalid manifest JSON in '%s'\n",
                old_path);
        if (json_out) {
            emit_json_error("invalid old manifest JSON");
        }
        return 1;
    }

    char *new_buf = NULL;
    size_t new_len = 0;
    if (read_bounded_manifest_file(new_path, &new_buf, &new_len) != 0) {
        fprintf(stderr, "[kira-pkg] diff-manifest failed: cannot read bounded manifest '%s'\n",
                new_path);
        if (json_out) {
            emit_json_error("cannot read new manifest file");
        }
        free(old_reqs);
        return 1;
    }

    kira_manifest_req_t *new_reqs = NULL;
    size_t new_count = 0;
    int new_prc = parse_manifest_json(new_buf, new_len, &new_reqs, &new_count);
    free(new_buf);
    if (new_prc != 0) {
        fprintf(stderr, "[kira-pkg] diff-manifest failed: invalid manifest JSON in '%s'\n",
                new_path);
        if (json_out) {
            emit_json_error("invalid new manifest JSON");
        }
        free(old_reqs);
        return 1;
    }

    size_t added = 0;
    size_t removed = 0;
    size_t changed = 0;
    size_t unchanged = 0;
    size_t i = 0;
    size_t j = 0;

    while (i < old_count && j < new_count) {
        int cmp = strcmp(old_reqs[i].app_id, new_reqs[j].app_id);
        if (cmp < 0) {
            removed++;
            if (!json_out) {
                printf("  - removed:   %s (sha256=%.16s...)\n",
                       old_reqs[i].app_id, old_reqs[i].sha256);
            }
            i++;
        } else if (cmp > 0) {
            added++;
            if (!json_out) {
                printf("  + added:     %s (sha256=%.16s...)\n",
                       new_reqs[j].app_id, new_reqs[j].sha256);
            }
            j++;
        } else {
            if (kira_ct_memcmp(old_reqs[i].sha256, new_reqs[j].sha256, 64U) == 0) {
                unchanged++;
            } else {
                changed++;
                if (!json_out) {
                    printf("  ~ changed:   %s (old=%.16s... new=%.16s...)\n",
                           old_reqs[i].app_id, old_reqs[i].sha256, new_reqs[j].sha256);
                }
            }
            i++;
            j++;
        }
    }
    while (i < old_count) {
        removed++;
        if (!json_out) {
            printf("  - removed:   %s (sha256=%.16s...)\n",
                   old_reqs[i].app_id, old_reqs[i].sha256);
        }
        i++;
    }
    while (j < new_count) {
        added++;
        if (!json_out) {
            printf("  + added:     %s (sha256=%.16s...)\n",
                   new_reqs[j].app_id, new_reqs[j].sha256);
        }
        j++;
    }

    int identical = (added == 0U && removed == 0U && changed == 0U);
    if (out_diff) {
        out_diff->added = added;
        out_diff->removed = removed;
        out_diff->changed = changed;
        out_diff->unchanged = unchanged;
        out_diff->identical = identical;
    }

    if (json_out) {
        printf("{\"version\":\"0.1.0-alpha\",\"added\":%zu,\"removed\":%zu,\"changed\":%zu,\"unchanged\":%zu,\"identical\":%s}\n",
               added, removed, changed, unchanged, identical ? "true" : "false");
    } else {
        printf("[kira-pkg] Diff-Manifest (KiraOS 0.1.0-alpha): added=%zu removed=%zu changed=%zu unchanged=%zu (%s)\n",
               added, removed, changed, unchanged, identical ? "IDENTICAL" : "CHANGED");
    }

    free(old_reqs);
    free(new_reqs);
    return 0;
}

static int diff_manifest(const char *old_path, const char *new_path, int json_out) {
    return diff_manifest_ex(old_path, new_path, json_out, NULL);
}

#define KIRA_AUDIT_MAX_ISSUES 1024U
#define KIRA_SHA256_FILE_MAX  128U

typedef struct {
    char  **items;
    size_t  count;
    size_t  cap;
} kira_issue_list_t;

static void issue_list_add(kira_issue_list_t *list, const char *msg) {
    if (!list || !msg || list->count >= KIRA_AUDIT_MAX_ISSUES) return;
    if (list->count == list->cap) {
        size_t new_cap = (list->cap == 0U) ? 8U : (list->cap * 2U);
        if (new_cap < list->cap || new_cap > KIRA_AUDIT_MAX_ISSUES) {
            new_cap = KIRA_AUDIT_MAX_ISSUES;
        }
        char **grown = (char **)realloc(list->items, new_cap * sizeof(*list->items));
        if (!grown) return;
        list->items = grown;
        list->cap = new_cap;
    }
    char *copy = strdup(msg);
    if (!copy) return;
    list->items[list->count++] = copy;
}

static void issue_list_free(kira_issue_list_t *list) {
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

static int read_recorded_sha256_at(int dir_fd,
                                   const char *filename,
                                   char out_hex[KIRA_SHA256_HEX_SIZE]) {
    if (dir_fd < 0 || !kira_pkg_is_safe_relpath(filename) || !out_hex) return -1;
    int fd = openat(dir_fd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 64 || (uint64_t)st.st_size > KIRA_SHA256_FILE_MAX) {
        (void)close(fd);
        return -2;
    }

    char buf[KIRA_SHA256_FILE_MAX + 1U];
    size_t total = 0;
    while (total < KIRA_SHA256_FILE_MAX) {
        ssize_t n = read(fd, buf + total, KIRA_SHA256_FILE_MAX - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            (void)close(fd);
            return -3;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    if (total == KIRA_SHA256_FILE_MAX) {
        char extra = 0;
        ssize_t ne;
        do { ne = read(fd, &extra, 1U); } while (ne < 0 && errno == EINTR);
        if (ne != 0) {
            (void)close(fd);
            return -4;
        }
    }
    if (close(fd) != 0) return -5;

    while (total > 0U &&
           (buf[total - 1U] == '\n' || buf[total - 1U] == '\r' ||
            buf[total - 1U] == ' '  || buf[total - 1U] == '\t')) {
        total--;
    }
    buf[total] = '\0';
    return parse_hex_sha256(buf, out_hex);
}

static int audit_store_deep(const char *store_root, int json_out) {
    kira_issue_list_t issues = {0};
    int checked = 0;
    int passed = 0;
    int failed = 0;
    int store_perm_issue = 0;
    int lock_fd = -1;
    char store_mode_str[16] = "0000";
    char msg[512];

    if (!store_root || store_root[0] == '\0') {
        issue_list_add(&issues, "store root path is empty");
        store_perm_issue = 1;
        goto emit;
    }

    struct stat st_root;
    if (lstat(store_root, &st_root) != 0) {
        snprintf(msg, sizeof(msg), "store root '%s' is inaccessible (errno=%d)", store_root, errno);
        issue_list_add(&issues, msg);
        store_perm_issue = 1;
        goto emit;
    }

    snprintf(store_mode_str, sizeof(store_mode_str), "%04o",
             (unsigned int)(st_root.st_mode & 07777U));

    if (S_ISLNK(st_root.st_mode)) {
        snprintf(msg, sizeof(msg), "store root '%s' is a symlink", store_root);
        issue_list_add(&issues, msg);
        store_perm_issue = 1;
        goto emit;
    }
    if (!S_ISDIR(st_root.st_mode)) {
        snprintf(msg, sizeof(msg), "store root '%s' is not a directory", store_root);
        issue_list_add(&issues, msg);
        store_perm_issue = 1;
        goto emit;
    }
    if ((st_root.st_mode & 0002) != 0) {
        snprintf(msg, sizeof(msg), "store root '%s' is world-writable (mode %s)",
                 store_root, store_mode_str);
        issue_list_add(&issues, msg);
        store_perm_issue = 1;
        goto emit;
    }

    lock_fd = lock_store(store_root);
    if (lock_fd < 0) {
        snprintf(msg, sizeof(msg), "cannot lock store '%s' (errno=%d)", store_root, errno);
        issue_list_add(&issues, msg);
        store_perm_issue = 1;
        goto emit;
    }

    char slots_dir[PATH_MAX];
    int ns = snprintf(slots_dir, sizeof(slots_dir), "%s/slots", store_root);
    if (ns < 0 || (size_t)ns >= sizeof(slots_dir)) {
        issue_list_add(&issues, "store path exceeds PATH_MAX");
        store_perm_issue = 1;
        goto emit;
    }

    char slots_real[PATH_MAX];
    struct stat st_slots;
    int has_slots_real = 0;
    if (lstat(slots_dir, &st_slots) == 0) {
        if (S_ISLNK(st_slots.st_mode) || !S_ISDIR(st_slots.st_mode)) {
            issue_list_add(&issues, "slots path is not a real directory");
            store_perm_issue = 1;
        } else {
            if ((st_slots.st_mode & 0002) != 0) {
                issue_list_add(&issues, "slots directory is world-writable");
                store_perm_issue = 1;
            }
            if (realpath(slots_dir, slots_real) != NULL) {
                has_slots_real = 1;
            }
        }
    }

    static const char *const k_audit_dirs[2] = { "active", "prev" };
    for (size_t di = 0U; di < 2U; di++) {
        const char *link_kind = k_audit_dirs[di];
        char link_dir[PATH_MAX];
        int nl = snprintf(link_dir, sizeof(link_dir), "%s/%s", store_root, link_kind);
        if (nl < 0 || (size_t)nl >= sizeof(link_dir)) {
            issue_list_add(&issues, "store path exceeds PATH_MAX");
            store_perm_issue = 1;
            continue;
        }

        int dir_fd = openat(AT_FDCWD, link_dir,
                            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dir_fd < 0) {
            if (errno == ENOENT) {
                continue;
            }
            snprintf(msg, sizeof(msg), "%s dir '%.256s' is not a real directory", link_kind, link_dir);
            issue_list_add(&issues, msg);
            store_perm_issue = 1;
            continue;
        }

        DIR *d = fdopendir(dir_fd);
        if (!d) {
            (void)close(dir_fd);
            snprintf(msg, sizeof(msg), "cannot enumerate %s directory", link_kind);
            issue_list_add(&issues, msg);
            store_perm_issue = 1;
            continue;
        }

        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            checked++;

            if (validate_app_id(ent->d_name) != 0) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%s': invalid app_id", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            struct stat st_ent;
            if (fstatat(dir_fd, ent->d_name, &st_ent, AT_SYMLINK_NOFOLLOW) != 0 ||
                !S_ISLNK(st_ent.st_mode)) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%s': entry is not a symlink", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            if (!has_slots_real) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%s': canonical slots directory missing", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            char entry_path[PATH_MAX];
            char app_slots_dir[PATH_MAX];
            int ep = snprintf(entry_path, sizeof(entry_path), "%s/%s", link_dir, ent->d_name);
            int ap = snprintf(app_slots_dir, sizeof(app_slots_dir), "%s/%s", slots_real, ent->d_name);
            if (ep < 0 || (size_t)ep >= sizeof(entry_path) ||
                ap < 0 || (size_t)ap >= sizeof(app_slots_dir)) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%s': path too long", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            char target_real[PATH_MAX];
            if (realpath(entry_path, target_real) == NULL ||
                !path_is_within_dir(slots_real, target_real) ||
                !path_is_within_dir(app_slots_dir, target_real)) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%.128s': symlink escapes canonical slots/%.128s/",
                         link_kind, ent->d_name, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            size_t app_slots_len = strlen(app_slots_dir);
            const char *slot_name = target_real + app_slots_len + 1U;
            if (strchr(slot_name, '/') != NULL || validate_slot_name(slot_name) != 0) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%s': invalid slot target", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            int target_fd = open(target_real, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (target_fd < 0) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/'%s': slot directory inaccessible", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            char recorded_sha[KIRA_SHA256_HEX_SIZE];
            int s_rc = read_recorded_sha256_at(target_fd, "payload.sha256", recorded_sha);
            if (s_rc != 0) {
                (void)close(target_fd);
                failed++;
                snprintf(msg, sizeof(msg), "%s/%s: missing or invalid recorded payload.sha256", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            int pfd = openat(target_fd, "payload.bin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            (void)close(target_fd);
            if (pfd < 0) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/%s: missing or symlinked payload.bin", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            uint64_t payload_bytes = 0;
            char live_sha[KIRA_SHA256_HEX_SIZE];
            int h_rc = hash_payload_fd(pfd, &payload_bytes, live_sha);
            (void)close(pfd);
            if (h_rc != 0) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/%s: failed to hash payload.bin", link_kind, ent->d_name);
                issue_list_add(&issues, msg);
                continue;
            }

            if (kira_ct_memcmp(live_sha, recorded_sha, 64U) != 0) {
                failed++;
                snprintf(msg, sizeof(msg), "%s/%s: payload.bin SHA-256 mismatch (recorded=%.16s... live=%.16s...)",
                         link_kind, ent->d_name, recorded_sha, live_sha);
                issue_list_add(&issues, msg);
                continue;
            }

            passed++;
        }
        (void)closedir(d);
    }

    /* Scan CAS <store>/objects/ pool when present: reject symlinks/non-regular entries,
     * world-writable CAS object files, invalid filenames, and SHA-256 content mismatches. */
    char objects_dir[PATH_MAX];
    int no = snprintf(objects_dir, sizeof(objects_dir), "%s/objects", store_root);
    if (no < 0 || (size_t)no >= sizeof(objects_dir)) {
        issue_list_add(&issues, "store path exceeds PATH_MAX");
        store_perm_issue = 1;
        goto emit;
    }

    struct stat st_objects;
    if (lstat(objects_dir, &st_objects) == 0) {
        if (S_ISLNK(st_objects.st_mode) || !S_ISDIR(st_objects.st_mode)) {
            issue_list_add(&issues, "objects path is not a real directory");
            store_perm_issue = 1;
        } else {
            if ((st_objects.st_mode & 0002) != 0) {
                issue_list_add(&issues, "objects directory is world-writable");
                store_perm_issue = 1;
            }
            int obj_dir_fd = openat(AT_FDCWD, objects_dir,
                                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (obj_dir_fd < 0) {
                snprintf(msg, sizeof(msg), "objects dir '%.256s' is not a real directory", objects_dir);
                issue_list_add(&issues, msg);
                store_perm_issue = 1;
            } else {
                DIR *od = fdopendir(obj_dir_fd);
                if (!od) {
                    (void)close(obj_dir_fd);
                    issue_list_add(&issues, "cannot enumerate objects directory");
                    store_perm_issue = 1;
                } else {
                    struct dirent *oent;
                    while ((oent = readdir(od)) != NULL) {
                        if (strcmp(oent->d_name, ".") == 0 || strcmp(oent->d_name, "..") == 0) {
                            continue;
                        }
                        checked++;

                        char obj_path[PATH_MAX];
                        int op = snprintf(obj_path, sizeof(obj_path), "%s/%s",
                                          objects_dir, oent->d_name);
                        if (op < 0 || (size_t)op >= sizeof(obj_path)) {
                            failed++;
                            snprintf(msg, sizeof(msg), "objects/'%.128s': path too long",
                                     oent->d_name);
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        struct stat st_obj;
                        if (lstat(obj_path, &st_obj) != 0) {
                            failed++;
                            snprintf(msg, sizeof(msg), "objects/'%.128s': lstat failed (errno=%d)",
                                     oent->d_name, errno);
                            issue_list_add(&issues, msg);
                            continue;
                        }
                        if (!S_ISREG(st_obj.st_mode)) {
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.128s': entry is not a regular file (symlink/special rejected)",
                                     oent->d_name);
                            issue_list_add(&issues, msg);
                            continue;
                        }
                        if ((st_obj.st_mode & 0002) != 0) {
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.128s': CAS object is world-writable (mode %04o)",
                                     oent->d_name, (unsigned int)(st_obj.st_mode & 07777U));
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        char expected_sha[KIRA_SHA256_HEX_SIZE];
                        if (parse_hex_sha256(oent->d_name, expected_sha) != 0) {
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.128s': invalid CAS object filename (expected 64-hex SHA-256)",
                                     oent->d_name);
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        int ofd = openat(obj_dir_fd, oent->d_name,
                                         O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                        if (ofd < 0) {
                            failed++;
                            snprintf(msg, sizeof(msg), "objects/'%.16s...': cannot open CAS object",
                                     expected_sha);
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        struct stat st_ofd;
                        if (fstat(ofd, &st_ofd) != 0 || !S_ISREG(st_ofd.st_mode)) {
                            (void)close(ofd);
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.16s...': CAS object is not a regular file",
                                     expected_sha);
                            issue_list_add(&issues, msg);
                            continue;
                        }
                        if ((st_ofd.st_mode & 0002) != 0) {
                            (void)close(ofd);
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.16s...': CAS object is world-writable",
                                     expected_sha);
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        uint64_t obj_bytes = 0;
                        char live_sha[KIRA_SHA256_HEX_SIZE];
                        int oh_rc = hash_payload_fd(ofd, &obj_bytes, live_sha);
                        (void)close(ofd);
                        if (oh_rc != 0) {
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.16s...': failed to hash CAS object",
                                     expected_sha);
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        if (kira_ct_memcmp(live_sha, expected_sha, 64U) != 0) {
                            failed++;
                            snprintf(msg, sizeof(msg),
                                     "objects/'%.16s...': CAS SHA-256 mismatch (live=%.16s...)",
                                     expected_sha, live_sha);
                            issue_list_add(&issues, msg);
                            continue;
                        }

                        passed++;
                    }
                    (void)closedir(od);
                }
            }
        }
    } else if (errno != ENOENT) {
        snprintf(msg, sizeof(msg), "objects dir '%.256s' is inaccessible (errno=%d)",
                 objects_dir, errno);
        issue_list_add(&issues, msg);
        store_perm_issue = 1;
    }

emit:
    unlock_store(lock_fd);
    int ok = (failed == 0 && !store_perm_issue);
    if (json_out) {
        fputs("{\"version\":\"0.1.0-alpha\",\"ok\":", stdout);
        fputs(ok ? "true" : "false", stdout);
        printf(",\"checked\":%d,\"passed\":%d,\"failed\":%d,\"store_mode\":",
               checked, passed, failed);
        fprint_json_string(stdout, store_mode_str);
        fputs(",\"issues\":[", stdout);
        for (size_t i = 0; i < issues.count; i++) {
            if (i > 0U) fputc(',', stdout);
            fprint_json_string(stdout, issues.items[i]);
        }
        fputs("]}\n", stdout);
    } else {
        for (size_t i = 0; i < issues.count; i++) {
            fprintf(stderr, "[kira-pkg] audit-store issue: %s\n", issues.items[i]);
        }
        printf("[kira-pkg] Audit-Store (KiraOS 0.1.0-alpha): checked=%d passed=%d failed=%d store_mode=%s (%s)\n",
               checked, passed, failed, store_mode_str, ok ? "OK" : "FAILED");
    }
    issue_list_free(&issues);
    return ok ? 0 : 1;
}

typedef struct {
    char name[NAME_MAX + 1U];
    char sha256[KIRA_SHA256_HEX_SIZE + 1U];
    size_t bytes;
} kira_pub_key_entry_t;

static int cmp_pub_key_entry(const void *a, const void *b) {
    const kira_pub_key_entry_t *ka = (const kira_pub_key_entry_t *)a;
    const kira_pub_key_entry_t *kb = (const kira_pub_key_entry_t *)b;
    return strcmp(ka->name, kb->name);
}

static int list_keys_store_ex(const char *store_root, int json_out, size_t *out_count) {
    if (out_count) *out_count = 0U;
    if (!store_root || store_root[0] == '\0') {
        fprintf(stderr, "[kira-pkg] list-keys failed: store root path is empty\n");
        if (json_out) emit_json_error("store root path is empty");
        return 1;
    }

    struct stat st_root;
    if (lstat(store_root, &st_root) != 0) {
        fprintf(stderr, "[kira-pkg] list-keys failed: store root '%s' is inaccessible (errno=%d)\n",
                store_root, errno);
        if (json_out) emit_json_error("store root is inaccessible");
        return 1;
    }
    if (S_ISLNK(st_root.st_mode)) {
        fprintf(stderr, "[kira-pkg] list-keys refused: store root '%s' is a symlink\n", store_root);
        if (json_out) emit_json_error("store root is a symlink");
        return 1;
    }
    if (!S_ISDIR(st_root.st_mode)) {
        fprintf(stderr, "[kira-pkg] list-keys refused: store root '%s' is not a directory\n", store_root);
        if (json_out) emit_json_error("store root is not a directory");
        return 1;
    }

    char keys_dir[PATH_MAX];
    int nk = snprintf(keys_dir, sizeof(keys_dir), "%s/keys", store_root);
    if (nk < 0 || (size_t)nk >= sizeof(keys_dir)) {
        fprintf(stderr, "[kira-pkg] list-keys failed: store path exceeds PATH_MAX\n");
        if (json_out) emit_json_error("store path exceeds PATH_MAX");
        return 1;
    }

    int lock_fd = lock_store_ex(store_root, LOCK_SH);
    if (lock_fd < 0) {
        fprintf(stderr, "[kira-pkg] list-keys failed: cannot lock store '%s' (errno=%d)\n",
                store_root, errno);
        if (json_out) emit_json_error("cannot lock store");
        return 1;
    }

    struct stat st_keys;
    if (lstat(keys_dir, &st_keys) != 0) {
        int saved = errno;
        unlock_store(lock_fd);
        if (saved == ENOENT) {
            if (json_out) {
                printf("{\"version\":\"0.1.0-alpha\",\"ok\":true,\"count\":0,\"keys\":[]}\n");
            } else {
                printf("[kira-pkg] Trusted public keys in %s (KiraOS 0.1.0-alpha): count=0\n", keys_dir);
            }
            return 0;
        }
        fprintf(stderr, "[kira-pkg] list-keys failed: cannot inspect '%s' (errno=%d)\n", keys_dir, saved);
        if (json_out) emit_json_error("cannot inspect keys directory");
        return 1;
    }
    if (S_ISLNK(st_keys.st_mode)) {
        unlock_store(lock_fd);
        fprintf(stderr, "[kira-pkg] list-keys refused: keys directory '%s' is a symlink\n", keys_dir);
        if (json_out) emit_json_error("keys directory is a symlink");
        return 1;
    }
    if (!S_ISDIR(st_keys.st_mode)) {
        unlock_store(lock_fd);
        fprintf(stderr, "[kira-pkg] list-keys refused: '%s' is not a directory\n", keys_dir);
        if (json_out) emit_json_error("keys path is not a directory");
        return 1;
    }

    int keys_fd = openat(AT_FDCWD, keys_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (keys_fd < 0) {
        int saved = errno;
        unlock_store(lock_fd);
        fprintf(stderr, "[kira-pkg] list-keys refused: cannot safely open '%s' (errno=%d)\n",
                keys_dir, saved);
        if (json_out) emit_json_error("cannot safely open keys directory");
        return 1;
    }

    DIR *d = fdopendir(keys_fd);
    if (!d) {
        (void)close(keys_fd);
        unlock_store(lock_fd);
        fprintf(stderr, "[kira-pkg] list-keys failed: cannot enumerate '%s'\n", keys_dir);
        if (json_out) emit_json_error("cannot enumerate keys directory");
        return 1;
    }

    int dfd = dirfd(d);
    kira_pub_key_entry_t *entries = NULL;
    size_t count = 0U;
    size_t cap = 0U;
    int err = 0;
    const char *err_msg = NULL;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
            continue;
        }
        size_t nlen = strlen(name);
        /* Enumerate ONLY .pub files; NEVER read .key private files */
        if (nlen <= 4U || strcmp(name + nlen - 4U, ".pub") != 0) {
            continue;
        }
        if (nlen > NAME_MAX) {
            err = 1;
            err_msg = "public key filename exceeds NAME_MAX";
            break;
        }

        struct stat st_entry;
        if (fstatat(dfd, name, &st_entry, AT_SYMLINK_NOFOLLOW) != 0) {
            err = 1;
            err_msg = "cannot stat public key entry";
            break;
        }
        if (S_ISLNK(st_entry.st_mode)) {
            fprintf(stderr, "[kira-pkg] list-keys refused: public key '%s/%s' is a symlink\n",
                    keys_dir, name);
            err = 1;
            err_msg = "public key file is a symlink";
            break;
        }
        if (!S_ISREG(st_entry.st_mode)) {
            continue;
        }

        int kfd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (kfd < 0) {
            fprintf(stderr, "[kira-pkg] list-keys refused: cannot open '%s/%s' (errno=%d)\n",
                    keys_dir, name, errno);
            err = 1;
            err_msg = (errno == ELOOP) ? "public key file is a symlink" : "cannot open public key file";
            break;
        }

        struct stat st_open;
        if (fstat(kfd, &st_open) != 0 || !S_ISREG(st_open.st_mode) ||
            st_open.st_size < 0 || (uint64_t)st_open.st_size > 65536ULL) {
            (void)close(kfd);
            fprintf(stderr, "[kira-pkg] list-keys refused: invalid public key '%s/%s'\n",
                    keys_dir, name);
            err = 1;
            err_msg = "invalid public key file";
            break;
        }

        size_t klen = (size_t)st_open.st_size;
        uint8_t *buf = NULL;
        if (klen > 0U) {
            buf = (uint8_t *)malloc(klen);
            if (!buf) {
                (void)close(kfd);
                err = 1;
                err_msg = "out of memory";
                break;
            }
            size_t got = 0U;
            while (got < klen) {
                ssize_t r = read(kfd, buf + got, klen - got);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (r == 0) break;
                got += (size_t)r;
            }
            if (got != klen) {
                free(buf);
                (void)close(kfd);
                err = 1;
                err_msg = "short read on public key file";
                break;
            }
        }
        (void)close(kfd);

        uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
        static const uint8_t empty_byte = 0U;
        kira_sha256(klen > 0U ? buf : &empty_byte, klen, digest);
        free(buf);

        if (count == cap) {
            if (cap >= 4096U) {
                err = 1;
                err_msg = "key store limit exceeded";
                break;
            }
            size_t new_cap = (cap == 0U) ? 8U : cap * 2U;
            if (new_cap < cap || new_cap > SIZE_MAX / sizeof(*entries)) {
                err = 1;
                err_msg = "allocation overflow";
                break;
            }
            kira_pub_key_entry_t *tmp = (kira_pub_key_entry_t *)realloc(entries, new_cap * sizeof(*entries));
            if (!tmp) {
                err = 1;
                err_msg = "out of memory";
                break;
            }
            entries = tmp;
            cap = new_cap;
        }
        snprintf(entries[count].name, sizeof(entries[count].name), "%s", name);
        kira_sha256_hex(digest, entries[count].sha256);
        entries[count].bytes = klen;
        count++;
    }

    (void)closedir(d);
    unlock_store(lock_fd);

    if (err) {
        free(entries);
        if (json_out) emit_json_error(err_msg ? err_msg : "list-keys failed");
        return 1;
    }

    if (count > 1U) {
        qsort(entries, count, sizeof(*entries), cmp_pub_key_entry);
    }

    if (out_count) *out_count = count;

    if (json_out) {
        printf("{\"version\":\"0.1.0-alpha\",\"ok\":true,\"count\":%zu,\"keys\":[", count);
        for (size_t i = 0U; i < count; i++) {
            if (i > 0U) fputc(',', stdout);
            fputs("{\"name\":", stdout);
            fprint_json_string(stdout, entries[i].name);
            printf(",\"sha256\":\"%s\",\"bytes\":%zu}", entries[i].sha256, entries[i].bytes);
        }
        fputs("]}\n", stdout);
    } else {
        printf("[kira-pkg] Trusted public keys in %s (KiraOS 0.1.0-alpha): count=%zu\n",
               keys_dir, count);
        for (size_t i = 0U; i < count; i++) {
            printf("  - %s sha256=%s bytes=%zu\n",
                   entries[i].name, entries[i].sha256, entries[i].bytes);
        }
    }

    free(entries);
    return 0;
}

static int list_keys_store(const char *store_root, int json_out) {
    return list_keys_store_ex(store_root, json_out, NULL);
}

static int flip_bit_at_offset(const char *path, long offset) {
    FILE *f = fopen(path, "r+be");
    if (!f) return -1;
    if (fseek(f, offset, SEEK_SET) != 0) { (void)fclose(f); return -2; }
    uint8_t b = 0;
    if (fread(&b, 1, 1, f) != 1) { (void)fclose(f); return -3; }
    b ^= 0x01U;
    if (fseek(f, offset, SEEK_SET) != 0) { (void)fclose(f); return -4; }
    if (fwrite(&b, 1, 1, f) != 1) { (void)fclose(f); return -5; }
    if (fclose(f) != 0) return -6;
    return 0;
}

static int append_trailing_byte(const char *path, uint8_t byte) {
    FILE *f = fopen(path, "abe");
    if (!f) return -1;
    if (fwrite(&byte, 1, 1, f) != 1) {
        (void)fclose(f);
        return -2;
    }
    if (fclose(f) != 0) return -3;
    return 0;
}

static int verify_file_matches(const char *path, const char *expected, size_t expected_len) {
    if (!path || path[0] == '\0') return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        (void)close(fd);
        return -1;
    }
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) || (size_t)st.st_size != expected_len) {
        (void)fclose(f);
        return -2;
    }
    uint8_t *buf = (uint8_t *)malloc(expected_len);
    if (!buf) {
        (void)fclose(f);
        return -3;
    }
    int ok = (fread(buf, 1, expected_len, f) == expected_len &&
              memcmp(buf, expected, expected_len) == 0);
    free(buf);
    if (fclose(f) != 0) return -4;
    return ok ? 0 : -5;
}

static int rm_rf_fd_contents(int dir_fd, unsigned int depth) {
    if (depth > MAX_RM_DEPTH) {
        (void)close(dir_fd);
        return -1;
    }

    DIR *d = fdopendir(dir_fd);
    if (!d) {
        int saved = errno;
        (void)close(dir_fd);
        errno = saved;
        return -1;
    }

    int rc = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (strchr(ent->d_name, '/') != NULL) {
            rc = -1;
            continue;
        }

        struct stat st;
        if (fstatat(dir_fd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno != ENOENT) rc = -1;
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            if (depth >= MAX_RM_DEPTH) {
                rc = -1;
                continue;
            }
            int sub_fd = openat(dir_fd, ent->d_name,
                                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub_fd < 0) {
                if (errno != ENOENT) rc = -1;
                continue;
            }
            if (rm_rf_fd_contents(sub_fd, depth + 1U) != 0) {
                rc = -1;
            }
            if (unlinkat(dir_fd, ent->d_name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
                rc = -1;
            }
        } else {
            if (unlinkat(dir_fd, ent->d_name, 0) != 0 && errno != ENOENT) {
                rc = -1;
            }
        }
    }

    (void)closedir(d);
    return rc;
}

static int rm_rf_at(int parent_fd, const char *name, unsigned int depth) {
    if (!kira_pkg_is_safe_relpath(name) ||
        strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
        strchr(name, '/') != NULL) {
        return -1;
    }
    if (depth > MAX_RM_DEPTH) {
        return -1;
    }

    struct stat st;
    if (fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        if (unlinkat(parent_fd, name, 0) != 0 && errno != ENOENT) {
            return -1;
        }
        return 0;
    }

    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    int rc = rm_rf_fd_contents(fd, depth);
    if (unlinkat(parent_fd, name, AT_REMOVEDIR) != 0 && errno != ENOENT) {
        rc = -1;
    }
    return rc;
}

static int rm_rf_dir(const char *path) {
    if (!path || path[0] == '\0') return -1;

    struct stat st;
    if (fstatat(AT_FDCWD, path, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
        if (unlinkat(AT_FDCWD, path, 0) != 0 && errno != ENOENT) {
            return -1;
        }
        return 0;
    }

    int fd = openat(AT_FDCWD, path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    int rc = rm_rf_fd_contents(fd, 0U);
    if (unlinkat(AT_FDCWD, path, AT_REMOVEDIR) != 0 && errno != ENOENT) {
        rc = -1;
    }
    return rc;
}


static void emit_inspect_cert_error(FILE *out, int json_out, const char *reason) {
    const char *msg = (reason && reason[0] != '\0') ? reason : "certificate inspection failed";
    if (json_out) {
        fputs("{\"version\":\"0.1.0-alpha\",\"ok\":false,\"error\":", out);
        fprint_json_string(out, msg);
        fputs("}\n", out);
    } else {
        fprintf((out == stdout) ? stderr : out, "[kira-pkg] inspect-cert failed: %s\n", msg);
    }
}

static int read_cert_file_bounded(const char *path,
                                  uint8_t **out_buf,
                                  size_t *out_len,
                                  char *err_buf,
                                  size_t err_cap) {
    if (!path || path[0] == '\0' || !out_buf || !out_len) {
        snprintf(err_buf, err_cap, "invalid certificate path");
        return -1;
    }
    *out_buf = NULL;
    *out_len = 0U;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) {
            snprintf(err_buf, err_cap, "certificate path is a symlink (O_NOFOLLOW rejected)");
        } else {
            snprintf(err_buf, err_cap, "cannot open certificate file");
        }
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        snprintf(err_buf, err_cap, "certificate path is not a regular file");
        return -2;
    }
    if (st.st_size <= 0) {
        (void)close(fd);
        snprintf(err_buf, err_cap, "certificate file is empty");
        return -3;
    }
    if ((uint64_t)st.st_size > (uint64_t)KIRA_CERT_MAX_BYTES) {
        (void)close(fd);
        snprintf(err_buf, err_cap, "certificate file exceeds %u-byte limit", (unsigned int)KIRA_CERT_MAX_BYTES);
        return -4;
    }

    uint8_t *buf = (uint8_t *)malloc(KIRA_CERT_MAX_BYTES + 2U);
    if (!buf) {
        (void)close(fd);
        snprintf(err_buf, err_cap, "out of memory reading certificate");
        return -5;
    }

    size_t total = 0U;
    for (;;) {
        size_t want = (KIRA_CERT_MAX_BYTES + 1U) - total;
        ssize_t n = read(fd, buf + total, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            (void)close(fd);
            snprintf(err_buf, err_cap, "read error on certificate file");
            return -6;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        if (total > KIRA_CERT_MAX_BYTES) {
            free(buf);
            (void)close(fd);
            snprintf(err_buf, err_cap, "certificate file exceeds %u-byte limit", (unsigned int)KIRA_CERT_MAX_BYTES);
            return -4;
        }
    }
    if (close(fd) != 0) {
        free(buf);
        snprintf(err_buf, err_cap, "error closing certificate file");
        return -7;
    }
    if (total == 0U) {
        free(buf);
        snprintf(err_buf, err_cap, "certificate file is empty");
        return -3;
    }
    buf[total] = '\0';
    *out_buf = buf;
    *out_len = total;
    return 0;
}

static int cert_is_ssh_wire(const uint8_t *buf, size_t len) {
    const size_t kt_len = sizeof(KIRA_SSHCERT_KEY_TYPE) - 1U;
    if (!buf || len < 4U + kt_len) return 0;
    uint32_t slen = ((uint32_t)buf[0] << 24) |
                    ((uint32_t)buf[1] << 16) |
                    ((uint32_t)buf[2] << 8) |
                    (uint32_t)buf[3];
    return (slen == (uint32_t)kt_len &&
            memcmp(buf + 4U, KIRA_SSHCERT_KEY_TYPE, kt_len) == 0);
}

static int cert_is_ssh_text(const uint8_t *buf, size_t len) {
    const size_t kt_len = sizeof(KIRA_SSHCERT_KEY_TYPE) - 1U;
    if (!buf || len <= kt_len + 1U) return 0;
    return (memcmp(buf, KIRA_SSHCERT_KEY_TYPE, kt_len) == 0 &&
            (buf[kt_len] == ' ' || buf[kt_len] == '\t'));
}

static int cert_is_pem_x509(const uint8_t *buf, size_t len) {
    static const char k_begin[] = "-----BEGIN CERTIFICATE-----";
    if (!buf || len < sizeof(k_begin) - 1U) return 0;
    return (memmem(buf, len, k_begin, sizeof(k_begin) - 1U) != NULL);
}

static int inspect_cert_to_stream(const char *path,
                                  const char *fmt_opt,
                                  int json_out,
                                  FILE *out) {
    if (!out) out = stdout;

    int mode = 0; /* 0=auto, 1=x509, 2=ssh */
    if (!fmt_opt || fmt_opt[0] == '\0' || strcmp(fmt_opt, "auto") == 0) {
        mode = 0;
    } else if (strcmp(fmt_opt, "x509") == 0) {
        mode = 1;
    } else if (strcmp(fmt_opt, "ssh") == 0) {
        mode = 2;
    } else {
        emit_inspect_cert_error(out, json_out, "unsupported --format (expected x509 or ssh)");
        return 1;
    }

    uint8_t *buf = NULL;
    size_t len = 0U;
    char err_buf[256];
    err_buf[0] = '\0';
    if (read_cert_file_bounded(path, &buf, &len, err_buf, sizeof(err_buf)) != 0) {
        emit_inspect_cert_error(out, json_out, err_buf);
        return 1;
    }

    int use_ssh = 0;
    if (mode == 2) {
        use_ssh = 1;
    } else if (mode == 1) {
        use_ssh = 0;
    } else {
        use_ssh = (cert_is_ssh_wire(buf, len) || cert_is_ssh_text(buf, len)) ? 1 : 0;
    }

    if (use_ssh) {
        kira_sshcert_t ssh;
        kira_sshcert_init(&ssh);
        kira_sshcert_err_t rc;

        if (cert_is_ssh_text(buf, len)) {
            size_t pos = sizeof(KIRA_SSHCERT_KEY_TYPE) - 1U;
            while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) {
                pos++;
            }
            size_t b64_start = pos;
            while (pos < len && buf[pos] != ' ' && buf[pos] != '\t' &&
                   buf[pos] != '\r' && buf[pos] != '\n') {
                pos++;
            }
            size_t b64_len = pos - b64_start;
            uint8_t *wire = (uint8_t *)malloc(KIRA_CERT_MAX_BYTES);
            if (!wire) {
                free(buf);
                emit_inspect_cert_error(out, json_out, "out of memory decoding SSH certificate");
                return 1;
            }
            size_t wire_len = 0U;
            int b64_rc = kira_x509_base64_decode((const char *)(buf + b64_start),
                                                 b64_len, wire, KIRA_CERT_MAX_BYTES, &wire_len);
            if (b64_rc != KIRA_X509_OK || wire_len == 0U) {
                free(wire);
                free(buf);
                emit_inspect_cert_error(out, json_out, "invalid base64 in SSH certificate");
                return 1;
            }
            rc = kira_sshcert_parse(wire, wire_len, &ssh);
            free(wire);
        } else {
            rc = kira_sshcert_parse(buf, len, &ssh);
        }
        free(buf);

        if (rc != KIRA_SSHCERT_OK) {
            snprintf(err_buf, sizeof(err_buf), "SSH cert parse error: %s", kira_sshcert_err_str(rc));
            emit_inspect_cert_error(out, json_out, err_buf);
            return 1;
        }

        const char *ctype_str = (ssh.cert_type == KIRA_SSHCERT_TYPE_USER) ? "user" :
                                (ssh.cert_type == KIRA_SSHCERT_TYPE_HOST) ? "host" : "unknown";
        char pk_hex[KIRA_SHA256_HEX_SIZE];
        kira_sha256_hex(ssh.pubkey, pk_hex);

        if (json_out) {
            fputs("{\"version\":\"0.1.0-alpha\",\"ok\":true,\"format\":\"ssh\",\"key_type\":", out);
            fprint_json_string(out, KIRA_SSHCERT_KEY_TYPE);
            fputs(",\"cert_type\":", out);
            fprint_json_string(out, ctype_str);
            fprintf(out, ",\"serial\":%llu,\"key_id\":", (unsigned long long)ssh.serial);
            fprint_json_string(out, ssh.key_id);
            fputs(",\"pubkey_hex\":", out);
            fprint_json_string(out, pk_hex);
            fputs(",\"principals\":[", out);
            for (size_t i = 0U; i < ssh.principal_count; i++) {
                if (i > 0U) fputc(',', out);
                fprint_json_string(out, ssh.principals[i]);
            }
            fprintf(out, "],\"valid_after\":%llu,\"valid_before\":%llu,\"critical_options\":[",
                    (unsigned long long)ssh.valid_after,
                    (unsigned long long)ssh.valid_before);
            for (size_t i = 0U; i < ssh.critical_option_count; i++) {
                if (i > 0U) fputc(',', out);
                fprint_json_string(out, ssh.critical_options[i].name);
            }
            fputs("],\"extensions\":[", out);
            for (size_t i = 0U; i < ssh.extension_count; i++) {
                if (i > 0U) fputc(',', out);
                fprint_json_string(out, ssh.extensions[i].name);
            }
            fputs("],\"ca_key_type\":", out);
            fprint_json_string(out, ssh.ca_key_type);
            fputs(",\"sig_alg\":", out);
            fprint_json_string(out, ssh.sig_alg);
            fprintf(out, ",\"signed_len\":%llu}\n", (unsigned long long)ssh.signed_len);
        } else {
            fprintf(out, "[kira-pkg] Certificate Inspection (OpenSSH Ed25519)\n");
            fprintf(out, "  Path:          %s\n", path);
            fprintf(out, "  Key Type:      %s\n", KIRA_SSHCERT_KEY_TYPE);
            fprintf(out, "  Cert Type:     %s\n", ctype_str);
            fprintf(out, "  Serial:        %llu\n", (unsigned long long)ssh.serial);
            fprintf(out, "  Key ID:        %s\n", ssh.key_id);
            fprintf(out, "  PubKey:        %s\n", pk_hex);
            fprintf(out, "  Principals:    ");
            if (ssh.principal_count == 0U) {
                fprintf(out, "(none)\n");
            } else {
                for (size_t i = 0U; i < ssh.principal_count; i++) {
                    fprintf(out, "%s%s", (i > 0U) ? ", " : "", ssh.principals[i]);
                }
                fputc('\n', out);
            }
            fprintf(out, "  Valid After:   %llu\n", (unsigned long long)ssh.valid_after);
            fprintf(out, "  Valid Before:  %llu\n", (unsigned long long)ssh.valid_before);
            fprintf(out, "  CA Key Type:   %s\n", ssh.ca_key_type);
            fprintf(out, "  Sig Alg:       %s\n", ssh.sig_alg);
            fprintf(out, "  Critical Opts: %zu\n", ssh.critical_option_count);
            fprintf(out, "  Extensions:    %zu\n", ssh.extension_count);
        }
        return 0;
    }

    /* X.509 PEM or DER path */
    int is_pem = cert_is_pem_x509(buf, len);
    kira_x509_cert_t x509;
    memset(&x509, 0, sizeof(x509));
    int xrc = is_pem ? kira_x509_parse_pem((const char *)buf, len, &x509)
                     : kira_x509_parse_der(buf, len, &x509);
    free(buf);

    if (xrc != KIRA_X509_OK) {
        snprintf(err_buf, sizeof(err_buf), "X.509 parse error: %s", kira_x509_strerror(xrc));
        emit_inspect_cert_error(out, json_out, err_buf);
        return 1;
    }

    const char *enc_str = is_pem ? "pem" : "der";
    const char *sig_name = kira_x509_oid_name(x509.sig_alg_oid);
    const char *pk_name = kira_x509_oid_name(x509.pubkey_alg_oid);

    if (json_out) {
        fputs("{\"version\":\"0.1.0-alpha\",\"ok\":true,\"format\":\"x509\",\"encoding\":", out);
        fprint_json_string(out, enc_str);
        fprintf(out, ",\"x509_version\":%u,\"serial_hex\":", (unsigned int)x509.version);
        fprint_json_string(out, x509.serial_hex);
        fputs(",\"sig_alg_oid\":", out);
        fprint_json_string(out, x509.sig_alg_oid);
        fputs(",\"sig_alg_name\":", out);
        fprint_json_string(out, sig_name ? sig_name : "");
        fputs(",\"issuer_cn\":", out);
        fprint_json_string(out, x509.issuer_cn);
        fputs(",\"issuer_org\":", out);
        fprint_json_string(out, x509.issuer_org);
        fputs(",\"subject_cn\":", out);
        fprint_json_string(out, x509.subject_cn);
        fputs(",\"subject_org\":", out);
        fprint_json_string(out, x509.subject_org);
        fputs(",\"not_before\":", out);
        fprint_json_string(out, x509.not_before);
        fputs(",\"not_after\":", out);
        fprint_json_string(out, x509.not_after);
        fputs(",\"pubkey_alg_oid\":", out);
        fprint_json_string(out, x509.pubkey_alg_oid);
        fputs(",\"pubkey_alg_name\":", out);
        fprint_json_string(out, pk_name ? pk_name : "");
        fputs(",\"pubkey_param_oid\":", out);
        fprint_json_string(out, x509.pubkey_param_oid);
        fprintf(out, ",\"pubkey_bit_len\":%llu,\"der_len\":%llu}\n",
                (unsigned long long)x509.pubkey_bit_len,
                (unsigned long long)x509.der_len);
    } else {
        fprintf(out, "[kira-pkg] Certificate Inspection (X.509 / %s)\n", is_pem ? "PEM" : "DER");
        fprintf(out, "  Path:        %s\n", path);
        fprintf(out, "  Version:     v%u\n", (unsigned int)x509.version);
        fprintf(out, "  Serial:      %s\n", x509.serial_hex);
        fprintf(out, "  Subject:     CN=%s, O=%s\n",
                x509.subject_cn[0] ? x509.subject_cn : "(none)",
                x509.subject_org[0] ? x509.subject_org : "(none)");
        fprintf(out, "  Issuer:      CN=%s, O=%s\n",
                x509.issuer_cn[0] ? x509.issuer_cn : "(none)",
                x509.issuer_org[0] ? x509.issuer_org : "(none)");
        fprintf(out, "  Not Before:  %s\n", x509.not_before);
        fprintf(out, "  Not After:   %s\n", x509.not_after);
        fprintf(out, "  Sig Alg:     %s (%s)\n", sig_name ? sig_name : "unknown", x509.sig_alg_oid);
        fprintf(out, "  PubKey Alg:  %s (%s, %zu bits)\n",
                pk_name ? pk_name : "unknown", x509.pubkey_alg_oid, x509.pubkey_bit_len);
        fprintf(out, "  DER Length:  %zu bytes\n", x509.der_len);
    }
    return 0;
}

static int run_selftest(void) {
    typedef struct {
        char in_v1[PATH_MAX];
        char in_v2[PATH_MAX];
        char pkg_v1[PATH_MAX];
        char pkg_v2[PATH_MAX];
        char pkg_tamper[PATH_MAX];
        char pkg_pinned[PATH_MAX];
        char store_root[PATH_MAX];
        char active_payload[PATH_MAX];
        char active_link[PATH_MAX];
        char prev_link[PATH_MAX];
        char keys_a_dir[PATH_MAX];
        char keys_b_dir[PATH_MAX];
        char key_a_priv[PATH_MAX];
        char key_a_pub[PATH_MAX];
        char key_b_pub[PATH_MAX];
        char keys_sym_dir[PATH_MAX];
        char sym_victim[PATH_MAX];
        char sym_key[PATH_MAX];
        char keys_loose_dir[PATH_MAX];
        char keys_sym_target[PATH_MAX];
        char keys_sym_outdir[PATH_MAX];
        char sym_read_pub[PATH_MAX];
        char gc_outside[PATH_MAX];
        char gc_sentinel[PATH_MAX];
        char sym_app_entry[PATH_MAX];
        char sym_slot_entry[PATH_MAX];
        char stale_nested_dir[PATH_MAX];
        char stale_nested_link[PATH_MAX];
        char sym_store_root[PATH_MAX];
        char sym_slots_root[PATH_MAX];
        char deep_root[PATH_MAX];
        char lpath[PATH_MAX];
        char audit_root[PATH_MAX];
        char audit_escape[PATH_MAX];
        char audit_stray[PATH_MAX];
        char audit_payload[PATH_MAX];
        char audit_bad_id[PATH_MAX];
        char audit_cross_active[PATH_MAX];
        char audit_cross_prev[PATH_MAX];
        char audit_active_link[PATH_MAX];
        char audit_active_target[PATH_MAX];
        char manifest_empty[PATH_MAX];
        char manifest_root[PATH_MAX];
        char manifest_escape[PATH_MAX];
        char vm_root[PATH_MAX];
        char vm_manifest[PATH_MAX];
        char vm_payload[PATH_MAX];
        char pkg_extra[PATH_MAX];
        char vm_missing_path[PATH_MAX];
        char dm_old[PATH_MAX];
        char dm_new[PATH_MAX];
        char dm_bad[PATH_MAX];
        char as_root[PATH_MAX];
        char as_sym[PATH_MAX];
        char as_empty[PATH_MAX];
        char as_payload[PATH_MAX];
        char as_sha[PATH_MAX];
        char as_cas_obj[PATH_MAX];
        char as_cas_sym[PATH_MAX];
        char lk_root[PATH_MAX];
        char lk_keys[PATH_MAX];
        char lk_sym_root[PATH_MAX];
        char lk_sym_keys[PATH_MAX];
        char lk_sym_pub[PATH_MAX];
        char lk_empty[PATH_MAX];
        char lk_mkp_sym[PATH_MAX];
        char lk_mkp_sub[PATH_MAX];
        char vj_sym[PATH_MAX];
        char rb_store[PATH_MAX];
        char rb_outside[PATH_MAX];
        char rb_outside_payload[PATH_MAX];
        char rb_active_payload[PATH_MAX];
        char rb_prev_link[PATH_MAX];
        char rb_prev_dir[PATH_MAX];
        char rb_sym_slot[PATH_MAX];
        char rb_sym_target[PATH_MAX];
        char rb_orig_prev[PATH_MAX];
        char rb_orig_slot_dir[PATH_MAX];
        char rb_orig_payload[PATH_MAX];
        char sym_priv[PATH_MAX];
        char loose_priv[PATH_MAX];
        char pkg_hygiene[PATH_MAX];
        char ic_pem[PATH_MAX];
        char ic_der[PATH_MAX];
        char ic_ssh[PATH_MAX];
        char ic_sym[PATH_MAX];
        char ic_bad[PATH_MAX];
        char vx_dir[PATH_MAX];
        char vx_blob[PATH_MAX];
        char sym_payload[PATH_MAX];
        char sym_out[PATH_MAX];
        uint8_t der_bytes[KIRA_X509_MAX_DER_SIZE];
    } pkg_selftest_ws_t;
    pkg_selftest_ws_t *sp = (pkg_selftest_ws_t *)calloc(1U, sizeof(*sp));
    if (!sp) {
        return 1;
    }
    #define in_v1 (sp->in_v1)
    #define in_v2 (sp->in_v2)
    #define pkg_v1 (sp->pkg_v1)
    #define pkg_v2 (sp->pkg_v2)
    #define pkg_tamper (sp->pkg_tamper)
    #define pkg_pinned (sp->pkg_pinned)
    #define store_root (sp->store_root)
    #define active_payload (sp->active_payload)
    #define active_link (sp->active_link)
    #define prev_link (sp->prev_link)
    #define keys_a_dir (sp->keys_a_dir)
    #define keys_b_dir (sp->keys_b_dir)
    #define key_a_priv (sp->key_a_priv)
    #define key_a_pub (sp->key_a_pub)
    #define key_b_pub (sp->key_b_pub)
    #define keys_sym_dir (sp->keys_sym_dir)
    #define sym_victim (sp->sym_victim)
    #define sym_key (sp->sym_key)
    #define keys_loose_dir (sp->keys_loose_dir)
    #define keys_sym_target (sp->keys_sym_target)
    #define keys_sym_outdir (sp->keys_sym_outdir)
    #define sym_read_pub (sp->sym_read_pub)
    #define gc_outside (sp->gc_outside)
    #define gc_sentinel (sp->gc_sentinel)
    #define sym_app_entry (sp->sym_app_entry)
    #define sym_slot_entry (sp->sym_slot_entry)
    #define stale_nested_dir (sp->stale_nested_dir)
    #define stale_nested_link (sp->stale_nested_link)
    #define sym_store_root (sp->sym_store_root)
    #define sym_slots_root (sp->sym_slots_root)
    #define deep_root (sp->deep_root)
    #define lpath (sp->lpath)
    #define audit_root (sp->audit_root)
    #define audit_escape (sp->audit_escape)
    #define audit_stray (sp->audit_stray)
    #define audit_payload (sp->audit_payload)
    #define audit_bad_id (sp->audit_bad_id)
    #define audit_cross_active (sp->audit_cross_active)
    #define audit_cross_prev (sp->audit_cross_prev)
    #define audit_active_link (sp->audit_active_link)
    #define audit_active_target (sp->audit_active_target)
    #define manifest_empty (sp->manifest_empty)
    #define manifest_root (sp->manifest_root)
    #define manifest_escape (sp->manifest_escape)
    #define vm_root (sp->vm_root)
    #define vm_manifest (sp->vm_manifest)
    #define vm_payload (sp->vm_payload)
    #define pkg_extra (sp->pkg_extra)
    #define vm_missing_path (sp->vm_missing_path)
    #define dm_old (sp->dm_old)
    #define dm_new (sp->dm_new)
    #define dm_bad (sp->dm_bad)
    #define as_root (sp->as_root)
    #define as_sym (sp->as_sym)
    #define as_empty (sp->as_empty)
    #define as_payload (sp->as_payload)
    #define as_sha (sp->as_sha)
    #define as_cas_obj (sp->as_cas_obj)
    #define as_cas_sym (sp->as_cas_sym)
    #define lk_root (sp->lk_root)
    #define lk_keys (sp->lk_keys)
    #define lk_sym_root (sp->lk_sym_root)
    #define lk_sym_keys (sp->lk_sym_keys)
    #define lk_sym_pub (sp->lk_sym_pub)
    #define lk_empty (sp->lk_empty)
    #define lk_mkp_sym (sp->lk_mkp_sym)
    #define lk_mkp_sub (sp->lk_mkp_sub)
    #define vj_sym (sp->vj_sym)
    #define rb_store (sp->rb_store)
    #define rb_outside (sp->rb_outside)
    #define rb_outside_payload (sp->rb_outside_payload)
    #define rb_active_payload (sp->rb_active_payload)
    #define rb_prev_link (sp->rb_prev_link)
    #define rb_prev_dir (sp->rb_prev_dir)
    #define rb_sym_slot (sp->rb_sym_slot)
    #define rb_sym_target (sp->rb_sym_target)
    #define rb_orig_prev (sp->rb_orig_prev)
    #define rb_orig_slot_dir (sp->rb_orig_slot_dir)
    #define rb_orig_payload (sp->rb_orig_payload)
    #define sym_priv (sp->sym_priv)
    #define loose_priv (sp->loose_priv)
    #define pkg_hygiene (sp->pkg_hygiene)
    #define ic_pem (sp->ic_pem)
    #define ic_der (sp->ic_der)
    #define ic_ssh (sp->ic_ssh)
    #define ic_sym (sp->ic_sym)
    #define ic_bad (sp->ic_bad)
    #define vx_dir (sp->vx_dir)
    #define vx_blob (sp->vx_blob)
    #define sym_payload (sp->sym_payload)
    #define sym_out (sp->sym_out)
    #define der_bytes (sp->der_bytes)
    int sp_rc = 0;
    char tmp_dir[] = "/tmp/kira_pkg_test_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "[kira-pkg] FAIL: mkdtemp failed (errno=%d)\n", errno);
        { sp_rc = 1; goto sp_out; }
    }

    /* heap-backed PATH_MAX buffers: in_v1, in_v2 */
    /* heap-backed PATH_MAX buffers: pkg_v1, pkg_v2, pkg_tamper, pkg_pinned */
    /* heap-backed PATH_MAX buffers: store_root, active_payload */
    /* heap-backed PATH_MAX buffers: active_link, prev_link */
    /* heap-backed PATH_MAX buffers: keys_a_dir, keys_b_dir */
    /* heap-backed PATH_MAX buffers: key_a_priv, key_a_pub, key_b_pub */
    const char *app_id = "org.kiraos.universal.hub";
    const char *payload_v1 = "KIRAOS_REAL_IMMUTABLE_BUNDLE_V100";
    const char *payload_v2 = "KIRAOS_REAL_IMMUTABLE_BUNDLE_V200_UPGRADED";
    size_t len_v1 = strlen(payload_v1);
    size_t len_v2 = strlen(payload_v2);

    int ok_paths =
        (snprintf(in_v1, sizeof(in_v1), "%s/payload_v1.bin", tmp_dir) < (int)sizeof(in_v1)) &&
        (snprintf(in_v2, sizeof(in_v2), "%s/payload_v2.bin", tmp_dir) < (int)sizeof(in_v2)) &&
        (snprintf(pkg_v1, sizeof(pkg_v1), "%s/app_v1.kira", tmp_dir) < (int)sizeof(pkg_v1)) &&
        (snprintf(pkg_v2, sizeof(pkg_v2), "%s/app_v2.kira", tmp_dir) < (int)sizeof(pkg_v2)) &&
        (snprintf(pkg_tamper, sizeof(pkg_tamper), "%s/app_tamper.kira", tmp_dir) < (int)sizeof(pkg_tamper)) &&
        (snprintf(pkg_pinned, sizeof(pkg_pinned), "%s/app_pinned.kira", tmp_dir) < (int)sizeof(pkg_pinned)) &&
        (snprintf(store_root, sizeof(store_root), "%s/store", tmp_dir) < (int)sizeof(store_root)) &&
        (snprintf(active_payload, sizeof(active_payload), "%s/store/active/%s/payload.bin",
                  tmp_dir, app_id) < (int)sizeof(active_payload)) &&
        (snprintf(active_link, sizeof(active_link), "%s/store/active/%s", tmp_dir, app_id) < (int)sizeof(active_link)) &&
        (snprintf(prev_link, sizeof(prev_link), "%s/store/prev/%s", tmp_dir, app_id) < (int)sizeof(prev_link)) &&
        (snprintf(keys_a_dir, sizeof(keys_a_dir), "%s/keys_a", tmp_dir) < (int)sizeof(keys_a_dir)) &&
        (snprintf(keys_b_dir, sizeof(keys_b_dir), "%s/keys_b", tmp_dir) < (int)sizeof(keys_b_dir)) &&
        (snprintf(key_a_priv, sizeof(key_a_priv), "%s/keys_a/kira.key", tmp_dir) < (int)sizeof(key_a_priv)) &&
        (snprintf(key_a_pub, sizeof(key_a_pub), "%s/keys_a/kira.pub", tmp_dir) < (int)sizeof(key_a_pub)) &&
        (snprintf(key_b_pub, sizeof(key_b_pub), "%s/keys_b/kira.pub", tmp_dir) < (int)sizeof(key_b_pub));
    if (!ok_paths) {
        (void)rm_rf_dir(tmp_dir);
        { sp_rc = 1; goto sp_out; }
    }

    int r_prep = (write_file_atomic_or_unlink(in_v1, payload_v1, len_v1) == 0 &&
                  write_file_atomic_or_unlink(in_v2, payload_v2, len_v2) == 0) ? 0 : -1;

    int r_pack = (r_prep == 0 &&
                  pack_bundle(app_id, in_v1, pkg_v1, NULL) == 0 &&
                  pack_bundle(app_id, in_v2, pkg_v2, NULL) == 0 &&
                  pack_bundle(app_id, in_v1, pkg_tamper, NULL) == 0) ? 0 : -1;

    int r_verify = (r_pack == 0 &&
                    verify_bundle(pkg_v1, NULL) == 0 &&
                    verify_bundle(pkg_v2, NULL) == 0) ? 0 : -1;

    int r_info = (r_verify == 0 &&
                  info_bundle(pkg_v1, NULL, 0) == 0 &&
                  info_bundle(pkg_v1, NULL, 1) == 0) ? 0 : -1;

    /* Atomic A/B lifecycle: install v1 -> install v2 -> list -> rollback -> verify v1 active */
    int r_install_v1 = (r_verify == 0 &&
                        install_bundle(pkg_v1, store_root, NULL) == 0 &&
                        verify_file_matches(active_payload, payload_v1, len_v1) == 0) ? 0 : -1;

    int r_install_v2 = (r_install_v1 == 0 &&
                        install_bundle(pkg_v2, store_root, NULL) == 0 &&
                        verify_file_matches(active_payload, payload_v2, len_v2) == 0) ? 0 : -1;

    int r_list = (r_install_v2 == 0 && list_packages(store_root) == 1) ? 0 : -1;

    int r_rollback = (r_list == 0 &&
                      rollback_package(app_id, store_root) == 0 &&
                      verify_file_matches(active_payload, payload_v1, len_v1) == 0) ? 0 : -1;

    /* Keygen + trust-root key pinning (matching --pubkey PASS, mismatched --pubkey FAIL) */
    int r_keygen = -1;
    mode_t old_umask = umask(0000);
    int kg_a = (r_prep == 0) ? keygen_pair(keys_a_dir) : -1;
    int kg_b = (kg_a == 0) ? keygen_pair(keys_b_dir) : -1;
    (void)umask(old_umask);
    if (kg_a == 0 && kg_b == 0) {
        struct stat st_priv, st_pub;
        uint8_t pk_a[KIRA_ED25519_PUBLIC_KEY_SIZE];
        uint8_t pk_b[KIRA_ED25519_PUBLIC_KEY_SIZE];

        /* Verify O_NOFOLLOW rejects symlink at kira.key without touching target */
        /* heap-backed PATH_MAX buffers: keys_sym_dir, sym_victim, sym_key */
        int sym_rejected = 0;
        if (snprintf(keys_sym_dir, sizeof(keys_sym_dir), "%s/keys_sym", tmp_dir) < (int)sizeof(keys_sym_dir) &&
            snprintf(sym_victim, sizeof(sym_victim), "%s/victim.txt", tmp_dir) < (int)sizeof(sym_victim) &&
            snprintf(sym_key, sizeof(sym_key), "%s/keys_sym/kira.key", tmp_dir) < (int)sizeof(sym_key) &&
            mkdir_p(keys_sym_dir, 0755) == 0 &&
            write_file_atomic_or_unlink(sym_victim, "SAFE", 4) == 0 &&
            symlink(sym_victim, sym_key) == 0 &&
            keygen_pair(keys_sym_dir) != 0 &&
            verify_file_matches(sym_victim, "SAFE", 4) == 0) {
            sym_rejected = 1;
        }

        /* PKG-W4-1 & PKG-W5-2: Verify existing loose 0755 out_dir is tightened to 0700 via fd+fchmod,
         * symlink out_dir is rejected without touching target mode, and read_exact_key_file rejects symlinks */
        /* heap-backed PATH_MAX buffers: keys_loose_dir, keys_sym_target, keys_sym_outdir, sym_read_pub */
        struct stat st_loose, st_sym_tgt;
        uint8_t pk_sym_tmp[KIRA_ED25519_PUBLIC_KEY_SIZE];
        int w4_hardened = 0;
        mode_t prev_um = umask(0000);
        if (snprintf(keys_loose_dir, sizeof(keys_loose_dir), "%s/keys_loose", tmp_dir) < (int)sizeof(keys_loose_dir) &&
            snprintf(keys_sym_target, sizeof(keys_sym_target), "%s/keys_sym_target", tmp_dir) < (int)sizeof(keys_sym_target) &&
            snprintf(keys_sym_outdir, sizeof(keys_sym_outdir), "%s/keys_sym_outdir", tmp_dir) < (int)sizeof(keys_sym_outdir) &&
            snprintf(sym_read_pub, sizeof(sym_read_pub), "%s/sym_read.pub", tmp_dir) < (int)sizeof(sym_read_pub) &&
            mkdir(keys_loose_dir, 0755) == 0 &&
            keygen_pair(keys_loose_dir) == 0 &&
            lstat(keys_loose_dir, &st_loose) == 0 &&
            (st_loose.st_mode & 0777) == 0700 &&
            mkdir(keys_sym_target, 0755) == 0 &&
            symlink(keys_sym_target, keys_sym_outdir) == 0 &&
            keygen_pair(keys_sym_outdir) != 0 &&
            lstat(keys_sym_target, &st_sym_tgt) == 0 &&
            (st_sym_tgt.st_mode & 0777) == 0755 &&
            symlink(key_a_pub, sym_read_pub) == 0 &&
            read_exact_key_file(sym_read_pub, pk_sym_tmp, sizeof(pk_sym_tmp)) != 0) {
            w4_hardened = 1;
        }
        (void)umask(prev_um);

        struct stat st_dir_a;
        uint8_t pk_a_after[KIRA_ED25519_PUBLIC_KEY_SIZE];
        int excl_rejected = (keygen_pair(keys_a_dir) != 0 &&
                             read_exact_key_file(key_a_pub, pk_a_after, sizeof(pk_a_after)) == 0);

        if (sym_rejected && excl_rejected && w4_hardened &&
            stat(keys_a_dir, &st_dir_a) == 0 &&
            (st_dir_a.st_mode & 0777) == 0700 &&
            stat(key_a_priv, &st_priv) == 0 &&
            (st_priv.st_mode & 0777) == 0600 &&
            st_priv.st_size == (off_t)KIRA_ED25519_SEED_SIZE &&
            stat(key_a_pub, &st_pub) == 0 &&
            (st_pub.st_mode & 0777) == 0644 &&
            st_pub.st_size == (off_t)KIRA_ED25519_PUBLIC_KEY_SIZE &&
            read_exact_key_file(key_a_pub, pk_a, sizeof(pk_a)) == 0 &&
            kira_ct_memcmp(pk_a, pk_a_after, sizeof(pk_a)) == 0 &&
            read_exact_key_file(key_b_pub, pk_b, sizeof(pk_b)) == 0 &&
            kira_ct_memcmp(pk_a, pk_b, sizeof(pk_a)) != 0) {
            r_keygen = 0;
        }
    }

    int r_pin_match = -1;
    int r_pin_mismatch = -1;
    if (r_keygen == 0 && r_rollback == 0 &&
        pack_bundle(app_id, in_v2, pkg_pinned, key_a_priv) == 0) {
        if (verify_bundle(pkg_pinned, key_a_pub) == 0 &&
            info_bundle(pkg_pinned, key_a_pub, 1) == 0 &&
            install_bundle(pkg_pinned, store_root, key_a_pub) == 0 &&
            verify_file_matches(active_payload, payload_v2, len_v2) == 0) {
            r_pin_match = 0;
        }
        int rc_v_bad = verify_bundle(pkg_pinned, key_b_pub);
        int rc_i_bad = install_bundle(pkg_pinned, store_root, key_b_pub);
        if (rc_v_bad != 0 && rc_i_bad != 0) {
            r_pin_mismatch = 0;
            printf("[kira-pkg] Trust-root pubkey mismatch correctly REJECTED (verify=%d, install=%d)\n",
                   rc_v_bad, rc_i_bad);
        }
    }

    /* Safe A/B store GC test: 3 slots exist (active=v2, prev=v1, 1 stale) + symlink traps outside slots/ */
    int r_gc = -1;
    if (r_pin_match == 0 && r_pin_mismatch == 0) {
        /* heap-backed PATH_MAX buffers: gc_outside, gc_sentinel */
        /* heap-backed PATH_MAX buffers: sym_app_entry, sym_slot_entry */
        /* heap-backed PATH_MAX buffers: stale_nested_dir, stale_nested_link */
        /* heap-backed PATH_MAX buffers: sym_store_root, sym_slots_root */
        const char *sentinel_data = "UNTOUCHED";
        size_t sentinel_len = strlen(sentinel_data);

        int sym_setup_ok =
            (snprintf(gc_outside, sizeof(gc_outside), "%s/gc_outside", tmp_dir) < (int)sizeof(gc_outside)) &&
            (snprintf(gc_sentinel, sizeof(gc_sentinel), "%s/gc_outside/sentinel.txt", tmp_dir) < (int)sizeof(gc_sentinel)) &&
            (snprintf(sym_app_entry, sizeof(sym_app_entry), "%s/slots/org.kiraos.symlink.app", store_root) < (int)sizeof(sym_app_entry)) &&
            (snprintf(sym_slot_entry, sizeof(sym_slot_entry), "%s/slots/%s/slot_escape_link", store_root, app_id) < (int)sizeof(sym_slot_entry)) &&
            (snprintf(stale_nested_dir, sizeof(stale_nested_dir), "%s/slots/%s/slot_stale_nested", store_root, app_id) < (int)sizeof(stale_nested_dir)) &&
            (snprintf(stale_nested_link, sizeof(stale_nested_link), "%s/escape_dir", stale_nested_dir) < (int)sizeof(stale_nested_link)) &&
            (snprintf(sym_store_root, sizeof(sym_store_root), "%s/store_sym_slots", tmp_dir) < (int)sizeof(sym_store_root)) &&
            (snprintf(sym_slots_root, sizeof(sym_slots_root), "%s/slots", sym_store_root) < (int)sizeof(sym_slots_root)) &&
            (mkdir_p(gc_outside, 0755) == 0) &&
            (write_file_atomic_or_unlink(gc_sentinel, sentinel_data, sentinel_len) == 0) &&
            (symlink(gc_outside, sym_app_entry) == 0) &&
            (symlink(gc_outside, sym_slot_entry) == 0) &&
            (mkdir_p(stale_nested_dir, 0755) == 0) &&
            (symlink(gc_outside, stale_nested_link) == 0) &&
            (mkdir_p(sym_store_root, 0755) == 0) &&
            (symlink(gc_outside, sym_slots_root) == 0);

        int slot_name_checks_ok =
            (validate_slot_name("") != 0 &&
             validate_slot_name(".") != 0 &&
             validate_slot_name("..") != 0 &&
             validate_slot_name("bad/slot") != 0 &&
             validate_slot_name("bad\\slot") != 0 &&
             validate_slot_name("slot_12345_0") == 0);

        int rc_sym_root = sym_setup_ok ? gc_store(sym_store_root) : 0;
        int reclaimed1 = sym_setup_ok ? gc_store(store_root) : -1;
        int reclaimed2 = sym_setup_ok ? gc_store(store_root) : -1;
        struct stat st_sym_app, st_sym_slot;
        int syms_preserved = (lstat(sym_app_entry, &st_sym_app) == 0 && S_ISLNK(st_sym_app.st_mode) &&
                              lstat(sym_slot_entry, &st_sym_slot) == 0 && S_ISLNK(st_sym_slot.st_mode));
        if (sym_setup_ok && slot_name_checks_ok && rc_sym_root < 0 &&
            reclaimed1 == 2 && reclaimed2 == 0 && syms_preserved &&
            verify_file_matches(gc_sentinel, sentinel_data, sentinel_len) == 0 &&
            rollback_package(app_id, store_root) == 0 &&
            verify_file_matches(active_payload, payload_v1, len_v1) == 0 &&
            rollback_package(app_id, store_root) == 0 &&
            verify_file_matches(active_payload, payload_v2, len_v2) == 0) {
            r_gc = 0;
            printf("[kira-pkg] GC symlink containment verified (outside sentinel untouched, A/B intact)\n");
        }
    }

    /* Atomic remove test: reject invalid app_id, remove active+prev, verify list==0, then gc reclaims 2 orphaned slots */
    int r_remove = -1;
    if (r_gc == 0) {
        struct stat st_a, st_p;
        int bad_empty = remove_package("", store_root);
        int bad_dot = remove_package(".", store_root);
        int bad_dots = remove_package("..", store_root);
        int bad_slash = remove_package("org/evil", store_root);
        int bad_bslash = remove_package("org\\evil", store_root);
        int bad_ctrl = remove_package("org\nevil", store_root);
        int bad_dotdot = remove_package("..evil", store_root);
        int bad_mid_dd = remove_package("a..b", store_root);
        int rc_rem = remove_package(app_id, store_root);
        int rem_cnt = list_packages(store_root);
        int a_gone = (lstat(active_link, &st_a) != 0 && errno == ENOENT);
        int p_gone = (lstat(prev_link, &st_p) != 0 && errno == ENOENT);
        int rc_rem_again = remove_package(app_id, store_root);
        if (bad_empty != 0 && bad_dot != 0 && bad_dots != 0 &&
            bad_slash != 0 && bad_bslash != 0 && bad_ctrl != 0 &&
            bad_dotdot != 0 && bad_mid_dd != 0 &&
            rc_rem == 0 && rem_cnt == 0 && a_gone && p_gone && rc_rem_again != 0 &&
            gc_store(store_root) == 2 && gc_store(store_root) == 0) {
            r_remove = 0;
        }
    }

    /* Header tamper test: flip 1 bit in hdr.flags -> verify_bundle MUST reject */
    int r_hdr_tamper = -1;
    if (r_verify == 0 &&
        flip_bit_at_offset(pkg_tamper, (long)offsetof(kira_pkg_hdr_t, flags)) == 0) {
        int rc_tampered = verify_bundle(pkg_tamper, NULL);
        if (flip_bit_at_offset(pkg_tamper, (long)offsetof(kira_pkg_hdr_t, flags)) == 0 &&
            rc_tampered != 0) {
            r_hdr_tamper = 0;
            printf("[kira-pkg] Header tamper (hdr.flags bit-flip) correctly REJECTED (rc=%d)\n",
                   rc_tampered);
        }
    }

    /* Payload tamper test: flip 1 bit in payload -> verify_bundle MUST reject */
    int r_payload_tamper = -1;
    if (r_hdr_tamper == 0 &&
        flip_bit_at_offset(pkg_tamper, (long)sizeof(kira_pkg_hdr_t)) == 0) {
        int rc_tampered = verify_bundle(pkg_tamper, NULL);
        if (flip_bit_at_offset(pkg_tamper, (long)sizeof(kira_pkg_hdr_t)) == 0 &&
            rc_tampered != 0) {
            r_payload_tamper = 0;
            printf("[kira-pkg] Payload tamper (payload bit-flip) correctly REJECTED (rc=%d)\n",
                   rc_tampered);
        }
    }

    /* Trailing-byte tamper test (P2-6): append 1 unverified byte -> verify_bundle MUST reject */
    int r_trailing_tamper = -1;
    if (r_payload_tamper == 0 && append_trailing_byte(pkg_tamper, 0xAAU) == 0) {
        int rc_tampered = verify_bundle(pkg_tamper, NULL);
        if (rc_tampered != 0) {
            r_trailing_tamper = 0;
            printf("[kira-pkg] Trailing-byte tamper (extra EOF byte) correctly REJECTED (rc=%d)\n",
                   rc_tampered);
        }
    }

    /* PKG-W3-1 depth cap test: verify rm_rf_dir refuses recursion deeper than MAX_RM_DEPTH */
    int r_depth_cap = -1;
    {
        /* heap-backed PATH_MAX buffers: deep_root */
        if (snprintf(deep_root, sizeof(deep_root), "%s/deep_cap", tmp_dir) < (int)sizeof(deep_root) &&
            mkdir(deep_root, 0700) == 0) {
            int cur_fd = openat(AT_FDCWD, deep_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            int created_ok = (cur_fd >= 0);
            int fds[MAX_RM_DEPTH + 4U];
            unsigned int n_fds = 0;
            for (unsigned int d = 0; created_ok && d < MAX_RM_DEPTH + 2U; d++) {
                if (mkdirat(cur_fd, "d", 0700) != 0) {
                    created_ok = 0;
                    break;
                }
                int next_fd = openat(cur_fd, "d", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (next_fd < 0) {
                    created_ok = 0;
                    break;
                }
                fds[n_fds++] = cur_fd;
                cur_fd = next_fd;
            }
            if (cur_fd >= 0) fds[n_fds++] = cur_fd;

            if (created_ok && rm_rf_dir(deep_root) != 0) {
                r_depth_cap = 0;
            }
            /* Unwind deepest dirs so final tmp_dir cleanup succeeds cleanly */
            for (unsigned int i = n_fds; i > 0; i--) {
                if (i < n_fds) {
                    (void)unlinkat(fds[i - 1U], "d", AT_REMOVEDIR);
                }
                (void)close(fds[i - 1U]);
            }
            (void)rm_rf_dir(deep_root);
        }
    }

    /* PKG-W3-2 flock advisory lock test */
    int r_flock = -1;
    {
        int lfd = lock_store(store_root);
        if (lfd >= 0) {
            /* heap-backed PATH_MAX buffers: lpath */
            if (snprintf(lpath, sizeof(lpath), "%s/.kira-store.lock", store_root) < (int)sizeof(lpath)) {
                pid_t cpid = fork();
                if (cpid == 0) {
                    int cfd = open(lpath, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
                    if (cfd < 0) _exit(10);
                    int rc_nb = flock(cfd, LOCK_EX | LOCK_NB);
                    int e = errno;
                    (void)close(cfd);
                    _exit((rc_nb != 0 && (e == EWOULDBLOCK || e == EAGAIN)) ? 0 : 20);
                } else if (cpid > 0) {
                    int cst = 0;
                    pid_t cw;
                    do { cw = waitpid(cpid, &cst, 0); } while (cw < 0 && errno == EINTR);
                    if (cw > 0 && WIFEXITED(cst) && WEXITSTATUS(cst) == 0) {
                        r_flock = 0;
                    }
                }
            }
            unlock_store(lfd);
        }
    }

    /* Audit store test (PKG-W5-1): healthy active+prev passes (0); invalid app_id, cross-app symlink
     * redirection in active/ and prev/, escape symlink, non-symlink, and empty payload all fail (1) */
    int r_audit = -1;
    if (r_pack == 0) {
        /* heap-backed PATH_MAX buffers: audit_root, audit_escape, audit_stray, audit_payload */
        /* heap-backed PATH_MAX buffers: audit_bad_id, audit_cross_active, audit_cross_prev, audit_active_link */
        /* heap-backed PATH_MAX buffers: audit_active_target */
        if (snprintf(audit_root, sizeof(audit_root), "%s/audit_store", tmp_dir) < (int)sizeof(audit_root) &&
            snprintf(audit_escape, sizeof(audit_escape), "%s/audit_store/active/escape.app", tmp_dir) < (int)sizeof(audit_escape) &&
            snprintf(audit_stray, sizeof(audit_stray), "%s/audit_store/active/stray.file", tmp_dir) < (int)sizeof(audit_stray) &&
            snprintf(audit_bad_id, sizeof(audit_bad_id), "%s/audit_store/active/bad..id", tmp_dir) < (int)sizeof(audit_bad_id) &&
            snprintf(audit_cross_active, sizeof(audit_cross_active), "%s/audit_store/active/org.kiraos.cross.app", tmp_dir) < (int)sizeof(audit_cross_active) &&
            snprintf(audit_cross_prev, sizeof(audit_cross_prev), "%s/audit_store/prev/org.kiraos.cross.app", tmp_dir) < (int)sizeof(audit_cross_prev) &&
            snprintf(audit_active_link, sizeof(audit_active_link), "%s/audit_store/active/%s", tmp_dir, app_id) < (int)sizeof(audit_active_link) &&
            snprintf(audit_payload, sizeof(audit_payload), "%s/audit_store/active/%s/payload.bin", tmp_dir, app_id) < (int)sizeof(audit_payload) &&
            install_bundle(pkg_v1, audit_root, NULL) == 0 &&
            install_bundle(pkg_v2, audit_root, NULL) == 0 &&
            audit_store(audit_root, 0) == 0 &&
            audit_store(audit_root, 1) == 0) {
            ssize_t at_len = readlink(audit_active_link, audit_active_target, sizeof(audit_active_target) - 1U);
            int have_target = (at_len > 0);
            if (have_target) {
                audit_active_target[at_len] = '\0';
            }
            int bad_escape = (symlink(tmp_dir, audit_escape) == 0 && audit_store(audit_root, 1) == 1);
            (void)unlink(audit_escape);
            int bad_stray = (write_file_atomic_or_unlink(audit_stray, "X", 1) == 0 && audit_store(audit_root, 1) == 1);
            (void)unlink(audit_stray);
            int bad_id = (have_target && symlink(audit_active_target, audit_bad_id) == 0 && audit_store(audit_root, 1) == 1);
            (void)unlink(audit_bad_id);
            int bad_cross_a = (have_target && symlink(audit_active_target, audit_cross_active) == 0 && audit_store(audit_root, 1) == 1);
            (void)unlink(audit_cross_active);
            int bad_cross_p = (have_target && symlink(audit_active_target, audit_cross_prev) == 0 && audit_store(audit_root, 1) == 1);
            (void)unlink(audit_cross_prev);
            int bad_empty = (truncate(audit_payload, 0) == 0 && audit_store(audit_root, 1) == 1);
            if (bad_escape && bad_stray && bad_id && bad_cross_a && bad_cross_p && bad_empty) {
                r_audit = 0;
            }
        }
    }

    /* Export-manifest test: empty store (no active/) returns 0 entries; installed package hashes match live SHA-256; escape symlink skipped */
    int r_manifest = -1;
    if (r_pack == 0) {
        /* heap-backed PATH_MAX buffers: manifest_empty, manifest_root, manifest_escape */
        if (snprintf(manifest_empty, sizeof(manifest_empty), "%s/manifest_empty", tmp_dir) < (int)sizeof(manifest_empty) &&
            snprintf(manifest_root, sizeof(manifest_root), "%s/manifest_store", tmp_dir) < (int)sizeof(manifest_root) &&
            snprintf(manifest_escape, sizeof(manifest_escape), "%s/manifest_store/active/escape.app", tmp_dir) < (int)sizeof(manifest_escape) &&
            mkdir_p(manifest_empty, 0755) == 0 &&
            install_bundle(pkg_v1, manifest_root, NULL) == 0 &&
            symlink(tmp_dir, manifest_escape) == 0) {
            kira_manifest_entry_t *empty_entries = NULL;
            size_t empty_count = 99U;
            int rc_empty = collect_manifest_entries(manifest_empty, &empty_entries, &empty_count);
            free(empty_entries);

            uint8_t expected_digest[KIRA_SHA256_DIGEST_SIZE];
            char expected_hex[KIRA_SHA256_HEX_SIZE];
            kira_sha256((const uint8_t *)payload_v1, len_v1, expected_digest);
            kira_sha256_hex(expected_digest, expected_hex);

            kira_manifest_entry_t *entries = NULL;
            size_t count = 0;
            int rc_pop = collect_manifest_entries(manifest_root, &entries, &count);
            int entry_ok = (rc_pop == 0 &&
                            count == 1U &&
                            entries != NULL &&
                            strcmp(entries[0].app_id, app_id) == 0 &&
                            entries[0].slot[0] != '\0' &&
                            entries[0].bytes == (uint64_t)len_v1 &&
                            strcmp(entries[0].sha256, expected_hex) == 0);
            free(entries);

            if (rc_empty == 0 && empty_count == 0U && entry_ok &&
                export_manifest(manifest_empty, 1) == 0 &&
                export_manifest(manifest_root, 0) == 0 &&
                export_manifest(manifest_root, 1) == 0) {
                r_manifest = 0;
            }
        }
    }

    /* Verify-manifest test: export-manifest -> verify-manifest passes on clean store;
     * fails (non-zero) when extra package exists, payload.bin is tampered, or package is missing */
    int r_verify_manifest = -1;
    if (r_pack == 0 && r_manifest == 0) {
        /* heap-backed PATH_MAX buffers: vm_root, vm_manifest, vm_payload, pkg_extra */
        const char *extra_app_id = "org.kiraos.extra.app";
        if (snprintf(vm_root, sizeof(vm_root), "%s/vm_store", tmp_dir) < (int)sizeof(vm_root) &&
            snprintf(vm_manifest, sizeof(vm_manifest), "%s/vm_manifest.json", tmp_dir) < (int)sizeof(vm_manifest) &&
            snprintf(vm_payload, sizeof(vm_payload), "%s/vm_store/active/%s/payload.bin", tmp_dir, app_id) < (int)sizeof(vm_payload) &&
            snprintf(pkg_extra, sizeof(pkg_extra), "%s/app_extra.kira", tmp_dir) < (int)sizeof(pkg_extra) &&
            install_bundle(pkg_v1, vm_root, NULL) == 0 &&
            pack_bundle(extra_app_id, in_v2, pkg_extra, NULL) == 0) {
            kira_manifest_entry_t *vm_entries = NULL;
            size_t vm_count = 0;
            int wrote_ok = 0;
            if (collect_manifest_entries(vm_root, &vm_entries, &vm_count) == 0) {
                FILE *mf = fopen(vm_manifest, "wbe");
                if (mf) {
                    write_manifest_json(mf, vm_entries, vm_count);
                    if (fclose(mf) == 0) wrote_ok = 1;
                }
                free(vm_entries);
            }
            if (wrote_ok) {
                int clean_txt = (verify_manifest(vm_root, vm_manifest, 0) == 0);
                int clean_json = (verify_manifest(vm_root, vm_manifest, 1) == 0);
                int extra_fail = (install_bundle(pkg_extra, vm_root, NULL) == 0 &&
                                  verify_manifest(vm_root, vm_manifest, 1) != 0 &&
                                  remove_package(extra_app_id, vm_root) == 0 &&
                                  verify_manifest(vm_root, vm_manifest, 1) == 0);
                int tamper_fail = (flip_bit_at_offset(vm_payload, 0) == 0 &&
                                   verify_manifest(vm_root, vm_manifest, 1) != 0);
                int missing_fail = (remove_package(app_id, vm_root) == 0 &&
                                    verify_manifest(vm_root, vm_manifest, 1) != 0);
                /* heap-backed PATH_MAX buffers: vm_missing_path */
                int precheck_json_fail = (snprintf(vm_missing_path, sizeof(vm_missing_path),
                                                   "%s/no_such_manifest.json", tmp_dir) < (int)sizeof(vm_missing_path) &&
                                          verify_manifest(vm_root, vm_missing_path, 1) == 1);
                if (clean_txt && clean_json && extra_fail && tamper_fail && missing_fail && precheck_json_fail) {
                    r_verify_manifest = 0;
                }
            }
        }
    }

    /* Diff-manifest test: identical manifests vs added/removed/changed/unchanged + invalid manifest error */
    int r_diff_manifest = -1;
    {
        /* heap-backed PATH_MAX buffers: dm_old, dm_new, dm_bad */
        if (snprintf(dm_old, sizeof(dm_old), "%s/diff_old.json", tmp_dir) < (int)sizeof(dm_old) &&
            snprintf(dm_new, sizeof(dm_new), "%s/diff_new.json", tmp_dir) < (int)sizeof(dm_new) &&
            snprintf(dm_bad, sizeof(dm_bad), "%s/diff_bad.json", tmp_dir) < (int)sizeof(dm_bad)) {
            const char *m_old =
                "{\"version\":\"0.1.0-alpha\",\"count\":3,\"packages\":["
                "{\"app_id\":\"org.kiraos.keep\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},"
                "{\"app_id\":\"org.kiraos.remove\",\"sha256\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"},"
                "{\"app_id\":\"org.kiraos.update\",\"sha256\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"}"
                "]}\n";
            const char *m_new =
                "{\"version\":\"0.1.0-alpha\",\"count\":3,\"packages\":["
                "{\"app_id\":\"org.kiraos.add\",\"sha256\":\"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\"},"
                "{\"app_id\":\"org.kiraos.keep\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"},"
                "{\"app_id\":\"org.kiraos.update\",\"sha256\":\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"}"
                "]}\n";
            const char *m_bad = "{not valid json";
            int wrote_dm = 0;
            FILE *f1 = fopen(dm_old, "wbe");
            FILE *f2 = fopen(dm_new, "wbe");
            FILE *f3 = fopen(dm_bad, "wbe");
            if (f1 && f2 && f3) {
                size_t l1 = strlen(m_old), l2 = strlen(m_new), l3 = strlen(m_bad);
                if (fwrite(m_old, 1, l1, f1) == l1 &&
                    fwrite(m_new, 1, l2, f2) == l2 &&
                    fwrite(m_bad, 1, l3, f3) == l3) {
                    wrote_dm = 1;
                }
            }
            if (f1 && fclose(f1) != 0) wrote_dm = 0;
            if (f2 && fclose(f2) != 0) wrote_dm = 0;
            if (f3 && fclose(f3) != 0) wrote_dm = 0;
            if (wrote_dm) {
                kira_manifest_diff_t d_same = {0};
                kira_manifest_diff_t d_chg = {0};
                int ok_same_txt = (diff_manifest_ex(dm_old, dm_old, 0, &d_same) == 0 &&
                                   d_same.added == 0U && d_same.removed == 0U &&
                                   d_same.changed == 0U && d_same.unchanged == 3U &&
                                   d_same.identical == 1);
                int ok_same_json = (diff_manifest(dm_old, dm_old, 1) == 0);
                int ok_chg_json = (diff_manifest_ex(dm_old, dm_new, 1, &d_chg) == 0 &&
                                   d_chg.added == 1U && d_chg.removed == 1U &&
                                   d_chg.changed == 1U && d_chg.unchanged == 1U &&
                                   d_chg.identical == 0);
                int ok_chg_txt = (diff_manifest(dm_old, dm_new, 0) == 0);
                int ok_bad = (diff_manifest(dm_old, dm_bad, 1) == 1);
                if (ok_same_txt && ok_same_json && ok_chg_json && ok_chg_txt && ok_bad) {
                    r_diff_manifest = 0;
                }
            }
        }
    }

    /* PKG-W8-1: parse_manifest_json count cross-check (matching/omitted PASS; mismatch/malformed/dup FAIL) */
    int r_pkg_w8_1 = -1;
    {
        const char *m_ok_after =
            "{\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}],\"count\":1}";
        const char *m_ok_omit =
            "{\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        const char *m_bad_mismatch =
            "{\"count\":2,\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        const char *m_bad_neg =
            "{\"count\":-1,\"packages\":[]}";
        const char *m_bad_float =
            "{\"count\":1.5,\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        const char *m_bad_str =
            "{\"count\":\"1\",\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        const char *m_bad_lead0 =
            "{\"count\":01,\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        const char *m_bad_dup =
            "{\"count\":1,\"count\":1,\"packages\":[{\"app_id\":\"org.kiraos.one\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";

        kira_manifest_req_t *r1 = NULL, *r2 = NULL, *rb = NULL;
        size_t c1 = 0, c2 = 0, cb = 0;
        int ok_after = (parse_manifest_json(m_ok_after, strlen(m_ok_after), &r1, &c1) == 0 && c1 == 1U);
        int ok_omit  = (parse_manifest_json(m_ok_omit, strlen(m_ok_omit), &r2, &c2) == 0 && c2 == 1U);
        int rej_mis  = (parse_manifest_json(m_bad_mismatch, strlen(m_bad_mismatch), &rb, &cb) != 0);
        int rej_neg  = (parse_manifest_json(m_bad_neg, strlen(m_bad_neg), &rb, &cb) != 0);
        int rej_flt  = (parse_manifest_json(m_bad_float, strlen(m_bad_float), &rb, &cb) != 0);
        int rej_str  = (parse_manifest_json(m_bad_str, strlen(m_bad_str), &rb, &cb) != 0);
        int rej_l0   = (parse_manifest_json(m_bad_lead0, strlen(m_bad_lead0), &rb, &cb) != 0);
        int rej_dup  = (parse_manifest_json(m_bad_dup, strlen(m_bad_dup), &rb, &cb) != 0);
        free(r1);
        free(r2);
        if (ok_after && ok_omit && rej_mis && rej_neg && rej_flt && rej_str && rej_l0 && rej_dup) {
            r_pkg_w8_1 = 0;
        }
    }

    /* Audit-store deep integrity & permission test: clean store PASS; symlink root, world-writable root,
     * tampered payload.bin, missing/tampered payload.sha256, and CAS objects/ symlink, world-writable,
     * and 1-byte tamper all FAIL */
    int r_audit_store = -1;
    if (r_pack == 0) {
        /* heap-backed PATH_MAX buffers: as_root, as_sym, as_empty */
        /* heap-backed PATH_MAX buffers: as_payload, as_sha */
        /* heap-backed PATH_MAX buffers: as_cas_obj, as_cas_sym */
        static const char cas_blob_data[] = "kira-pkg-cas-object-integrity-selftest-v1\n";
        uint8_t cas_digest[KIRA_SHA256_DIGEST_SIZE];
        char cas_hex[KIRA_SHA256_HEX_SIZE];
        kira_sha256((const uint8_t *)cas_blob_data, sizeof(cas_blob_data) - 1U, cas_digest);
        kira_sha256_hex(cas_digest, cas_hex);
        if (snprintf(as_root, sizeof(as_root), "%s/as_store", tmp_dir) < (int)sizeof(as_root) &&
            snprintf(as_sym, sizeof(as_sym), "%s/as_store_sym", tmp_dir) < (int)sizeof(as_sym) &&
            snprintf(as_empty, sizeof(as_empty), "%s/as_empty", tmp_dir) < (int)sizeof(as_empty) &&
            snprintf(as_payload, sizeof(as_payload), "%s/as_store/active/%s/payload.bin", tmp_dir, app_id) < (int)sizeof(as_payload) &&
            snprintf(as_sha, sizeof(as_sha), "%s/as_store/active/%s/payload.sha256", tmp_dir, app_id) < (int)sizeof(as_sha) &&
            snprintf(as_cas_obj, sizeof(as_cas_obj), "%s/as_store/objects/%s", tmp_dir, cas_hex) < (int)sizeof(as_cas_obj) &&
            snprintf(as_cas_sym, sizeof(as_cas_sym), "%s/as_store/objects/evil_cas_sym", tmp_dir) < (int)sizeof(as_cas_sym) &&
            mkdir_p(as_empty, 0755) == 0 &&
            install_bundle(pkg_v1, as_root, NULL) == 0 &&
            write_file_with_mode(as_cas_obj, cas_blob_data, sizeof(cas_blob_data) - 1U, 0644, 1) == 0 &&
            symlink(as_root, as_sym) == 0) {
            int ok_empty = (audit_store_deep(as_empty, 1) == 0);
            int ok_clean_txt = (audit_store_deep(as_root, 0) == 0);
            int ok_clean_json = (audit_store_deep(as_root, 1) == 0);
            int bad_sym = (audit_store_deep(as_sym, 1) != 0);

            int bad_ww = 0;
            if (chmod(as_root, 0777) == 0) {
                bad_ww = (audit_store_deep(as_root, 1) != 0);
                (void)chmod(as_root, 0755);
            }

            int bad_tamper = 0;
            if (flip_bit_at_offset(as_payload, 0) == 0) {
                bad_tamper = (audit_store_deep(as_root, 1) != 0);
                (void)flip_bit_at_offset(as_payload, 0);
            }

            /* CAS objects/ integrity: 1-byte tamper, world-writable object, and symlink inside objects/ */
            int bad_cas_tamper = 0;
            if (flip_bit_at_offset(as_cas_obj, 0) == 0) {
                bad_cas_tamper = (audit_store_deep(as_root, 1) != 0);
                (void)flip_bit_at_offset(as_cas_obj, 0);
            }

            int bad_cas_ww = 0;
            if (chmod(as_cas_obj, 0666) == 0) {
                bad_cas_ww = (audit_store_deep(as_root, 1) != 0);
                (void)chmod(as_cas_obj, 0644);
            }

            int bad_cas_sym = (symlink(as_cas_obj, as_cas_sym) == 0 &&
                               audit_store_deep(as_root, 1) != 0);
            (void)unlink(as_cas_sym);

            int ok_cas_restored = (audit_store_deep(as_root, 1) == 0);

            int bad_missing_sha = (unlink(as_sha) == 0 && audit_store_deep(as_root, 1) != 0);

            if (ok_empty && ok_clean_txt && ok_clean_json && bad_sym &&
                bad_ww && bad_tamper && bad_cas_tamper && bad_cas_ww &&
                bad_cas_sym && ok_cas_restored && bad_missing_sha) {
                r_audit_store = 0;
            }
        }
    }

    /* list-keys & AI-W10-2 mkdir_p symlink rejection selftest */
    int r_list_keys = -1;
    {
        /* heap-backed PATH_MAX buffers: lk_root, lk_keys, lk_sym_root, lk_sym_keys */
        /* heap-backed PATH_MAX buffers: lk_sym_pub, lk_empty, lk_mkp_sym, lk_mkp_sub */
        if (snprintf(lk_root, sizeof(lk_root), "%s/lk_store", tmp_dir) < (int)sizeof(lk_root) &&
            snprintf(lk_keys, sizeof(lk_keys), "%s/lk_store/keys", tmp_dir) < (int)sizeof(lk_keys) &&
            snprintf(lk_sym_root, sizeof(lk_sym_root), "%s/lk_sym_store", tmp_dir) < (int)sizeof(lk_sym_root) &&
            snprintf(lk_sym_keys, sizeof(lk_sym_keys), "%s/lk_sym_store/keys", tmp_dir) < (int)sizeof(lk_sym_keys) &&
            snprintf(lk_sym_pub, sizeof(lk_sym_pub), "%s/lk_store/keys/evil.pub", tmp_dir) < (int)sizeof(lk_sym_pub) &&
            snprintf(lk_empty, sizeof(lk_empty), "%s/lk_empty", tmp_dir) < (int)sizeof(lk_empty) &&
            snprintf(lk_mkp_sym, sizeof(lk_mkp_sym), "%s/lk_mkp_sym", tmp_dir) < (int)sizeof(lk_mkp_sym) &&
            snprintf(lk_mkp_sub, sizeof(lk_mkp_sub), "%s/lk_mkp_sym/nested", tmp_dir) < (int)sizeof(lk_mkp_sub) &&
            mkdir_p(lk_root, 0755) == 0 &&
            mkdir_p(lk_empty, 0755) == 0 &&
            mkdir_p(lk_sym_root, 0755) == 0 &&
            keygen_pair(lk_keys) == 0 &&
            symlink(lk_keys, lk_sym_keys) == 0 &&
            symlink(lk_empty, lk_mkp_sym) == 0) {
            size_t cnt_empty = 99U, cnt_txt = 0U, cnt_json = 0U;
            int ok_empty = (list_keys_store_ex(lk_empty, 1, &cnt_empty) == 0 && cnt_empty == 0U);
            int ok_txt = (list_keys_store_ex(lk_root, 0, &cnt_txt) == 0 && cnt_txt == 1U);
            int ok_json = (list_keys_store_ex(lk_root, 1, &cnt_json) == 0 && cnt_json == 1U);
            int bad_sym_dir = (list_keys_store(lk_sym_root, 1) != 0);
            int bad_mkp_sym = (mkdir_p(lk_mkp_sub, 0755) != 0);
            int bad_sym_pub = (symlink("/etc/hostname", lk_sym_pub) == 0 &&
                               list_keys_store(lk_root, 1) != 0);
            (void)unlink(lk_sym_pub);
            if (ok_empty && ok_txt && ok_json && bad_sym_dir && bad_mkp_sym && bad_sym_pub) {
                r_list_keys = 0;
            }
        }
    }

    /* Offline bundle verification --json parity + inline hex key + O_NOFOLLOW + 1-byte tamper selftest */
    int r_verify_json = -1;
    if (r_keygen == 0 && r_pin_match == 0) {
        uint8_t pk_bytes[KIRA_ED25519_PUBLIC_KEY_SIZE];
        char pk_hex[KIRA_SHA256_HEX_SIZE];
        char bad_pk_hex[KIRA_SHA256_HEX_SIZE];
        /* heap-backed PATH_MAX buffers: vj_sym */
        if (read_exact_key_file(key_a_pub, pk_bytes, sizeof(pk_bytes)) == 0 &&
            snprintf(vj_sym, sizeof(vj_sym), "%s/pkg_pinned_sym.kira", tmp_dir) < (int)sizeof(vj_sym) &&
            symlink(pkg_pinned, vj_sym) == 0) {
            kira_sha256_hex(pk_bytes, pk_hex);
            memcpy(bad_pk_hex, pk_hex, sizeof(bad_pk_hex));
            bad_pk_hex[0] = (bad_pk_hex[0] == '0') ? '1' : '0';

            int ok_hex = 0, ok_file = 0, ok_tamper = 0, ok_sym = 0, ok_badkey = 0;

            /* 1. Valid signed bundle with inline 64-hex pubkey -> JSON ok:true */
            char *jbuf = NULL;
            size_t jlen = 0;
            FILE *ms = open_memstream(&jbuf, &jlen);
            if (ms) {
                int rc_ok = verify_bundle_to_stream(pkg_pinned, pk_hex, 1, ms);
                (void)fclose(ms);
                if (rc_ok == 0 && jbuf &&
                    strstr(jbuf, "\"version\":\"0.1.0-alpha\"") != NULL &&
                    strstr(jbuf, "\"ok\":true") != NULL &&
                    strstr(jbuf, "\"app_id\":\"org.kiraos.universal.hub\"") != NULL &&
                    strstr(jbuf, "\"signature_valid\":true") != NULL &&
                    strstr(jbuf, "\"pubkey_pinned\":true") != NULL &&
                    strstr(jbuf, "\"sha256\":\"") != NULL) {
                    ok_hex = 1;
                }
                free(jbuf);
            }

            /* 2. Valid signed bundle with key file -> JSON ok:true */
            jbuf = NULL;
            jlen = 0;
            ms = open_memstream(&jbuf, &jlen);
            if (ms) {
                int rc_ok = verify_bundle_to_stream(pkg_pinned, key_a_pub, 1, ms);
                (void)fclose(ms);
                if (rc_ok == 0 && jbuf &&
                    strstr(jbuf, "\"ok\":true") != NULL &&
                    strstr(jbuf, "\"signature_valid\":true") != NULL) {
                    ok_file = 1;
                }
                free(jbuf);
            }

            /* 3. 1-byte tampered bundle (payload byte flip) -> fails cleanly with JSON ok:false */
            if (flip_bit_at_offset(pkg_pinned, (long)sizeof(kira_pkg_hdr_t)) == 0) {
                jbuf = NULL;
                jlen = 0;
                ms = open_memstream(&jbuf, &jlen);
                if (ms) {
                    int rc_bad = verify_bundle_to_stream(pkg_pinned, pk_hex, 1, ms);
                    (void)fclose(ms);
                    if (rc_bad != 0 && jbuf &&
                        strstr(jbuf, "\"version\":\"0.1.0-alpha\"") != NULL &&
                        strstr(jbuf, "\"ok\":false") != NULL &&
                        strstr(jbuf, "\"signature_valid\":false") != NULL &&
                        strstr(jbuf, "\"app_id\":null") != NULL &&
                        strstr(jbuf, "\"sha256\":null") != NULL) {
                        ok_tamper = 1;
                    }
                    free(jbuf);
                }
                (void)flip_bit_at_offset(pkg_pinned, (long)sizeof(kira_pkg_hdr_t));
            }

            /* 4. Symlink bundle rejected via O_NOFOLLOW -> fails cleanly with JSON ok:false */
            jbuf = NULL;
            jlen = 0;
            ms = open_memstream(&jbuf, &jlen);
            if (ms) {
                int rc_sym = verify_bundle_to_stream(vj_sym, pk_hex, 1, ms);
                (void)fclose(ms);
                if (rc_sym != 0 && jbuf &&
                    strstr(jbuf, "\"ok\":false") != NULL &&
                    strstr(jbuf, "\"signature_valid\":false") != NULL) {
                    ok_sym = 1;
                }
                free(jbuf);
            }
            (void)unlink(vj_sym);

            /* 5. Wrong inline hex pubkey -> fails cleanly with JSON ok:false */
            jbuf = NULL;
            jlen = 0;
            ms = open_memstream(&jbuf, &jlen);
            if (ms) {
                int rc_bk = verify_bundle_to_stream(pkg_pinned, bad_pk_hex, 1, ms);
                (void)fclose(ms);
                if (rc_bk != 0 && jbuf &&
                    strstr(jbuf, "\"ok\":false") != NULL &&
                    strstr(jbuf, "\"signature_valid\":false") != NULL) {
                    ok_badkey = 1;
                }
                free(jbuf);
            }

            if (ok_hex && ok_file && ok_tamper && ok_sym && ok_badkey) {
                r_verify_json = 0;
                printf("[kira-pkg] Offline verify --json parity verified (hex+file key, 1-byte tamper, O_NOFOLLOW)\n");
            }
        }
    }

    /* Rollback symlink/payload pre-check hardening selftest */
    int r_rollback_hardening = -1;
    if (r_pack == 0) {
        /* heap-backed PATH_MAX buffers: rb_store, rb_outside, rb_outside_payload */
        /* heap-backed PATH_MAX buffers: rb_active_payload, rb_prev_link, rb_prev_dir */
        /* heap-backed PATH_MAX buffers: rb_sym_slot, rb_sym_target */
        /* heap-backed PATH_MAX buffers: rb_orig_prev, rb_orig_slot_dir, rb_orig_payload */
        if (snprintf(rb_store, sizeof(rb_store), "%s/rb_hard_store", tmp_dir) < (int)sizeof(rb_store) &&
            snprintf(rb_outside, sizeof(rb_outside), "%s/rb_outside", tmp_dir) < (int)sizeof(rb_outside) &&
            snprintf(rb_outside_payload, sizeof(rb_outside_payload), "%s/rb_outside/payload.bin", tmp_dir) < (int)sizeof(rb_outside_payload) &&
            snprintf(rb_active_payload, sizeof(rb_active_payload), "%s/rb_hard_store/active/%s/payload.bin", tmp_dir, app_id) < (int)sizeof(rb_active_payload) &&
            snprintf(rb_prev_link, sizeof(rb_prev_link), "%s/rb_hard_store/prev/%s", tmp_dir, app_id) < (int)sizeof(rb_prev_link) &&
            snprintf(rb_prev_dir, sizeof(rb_prev_dir), "%s/rb_hard_store/prev", tmp_dir) < (int)sizeof(rb_prev_dir) &&
            snprintf(rb_sym_slot, sizeof(rb_sym_slot), "%s/rb_hard_store/slots/%s/slot_sym_escape", tmp_dir, app_id) < (int)sizeof(rb_sym_slot) &&
            snprintf(rb_sym_target, sizeof(rb_sym_target), "../slots/%s/slot_sym_escape", app_id) < (int)sizeof(rb_sym_target) &&
            mkdir_p(rb_outside, 0755) == 0 &&
            write_file_atomic_or_unlink(rb_outside_payload, payload_v1, len_v1) == 0 &&
            install_bundle(pkg_v1, rb_store, NULL) == 0 &&
            install_bundle(pkg_v2, rb_store, NULL) == 0 &&
            verify_file_matches(rb_active_payload, payload_v2, len_v2) == 0) {
            ssize_t rbl = readlink(rb_prev_link, rb_orig_prev, sizeof(rb_orig_prev) - 1U);
            if (rbl > 0 && (size_t)rbl < sizeof(rb_orig_prev) - 1U) {
                rb_orig_prev[rbl] = '\0';
                if (snprintf(rb_orig_slot_dir, sizeof(rb_orig_slot_dir), "%s/%s", rb_prev_dir, rb_orig_prev) < (int)sizeof(rb_orig_slot_dir) &&
                    snprintf(rb_orig_payload, sizeof(rb_orig_payload), "%s/payload.bin", rb_orig_slot_dir) < (int)sizeof(rb_orig_payload) &&
                    symlink(rb_outside, rb_sym_slot) == 0) {
                    int ok_sym_slot = 0, ok_outside = 0, ok_sym_payload = 0, ok_missing_payload = 0, ok_dir_payload = 0, ok_restored = 0;

                    /* 1. Symlinked slot target inside slots/<app_id>/ must be rejected by lstat() */
                    if (atomic_symlink_swap(rb_prev_dir, app_id, rb_sym_target) == 0 &&
                        rollback_package(app_id, rb_store) != 0 &&
                        verify_file_matches(rb_active_payload, payload_v2, len_v2) == 0) {
                        ok_sym_slot = 1;
                    }

                    /* 2. Direct outside-directory target must be rejected */
                    if (atomic_symlink_swap(rb_prev_dir, app_id, rb_outside) == 0 &&
                        rollback_package(app_id, rb_store) != 0 &&
                        verify_file_matches(rb_active_payload, payload_v2, len_v2) == 0) {
                        ok_outside = 1;
                    }

                    /* Restore prev link to real v1 slot */
                    if (atomic_symlink_swap(rb_prev_dir, app_id, rb_orig_prev) == 0) {
                        /* 3. Symlinked payload.bin inside real prev slot must be rejected by O_NOFOLLOW */
                        if (unlink(rb_orig_payload) == 0 &&
                            symlink(in_v1, rb_orig_payload) == 0 &&
                            rollback_package(app_id, rb_store) != 0 &&
                            verify_file_matches(rb_active_payload, payload_v2, len_v2) == 0) {
                            ok_sym_payload = 1;
                        }

                        /* 4. Missing payload.bin must be rejected */
                        if (unlink(rb_orig_payload) == 0 &&
                            rollback_package(app_id, rb_store) != 0 &&
                            verify_file_matches(rb_active_payload, payload_v2, len_v2) == 0) {
                            ok_missing_payload = 1;
                        }

                        /* 5. Non-regular (directory) payload.bin must be rejected by fstat(S_ISREG) */
                        if (mkdir(rb_orig_payload, 0755) == 0 &&
                            rollback_package(app_id, rb_store) != 0 &&
                            verify_file_matches(rb_active_payload, payload_v2, len_v2) == 0 &&
                            rmdir(rb_orig_payload) == 0) {
                            ok_dir_payload = 1;
                        }

                        /* 6. Restored regular non-symlink payload.bin allows rollback to succeed */
                        if (write_file_atomic_or_unlink(rb_orig_payload, payload_v1, len_v1) == 0 &&
                            rollback_package(app_id, rb_store) == 0 &&
                            verify_file_matches(rb_active_payload, payload_v1, len_v1) == 0) {
                            ok_restored = 1;
                        }
                    }

                    if (ok_sym_slot && ok_outside && ok_sym_payload &&
                        ok_missing_payload && ok_dir_payload && ok_restored) {
                        r_rollback_hardening = 0;
                        printf("[kira-pkg] Rollback symlink/payload pre-check hardening verified (lstat dir + O_NOFOLLOW/S_ISREG payload.bin)\n");
                    }
                }
            }
        }
    }

    /* Signing key hygiene (O_NOFOLLOW, S_ISREG, mode & 0077 == 0) & volatile pkg_memzero selftest */
    int r_key_hygiene = -1;
    if (r_keygen == 0) {
        uint8_t secret_buf[KIRA_ED25519_SEED_SIZE];
        int ok_memzero = 0, ok_sym = 0, ok_dir = 0, ok_grp = 0, ok_world = 0, ok_tight = 0;

        memset(secret_buf, 0xA5, sizeof(secret_buf));
        pkg_memzero(secret_buf, sizeof(secret_buf));
        ok_memzero = 1;
        for (size_t i = 0; i < sizeof(secret_buf); i++) {
            if (secret_buf[i] != 0U) {
                ok_memzero = 0;
                break;
            }
        }

        /* heap-backed PATH_MAX buffers: sym_priv, loose_priv, pkg_hygiene */
        if (ok_memzero &&
            snprintf(sym_priv, sizeof(sym_priv), "%s/sym_priv.key", tmp_dir) < (int)sizeof(sym_priv) &&
            snprintf(loose_priv, sizeof(loose_priv), "%s/loose_priv.key", tmp_dir) < (int)sizeof(loose_priv) &&
            snprintf(pkg_hygiene, sizeof(pkg_hygiene), "%s/hygiene.kira", tmp_dir) < (int)sizeof(pkg_hygiene) &&
            read_private_key_file(key_a_priv, secret_buf, sizeof(secret_buf)) == 0) {
            /* 1. Symlink to 0600 private key must be rejected (O_NOFOLLOW) */
            if (symlink(key_a_priv, sym_priv) == 0 &&
                pack_bundle(app_id, in_v1, pkg_hygiene, sym_priv) != 0) {
                ok_sym = 1;
            }
            /* 2. Directory passed as private key must be rejected (S_ISREG) */
            if (pack_bundle(app_id, in_v1, pkg_hygiene, keys_a_dir) != 0) {
                ok_dir = 1;
            }
            /* 3. Group-readable (0640) and world-readable (0644) private keys must be rejected */
            if (write_file_with_mode(loose_priv, secret_buf, sizeof(secret_buf), 0600, 1) == 0) {
                if (chmod(loose_priv, 0640) == 0 &&
                    pack_bundle(app_id, in_v1, pkg_hygiene, loose_priv) != 0) {
                    ok_grp = 1;
                }
                if (chmod(loose_priv, 0644) == 0 &&
                    pack_bundle(app_id, in_v1, pkg_hygiene, loose_priv) != 0) {
                    ok_world = 1;
                }
                /* 4. Tightening back to 0600 allows pack_bundle to succeed */
                if (chmod(loose_priv, 0600) == 0 &&
                    pack_bundle(app_id, in_v1, pkg_hygiene, loose_priv) == 0 &&
                    verify_bundle(pkg_hygiene, key_a_pub) == 0) {
                    ok_tight = 1;
                }
            }
            pkg_memzero(secret_buf, sizeof(secret_buf));
        }

        if (ok_memzero && ok_sym && ok_dir && ok_grp && ok_world && ok_tight) {
            r_key_hygiene = 0;
            printf("[kira-pkg] Signing key hygiene verified (O_NOFOLLOW + S_ISREG + reject mode&0077 + volatile pkg_memzero)\n");
        }
    }

    /* RFC-W17-T1-B: inspect-cert (X.509 PEM/DER + OpenSSH Ed25519 cert + O_NOFOLLOW + invalid) selftest */
    int r_inspect_cert = -1;
    {
        static const char k_test_pem[] =
            "-----BEGIN CERTIFICATE-----\n"
            "MIICMTCCARkCCQCA8eLTxLWmlzANBgkqhkiG9w0BAQsFADBAMQswCQYDVQQGEwJJ\n"
            "TjEaMBgGA1UECgwRS2lyYU9TIEZvdW5kYXRpb24xFTATBgNVBAMMDGtpcmFvcy5s\n"
            "b2NhbDAgFw0yNjEyMDYxMjMwNTBaGA8yMDU3MDExNzEyMzA1MFowPjELMAkGA1UE\n"
            "BhMCSU4xFDASBgNVBAoMC0tpcmFPUyBFZGdlMRkwFwYDVQQDDBBhcGkua2lyYW9z\n"
            "LmxvY2FsMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwpO5rmV1JIJAuyE18p7a\n"
            "eCg3xdlRJtXhM7VjhFUhuKBVjS3ZRYHTfIMf2qkCSNb4UDn3VtlbgfCfq8oovfE9\n"
            "ODANBgkqhkiG9w0BAQsFAAOCAQEAsOvpJQaJ7xvgGLc99ZpAXogkh4DVcCH4QvIx\n"
            "b0WIpU1aqUmEY5iNgs/IHiCpqdDsMqmCqjhXWar58LFOUQwGLFwmbXZFhq0o+jkI\n"
            "k482O72o/9Mk/OfcdDeLhKFCo9TtJKLn8f7Ru04CKPsHIWF0m2TkwJw1tS0svGae\n"
            "Cu2kt6MXfh6CeHa7h7JH2/sSAuBtNyLfpjANX2S5D0DDX+a1FetYLoZGBqlxmy1D\n"
            "XOAflCQp7c1RUZ5eBv9BxY0xN4Uzgr4NXxs8h1nxuDUk9Q78XR7TxdvK6FYq4wC1\n"
            "xJItFs2tJiy3s2Wepvpl6aNX5R0WFzS6m67balwPsiI9URezEg==\n"
            "-----END CERTIFICATE-----\n";
        /* heap-backed PATH_MAX buffers: ic_pem, ic_der, ic_ssh, ic_sym, ic_bad */
        /* heap-backed der_bytes */
        size_t der_len = 0U;
        uint8_t ssh_wire[2048];
        size_t ssh_wire_len = 0U;

        kira_sshcert_t sc;
        kira_sshcert_init(&sc);
        memset(sc.nonce, 0x11, 32U);
        sc.nonce_len = 32U;
        memset(sc.pubkey, 0x22, KIRA_SSHCERT_ED25519_PK_LEN);
        sc.serial = 4242ULL;
        sc.cert_type = KIRA_SSHCERT_TYPE_USER;
        snprintf(sc.key_id, sizeof(sc.key_id), "kira-selftest-cert");
        snprintf(sc.principals[0], sizeof(sc.principals[0]), "kira");
        sc.principal_count = 1U;
        sc.valid_after = 1700000000ULL;
        sc.valid_before = 1900000000ULL;
        uint8_t ca_pk[KIRA_SSHCERT_ED25519_PK_LEN];
        uint8_t fake_sig[KIRA_SSHCERT_ED25519_SIG_LEN];
        memset(ca_pk, 0x33, sizeof(ca_pk));
        memset(fake_sig, 0x44, sizeof(fake_sig));

        if (snprintf(ic_pem, sizeof(ic_pem), "%s/cert.pem", tmp_dir) < (int)sizeof(ic_pem) &&
            snprintf(ic_der, sizeof(ic_der), "%s/cert.der", tmp_dir) < (int)sizeof(ic_der) &&
            snprintf(ic_ssh, sizeof(ic_ssh), "%s/cert.ssh", tmp_dir) < (int)sizeof(ic_ssh) &&
            snprintf(ic_sym, sizeof(ic_sym), "%s/cert_sym.pem", tmp_dir) < (int)sizeof(ic_sym) &&
            snprintf(ic_bad, sizeof(ic_bad), "%s/cert.bad", tmp_dir) < (int)sizeof(ic_bad) &&
            kira_x509_pem_to_der(k_test_pem, sizeof(k_test_pem) - 1U, der_bytes, sizeof(der_bytes), &der_len) == KIRA_X509_OK &&
            kira_sshcert_build_ed25519_sigkey(ca_pk, sc.signature_key, sizeof(sc.signature_key), &sc.signature_key_len) == KIRA_SSHCERT_OK &&
            kira_sshcert_build_signature_blob("ssh-ed25519", fake_sig, sizeof(fake_sig), sc.signature, sizeof(sc.signature), &sc.signature_len) == KIRA_SSHCERT_OK &&
            kira_sshcert_encode(&sc, ssh_wire, sizeof(ssh_wire), &ssh_wire_len) == KIRA_SSHCERT_OK &&
            write_file_atomic_or_unlink(ic_pem, k_test_pem, sizeof(k_test_pem) - 1U) == 0 &&
            write_file_atomic_or_unlink(ic_der, der_bytes, der_len) == 0 &&
            write_file_atomic_or_unlink(ic_ssh, ssh_wire, ssh_wire_len) == 0 &&
            write_file_atomic_or_unlink(ic_bad, "not-a-valid-cert", 16U) == 0 &&
            symlink(ic_pem, ic_sym) == 0) {
            int ok_pem = 0, ok_der = 0, ok_ssh = 0, ok_sym = 0, ok_bad = 0;

            char *obuf = NULL;
            size_t olen = 0U;
            FILE *ms = open_memstream(&obuf, &olen);
            if (ms) {
                int rc = inspect_cert_to_stream(ic_pem, NULL, 1, ms);
                (void)fclose(ms);
                if (rc == 0 && obuf &&
                    strstr(obuf, "\"version\":\"0.1.0-alpha\"") != NULL &&
                    strstr(obuf, "\"ok\":true") != NULL &&
                    strstr(obuf, "\"format\":\"x509\"") != NULL &&
                    strstr(obuf, "\"subject_cn\":\"api.kiraos.local\"") != NULL) {
                    ok_pem = 1;
                }
                free(obuf);
            }

            obuf = NULL; olen = 0U;
            ms = open_memstream(&obuf, &olen);
            if (ms) {
                int rc = inspect_cert_to_stream(ic_der, "x509", 1, ms);
                (void)fclose(ms);
                if (rc == 0 && obuf &&
                    strstr(obuf, "\"ok\":true") != NULL &&
                    strstr(obuf, "\"format\":\"x509\"") != NULL &&
                    strstr(obuf, "\"encoding\":\"der\"") != NULL) {
                    ok_der = 1;
                }
                free(obuf);
            }

            obuf = NULL; olen = 0U;
            ms = open_memstream(&obuf, &olen);
            if (ms) {
                int rc = inspect_cert_to_stream(ic_ssh, NULL, 1, ms);
                (void)fclose(ms);
                if (rc == 0 && obuf &&
                    strstr(obuf, "\"version\":\"0.1.0-alpha\"") != NULL &&
                    strstr(obuf, "\"ok\":true") != NULL &&
                    strstr(obuf, "\"format\":\"ssh\"") != NULL &&
                    strstr(obuf, "\"cert_type\":\"user\"") != NULL &&
                    strstr(obuf, "\"key_id\":\"kira-selftest-cert\"") != NULL) {
                    ok_ssh = 1;
                }
                free(obuf);
            }

            obuf = NULL; olen = 0U;
            ms = open_memstream(&obuf, &olen);
            if (ms) {
                int rc = inspect_cert_to_stream(ic_sym, NULL, 1, ms);
                (void)fclose(ms);
                if (rc != 0 && obuf && strstr(obuf, "\"ok\":false") != NULL) {
                    ok_sym = 1;
                }
                free(obuf);
            }

            obuf = NULL; olen = 0U;
            ms = open_memstream(&obuf, &olen);
            if (ms) {
                int rc = inspect_cert_to_stream(ic_bad, NULL, 1, ms);
                (void)fclose(ms);
                if (rc != 0 && obuf && strstr(obuf, "\"ok\":false") != NULL) {
                    ok_bad = 1;
                }
                free(obuf);
            }

            if (ok_pem && ok_der && ok_ssh && ok_sym && ok_bad) {
                r_inspect_cert = 0;
                printf("[kira-pkg] Live inspect-cert verified (X.509 PEM/DER + OpenSSH Ed25519 cert + O_NOFOLLOW + malformed reject)\n");
            }
        }
    }

    /* RFC-W21-T3-B: atomic_exchange_slots (RENAME_EXCHANGE A/B install + rollback)
     * & cas_enable_fsverity (EOPNOTSUPP-tolerant) selftest */
    int r_verity_exchange = -1;
    {
        /* heap-backed PATH_MAX buffers: vx_dir */
        /* heap-backed PATH_MAX buffers: vx_blob */
        if (snprintf(vx_dir, sizeof(vx_dir), "%s/verity_exchange", tmp_dir) < (int)sizeof(vx_dir) &&
            snprintf(vx_blob, sizeof(vx_blob), "%s/verity_exchange/cas_blob.bin", tmp_dir) < (int)sizeof(vx_blob) &&
            mkdir_p(vx_dir, 0755) == 0) {
            int ok_exchange = 0;
            int ok_verity = 0;

            int vx_dfd = open(vx_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (vx_dfd >= 0) {
                if (symlinkat("slot_v1", vx_dfd, "slot_active") == 0 &&
                    symlinkat("slot_v2", vx_dfd, "slot_staged") == 0) {
                    char buf_a[64], buf_s[64];
                    /* A/B install swap: active(v1) <-> staged(v2) */
                    if (atomic_exchange_slots(vx_dfd, "slot_active", "slot_staged") == 0) {
                        ssize_t la = readlinkat(vx_dfd, "slot_active", buf_a, sizeof(buf_a) - 1U);
                        ssize_t ls = readlinkat(vx_dfd, "slot_staged", buf_s, sizeof(buf_s) - 1U);
                        if (la > 0 && ls > 0) {
                            buf_a[la] = '\0';
                            buf_s[ls] = '\0';
                            if (strcmp(buf_a, "slot_v2") == 0 && strcmp(buf_s, "slot_v1") == 0) {
                                /* Rollback swap: active(v2) <-> staged(v1) */
                                if (atomic_exchange_slots(vx_dfd, "slot_active", "slot_staged") == 0) {
                                    la = readlinkat(vx_dfd, "slot_active", buf_a, sizeof(buf_a) - 1U);
                                    ls = readlinkat(vx_dfd, "slot_staged", buf_s, sizeof(buf_s) - 1U);
                                    if (la > 0 && ls > 0) {
                                        buf_a[la] = '\0';
                                        buf_s[ls] = '\0';
                                        if (strcmp(buf_a, "slot_v1") == 0 &&
                                            strcmp(buf_s, "slot_v2") == 0) {
                                            ok_exchange = 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                (void)close(vx_dfd);
            }

            static const char vx_payload[] = "kira-pkg-fsverity-cas-selftest-v1\n";
            if (write_file_with_mode(vx_blob, vx_payload, sizeof(vx_payload) - 1U, 0644, 1) == 0) {
                int vfd = open(vx_blob, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                if (vfd >= 0) {
                    uint8_t vdig[32];
                    int vrc = cas_enable_fsverity(vfd, vdig, false);
                    if (vrc == 0) {
                        /* fs-verity supported: require_verity=true must also succeed with same digest */
                        uint8_t vdig2[32];
                        if (cas_enable_fsverity(vfd, vdig2, true) == 0 &&
                            memcmp(vdig, vdig2, sizeof(vdig)) == 0) {
                            ok_verity = 1;
                        }
                    } else if (vrc == 1) {
                        /* EOPNOTSUPP/ENOTTY/EINVAL fallback: require_verity=true must fail */
                        if (cas_enable_fsverity(vfd, vdig, true) < 0) {
                            ok_verity = 1;
                        }
                    }
                    (void)close(vfd);
                }
            }

            if (ok_exchange && ok_verity) {
                r_verity_exchange = 0;
                printf("[kira-pkg] RFC-W21-T3-B verified (atomic_exchange_slots RENAME_EXCHANGE A/B + cas_enable_fsverity)\n");
            }
        }
    }

    /* Wave 20 path-hygiene (kira_pkg_is_safe_relpath) + manifest/pack O_NOFOLLOW selftest */
    int r_relpath_hardening = -1;
    {
        int rp_ok =
            !kira_pkg_is_safe_relpath(NULL) &&
            !kira_pkg_is_safe_relpath("") &&
            !kira_pkg_is_safe_relpath("/etc/passwd") &&
            !kira_pkg_is_safe_relpath("..") &&
            !kira_pkg_is_safe_relpath("../escape") &&
            !kira_pkg_is_safe_relpath("slots/../escape") &&
            !kira_pkg_is_safe_relpath("slots/..") &&
            !kira_pkg_is_safe_relpath("slots\\evil") &&
            !kira_pkg_is_safe_relpath("bad\nname") &&
            !kira_pkg_is_safe_relpath("bad\x01name") &&
            !kira_pkg_is_safe_relpath("bad\x7fname") &&
            kira_pkg_is_safe_relpath("org.kiraos.universal.hub") &&
            kira_pkg_is_safe_relpath("active/org.kiraos.universal.hub") &&
            kira_pkg_is_safe_relpath("slots/org.kiraos.universal.hub/slot_1_0");

        const char *m_bad_app =
            "{\"packages\":[{\"app_id\":\"../evil\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        const char *m_bad_slot =
            "{\"packages\":[{\"app_id\":\"org.kiraos.ok\",\"slot\":\"../escape\",\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}";
        kira_manifest_req_t *mr = NULL;
        size_t mc = 0U;
        int rej_m_app = (parse_manifest_json(m_bad_app, strlen(m_bad_app), &mr, &mc) != 0);
        int rej_m_slot = (parse_manifest_json(m_bad_slot, strlen(m_bad_slot), &mr, &mc) != 0);

        char *rb_buf = NULL;
        size_t rb_len = 0U;
        int rej_rel_man = (read_bounded_manifest_file("../evil.json", &rb_buf, &rb_len) != 0);

        /* heap-backed PATH_MAX buffers: sym_payload, sym_out */
        int rej_pack_sym = 0;
        if (snprintf(sym_payload, sizeof(sym_payload), "%s/sym_payload.bin", tmp_dir) < (int)sizeof(sym_payload) &&
            snprintf(sym_out, sizeof(sym_out), "%s/sym_out.kira", tmp_dir) < (int)sizeof(sym_out) &&
            symlink(in_v1, sym_payload) == 0 &&
            pack_bundle(app_id, sym_payload, sym_out, NULL) != 0) {
            rej_pack_sym = 1;
        }

        if (rp_ok && rej_m_app && rej_m_slot && rej_rel_man && rej_pack_sym) {
            r_relpath_hardening = 0;
            printf("[kira-pkg] Path-hygiene (kira_pkg_is_safe_relpath) & O_NOFOLLOW hardening verified\n");
        }
    }

    int r_cleanup = rm_rf_dir(tmp_dir);
    int r_seccomp = run_live_sandbox_selftest();
    int r_txpkg = kira_txpkg_selftest();
    int r_net_iso = kira_net_iso_selftest();
    int r_reloccas = kira_rcas_selftest();
    if (r_txpkg == 0 && r_net_iso == 0) {
        printf("[kira-pkg] W24-T1 TXPKG+NETISO PASS\n");
    }
    if (r_reloccas == 0) {
        printf("[kira-pkg] RFC-W28-T1 RELOCCAS PASS (N53)\n");
    }

    if (r_pack == 0 && r_verify == 0 && r_info == 0 &&
        r_install_v1 == 0 && r_install_v2 == 0 && r_list == 0 && r_rollback == 0 &&
        r_keygen == 0 && r_pin_match == 0 && r_pin_mismatch == 0 && r_gc == 0 && r_remove == 0 &&
        r_hdr_tamper == 0 && r_payload_tamper == 0 && r_trailing_tamper == 0 &&
        r_depth_cap == 0 && r_flock == 0 && r_audit == 0 && r_manifest == 0 &&
        r_verify_manifest == 0 && r_diff_manifest == 0 &&
        r_pkg_w8_1 == 0 && r_audit_store == 0 && r_list_keys == 0 &&
        r_verify_json == 0 && r_rollback_hardening == 0 && r_key_hygiene == 0 &&
        r_inspect_cert == 0 && r_verity_exchange == 0 && r_relpath_hardening == 0 &&
        r_cleanup == 0 && r_seccomp == 0 && r_txpkg == 0 && r_net_iso == 0 && r_reloccas == 0) {
        printf("[kira-pkg] LIVE Linux kernel seccomp-BPF sandbox enforced (ptrace -> EPERM)\n");
        printf("[kira-pkg] SELFTEST PASS (v2 SHA-256 + Ed25519 keygen/pin/pack/verify/verify-json/info + atomic A/B install/list/rollback/gc/remove/audit/audit-store/list-keys/export-manifest/verify-manifest/diff-manifest + PKG-W8-1/AI-W10-2 + rollback symlink/payload pre-check + signing key hygiene + RFC-W21-T3-B fs-verity/RENAME_EXCHANGE + relpath/O_NOFOLLOW hardening + header/payload/trailing tamper rejection + live seccomp-BPF + W24-T1 TXPKG+NETISO)\n");
    if (kira_pkg_w39_selftest() != 0) { { sp_rc = 1; goto sp_out; } }
        { sp_rc = 0; goto sp_out; }
    }

    fprintf(stderr,
            "[kira-pkg] FAIL (pack=%d verify=%d info=%d inst_v1=%d inst_v2=%d list=%d rollback=%d "
            "keygen=%d pin_match=%d pin_mismatch=%d gc=%d remove=%d "
            "hdr_tamper=%d payload_tamper=%d trailing_tamper=%d depth_cap=%d flock=%d audit=%d manifest=%d verify_manifest=%d diff_manifest=%d pkg_w8_1=%d audit_store=%d list_keys=%d verify_json=%d rollback_hardening=%d key_hygiene=%d inspect_cert=%d verity_exchange=%d relpath_hardening=%d cleanup=%d seccomp=%d txpkg=%d net_iso=%d)\n",
            r_pack, r_verify, r_info, r_install_v1, r_install_v2, r_list, r_rollback,
            r_keygen, r_pin_match, r_pin_mismatch, r_gc, r_remove,
            r_hdr_tamper, r_payload_tamper, r_trailing_tamper, r_depth_cap, r_flock, r_audit, r_manifest, r_verify_manifest, r_diff_manifest, r_pkg_w8_1, r_audit_store, r_list_keys, r_verify_json, r_rollback_hardening, r_key_hygiene, r_inspect_cert, r_verity_exchange, r_relpath_hardening, r_cleanup, r_seccomp, r_txpkg, r_net_iso);
    { sp_rc = 1; goto sp_out; }
sp_out:
    #undef in_v1
    #undef in_v2
    #undef pkg_v1
    #undef pkg_v2
    #undef pkg_tamper
    #undef pkg_pinned
    #undef store_root
    #undef active_payload
    #undef active_link
    #undef prev_link
    #undef keys_a_dir
    #undef keys_b_dir
    #undef key_a_priv
    #undef key_a_pub
    #undef key_b_pub
    #undef keys_sym_dir
    #undef sym_victim
    #undef sym_key
    #undef keys_loose_dir
    #undef keys_sym_target
    #undef keys_sym_outdir
    #undef sym_read_pub
    #undef gc_outside
    #undef gc_sentinel
    #undef sym_app_entry
    #undef sym_slot_entry
    #undef stale_nested_dir
    #undef stale_nested_link
    #undef sym_store_root
    #undef sym_slots_root
    #undef deep_root
    #undef lpath
    #undef audit_root
    #undef audit_escape
    #undef audit_stray
    #undef audit_payload
    #undef audit_bad_id
    #undef audit_cross_active
    #undef audit_cross_prev
    #undef audit_active_link
    #undef audit_active_target
    #undef manifest_empty
    #undef manifest_root
    #undef manifest_escape
    #undef vm_root
    #undef vm_manifest
    #undef vm_payload
    #undef pkg_extra
    #undef vm_missing_path
    #undef dm_old
    #undef dm_new
    #undef dm_bad
    #undef as_root
    #undef as_sym
    #undef as_empty
    #undef as_payload
    #undef as_sha
    #undef as_cas_obj
    #undef as_cas_sym
    #undef lk_root
    #undef lk_keys
    #undef lk_sym_root
    #undef lk_sym_keys
    #undef lk_sym_pub
    #undef lk_empty
    #undef lk_mkp_sym
    #undef lk_mkp_sub
    #undef vj_sym
    #undef rb_store
    #undef rb_outside
    #undef rb_outside_payload
    #undef rb_active_payload
    #undef rb_prev_link
    #undef rb_prev_dir
    #undef rb_sym_slot
    #undef rb_sym_target
    #undef rb_orig_prev
    #undef rb_orig_slot_dir
    #undef rb_orig_payload
    #undef sym_priv
    #undef loose_priv
    #undef pkg_hygiene
    #undef ic_pem
    #undef ic_der
    #undef ic_ssh
    #undef ic_sym
    #undef ic_bad
    #undef vx_dir
    #undef vx_blob
    #undef sym_payload
    #undef sym_out
    #undef der_bytes
    free(sp);
    return sp_rc;
}

#define KIRA_NET_MANIFEST_MAX_BYTES 16384U

static int validate_net_manifest_file(const char *path) {
    if (!path || path[0] == '\0') {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: empty file path\n");
        return 1;
    }
    if (path[0] != '/' && !kira_pkg_is_safe_relpath(path)) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: unsafe relative path: %s\n", path);
        return 1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: cannot open %s: %s\n", path, strerror(errno));
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: not a regular file: %s\n", path);
        (void)close(fd);
        return 1;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > KIRA_NET_MANIFEST_MAX_BYTES) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: file exceeds 16 KiB limit: %s\n", path);
        (void)close(fd);
        return 1;
    }

    char *buf = (char *)calloc(1U, KIRA_NET_MANIFEST_MAX_BYTES + 1U);
    if (!buf) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: out of memory\n");
        (void)close(fd);
        return 1;
    }

    size_t total = 0U;
    while (total < KIRA_NET_MANIFEST_MAX_BYTES) {
        ssize_t n = read(fd, buf + total, KIRA_NET_MANIFEST_MAX_BYTES - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "[kira-pkg] --validate-net-manifest: read error on %s: %s\n", path, strerror(errno));
            free(buf);
            (void)close(fd);
            return 1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (total == KIRA_NET_MANIFEST_MAX_BYTES) {
        char extra = 0;
        ssize_t n_extra;
        do {
            n_extra = read(fd, &extra, 1U);
        } while (n_extra < 0 && errno == EINTR);
        if (n_extra != 0) {
            fprintf(stderr, "[kira-pkg] --validate-net-manifest: file exceeds 16 KiB limit: %s\n", path);
            free(buf);
            (void)close(fd);
            return 1;
        }
    }
    (void)close(fd);
    buf[total] = '\0';

    if (memchr(buf, '\0', total) != NULL) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: embedded NUL byte in %s\n", path);
        free(buf);
        return 1;
    }

    kira_net_policy_t policy;
    memset(&policy, 0, sizeof(policy));
    char err_buf[256];
    err_buf[0] = '\0';
    if (kira_net_iso_parse_manifest(buf, &policy, err_buf, sizeof(err_buf)) != 0) {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: %s\n",
                err_buf[0] != '\0' ? err_buf : "invalid [net] manifest");
        free(buf);
        return 1;
    }
    free(buf);

    char json_buf[8192];
    json_buf[0] = '\0';
    if (kira_net_iso_format_json(&policy, 0ULL, json_buf, sizeof(json_buf)) < 0 ||
        json_buf[0] == '\0') {
        fprintf(stderr, "[kira-pkg] --validate-net-manifest: failed to format policy JSON\n");
        return 1;
    }

    size_t jlen = strlen(json_buf);
    if (jlen > 0U && json_buf[jlen - 1U] == '\n') {
        fputs(json_buf, stdout);
    } else {
        printf("%s\n", json_buf);
    }
    return 0;
}

static void print_usage(void) {
    printf("kira-pkg v0.1.0-alpha — KiraOS Immutable .kira Bundle Manager\n"
           "Usage: kira-pkg --help | --selftest | --tx-selftest | --dlc-selftest |\n"
           "                --validate-net-manifest <file> | keygen <out_dir> |\n"
           "                pack|--pack <app_id> <in> <out.kira> [--key <priv_key_file>] |\n"
           "                verify|--verify|verify-bundle <file.kira> [--key|--pubkey <pubkey_hex_or_file>] [--json] |\n"
           "                info|--info|inspect <bundle.kira> [--json] [--key|--pubkey <pubkey_hex_or_file>] |\n"
           "                install <bundle.kira> <store_root> [--pubkey <pub_key_file>] |\n"
           "                rollback <app_id> <store_root> | remove <app_id> <store_root> | list <store_root> | gc <store_root> |\n"
           "                audit <store_root> [--json] | audit-store [--store <dir>] [--json] |\n"
           "                list-keys [--store <dir>] [--json] |\n"
           "                export-manifest <store_root> [--json] | verify-manifest <store_root> <manifest.json> [--json] |\n"
           "                diff-manifest <old.json> <new.json> [--json] |\n"
           "                inspect-cert <path> [--format x509|ssh] [--json]\n");
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage();
        return 0;
    }

    if (strcmp(argv[1], "keygen") == 0 || strcmp(argv[1], "--keygen") == 0) {
        if (argc < 3) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg keygen <out_dir>\n");
            return 1;
        }
        return (keygen_pair(argv[2]) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "pack") == 0 || strcmp(argv[1], "--pack") == 0) {
        const char *priv_key = NULL;
        const char *pos[3] = {NULL, NULL, NULL};
        int npos = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--key") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-pkg] --key requires a private key file path\n");
                    return 1;
                }
                priv_key = argv[++i];
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for pack: %s\n", argv[i]);
                return 1;
            } else if (npos < 3) {
                pos[npos++] = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for pack: %s\n", argv[i]);
                return 1;
            }
        }
        if (npos != 3) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg pack <app_id> <in> <out.kira> [--key <priv_key_file>]\n");
            return 1;
        }
        int rc = pack_bundle(pos[0], pos[1], pos[2], priv_key);
        printf("[kira-pkg] pack %s -> %s (%s)\n", pos[0], pos[2], rc == 0 ? "OK" : "ERR");
        return (rc == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "verify") == 0 || strcmp(argv[1], "--verify") == 0 ||
        strcmp(argv[1], "verify-bundle") == 0 || strcmp(argv[1], "--verify-bundle") == 0) {
        const char *pubkey = NULL;
        const char *bundle = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (strcmp(argv[i], "--key") == 0 || strcmp(argv[i], "--pubkey") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-pkg] %s requires a public key hex string or file path\n", argv[i]);
                    if (json_out) emit_verify_json_failure(stdout, "--key/--pubkey requires a public key hex string or file path");
                    return 1;
                }
                pubkey = argv[++i];
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for verify: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[160];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for verify: %s", argv[i]);
                    emit_verify_json_failure(stdout, errbuf);
                }
                return 1;
            } else if (!bundle) {
                bundle = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for verify: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[160];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for verify: %s", argv[i]);
                    emit_verify_json_failure(stdout, errbuf);
                }
                return 1;
            }
        }
        if (!bundle) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg verify|verify-bundle <file.kira> [--key|--pubkey <pubkey_hex_or_file>] [--json]\n");
            if (json_out) emit_verify_json_failure(stdout, "missing required argument: <file.kira>");
            return 1;
        }
        return (verify_bundle_ex(bundle, pubkey, json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "info") == 0 || strcmp(argv[1], "--info") == 0 ||
        strcmp(argv[1], "inspect") == 0 || strcmp(argv[1], "--inspect") == 0) {
        const char *pubkey = NULL;
        const char *bundle = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (strcmp(argv[i], "--key") == 0 || strcmp(argv[i], "--pubkey") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-pkg] %s requires a public key hex string or file path\n", argv[i]);
                    if (json_out) emit_verify_json_failure(stdout, "--key/--pubkey requires a public key hex string or file path");
                    return 1;
                }
                pubkey = argv[++i];
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for info: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[160];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for info: %s", argv[i]);
                    emit_verify_json_failure(stdout, errbuf);
                }
                return 1;
            } else if (!bundle) {
                bundle = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for info: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[160];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for info: %s", argv[i]);
                    emit_verify_json_failure(stdout, errbuf);
                }
                return 1;
            }
        }
        if (!bundle) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg info|inspect <bundle.kira> [--json] [--key|--pubkey <pubkey_hex_or_file>]\n");
            if (json_out) emit_verify_json_failure(stdout, "missing required argument: <bundle.kira>");
            return 1;
        }
        return (info_bundle(bundle, pubkey, json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "install") == 0 || strcmp(argv[1], "--install") == 0) {
        const char *pubkey = NULL;
        const char *pos[2] = {NULL, NULL};
        int npos = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--pubkey") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "[kira-pkg] --pubkey requires a public key file path\n");
                    return 1;
                }
                pubkey = argv[++i];
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for install: %s\n", argv[i]);
                return 1;
            } else if (npos < 2) {
                pos[npos++] = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for install: %s\n", argv[i]);
                return 1;
            }
        }
        if (npos != 2) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg install <bundle.kira> <store_root> [--pubkey <pub_key_file>]\n");
            return 1;
        }
        return (install_bundle(pos[0], pos[1], pubkey) == 0) ? 0 : 1;
    }

    if (argc >= 4 && (strcmp(argv[1], "rollback") == 0 || strcmp(argv[1], "--rollback") == 0)) {
        return (rollback_package(argv[2], argv[3]) == 0) ? 0 : 1;
    }

    if (argc >= 4 && (strcmp(argv[1], "remove") == 0 || strcmp(argv[1], "--remove") == 0)) {
        return (remove_package(argv[2], argv[3]) == 0) ? 0 : 1;
    }

    if (argc >= 3 && (strcmp(argv[1], "list") == 0 || strcmp(argv[1], "--list") == 0)) {
        return (list_packages(argv[2]) >= 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "gc") == 0 || strcmp(argv[1], "--gc") == 0) {
        if (argc < 3) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg gc <store_root>\n");
            return 1;
        }
        return (gc_store(argv[2]) >= 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "audit") == 0 || strcmp(argv[1], "--audit") == 0) {
        const char *store_root = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for audit: %s\n", argv[i]);
                return 1;
            } else if (!store_root) {
                store_root = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for audit: %s\n", argv[i]);
                return 1;
            }
        }
        if (!store_root) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg audit <store_root> [--json]\n");
            return 1;
        }
        return (audit_store(store_root, json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "export-manifest") == 0 || strcmp(argv[1], "--export-manifest") == 0) {
        const char *store_root = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for export-manifest: %s\n", argv[i]);
                return 1;
            } else if (!store_root) {
                store_root = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for export-manifest: %s\n", argv[i]);
                return 1;
            }
        }
        if (!store_root) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg export-manifest <store_root> [--json]\n");
            return 1;
        }
        return (export_manifest(store_root, json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "audit-store") == 0 || strcmp(argv[1], "--audit-store") == 0) {
        const char *store_root = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (strcmp(argv[i], "--store") == 0) {
                if (i + 1 >= argc || strcmp(argv[i + 1], "--json") == 0) {
                    fprintf(stderr, "[kira-pkg] --store requires a directory path\n");
                    if (json_out) {
                        emit_json_error("--store requires a directory path");
                    }
                    return 1;
                }
                if (store_root != NULL) {
                    fprintf(stderr, "[kira-pkg] duplicate --store argument for audit-store\n");
                    if (json_out) {
                        emit_json_error("duplicate --store argument for audit-store");
                    }
                    return 1;
                }
                store_root = argv[++i];
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for audit-store: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for audit-store: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            } else if (!store_root) {
                store_root = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for audit-store: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for audit-store: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            }
        }
        if (!store_root) {
            const char *env_store = getenv("KIRA_PKG_STORE");
            store_root = (env_store && env_store[0] != '\0') ? env_store : "/var/lib/kira/pkg";
        }
        return (audit_store_deep(store_root, json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "list-keys") == 0 || strcmp(argv[1], "--list-keys") == 0) {
        const char *store_root = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (strcmp(argv[i], "--store") == 0) {
                if (i + 1 >= argc || strcmp(argv[i + 1], "--json") == 0) {
                    fprintf(stderr, "[kira-pkg] --store requires a directory path\n");
                    if (json_out) {
                        emit_json_error("--store requires a directory path");
                    }
                    return 1;
                }
                if (store_root != NULL) {
                    fprintf(stderr, "[kira-pkg] duplicate --store argument for list-keys\n");
                    if (json_out) {
                        emit_json_error("duplicate --store argument for list-keys");
                    }
                    return 1;
                }
                store_root = argv[++i];
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for list-keys: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for list-keys: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            } else if (!store_root) {
                store_root = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for list-keys: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for list-keys: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            }
        }
        if (!store_root) {
            const char *env_store = getenv("KIRA_PKG_STORE");
            store_root = (env_store && env_store[0] != '\0') ? env_store : "/var/lib/kira/pkg";
        }
        return (list_keys_store(store_root, json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "verify-manifest") == 0 || strcmp(argv[1], "--verify-manifest") == 0) {
        const char *pos[2] = {NULL, NULL};
        int npos = 0;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for verify-manifest: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for verify-manifest: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            } else if (npos < 2) {
                pos[npos++] = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for verify-manifest: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for verify-manifest: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            }
        }
        if (npos != 2) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg verify-manifest <store_root> <manifest.json> [--json]\n");
            if (json_out) {
                emit_json_error("missing required arguments: verify-manifest <store_root> <manifest.json>");
            }
            return 1;
        }
        return (verify_manifest(pos[0], pos[1], json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "diff-manifest") == 0 || strcmp(argv[1], "--diff-manifest") == 0) {
        const char *pos[2] = {NULL, NULL};
        int npos = 0;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for diff-manifest: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for diff-manifest: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            } else if (npos < 2) {
                pos[npos++] = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for diff-manifest: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for diff-manifest: %s", argv[i]);
                    emit_json_error(errbuf);
                }
                return 1;
            }
        }
        if (npos != 2) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg diff-manifest <old.json> <new.json> [--json]\n");
            if (json_out) {
                emit_json_error("missing required arguments: diff-manifest <old.json> <new.json>");
            }
            return 1;
        }
        return (diff_manifest(pos[0], pos[1], json_out) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "inspect-cert") == 0 || strcmp(argv[1], "--inspect-cert") == 0) {
        const char *cert_path = NULL;
        const char *fmt_opt = NULL;
        int json_out = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_out = 1;
            }
        }
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (strcmp(argv[i], "--format") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '-') {
                    fprintf(stderr, "[kira-pkg] --format requires x509 or ssh\n");
                    if (json_out) {
                        emit_inspect_cert_error(stdout, 1, "--format requires x509 or ssh");
                    }
                    return 1;
                }
                fmt_opt = argv[++i];
            } else if (strncmp(argv[i], "--format=", 9U) == 0) {
                fmt_opt = argv[i] + 9U;
            } else if (argv[i][0] == '-' && argv[i][1] == '-') {
                fprintf(stderr, "[kira-pkg] unknown option for inspect-cert: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unknown option for inspect-cert: %s", argv[i]);
                    emit_inspect_cert_error(stdout, 1, errbuf);
                }
                return 1;
            } else if (!cert_path) {
                cert_path = argv[i];
            } else {
                fprintf(stderr, "[kira-pkg] unexpected extra argument for inspect-cert: %s\n", argv[i]);
                if (json_out) {
                    char errbuf[256];
                    snprintf(errbuf, sizeof(errbuf), "unexpected extra argument for inspect-cert: %s", argv[i]);
                    emit_inspect_cert_error(stdout, 1, errbuf);
                }
                return 1;
            }
        }
        if (!cert_path) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg inspect-cert <path> [--format x509|ssh] [--json]\n");
            if (json_out) {
                emit_inspect_cert_error(stdout, 1, "missing required argument: <path>");
            }
            return 1;
        }
        return (inspect_cert_to_stream(cert_path, fmt_opt, json_out, stdout) == 0) ? 0 : 1;
    }

    if (strcmp(argv[1], "--dlc-selftest") == 0) {
        if (kira_dlc_selftest() == 0) {
            printf("[kira-pkg] --dlc-selftest PASS\n");
            return 0;
        }
        fprintf(stderr, "[kira-pkg] --dlc-selftest FAIL\n");
        return 1;
    }

    if (strcmp(argv[1], "--tx-selftest") == 0) {
        if (kira_txpkg_selftest() == 0) {
            printf("[kira-pkg] --tx-selftest PASS\n");
            return 0;
        }
        fprintf(stderr, "[kira-pkg] --tx-selftest FAIL\n");
        return 1;
    }

    if (strcmp(argv[1], "--validate-net-manifest") == 0) {
        if (argc != 3) {
            fprintf(stderr, "[kira-pkg] Usage: kira-pkg --validate-net-manifest <file>\n");
            return 1;
        }
        return validate_net_manifest_file(argv[2]);
    }

    if (strcmp(argv[1], "--selftest") == 0) {
        extern int kira_w47_appcert_selftest(void);
        if (kira_w47_appcert_selftest() != 0) {
            fprintf(stderr, "[kira-pkg] SELFTEST FAIL: RFC-W47-T1 N200 appcert selftest failed\n");
            return 1;
        }
        printf("[kira-pkg] RFC-W47-T1 PASS (N200_appcert_sign=ok)\n");
        extern int kira_dlc_w48_selftest(void);
        if (kira_dlc_w48_selftest() != 0) {
            fprintf(stderr, "[kira-pkg] SELFTEST FAIL: RFC-W48-DLC N221 selftest failed\n");
            return 1;
        }
        printf("[kira-pkg] RFC-W48-DLC PASS (N221_dlc_antirollback=ok)\n");
        return run_selftest();
    }

    print_usage();
    return 0;
}
