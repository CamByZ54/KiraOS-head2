#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_compat_capsule.h"
#include "kira_ed25519.h"
#include "kira_hugepage.h"

_Static_assert(sizeof(kira_compat_capsule_t) < 65536U,
               "kira_compat_capsule_t must remain below 64 KiB stack limit");
_Static_assert(sizeof(kira_actmap_t) < 65536U,
               "kira_actmap_t must remain below 64 KiB stack limit");
_Static_assert(KIRA_COMPAT_TRANSCRIPT_MAX < 65536U,
               "KIRA_COMPAT_TRANSCRIPT_MAX must remain below 64 KiB stack limit");
_Static_assert(KIRA_ACTMAP_TRANSCRIPT_MAX < 65536U,
               "KIRA_ACTMAP_TRANSCRIPT_MAX must remain below 64 KiB stack limit");

#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Contract: put_le32
 *   requires:   dst points to >= 4 writable bytes.
 *   ensures:    writes v in little-endian byte order to dst[0..3].
 *   terminates: always (O(1)).
 *   effects:    writes dst[0..3].
 */
static void put_le32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: put_le64
 *   requires:   dst points to >= 8 writable bytes.
 *   ensures:    writes v in little-endian byte order to dst[0..7].
 *   terminates: always (O(1)).
 *   effects:    writes dst[0..7].
 */
static void put_le64(uint8_t *dst, uint64_t v)
{
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24) & 0xFFU);
    dst[4] = (uint8_t)((v >> 32) & 0xFFU);
    dst[5] = (uint8_t)((v >> 40) & 0xFFU);
    dst[6] = (uint8_t)((v >> 48) & 0xFFU);
    dst[7] = (uint8_t)((v >> 56) & 0xFFU);
}

/*
 * Contract: is_valid_rule_kind
 *   requires:   true.
 *   ensures:    returns 1 iff kind is ERRNO_STUB, ENV_LOCK, or ADDFD_RO; 0 otherwise.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int is_valid_rule_kind(uint32_t kind)
{
    return (kind == (uint32_t)KIRA_COMPAT_ERRNO_STUB ||
            kind == (uint32_t)KIRA_COMPAT_ENV_LOCK ||
            kind == (uint32_t)KIRA_COMPAT_ADDFD_RO);
}

/*
 * Contract: validate_capsule_bounds
 *   requires:   cap == NULL or readable kira_compat_capsule_t.
 *   ensures:    returns 0 iff version > 0, rule_count <= KIRA_COMPAT_MAX_RULES,
 *               app_id is non-empty NUL-terminated, and all rules have valid kinds/lengths.
 *   terminates: always (bounded by KIRA_COMPAT_MAX_RULES).
 *   effects:    none (pure read-only validation).
 */
static int validate_capsule_bounds(const kira_compat_capsule_t *cap)
{
    if (!cap) {
        return -EINVAL;
    }
    if (cap->version == 0U || cap->rule_count > KIRA_COMPAT_MAX_RULES) {
        return -EINVAL;
    }
    size_t app_len = strnlen(cap->app_id, sizeof(cap->app_id));
    if (app_len == 0U || app_len >= sizeof(cap->app_id)) {
        return -EINVAL;
    }

    for (uint32_t i = 0U; i < cap->rule_count; i++) {
        const kira_compat_rule_t *r = &cap->rules[i];
        if (!is_valid_rule_kind(r->kind)) {
            return -EINVAL;
        }
        size_t key_len = strnlen(r->key, sizeof(r->key));
        if (key_len == 0U || key_len >= sizeof(r->key)) {
            return -EINVAL;
        }
        size_t val_len = strnlen(r->value, sizeof(r->value));
        if (val_len >= sizeof(r->value)) {
            return -EINVAL;
        }
    }
    return 0;
}

/*
 * Contract: kira_compat_build_transcript
 *   requires:   cap == NULL or readable; (out == NULL && out_cap == 0) or out[0..out_cap-1] writable.
 *   ensures:    returns exact transcript byte length when out == NULL or out_cap >= needed;
 *               returns 0 on invalid/unterminated fields or insufficient out_cap.
 *   terminates: always (bounded by KIRA_COMPAT_MAX_RULES).
 *   effects:    writes out[0..needed-1] when out != NULL and out_cap >= needed.
 */
size_t kira_compat_build_transcript(const kira_compat_capsule_t *cap,
                                    uint8_t *out, size_t out_cap)
{
    static const char domain_sep[KIRA_COMPAT_DOMAIN_SEP_LEN] =
        KIRA_COMPAT_DOMAIN_SEP;

    if (!cap || cap->rule_count > KIRA_COMPAT_MAX_RULES) {
        return 0U;
    }
    if (out == NULL && out_cap != 0U) {
        return 0U;
    }

    size_t app_len = strnlen(cap->app_id, sizeof(cap->app_id));
    if (app_len >= sizeof(cap->app_id)) {
        return 0U;
    }

    /* Precompute exact required transcript size and cache lengths. */
    uint16_t key_lens[KIRA_COMPAT_MAX_RULES];
    uint16_t val_lens[KIRA_COMPAT_MAX_RULES];
    size_t needed = KIRA_COMPAT_DOMAIN_SEP_LEN + 4U + 4U + app_len + 4U;
    for (uint32_t i = 0U; i < cap->rule_count; i++) {
        size_t key_len = strnlen(cap->rules[i].key, sizeof(cap->rules[i].key));
        size_t val_len = strnlen(cap->rules[i].value, sizeof(cap->rules[i].value));
        if (key_len >= sizeof(cap->rules[i].key) ||
            val_len >= sizeof(cap->rules[i].value)) {
            return 0U;
        }
        key_lens[i] = (uint16_t)key_len;
        val_lens[i] = (uint16_t)val_len;
        needed += 4U + 4U + 4U + key_len + 4U + val_len;
    }

    if (out == NULL) {
        return needed;
    }
    if (out_cap < needed) {
        return 0U;
    }

    size_t pos = 0U;
    memcpy(out + pos, domain_sep, KIRA_COMPAT_DOMAIN_SEP_LEN);
    pos += KIRA_COMPAT_DOMAIN_SEP_LEN;

    put_le32(out + pos, cap->version);
    pos += 4U;

    put_le32(out + pos, (uint32_t)app_len);
    pos += 4U;
    if (app_len > 0U) {
        memcpy(out + pos, cap->app_id, app_len);
        pos += app_len;
    }

    put_le32(out + pos, cap->rule_count);
    pos += 4U;

    for (uint32_t i = 0U; i < cap->rule_count; i++) {
        const kira_compat_rule_t *r = &cap->rules[i];
        size_t key_len = key_lens[i];
        size_t val_len = val_lens[i];

        put_le32(out + pos, r->kind);
        pos += 4U;

        put_le32(out + pos, (uint32_t)r->err_code);
        pos += 4U;

        put_le32(out + pos, (uint32_t)key_len);
        pos += 4U;
        if (key_len > 0U) {
            memcpy(out + pos, r->key, key_len);
            pos += key_len;
        }

        put_le32(out + pos, (uint32_t)val_len);
        pos += 4U;
        if (val_len > 0U) {
            memcpy(out + pos, r->value, val_len);
            pos += val_len;
        }
    }

    return pos;
}

/*
 * Contract: kira_compat_verify_capsule
 *   requires:   cap != NULL && pubkey != NULL.
 *   ensures:    returns -EINVAL on malformed bounds, -EBADMSG on Ed25519 verification failure,
 *               or 0 iff capsule transcript signature verifies under pubkey; scrubs transcript.
 *   terminates: always (bounded by KIRA_COMPAT_MAX_RULES + Ed25519 verify).
 *   effects:    none outside stack frame.
 */
int kira_compat_verify_capsule(const kira_compat_capsule_t *cap,
                               const uint8_t pubkey[32])
{
    if (!cap || !pubkey) {
        return -EINVAL;
    }

    int rc = validate_capsule_bounds(cap);
    if (rc != 0) {
        return rc;
    }

    uint8_t transcript[KIRA_COMPAT_TRANSCRIPT_MAX];
    size_t tlen = kira_compat_build_transcript(cap, transcript,
                                               sizeof(transcript));
    if (tlen == 0U) {
        return -EINVAL;
    }

    int valid = kira_ed25519_verify(pubkey, transcript, tlen, cap->sig);
    kira_ed25519_memzero(transcript, tlen);

    return (valid == 1) ? 0 : -EBADMSG;
}

/*
 * Contract: is_safe_rel_path
 *   requires:   path == NULL or NUL-terminated string.
 *   ensures:    returns 1 iff path is non-NULL, non-empty, relative (not starting with '/'),
 *               and contains no '..' path segment; 0 otherwise.
 *   terminates: always (O(strlen(path))).
 *   effects:    none (pure).
 */
static int is_safe_rel_path(const char *path)
{
    if (!path || path[0] == '\0' || path[0] == '/') {
        return 0;
    }

    const char *p = path;
    while (*p != '\0') {
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU || c == '\\') {
                return 0;
            }
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 0U ||
            (seg_len == 1U && seg_start[0] == '.') ||
            (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.')) {
            return 0;
        }
        if (*p == '/') {
            p++;
            if (*p == '\0') {
                return 0;
            }
        }
    }
    return 1;
}

/*
 * Contract: default_notif_valid
 *   requires:   notif_fd >= 0 for valid ioctl.
 *   ensures:    returns 0 iff SECCOMP_IOCTL_NOTIF_ID_VALID succeeds for notif_id; negative errno otherwise.
 *   terminates: always (O(1) ioctl).
 *   effects:    queries kernel seccomp notification validity.
 */
static int default_notif_valid(int notif_fd, uint64_t notif_id)
{
    uint64_t id = notif_id;
    if (notif_fd < 0) {
        return -EBADF;
    }
    if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) < 0) {
        return -errno;
    }
    return 0;
}

/*
 * Contract: open_rel_nofollow_fallback
 *   requires:   root_dirfd >= 0 and rel_path validated by is_safe_rel_path.
 *   ensures:    walks rel_path component-by-component with O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC
 *               and opens final component with O_RDONLY|O_NOFOLLOW|O_CLOEXEC; returns fd >= 0 or -errno.
 *   terminates: always (bounded by '/' components in rel_path).
 *   effects:    opens and closes intermediate directory fds; returns final fd on success.
 */
static int open_rel_nofollow_fallback(int root_dirfd, const char *rel_path)
{
    int cur_dir = root_dirfd;
    int owned_dir = -1;
    const char *p = rel_path;
    char comp[256];

    for (;;) {
        const char *slash = strchr(p, '/');
        if (slash == NULL) {
            int fd = openat(cur_dir, p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            int err = (fd < 0) ? errno : 0;
            if (owned_dir >= 0) {
                close(owned_dir);
            }
            return (fd < 0) ? -err : fd;
        }
        size_t clen = (size_t)(slash - p);
        if (clen == 0U || clen >= sizeof(comp)) {
            if (owned_dir >= 0) {
                close(owned_dir);
            }
            return (clen == 0U) ? -EINVAL : -ENAMETOOLONG;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next_dir = openat(cur_dir, comp,
                              O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int err = (next_dir < 0) ? errno : 0;
        if (owned_dir >= 0) {
            close(owned_dir);
        }
        if (next_dir < 0) {
            return -err;
        }
        cur_dir = next_dir;
        owned_dir = next_dir;
        p = slash + 1;
    }
}

/*
 * Contract: kira_compat_handle_addfd
 *   requires:   rel_path is a safe relative path, root_dirfd >= 0, out_fd != NULL.
 *   ensures:    validates rel_path against traversal, checks notif_id pre-open and post-open (TOCTOU guard),
 *               opens O_RDONLY beneath root_dirfd with no symlinks, and sets *out_fd on 0; -1 on error.
 *   terminates: always (O(strlen(rel_path)) + bounded syscalls).
 *   effects:    writes *out_fd and opens/closes fd on TOCTOU failure.
 */
int kira_compat_handle_addfd(int notif_fd, uint64_t notif_id,
                             int root_dirfd, const char *rel_path,
                             kira_compat_notif_valid_fn valid_fn,
                             int *out_fd)
{
    if (out_fd) {
        *out_fd = -1;
    }

    if (!is_safe_rel_path(rel_path)) {
        return -EACCES;
    }
    if (!out_fd || root_dirfd < 0) {
        return -EINVAL;
    }

    kira_compat_notif_valid_fn check_fn =
        valid_fn ? valid_fn : default_notif_valid;

    /* Pre-open notification validity check. */
    int rc = check_fn(notif_fd, notif_id);
    if (rc != 0) {
        return (rc < 0) ? rc : -ENOENT;
    }

    int fd = -1;
#ifdef SYS_openat2
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(O_RDONLY | O_CLOEXEC);
    how.mode = 0U;
    how.resolve = (uint64_t)(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS);

    long sys_rc = syscall(SYS_openat2, root_dirfd, rel_path, &how, sizeof(how));
    if (sys_rc >= 0) {
        fd = (int)sys_rc;
    } else if (errno == ENOSYS) {
        fd = open_rel_nofollow_fallback(root_dirfd, rel_path);
        if (fd < 0) {
            return fd;
        }
    } else {
        return -errno;
    }
#else
    fd = open_rel_nofollow_fallback(root_dirfd, rel_path);
    if (fd < 0) {
        return fd;
    }
#endif

    if (fd < 0) {
        return -errno;
    }

    /* Post-open TOCTOU guard: re-verify notification ID is still valid. */
    rc = check_fn(notif_fd, notif_id);
    if (rc != 0) {
        close(fd);
        return -ENOENT;
    }

    *out_fd = fd;
    return 0;
}

/* ---- 0-Float INT8 Compatibility Capsule & ActMap Anomaly Guards ---- */

/*
 * Contract: compat_clamp_i8
 *   requires:   true.
 *   ensures:    returns score clamped to [0, 127] as int8_t.
 *   terminates: always (O(1)).
 *   effects:    none (pure, 0-float, 0 static .bss).
 */
static int8_t compat_clamp_i8(int32_t score)
{
    if (score <= 0) {
        return 0;
    }
    if (score >= 127) {
        return 127;
    }
    return (int8_t)score;
}

/*
 * Contract: compat_capsule_anomaly_score_i8
 *   requires:   cap == NULL or points to readable kira_compat_capsule_t.
 *   ensures:    returns 0-float INT8 risk score in [0, 127]; fails closed (127)
 *               on NULL or malformed capsule bounds.
 *   terminates: always (bounded by KIRA_COMPAT_MAX_RULES).
 *   effects:    none (pure, 0-float, 0 static .bss).
 */
static int8_t compat_capsule_anomaly_score_i8(const kira_compat_capsule_t *cap)
{
    if (validate_capsule_bounds(cap) != 0) {
        return 127;
    }

    int32_t score = 0;
    for (uint32_t i = 0U; i < cap->rule_count; i++) {
        const kira_compat_rule_t *r = &cap->rules[i];
        if (r->kind == (uint32_t)KIRA_COMPAT_ENV_LOCK) {
            if (strcmp(r->key, "LD_PRELOAD") == 0 ||
                strcmp(r->key, "LD_AUDIT") == 0) {
                score += (r->value[0] == '\0') ? 5 : 45;
            } else if (strcmp(r->key, "LD_LIBRARY_PATH") == 0) {
                score += 15;
            }
        } else if (r->kind == (uint32_t)KIRA_COMPAT_ERRNO_STUB) {
            if (strcmp(r->key, "ptrace") == 0 ||
                strcmp(r->key, "bpf") == 0 ||
                strcmp(r->key, "kexec_load") == 0) {
                score += 35;
            } else if (strcmp(r->key, "io_uring_setup") == 0 ||
                       strcmp(r->key, "mount") == 0) {
                score += 15;
            }
        } else if (r->kind == (uint32_t)KIRA_COMPAT_ADDFD_RO) {
            if (strstr(r->value, "..") != NULL) {
                score += 80;
            } else if (r->value[0] == '/') {
                score += 5;
            }
        }
    }
    return compat_clamp_i8(score);
}

/* ---- Built-in self-test helpers ---- */

/*
 * Contract: selftest_always_valid
 *   requires:   true.
 *   ensures:    always returns 0 (valid notification stub for selftest).
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int selftest_always_valid(int notif_fd, uint64_t notif_id)
{
    (void)notif_fd;
    (void)notif_id;
    return 0;
}

/*
 * Contract: selftest_toctou_race
 *   requires:   notif_fd is a file descriptor integer.
 *   ensures:    returns 0 when notif_fd is unallocated, -ENOENT once allocated.
 *   terminates: always (O(1) fcntl).
 *   effects:    queries fd table via fcntl(F_GETFD).
 */
static int selftest_toctou_race(int notif_fd, uint64_t notif_id)
{
    (void)notif_id;
    /* Pre-open: probed fd is unallocated (EBADF -> 0); post-open: allocated -> -ENOENT. */
    return (fcntl(notif_fd, F_GETFD) < 0) ? 0 : -ENOENT;
}

/*
 * Contract: kira_compat_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff Ed25519 capsule signing/tamper, INT8 anomaly guard, addfd, TOCTOU guard, and traversal rejection pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates/frees a 2 MiB MADV_HUGEPAGE arena and opens /proc/self temporarily.
 */
int kira_compat_selftest(void)
{
    kira_huge_buf_t arena;
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
        return -ENOMEM;
    }
    uint8_t *base = (uint8_t *)arena.ptr;
    kira_compat_capsule_t *cap = (kira_compat_capsule_t *)(void *)base;
    kira_compat_capsule_t *tampered =
        (kira_compat_capsule_t *)(void *)(base + sizeof(kira_compat_capsule_t));
    uint8_t *transcript = base + 2U * sizeof(kira_compat_capsule_t);

    /* 1. Generate deterministic test Ed25519 keypair. */
    uint8_t seed[32];
    for (size_t i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x3AU ^ (uint8_t)(i * 7U + 1U));
    }
    uint8_t pubkey[32];
    kira_ed25519_derive_public(seed, pubkey);

    /* 2. Build and sign a valid capsule inside 2 MiB HugePage arena. */
    memset(cap, 0, sizeof(*cap));
    memcpy(cap->app_id, "com.kiraos.compat.selftest", 26U);
    cap->version = 1U;
    cap->rule_count = 3U;

    cap->rules[0].kind = (uint32_t)KIRA_COMPAT_ERRNO_STUB;
    cap->rules[0].err_code = -ENOSYS;
    memcpy(cap->rules[0].key, "io_uring_setup", 14U);
    memcpy(cap->rules[0].value, "stub", 4U);

    cap->rules[1].kind = (uint32_t)KIRA_COMPAT_ENV_LOCK;
    cap->rules[1].err_code = 0;
    memcpy(cap->rules[1].key, "LD_PRELOAD", 10U);
    memcpy(cap->rules[1].value, "", 1U);

    cap->rules[2].kind = (uint32_t)KIRA_COMPAT_ADDFD_RO;
    cap->rules[2].err_code = 0;
    memcpy(cap->rules[2].key, "stat", 4U);
    memcpy(cap->rules[2].value, "/proc/self", 10U);

    /* Verify 0-float INT8 anomaly guard (low on valid, 127 fail-closed on NULL). */
    int8_t cap_risk = compat_capsule_anomaly_score_i8(cap);
    if (cap_risk < 0 || cap_risk >= 64 ||
        compat_capsule_anomaly_score_i8(NULL) != 127) {
        kira_ed25519_memzero(seed, sizeof(seed));
        kira_huge_free(&arena);
        return -EFAULT;
    }

    size_t tlen = kira_compat_build_transcript(cap, transcript,
                                               KIRA_COMPAT_TRANSCRIPT_MAX);
    if (tlen == 0U) {
        kira_ed25519_memzero(seed, sizeof(seed));
        kira_huge_free(&arena);
        return -EINVAL;
    }

    kira_ed25519_sign(seed, pubkey, transcript, tlen, cap->sig);
    kira_ed25519_memzero(seed, sizeof(seed));

    /* 3. Valid signature must pass. */
    if (kira_compat_verify_capsule(cap, pubkey) != 0) {
        kira_huge_free(&arena);
        return -EBADMSG;
    }

    /* 4. Tampered rule must fail with -EBADMSG. */
    *tampered = *cap;
    tampered->rules[0].err_code = -EPERM;
    if (kira_compat_verify_capsule(tampered, pubkey) != -EBADMSG) {
        kira_huge_free(&arena);
        return -EFAULT;
    }
    kira_huge_free(&arena);

    /* 5. handle_addfd valid pass, TOCTOU post-open invalidation, and '..' traversal. */
    int root_dirfd = open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_dirfd < 0) {
        return -errno;
    }

    int out_fd = -1;
    int rc = kira_compat_handle_addfd(99, 0x1234ULL, root_dirfd, "stat",
                                      selftest_always_valid, &out_fd);
    if (rc != 0 || out_fd < 0) {
        if (out_fd >= 0) {
            close(out_fd);
        }
        close(root_dirfd);
        return (rc != 0) ? rc : -EIO;
    }
    close(out_fd);

    /* Simulated TOCTOU race: valid pre-open, invalidated post-open -> -ENOENT. */
    int probe_fd = dup(root_dirfd);
    if (probe_fd < 0) {
        close(root_dirfd);
        return -errno;
    }
    close(probe_fd);
    out_fd = -1;
    rc = kira_compat_handle_addfd(probe_fd, 0x5678ULL, root_dirfd, "stat",
                                  selftest_toctou_race, &out_fd);
    if (rc != -ENOENT || out_fd != -1) {
        if (out_fd >= 0) {
            close(out_fd);
        }
        close(root_dirfd);
        return -EFAULT;
    }

    /* '..' traversal rejection -> -EACCES. */
    out_fd = -1;
    rc = kira_compat_handle_addfd(99, 0x9999ULL, root_dirfd, "../stat",
                                  selftest_always_valid, &out_fd);
    close(root_dirfd);
    if (rc != -EACCES || out_fd != -1) {
        if (out_fd >= 0) {
            close(out_fd);
        }
        return -EFAULT;
    }

    return 0;
}

/* ---- Kira-ActMap Zero-XML Sealed memfd ---- */

/*
 * Contract: is_valid_actmap_target
 *   requires:   true.
 *   ensures:    returns 1 iff kind is LINUX_ELF, PROTON_PE, or ANDROID_PWA.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int is_valid_actmap_target(uint32_t kind)
{
    return (kind == (uint32_t)KIRA_ACTMAP_LINUX_ELF ||
            kind == (uint32_t)KIRA_ACTMAP_PROTON_PE ||
            kind == (uint32_t)KIRA_ACTMAP_ANDROID_PWA);
}

/*
 * Contract: has_control_chars
 *   requires:   s points to at least len readable bytes.
 *   ensures:    returns 1 iff any byte in s[0..len-1] is < 0x20 or == 0x7F.
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static int has_control_chars(const char *s, size_t len)
{
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20U || c == 0x7FU) {
            return 1;
        }
    }
    return 0;
}

/*
 * Contract: is_safe_actmap_path
 *   requires:   path points to NUL-terminated string of length len.
 *   ensures:    returns 1 iff len > 0, no control chars in path[0..len-1], and no '..' substring.
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static int is_safe_actmap_path(const char *path, size_t len)
{
    if (len == 0U || path[0] != '/' || has_control_chars(path, len)) {
        return 0;
    }
    const char *p = path + 1;
    while (*p != '\0') {
        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            if (*p == '\\') {
                return 0;
            }
            p++;
        }
        size_t slen = (size_t)(p - seg);
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            return 0;
        }
        if (*p == '/') {
            p++;
        }
    }
    return 1;
}

/*
 * Contract: actmap_anomaly_score_i8
 *   requires:   map == NULL or points to readable kira_actmap_t.
 *   ensures:    returns 0-float INT8 risk score in [0, 127]; fails closed (127)
 *               on NULL, invalid magic/target, empty entries, or epoch rollback.
 *   terminates: always (bounded by KIRA_ACTMAP_MAX_ENTRIES).
 *   effects:    none (pure, 0-float, 0 static .bss).
 */
static int8_t actmap_anomaly_score_i8(const kira_actmap_t *map, uint64_t min_epoch)
{
    if (!map || map->version == 0U ||
        !is_valid_actmap_target(map->target_kind) ||
        map->entry_count == 0U || map->entry_count > KIRA_ACTMAP_MAX_ENTRIES) {
        return 127;
    }
    size_t magic_len = strnlen(map->magic, sizeof(map->magic));
    if (magic_len >= sizeof(map->magic) ||
        strcmp(map->magic, KIRA_ACTMAP_MAGIC) != 0) {
        return 127;
    }
    if (map->epoch < min_epoch) {
        return 127;
    }

    int32_t score = 0;
    for (uint32_t i = 0U; i < map->entry_count; i++) {
        const kira_actmap_entry_t *e = &map->entries[i];
        size_t path_len = strnlen(e->resolved_path, sizeof(e->resolved_path));
        if (path_len >= sizeof(e->resolved_path) ||
            !is_safe_actmap_path(e->resolved_path, path_len)) {
            score += 80;
        }
        uint8_t or_acc = 0U;
        for (size_t b = 0U; b < KIRA_ACTMAP_SHA256_SIZE; b++) {
            or_acc |= e->sha256[b];
        }
        if (or_acc == 0U) {
            score += 40;
        }
    }
    return compat_clamp_i8(score);
}

/*
 * Contract: kira_actmap_build_transcript
 *   requires:   map == NULL or readable; (out == NULL && out_cap == 0) or out[0..out_cap-1] writable.
 *   ensures:    returns exact transcript byte length when out == NULL or out_cap >= needed;
 *               returns 0 on invalid/unterminated fields or insufficient out_cap.
 *   terminates: always (bounded by KIRA_ACTMAP_MAX_ENTRIES).
 *   effects:    writes out[0..needed-1] when out != NULL and out_cap >= needed.
 */
size_t kira_actmap_build_transcript(const kira_actmap_t *map,
                                    uint8_t *out, size_t out_cap)
{
    static const char domain_sep[KIRA_ACTMAP_DOMAIN_SEP_LEN] =
        KIRA_ACTMAP_DOMAIN_SEP;

    if (!map || map->entry_count > KIRA_ACTMAP_MAX_ENTRIES) {
        return 0U;
    }
    if (out == NULL && out_cap != 0U) {
        return 0U;
    }

    size_t magic_len = strnlen(map->magic, sizeof(map->magic));
    if (magic_len >= sizeof(map->magic)) {
        return 0U;
    }

    /* Precompute exact required transcript size and cache lengths. */
    uint16_t soname_lens[KIRA_ACTMAP_MAX_ENTRIES];
    uint16_t path_lens[KIRA_ACTMAP_MAX_ENTRIES];
    size_t needed = KIRA_ACTMAP_DOMAIN_SEP_LEN +
                    4U + magic_len +
                    4U + /* version */
                    4U + /* target_kind */
                    8U + /* epoch */
                    4U;  /* entry_count */

    for (uint32_t i = 0U; i < map->entry_count; i++) {
        const kira_actmap_entry_t *e = &map->entries[i];
        size_t soname_len = strnlen(e->soname, sizeof(e->soname));
        size_t path_len = strnlen(e->resolved_path, sizeof(e->resolved_path));
        if (soname_len >= sizeof(e->soname) ||
            path_len >= sizeof(e->resolved_path)) {
            return 0U;
        }
        soname_lens[i] = (uint16_t)soname_len;
        path_lens[i] = (uint16_t)path_len;
        needed += 4U + soname_len +
                  4U + path_len +
                  KIRA_ACTMAP_SHA256_SIZE +
                  4U; /* flags */
    }

    if (out == NULL) {
        return needed;
    }
    if (out_cap < needed) {
        return 0U;
    }

    size_t pos = 0U;
    memcpy(out + pos, domain_sep, KIRA_ACTMAP_DOMAIN_SEP_LEN);
    pos += KIRA_ACTMAP_DOMAIN_SEP_LEN;

    put_le32(out + pos, (uint32_t)magic_len);
    pos += 4U;
    if (magic_len > 0U) {
        memcpy(out + pos, map->magic, magic_len);
        pos += magic_len;
    }

    put_le32(out + pos, map->version);
    pos += 4U;

    put_le32(out + pos, map->target_kind);
    pos += 4U;

    put_le64(out + pos, map->epoch);
    pos += 8U;

    put_le32(out + pos, map->entry_count);
    pos += 4U;

    for (uint32_t i = 0U; i < map->entry_count; i++) {
        const kira_actmap_entry_t *e = &map->entries[i];
        size_t soname_len = soname_lens[i];
        size_t path_len = path_lens[i];

        put_le32(out + pos, (uint32_t)soname_len);
        pos += 4U;
        if (soname_len > 0U) {
            memcpy(out + pos, e->soname, soname_len);
            pos += soname_len;
        }

        put_le32(out + pos, (uint32_t)path_len);
        pos += 4U;
        if (path_len > 0U) {
            memcpy(out + pos, e->resolved_path, path_len);
            pos += path_len;
        }

        memcpy(out + pos, e->sha256, KIRA_ACTMAP_SHA256_SIZE);
        pos += KIRA_ACTMAP_SHA256_SIZE;

        put_le32(out + pos, e->flags);
        pos += 4U;
    }

    return pos;
}

/*
 * Contract: write_all_fd
 *   requires:   fd >= 0; buf points to len readable bytes.
 *   ensures:    returns 0 iff all len bytes are written (retrying EINTR); returns -errno/-EIO on failure.
 *   terminates: always (each non-EINTR write advances off >= 1 or fails).
 *   effects:    writes to fd.
 */
static int write_all_fd(int fd, const uint8_t *buf, size_t len)
{
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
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

/*
 * Contract: kira_actmap_verify_and_seal_memfd
 *   requires:   map != NULL, pubkey != NULL, out_memfd != NULL.
 *   ensures:    validates magic, version, target_kind, epoch >= min_epoch, entry bounds/paths,
 *               and Ed25519 signature; on 0, returns sealed read-only memfd in *out_memfd.
 *   terminates: always (bounded by KIRA_ACTMAP_MAX_ENTRIES + Ed25519 verify + memfd write).
 *   effects:    creates and seals memfd; writes *out_memfd.
 */
int kira_actmap_verify_and_seal_memfd(const kira_actmap_t *map,
                                      const uint8_t pubkey[32],
                                      uint64_t min_epoch,
                                      int *out_memfd)
{
    if (out_memfd) {
        *out_memfd = -1;
    }

    if (!map || !pubkey || !out_memfd) {
        return -EINVAL;
    }

    size_t magic_len = strnlen(map->magic, sizeof(map->magic));
    if (magic_len >= sizeof(map->magic) ||
        strcmp(map->magic, KIRA_ACTMAP_MAGIC) != 0) {
        return -EINVAL;
    }

    if (map->version == 0U || !is_valid_actmap_target(map->target_kind)) {
        return -EINVAL;
    }

    if (map->epoch < min_epoch) {
        return -EACCES;
    }

    if (map->entry_count == 0U || map->entry_count > KIRA_ACTMAP_MAX_ENTRIES) {
        return -EINVAL;
    }

    for (uint32_t i = 0U; i < map->entry_count; i++) {
        const kira_actmap_entry_t *e = &map->entries[i];

        size_t soname_len = strnlen(e->soname, sizeof(e->soname));
        if (soname_len == 0U || soname_len >= sizeof(e->soname)) {
            return -EINVAL;
        }
        if (has_control_chars(e->soname, soname_len)) {
            return -EACCES;
        }

        size_t path_len = strnlen(e->resolved_path, sizeof(e->resolved_path));
        if (path_len >= sizeof(e->resolved_path)) {
            return -EINVAL;
        }
        if (!is_safe_actmap_path(e->resolved_path, path_len)) {
            return -EACCES;
        }
    }

    uint8_t transcript[KIRA_ACTMAP_TRANSCRIPT_MAX];
    size_t tlen = kira_actmap_build_transcript(map, transcript,
                                               sizeof(transcript));
    if (tlen == 0U) {
        return -EINVAL;
    }

    int valid = kira_ed25519_verify(pubkey, transcript, tlen, map->sig);
    kira_ed25519_memzero(transcript, tlen);
    if (valid != 1) {
        return -EBADMSG;
    }

    int fd = memfd_create("kira-actmap", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        return -errno;
    }

    int rc = write_all_fd(fd, (const uint8_t *)map, sizeof(*map));
    if (rc != 0) {
        close(fd);
        return rc;
    }

    if (lseek(fd, 0, SEEK_SET) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    if (fcntl(fd, F_ADD_SEALS,
              F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    *out_memfd = fd;
    return 0;
}

/*
 * Contract: kira_actmap_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff actmap signing, INT8 anomaly guard, sealed memfd write-protect, tamper, traversal, and rollback checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    allocates/frees a 2 MiB MADV_HUGEPAGE arena and creates/closes a temporary sealed memfd.
 */
int kira_actmap_selftest(void)
{
    kira_huge_buf_t arena;
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &arena) ||
        !kira_huge_truss_buf_valid(&arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&arena);
        return -ENOMEM;
    }
    uint8_t *base = (uint8_t *)arena.ptr;
    kira_actmap_t *map = (kira_actmap_t *)(void *)base;
    kira_actmap_t *work = (kira_actmap_t *)(void *)(base + sizeof(kira_actmap_t));
    uint8_t *transcript = base + 2U * sizeof(kira_actmap_t);

    /* 1. Generate deterministic test Ed25519 keypair. */
    uint8_t seed[32];
    for (size_t i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x5CU ^ (uint8_t)(i * 13U + 3U));
    }
    uint8_t pubkey[32];
    kira_ed25519_derive_public(seed, pubkey);

    /* 2. Build and sign a valid KIRA-ACTMAP-V1 map inside 2 MiB HugePage arena. */
    memset(map, 0, sizeof(*map));
    memcpy(map->magic, KIRA_ACTMAP_MAGIC, sizeof(KIRA_ACTMAP_MAGIC));
    map->version = 1U;
    map->target_kind = (uint32_t)KIRA_ACTMAP_LINUX_ELF;
    map->epoch = 42ULL;
    map->entry_count = 2U;

    memcpy(map->entries[0].soname, "libvulkan.so.1", 14U);
    memcpy(map->entries[0].resolved_path, "/usr/lib/kira/libvulkan.so.1", 28U);
    for (size_t i = 0U; i < KIRA_ACTMAP_SHA256_SIZE; i++) {
        map->entries[0].sha256[i] = (uint8_t)(0x10U + i);
    }
    map->entries[0].flags = 0x1U;

    memcpy(map->entries[1].soname, "libEGL.so.1", 11U);
    memcpy(map->entries[1].resolved_path, "/usr/lib/kira/libEGL.so.1", 25U);
    for (size_t i = 0U; i < KIRA_ACTMAP_SHA256_SIZE; i++) {
        map->entries[1].sha256[i] = (uint8_t)(0x80U + i);
    }
    map->entries[1].flags = 0x2U;

    if (actmap_anomaly_score_i8(map, 42ULL) != 0 ||
        actmap_anomaly_score_i8(map, 43ULL) != 127 ||
        actmap_anomaly_score_i8(NULL, 0ULL) != 127) {
        kira_ed25519_memzero(seed, sizeof(seed));
        kira_huge_free(&arena);
        return -EFAULT;
    }

    size_t tlen = kira_actmap_build_transcript(map, transcript,
                                               KIRA_ACTMAP_TRANSCRIPT_MAX);
    if (tlen == 0U) {
        kira_ed25519_memzero(seed, sizeof(seed));
        kira_huge_free(&arena);
        return -EINVAL;
    }

    kira_ed25519_sign(seed, pubkey, transcript, tlen, map->sig);
    kira_ed25519_memzero(transcript, tlen);

    /* 3. Verify and seal memfd, then confirm write fails with EPERM. */
    int memfd = -1;
    int rc = kira_actmap_verify_and_seal_memfd(map, pubkey, 42ULL, &memfd);
    if (rc != 0 || memfd < 0) {
        kira_ed25519_memzero(seed, sizeof(seed));
        if (memfd >= 0) {
            close(memfd);
        }
        kira_huge_free(&arena);
        return (rc != 0) ? rc : -EIO;
    }

    uint8_t probe = 0xFFU;
    errno = 0;
    ssize_t w = write(memfd, &probe, 1U);
    int write_err = errno;
    close(memfd);
    if (w != -1 || write_err != EPERM) {
        kira_ed25519_memzero(seed, sizeof(seed));
        kira_huge_free(&arena);
        return -EFAULT;
    }

    /* 4. Tampered entry must fail with -EBADMSG. */
    *work = *map;
    work->entries[0].flags ^= 0xFFU;
    memfd = -1;
    rc = kira_actmap_verify_and_seal_memfd(work, pubkey, 42ULL, &memfd);
    if (rc != -EBADMSG || memfd != -1) {
        kira_ed25519_memzero(seed, sizeof(seed));
        if (memfd >= 0) {
            close(memfd);
        }
        kira_huge_free(&arena);
        return -EFAULT;
    }

    /* 5. '..' path traversal must fail with -EACCES (even if signed). */
    *work = *map;
    memset(work->entries[0].resolved_path, 0,
           sizeof(work->entries[0].resolved_path));
    memcpy(work->entries[0].resolved_path,
           "/usr/lib/../etc/evil.so", 23U);
    if (actmap_anomaly_score_i8(work, 42ULL) < 80) {
        kira_ed25519_memzero(seed, sizeof(seed));
        kira_huge_free(&arena);
        return -EFAULT;
    }
    tlen = kira_actmap_build_transcript(work, transcript,
                                        KIRA_ACTMAP_TRANSCRIPT_MAX);
    if (tlen > 0U) {
        kira_ed25519_sign(seed, pubkey, transcript, tlen, work->sig);
        kira_ed25519_memzero(transcript, tlen);
    }
    kira_ed25519_memzero(seed, sizeof(seed));

    memfd = -1;
    rc = kira_actmap_verify_and_seal_memfd(work, pubkey, 42ULL, &memfd);
    if (rc != -EACCES || memfd != -1) {
        if (memfd >= 0) {
            close(memfd);
        }
        kira_huge_free(&arena);
        return -EFAULT;
    }

    /* 6. Epoch rollback must fail with -EACCES. */
    memfd = -1;
    rc = kira_actmap_verify_and_seal_memfd(map, pubkey, 43ULL, &memfd);
    kira_huge_free(&arena);
    if (rc != -EACCES || memfd != -1) {
        if (memfd >= 0) {
            close(memfd);
        }
        return -EFAULT;
    }

    return 0;
}
