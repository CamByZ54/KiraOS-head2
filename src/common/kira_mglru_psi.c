#define _GNU_SOURCE
#include "kira_mglru_psi.h"
#include "kira_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#define KIRA_PSI_MIN_WIN_US   500000U
#define KIRA_PSI_MAX_WIN_US   10000000U
#define KIRA_SECRET_MAX_BYTES 1048576U

#ifndef MADV_DONTFORK
#define MADV_DONTFORK 10
#endif
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

#define KIRA_SYSFS_MGLRU_ENABLED "/sys/kernel/mm/lru_gen/enabled"
#define KIRA_SYSFS_MGLRU_MIN_TTL "/sys/kernel/mm/lru_gen/min_ttl_ms"

static int write_sysfs_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(val);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, val + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            (void)close(fd);
            return -err;
        }
        off += (size_t)n;
    }
    if (close(fd) < 0) {
        return -errno;
    }
    return 0;
}

static bool is_unprivileged_sysfs_err(int rc) {
    return rc == -EACCES || rc == -EROFS || rc == -ENOENT || rc == -EPERM;
}

void kira_mglru_psi_default_cfg(kira_mglru_psi_cfg_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->lru_gen_mask   = KIRA_MGLRU_ENABLE_MASK;
    cfg->min_ttl_ms     = KIRA_MGLRU_MIN_TTL_MS;
    cfg->some_stall_us  = 150000U;
    cfg->some_window_us = 1000000U;
    cfg->full_stall_us  = 70000U;
    cfg->full_window_us = 1000000U;
}

int kira_psi_format_trigger(bool is_full, uint32_t stall_us, uint32_t window_us,
                            char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0U) {
        return -EINVAL;
    }
    if (window_us < KIRA_PSI_MIN_WIN_US || window_us > KIRA_PSI_MAX_WIN_US ||
        stall_us == 0U || stall_us > window_us) {
        out_buf[0] = '\0';
        return -EINVAL;
    }
    char tmp[64];
    int n = snprintf(tmp, sizeof(tmp), "%s %" PRIu32 " %" PRIu32,
                     is_full ? "full" : "some", stall_us, window_us);
    if (n < 0 || (size_t)n >= sizeof(tmp) || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -ENOSPC;
    }
    memcpy(out_buf, tmp, (size_t)n + 1U);
    return 0;
}

kira_psi_level_t kira_psi_classify(double some_avg10, double full_avg10) {
    if (full_avg10 >= 10.0 || some_avg10 >= 50.0) {
        return KIRA_MGLRU_PSI_CRITICAL;
    }
    if (some_avg10 >= 15.0 || full_avg10 >= 2.0) {
        return KIRA_MGLRU_PSI_ELEVATED;
    }
    return KIRA_MGLRU_PSI_NONE;
}

int kira_mglru_apply_live(const kira_mglru_psi_cfg_t *cfg, bool *out_applied) {
    if (out_applied) {
        *out_applied = false;
    }
    if (!cfg) {
        return -EINVAL;
    }

    char mask_buf[32];
    char ttl_buf[32];
    (void)snprintf(mask_buf, sizeof(mask_buf), "0x%04" PRIx32 "\n", cfg->lru_gen_mask);
    (void)snprintf(ttl_buf, sizeof(ttl_buf), "%" PRIu32 "\n", cfg->min_ttl_ms);

    int rc = write_sysfs_str(KIRA_SYSFS_MGLRU_ENABLED, mask_buf);
    if (rc < 0) {
        if (is_unprivileged_sysfs_err(rc)) {
            return 0;
        }
        return rc;
    }

    rc = write_sysfs_str(KIRA_SYSFS_MGLRU_MIN_TTL, ttl_buf);
    if (rc < 0) {
        if (is_unprivileged_sysfs_err(rc)) {
            return 0;
        }
        return rc;
    }

    if (out_applied) {
        *out_applied = true;
    }
    return 0;
}

int kira_process_mrelease_pidfd(int pidfd) {
    if (pidfd < 0) {
        return -EINVAL;
    }
#ifdef SYS_process_mrelease
    long rc = syscall(SYS_process_mrelease, pidfd, 0U);
    if (rc < 0) {
        return -errno;
    }
    return 0;
#else
    return -ENOSYS;
#endif
}

int kira_secret_alloc(size_t len, kira_secret_buf_t *out) {
    if (!out || len == 0U || len > KIRA_SECRET_MAX_BYTES) {
        return -EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->fd = -1;

#ifdef SYS_memfd_secret
    long sfd = syscall(SYS_memfd_secret, (unsigned int)O_CLOEXEC);
    if (sfd >= 0) {
        if (ftruncate((int)sfd, (off_t)len) == 0) {
            void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, (int)sfd, 0);
            if (p != MAP_FAILED) {
                (void)madvise(p, len, MADV_DONTFORK);
                (void)mlock(p, len);
                out->fd = (int)sfd;
                out->ptr = p;
                out->len = len;
                out->used_memfd_secret = true;
                return 0;
            }
        }
        int err = errno;
        (void)close((int)sfd);
        if (err != ENOSYS && err != EPERM && err != EACCES) {
            return -err;
        }
    } else if (errno != ENOSYS && errno != EPERM && errno != EACCES) {
        return -errno;
    }
#endif

    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return -errno;
    }
#ifdef MADV_DONTDUMP
    (void)madvise(p, len, MADV_DONTDUMP);
#endif
    if (madvise(p, len, MADV_WIPEONFORK) != 0 && errno == EINVAL) {
        (void)madvise(p, len, MADV_DONTFORK);
    }
    (void)mlock(p, len);

    out->fd = -1;
    out->ptr = p;
    out->len = len;
    out->used_memfd_secret = false;
    return 0;
}

void kira_secret_burn(kira_secret_buf_t *buf) {
    if (!buf) {
        return;
    }
    if (buf->ptr && buf->len > 0U) {
        kira_secure_zero(buf->ptr, buf->len);
        (void)munlock(buf->ptr, buf->len);
        (void)munmap(buf->ptr, buf->len);
    }
    if (buf->fd >= 0) {
        (void)close(buf->fd);
    }
    kira_secure_zero(buf, sizeof(*buf));
    buf->fd = -1;
}

int kira_mglru_psi_selftest(void) {
    kira_mglru_psi_cfg_t cfg;
    kira_mglru_psi_default_cfg(&cfg);
    if (cfg.lru_gen_mask != KIRA_MGLRU_ENABLE_MASK ||
        cfg.min_ttl_ms != KIRA_MGLRU_MIN_TTL_MS) {
        return -1;
    }

    char trig[64];
    if (kira_psi_format_trigger(false, cfg.some_stall_us, cfg.some_window_us,
                                trig, sizeof(trig)) != 0 ||
        strcmp(trig, "some 150000 1000000") != 0) {
        return -2;
    }
    if (kira_psi_format_trigger(true, cfg.full_stall_us, cfg.full_window_us,
                                trig, sizeof(trig)) != 0 ||
        strcmp(trig, "full 70000 1000000") != 0) {
        return -3;
    }
    if (kira_psi_format_trigger(false, 0U, 1000000U, trig, sizeof(trig)) >= 0 ||
        kira_psi_format_trigger(false, 100000U, 499999U, trig, sizeof(trig)) >= 0 ||
        kira_psi_format_trigger(false, 100000U, 10000001U, trig, sizeof(trig)) >= 0 ||
        kira_psi_format_trigger(true, 2000000U, 1000000U, trig, sizeof(trig)) >= 0 ||
        kira_psi_format_trigger(false, 100000U, 1000000U, trig, 8U) >= 0) {
        return -4;
    }

    if (kira_psi_classify(0.0, 0.0) != KIRA_MGLRU_PSI_NONE ||
        kira_psi_classify(14.9, 1.9) != KIRA_MGLRU_PSI_NONE ||
        kira_psi_classify(15.0, 0.0) != KIRA_MGLRU_PSI_ELEVATED ||
        kira_psi_classify(1.0, 2.0) != KIRA_MGLRU_PSI_ELEVATED ||
        kira_psi_classify(50.0, 0.0) != KIRA_MGLRU_PSI_CRITICAL ||
        kira_psi_classify(5.0, 10.0) != KIRA_MGLRU_PSI_CRITICAL) {
        return -5;
    }

    bool applied = true;
    if (kira_mglru_apply_live(&cfg, &applied) != 0 ||
        kira_mglru_apply_live(NULL, &applied) >= 0) {
        return -6;
    }

    if (kira_process_mrelease_pidfd(-1) != -EINVAL) {
        return -7;
    }

    kira_secret_buf_t sbuf;
    if (kira_secret_alloc(0U, &sbuf) >= 0 ||
        kira_secret_alloc(KIRA_SECRET_MAX_BYTES + 1U, &sbuf) >= 0 ||
        kira_secret_alloc(4096U, NULL) >= 0) {
        return -8;
    }
    if (kira_secret_alloc(4096U, &sbuf) != 0 || !sbuf.ptr || sbuf.len != 4096U) {
        return -9;
    }
    memset(sbuf.ptr, 0xA5, sbuf.len);
    if (((const uint8_t *)sbuf.ptr)[0] != 0xA5U ||
        ((const uint8_t *)sbuf.ptr)[4095] != 0xA5U) {
        kira_secret_burn(&sbuf);
        return -10;
    }
    kira_secret_burn(&sbuf);
    if (sbuf.ptr != NULL || sbuf.len != 0U || sbuf.fd != -1 || sbuf.used_memfd_secret) {
        return -11;
    }
    kira_secret_burn(&sbuf);
    return 0;
}
