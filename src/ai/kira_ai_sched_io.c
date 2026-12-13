#define _GNU_SOURCE

#include "kira_ai_sched_io.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

static bool read_cpu_capacity(int cpu_id, unsigned long *out_cap) {
    char path[128];
    char buf[64];
    int n = snprintf(path, sizeof(path),
                     "/sys/devices/system/cpu/cpu%d/cpu_capacity", cpu_id);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return false;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }

    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1U);
    } while (r < 0 && errno == EINTR);
    close(fd);

    if (r <= 0) {
        return false;
    }
    buf[r] = '\0';

    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(buf, &end, 10);
    if (errno != 0 || end == buf) {
        return false;
    }

    *out_cap = val;
    return true;
}

int kira_ai_pin_pcores(kira_ai_pcore_info_t *out_info) {
    kira_ai_pcore_info_t info;
    memset(&info, 0, sizeof(info));

    cpu_set_t allowed;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0) {
        if (out_info != NULL) {
            *out_info = info;
        }
        return -1;
    }

    int allowed_count = CPU_COUNT(&allowed);
    if (allowed_count <= 0) {
        if (out_info != NULL) {
            *out_info = info;
        }
        return 0;
    }
    info.total_allowed_cpus = (uint32_t)allowed_count;

    unsigned long caps[CPU_SETSIZE];
    bool has_cap[CPU_SETSIZE];
    memset(caps, 0, sizeof(caps));
    memset(has_cap, 0, sizeof(has_cap));

    unsigned long max_cap = 0;
    unsigned long min_cap = ULONG_MAX;
    uint32_t readable = 0;

    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (!CPU_ISSET(cpu, &allowed)) {
            continue;
        }
        unsigned long cap = 0;
        if (read_cpu_capacity(cpu, &cap)) {
            caps[cpu] = cap;
            has_cap[cpu] = true;
            ++readable;
            if (cap > max_cap) {
                max_cap = cap;
            }
            if (cap < min_cap) {
                min_cap = cap;
            }
        }
    }

    cpu_set_t pcore_candidates;
    CPU_ZERO(&pcore_candidates);

    /*
     * Only restrict to P-cores if every allowed CPU exposes sysfs cpu_capacity
     * and capacities are heterogeneous (max_cap > min_cap). Otherwise fall back
     * to all allowed CPUs.
     */
    if (readable == info.total_allowed_cpus && max_cap > min_cap && max_cap > 0) {
        for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
            if (CPU_ISSET(cpu, &allowed) && has_cap[cpu] && caps[cpu] == max_cap) {
                CPU_SET(cpu, &pcore_candidates);
            }
        }
    } else {
        pcore_candidates = allowed;
    }

    /* Strictly intersect with allowed cpuset so container limits are never violated. */
    cpu_set_t target_mask;
    CPU_ZERO(&target_mask);
    CPU_AND(&target_mask, &pcore_candidates, &allowed);

    if (CPU_COUNT(&target_mask) == 0) {
        target_mask = allowed;
    }

    info.pcore_count = (uint32_t)CPU_COUNT(&target_mask);

    if (sched_setaffinity(0, sizeof(target_mask), &target_mask) == 0) {
        info.pinned_ok = true;
    } else {
        /* Best-effort: graceful on EPERM or restricted container environments. */
        info.pinned_ok = false;
    }

    if (out_info != NULL) {
        *out_info = info;
    }
    return 0;
}

ssize_t kira_gguf_stream_read(int fd,
                              void *buf,
                              size_t len,
                              off_t offset,
                              bool *out_used_dontcache) {
    if (out_used_dontcache != NULL) {
        *out_used_dontcache = false;
    }

    if (fd < 0 || offset < 0 || (len > 0 && buf == NULL) || len > (size_t)SSIZE_MAX) {
        errno = EINVAL;
        return -1;
    }

    if (len == 0) {
        return 0;
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;
    bool try_dontcache = true;
    bool used_dontcache = false;

    while (total < len) {
        size_t remaining = len - total;
        off_t cur_off = offset + (off_t)total;

        if (try_dontcache) {
            struct iovec iov;
            iov.iov_base = dst + total;
            iov.iov_len = remaining;

            ssize_t n = preadv2(fd, &iov, 1, cur_off, (int)KIRA_RWF_DONTCACHE);
            if (n > 0) {
                total += (size_t)n;
                used_dontcache = true;
                continue;
            }
            if (n == 0) {
                used_dontcache = true;
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP) {
                try_dontcache = false;
                used_dontcache = false;
                /* Fall through to pread + posix_fadvise fallback. */
            } else {
                return -1;
            }
        }

        ssize_t n = pread(fd, dst + total, remaining, cur_off);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }

    if (!try_dontcache && total > 0) {
        (void)posix_fadvise(fd, offset, (off_t)total, POSIX_FADV_DONTNEED);
    }

    if (out_used_dontcache != NULL) {
        *out_used_dontcache = (try_dontcache && used_dontcache);
    }

    return (ssize_t)total;
}
