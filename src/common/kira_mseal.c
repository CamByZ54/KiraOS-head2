#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "kira_mseal.h"

#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * Resolve Linux mseal(2) syscall number:
 *   1. Prefer <sys/syscall.h> SYS_mseal / __NR_mseal when available.
 *   2. Fall back to syscall 462 on x86_64 and arm64 (Linux 6.10+ ABI).
 */
#ifndef KIRA_SYS_MSEAL
#  ifdef SYS_mseal
#    define KIRA_SYS_MSEAL SYS_mseal
#  elif defined(__NR_mseal)
#    define KIRA_SYS_MSEAL __NR_mseal
#  elif defined(__x86_64__) || defined(__aarch64__)
#    define KIRA_SYS_MSEAL 462
#  else
#    define KIRA_SYS_MSEAL (-1)
#  endif
#endif

static size_t kira_mseal_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096U;
    }
    return (size_t)ps;
}

static long kira_invoke_mseal(void *addr, size_t len, unsigned long flags) {
#if KIRA_SYS_MSEAL < 0
    (void)addr;
    (void)len;
    (void)flags;
    errno = ENOSYS;
    return -1;
#else
    return syscall(KIRA_SYS_MSEAL, addr, len, flags);
#endif
}

int kira_mseal_arena_alloc(kira_mseal_arena_t *a, size_t min_bytes) {
    if (a == NULL) {
        errno = EINVAL;
        return -EINVAL;
    }

    a->base      = NULL;
    a->len       = 0;
    a->locked_ro = false;
    a->msealed   = false;

    if (min_bytes == 0 || min_bytes > KIRA_MSEAL_MAX_BYTES) {
        errno = EINVAL;
        return -EINVAL;
    }

    size_t ps = kira_mseal_page_size();
    if (min_bytes > SIZE_MAX - (ps - 1U)) {
        errno = EINVAL;
        return -EINVAL;
    }

    size_t len = ((min_bytes + ps - 1U) / ps) * ps;
    if (len == 0 || len > KIRA_MSEAL_MAX_BYTES) {
        errno = EINVAL;
        return -EINVAL;
    }

    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        int err = errno ? errno : ENOMEM;
        errno = err;
        return -err;
    }

    a->base      = p;
    a->len       = len;
    a->locked_ro = false;
    a->msealed   = false;
    return 0;
}

int kira_mseal_arena_lock(kira_mseal_arena_t *a) {
    if (a == NULL || a->base == NULL || a->len == 0 ||
        a->len > KIRA_MSEAL_MAX_BYTES) {
        errno = EINVAL;
        return -EINVAL;
    }

    /* Idempotent when already RO-locked and permanently sealed. */
    if (a->locked_ro && a->msealed) {
        return 0;
    }

    if (mprotect(a->base, a->len, PROT_READ) != 0) {
        int err = errno ? errno : EPERM;
        errno = err;
        return -err;
    }
    a->locked_ro = true;

    /* Prevent core dumps and non-root ptrace attachment to sealed arenas. */
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

    errno = 0;
    if (kira_invoke_mseal(a->base, a->len, 0UL) == 0) {
        a->msealed = true;
        return 0;
    }

    int err = errno;
    a->msealed = false;
    if (err == ENOSYS) {
        /* Kernel lacks mseal(2); RO lock succeeded, degrade gracefully. */
        return 0;
    }

    errno = err ? err : EPERM;
    return -errno;
}

bool kira_mseal_kernel_supported(void) {
    /*
     * Probe mseal(2) with a non-zero flags argument (currently rejected with
     * EINVAL by Linux mm/mseal.c before touching any VMA). On kernels without
     * mseal(2) this returns ENOSYS; under restrictive seccomp it may return
     * EPERM. No VMA is created or sealed.
     */
    errno = 0;
    long rc = kira_invoke_mseal(NULL, 0U, 1UL);
    if (rc == 0) {
        return true;
    }
    return (errno == EINVAL);
}

void kira_mseal_arena_free(kira_mseal_arena_t *a) {
    if (a == NULL) {
        return;
    }

    if (a->base != NULL && a->len > 0 && !a->msealed) {
        (void)munmap(a->base, a->len);
    }

    a->base      = NULL;
    a->len       = 0;
    a->locked_ro = false;
    a->msealed   = false;
}
