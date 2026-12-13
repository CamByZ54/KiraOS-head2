#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * KiraOS v0.1.0-alpha — RFC-W22-T3 N12 Part 2
 * CI-Only LD_PRELOAD Fault-Injection Interposer (build/libkiraverify.so)
 *
 * Strictly compiled as a standalone shared object during `make qa`
 * (-shared -fPIC -ldl) and NEVER linked into release binaries.
 *
 * Environment variables (read once in library constructor):
 *   KIRA_VERIFY_FAULT : "enospc" | "eintr" | "short-read"
 *   KIRA_VERIFY_NTH   : 1-based uint32 call index (>= 1)
 */

typedef ssize_t (*kira_read_fn)(int fd, void *buf, size_t count);
typedef ssize_t (*kira_write_fn)(int fd, const void *buf, size_t count);

enum kira_verify_fault_kind {
    KIRA_FAULT_NONE = 0,
    KIRA_FAULT_ENOSPC = 1,
    KIRA_FAULT_EINTR = 2,
    KIRA_FAULT_SHORT_READ = 3
};

static _Atomic(kira_read_fn) g_real_read = NULL;
static _Atomic(kira_write_fn) g_real_write = NULL;

static _Atomic int g_fault_kind = KIRA_FAULT_NONE;
static _Atomic uint32_t g_nth_call = 0;

static _Atomic uint32_t g_read_calls = 0;
static _Atomic uint32_t g_write_calls = 0;

static _Thread_local int tl_reentrancy_depth = 0;

static kira_read_fn kira_resolve_read(void) {
    kira_read_fn fn = atomic_load_explicit(&g_real_read, memory_order_acquire);
    if (fn != NULL) {
        return fn;
    }

    void *sym = dlsym(RTLD_NEXT, "read");
    if (sym != NULL) {
        memcpy(&fn, &sym, sizeof(fn));
        atomic_store_explicit(&g_real_read, fn, memory_order_release);
    }
    return fn;
}

static kira_write_fn kira_resolve_write(void) {
    kira_write_fn fn = atomic_load_explicit(&g_real_write, memory_order_acquire);
    if (fn != NULL) {
        return fn;
    }

    void *sym = dlsym(RTLD_NEXT, "write");
    if (sym != NULL) {
        memcpy(&fn, &sym, sizeof(fn));
        atomic_store_explicit(&g_real_write, fn, memory_order_release);
    }
    return fn;
}

static int kira_parse_nth(const char *val, uint32_t *out_nth) {
    if (val == NULL || val[0] == '\0' || val[0] == '-') {
        return -1;
    }

    char *end = NULL;
    int saved_errno = errno;
    errno = 0;
    unsigned long parsed = strtoul(val, &end, 10);
    int parse_errno = errno;
    errno = saved_errno;

    if (parse_errno != 0 || end == val || *end != '\0') {
        return -1;
    }
    if (parsed < 1UL || parsed > (unsigned long)UINT32_MAX) {
        return -1;
    }

    *out_nth = (uint32_t)parsed;
    return 0;
}

__attribute__((constructor))
static void kira_verifier_preload_init(void) {
    tl_reentrancy_depth++;

    (void)kira_resolve_read();
    (void)kira_resolve_write();

    const char *fault_env = getenv("KIRA_VERIFY_FAULT");
    const char *nth_env = getenv("KIRA_VERIFY_NTH");

    int kind = KIRA_FAULT_NONE;
    if (fault_env != NULL) {
        if (strcmp(fault_env, "enospc") == 0) {
            kind = KIRA_FAULT_ENOSPC;
        } else if (strcmp(fault_env, "eintr") == 0) {
            kind = KIRA_FAULT_EINTR;
        } else if (strcmp(fault_env, "short-read") == 0) {
            kind = KIRA_FAULT_SHORT_READ;
        }
    }

    uint32_t nth = 0;
    if (kind != KIRA_FAULT_NONE) {
        if (nth_env == NULL || nth_env[0] == '\0') {
            nth = 1u;
        } else if (kira_parse_nth(nth_env, &nth) != 0) {
            kind = KIRA_FAULT_NONE;
            nth = 0u;
        }
    }

    atomic_store_explicit(&g_nth_call, nth, memory_order_relaxed);
    atomic_store_explicit(&g_fault_kind, kind, memory_order_release);

    tl_reentrancy_depth--;
}

ssize_t read(int fd, void *buf, size_t count) {
    if (tl_reentrancy_depth > 0) {
        return (ssize_t)syscall(SYS_read, fd, buf, count);
    }

    tl_reentrancy_depth++;

    kira_read_fn real_fn = kira_resolve_read();
    int kind = atomic_load_explicit(&g_fault_kind, memory_order_acquire);
    uint32_t nth = atomic_load_explicit(&g_nth_call, memory_order_relaxed);

    if (kind != KIRA_FAULT_NONE && nth >= 1u) {
        uint32_t call_num =
            atomic_fetch_add_explicit(&g_read_calls, 1u, memory_order_relaxed) + 1u;

        if (call_num == nth) {
            if (kind == KIRA_FAULT_EINTR) {
                tl_reentrancy_depth--;
                errno = EINTR;
                return -1;
            }
            if (kind == KIRA_FAULT_SHORT_READ && count > 1u) {
                count = 1u;
            }
        }
    }

    ssize_t ret;
    if (real_fn != NULL) {
        ret = real_fn(fd, buf, count);
    } else {
        ret = (ssize_t)syscall(SYS_read, fd, buf, count);
    }

    tl_reentrancy_depth--;
    return ret;
}

ssize_t write(int fd, const void *buf, size_t count) {
    if (tl_reentrancy_depth > 0) {
        return (ssize_t)syscall(SYS_write, fd, buf, count);
    }

    tl_reentrancy_depth++;

    kira_write_fn real_fn = kira_resolve_write();
    int kind = atomic_load_explicit(&g_fault_kind, memory_order_acquire);
    uint32_t nth = atomic_load_explicit(&g_nth_call, memory_order_relaxed);

    if (kind != KIRA_FAULT_NONE && nth >= 1u) {
        uint32_t call_num =
            atomic_fetch_add_explicit(&g_write_calls, 1u, memory_order_relaxed) + 1u;

        if (call_num == nth) {
            if (kind == KIRA_FAULT_ENOSPC) {
                tl_reentrancy_depth--;
                errno = ENOSPC;
                return -1;
            }
            if (kind == KIRA_FAULT_EINTR) {
                tl_reentrancy_depth--;
                errno = EINTR;
                return -1;
            }
        }
    }

    ssize_t ret;
    if (real_fn != NULL) {
        ret = real_fn(fd, buf, count);
    } else {
        ret = (ssize_t)syscall(SYS_write, fd, buf, count);
    }

    tl_reentrancy_depth--;
    return ret;
}
