#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_rundown.h"

#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <time.h>

#ifdef __linux__
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

/* --------------------------------------------------------------------------
 * Internal CPU relax & futex wait/wake helpers (0 B BSS, zero heap)
 * -------------------------------------------------------------------------- */

static inline void kira_rundown_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#else
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

static uint64_t kira_rundown_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

#if defined(__linux__) && defined(__BYTE_ORDER__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
static void kira_rundown_wake_all(kira_rundown_ref_t *ref) {
    (void)syscall(SYS_futex, (void *)&ref->count, FUTEX_WAKE_PRIVATE,
                  INT_MAX, NULL, NULL, 0);
}

static void kira_rundown_futex_wait(kira_rundown_ref_t *ref,
                                    uint32_t expected_lo,
                                    bool has_timeout,
                                    uint64_t rem_ns) {
    struct timespec ts;
    const struct timespec *pts = NULL;
    if (has_timeout) {
        ts.tv_sec = (time_t)(rem_ns / 1000000000ULL);
        ts.tv_nsec = (long)(rem_ns % 1000000000ULL);
        pts = &ts;
    }
    (void)syscall(SYS_futex, (void *)&ref->count, FUTEX_WAIT_PRIVATE,
                  expected_lo, pts, NULL, 0);
}
#else
static void kira_rundown_wake_all(kira_rundown_ref_t *ref) {
    (void)ref;
}

static void kira_rundown_futex_wait(kira_rundown_ref_t *ref,
                                    uint32_t expected_lo,
                                    bool has_timeout,
                                    uint64_t rem_ns) {
    (void)ref;
    (void)expected_lo;
    (void)has_timeout;
    (void)rem_ns;
    (void)sched_yield();
}
#endif

/* --------------------------------------------------------------------------
 * Core API
 * -------------------------------------------------------------------------- */

void kira_rundown_init(kira_rundown_ref_t *ref) {
    if (ref == NULL) {
        return;
    }
    atomic_init(&ref->count, (uintptr_t)0U);
}

kira_rundown_err_t kira_rundown_acquire_bulk(kira_rundown_ref_t *ref, uintptr_t n) {
    if (ref == NULL || n == 0U) {
        return KIRA_RUNDOWN_ERR_INVALID;
    }
    if (n > KIRA_RUNDOWN_COUNT_MAX) {
        return KIRA_RUNDOWN_ERR_OVERFLOW;
    }

    uintptr_t cur = atomic_load_explicit(&ref->count, memory_order_relaxed);
    for (;;) {
        if ((cur & KIRA_RUNDOWN_ACTIVE) != 0U) {
            return KIRA_RUNDOWN_ERR_ACTIVE;
        }
        uintptr_t active = cur >> KIRA_RUNDOWN_COUNT_SHIFT;
        if (active > KIRA_RUNDOWN_COUNT_MAX - n) {
            return KIRA_RUNDOWN_ERR_OVERFLOW;
        }
        uintptr_t next = (active + n) << KIRA_RUNDOWN_COUNT_SHIFT;
        if (atomic_compare_exchange_weak_explicit(
                &ref->count, &cur, next,
                memory_order_acquire, memory_order_relaxed)) {
            return KIRA_RUNDOWN_OK;
        }
    }
}

bool kira_rundown_acquire(kira_rundown_ref_t *ref) {
    return kira_rundown_acquire_bulk(ref, (uintptr_t)1U) == KIRA_RUNDOWN_OK;
}

kira_rundown_err_t kira_rundown_release_bulk(kira_rundown_ref_t *ref, uintptr_t n) {
    if (ref == NULL || n == 0U) {
        return KIRA_RUNDOWN_ERR_INVALID;
    }
    if (n > KIRA_RUNDOWN_COUNT_MAX) {
        return KIRA_RUNDOWN_ERR_UNDERFLOW;
    }

    uintptr_t cur = atomic_load_explicit(&ref->count, memory_order_relaxed);
    for (;;) {
        uintptr_t active = cur >> KIRA_RUNDOWN_COUNT_SHIFT;
        if (active < n) {
            return KIRA_RUNDOWN_ERR_UNDERFLOW;
        }
        uintptr_t next = ((active - n) << KIRA_RUNDOWN_COUNT_SHIFT) |
                         (cur & KIRA_RUNDOWN_ACTIVE);
        if (atomic_compare_exchange_weak_explicit(
                &ref->count, &cur, next,
                memory_order_acq_rel, memory_order_relaxed)) {
            if (next == KIRA_RUNDOWN_ACTIVE) {
                kira_rundown_wake_all(ref);
            }
            return KIRA_RUNDOWN_OK;
        }
    }
}

kira_rundown_err_t kira_rundown_release(kira_rundown_ref_t *ref) {
    return kira_rundown_release_bulk(ref, (uintptr_t)1U);
}

static kira_rundown_err_t kira_rundown_wait_impl(kira_rundown_ref_t *ref,
                                                 bool has_timeout,
                                                 uint64_t timeout_ns) {
    if (ref == NULL) {
        return KIRA_RUNDOWN_ERR_INVALID;
    }

    /* Atomically set RUNDOWN_ACTIVE (bit 0) so no new readers can enter. */
    uintptr_t prev = atomic_fetch_or_explicit(
        &ref->count, KIRA_RUNDOWN_ACTIVE, memory_order_acq_rel);

    /* Fast path: zero readers were active when teardown began. */
    if ((prev >> KIRA_RUNDOWN_COUNT_SHIFT) == 0U) {
        return KIRA_RUNDOWN_OK;
    }

    if (has_timeout && timeout_ns == 0ULL) {
        uintptr_t now_val = atomic_load_explicit(&ref->count, memory_order_acquire);
        return ((now_val >> KIRA_RUNDOWN_COUNT_SHIFT) == 0U)
                   ? KIRA_RUNDOWN_OK
                   : KIRA_RUNDOWN_ERR_TIMEOUT;
    }

    uint64_t deadline_ns = 0ULL;
    if (has_timeout) {
        uint64_t start_ns = kira_rundown_mono_ns();
        deadline_ns = (UINT64_MAX - start_ns < timeout_ns)
                          ? UINT64_MAX
                          : (start_ns + timeout_ns);
    }

    for (;;) {
        /* Brief spin phase to avoid syscall overhead on short critical sections. */
        for (unsigned int spin = 0U; spin < 64U; ++spin) {
            uintptr_t val = atomic_load_explicit(&ref->count, memory_order_acquire);
            if ((val >> KIRA_RUNDOWN_COUNT_SHIFT) == 0U) {
                return KIRA_RUNDOWN_OK;
            }
            kira_rundown_cpu_relax();
        }

        uintptr_t val = atomic_load_explicit(&ref->count, memory_order_acquire);
        if ((val >> KIRA_RUNDOWN_COUNT_SHIFT) == 0U) {
            return KIRA_RUNDOWN_OK;
        }

        uint64_t rem_ns = 0ULL;
        if (has_timeout) {
            uint64_t now_ns = kira_rundown_mono_ns();
            if (now_ns >= deadline_ns) {
                return KIRA_RUNDOWN_ERR_TIMEOUT;
            }
            rem_ns = deadline_ns - now_ns;
        }

        /*
         * If the low 32 bits match `val`, sleep in kernel futex until a
         * release wakes us (or spurious wakeup / timeout).
         */
        uint32_t lo = (uint32_t)(val & 0xFFFFFFFFU);
        if (lo != (uint32_t)KIRA_RUNDOWN_ACTIVE) {
            kira_rundown_futex_wait(ref, lo, has_timeout, rem_ns);
        } else {
            (void)sched_yield();
        }
    }
}

kira_rundown_err_t kira_rundown_wait_for_release(kira_rundown_ref_t *ref) {
    return kira_rundown_wait_impl(ref, false, 0ULL);
}

kira_rundown_err_t kira_rundown_wait_for_release_timeout(kira_rundown_ref_t *ref,
                                                         uint64_t timeout_ns) {
    return kira_rundown_wait_impl(ref, true, timeout_ns);
}

kira_rundown_err_t kira_rundown_mark_completed(kira_rundown_ref_t *ref) {
    if (ref == NULL) {
        return KIRA_RUNDOWN_ERR_INVALID;
    }
    uintptr_t expected = 0U;
    if (atomic_compare_exchange_strong_explicit(
            &ref->count, &expected, KIRA_RUNDOWN_ACTIVE,
            memory_order_acq_rel, memory_order_acquire)) {
        return KIRA_RUNDOWN_OK;
    }
    if (expected == KIRA_RUNDOWN_ACTIVE) {
        return KIRA_RUNDOWN_OK;
    }
    return KIRA_RUNDOWN_ERR_BUSY;
}

kira_rundown_err_t kira_rundown_reinit(kira_rundown_ref_t *ref) {
    if (ref == NULL) {
        return KIRA_RUNDOWN_ERR_INVALID;
    }
    uintptr_t cur = atomic_load_explicit(&ref->count, memory_order_acquire);
    for (;;) {
        if ((cur >> KIRA_RUNDOWN_COUNT_SHIFT) != 0U) {
            return KIRA_RUNDOWN_ERR_BUSY;
        }
        if (atomic_compare_exchange_weak_explicit(
                &ref->count, &cur, (uintptr_t)0U,
                memory_order_release, memory_order_acquire)) {
            return KIRA_RUNDOWN_OK;
        }
    }
}

bool kira_rundown_is_active(const kira_rundown_ref_t *ref) {
    if (ref == NULL) {
        return true;
    }
    return (atomic_load_explicit(&ref->count, memory_order_acquire) &
            KIRA_RUNDOWN_ACTIVE) != 0U;
}

uintptr_t kira_rundown_active_count(const kira_rundown_ref_t *ref) {
    if (ref == NULL) {
        return 0U;
    }
    return atomic_load_explicit(&ref->count, memory_order_acquire) >>
           KIRA_RUNDOWN_COUNT_SHIFT;
}

int kira_rundown_selftest(void) {
    kira_rundown_ref_t r;
    kira_rundown_init(&r);

    if (kira_rundown_is_active(&r) || kira_rundown_active_count(&r) != 0U) {
        return -1;
    }
    if (!kira_rundown_acquire(&r) || kira_rundown_active_count(&r) != 1U) {
        return -2;
    }
    if (kira_rundown_acquire_bulk(&r, 4U) != KIRA_RUNDOWN_OK ||
        kira_rundown_active_count(&r) != 5U) {
        return -3;
    }
    if (kira_rundown_acquire_bulk(&r, KIRA_RUNDOWN_COUNT_MAX) !=
        KIRA_RUNDOWN_ERR_OVERFLOW) {
        return -4;
    }
    if (kira_rundown_release_bulk(&r, 6U) != KIRA_RUNDOWN_ERR_UNDERFLOW) {
        return -5;
    }
    if (kira_rundown_release_bulk(&r, 5U) != KIRA_RUNDOWN_OK ||
        kira_rundown_active_count(&r) != 0U) {
        return -6;
    }
    if (kira_rundown_wait_for_release(&r) != KIRA_RUNDOWN_OK ||
        !kira_rundown_is_active(&r)) {
        return -7;
    }
    if (kira_rundown_acquire(&r)) {
        return -8;
    }
    if (kira_rundown_reinit(&r) != KIRA_RUNDOWN_OK ||
        kira_rundown_is_active(&r) || !kira_rundown_acquire(&r)) {
        return -9;
    }
    if (kira_rundown_release(&r) != KIRA_RUNDOWN_OK) {
        return -10;
    }
    return 0;
}
