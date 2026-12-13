#ifndef KIRA_RUNDOWN_H
#define KIRA_RUNDOWN_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * N136 Kira-Rundown: Clean-room lock-free pointer-sized rundown protection
 * primitive modeled on NT ExAcquireRundownProtection /
 * ExWaitForRundownProtectionRelease in pure ISO C11 (<stdatomic.h>).
 *
 * Layout of single atomic_uintptr_t (`count`):
 *   - bit 0         : KIRA_RUNDOWN_ACTIVE (1 = teardown initiated, fail-closed)
 *   - bits 1..N-1   : active reader reference count (shifted left by 1)
 *
 * Guarantees:
 *   - sizeof(kira_rundown_ref_t) == sizeof(uintptr_t) (8 bytes on 64-bit)
 *   - Zero static BSS, zero heap allocations
 *   - Overflow protection on acquire / bulk acquire
 *   - Underflow protection on release / bulk release
 *   - Safe re-initialization after full drain
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_RUNDOWN_ACTIVE      ((uintptr_t)1U)
#define KIRA_RUNDOWN_COUNT_SHIFT 1U
#define KIRA_RUNDOWN_COUNT_INC   ((uintptr_t)1U << KIRA_RUNDOWN_COUNT_SHIFT)
#define KIRA_RUNDOWN_COUNT_MAX   (UINTPTR_MAX >> KIRA_RUNDOWN_COUNT_SHIFT)

typedef enum {
    KIRA_RUNDOWN_OK            =  0,
    KIRA_RUNDOWN_ERR_INVALID   = -1, /* NULL pointer or zero count */
    KIRA_RUNDOWN_ERR_ACTIVE    = -2, /* Rundown already active (fail-closed) */
    KIRA_RUNDOWN_ERR_OVERFLOW  = -3, /* Reference count would overflow */
    KIRA_RUNDOWN_ERR_UNDERFLOW = -4, /* Release count exceeds active readers */
    KIRA_RUNDOWN_ERR_BUSY      = -5, /* Active readers still present */
    KIRA_RUNDOWN_ERR_TIMEOUT   = -6  /* Bounded wait expired before drain */
} kira_rundown_err_t;

typedef struct {
    atomic_uintptr_t count;
} kira_rundown_ref_t;

_Static_assert(sizeof(kira_rundown_ref_t) == sizeof(uintptr_t),
               "kira_rundown_ref_t must be strictly pointer-sized");

/* Initialize a rundown reference to unlocked, 0 active readers. */
void kira_rundown_init(kira_rundown_ref_t *ref);

/*
 * Acquire a single rundown reference (lock-free CAS loop).
 * Returns true if acquired, false if rundown is active, ref is NULL, or overflow.
 */
bool kira_rundown_acquire(kira_rundown_ref_t *ref);

/*
 * Acquire `n` rundown references atomically (n >= 1).
 * Fails closed with KIRA_RUNDOWN_ERR_ACTIVE or KIRA_RUNDOWN_ERR_OVERFLOW.
 */
kira_rundown_err_t kira_rundown_acquire_bulk(kira_rundown_ref_t *ref, uintptr_t n);

/*
 * Release a single rundown reference.
 * Wakes any thread blocked in kira_rundown_wait_for_release() when count hits 0.
 */
kira_rundown_err_t kira_rundown_release(kira_rundown_ref_t *ref);

/*
 * Release `n` rundown references atomically (n >= 1).
 * Rejects underflow with KIRA_RUNDOWN_ERR_UNDERFLOW without corrupting state.
 */
kira_rundown_err_t kira_rundown_release_bulk(kira_rundown_ref_t *ref, uintptr_t n);

/*
 * Initiate teardown (set bit 0 = KIRA_RUNDOWN_ACTIVE) and block until all
 * active readers have drained to 0.
 */
kira_rundown_err_t kira_rundown_wait_for_release(kira_rundown_ref_t *ref);

/*
 * Initiate teardown (set bit 0 = KIRA_RUNDOWN_ACTIVE) and wait up to
 * `timeout_ns` nanoseconds for active readers to drain to 0.
 * If timeout_ns == 0, performs a non-blocking poll after setting RUNDOWN_ACTIVE.
 * On timeout, RUNDOWN_ACTIVE remains set so no new readers can enter.
 */
kira_rundown_err_t kira_rundown_wait_for_release_timeout(kira_rundown_ref_t *ref,
                                                         uint64_t timeout_ns);

/*
 * Mark rundown completed without blocking when caller expects 0 active readers.
 * Fails with KIRA_RUNDOWN_ERR_BUSY if any reader is still active.
 */
kira_rundown_err_t kira_rundown_mark_completed(kira_rundown_ref_t *ref);

/*
 * Re-initialize a drained rundown reference back to 0 active readers and
 * RUNDOWN_ACTIVE cleared. Fails with KIRA_RUNDOWN_ERR_BUSY if any reader is
 * still active.
 */
kira_rundown_err_t kira_rundown_reinit(kira_rundown_ref_t *ref);

/* Inspection helpers (lock-free atomic loads). */
bool      kira_rundown_is_active(const kira_rundown_ref_t *ref);
uintptr_t kira_rundown_active_count(const kira_rundown_ref_t *ref);

/* Built-in deterministic self-test (returns 0 on PASS). */
int kira_rundown_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_RUNDOWN_H */
