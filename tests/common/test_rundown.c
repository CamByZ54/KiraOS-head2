#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_rundown.h"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* --------------------------------------------------------------------------
 * Unit Tests: single-threaded edge cases, overflow, underflow, timeout, reinit
 * -------------------------------------------------------------------------- */

static void test_basic_lifecycle(void) {
    kira_rundown_ref_t ref;
    kira_rundown_init(&ref);

    assert(sizeof(ref) == sizeof(uintptr_t));
    assert(!kira_rundown_is_active(&ref));
    assert(kira_rundown_active_count(&ref) == 0U);

    assert(kira_rundown_acquire(&ref));
    assert(kira_rundown_active_count(&ref) == 1U);
    assert(kira_rundown_acquire(&ref));
    assert(kira_rundown_active_count(&ref) == 2U);

    assert(kira_rundown_release(&ref) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_active_count(&ref) == 1U);
    assert(kira_rundown_release(&ref) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_active_count(&ref) == 0U);

    /* Underflow rejected cleanly without corrupting state */
    assert(kira_rundown_release(&ref) == KIRA_RUNDOWN_ERR_UNDERFLOW);
    assert(kira_rundown_active_count(&ref) == 0U);

    /* Fast-path wait when 0 readers */
    assert(kira_rundown_wait_for_release(&ref) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_is_active(&ref));
    assert(kira_rundown_active_count(&ref) == 0U);

    /* Acquire fails closed once RUNDOWN_ACTIVE is set */
    assert(!kira_rundown_acquire(&ref));
    assert(kira_rundown_acquire_bulk(&ref, 1U) == KIRA_RUNDOWN_ERR_ACTIVE);

    /* Idempotent wait */
    assert(kira_rundown_wait_for_release(&ref) == KIRA_RUNDOWN_OK);

    /* Re-init after drain */
    assert(kira_rundown_reinit(&ref) == KIRA_RUNDOWN_OK);
    assert(!kira_rundown_is_active(&ref));
    assert(kira_rundown_active_count(&ref) == 0U);
    assert(kira_rundown_acquire(&ref));
    assert(kira_rundown_release(&ref) == KIRA_RUNDOWN_OK);
}

static void test_bulk_overflow_and_invalid(void) {
    kira_rundown_ref_t ref;
    kira_rundown_init(&ref);

    /* NULL and zero-count checks */
    assert(!kira_rundown_acquire(NULL));
    assert(kira_rundown_acquire_bulk(NULL, 1U) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_acquire_bulk(&ref, 0U) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_release(NULL) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_release_bulk(NULL, 1U) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_release_bulk(&ref, 0U) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_wait_for_release(NULL) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_wait_for_release_timeout(NULL, 1000ULL) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_mark_completed(NULL) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_reinit(NULL) == KIRA_RUNDOWN_ERR_INVALID);
    assert(kira_rundown_is_active(NULL));
    assert(kira_rundown_active_count(NULL) == 0U);

    /* Bulk acquire + overflow boundary */
    assert(kira_rundown_acquire_bulk(&ref, 100U) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_active_count(&ref) == 100U);
    assert(kira_rundown_acquire_bulk(&ref, KIRA_RUNDOWN_COUNT_MAX - 99U) ==
           KIRA_RUNDOWN_ERR_OVERFLOW);
    assert(kira_rundown_active_count(&ref) == 100U);

    /* Exact fit to KIRA_RUNDOWN_COUNT_MAX succeeds */
    assert(kira_rundown_acquire_bulk(&ref, KIRA_RUNDOWN_COUNT_MAX - 100U) ==
           KIRA_RUNDOWN_OK);
    assert(kira_rundown_active_count(&ref) == KIRA_RUNDOWN_COUNT_MAX);

    /* Any +1 now overflows */
    assert(!kira_rundown_acquire(&ref));
    assert(kira_rundown_acquire_bulk(&ref, 1U) == KIRA_RUNDOWN_ERR_OVERFLOW);

    /* Release back to 0 */
    assert(kira_rundown_release_bulk(&ref, KIRA_RUNDOWN_COUNT_MAX) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_active_count(&ref) == 0U);

    /* mark_completed when busy vs idle */
    assert(kira_rundown_acquire(&ref));
    assert(kira_rundown_mark_completed(&ref) == KIRA_RUNDOWN_ERR_BUSY);
    assert(kira_rundown_reinit(&ref) == KIRA_RUNDOWN_ERR_BUSY);

    /* Non-blocking timeout while reader held */
    assert(kira_rundown_wait_for_release_timeout(&ref, 0ULL) == KIRA_RUNDOWN_ERR_TIMEOUT);
    assert(kira_rundown_is_active(&ref));
    /* New readers blocked even after timeout */
    assert(!kira_rundown_acquire(&ref));
    /* Short timed wait while still held */
    assert(kira_rundown_wait_for_release_timeout(&ref, 1000000ULL) == KIRA_RUNDOWN_ERR_TIMEOUT);
    /* Release -> wait completes immediately */
    assert(kira_rundown_release(&ref) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_wait_for_release_timeout(&ref, 0ULL) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_mark_completed(&ref) == KIRA_RUNDOWN_OK);
    assert(kira_rundown_reinit(&ref) == KIRA_RUNDOWN_OK);
}

/* --------------------------------------------------------------------------
 * Multi-threaded pthread Stress Test: Zero UAF across thousands of
 * concurrent acquire / release / teardown / re-init cycles
 * -------------------------------------------------------------------------- */

#define STRESS_READERS 6U
#define STRESS_CYCLES  3000U
#define OBJECT_LIVE    0x5A5A5A5AU
#define OBJECT_FREED   0xDEADBEEFU

typedef struct {
    kira_rundown_ref_t ref;
    atomic_uint        state;
    atomic_uint        generation;
    atomic_bool        stop;
    atomic_uint_fast64_t total_reads;
    atomic_uint_fast64_t failed_acquires;
    atomic_uint_fast64_t uaf_violations;
} stress_ctx_t;

static void *stress_reader_thread(void *arg) {
    stress_ctx_t *ctx = (stress_ctx_t *)arg;
    uint64_t local_reads = 0U;
    uint64_t local_fails = 0U;
    uint64_t local_uaf = 0U;

    while (!atomic_load_explicit(&ctx->stop, memory_order_relaxed)) {
        if (kira_rundown_acquire(&ctx->ref)) {
            /* Object MUST be LIVE for the entire duration of the rundown ref */
            unsigned int st1 = atomic_load_explicit(&ctx->state, memory_order_acquire);
            unsigned int gen1 = atomic_load_explicit(&ctx->generation, memory_order_acquire);
            if (st1 != OBJECT_LIVE) {
                ++local_uaf;
            }
            /* Do brief work to widen overlap window with teardown */
            for (volatile int k = 0; k < 8; ++k) {
            }
            unsigned int st2 = atomic_load_explicit(&ctx->state, memory_order_acquire);
            unsigned int gen2 = atomic_load_explicit(&ctx->generation, memory_order_acquire);
            if (st2 != OBJECT_LIVE || gen1 != gen2) {
                ++local_uaf;
            }
            assert(kira_rundown_release(&ctx->ref) == KIRA_RUNDOWN_OK);
            ++local_reads;
        } else {
            ++local_fails;
            sched_yield();
        }
    }

    atomic_fetch_add_explicit(&ctx->total_reads, local_reads, memory_order_relaxed);
    atomic_fetch_add_explicit(&ctx->failed_acquires, local_fails, memory_order_relaxed);
    atomic_fetch_add_explicit(&ctx->uaf_violations, local_uaf, memory_order_relaxed);
    return NULL;
}

static void test_pthread_stress_zero_uaf(void) {
    stress_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    kira_rundown_init(&ctx.ref);
    atomic_init(&ctx.state, OBJECT_LIVE);
    atomic_init(&ctx.generation, 1U);
    atomic_init(&ctx.stop, false);
    atomic_init(&ctx.total_reads, 0U);
    atomic_init(&ctx.failed_acquires, 0U);
    atomic_init(&ctx.uaf_violations, 0U);

    pthread_t threads[STRESS_READERS];
    for (unsigned int i = 0U; i < STRESS_READERS; ++i) {
        assert(pthread_create(&threads[i], NULL, stress_reader_thread, &ctx) == 0);
    }

    for (unsigned int c = 0U; c < STRESS_CYCLES; ++c) {
        /* Let readers accumulate active references */
        if ((c & 3U) == 0U) {
            sched_yield();
        }

        /* Drain all active readers */
        assert(kira_rundown_wait_for_release(&ctx.ref) == KIRA_RUNDOWN_OK);
        assert(kira_rundown_is_active(&ctx.ref));
        assert(kira_rundown_active_count(&ctx.ref) == 0U);

        /* Safe exclusive teardown window: poison object state */
        atomic_store_explicit(&ctx.state, OBJECT_FREED, memory_order_release);
        atomic_fetch_add_explicit(&ctx.generation, 1U, memory_order_acq_rel);

        /* Re-arm object and re-init rundown for next cycle */
        atomic_store_explicit(&ctx.state, OBJECT_LIVE, memory_order_release);
        assert(kira_rundown_reinit(&ctx.ref) == KIRA_RUNDOWN_OK);
    }

    atomic_store_explicit(&ctx.stop, true, memory_order_release);
    assert(kira_rundown_wait_for_release(&ctx.ref) == KIRA_RUNDOWN_OK);

    for (unsigned int i = 0U; i < STRESS_READERS; ++i) {
        assert(pthread_join(threads[i], NULL) == 0);
    }

    uint64_t reads = atomic_load_explicit(&ctx.total_reads, memory_order_acquire);
    uint64_t fails = atomic_load_explicit(&ctx.failed_acquires, memory_order_acquire);
    uint64_t uafs = atomic_load_explicit(&ctx.uaf_violations, memory_order_acquire);

    assert(uafs == 0U);
    assert(reads > 0U);
    printf("PASS: test_rundown stress (%u cycles, %u readers, %llu reads, %llu blocked, 0 UAF)\n",
           STRESS_CYCLES, STRESS_READERS,
           (unsigned long long)reads, (unsigned long long)fails);
}

int main(void) {
    test_basic_lifecycle();
    test_bulk_overflow_and_invalid();
    assert(kira_rundown_selftest() == 0);
    test_pthread_stress_zero_uaf();
    printf("PASS: test_rundown (all N136 assertions passed)\n");
    return 0;
}
