#include "kira_worksteal.h"

#include <stdlib.h>

static bool kira_wsdq_valid_capacity(size_t capacity) {
    return capacity >= KIRA_WSDQ_MIN_CAPACITY &&
           capacity <= KIRA_WSDQ_MAX_CAPACITY &&
           kira_wsdq_is_power_of_two(capacity);
}

kira_wsdq_status_t kira_wsdq_init(kira_wsdq_t *dq, size_t capacity) {
    if (!dq || !kira_wsdq_valid_capacity(capacity)) {
        return KIRA_WSDQ_ERR_INVAL;
    }

    _Atomic kira_wsdq_task_t *buf =
        (_Atomic kira_wsdq_task_t *)calloc(capacity, sizeof(*buf));
    if (!buf) {
        return KIRA_WSDQ_ERR_NOMEM;
    }

    for (size_t i = 0U; i < capacity; ++i) {
        atomic_init(&buf[i], (kira_wsdq_task_t)0U);
    }

    dq->buffer      = buf;
    dq->capacity    = capacity;
    dq->mask        = capacity - 1U;
    dq->owns_buffer = true;
    atomic_init(&dq->top, 0U);
    atomic_init(&dq->bottom, 0U);
    return KIRA_WSDQ_OK;
}

kira_wsdq_status_t kira_wsdq_init_static(kira_wsdq_t *dq,
                                         _Atomic kira_wsdq_task_t *storage,
                                         size_t capacity) {
    if (!dq || !storage || !kira_wsdq_valid_capacity(capacity)) {
        return KIRA_WSDQ_ERR_INVAL;
    }

    for (size_t i = 0U; i < capacity; ++i) {
        atomic_init(&storage[i], (kira_wsdq_task_t)0U);
    }

    dq->buffer      = storage;
    dq->capacity    = capacity;
    dq->mask        = capacity - 1U;
    dq->owns_buffer = false;
    atomic_init(&dq->top, 0U);
    atomic_init(&dq->bottom, 0U);
    return KIRA_WSDQ_OK;
}

void kira_wsdq_destroy(kira_wsdq_t *dq) {
    if (!dq) {
        return;
    }
    if (dq->owns_buffer && dq->buffer) {
        free(dq->buffer);
    }
    dq->buffer      = NULL;
    dq->capacity    = 0U;
    dq->mask        = 0U;
    dq->owns_buffer = false;
    atomic_store_explicit(&dq->top, 0U, memory_order_relaxed);
    atomic_store_explicit(&dq->bottom, 0U, memory_order_relaxed);
}

kira_wsdq_status_t kira_wsdq_reset_at(kira_wsdq_t *dq, uint64_t initial_index) {
    if (!dq || !dq->buffer) {
        return KIRA_WSDQ_ERR_INVAL;
    }
    atomic_store_explicit(&dq->top, initial_index, memory_order_relaxed);
    atomic_store_explicit(&dq->bottom, initial_index, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    return KIRA_WSDQ_OK;
}

kira_wsdq_status_t kira_wsdq_push_bottom(kira_wsdq_t *dq,
                                         kira_wsdq_task_t task) {
    if (!dq || !dq->buffer) {
        return KIRA_WSDQ_ERR_INVAL;
    }

    /*
     * Owner reads bottom relaxed (only owner writes bottom) and top acquire
     * so any prior steal freeing the slot happens-before overwriting it.
     */
    uint64_t b = atomic_load_explicit(&dq->bottom, memory_order_relaxed);
    uint64_t t = atomic_load_explicit(&dq->top, memory_order_acquire);

    int64_t size = (int64_t)(b - t);
    if (size >= (int64_t)dq->capacity) {
        return KIRA_WSDQ_FULL;
    }

    atomic_store_explicit(&dq->buffer[b & dq->mask], task, memory_order_relaxed);
    /*
     * Release fence pairs with thief's acquire load of bottom, guaranteeing
     * the slot write is visible before the incremented bottom is observed.
     */
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&dq->bottom, b + 1U, memory_order_relaxed);
    return KIRA_WSDQ_OK;
}

kira_wsdq_status_t kira_wsdq_pop_bottom(kira_wsdq_t *dq,
                                        kira_wsdq_task_t *out) {
    if (!dq || !dq->buffer || !out) {
        return KIRA_WSDQ_ERR_INVAL;
    }

    uint64_t b = atomic_load_explicit(&dq->bottom, memory_order_relaxed) - 1U;
    atomic_store_explicit(&dq->bottom, b, memory_order_relaxed);
    /*
     * Seq-cst fence ensures the store to bottom is globally ordered before
     * loading top, pairing with the thief's seq_cst fence between top and bottom.
     */
    atomic_thread_fence(memory_order_seq_cst);
    uint64_t t = atomic_load_explicit(&dq->top, memory_order_relaxed);

    int64_t diff = (int64_t)(b - t);
    if (diff >= 0) {
        kira_wsdq_task_t task =
            atomic_load_explicit(&dq->buffer[b & dq->mask], memory_order_relaxed);

        if (diff == 0) {
            /*
             * Single last element: resolve race with concurrent thieves via
             * seq_cst CAS on top, then restore bottom to b + 1 (== t + 1).
             */
            uint64_t expected = t;
            bool won = atomic_compare_exchange_strong_explicit(
                &dq->top,
                &expected,
                t + 1U,
                memory_order_seq_cst,
                memory_order_relaxed);
            atomic_store_explicit(&dq->bottom, b + 1U, memory_order_relaxed);
            if (!won) {
                return KIRA_WSDQ_EMPTY;
            }
        }

        *out = task;
        return KIRA_WSDQ_OK;
    }

    /* Queue was empty: restore bottom to its pre-decrement value (b + 1). */
    atomic_store_explicit(&dq->bottom, b + 1U, memory_order_relaxed);
    return KIRA_WSDQ_EMPTY;
}

kira_wsdq_status_t kira_wsdq_steal_top(kira_wsdq_t *dq,
                                       kira_wsdq_task_t *out) {
    if (!dq || !dq->buffer || !out) {
        return KIRA_WSDQ_ERR_INVAL;
    }

    /*
     * Acquire load of top followed by seq_cst fence ensures top is read
     * strictly before bottom (pairing with owner's pop_bottom seq_cst fence).
     */
    uint64_t t = atomic_load_explicit(&dq->top, memory_order_acquire);
    atomic_thread_fence(memory_order_seq_cst);
    uint64_t b = atomic_load_explicit(&dq->bottom, memory_order_acquire);

    if ((int64_t)(b - t) > 0) {
        /*
         * Acquire load of bottom paired with owner's release fence guarantees
         * the slot at (t & mask) contains the published task.
         */
        kira_wsdq_task_t task =
            atomic_load_explicit(&dq->buffer[t & dq->mask], memory_order_relaxed);

        uint64_t expected = t;
        if (!atomic_compare_exchange_strong_explicit(
                &dq->top,
                &expected,
                t + 1U,
                memory_order_seq_cst,
                memory_order_relaxed)) {
            return KIRA_WSDQ_ABORT;
        }

        *out = task;
        return KIRA_WSDQ_OK;
    }

    return KIRA_WSDQ_EMPTY;
}

size_t kira_wsdq_size(const kira_wsdq_t *dq) {
    if (!dq || !dq->buffer) {
        return 0U;
    }
    uint64_t t = atomic_load_explicit(&dq->top, memory_order_acquire);
    uint64_t b = atomic_load_explicit(&dq->bottom, memory_order_acquire);
    int64_t diff = (int64_t)(b - t);
    if (diff <= 0) {
        return 0U;
    }
    return (size_t)diff;
}

size_t kira_wsdq_capacity(const kira_wsdq_t *dq) {
    return dq ? dq->capacity : 0U;
}

bool kira_wsdq_is_empty(const kira_wsdq_t *dq) {
    return kira_wsdq_size(dq) == 0U;
}

uint64_t kira_wsdq_top_index(const kira_wsdq_t *dq) {
    return dq ? atomic_load_explicit(&dq->top, memory_order_acquire) : 0U;
}

uint64_t kira_wsdq_bottom_index(const kira_wsdq_t *dq) {
    return dq ? atomic_load_explicit(&dq->bottom, memory_order_acquire) : 0U;
}
