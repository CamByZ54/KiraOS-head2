#include "kira_ring_mpsc.h"

#include <stdlib.h>
#include <string.h>

static bool kira_ring_valid_capacity(size_t capacity) {
    return (capacity >= KIRA_RING_MIN_CAPACITY) &&
           (capacity <= KIRA_RING_MAX_CAPACITY) &&
           kira_ring_is_power_of_two(capacity);
}

/* ============================================================================
 * 1. Lock-Free SPSC Bounded Ring Queue Implementation
 * ============================================================================ */

kira_ring_status_t kira_ring_spsc_init_static(kira_ring_spsc_t *q,
                                              kira_ring_msg_t *storage,
                                              size_t capacity) {
    if (!q || !storage || !kira_ring_valid_capacity(capacity)) {
        return KIRA_RING_ERR_INVAL;
    }

    q->slots       = storage;
    q->capacity    = capacity;
    q->mask        = capacity - 1U;
    q->owns_buffer = false;

    atomic_init(&q->head, 0U);
    q->cached_tail = 0U;

    atomic_init(&q->tail, 0U);
    q->cached_head = 0U;

    return KIRA_RING_OK;
}

kira_ring_status_t kira_ring_spsc_init(kira_ring_spsc_t *q, size_t capacity) {
    if (!q || !kira_ring_valid_capacity(capacity)) {
        return KIRA_RING_ERR_INVAL;
    }

    kira_ring_msg_t *buf = (kira_ring_msg_t *)calloc(capacity, sizeof(kira_ring_msg_t));
    if (!buf) {
        return KIRA_RING_ERR_NOMEM;
    }

    kira_ring_status_t st = kira_ring_spsc_init_static(q, buf, capacity);
    if (st != KIRA_RING_OK) {
        free(buf);
        return st;
    }
    q->owns_buffer = true;
    return KIRA_RING_OK;
}

void kira_ring_spsc_destroy(kira_ring_spsc_t *q) {
    if (!q) {
        return;
    }
    if (q->owns_buffer && q->slots) {
        free(q->slots);
    }
    q->slots       = NULL;
    q->capacity    = 0U;
    q->mask        = 0U;
    q->owns_buffer = false;
    atomic_store_explicit(&q->head, 0U, memory_order_relaxed);
    atomic_store_explicit(&q->tail, 0U, memory_order_relaxed);
    q->cached_tail = 0U;
    q->cached_head = 0U;
}

void kira_ring_spsc_reset(kira_ring_spsc_t *q) {
    if (!q || !q->slots) {
        return;
    }
    atomic_store_explicit(&q->head, 0U, memory_order_relaxed);
    atomic_store_explicit(&q->tail, 0U, memory_order_relaxed);
    q->cached_tail = 0U;
    q->cached_head = 0U;
}

kira_ring_status_t kira_ring_spsc_push(kira_ring_spsc_t *q,
                                       const kira_ring_msg_t *msg) {
    if (!q || !q->slots || !msg) {
        return KIRA_RING_ERR_INVAL;
    }

    const size_t h = atomic_load_explicit(&q->head, memory_order_relaxed);
    if ((h - q->cached_tail) >= q->capacity) {
        q->cached_tail = atomic_load_explicit(&q->tail, memory_order_acquire);
        if ((h - q->cached_tail) >= q->capacity) {
            return KIRA_RING_ERR_FULL;
        }
    }

    q->slots[h & q->mask] = *msg;
    atomic_store_explicit(&q->head, h + 1U, memory_order_release);
    return KIRA_RING_OK;
}

kira_ring_status_t kira_ring_spsc_pop(kira_ring_spsc_t *q,
                                      kira_ring_msg_t *out) {
    if (!q || !q->slots || !out) {
        return KIRA_RING_ERR_INVAL;
    }

    const size_t t = atomic_load_explicit(&q->tail, memory_order_relaxed);
    if (q->cached_head == t) {
        q->cached_head = atomic_load_explicit(&q->head, memory_order_acquire);
        if (q->cached_head == t) {
            return KIRA_RING_ERR_EMPTY;
        }
    }

    *out = q->slots[t & q->mask];
    atomic_store_explicit(&q->tail, t + 1U, memory_order_release);
    return KIRA_RING_OK;
}

size_t kira_ring_spsc_push_batch(kira_ring_spsc_t *q,
                                 const kira_ring_msg_t *msgs,
                                 size_t count) {
    if (!q || !q->slots || !msgs || count == 0U) {
        return 0U;
    }

    const size_t h = atomic_load_explicit(&q->head, memory_order_relaxed);
    size_t avail = q->capacity - (h - q->cached_tail);
    if (avail < count) {
        q->cached_tail = atomic_load_explicit(&q->tail, memory_order_acquire);
        avail = q->capacity - (h - q->cached_tail);
    }

    const size_t n = (count < avail) ? count : avail;
    if (n == 0U) {
        return 0U;
    }

    const size_t idx   = h & q->mask;
    size_t       first = q->capacity - idx;
    if (first > n) {
        first = n;
    }

    memcpy(&q->slots[idx], msgs, first * sizeof(kira_ring_msg_t));
    if (n > first) {
        memcpy(&q->slots[0], msgs + first, (n - first) * sizeof(kira_ring_msg_t));
    }

    atomic_store_explicit(&q->head, h + n, memory_order_release);
    return n;
}

size_t kira_ring_spsc_pop_batch(kira_ring_spsc_t *q,
                                kira_ring_msg_t *out,
                                size_t max_count) {
    if (!q || !q->slots || !out || max_count == 0U) {
        return 0U;
    }

    const size_t t = atomic_load_explicit(&q->tail, memory_order_relaxed);
    size_t avail = q->cached_head - t;
    if (avail < max_count) {
        q->cached_head = atomic_load_explicit(&q->head, memory_order_acquire);
        avail = q->cached_head - t;
    }

    const size_t n = (max_count < avail) ? max_count : avail;
    if (n == 0U) {
        return 0U;
    }

    const size_t idx   = t & q->mask;
    size_t       first = q->capacity - idx;
    if (first > n) {
        first = n;
    }

    memcpy(out, &q->slots[idx], first * sizeof(kira_ring_msg_t));
    if (n > first) {
        memcpy(out + first, &q->slots[0], (n - first) * sizeof(kira_ring_msg_t));
    }

    atomic_store_explicit(&q->tail, t + n, memory_order_release);
    return n;
}

size_t kira_ring_spsc_size(const kira_ring_spsc_t *q) {
    if (!q || !q->slots) {
        return 0U;
    }
    const size_t h = atomic_load_explicit(&q->head, memory_order_acquire);
    const size_t t = atomic_load_explicit(&q->tail, memory_order_acquire);
    return h - t;
}

size_t kira_ring_spsc_capacity(const kira_ring_spsc_t *q) {
    return q ? q->capacity : 0U;
}

bool kira_ring_spsc_is_empty(const kira_ring_spsc_t *q) {
    return kira_ring_spsc_size(q) == 0U;
}

bool kira_ring_spsc_is_full(const kira_ring_spsc_t *q) {
    if (!q || !q->slots) {
        return false;
    }
    return kira_ring_spsc_size(q) >= q->capacity;
}

/* ============================================================================
 * 2. Lock-Free Vyukov-Style Bounded MPSC Ring Queue Implementation
 * ============================================================================ */

kira_ring_status_t kira_ring_mpsc_init_static(kira_ring_mpsc_t *q,
                                              kira_ring_mpsc_slot_t *storage,
                                              size_t capacity) {
    if (!q || !storage || !kira_ring_valid_capacity(capacity)) {
        return KIRA_RING_ERR_INVAL;
    }

    q->slots       = storage;
    q->capacity    = capacity;
    q->mask        = capacity - 1U;
    q->owns_buffer = false;

    for (size_t i = 0U; i < capacity; ++i) {
        atomic_init(&q->slots[i].seq, i);
        memset(&q->slots[i].msg, 0, sizeof(kira_ring_msg_t));
    }

    atomic_init(&q->enqueue_pos, 0U);
    atomic_init(&q->dequeue_pos, 0U);
    return KIRA_RING_OK;
}

kira_ring_status_t kira_ring_mpsc_init(kira_ring_mpsc_t *q, size_t capacity) {
    if (!q || !kira_ring_valid_capacity(capacity)) {
        return KIRA_RING_ERR_INVAL;
    }

    kira_ring_mpsc_slot_t *buf =
        (kira_ring_mpsc_slot_t *)calloc(capacity, sizeof(kira_ring_mpsc_slot_t));
    if (!buf) {
        return KIRA_RING_ERR_NOMEM;
    }

    kira_ring_status_t st = kira_ring_mpsc_init_static(q, buf, capacity);
    if (st != KIRA_RING_OK) {
        free(buf);
        return st;
    }
    q->owns_buffer = true;
    return KIRA_RING_OK;
}

void kira_ring_mpsc_destroy(kira_ring_mpsc_t *q) {
    if (!q) {
        return;
    }
    if (q->owns_buffer && q->slots) {
        free(q->slots);
    }
    q->slots       = NULL;
    q->capacity    = 0U;
    q->mask        = 0U;
    q->owns_buffer = false;
    atomic_store_explicit(&q->enqueue_pos, 0U, memory_order_relaxed);
    atomic_store_explicit(&q->dequeue_pos, 0U, memory_order_relaxed);
}

void kira_ring_mpsc_reset(kira_ring_mpsc_t *q) {
    if (!q || !q->slots) {
        return;
    }
    for (size_t i = 0U; i < q->capacity; ++i) {
        atomic_store_explicit(&q->slots[i].seq, i, memory_order_relaxed);
    }
    atomic_store_explicit(&q->enqueue_pos, 0U, memory_order_relaxed);
    atomic_store_explicit(&q->dequeue_pos, 0U, memory_order_relaxed);
}

kira_ring_status_t kira_ring_mpsc_reserve(kira_ring_mpsc_t *q,
                                          size_t *out_ticket,
                                          kira_ring_msg_t **out_slot_msg) {
    if (!q || !q->slots || !out_ticket || !out_slot_msg) {
        return KIRA_RING_ERR_INVAL;
    }

    size_t pos = atomic_load_explicit(&q->enqueue_pos, memory_order_relaxed);
    for (;;) {
        kira_ring_mpsc_slot_t *slot = &q->slots[pos & q->mask];
        const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        const ptrdiff_t diff = (ptrdiff_t)(seq - pos);

        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &q->enqueue_pos, &pos, pos + 1U,
                    memory_order_relaxed, memory_order_relaxed)) {
                *out_ticket   = pos;
                *out_slot_msg = &slot->msg;
                return KIRA_RING_OK;
            }
        } else if (diff < 0) {
            return KIRA_RING_ERR_FULL;
        } else {
            pos = atomic_load_explicit(&q->enqueue_pos, memory_order_relaxed);
        }
    }
}

void kira_ring_mpsc_commit(kira_ring_mpsc_t *q, size_t ticket) {
    if (!q || !q->slots) {
        return;
    }
    kira_ring_mpsc_slot_t *slot = &q->slots[ticket & q->mask];
    atomic_store_explicit(&slot->seq, ticket + 1U, memory_order_release);
}

kira_ring_status_t kira_ring_mpsc_push(kira_ring_mpsc_t *q,
                                       const kira_ring_msg_t *msg) {
    if (!q || !q->slots || !msg) {
        return KIRA_RING_ERR_INVAL;
    }

    size_t           ticket   = 0U;
    kira_ring_msg_t *slot_msg = NULL;
    kira_ring_status_t st = kira_ring_mpsc_reserve(q, &ticket, &slot_msg);
    if (st != KIRA_RING_OK) {
        return st;
    }

    *slot_msg = *msg;
    kira_ring_mpsc_commit(q, ticket);
    return KIRA_RING_OK;
}

kira_ring_status_t kira_ring_mpsc_pop(kira_ring_mpsc_t *q,
                                      kira_ring_msg_t *out) {
    if (!q || !q->slots || !out) {
        return KIRA_RING_ERR_INVAL;
    }

    const size_t pos = atomic_load_explicit(&q->dequeue_pos, memory_order_relaxed);
    kira_ring_mpsc_slot_t *slot = &q->slots[pos & q->mask];
    const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
    const ptrdiff_t diff = (ptrdiff_t)(seq - (pos + 1U));

    if (diff < 0) {
        return KIRA_RING_ERR_EMPTY;
    }

    *out = slot->msg;
    atomic_store_explicit(&slot->seq, pos + q->capacity, memory_order_release);
    atomic_store_explicit(&q->dequeue_pos, pos + 1U, memory_order_relaxed);
    return KIRA_RING_OK;
}

size_t kira_ring_mpsc_push_batch(kira_ring_mpsc_t *q,
                                 const kira_ring_msg_t *msgs,
                                 size_t count) {
    if (!q || !q->slots || !msgs || count == 0U) {
        return 0U;
    }

    const size_t want = (count < q->capacity) ? count : q->capacity;
    size_t pos = atomic_load_explicit(&q->enqueue_pos, memory_order_relaxed);

    for (;;) {
        size_t avail = 0U;
        bool   stale = false;

        while (avail < want) {
            const size_t target = pos + avail;
            kira_ring_mpsc_slot_t *slot = &q->slots[target & q->mask];
            const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
            const ptrdiff_t diff = (ptrdiff_t)(seq - target);

            if (diff == 0) {
                ++avail;
            } else if (diff < 0) {
                break;
            } else {
                stale = true;
                break;
            }
        }

        if (stale) {
            pos = atomic_load_explicit(&q->enqueue_pos, memory_order_relaxed);
            continue;
        }

        if (avail == 0U) {
            return 0U;
        }

        if (atomic_compare_exchange_weak_explicit(
                &q->enqueue_pos, &pos, pos + avail,
                memory_order_relaxed, memory_order_relaxed)) {
            for (size_t k = 0U; k < avail; ++k) {
                const size_t ticket = pos + k;
                kira_ring_mpsc_slot_t *slot = &q->slots[ticket & q->mask];
                slot->msg = msgs[k];
                atomic_store_explicit(&slot->seq, ticket + 1U, memory_order_release);
            }
            return avail;
        }
    }
}

size_t kira_ring_mpsc_pop_batch(kira_ring_mpsc_t *q,
                                kira_ring_msg_t *out,
                                size_t max_count) {
    if (!q || !q->slots || !out || max_count == 0U) {
        return 0U;
    }

    const size_t pos = atomic_load_explicit(&q->dequeue_pos, memory_order_relaxed);
    size_t popped = 0U;

    while (popped < max_count) {
        const size_t target = pos + popped;
        kira_ring_mpsc_slot_t *slot = &q->slots[target & q->mask];
        const size_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        const ptrdiff_t diff = (ptrdiff_t)(seq - (target + 1U));

        if (diff < 0) {
            break;
        }

        out[popped] = slot->msg;
        atomic_store_explicit(&slot->seq, target + q->capacity, memory_order_release);
        ++popped;
    }

    if (popped > 0U) {
        atomic_store_explicit(&q->dequeue_pos, pos + popped, memory_order_relaxed);
    }
    return popped;
}

size_t kira_ring_mpsc_size(const kira_ring_mpsc_t *q) {
    if (!q || !q->slots) {
        return 0U;
    }
    const size_t enq = atomic_load_explicit(&q->enqueue_pos, memory_order_acquire);
    const size_t deq = atomic_load_explicit(&q->dequeue_pos, memory_order_acquire);
    return enq - deq;
}

size_t kira_ring_mpsc_capacity(const kira_ring_mpsc_t *q) {
    return q ? q->capacity : 0U;
}

bool kira_ring_mpsc_is_empty(const kira_ring_mpsc_t *q) {
    return kira_ring_mpsc_size(q) == 0U;
}

bool kira_ring_mpsc_is_full(const kira_ring_mpsc_t *q) {
    if (!q || !q->slots) {
        return false;
    }
    return kira_ring_mpsc_size(q) >= q->capacity;
}
