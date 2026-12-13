#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_cancelq.h"

#include <errno.h>

#ifndef ECANCELED
#define ECANCELED 125
#endif

/*
 * Internal transient lock-free ownership states stored in state_gen[31:0].
 * They prevent concurrent enqueue/dequeue/cancel/complete from observing
 * partially written slot fields or reclaiming a slot before field access ends.
 */
#define KIRA_REQ_INT_RESERVING   5u
#define KIRA_REQ_INT_DISPATCHING 6u
#define KIRA_REQ_INT_COMPLETING  7u
#define KIRA_REQ_INT_CANCELING   8u

#define KIRA_CANCELQ_TRANSIENT_SPINS 1024u

/* --------------------------------------------------------------------------
 * Internal bit-packing & CPU relax helpers (0 B BSS, zero heap)
 * -------------------------------------------------------------------------- */

static inline void kira_cancelq_cpu_relax(void) {
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield" ::: "memory");
#else
    atomic_signal_fence(memory_order_seq_cst);
#endif
}

static inline uint64_t kira_cancelq_pack(uint32_t gen,
                                         uint32_t slot,
                                         uint32_t state) {
    return (((uint64_t)(gen & (uint32_t)KIRA_CANCELQ_GEN_MASK))
                << KIRA_CANCELQ_GEN_SHIFT) |
           (((uint64_t)(slot & 0xFFu)) << KIRA_CANCELQ_SLOT_SHIFT) |
           (uint64_t)state;
}

static inline uint32_t kira_cancelq_unpack_gen(uint64_t sg) {
    return (uint32_t)((sg >> KIRA_CANCELQ_GEN_SHIFT) & KIRA_CANCELQ_GEN_MASK);
}

static inline uint32_t kira_cancelq_unpack_state(uint64_t sg) {
    return (uint32_t)(sg & 0xFFFFFFFFULL);
}

static inline uint32_t kira_cancelq_next_gen(uint32_t gen) {
    uint32_t next = (gen + 1u) & (uint32_t)KIRA_CANCELQ_GEN_MASK;
    return (next == 0u) ? 1u : next;
}

static inline kira_cancel_token_t kira_cancelq_make_token(uint32_t gen,
                                                          uint32_t slot) {
    return (((uint64_t)(gen & (uint32_t)KIRA_CANCELQ_GEN_MASK)) << 8u) |
           (uint64_t)(slot & 0xFFu);
}

static inline bool kira_cancelq_parse_token(kira_cancel_token_t token,
                                            uint32_t *out_slot,
                                            uint32_t *out_gen) {
    if (token == 0ULL) {
        return false;
    }
    uint32_t slot = (uint32_t)(token & 0xFFu);
    uint32_t gen  = (uint32_t)((token >> 8u) & KIRA_CANCELQ_GEN_MASK);
    if (slot >= KIRA_CANCELQ_SLOTS || gen == 0u) {
        return false;
    }
    /* Reject stray upper bits above the 32-bit [gen:24 | slot:8] encoding. */
    if ((token >> 32u) != 0ULL) {
        return false;
    }
    *out_slot = slot;
    *out_gen  = gen;
    return true;
}

static inline bool kira_cancelq_state_is_reusable(uint32_t st) {
    return (st == (uint32_t)KIRA_REQ_EMPTY ||
            st == (uint32_t)KIRA_REQ_COMPLETED ||
            st == (uint32_t)KIRA_REQ_CANCELED);
}

/* --------------------------------------------------------------------------
 * Public API
 * -------------------------------------------------------------------------- */

void kira_cancelq_init(kira_cancelq_t *q) {
    if (q == NULL) {
        return;
    }
    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        atomic_init(&q->slots[i].state_gen,
                    kira_cancelq_pack(0u, i, (uint32_t)KIRA_REQ_EMPTY));
        q->slots[i].deadline_ns = 0ULL;
        q->slots[i].user_ctx    = 0ULL;
        q->slots[i].fd          = -1;
        q->slots[i].result      = 0;
    }
    kira_rundown_init(&q->rundown);
    atomic_init(&q->enqueued_total, 0u);
    atomic_init(&q->canceled_total, 0u);
}

kira_cancelq_err_t kira_cancelq_enqueue(kira_cancelq_t *q,
                                        int32_t fd,
                                        uint64_t deadline_ns,
                                        uint64_t user_ctx,
                                        kira_cancel_token_t *out_token) {
    if (q == NULL || out_token == NULL) {
        return KIRA_CQ_ERR_INVALID;
    }

    /* Fail-closed rundown gate: acquires 1 ref atomically if not removing. */
    if (!kira_rundown_acquire(&q->rundown)) {
        return KIRA_CQ_ERR_REMOVING;
    }

    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        kira_cancel_slot_t *s = &q->slots[i];
        uint64_t cur = atomic_load_explicit(&s->state_gen, memory_order_acquire);

        while (kira_cancelq_state_is_reusable(kira_cancelq_unpack_state(cur))) {
            uint32_t next_gen = kira_cancelq_next_gen(kira_cancelq_unpack_gen(cur));
            uint64_t reserving = kira_cancelq_pack(next_gen, i, KIRA_REQ_INT_RESERVING);

            if (atomic_compare_exchange_strong_explicit(
                    &s->state_gen, &cur, reserving,
                    memory_order_acq_rel, memory_order_acquire)) {
                /* Exclusive ownership of slot i while in RESERVING. */
                s->deadline_ns = deadline_ns;
                s->user_ctx    = user_ctx;
                s->fd          = fd;
                s->result      = 0;

                uint64_t queued = kira_cancelq_pack(next_gen, i,
                                                    (uint32_t)KIRA_REQ_QUEUED);
                atomic_store_explicit(&s->state_gen, queued, memory_order_release);
                (void)atomic_fetch_add_explicit(&q->enqueued_total, 1u,
                                                memory_order_relaxed);
                *out_token = kira_cancelq_make_token(next_gen, i);
                return KIRA_CQ_OK;
            }
        }
    }

    /* No free slot available: roll back rundown reference cleanly. */
    (void)kira_rundown_release(&q->rundown);
    return KIRA_CQ_ERR_FULL;
}

kira_cancelq_err_t kira_cancelq_submit(kira_cancelq_t *q,
                                       int32_t fd,
                                       uint64_t deadline_ns,
                                       kira_cancel_token_t *out_token) {
    return kira_cancelq_enqueue(q, fd, deadline_ns, 0ULL, out_token);
}

kira_cancelq_err_t kira_cancelq_dequeue(kira_cancelq_t *q,
                                        kira_cancel_req_t *out_req) {
    if (q == NULL || out_req == NULL) {
        return KIRA_CQ_ERR_INVALID;
    }

    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        kira_cancel_slot_t *s = &q->slots[i];
        uint64_t cur = atomic_load_explicit(&s->state_gen, memory_order_acquire);

        while (kira_cancelq_unpack_state(cur) == (uint32_t)KIRA_REQ_QUEUED) {
            uint32_t gen = kira_cancelq_unpack_gen(cur);
            uint64_t dispatching = kira_cancelq_pack(gen, i, KIRA_REQ_INT_DISPATCHING);

            if (atomic_compare_exchange_strong_explicit(
                    &s->state_gen, &cur, dispatching,
                    memory_order_acq_rel, memory_order_acquire)) {
                /* Exclusive ownership while copying request metadata. */
                out_req->token       = kira_cancelq_make_token(gen, i);
                out_req->deadline_ns = s->deadline_ns;
                out_req->user_ctx    = s->user_ctx;
                out_req->fd          = s->fd;
                out_req->_pad        = 0;

                uint64_t dispatched = kira_cancelq_pack(gen, i,
                                                        (uint32_t)KIRA_REQ_DISPATCHED);
                atomic_store_explicit(&s->state_gen, dispatched, memory_order_release);
                return KIRA_CQ_OK;
            }
        }
    }

    return KIRA_CQ_ERR_EMPTY;
}

kira_cancelq_err_t kira_cancelq_complete(kira_cancelq_t *q,
                                         kira_cancel_token_t token,
                                         int32_t cqe_result) {
    uint32_t slot = 0u;
    uint32_t tok_gen = 0u;
    if (q == NULL || !kira_cancelq_parse_token(token, &slot, &tok_gen)) {
        return KIRA_CQ_ERR_INVALID;
    }

    kira_cancel_slot_t *s = &q->slots[slot];
    uint32_t spins = 0u;

    for (;;) {
        uint64_t cur = atomic_load_explicit(&s->state_gen, memory_order_acquire);
        uint32_t cur_gen = kira_cancelq_unpack_gen(cur);
        uint32_t cur_st  = kira_cancelq_unpack_state(cur);

        if (cur_gen != tok_gen) {
            return KIRA_CQ_ERR_STALE;
        }
        if (cur_st == (uint32_t)KIRA_REQ_COMPLETED ||
            cur_st == (uint32_t)KIRA_REQ_CANCELED) {
            return KIRA_CQ_ERR_DONE;
        }
        if (cur_st == KIRA_REQ_INT_COMPLETING ||
            cur_st == KIRA_REQ_INT_CANCELING ||
            cur_st == KIRA_REQ_INT_RESERVING) {
            return KIRA_CQ_ERR_RACE;
        }
        if (cur_st == KIRA_REQ_INT_DISPATCHING) {
            if (++spins > KIRA_CANCELQ_TRANSIENT_SPINS) {
                return KIRA_CQ_ERR_RACE;
            }
            kira_cancelq_cpu_relax();
            continue;
        }
        if (cur_st != (uint32_t)KIRA_REQ_QUEUED &&
            cur_st != (uint32_t)KIRA_REQ_DISPATCHED) {
            return KIRA_CQ_ERR_STALE;
        }

        uint64_t completing = kira_cancelq_pack(cur_gen, slot,
                                                KIRA_REQ_INT_COMPLETING);
        if (atomic_compare_exchange_strong_explicit(
                &s->state_gen, &cur, completing,
                memory_order_acq_rel, memory_order_acquire)) {
            s->result = cqe_result;
            uint64_t completed = kira_cancelq_pack(cur_gen, slot,
                                                   (uint32_t)KIRA_REQ_COMPLETED);
            atomic_store_explicit(&s->state_gen, completed, memory_order_release);
            (void)kira_rundown_release(&q->rundown);
            return KIRA_CQ_OK;
        }
    }
}

kira_cancelq_err_t kira_cancelq_cancel(kira_cancelq_t *q,
                                       kira_cancel_token_t token,
                                       int32_t *out_fd) {
    uint32_t slot = 0u;
    uint32_t tok_gen = 0u;
    if (q == NULL || !kira_cancelq_parse_token(token, &slot, &tok_gen)) {
        return KIRA_CQ_ERR_INVALID;
    }

    kira_cancel_slot_t *s = &q->slots[slot];
    uint32_t spins = 0u;

    for (;;) {
        uint64_t cur = atomic_load_explicit(&s->state_gen, memory_order_acquire);
        uint32_t cur_gen = kira_cancelq_unpack_gen(cur);
        uint32_t cur_st  = kira_cancelq_unpack_state(cur);

        if (cur_gen != tok_gen) {
            return KIRA_CQ_ERR_STALE;
        }
        if (cur_st == (uint32_t)KIRA_REQ_COMPLETED ||
            cur_st == (uint32_t)KIRA_REQ_CANCELED) {
            /* Idempotent: already terminal; never double-release rundown. */
            return KIRA_CQ_ERR_DONE;
        }
        if (cur_st == KIRA_REQ_INT_COMPLETING ||
            cur_st == KIRA_REQ_INT_CANCELING ||
            cur_st == KIRA_REQ_INT_RESERVING) {
            return KIRA_CQ_ERR_RACE;
        }
        if (cur_st == KIRA_REQ_INT_DISPATCHING) {
            if (++spins > KIRA_CANCELQ_TRANSIENT_SPINS) {
                return KIRA_CQ_ERR_RACE;
            }
            kira_cancelq_cpu_relax();
            continue;
        }
        if (cur_st != (uint32_t)KIRA_REQ_QUEUED &&
            cur_st != (uint32_t)KIRA_REQ_DISPATCHED) {
            return KIRA_CQ_ERR_STALE;
        }

        uint64_t canceling = kira_cancelq_pack(cur_gen, slot,
                                               KIRA_REQ_INT_CANCELING);
        if (atomic_compare_exchange_strong_explicit(
                &s->state_gen, &cur, canceling,
                memory_order_acq_rel, memory_order_acquire)) {
            if (out_fd != NULL) {
                *out_fd = s->fd;
            }
            s->result = -ECANCELED;
            uint64_t canceled = kira_cancelq_pack(cur_gen, slot,
                                                  (uint32_t)KIRA_REQ_CANCELED);
            atomic_store_explicit(&s->state_gen, canceled, memory_order_release);
            (void)atomic_fetch_add_explicit(&q->canceled_total, 1u,
                                            memory_order_relaxed);
            (void)kira_rundown_release(&q->rundown);
            return KIRA_CQ_OK;
        }
    }
}

size_t kira_cancelq_sweep_expired(kira_cancelq_t *q,
                                  uint64_t now_ns,
                                  kira_cancel_token_t *out_tokens,
                                  size_t max_tokens) {
    if (q == NULL) {
        return 0u;
    }

    size_t canceled = 0u;
    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        kira_cancel_slot_t *s = &q->slots[i];
        uint64_t cur = atomic_load_explicit(&s->state_gen, memory_order_acquire);
        uint32_t st  = kira_cancelq_unpack_state(cur);
        if (st != (uint32_t)KIRA_REQ_QUEUED &&
            st != (uint32_t)KIRA_REQ_DISPATCHED) {
            continue;
        }

        uint64_t dl = s->deadline_ns;
        /* Re-validate state_gen so we never act on a torn/reused deadline. */
        if (atomic_load_explicit(&s->state_gen, memory_order_acquire) != cur) {
            continue;
        }
        if (dl == 0ULL || now_ns < dl) {
            continue;
        }

        uint32_t gen = kira_cancelq_unpack_gen(cur);
        kira_cancel_token_t tok = kira_cancelq_make_token(gen, i);
        if (kira_cancelq_cancel(q, tok, NULL) == KIRA_CQ_OK) {
            if (out_tokens != NULL && canceled < max_tokens) {
                out_tokens[canceled] = tok;
            }
            ++canceled;
        }
    }

    return canceled;
}

size_t kira_cancelq_begin_remove(kira_cancelq_t *q,
                                 kira_cancel_token_t *out_canceled,
                                 size_t max_canceled) {
    if (q == NULL) {
        return 0u;
    }

    /*
     * Atomically set KIRA_RUNDOWN_ACTIVE via non-blocking timeout == 0 poll
     * so all subsequent enqueue/submit calls fail closed immediately.
     */
    (void)kira_rundown_wait_for_release_timeout(&q->rundown, 0ULL);

    size_t canceled = 0u;
    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        kira_cancel_slot_t *s = &q->slots[i];
        uint32_t spins = 0u;

        for (;;) {
            uint64_t cur = atomic_load_explicit(&s->state_gen, memory_order_acquire);
            uint32_t st  = kira_cancelq_unpack_state(cur);

            if (st == KIRA_REQ_INT_RESERVING || st == KIRA_REQ_INT_DISPATCHING) {
                if (++spins > KIRA_CANCELQ_TRANSIENT_SPINS) {
                    break;
                }
                kira_cancelq_cpu_relax();
                continue;
            }
            if (st == (uint32_t)KIRA_REQ_QUEUED ||
                st == (uint32_t)KIRA_REQ_DISPATCHED) {
                uint32_t gen = kira_cancelq_unpack_gen(cur);
                kira_cancel_token_t tok = kira_cancelq_make_token(gen, i);
                if (kira_cancelq_cancel(q, tok, NULL) == KIRA_CQ_OK) {
                    if (out_canceled != NULL && canceled < max_canceled) {
                        out_canceled[canceled] = tok;
                    }
                    ++canceled;
                }
            }
            break;
        }
    }

    return canceled;
}

kira_cancelq_err_t kira_cancelq_drain(kira_cancelq_t *q, uint64_t timeout_ns) {
    if (q == NULL) {
        return KIRA_CQ_ERR_INVALID;
    }

    (void)kira_cancelq_begin_remove(q, NULL, 0u);
    kira_rundown_err_t rerr =
        kira_rundown_wait_for_release_timeout(&q->rundown, timeout_ns);
    return (rerr == KIRA_RUNDOWN_OK) ? KIRA_CQ_OK : KIRA_CQ_ERR_BUSY;
}

kira_cancelq_err_t kira_cancelq_poll_drained(const kira_cancelq_t *q) {
    if (q == NULL) {
        return KIRA_CQ_ERR_INVALID;
    }
    if (!kira_rundown_is_active(&q->rundown)) {
        return KIRA_CQ_ERR_BUSY;
    }
    return (kira_rundown_active_count(&q->rundown) == 0U)
               ? KIRA_CQ_OK
               : KIRA_CQ_ERR_BUSY;
}

kira_cancelq_err_t kira_cancelq_reinit(kira_cancelq_t *q) {
    if (q == NULL) {
        return KIRA_CQ_ERR_INVALID;
    }
    kira_rundown_err_t rerr = kira_rundown_reinit(&q->rundown);
    if (rerr == KIRA_RUNDOWN_ERR_BUSY) {
        return KIRA_CQ_ERR_BUSY;
    }
    if (rerr != KIRA_RUNDOWN_OK) {
        return KIRA_CQ_ERR_INVALID;
    }
    return KIRA_CQ_OK;
}

kira_req_state_t kira_cancelq_slot_state(const kira_cancelq_t *q,
                                         kira_cancel_token_t token) {
    uint32_t slot = 0u;
    uint32_t tok_gen = 0u;
    if (q == NULL || !kira_cancelq_parse_token(token, &slot, &tok_gen)) {
        return KIRA_REQ_EMPTY;
    }

    uint64_t cur = atomic_load_explicit(&q->slots[slot].state_gen,
                                        memory_order_acquire);
    if (kira_cancelq_unpack_gen(cur) != tok_gen) {
        return KIRA_REQ_EMPTY;
    }

    uint32_t st = kira_cancelq_unpack_state(cur);
    if (st <= (uint32_t)KIRA_REQ_CANCELED) {
        return (kira_req_state_t)st;
    }
    if (st == KIRA_REQ_INT_DISPATCHING) {
        return KIRA_REQ_QUEUED;
    }
    if (st == KIRA_REQ_INT_COMPLETING || st == KIRA_REQ_INT_CANCELING) {
        return KIRA_REQ_DISPATCHED;
    }
    return KIRA_REQ_EMPTY;
}

uint32_t kira_cancelq_inflight(const kira_cancelq_t *q) {
    if (q == NULL) {
        return 0u;
    }
    return (uint32_t)kira_rundown_active_count(&q->rundown);
}

bool kira_cancelq_is_removing(const kira_cancelq_t *q) {
    if (q == NULL) {
        return true;
    }
    return kira_rundown_is_active(&q->rundown);
}

/* --------------------------------------------------------------------------
 * Built-in deterministic self-test (returns 0 on PASS)
 * -------------------------------------------------------------------------- */

int kira_cancelq_selftest(void) {
    kira_cancelq_t q;
    kira_cancelq_init(&q);

    if (kira_cancelq_inflight(&q) != 0u || kira_cancelq_is_removing(&q)) {
        return -1;
    }

    /* 1. Enqueue -> Dequeue -> Complete lifecycle + idempotent cancel-after-complete. */
    kira_cancel_token_t t1 = 0ULL;
    if (kira_cancelq_enqueue(&q, 10, 1000ULL, 0xCAFEULL, &t1) != KIRA_CQ_OK ||
        t1 == 0ULL || kira_cancelq_inflight(&q) != 1u ||
        kira_cancelq_slot_state(&q, t1) != KIRA_REQ_QUEUED) {
        return -2;
    }

    kira_cancel_req_t req;
    if (kira_cancelq_dequeue(&q, &req) != KIRA_CQ_OK ||
        req.token != t1 || req.fd != 10 || req.user_ctx != 0xCAFEULL ||
        kira_cancelq_slot_state(&q, t1) != KIRA_REQ_DISPATCHED) {
        return -3;
    }

    if (kira_cancelq_complete(&q, t1, 42) != KIRA_CQ_OK ||
        kira_cancelq_inflight(&q) != 0u ||
        kira_cancelq_slot_state(&q, t1) != KIRA_REQ_COMPLETED) {
        return -4;
    }

    /* Cancel-after-complete must be idempotent and never underflow rundown. */
    if (kira_cancelq_cancel(&q, t1, NULL) != KIRA_CQ_ERR_DONE ||
        kira_cancelq_inflight(&q) != 0u) {
        return -5;
    }

    /* 2. ABA stale-token rejection on slot 0 reuse. */
    kira_cancel_token_t t2 = 0ULL;
    if (kira_cancelq_submit(&q, 11, 2000ULL, &t2) != KIRA_CQ_OK ||
        t2 == t1 || (t2 & 0xFFu) != (t1 & 0xFFu)) {
        return -6;
    }
    if (kira_cancelq_complete(&q, t1, 0) != KIRA_CQ_ERR_STALE ||
        kira_cancelq_cancel(&q, t1, NULL) != KIRA_CQ_ERR_STALE ||
        kira_cancelq_slot_state(&q, t2) != KIRA_REQ_QUEUED) {
        return -7;
    }

    /* 3. Cancel-before-dispatch skips dequeue cleanly. */
    int32_t cfd = -1;
    if (kira_cancelq_cancel(&q, t2, &cfd) != KIRA_CQ_OK || cfd != 11 ||
        kira_cancelq_inflight(&q) != 0u ||
        kira_cancelq_slot_state(&q, t2) != KIRA_REQ_CANCELED) {
        return -8;
    }
    if (kira_cancelq_dequeue(&q, &req) != KIRA_CQ_ERR_EMPTY) {
        return -9;
    }

    /* 4. Deadline sweep + rundown drain rejecting new submits. */
    kira_cancel_token_t d1 = 0ULL, d2 = 0ULL, d3 = 0ULL;
    if (kira_cancelq_submit(&q, 21, 100ULL, &d1) != KIRA_CQ_OK ||
        kira_cancelq_submit(&q, 22, 200ULL, &d2) != KIRA_CQ_OK ||
        kira_cancelq_submit(&q, 23, 300ULL, &d3) != KIRA_CQ_OK) {
        return -10;
    }
    kira_cancel_token_t expired[4];
    if (kira_cancelq_sweep_expired(&q, 250ULL, expired, 4u) != 2u ||
        kira_cancelq_inflight(&q) != 1u ||
        kira_cancelq_slot_state(&q, d3) != KIRA_REQ_QUEUED) {
        return -11;
    }

    if (kira_cancelq_drain(&q, 0ULL) != KIRA_CQ_OK ||
        !kira_cancelq_is_removing(&q) ||
        kira_cancelq_poll_drained(&q) != KIRA_CQ_OK ||
        kira_cancelq_inflight(&q) != 0u) {
        return -12;
    }

    kira_cancel_token_t rejected = 0ULL;
    if (kira_cancelq_submit(&q, 99, 0ULL, &rejected) != KIRA_CQ_ERR_REMOVING) {
        return -13;
    }

    if (kira_cancelq_reinit(&q) != KIRA_CQ_OK || kira_cancelq_is_removing(&q)) {
        return -14;
    }

    return 0;
}
