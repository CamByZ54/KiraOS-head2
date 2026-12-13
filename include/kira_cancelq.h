#ifndef KIRA_CANCELQ_H
#define KIRA_CANCELQ_H

#include "kira_rundown.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * N140 Kira-CancelQ: Clean-room lock-free, cancel-safe async I/O &
 * kernel-boundary (IRP / io_uring) request queue in pure ISO C11.
 *
 * Design guarantees:
 *   - Generation-tagged 64-bit cancel tokens:
 *       bits [31:8] = 24-bit non-zero generation (1..0xFFFFFF, wraps to 1)
 *       bits [7:0]  = slot index (0..KIRA_CANCELQ_SLOTS-1)
 *       token == 0 is always invalid.
 *   - Atomic state transitions per slot:
 *       EMPTY -> QUEUED -> DISPATCHED -> COMPLETED | CANCELED
 *     with transient lock-free ownership states preventing data races or UAF
 *     during concurrent enqueue, dequeue, cancel, and complete.
 *   - Integrated with N136 kira_rundown_ref_t for fail-closed teardown drain:
 *     every active request holds 1 rundown reference released exactly once by
 *     whichever of complete() or cancel() wins exclusive ownership.
 *   - Stack-safe footprint (sizeof(kira_cancelq_t) <= 4096 B), zero static
 *     .bss globals, zero heap allocations.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CANCELQ_SLOTS      64u
#define KIRA_CANCELQ_SLOT_MASK  0x3Fu
#define KIRA_CANCELQ_GEN_MASK   0x00FFFFFFULL
#define KIRA_CANCELQ_GEN_SHIFT  40u
#define KIRA_CANCELQ_SLOT_SHIFT 32u

typedef enum {
    KIRA_REQ_EMPTY      = 0u, /* Slot is unused and available */
    KIRA_REQ_QUEUED     = 1u, /* Enqueued, awaiting dispatch to kernel/io_uring */
    KIRA_REQ_DISPATCHED = 2u, /* Dispatched / in-flight in kernel/io_uring */
    KIRA_REQ_COMPLETED  = 3u, /* Terminal: completed normally (result valid) */
    KIRA_REQ_CANCELED   = 4u  /* Terminal: canceled (result == -ECANCELED) */
} kira_req_state_t;

typedef enum {
    KIRA_CQ_OK           =  0,
    KIRA_CQ_ERR_INVALID  = -1, /* NULL pointer, bad slot, or zero token */
    KIRA_CQ_ERR_FULL     = -2, /* All 64 request slots are active */
    KIRA_CQ_ERR_REMOVING = -3, /* Rundown teardown active (fail-closed) */
    KIRA_CQ_ERR_STALE    = -4, /* 24-bit generation mismatch (ABA rejected) */
    KIRA_CQ_ERR_RACE     = -5, /* Lost CAS to concurrent cancel/complete */
    KIRA_CQ_ERR_BUSY     = -6, /* Active inflight requests remain */
    KIRA_CQ_ERR_EMPTY    = -7, /* No QUEUED request available to dequeue */
    KIRA_CQ_ERR_DONE     = -8  /* Already COMPLETED or CANCELED (idempotent) */
} kira_cancelq_err_t;

/* Opaque io_uring user_data / cancel token: [31:8]=24b non-zero gen | [7:0]=slot */
typedef uint64_t kira_cancel_token_t;

typedef struct {
    _Atomic uint64_t state_gen;   /* [63:40]=24b gen | [39:32]=8b slot | [31:0]=state */
    uint64_t         deadline_ns; /* Monotonic deadline in ns (0 = none) */
    uint64_t         user_ctx;    /* Caller-opaque context tag/cookie */
    int32_t          fd;          /* Associated file descriptor (or -1) */
    int32_t          result;      /* Completion result or -ECANCELED */
} kira_cancel_slot_t;

_Static_assert(sizeof(kira_cancel_slot_t) == 32,
               "kira_cancel_slot_t must be 32 bytes");

typedef struct {
    kira_cancel_token_t token;
    uint64_t            deadline_ns;
    uint64_t            user_ctx;
    int32_t             fd;
    int32_t             _pad;
} kira_cancel_req_t;

_Static_assert(sizeof(kira_cancel_req_t) == 32,
               "kira_cancel_req_t must be 32 bytes");

typedef struct {
    kira_cancel_slot_t slots[KIRA_CANCELQ_SLOTS]; /* 2048 B */
    kira_rundown_ref_t rundown;                   /* 8 B (N136 rundown protection) */
    _Atomic uint32_t   enqueued_total;            /* Monotonic enqueue counter */
    _Atomic uint32_t   canceled_total;            /* Monotonic cancel counter */
} kira_cancelq_t;

_Static_assert(sizeof(kira_cancelq_t) <= 4096,
               "kira_cancelq_t must be stack-safe (<= 4 KiB)");

/* Initialize caller-owned queue and embedded rundown protection (0 B BSS). */
void kira_cancelq_init(kira_cancelq_t *q);

/*
 * Enqueue a new async request (EMPTY|COMPLETED|CANCELED -> QUEUED).
 * Acquires 1 rundown reference; fails closed with KIRA_CQ_ERR_REMOVING if
 * teardown/drain has been initiated.
 */
kira_cancelq_err_t kira_cancelq_enqueue(kira_cancelq_t *q,
                                        int32_t fd,
                                        uint64_t deadline_ns,
                                        uint64_t user_ctx,
                                        kira_cancel_token_t *out_token);

/* Convenience wrapper for kira_cancelq_enqueue() with user_ctx == 0. */
kira_cancelq_err_t kira_cancelq_submit(kira_cancelq_t *q,
                                       int32_t fd,
                                       uint64_t deadline_ns,
                                       kira_cancel_token_t *out_token);

/*
 * Dequeue the next QUEUED request for kernel/io_uring dispatch
 * (QUEUED -> DISPATCHED). Skips canceled/completed/dispatched slots.
 * Returns KIRA_CQ_ERR_EMPTY if no QUEUED request is available.
 */
kira_cancelq_err_t kira_cancelq_dequeue(kira_cancelq_t *q,
                                        kira_cancel_req_t *out_req);

/*
 * Claim exclusive completion ownership (QUEUED|DISPATCHED -> COMPLETED) and
 * release the request's rundown reference exactly once.
 * Returns KIRA_CQ_ERR_STALE on ABA generation mismatch, KIRA_CQ_ERR_DONE if
 * already completed/canceled, or KIRA_CQ_ERR_RACE if a concurrent transition
 * is in flight.
 */
kira_cancelq_err_t kira_cancelq_complete(kira_cancelq_t *q,
                                         kira_cancel_token_t token,
                                         int32_t cqe_result);

/*
 * Claim exclusive cancellation ownership (QUEUED|DISPATCHED -> CANCELED) and
 * release the request's rundown reference exactly once.
 * Idempotent on already COMPLETED or CANCELED tokens (returns KIRA_CQ_ERR_DONE
 * without modifying state or double-releasing rundown).
 * Returns KIRA_CQ_ERR_STALE on ABA generation mismatch.
 */
kira_cancelq_err_t kira_cancelq_cancel(kira_cancelq_t *q,
                                       kira_cancel_token_t token,
                                       int32_t *out_fd);

/*
 * Sweep active requests with (deadline_ns != 0 && now_ns >= deadline_ns).
 * Populates out_tokens[0..max_tokens-1] with claimed cancel tokens and returns
 * total number of requests canceled.
 */
size_t kira_cancelq_sweep_expired(kira_cancelq_t *q,
                                  uint64_t now_ns,
                                  kira_cancel_token_t *out_tokens,
                                  size_t max_tokens);

/*
 * Initiate rundown teardown: marks rundown active (blocking all future
 * enqueue/submit calls) and cancels all active QUEUED/DISPATCHED slots.
 * Populates out_canceled[0..max_canceled-1] and returns total count canceled.
 */
size_t kira_cancelq_begin_remove(kira_cancelq_t *q,
                                 kira_cancel_token_t *out_canceled,
                                 size_t max_canceled);

/*
 * Initiate rundown teardown, cancel all active slots, and wait up to
 * timeout_ns for rundown active count to reach 0.
 * Returns KIRA_CQ_OK when fully drained, or KIRA_CQ_ERR_BUSY on timeout.
 */
kira_cancelq_err_t kira_cancelq_drain(kira_cancelq_t *q, uint64_t timeout_ns);

/* Non-blocking check whether rundown is active and inflight count == 0. */
kira_cancelq_err_t kira_cancelq_poll_drained(const kira_cancelq_t *q);

/* Re-initialize a fully drained queue to accept new submits again. */
kira_cancelq_err_t kira_cancelq_reinit(kira_cancelq_t *q);

/* Lock-free inspection helpers. */
kira_req_state_t kira_cancelq_slot_state(const kira_cancelq_t *q,
                                         kira_cancel_token_t token);
uint32_t         kira_cancelq_inflight(const kira_cancelq_t *q);
bool             kira_cancelq_is_removing(const kira_cancelq_t *q);

/* Built-in deterministic self-test (returns 0 on PASS). */
int kira_cancelq_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CANCELQ_H */
