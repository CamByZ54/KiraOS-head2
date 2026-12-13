#include "kira_cancelq.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

static int g_failures = 0;

#define EXPECT(cond, msg)                                                   \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
            ++g_failures;                                                   \
        }                                                                   \
    } while (0)

static void test_enqueue_dequeue_complete(void) {
    kira_cancelq_t q;
    kira_cancelq_init(&q);

    kira_cancel_token_t tokens[KIRA_CANCELQ_SLOTS];
    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        kira_cancelq_err_t err = kira_cancelq_enqueue(
            &q, (int32_t)(100u + i), 5000ULL + i, (uint64_t)i * 7ULL, &tokens[i]);
        EXPECT(err == KIRA_CQ_OK, "enqueue within 64-slot capacity succeeds");
        EXPECT(tokens[i] != 0ULL, "emitted token is non-zero");
        EXPECT(kira_cancelq_slot_state(&q, tokens[i]) == KIRA_REQ_QUEUED,
               "newly enqueued slot is QUEUED");
    }

    EXPECT(kira_cancelq_inflight(&q) == KIRA_CANCELQ_SLOTS,
           "inflight count equals 64 when full");

    kira_cancel_token_t overflow_tok = 0ULL;
    EXPECT(kira_cancelq_submit(&q, 999, 0ULL, &overflow_tok) == KIRA_CQ_ERR_FULL,
           "65th submit fails with KIRA_CQ_ERR_FULL");
    EXPECT(kira_cancelq_inflight(&q) == KIRA_CANCELQ_SLOTS,
           "failed submit rolls back rundown count");

    /* Dequeue and complete every slot. */
    for (uint32_t i = 0u; i < KIRA_CANCELQ_SLOTS; ++i) {
        kira_cancel_req_t req;
        EXPECT(kira_cancelq_dequeue(&q, &req) == KIRA_CQ_OK, "dequeue succeeds");
        EXPECT(req.token == tokens[i], "dequeued token matches enqueued slot");
        EXPECT(req.fd == (int32_t)(100u + i), "dequeued fd matches");
        EXPECT(req.user_ctx == (uint64_t)i * 7ULL, "dequeued user_ctx matches");
        EXPECT(kira_cancelq_slot_state(&q, req.token) == KIRA_REQ_DISPATCHED,
               "dequeued slot transitions to DISPATCHED");

        EXPECT(kira_cancelq_complete(&q, req.token, (int32_t)i) == KIRA_CQ_OK,
               "complete succeeds on DISPATCHED slot");
        EXPECT(kira_cancelq_slot_state(&q, req.token) == KIRA_REQ_COMPLETED,
               "completed slot transitions to COMPLETED");
    }

    kira_cancel_req_t empty_req;
    EXPECT(kira_cancelq_dequeue(&q, &empty_req) == KIRA_CQ_ERR_EMPTY,
           "dequeue returns KIRA_CQ_ERR_EMPTY when no QUEUED slots remain");
    EXPECT(kira_cancelq_inflight(&q) == 0u,
           "inflight count drains back to 0 after completing all slots");
}

static void test_cancel_before_dispatch(void) {
    kira_cancelq_t q;
    kira_cancelq_init(&q);

    kira_cancel_token_t t1 = 0ULL, t2 = 0ULL;
    EXPECT(kira_cancelq_enqueue(&q, 41, 0ULL, 1ULL, &t1) == KIRA_CQ_OK,
           "enqueue t1 succeeds");
    EXPECT(kira_cancelq_enqueue(&q, 42, 0ULL, 2ULL, &t2) == KIRA_CQ_OK,
           "enqueue t2 succeeds");
    EXPECT(kira_cancelq_inflight(&q) == 2u, "inflight == 2");

    /* Cancel t1 before dequeue/dispatch. */
    int32_t out_fd = -1;
    EXPECT(kira_cancelq_cancel(&q, t1, &out_fd) == KIRA_CQ_OK,
           "cancel-before-dispatch succeeds");
    EXPECT(out_fd == 41, "cancel reports original fd");
    EXPECT(kira_cancelq_slot_state(&q, t1) == KIRA_REQ_CANCELED,
           "canceled slot state is CANCELED");
    EXPECT(kira_cancelq_inflight(&q) == 1u, "inflight decremented to 1");

    /* Double-cancel is idempotent and does not underflow rundown. */
    EXPECT(kira_cancelq_cancel(&q, t1, NULL) == KIRA_CQ_ERR_DONE,
           "second cancel on same token is idempotent KIRA_CQ_ERR_DONE");
    EXPECT(kira_cancelq_complete(&q, t1, 0) == KIRA_CQ_ERR_DONE,
           "complete after cancel returns KIRA_CQ_ERR_DONE");
    EXPECT(kira_cancelq_inflight(&q) == 1u, "inflight unchanged at 1");

    /* Dequeue skips canceled t1 and returns t2. */
    kira_cancel_req_t req;
    EXPECT(kira_cancelq_dequeue(&q, &req) == KIRA_CQ_OK, "dequeue returns t2");
    EXPECT(req.token == t2 && req.fd == 42, "dequeued request is t2");

    EXPECT(kira_cancelq_complete(&q, t2, 0) == KIRA_CQ_OK, "complete t2 succeeds");
    EXPECT(kira_cancelq_inflight(&q) == 0u, "inflight == 0");
}

static void test_cancel_after_complete_idempotent(void) {
    kira_cancelq_t q;
    kira_cancelq_init(&q);

    kira_cancel_token_t t = 0ULL;
    EXPECT(kira_cancelq_enqueue(&q, 55, 0ULL, 0xABCDULL, &t) == KIRA_CQ_OK,
           "enqueue succeeds");

    kira_cancel_req_t req;
    EXPECT(kira_cancelq_dequeue(&q, &req) == KIRA_CQ_OK && req.token == t,
           "dequeue succeeds");
    EXPECT(kira_cancelq_complete(&q, t, 128) == KIRA_CQ_OK,
           "complete succeeds");
    EXPECT(kira_cancelq_inflight(&q) == 0u, "inflight == 0 after complete");

    /* Cancel-after-complete must be idempotent, preserve COMPLETED state & result. */
    int32_t out_fd = -99;
    EXPECT(kira_cancelq_cancel(&q, t, &out_fd) == KIRA_CQ_ERR_DONE,
           "cancel-after-complete returns KIRA_CQ_ERR_DONE");
    EXPECT(out_fd == -99, "out_fd untouched on idempotent cancel-after-complete");
    EXPECT(kira_cancelq_slot_state(&q, t) == KIRA_REQ_COMPLETED,
           "slot remains COMPLETED after late cancel");
    EXPECT(q.slots[t & 0xFFu].result == 128,
           "CQE result preserved after late cancel");
    EXPECT(kira_cancelq_inflight(&q) == 0u,
           "rundown inflight stays 0 (no underflow)");
}

static void test_aba_stale_token_rejection(void) {
    kira_cancelq_t q;
    kira_cancelq_init(&q);

    kira_cancel_token_t t1 = 0ULL;
    EXPECT(kira_cancelq_submit(&q, 70, 0ULL, &t1) == KIRA_CQ_OK,
           "submit t1 succeeds");
    EXPECT(kira_cancelq_complete(&q, t1, 7) == KIRA_CQ_OK,
           "complete t1 succeeds");

    /* Re-submit immediately reuses slot 0 with bumped 24-bit generation. */
    kira_cancel_token_t t2 = 0ULL;
    EXPECT(kira_cancelq_submit(&q, 71, 0ULL, &t2) == KIRA_CQ_OK,
           "submit t2 succeeds");
    EXPECT((t2 & 0xFFu) == (t1 & 0xFFu), "t2 reuses same slot index as t1");
    EXPECT(t2 != t1, "t2 has distinct generation from t1");

    /* Feeding stale t1 to complete() and cancel() must be rejected cleanly. */
    EXPECT(kira_cancelq_complete(&q, t1, 999) == KIRA_CQ_ERR_STALE,
           "stale t1 rejected by complete() with KIRA_CQ_ERR_STALE");
    EXPECT(kira_cancelq_cancel(&q, t1, NULL) == KIRA_CQ_ERR_STALE,
           "stale t1 rejected by cancel() with KIRA_CQ_ERR_STALE");
    EXPECT(kira_cancelq_slot_state(&q, t1) == KIRA_REQ_EMPTY,
           "slot_state() treats stale token as EMPTY");

    /* Active t2 must remain completely undisturbed. */
    EXPECT(kira_cancelq_slot_state(&q, t2) == KIRA_REQ_QUEUED,
           "active t2 remains QUEUED after stale ABA probes");
    EXPECT(kira_cancelq_inflight(&q) == 1u, "inflight remains 1");

    /* Also verify malformed tokens (zero, out-of-range slot, bad upper bits). */
    EXPECT(kira_cancelq_cancel(&q, 0ULL, NULL) == KIRA_CQ_ERR_INVALID,
           "zero token rejected as INVALID");
    EXPECT(kira_cancelq_cancel(&q, (1ULL << 8u) | 64ULL, NULL) == KIRA_CQ_ERR_INVALID,
           "slot >= 64 token rejected as INVALID");
    EXPECT(kira_cancelq_cancel(&q, (1ULL << 40u) | t2, NULL) == KIRA_CQ_ERR_INVALID,
           "stray upper-bit token rejected as INVALID");

    EXPECT(kira_cancelq_complete(&q, t2, 0) == KIRA_CQ_OK,
           "completing live t2 succeeds");
    EXPECT(kira_cancelq_inflight(&q) == 0u, "inflight == 0");
}

static void test_rundown_drain_and_deadline_sweep(void) {
    kira_cancelq_t q;
    kira_cancelq_init(&q);

    kira_cancel_token_t d1 = 0ULL, d2 = 0ULL, d3 = 0ULL, d4 = 0ULL;
    EXPECT(kira_cancelq_submit(&q, 80, 100ULL, &d1) == KIRA_CQ_OK, "submit d1");
    EXPECT(kira_cancelq_submit(&q, 81, 200ULL, &d2) == KIRA_CQ_OK, "submit d2");
    EXPECT(kira_cancelq_submit(&q, 82, 300ULL, &d3) == KIRA_CQ_OK, "submit d3");
    EXPECT(kira_cancelq_submit(&q, 83, 0ULL,   &d4) == KIRA_CQ_OK, "submit d4 (no deadline)");

    /* Sweep at now_ns == 250 cancels d1 and d2, leaves d3 and d4 active. */
    kira_cancel_token_t swept[4];
    size_t n_swept = kira_cancelq_sweep_expired(&q, 250ULL, swept, 4u);
    EXPECT(n_swept == 2u, "deadline sweep cancels exactly 2 expired requests");
    EXPECT(kira_cancelq_inflight(&q) == 2u, "2 requests remain inflight");

    /* Dispatch d3 so begin_remove() must cancel both DISPATCHED and QUEUED. */
    kira_cancel_req_t req;
    EXPECT(kira_cancelq_dequeue(&q, &req) == KIRA_CQ_OK && req.token == d3,
           "dequeue dispatches d3");
    EXPECT(kira_cancelq_slot_state(&q, d3) == KIRA_REQ_DISPATCHED,
           "d3 is DISPATCHED");
    EXPECT(kira_cancelq_slot_state(&q, d4) == KIRA_REQ_QUEUED,
           "d4 is QUEUED");

    /* Initiate rundown teardown via begin_remove(). */
    kira_cancel_token_t canceled[4];
    size_t n_canceled = kira_cancelq_begin_remove(&q, canceled, 4u);
    EXPECT(n_canceled == 2u, "begin_remove cancels both d3 and d4");
    EXPECT(kira_cancelq_is_removing(&q), "rundown active flag is set");
    EXPECT(kira_cancelq_poll_drained(&q) == KIRA_CQ_OK,
           "poll_drained returns KIRA_CQ_OK once inflight == 0");
    EXPECT(kira_cancelq_inflight(&q) == 0u, "inflight == 0 after drain");

    /* New submits must fail closed with KIRA_CQ_ERR_REMOVING. */
    kira_cancel_token_t late = 0ULL;
    EXPECT(kira_cancelq_submit(&q, 90, 0ULL, &late) == KIRA_CQ_ERR_REMOVING,
           "submit after rundown drain fails closed with KIRA_CQ_ERR_REMOVING");
    EXPECT(kira_cancelq_enqueue(&q, 91, 0ULL, 0ULL, &late) == KIRA_CQ_ERR_REMOVING,
           "enqueue after rundown drain fails closed with KIRA_CQ_ERR_REMOVING");

    /* Reinit allows reuse after clean drain. */
    EXPECT(kira_cancelq_reinit(&q) == KIRA_CQ_OK, "reinit after drain succeeds");
    EXPECT(!kira_cancelq_is_removing(&q), "removing cleared after reinit");
    EXPECT(kira_cancelq_submit(&q, 92, 0ULL, &late) == KIRA_CQ_OK,
           "submit succeeds after reinit");
    EXPECT(kira_cancelq_drain(&q, 0ULL) == KIRA_CQ_OK,
           "drain() cancels remaining slot and returns KIRA_CQ_OK");
}

int main(void) {
    test_enqueue_dequeue_complete();
    test_cancel_before_dispatch();
    test_cancel_after_complete_idempotent();
    test_aba_stale_token_rejection();
    test_rundown_drain_and_deadline_sweep();

    int st = kira_cancelq_selftest();
    EXPECT(st == 0, "kira_cancelq_selftest() == 0");

    if (g_failures != 0) {
        fprintf(stderr, "test_kira_cancelq: %d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }

    printf("test_kira_cancelq: ALL PASS (sizeof(kira_cancelq_t)=%zu B)\n",
           sizeof(kira_cancelq_t));
    return EXIT_SUCCESS;
}
