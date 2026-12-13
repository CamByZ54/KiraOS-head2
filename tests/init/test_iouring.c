#define _GNU_SOURCE

#include "kira_iouring.h"

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void test_init_validation(void) {
    kira_iouring_t ring;

    /* Non-power-of-two and out-of-range sizes must be rejected. */
    assert(kira_iouring_init(&ring, 0U) == -EINVAL);
    assert(kira_iouring_init(&ring, 1U) == -EINVAL);
    assert(kira_iouring_init(&ring, 3U) == -EINVAL);
    assert(kira_iouring_init(&ring, 6U) == -EINVAL);
    assert(kira_iouring_init(NULL, 8U) == -EINVAL);

    assert(kira_iouring_init(&ring, 8U) == 0);
    assert(ring.sq.entries == 8U);
    assert(ring.sq.mask == 7U);
    assert(ring.cq.entries == 8U);
    assert(ring.cq.mask == 7U);
    assert(kira_iouring_sq_ready(&ring) == 0U);
    assert(kira_iouring_sq_space_left(&ring) == 8U);
    assert(kira_iouring_cq_ready(&ring) == 0U);
    assert(kira_iouring_cq_space_left(&ring) == 8U);

    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == -EAGAIN);
    assert(kira_iouring_peek_cqe(&ring, &cqe) == -EAGAIN);
    assert(kira_iouring_submit(&ring) == 0);

    kira_iouring_destroy(&ring);
}

static void test_batched_file_io_roundtrip(void) {
    char tmp_path[] = "/tmp/kira_iouring_test_XXXXXX";
    int fd = mkstemp(tmp_path);
    assert(fd >= 0);

    kira_iouring_t ring;
    assert(kira_iouring_init(&ring, 16U) == 0);

    const char *chunk1 = "KiraOS-v2.5.0-io_uring-";
    const char *chunk2 = "AsyncBatchEngine!";
    size_t len1 = strlen(chunk1);
    size_t len2 = strlen(chunk2);
    size_t total_len = len1 + len2;

    char read_buf[128];
    memset(read_buf, 0, sizeof(read_buf));

    /* Batch: WRITE chunk1 @ 0 + WRITE chunk2 @ len1 + FSYNC + READ full + NOP */
    assert(kira_iouring_prep_write(&ring, fd, chunk1, (uint32_t)len1, 0U, 1001ULL) == 0);
    assert(kira_iouring_prep_write(&ring, fd, chunk2, (uint32_t)len2, (uint64_t)len1, 1002ULL) == 0);
    assert(kira_iouring_prep_fsync(&ring, fd, 0U, 1003ULL) == 0);
    assert(kira_iouring_prep_read(&ring, fd, read_buf, (uint32_t)total_len, 0U, 1004ULL) == 0);
    assert(kira_iouring_prep_nop(&ring, 1005ULL) == 0);

    assert(kira_iouring_sq_ready(&ring) == 5U);
    assert(kira_iouring_sq_space_left(&ring) == 11U);

    int submitted = kira_iouring_submit(&ring);
    assert(submitted == 5);
    assert(kira_iouring_sq_ready(&ring) == 0U);
    assert(kira_iouring_cq_ready(&ring) == 5U);

    kira_iouring_cqe_t cqe;

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 1001ULL);
    assert(cqe.res == (int32_t)len1);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 1002ULL);
    assert(cqe.res == (int32_t)len2);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 1003ULL);
    assert(cqe.res == 0);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 1004ULL);
    assert(cqe.res == (int32_t)total_len);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 1005ULL);
    assert(cqe.res == 0);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == -EAGAIN);
    assert(strcmp(read_buf, "KiraOS-v2.5.0-io_uring-AsyncBatchEngine!") == 0);

    /* Test fdatasync + partial offset read. */
    char sub_buf[32];
    memset(sub_buf, 0, sizeof(sub_buf));
    assert(kira_iouring_prep_fsync(&ring, fd, KIRA_IOURING_FSYNC_DATASYNC, 2001ULL) == 0);
    assert(kira_iouring_prep_read(&ring, fd, sub_buf, (uint32_t)len2, (uint64_t)len1, 2002ULL) == 0);
    assert(kira_iouring_submit(&ring) == 2);

    kira_iouring_cqe_t batch[4];
    assert(kira_iouring_pop_cqe_batch(&ring, batch, 4U) == 2);
    assert(batch[0].user_data == 2001ULL && batch[0].res == 0);
    assert(batch[1].user_data == 2002ULL && batch[1].res == (int32_t)len2);
    assert(strcmp(sub_buf, chunk2) == 0);

    kira_iouring_stats_t stats;
    assert(kira_iouring_get_stats(&ring, &stats) == 0);
    assert(stats.submitted == 7ULL);
    assert(stats.completed == 7ULL);
    assert(stats.errors == 0ULL);
    assert(stats.bytes_written == (uint64_t)total_len);
    assert(stats.bytes_read == (uint64_t)(total_len + len2));

    kira_iouring_destroy(&ring);
    close(fd);
    unlink(tmp_path);
}

static void test_ring_wraparound(void) {
    char tmp_path[] = "/tmp/kira_iouring_wrap_XXXXXX";
    int fd = mkstemp(tmp_path);
    assert(fd >= 0);

    /* Small 4-entry ring exercised over 25 cycles (100+ ops) to verify index wrapping. */
    kira_iouring_t ring;
    assert(kira_iouring_init(&ring, 4U) == 0);

    for (uint32_t round = 0U; round < 25U; round++) {
        uint32_t payload = 0xA5000000U | round;
        uint32_t readback = 0U;
        uint64_t off = (uint64_t)round * sizeof(uint32_t);

        assert(kira_iouring_prep_write(&ring, fd, &payload, (uint32_t)sizeof(payload), off,
                                       (uint64_t)(round * 3U + 1U)) == 0);
        assert(kira_iouring_prep_read(&ring, fd, &readback, (uint32_t)sizeof(readback), off,
                                      (uint64_t)(round * 3U + 2U)) == 0);
        assert(kira_iouring_prep_nop(&ring, (uint64_t)(round * 3U + 3U)) == 0);

        assert(kira_iouring_submit(&ring) == 3);

        kira_iouring_cqe_t cqe;
        assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
        assert(cqe.user_data == (uint64_t)(round * 3U + 1U));
        assert(cqe.res == (int32_t)sizeof(payload));

        assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
        assert(cqe.user_data == (uint64_t)(round * 3U + 2U));
        assert(cqe.res == (int32_t)sizeof(readback));
        assert(readback == payload);

        assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
        assert(cqe.user_data == (uint64_t)(round * 3U + 3U));
        assert(cqe.res == 0);
    }

    assert(ring.sq.head == 75U && ring.sq.tail == 75U);
    assert(ring.cq.head == 75U && ring.cq.tail == 75U);

    /* Explicit uint32_t counter wrap-around near UINT32_MAX. */
    ring.sq.head = UINT32_MAX - 1U;
    ring.sq.tail = UINT32_MAX - 1U;
    ring.cq.head = UINT32_MAX - 1U;
    ring.cq.tail = UINT32_MAX - 1U;

    for (uint32_t i = 0U; i < 4U; i++) {
        assert(kira_iouring_prep_nop(&ring, 9000ULL + i) == 0);
    }
    assert(kira_iouring_sq_ready(&ring) == 4U);
    assert(kira_iouring_sq_space_left(&ring) == 0U);
    assert(kira_iouring_submit(&ring) == 4);

    for (uint32_t i = 0U; i < 4U; i++) {
        kira_iouring_cqe_t cqe;
        assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
        assert(cqe.user_data == 9000ULL + i);
        assert(cqe.res == 0);
    }
    assert(ring.sq.head == 2U && ring.sq.tail == 2U);
    assert(ring.cq.head == 2U && ring.cq.tail == 2U);

    kira_iouring_destroy(&ring);
    close(fd);
    unlink(tmp_path);
}

static void test_queue_full_and_error_handling(void) {
    kira_iouring_t ring;
    assert(kira_iouring_init(&ring, 4U) == 0);

    /* Fill SQ completely (4 entries). */
    for (uint32_t i = 0U; i < 4U; i++) {
        assert(kira_iouring_prep_nop(&ring, 500ULL + i) == 0);
    }
    assert(kira_iouring_sq_ready(&ring) == 4U);
    assert(kira_iouring_sq_space_left(&ring) == 0U);

    /* Next SQE must fail with -EAGAIN (and get_sqe must return NULL). */
    assert(kira_iouring_prep_nop(&ring, 599ULL) == -EAGAIN);
    assert(kira_iouring_get_sqe(&ring) == NULL);

    /* Submit all 4 -> CQ is now completely full (4/4). */
    assert(kira_iouring_submit(&ring) == 4);
    assert(kira_iouring_cq_ready(&ring) == 4U);
    assert(kira_iouring_cq_space_left(&ring) == 0U);

    /* Queue 2 more SQEs while CQ is still full. */
    assert(kira_iouring_prep_nop(&ring, 600ULL) == 0);
    assert(kira_iouring_prep_nop(&ring, 601ULL) == 0);

    /* Submitting while CQ is full must return -EAGAIN and preserve pending SQEs. */
    assert(kira_iouring_submit(&ring) == -EAGAIN);
    assert(kira_iouring_sq_ready(&ring) == 2U);

    /* Pop 1 CQE -> space opens for 1 SQE to complete in partial batch. */
    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 500ULL);
    assert(kira_iouring_submit(&ring) == 1);
    assert(kira_iouring_sq_ready(&ring) == 1U);
    assert(kira_iouring_cq_ready(&ring) == 4U);

    /* Drain remaining CQEs and finish the last SQE. */
    kira_iouring_cqe_t drained[4];
    assert(kira_iouring_pop_cqe_batch(&ring, drained, 4U) == 4);
    assert(drained[0].user_data == 501ULL);
    assert(drained[1].user_data == 502ULL);
    assert(drained[2].user_data == 503ULL);
    assert(drained[3].user_data == 600ULL);

    assert(kira_iouring_submit(&ring) == 1);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 601ULL);

    /* Test IO_LINK error propagation using a closed fd. */
    char tmp_path[] = "/tmp/kira_iouring_err_XXXXXX";
    int bad_fd = mkstemp(tmp_path);
    assert(bad_fd >= 0);
    close(bad_fd);
    unlink(tmp_path);

    char dummy[8] = {0};
    kira_iouring_sqe_t *s1 = kira_iouring_get_sqe(&ring);
    assert(s1 != NULL);
    s1->opcode       = (uint8_t)KIRA_IOURING_OP_READ;
    s1->flags        = (uint8_t)KIRA_IOURING_SQE_FLAG_IO_LINK;
    s1->fd           = bad_fd;
    s1->buf.read_buf = dummy;
    s1->len          = (uint32_t)sizeof(dummy);
    s1->offset       = 0U;
    s1->user_data    = 700ULL;

    assert(kira_iouring_prep_nop(&ring, 701ULL) == 0);
    assert(kira_iouring_submit(&ring) == 2);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 700ULL);
    assert(cqe.res == -EBADF);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 701ULL);
    assert(cqe.res == -ECANCELED);

    kira_iouring_stats_t stats;
    assert(kira_iouring_get_stats(&ring, &stats) == 0);
    assert(stats.cq_overflow >= 2ULL);
    assert(stats.errors == 2ULL);

    kira_iouring_destroy(&ring);
}

static void test_io_link_cq_overflow_preserves_cancel(void) {
    /*
     * Adversarial regression test for IOU-W11-1:
     * Small CQ (2 entries) vs larger SQ (8 entries). A 4-SQE IO_LINK chain
     * fails on SQE #0, fills the CQ mid-chain after SQE #1, and pauses on
     * CQ overflow. After draining the CQ and re-invoking kira_iouring_submit(),
     * remaining linked SQEs #2 and #3 must still be canceled with -ECANCELED
     * without executing side effects, while an unlinked SQE #4 after the chain
     * must execute normally.
     */
    char good_path[] = "/tmp/kira_iouring_link_good_XXXXXX";
    int good_fd = mkstemp(good_path);
    assert(good_fd >= 0);

    char bad_path[] = "/tmp/kira_iouring_link_bad_XXXXXX";
    int bad_fd = mkstemp(bad_path);
    assert(bad_fd >= 0);
    assert(bad_fd != good_fd);
    close(bad_fd);
    unlink(bad_path);

    kira_iouring_t ring;
    assert(kira_iouring_init_ex(&ring, 8U, 2U) == 0);
    assert(!ring.link_cancel_active);

    char dummy[8] = {0};
    const char *must_not_write = "BADWRITE";
    const char *expected_write = "OK_AFTER";

    /* SQE 0 (IO_LINK): fails with -EBADF */
    kira_iouring_sqe_t *s0 = kira_iouring_get_sqe(&ring);
    assert(s0 != NULL);
    s0->opcode       = (uint8_t)KIRA_IOURING_OP_READ;
    s0->flags        = (uint8_t)KIRA_IOURING_SQE_FLAG_IO_LINK;
    s0->fd           = bad_fd;
    s0->buf.read_buf = dummy;
    s0->len          = (uint32_t)sizeof(dummy);
    s0->offset       = 0U;
    s0->user_data    = 800ULL;

    /* SQE 1 (IO_LINK): canceled in first submit; fills 2-entry CQ */
    kira_iouring_sqe_t *s1 = kira_iouring_get_sqe(&ring);
    assert(s1 != NULL);
    s1->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s1->flags         = (uint8_t)KIRA_IOURING_SQE_FLAG_IO_LINK;
    s1->fd            = good_fd;
    s1->buf.write_buf = must_not_write;
    s1->len           = (uint32_t)strlen(must_not_write);
    s1->offset        = 0U;
    s1->user_data     = 801ULL;

    /* SQE 2 (IO_LINK): deferred by CQ overflow; must still be -ECANCELED on resume */
    kira_iouring_sqe_t *s2 = kira_iouring_get_sqe(&ring);
    assert(s2 != NULL);
    s2->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s2->flags         = (uint8_t)KIRA_IOURING_SQE_FLAG_IO_LINK;
    s2->fd            = good_fd;
    s2->buf.write_buf = must_not_write;
    s2->len           = (uint32_t)strlen(must_not_write);
    s2->offset        = 0U;
    s2->user_data     = 802ULL;

    /* SQE 3 (end of chain, no IO_LINK): must still be -ECANCELED, then clear cancel state */
    kira_iouring_sqe_t *s3 = kira_iouring_get_sqe(&ring);
    assert(s3 != NULL);
    s3->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s3->flags         = (uint8_t)KIRA_IOURING_SQE_FLAG_NONE;
    s3->fd            = good_fd;
    s3->buf.write_buf = must_not_write;
    s3->len           = (uint32_t)strlen(must_not_write);
    s3->offset        = 0U;
    s3->user_data     = 803ULL;

    /* SQE 4 (independent post-chain op): must execute normally after chain terminates */
    assert(kira_iouring_prep_write(&ring, good_fd, expected_write,
                                   (uint32_t)strlen(expected_write), 0U, 804ULL) == 0);

    /* First submit fills CQ with SQE 0 and SQE 1, then breaks on CQ overflow. */
    assert(kira_iouring_submit(&ring) == 2);
    assert(ring.link_cancel_active);
    assert(kira_iouring_sq_ready(&ring) == 3U);
    assert(kira_iouring_cq_ready(&ring) == 2U);

    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 800ULL && cqe.res == -EBADF);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 801ULL && cqe.res == -ECANCELED);

    /* Second submit resumes mid-failed-chain: SQE 2 and SQE 3 must both emit -ECANCELED. */
    assert(kira_iouring_submit(&ring) == 2);
    assert(!ring.link_cancel_active);
    assert(kira_iouring_sq_ready(&ring) == 1U);
    assert(kira_iouring_cq_ready(&ring) == 2U);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 802ULL && cqe.res == -ECANCELED);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 803ULL && cqe.res == -ECANCELED);

    /* Verify none of the canceled writes touched good_fd. */
    char verify_buf[32];
    memset(verify_buf, 0, sizeof(verify_buf));
    assert(pread(good_fd, verify_buf, sizeof(verify_buf), 0) == 0);

    /* Third submit executes independent SQE 4 normally. */
    assert(kira_iouring_submit(&ring) == 1);
    assert(!ring.link_cancel_active);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 804ULL && cqe.res == (int32_t)strlen(expected_write));

    memset(verify_buf, 0, sizeof(verify_buf));
    ssize_t n = pread(good_fd, verify_buf, sizeof(verify_buf) - 1U, 0);
    assert(n == (ssize_t)strlen(expected_write));
    assert(strcmp(verify_buf, expected_write) == 0);

    kira_iouring_stats_t stats;
    assert(kira_iouring_get_stats(&ring, &stats) == 0);
    assert(stats.cq_overflow >= 2ULL);
    assert(stats.errors == 4ULL);
    assert(stats.bytes_written == (uint64_t)strlen(expected_write));

    kira_iouring_destroy(&ring);
    close(good_fd);
    unlink(good_path);
}

typedef struct cross_thread_ctx {
    kira_iouring_t *ring;
    int             submit_rc;
    int             restrict_rc;
    bool            try_restrict;
} cross_thread_ctx_t;

static void *cross_thread_submit_worker(void *arg) {
    cross_thread_ctx_t *ctx = (cross_thread_ctx_t *)arg;
    ctx->submit_rc = kira_iouring_submit(ctx->ring);
    if (ctx->try_restrict) {
        kira_iouring_restrictions_t r = {
            .allowed_ops_mask  = KIRA_IOURING_OP_BIT(KIRA_IOURING_OP_NOP),
            .allowed_sqe_flags = KIRA_IOURING_SQE_FLAG_NONE,
            .sealed            = false,
        };
        ctx->restrict_rc = kira_iouring_register_restrictions(ctx->ring, &r);
    }
    return NULL;
}

static void test_init_flags_and_sqpoll_rejection(void) {
    kira_iouring_t ring;

    /* SQPOLL must be rejected with -EPERM by default (alone or combined). */
    assert(kira_iouring_init_flags(&ring, 8U, 8U, KIRA_IOURING_SETUP_SQPOLL) == -EPERM);
    assert(kira_iouring_init_flags(&ring, 8U, 8U,
                                   KIRA_IOURING_SETUP_SINGLE_ISSUER |
                                   KIRA_IOURING_SETUP_DEFER_TASKRUN |
                                   KIRA_IOURING_SETUP_SQPOLL) == -EPERM);

    /* Unknown setup flags and invalid args must be rejected with -EINVAL. */
    assert(kira_iouring_init_flags(&ring, 8U, 8U, (1U << 31)) == -EINVAL);
    assert(kira_iouring_init_flags(NULL, 8U, 8U, KIRA_IOURING_SETUP_SINGLE_ISSUER) == -EINVAL);
    assert(kira_iouring_init_flags(&ring, 3U, 8U, KIRA_IOURING_SETUP_SINGLE_ISSUER) == -EINVAL);

    /* Valid SINGLE_ISSUER | DEFER_TASKRUN initialization. */
    uint32_t flags = KIRA_IOURING_SETUP_SINGLE_ISSUER | KIRA_IOURING_SETUP_DEFER_TASKRUN;
    assert(kira_iouring_init_flags(&ring, 8U, 8U, flags) == 0);
    assert(ring.setup_flags == flags);
    assert(ring.owner_tid != 0ULL);
    assert(!ring.restrictions.sealed);

    /* Owner thread submission succeeds. */
    assert(kira_iouring_prep_nop(&ring, 9100ULL) == 0);
    assert(kira_iouring_submit(&ring) == 1);

    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9100ULL && cqe.res == 0);

    kira_iouring_destroy(&ring);
    assert(ring.setup_flags == 0U);
    assert(ring.owner_tid == 0ULL);
    assert(!ring.restrictions.sealed);
}

static void test_single_issuer_cross_thread_enforcement(void) {
    kira_iouring_t ring;
    uint32_t flags = KIRA_IOURING_SETUP_SINGLE_ISSUER | KIRA_IOURING_SETUP_DEFER_TASKRUN;
    assert(kira_iouring_init_flags(&ring, 8U, 8U, flags) == 0);

    /* Empty SQ from a non-owner thread must still be rejected with -EEXIST. */
    cross_thread_ctx_t ctx = {
        .ring         = &ring,
        .submit_rc    = 0,
        .restrict_rc  = 0,
        .try_restrict = true,
    };
    pthread_t th;
    assert(pthread_create(&th, NULL, cross_thread_submit_worker, &ctx) == 0);
    assert(pthread_join(th, NULL) == 0);
    assert(ctx.submit_rc == -EEXIST);
    assert(ctx.restrict_rc == -EEXIST);
    assert(!ring.restrictions.sealed);

    /* Pending SQE must remain untouched when non-owner thread attempts submit(). */
    assert(kira_iouring_prep_nop(&ring, 9200ULL) == 0);
    ctx.submit_rc    = 0;
    ctx.try_restrict = false;
    assert(pthread_create(&th, NULL, cross_thread_submit_worker, &ctx) == 0);
    assert(pthread_join(th, NULL) == 0);
    assert(ctx.submit_rc == -EEXIST);
    assert(kira_iouring_sq_ready(&ring) == 1U);
    assert(kira_iouring_cq_ready(&ring) == 0U);

    /* Owner thread can still submit and complete the pending SQE. */
    assert(kira_iouring_submit(&ring) == 1);
    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9200ULL && cqe.res == 0);

    kira_iouring_destroy(&ring);

    /* Without SINGLE_ISSUER, cross-thread submit remains permitted. */
    assert(kira_iouring_init(&ring, 8U) == 0);
    assert(kira_iouring_prep_nop(&ring, 9201ULL) == 0);
    ctx.ring         = &ring;
    ctx.submit_rc    = -1;
    ctx.try_restrict = false;
    assert(pthread_create(&th, NULL, cross_thread_submit_worker, &ctx) == 0);
    assert(pthread_join(th, NULL) == 0);
    assert(ctx.submit_rc == 1);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9201ULL && cqe.res == 0);

    kira_iouring_destroy(&ring);
}

static void test_register_restrictions_allowlist_and_seal(void) {
    char tmp_path[] = "/tmp/kira_iouring_restrict_XXXXXX";
    int fd = mkstemp(tmp_path);
    assert(fd >= 0);

    const char *seed = "SEED_DATA";
    const size_t seed_len = strlen(seed);
    assert(pwrite(fd, seed, seed_len, 0) == (ssize_t)seed_len);

    kira_iouring_t ring;
    memset(&ring, 0, sizeof(ring));

    /* Invalid / uninitialized calls must fail with -EINVAL. */
    kira_iouring_restrictions_t allow = {
        .allowed_ops_mask  = KIRA_IOURING_OP_BIT(KIRA_IOURING_OP_NOP) |
                             KIRA_IOURING_OP_BIT(KIRA_IOURING_OP_READ),
        .allowed_sqe_flags = KIRA_IOURING_SQE_FLAG_NONE,
        .sealed            = false, /* Must be forced true by register_restrictions() */
    };
    assert(kira_iouring_register_restrictions(NULL, &allow) == -EINVAL);
    assert(kira_iouring_register_restrictions(&ring, &allow) == -EINVAL);

    uint32_t flags = KIRA_IOURING_SETUP_SINGLE_ISSUER | KIRA_IOURING_SETUP_DEFER_TASKRUN;
    assert(kira_iouring_init_flags(&ring, 16U, 16U, flags) == 0);
    assert(kira_iouring_register_restrictions(&ring, NULL) == -EINVAL);

    /* First registration succeeds and seals the ring one-way. */
    assert(kira_iouring_register_restrictions(&ring, &allow) == 0);
    assert(ring.restrictions.sealed);
    assert(ring.restrictions.allowed_ops_mask == allow.allowed_ops_mask);
    assert(ring.restrictions.allowed_sqe_flags == KIRA_IOURING_SQE_FLAG_NONE);

    /* Second registration must return -EEXIST and preserve original allowlist. */
    kira_iouring_restrictions_t widen = {
        .allowed_ops_mask  = 0xFFFFFFFFU,
        .allowed_sqe_flags = 0xFFU,
        .sealed            = false,
    };
    assert(kira_iouring_register_restrictions(&ring, &widen) == -EEXIST);
    assert(ring.restrictions.allowed_ops_mask == allow.allowed_ops_mask);
    assert(ring.restrictions.allowed_sqe_flags == KIRA_IOURING_SQE_FLAG_NONE);

    char read_buf[32];
    memset(read_buf, 0, sizeof(read_buf));
    const char *blocked_write = "OVERWRITE";

    /* 1. Allowed OP_NOP -> 0 */
    assert(kira_iouring_prep_nop(&ring, 9301ULL) == 0);
    /* 2. Allowed OP_READ -> seed_len */
    assert(kira_iouring_prep_read(&ring, fd, read_buf, (uint32_t)seed_len, 0U, 9302ULL) == 0);
    /* 3. Disallowed OP_WRITE -> -EACCES without modifying file */
    assert(kira_iouring_prep_write(&ring, fd, blocked_write, (uint32_t)strlen(blocked_write),
                                   0U, 9303ULL) == 0);
    /* 4. Disallowed OP_FSYNC -> -EACCES */
    assert(kira_iouring_prep_fsync(&ring, fd, 0U, 9304ULL) == 0);
    /* 5. Allowed opcode (NOP) with disallowed SQE flag (IO_LINK) -> -EACCES + cancels next */
    kira_iouring_sqe_t *s_flag = kira_iouring_get_sqe(&ring);
    assert(s_flag != NULL);
    s_flag->opcode    = (uint8_t)KIRA_IOURING_OP_NOP;
    s_flag->flags     = (uint8_t)KIRA_IOURING_SQE_FLAG_IO_LINK;
    s_flag->fd        = -1;
    s_flag->user_data = 9305ULL;
    /* 6. Linked follower -> -ECANCELED */
    assert(kira_iouring_prep_nop(&ring, 9306ULL) == 0);
    /* 7. Out-of-range opcode -> -EACCES */
    kira_iouring_sqe_t *s_oob = kira_iouring_get_sqe(&ring);
    assert(s_oob != NULL);
    s_oob->opcode    = 99U;
    s_oob->flags     = (uint8_t)KIRA_IOURING_SQE_FLAG_NONE;
    s_oob->fd        = -1;
    s_oob->user_data = 9307ULL;

    assert(kira_iouring_submit(&ring) == 7);

    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9301ULL && cqe.res == 0);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9302ULL && cqe.res == (int32_t)seed_len);
    assert(strcmp(read_buf, seed) == 0);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9303ULL && cqe.res == -EACCES);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9304ULL && cqe.res == -EACCES);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9305ULL && cqe.res == -EACCES);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9306ULL && cqe.res == -ECANCELED);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9307ULL && cqe.res == -EACCES);

    /* Confirm disallowed write never touched the file or bytes_written counter. */
    char verify_buf[32];
    memset(verify_buf, 0, sizeof(verify_buf));
    assert(pread(fd, verify_buf, sizeof(verify_buf) - 1U, 0) == (ssize_t)seed_len);
    assert(strcmp(verify_buf, seed) == 0);

    kira_iouring_stats_t stats;
    assert(kira_iouring_get_stats(&ring, &stats) == 0);
    assert(stats.submitted == 7ULL);
    assert(stats.completed == 7ULL);
    assert(stats.errors == 5ULL);
    assert(stats.bytes_read == (uint64_t)seed_len);
    assert(stats.bytes_written == 0ULL);

    kira_iouring_destroy(&ring);
    close(fd);
    unlink(tmp_path);
}

static void test_epoch_submit_and_cancel(void) {
    char tmp_path[] = "/tmp/kira_iouring_epoch_XXXXXX";
    int fd = mkstemp(tmp_path);
    assert(fd >= 0);

    kira_iouring_t ring;
    memset(&ring, 0, sizeof(ring));

    /* Uninitialized / NULL validation. */
    assert(kira_iouring_submit_epoch(NULL, 1ULL) == -EINVAL);
    assert(kira_iouring_submit_epoch(&ring, 1ULL) == -EINVAL);
    assert(kira_iouring_cancel_epoch(NULL, 1ULL) == 0U);
    assert(kira_iouring_cancel_epoch(&ring, 1ULL) == 0U);

    assert(kira_iouring_init(&ring, 16U) == 0);
    assert(ring.revoked_before_epoch == 0ULL);

    /* Epoch 0 is <= initial revoked_before_epoch (0) and must be rejected. */
    assert(kira_iouring_submit_epoch(&ring, 0ULL) == -ESHUTDOWN);

    const char *revoked_write = "REVOKED!";
    const char *keep_write_a  = "EPOCH3_";
    const char *keep_write_b  = "EPOCH4!";

    /* Queue interleaved SQEs across epochs 1, 2, 3, 2, 4. */
    kira_iouring_sqe_t *s1 = kira_iouring_get_sqe(&ring);
    assert(s1 != NULL);
    s1->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s1->fd            = fd;
    s1->buf.write_buf = revoked_write;
    s1->len           = (uint32_t)strlen(revoked_write);
    s1->offset        = 0U;
    s1->user_data     = 9401ULL;
    s1->intent_epoch  = 1ULL;

    kira_iouring_sqe_t *s2 = kira_iouring_get_sqe(&ring);
    assert(s2 != NULL);
    s2->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s2->fd            = fd;
    s2->buf.write_buf = revoked_write;
    s2->len           = (uint32_t)strlen(revoked_write);
    s2->offset        = 0U;
    s2->user_data     = 9402ULL;
    s2->intent_epoch  = 2ULL;

    kira_iouring_sqe_t *s3 = kira_iouring_get_sqe(&ring);
    assert(s3 != NULL);
    s3->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s3->fd            = fd;
    s3->buf.write_buf = keep_write_a;
    s3->len           = (uint32_t)strlen(keep_write_a);
    s3->offset        = 0U;
    s3->user_data     = 9403ULL;
    s3->intent_epoch  = 3ULL;

    kira_iouring_sqe_t *s4 = kira_iouring_get_sqe(&ring);
    assert(s4 != NULL);
    s4->opcode       = (uint8_t)KIRA_IOURING_OP_NOP;
    s4->fd           = -1;
    s4->user_data    = 9404ULL;
    s4->intent_epoch = 2ULL;

    kira_iouring_sqe_t *s5 = kira_iouring_get_sqe(&ring);
    assert(s5 != NULL);
    s5->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    s5->fd            = fd;
    s5->buf.write_buf = keep_write_b;
    s5->len           = (uint32_t)strlen(keep_write_b);
    s5->offset        = (uint64_t)strlen(keep_write_a);
    s5->user_data     = 9405ULL;
    s5->intent_epoch  = 4ULL;

    assert(kira_iouring_sq_ready(&ring) == 5U);

    /* Cancel all pending SQEs with intent_epoch <= 2. */
    size_t canceled = kira_iouring_cancel_epoch(&ring, 2ULL);
    assert(canceled == 3U);
    assert(ring.revoked_before_epoch == 2ULL);
    assert(kira_iouring_sq_ready(&ring) == 2U);
    assert(kira_iouring_cq_ready(&ring) == 3U);

    /* Monotonicity: attempting to cancel an older epoch must not regress watermark. */
    assert(kira_iouring_cancel_epoch(&ring, 1ULL) == 0U);
    assert(ring.revoked_before_epoch == 2ULL);

    /* Verify exact FIFO -ECANCELED CQEs for epochs 1, 2, 2. */
    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9401ULL && cqe.res == -ECANCELED);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9402ULL && cqe.res == -ECANCELED);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9404ULL && cqe.res == -ECANCELED);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == -EAGAIN);

    /* Verify revoked writes never touched fd. */
    char verify_buf[32];
    memset(verify_buf, 0, sizeof(verify_buf));
    assert(pread(fd, verify_buf, sizeof(verify_buf), 0) == 0);

    /* Post-revoke submissions with epoch <= 2 must be rejected with -ESHUTDOWN. */
    assert(kira_iouring_submit_epoch(&ring, 0ULL) == -ESHUTDOWN);
    assert(kira_iouring_submit_epoch(&ring, 1ULL) == -ESHUTDOWN);
    assert(kira_iouring_submit_epoch(&ring, 2ULL) == -ESHUTDOWN);
    assert(kira_iouring_sq_ready(&ring) == 2U);

    /* Enqueue an untagged NOP and submit under epoch 4: all 3 newer SQEs execute cleanly. */
    assert(kira_iouring_prep_nop(&ring, 9406ULL) == 0);
    assert(kira_iouring_submit_epoch(&ring, 4ULL) == 3);
    assert(kira_iouring_sq_ready(&ring) == 0U);

    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9403ULL && cqe.res == (int32_t)strlen(keep_write_a));
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9405ULL && cqe.res == (int32_t)strlen(keep_write_b));
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9406ULL && cqe.res == 0);

    /* Verify surviving writes landed intact in order. */
    memset(verify_buf, 0, sizeof(verify_buf));
    ssize_t n = pread(fd, verify_buf, sizeof(verify_buf) - 1U, 0);
    assert(n == (ssize_t)(strlen(keep_write_a) + strlen(keep_write_b)));
    assert(strcmp(verify_buf, "EPOCH3_EPOCH4!") == 0);

    /* Explicitly stale SQE queued post-revoke must still be -ECANCELED on submit_epoch. */
    kira_iouring_sqe_t *stale = kira_iouring_get_sqe(&ring);
    assert(stale != NULL);
    stale->opcode        = (uint8_t)KIRA_IOURING_OP_WRITE;
    stale->fd            = fd;
    stale->buf.write_buf = revoked_write;
    stale->len           = (uint32_t)strlen(revoked_write);
    stale->offset        = 0U;
    stale->user_data     = 9407ULL;
    stale->intent_epoch  = 2ULL;

    assert(kira_iouring_submit_epoch(&ring, 5ULL) == 1);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9407ULL && cqe.res == -ECANCELED);

    /* File must remain unchanged after stale SQE cancellation. */
    memset(verify_buf, 0, sizeof(verify_buf));
    n = pread(fd, verify_buf, sizeof(verify_buf) - 1U, 0);
    assert(n == (ssize_t)(strlen(keep_write_a) + strlen(keep_write_b)));
    assert(strcmp(verify_buf, "EPOCH3_EPOCH4!") == 0);

    kira_iouring_destroy(&ring);
    assert(ring.revoked_before_epoch == 0ULL);
    close(fd);
    unlink(tmp_path);
}

static void test_epoch_cancel_cq_overflow_and_wraparound(void) {
    /* Small CQ (2) vs larger SQ (8): verify cancel_epoch handles CQ full without dropping SQEs. */
    kira_iouring_t ring;
    assert(kira_iouring_init_ex(&ring, 8U, 2U) == 0);

    /* Position indices across uint32_t wrap-around boundary. */
    ring.sq.head = UINT32_MAX - 1U;
    ring.sq.tail = UINT32_MAX - 1U;
    ring.cq.head = UINT32_MAX - 1U;
    ring.cq.tail = UINT32_MAX - 1U;

    const uint64_t epochs[4] = { 10ULL, 10ULL, 20ULL, 10ULL };
    for (uint32_t i = 0U; i < 4U; i++) {
        kira_iouring_sqe_t *s = kira_iouring_get_sqe(&ring);
        assert(s != NULL);
        s->opcode       = (uint8_t)KIRA_IOURING_OP_NOP;
        s->fd           = -1;
        s->user_data    = 9500ULL + i;
        s->intent_epoch = epochs[i];
    }

    /* First cancel drains 2 into 2-entry CQ and preserves remaining 2 (epoch 20 + deferred epoch 10). */
    assert(kira_iouring_cancel_epoch(&ring, 10ULL) == 2U);
    assert(ring.revoked_before_epoch == 10ULL);
    assert(kira_iouring_sq_ready(&ring) == 2U);
    assert(kira_iouring_cq_ready(&ring) == 2U);

    kira_iouring_cqe_t cqe;
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9500ULL && cqe.res == -ECANCELED);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9501ULL && cqe.res == -ECANCELED);

    /* Second cancel drains the deferred 3rd epoch-10 SQE while keeping epoch-20 intact. */
    assert(kira_iouring_cancel_epoch(&ring, 10ULL) == 1U);
    assert(kira_iouring_sq_ready(&ring) == 1U);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9503ULL && cqe.res == -ECANCELED);

    /* Submit remaining epoch-20 SQE cleanly. */
    assert(kira_iouring_submit_epoch(&ring, 20ULL) == 1);
    assert(kira_iouring_pop_cqe(&ring, &cqe) == 0);
    assert(cqe.user_data == 9502ULL && cqe.res == 0);

    kira_iouring_destroy(&ring);
}

int main(void) {
    test_init_validation();
    test_batched_file_io_roundtrip();
    test_ring_wraparound();
    test_queue_full_and_error_handling();
    test_io_link_cq_overflow_preserves_cancel();
    test_init_flags_and_sqpoll_rejection();
    test_single_issuer_cross_thread_enforcement();
    test_register_restrictions_allowlist_and_seal();
    test_epoch_submit_and_cancel();
    test_epoch_cancel_cq_overflow_and_wraparound();

    printf("PASS: test_iouring (SQE/CQE batched WRITE+FSYNC+READ+NOP, wrap-around, queue-full, IO_LINK, RFC-W20-T1-A SINGLE_ISSUER/DEFER_TASKRUN/restrictions, RFC-W21-T1-B N2 epoch submit/cancel)\n");
    return 0;
}
