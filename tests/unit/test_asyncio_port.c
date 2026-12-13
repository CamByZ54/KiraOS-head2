/*
 * Unit tests for Kira-AsyncIO-Port unified bounded completion port.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_iouring.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_iouring.c"
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK_EQ(actual, expected, msg)                                             \
    do {                                                                            \
        long long _a = (long long)(actual);                                         \
        long long _e = (long long)(expected);                                       \
        if (_a == _e) {                                                             \
            ++g_pass;                                                               \
        } else {                                                                    \
            ++g_fail;                                                               \
            fprintf(stderr, "FAIL: %s (got %lld, expected %lld)\n", (msg), _a, _e); \
        }                                                                           \
    } while (0)

#define CHECK_TRUE(cond, msg)                                                       \
    do {                                                                            \
        if (cond) {                                                                 \
            ++g_pass;                                                               \
        } else {                                                                    \
            ++g_fail;                                                               \
            fprintf(stderr, "FAIL: %s\n", (msg));                                   \
        }                                                                           \
    } while (0)

static void test_init_and_cpu_tier_bounds(void) {
    kira_asyncio_port_t port;

    /* Invalid arguments and non-power-of-two lane capacities. */
    CHECK_EQ(kira_asyncio_port_init(NULL, 2U, 2U, 8U), -EINVAL, "NULL port rejected");
    CHECK_EQ(kira_asyncio_port_init_ex(&port, NULL), -EINVAL, "NULL config rejected");
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 1U), -EINVAL, "lane_capacity 1 rejected");
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 3U), -EINVAL, "non-pow2 lane_capacity rejected");
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 128U), -EINVAL, "oversized lane_capacity rejected");

    /* Tier 1 (2C/2T Haswell): requested 8 workers must clamp to cpu_count (2). */
    CHECK_EQ(kira_asyncio_port_init(&port, 8U, 2U, 16U), 0, "Tier 1 2C/2T init succeeds");
    CHECK_EQ(port.max_active_workers, 2U, "Tier 1 concurrency clamped to 2 CPUs");
    CHECK_EQ(port.cpu_count, 2U, "Tier 1 cpu_count recorded");
    CHECK_EQ(port.lane_capacity, 16U, "lane_capacity recorded");
    CHECK_TRUE(port.port_cookie != 0U, "port_cookie is non-zero");

    /* Tier 2 (16C): requested 6 stays 6; requested 0 defaults to 16. */
    CHECK_EQ(kira_asyncio_port_init(&port, 6U, 16U, 0U), 0, "Tier 2 16C init succeeds");
    CHECK_EQ(port.max_active_workers, 6U, "Tier 2 explicit cap preserved");
    CHECK_EQ(port.lane_capacity, KIRA_ASYNCIO_MAX_LANE_CAPACITY, "default lane_capacity is max");

    CHECK_EQ(kira_asyncio_port_init(&port, 0U, 16U, 8U), 0, "Tier 2 default max_active succeeds");
    CHECK_EQ(port.max_active_workers, 16U, "0 max_active defaults to cpu_count");

    /* Clamping above KIRA_ASYNCIO_MAX_WORKERS. */
    CHECK_EQ(kira_asyncio_port_init(&port, 256U, 128U, 8U), 0, "high-core init clamps cleanly");
    CHECK_EQ(port.max_active_workers, KIRA_ASYNCIO_MAX_WORKERS, "clamped to MAX_WORKERS");
    CHECK_EQ(port.cpu_count, KIRA_ASYNCIO_MAX_WORKERS, "cpu_count clamped to MAX_WORKERS");

    /* Default-deny capability policy via init_ex with allowed_ops_mask == 0. */
    kira_asyncio_port_config_t deny_cfg;
    memset(&deny_cfg, 0, sizeof(deny_cfg));
    deny_cfg.max_active_workers = 2U;
    deny_cfg.cpu_count          = 2U;
    deny_cfg.lane_capacity      = 4U;
    deny_cfg.allowed_ops_mask   = 0U;
    CHECK_EQ(kira_asyncio_port_init_ex(&port, &deny_cfg), 0, "default-deny init succeeds");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_READ, 1ULL, 10ULL, 0, 0U, NULL),
             -EACCES, "default-deny blocks READ");
    CHECK_EQ(port.stats.policy_denied, 1ULL, "policy_denied counter incremented");

    kira_asyncio_port_reset(&port);
    CHECK_TRUE(!port.initialized, "reset clears initialized");
}

static void test_priority_lanes_and_fifo_order(void) {
    kira_asyncio_port_t port;
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 8U), 0, "port init for priority test");

    /* Post BACKGROUND, NORMAL, REALTIME interleaved. */
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_BACKGROUND,
                                    KIRA_ASYNCIO_OP_WRITE, 10ULL, 1001ULL, 64, 64U, NULL),
             0, "post BG #1");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_READ, 20ULL, 2001ULL, 128, 128U, NULL),
             0, "post NORMAL #1");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_REALTIME,
                                    KIRA_ASYNCIO_OP_TIMER, 30ULL, 3001ULL, 0, 0U, NULL),
             0, "post RT #1");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_NET, 21ULL, 2002ULL, 256, 256U, NULL),
             0, "post NORMAL #2");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_REALTIME,
                                    KIRA_ASYNCIO_OP_USER, 31ULL, 3002ULL, 1, 0U, NULL),
             0, "post RT #2");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_BACKGROUND,
                                    KIRA_ASYNCIO_OP_WRITE, 11ULL, 1002ULL, 32, 32U, NULL),
             0, "post BG #2");

    CHECK_EQ(kira_asyncio_port_lane_depth(&port, KIRA_ASYNCIO_PRIO_REALTIME), 2U, "RT depth 2");
    CHECK_EQ(kira_asyncio_port_lane_depth(&port, KIRA_ASYNCIO_PRIO_NORMAL), 2U, "NORMAL depth 2");
    CHECK_EQ(kira_asyncio_port_lane_depth(&port, KIRA_ASYNCIO_PRIO_BACKGROUND), 2U, "BG depth 2");
    CHECK_EQ(kira_asyncio_port_total_depth(&port), 6U, "total depth 6");

    const uint64_t expected_order[6] = {
        3001ULL, 3002ULL, 2001ULL, 2002ULL, 1001ULL, 1002ULL
    };
    const uint8_t expected_prio[6] = {
        KIRA_ASYNCIO_PRIO_REALTIME,   KIRA_ASYNCIO_PRIO_REALTIME,
        KIRA_ASYNCIO_PRIO_NORMAL,     KIRA_ASYNCIO_PRIO_NORMAL,
        KIRA_ASYNCIO_PRIO_BACKGROUND, KIRA_ASYNCIO_PRIO_BACKGROUND
    };

    for (uint32_t i = 0U; i < 6U; i++) {
        kira_asyncio_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
        CHECK_EQ(kira_asyncio_port_dequeue(&port, 101ULL, &pkt), 0, "dequeue priority item");
        CHECK_EQ(pkt.user_data, expected_order[i], "priority + FIFO user_data order");
        CHECK_EQ(pkt.priority, expected_prio[i], "priority field matches lane");
    }

    kira_asyncio_packet_t empty_pkt;
    CHECK_EQ(kira_asyncio_port_dequeue(&port, 101ULL, &empty_pkt), -EAGAIN, "empty port -> -EAGAIN");
    CHECK_EQ(kira_asyncio_port_total_depth(&port), 0U, "total depth drained to 0");
}

static void test_concurrency_cap_lifo_and_blocker_handoff(void) {
    kira_asyncio_port_t port;
    /* 2C/2T Tier 1 cap: at most 2 active workers concurrently. */
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 8U), 0, "init 2-worker port");

    /* Park 3 workers in order 10 -> 20 -> 30. LIFO wakeup must return 30, then 20. */
    CHECK_EQ(kira_asyncio_port_worker_park(&port, 10ULL), 0, "park worker 10");
    CHECK_EQ(kira_asyncio_port_worker_park(&port, 20ULL), 0, "park worker 20");
    CHECK_EQ(kira_asyncio_port_worker_park(&port, 30ULL), 0, "park worker 30");
    CHECK_EQ(kira_asyncio_port_worker_park(&port, 30ULL), -EEXIST, "duplicate park rejected");
    CHECK_EQ(kira_asyncio_port_parked_workers(&port), 3U, "3 parked workers");

    uint64_t woken = 0ULL;
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), 0, "wake #1 succeeds");
    CHECK_EQ(woken, 30ULL, "LIFO wake #1 returns hottest worker 30");
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), 0, "wake #2 succeeds");
    CHECK_EQ(woken, 20ULL, "LIFO wake #2 returns next hottest worker 20");
    CHECK_EQ(kira_asyncio_port_active_workers(&port), 2U, "active_workers == 2");

    /* Third wake must be throttled at concurrency cap (2). */
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), -EBUSY, "wake #3 throttled by cap");

    /* Queue work; worker 10 (parked) and worker 40 (new) must be throttled while 20 & 30 active. */
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_READ, 1ULL, 501ULL, 16, 16U, NULL),
             0, "post work #1");
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_READ, 1ULL, 502ULL, 16, 16U, NULL),
             0, "post work #2");

    kira_asyncio_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    CHECK_EQ(kira_asyncio_port_dequeue(&port, 10ULL, &pkt), -EBUSY, "parked worker 10 throttled");
    CHECK_EQ(kira_asyncio_port_dequeue(&port, 40ULL, &pkt), -EBUSY, "new worker 40 throttled");

    /* Active worker 30 can dequeue without consuming an extra slot. */
    CHECK_EQ(kira_asyncio_port_dequeue(&port, 30ULL, &pkt), 0, "active worker 30 dequeues");
    CHECK_EQ(pkt.user_data, 501ULL, "worker 30 got 501");

    /* Blocker handoff: worker 30 blocks -> replacement wakes LIFO top (worker 10). */
    uint64_t replacement = 0ULL;
    CHECK_EQ(kira_asyncio_port_worker_block(&port, 30ULL, &replacement), 0, "worker 30 blocks");
    CHECK_EQ(replacement, 10ULL, "blocker handoff wakes parked worker 10");
    CHECK_EQ(kira_asyncio_port_active_workers(&port), 2U, "active remains capped at 2 (20 & 10)");
    CHECK_EQ(port.blocked_workers, 1U, "blocked_workers == 1");

    /* Blocked worker 30 cannot dequeue while blocked. */
    CHECK_EQ(kira_asyncio_port_dequeue(&port, 30ULL, &pkt), -EBUSY, "blocked worker cannot dequeue");

    /* Worker 30 unblocks while 20 & 10 are still active -> deferred to LIFO stack (-EBUSY). */
    CHECK_EQ(kira_asyncio_port_worker_unblock(&port, 30ULL), -EBUSY,
             "unblock at cap defers to LIFO stack");
    CHECK_EQ(port.blocked_workers, 0U, "blocked_workers == 0");
    CHECK_EQ(kira_asyncio_port_parked_workers(&port), 1U, "worker 30 parked on LIFO stack");

    /* Worker 10 dequeues remaining work and parks; worker 20 leaves. */
    CHECK_EQ(kira_asyncio_port_dequeue(&port, 10ULL, &pkt), 0, "replacement worker 10 dequeues");
    CHECK_EQ(pkt.user_data, 502ULL, "worker 10 got 502");
    CHECK_EQ(kira_asyncio_port_worker_park(&port, 10ULL), 0, "worker 10 parks on top of 30");
    CHECK_EQ(kira_asyncio_port_worker_leave(&port, 20ULL), 0, "worker 20 leaves");
    CHECK_EQ(kira_asyncio_port_active_workers(&port), 0U, "0 active workers");

    /* LIFO wakeup now returns worker 10 (most recently parked) before worker 30. */
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), 0, "wake after park succeeds");
    CHECK_EQ(woken, 10ULL, "LIFO top is most recently parked worker 10");
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), 0, "second wake succeeds");
    CHECK_EQ(woken, 30ULL, "next LIFO worker is 30");
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), -EBUSY, "wake at cap returns -EBUSY");
    CHECK_EQ(kira_asyncio_port_worker_leave(&port, 30ULL), 0, "worker 30 leaves");
    CHECK_EQ(kira_asyncio_port_wake_next(&port, &woken), -EAGAIN, "no parked workers left");
}

static void test_cancel_token_generation_and_cookie_validation(void) {
    kira_asyncio_port_t port_a;
    kira_asyncio_port_t port_b;
    CHECK_EQ(kira_asyncio_port_init(&port_a, 2U, 2U, 4U), 0, "init port_a");
    CHECK_EQ(kira_asyncio_port_init(&port_b, 2U, 2U, 4U), 0, "init port_b");

    uint64_t tok1 = 0ULL;
    uint64_t tok2 = 0ULL;
    CHECK_EQ(kira_asyncio_port_post(&port_a, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_READ, 7ULL, 7001ULL, 512, 512U, &tok1),
             0, "post tok1");
    CHECK_EQ(kira_asyncio_port_post(&port_a, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_WRITE, 7ULL, 7002ULL, 256, 256U, &tok2),
             0, "post tok2");
    CHECK_TRUE(tok1 != 0ULL && tok2 != 0ULL && tok1 != tok2, "distinct non-zero tokens");

    /* Forged cookie bit flip must be rejected with -EINVAL. */
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, tok1 ^ (1ULL << 20U)), -EINVAL,
             "flipped cookie bit rejected");
    /* Foreign port token must be rejected with -EINVAL. */
    CHECK_EQ(kira_asyncio_port_cancel(&port_b, tok1), -EINVAL,
             "foreign port token rejected");
    /* Zero token must be rejected with -EINVAL. */
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, 0ULL), -EINVAL, "zero token rejected");

    /* Valid cancel of tok1 succeeds, second cancel returns -EALREADY. */
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, tok1), 0, "cancel tok1 succeeds");
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, tok1), -EALREADY, "double cancel -> -EALREADY");

    /* Dequeue delivers terminal -ECANCELED packet for tok1, then intact tok2. */
    kira_asyncio_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    CHECK_EQ(kira_asyncio_port_dequeue(&port_a, 1ULL, &pkt), 0, "dequeue canceled tok1");
    CHECK_EQ(pkt.user_data, 7001ULL, "canceled packet preserves user_data");
    CHECK_EQ(pkt.result, -ECANCELED, "canceled packet carries -ECANCELED");
    CHECK_EQ(pkt.bytes_transferred, 0U, "canceled packet bytes_transferred == 0");
    CHECK_TRUE((pkt.flags & KIRA_ASYNCIO_PKT_FLAG_CANCELED) != 0U, "canceled flag set");

    /* Stale cancel of tok1 after dequeue must return -ENOENT. */
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, tok1), -ENOENT, "post-dequeue cancel -> -ENOENT");

    CHECK_EQ(kira_asyncio_port_dequeue(&port_a, 1ULL, &pkt), 0, "dequeue intact tok2");
    CHECK_EQ(pkt.user_data, 7002ULL, "tok2 user_data intact");
    CHECK_EQ(pkt.result, 256, "tok2 result intact");
    CHECK_EQ(pkt.flags, KIRA_ASYNCIO_PKT_FLAG_NONE, "tok2 not canceled");

    /* Reuse the exact same slot (wrap lane_capacity=4) and verify old tok1 stays stale. */
    uint64_t tok_reuse = 0ULL;
    for (uint32_t i = 0U; i < 4U; i++) {
        CHECK_EQ(kira_asyncio_port_post(&port_a, KIRA_ASYNCIO_PRIO_NORMAL,
                                        KIRA_ASYNCIO_OP_READ, 8ULL, 8000ULL + i, 1, 1U, &tok_reuse),
                 0, "post slot reuse");
    }
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, tok1), -ENOENT,
             "stale tok1 rejected after slot reuse");

    /* Generation wraparound at 0xFFFFFFU -> 1U (never 0). */
    for (uint32_t i = 0U; i < 4U; i++) {
        CHECK_EQ(kira_asyncio_port_dequeue(&port_a, 1ULL, &pkt), 0, "drain before gen wrap");
    }
    port_a.next_generation = 0xFFFFFFU;
    uint64_t tok_max = 0ULL;
    uint64_t tok_wrapped = 0ULL;
    CHECK_EQ(kira_asyncio_port_post(&port_a, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_USER, 9ULL, 9001ULL, 0, 0U, &tok_max),
             0, "post at max generation");
    CHECK_EQ(kira_asyncio_port_post(&port_a, KIRA_ASYNCIO_PRIO_NORMAL,
                                    KIRA_ASYNCIO_OP_USER, 9ULL, 9002ULL, 0, 0U, &tok_wrapped),
             0, "post after generation wrap");
    CHECK_EQ((tok_wrapped >> 40U) & 0xFFFFFFULL, 1ULL, "wrapped generation skips 0 to 1");
    CHECK_EQ(kira_asyncio_port_cancel(&port_a, tok_wrapped), 0, "wrapped token cancels cleanly");
}

static void test_backpressure_and_overflow_safe_counters(void) {
    kira_asyncio_port_t port;
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 4U), 0, "init small 4-slot lane port");

    /* Position lane indices right across UINT32_MAX wrap boundary. */
    port.lanes[KIRA_ASYNCIO_PRIO_REALTIME].head = UINT32_MAX - 1U;
    port.lanes[KIRA_ASYNCIO_PRIO_REALTIME].tail = UINT32_MAX - 1U;

    /* Fill all 4 slots across wraparound. */
    for (uint32_t i = 0U; i < 4U; i++) {
        CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_REALTIME,
                                        KIRA_ASYNCIO_OP_TIMER, 1ULL, 4000ULL + i, 0, 0U, NULL),
                 0, "post across uint32 wrap");
    }
    CHECK_EQ(kira_asyncio_port_lane_depth(&port, KIRA_ASYNCIO_PRIO_REALTIME), 4U, "lane full at 4");

    /* 5th post hits explicit backpressure (-EAGAIN). */
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_REALTIME,
                                    KIRA_ASYNCIO_OP_TIMER, 1ULL, 4999ULL, 0, 0U, NULL),
             -EAGAIN, "full lane returns -EAGAIN");
    CHECK_EQ(port.stats.backpressure_drops, 1ULL, "backpressure_drops incremented");

    /* Verify saturating counter does not overflow UINT64_MAX. */
    port.stats.backpressure_drops = UINT64_MAX;
    CHECK_EQ(kira_asyncio_port_post(&port, KIRA_ASYNCIO_PRIO_REALTIME,
                                    KIRA_ASYNCIO_OP_TIMER, 1ULL, 4999ULL, 0, 0U, NULL),
             -EAGAIN, "still -EAGAIN at saturating counter");
    CHECK_EQ(port.stats.backpressure_drops, UINT64_MAX, "counter saturates at UINT64_MAX");

    /* Drain all 4 items in exact FIFO order across uint32 wraparound. */
    for (uint32_t i = 0U; i < 4U; i++) {
        kira_asyncio_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
        CHECK_EQ(kira_asyncio_port_dequeue(&port, 77ULL, &pkt), 0, "dequeue wrapped item");
        CHECK_EQ(pkt.user_data, 4000ULL + i, "wrapped item user_data intact");
    }
    CHECK_EQ(port.lanes[KIRA_ASYNCIO_PRIO_REALTIME].head, 2U, "wrapped head == 2");
    CHECK_EQ(port.lanes[KIRA_ASYNCIO_PRIO_REALTIME].tail, 2U, "wrapped tail == 2");
}

static void test_iouring_bridge_backpressure(void) {
    kira_iouring_t ring;
    kira_asyncio_port_t port;

    CHECK_EQ(kira_iouring_init(&ring, 8U), 0, "init kira_iouring");
    CHECK_EQ(kira_asyncio_port_init(&port, 2U, 2U, 2U), 0, "init 2-slot port for bridge");

    /* Submit 4 NOPs into kira_iouring. */
    for (uint32_t i = 0U; i < 4U; i++) {
        CHECK_EQ(kira_iouring_prep_nop(&ring, 6000ULL + i), 0, "prep_nop");
    }
    CHECK_EQ(kira_iouring_submit(&ring), 4, "submit 4 NOPs");
    CHECK_EQ(kira_iouring_cq_ready(&ring), 4U, "4 CQEs ready");

    /* Bridge into 2-slot lane: must bridge 2 and leave 2 untouched in kira_iouring CQ. */
    CHECK_EQ(kira_asyncio_port_drain_iouring(&port, &ring, KIRA_ASYNCIO_PRIO_NORMAL, 55ULL, 4U),
             2, "bridge stops cleanly at lane capacity");
    CHECK_EQ(kira_iouring_cq_ready(&ring), 2U, "2 CQEs preserved in ring");
    CHECK_EQ(kira_asyncio_port_drain_iouring(&port, &ring, KIRA_ASYNCIO_PRIO_NORMAL, 55ULL, 4U),
             -EAGAIN, "full lane bridge returns -EAGAIN");

    /* Drain first 2 from port, then bridge remaining 2. */
    kira_asyncio_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    for (uint32_t i = 0U; i < 2U; i++) {
        CHECK_EQ(kira_asyncio_port_dequeue(&port, 1ULL, &pkt), 0, "dequeue bridged #1");
        CHECK_EQ(pkt.user_data, 6000ULL + i, "bridged user_data matches");
        CHECK_EQ(pkt.completion_key, 55ULL, "bridged completion_key matches");
        CHECK_EQ(pkt.op_kind, KIRA_ASYNCIO_OP_IOURING, "bridged op_kind is IOURING");
    }

    CHECK_EQ(kira_asyncio_port_drain_iouring(&port, &ring, KIRA_ASYNCIO_PRIO_NORMAL, 55ULL, 4U),
             2, "bridge remaining 2 CQEs");
    CHECK_EQ(kira_iouring_cq_ready(&ring), 0U, "ring CQ completely drained");

    for (uint32_t i = 2U; i < 4U; i++) {
        CHECK_EQ(kira_asyncio_port_dequeue(&port, 1ULL, &pkt), 0, "dequeue bridged #2");
        CHECK_EQ(pkt.user_data, 6000ULL + i, "remaining bridged user_data matches");
    }

    kira_asyncio_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    CHECK_EQ(kira_asyncio_port_get_stats(&port, &stats), 0, "get_stats succeeds");
    CHECK_EQ(stats.posted, 4ULL, "stats.posted == 4");
    CHECK_EQ(stats.dequeued, 4ULL, "stats.dequeued == 4");
    CHECK_EQ(stats.peak_queue_depth, 2U, "peak_queue_depth == 2");

    kira_iouring_destroy(&ring);
}

int main(void) {
    test_init_and_cpu_tier_bounds();
    test_priority_lanes_and_fifo_order();
    test_concurrency_cap_lifo_and_blocker_handoff();
    test_cancel_token_generation_and_cookie_validation();
    test_backpressure_and_overflow_safe_counters();
    test_iouring_bridge_backpressure();

    printf("test_asyncio_port: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
