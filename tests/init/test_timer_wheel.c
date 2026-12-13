#include "kira_timer_wheel.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const kira_tw_wheel_t *tw;
    int tags[32];
    uint64_t times[32];
    size_t count;
} fire_log_t;

typedef struct {
    fire_log_t *log;
    int tag;
} fire_ctx_t;

static void record_cb(kira_tw_id_t id, void *user) {
    (void)id;
    fire_ctx_t *ctx = (fire_ctx_t *)user;
    assert(ctx->log->count < 32U);
    ctx->log->tags[ctx->log->count] = ctx->tag;
    ctx->log->times[ctx->log->count] = kira_tw_now_ms(ctx->log->tw);
    ctx->log->count++;
}

typedef struct {
    kira_tw_wheel_t *tw;
    int count;
    int cancel_after;
    uint64_t fire_times[16];
} repeat_ctx_t;

static void repeat_cb(kira_tw_id_t id, void *user) {
    repeat_ctx_t *ctx = (repeat_ctx_t *)user;
    assert(ctx->count < 16);
    ctx->fire_times[ctx->count] = kira_tw_now_ms(ctx->tw);
    ctx->count++;
    if (ctx->cancel_after > 0 && ctx->count >= ctx->cancel_after) {
        bool ok = kira_tw_cancel(ctx->tw, id);
        assert(ok);
    }
}

static void test_four_levels_and_order(void) {
    kira_tw_wheel_t tw;
    kira_tw_init(&tw, 0ULL);

    assert(kira_tw_active_count(&tw) == 0U);
    assert(kira_tw_next_expiry_ms(&tw) == KIRA_TW_NO_EXPIRY);
    assert(kira_tw_capacity(&tw) == KIRA_TW_MAX_TIMERS);

    fire_log_t log;
    memset(&log, 0, sizeof(log));
    log.tw = &tw;

    /* Schedule out of order across all 4 levels:
     * L0: 5 ms
     * L1: 500 ms
     * L2: 30,000 ms
     * L3: 2,000,000 ms
     */
    fire_ctx_t c_l3 = { &log, 3 };
    fire_ctx_t c_l1 = { &log, 1 };
    fire_ctx_t c_l2 = { &log, 2 };
    fire_ctx_t c_l0 = { &log, 0 };

    kira_tw_id_t id3 = kira_tw_schedule(&tw, 2000000ULL, 0ULL, record_cb, &c_l3);
    kira_tw_id_t id1 = kira_tw_schedule(&tw, 500ULL, 0ULL, record_cb, &c_l1);
    kira_tw_id_t id2 = kira_tw_schedule(&tw, 30000ULL, 0ULL, record_cb, &c_l2);
    kira_tw_id_t id0 = kira_tw_schedule(&tw, 5ULL, 0ULL, record_cb, &c_l0);

    assert(id0 != KIRA_TW_INVALID_ID);
    assert(id1 != KIRA_TW_INVALID_ID);
    assert(id2 != KIRA_TW_INVALID_ID);
    assert(id3 != KIRA_TW_INVALID_ID);
    assert(kira_tw_active_count(&tw) == 4U);
    assert(kira_tw_next_expiry_ms(&tw) == 5ULL);

    assert(kira_tw_advance(&tw, 4ULL) == 0U);
    assert(kira_tw_advance(&tw, 5ULL) == 1U);
    assert(kira_tw_next_expiry_ms(&tw) == 500ULL);

    assert(kira_tw_advance(&tw, 500ULL) == 1U);
    assert(kira_tw_next_expiry_ms(&tw) == 30000ULL);

    assert(kira_tw_advance(&tw, 30000ULL) == 1U);
    assert(kira_tw_next_expiry_ms(&tw) == 2000000ULL);

    assert(kira_tw_advance(&tw, 2000000ULL) == 1U);
    assert(kira_tw_active_count(&tw) == 0U);
    assert(kira_tw_next_expiry_ms(&tw) == KIRA_TW_NO_EXPIRY);

    assert(log.count == 4U);
    assert(log.tags[0] == 0 && log.times[0] == 5ULL);
    assert(log.tags[1] == 1 && log.times[1] == 500ULL);
    assert(log.tags[2] == 2 && log.times[2] == 30000ULL);
    assert(log.tags[3] == 3 && log.times[3] == 2000000ULL);
}

static void test_cancellation_before_firing(void) {
    kira_tw_wheel_t tw;
    kira_tw_init(&tw, 1000ULL);

    fire_log_t log;
    memset(&log, 0, sizeof(log));
    log.tw = &tw;

    fire_ctx_t c_keep_l0 = { &log, 10 };
    fire_ctx_t c_drop_l0 = { &log, 11 };
    fire_ctx_t c_drop_l1 = { &log, 12 };
    fire_ctx_t c_drop_l2 = { &log, 13 };
    fire_ctx_t c_drop_l3 = { &log, 14 };
    fire_ctx_t c_keep_l2 = { &log, 15 };

    kira_tw_id_t keep0 = kira_tw_schedule(&tw, 20ULL, 0ULL, record_cb, &c_keep_l0);
    kira_tw_id_t drop0 = kira_tw_schedule(&tw, 10ULL, 0ULL, record_cb, &c_drop_l0);
    kira_tw_id_t drop1 = kira_tw_schedule(&tw, 600ULL, 0ULL, record_cb, &c_drop_l1);
    kira_tw_id_t drop2 = kira_tw_schedule(&tw, 25000ULL, 0ULL, record_cb, &c_drop_l2);
    kira_tw_id_t drop3 = kira_tw_schedule(&tw, 1500000ULL, 0ULL, record_cb, &c_drop_l3);
    kira_tw_id_t keep2 = kira_tw_schedule(&tw, 40000ULL, 0ULL, record_cb, &c_keep_l2);

    assert(keep0 != KIRA_TW_INVALID_ID && keep2 != KIRA_TW_INVALID_ID);
    assert(kira_tw_active_count(&tw) == 6U);
    assert(kira_tw_next_expiry_ms(&tw) == 1010ULL);

    /* Cancel timers across all 4 levels in O(1). */
    assert(kira_tw_cancel(&tw, drop0));
    assert(!kira_tw_cancel(&tw, drop0)); /* Double cancel must return false */
    assert(kira_tw_cancel(&tw, drop1));
    assert(kira_tw_cancel(&tw, drop2));
    assert(kira_tw_cancel(&tw, drop3));

    assert(kira_tw_active_count(&tw) == 2U);
    assert(kira_tw_next_expiry_ms(&tw) == 1020ULL);

    size_t fired = kira_tw_advance(&tw, 2001000ULL);
    assert(fired == 2U);
    assert(log.count == 2U);
    assert(log.tags[0] == 10 && log.times[0] == 1020ULL);
    assert(log.tags[1] == 15 && log.times[1] == 41000ULL);
    assert(kira_tw_active_count(&tw) == 0U);
}

static void test_repeating_periodic_timers(void) {
    kira_tw_wheel_t tw;
    kira_tw_init(&tw, 100ULL);

    /* Periodic timer: delay 50ms, repeat every 100ms, self-cancels on 5th firing. */
    repeat_ctx_t r1;
    memset(&r1, 0, sizeof(r1));
    r1.tw = &tw;
    r1.cancel_after = 5;

    kira_tw_id_t id1 = kira_tw_schedule(&tw, 50ULL, 100ULL, repeat_cb, &r1);
    assert(id1 != KIRA_TW_INVALID_ID);

    /* Second periodic timer crossing L1 boundary (repeat 300ms), externally cancelled. */
    repeat_ctx_t r2;
    memset(&r2, 0, sizeof(r2));
    r2.tw = &tw;
    r2.cancel_after = 0;

    kira_tw_id_t id2 = kira_tw_schedule(&tw, 300ULL, 300ULL, repeat_cb, &r2);
    assert(id2 != KIRA_TW_INVALID_ID);

    /* Advance to t = 1000ms:
     * r1 fires at 150, 250, 350, 450, 550 (5 times, then self-cancels)
     * r2 fires at 400, 700, 1000 (3 times)
     */
    size_t fired = kira_tw_advance(&tw, 1000ULL);
    assert(fired == 8U);
    assert(r1.count == 5);
    assert(r1.fire_times[0] == 150ULL);
    assert(r1.fire_times[1] == 250ULL);
    assert(r1.fire_times[2] == 350ULL);
    assert(r1.fire_times[3] == 450ULL);
    assert(r1.fire_times[4] == 550ULL);

    assert(r2.count == 3);
    assert(r2.fire_times[0] == 400ULL);
    assert(r2.fire_times[1] == 700ULL);
    assert(r2.fire_times[2] == 1000ULL);

    assert(kira_tw_active_count(&tw) == 1U);
    assert(kira_tw_next_expiry_ms(&tw) == 1300ULL);

    /* Cancel r2 externally and ensure it never fires again. */
    assert(kira_tw_cancel(&tw, id2));
    assert(kira_tw_advance(&tw, 5000ULL) == 0U);
    assert(r2.count == 3);
    assert(kira_tw_active_count(&tw) == 0U);
}

static void test_slot_wrap_around_and_boundaries(void) {
    /* Start right before a full 26-bit L3 wrap-around boundary (67,108,864 ms). */
    const uint64_t boundary = (1ULL << 26U);
    const uint64_t start_ms = boundary - 10ULL;

    kira_tw_wheel_t tw;
    kira_tw_init(&tw, start_ms);

    fire_log_t log;
    memset(&log, 0, sizeof(log));
    log.tw = &tw;

    /* Timers that straddle L0, L1, L2, and full L3 wrap-around. */
    fire_ctx_t c0 = { &log, 100 }; /* +10 ms -> exact boundary */
    fire_ctx_t c1 = { &log, 101 }; /* +255 ms -> L0 wrap-around */
    fire_ctx_t c2 = { &log, 102 }; /* +256 ms -> L1 slot 1 after wrap */
    fire_ctx_t c3 = { &log, 103 }; /* +16383 ms -> L1 max boundary wrap */
    fire_ctx_t c4 = { &log, 104 }; /* +16384 ms -> L2 wrap */
    fire_ctx_t c5 = { &log, 105 }; /* +1048576 ms -> L3 wrap */
    fire_ctx_t c6 = { &log, 106 }; /* +70000000 ms -> >18.64h overflow re-cascade */

    assert(kira_tw_schedule(&tw, 10ULL, 0ULL, record_cb, &c0) != KIRA_TW_INVALID_ID);
    assert(kira_tw_schedule(&tw, 255ULL, 0ULL, record_cb, &c1) != KIRA_TW_INVALID_ID);
    assert(kira_tw_schedule(&tw, 256ULL, 0ULL, record_cb, &c2) != KIRA_TW_INVALID_ID);
    assert(kira_tw_schedule(&tw, 16383ULL, 0ULL, record_cb, &c3) != KIRA_TW_INVALID_ID);
    assert(kira_tw_schedule(&tw, 16384ULL, 0ULL, record_cb, &c4) != KIRA_TW_INVALID_ID);
    assert(kira_tw_schedule(&tw, 1048576ULL, 0ULL, record_cb, &c5) != KIRA_TW_INVALID_ID);
    assert(kira_tw_schedule(&tw, 70000000ULL, 0ULL, record_cb, &c6) != KIRA_TW_INVALID_ID);

    assert(kira_tw_next_expiry_ms(&tw) == start_ms + 10ULL);

    size_t fired = kira_tw_advance(&tw, start_ms + 70000000ULL);
    assert(fired == 7U);
    assert(log.count == 7U);

    assert(log.tags[0] == 100 && log.times[0] == start_ms + 10ULL);
    assert(log.tags[1] == 101 && log.times[1] == start_ms + 255ULL);
    assert(log.tags[2] == 102 && log.times[2] == start_ms + 256ULL);
    assert(log.tags[3] == 103 && log.times[3] == start_ms + 16383ULL);
    assert(log.tags[4] == 104 && log.times[4] == start_ms + 16384ULL);
    assert(log.tags[5] == 105 && log.times[5] == start_ms + 1048576ULL);
    assert(log.tags[6] == 106 && log.times[6] == start_ms + 70000000ULL);
    assert(kira_tw_active_count(&tw) == 0U);
}

int main(void) {
    test_four_levels_and_order();
    test_cancellation_before_firing();
    test_repeating_periodic_timers();
    test_slot_wrap_around_and_boundaries();

    printf("PASS: test_timer_wheel (4-level cascade, O(1) cancel, repeating, wrap-around)\n");
    return 0;
}
