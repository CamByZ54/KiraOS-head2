#include "kira_bus.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                                  \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define RUN_TEST(fn)                              \
    do {                                          \
        g_tests_run++;                            \
        if ((fn)() == 0) {                        \
            g_tests_passed++;                     \
            printf("  [PASS] %s\n", #fn);         \
        } else {                                  \
            printf("  [FAIL] %s\n", #fn);         \
        }                                         \
    } while (0)

/* Shared static bus instance to keep stack frames tiny */
static kira_bus_t g_bus;

typedef struct {
    uint32_t count;
    uint64_t last_seq;
    uint32_t last_sender;
    uint32_t last_flags;
    uint64_t last_ts;
    char     last_topic[KIRA_BUS_MAX_TOPIC_LEN];
    uint8_t  last_payload[KIRA_BUS_MAX_PAYLOAD_LEN];
    size_t   last_payload_len;
} cb_capture_t;

static void capture_cb(const kira_bus_message_t *msg, void *user_data) {
    cb_capture_t *cap = (cb_capture_t *)user_data;
    cap->count++;
    cap->last_seq         = msg->seq;
    cap->last_sender      = msg->sender_id;
    cap->last_flags       = msg->flags;
    cap->last_ts          = msg->timestamp_us;
    cap->last_payload_len = msg->payload_len;
    memcpy(cap->last_topic, msg->topic, KIRA_BUS_MAX_TOPIC_LEN);
    if (msg->payload_len > 0U) {
        memcpy(cap->last_payload, msg->payload, msg->payload_len);
    }
}

static int test_topic_validation_and_wildcards(void) {
    /* Valid topics */
    TEST_ASSERT(kira_bus_topic_valid("net.link"), "net.link valid");
    TEST_ASSERT(kira_bus_topic_valid("power.battery.low"), "power.battery.low valid");
    TEST_ASSERT(kira_bus_topic_valid("sys_01.cpu-temp"), "alphanumeric/_/- valid");
    TEST_ASSERT(kira_bus_topic_valid("heartbeat"), "single segment valid");

    /* Invalid topics (wildcards forbidden in published topics) */
    TEST_ASSERT(!kira_bus_topic_valid(NULL), "NULL topic invalid");
    TEST_ASSERT(!kira_bus_topic_valid(""), "empty topic invalid");
    TEST_ASSERT(!kira_bus_topic_valid("*"), "wildcard topic invalid");
    TEST_ASSERT(!kira_bus_topic_valid("power.*"), "prefix wildcard topic invalid");
    TEST_ASSERT(!kira_bus_topic_valid(".net.link"), "leading dot invalid");
    TEST_ASSERT(!kira_bus_topic_valid("net.link."), "trailing dot invalid");
    TEST_ASSERT(!kira_bus_topic_valid("net..link"), "double dot invalid");
    TEST_ASSERT(!kira_bus_topic_valid("net link"), "space invalid");

    /* Valid patterns */
    TEST_ASSERT(kira_bus_pattern_valid("*"), "global * valid");
    TEST_ASSERT(kira_bus_pattern_valid("power.*"), "power.* valid");
    TEST_ASSERT(kira_bus_pattern_valid("net.link"), "exact pattern valid");
    TEST_ASSERT(kira_bus_pattern_valid("net.*.state"), "single-segment * valid");
    TEST_ASSERT(kira_bus_pattern_valid("net.*.rx.*"), "mixed single+prefix * valid");

    /* Invalid patterns */
    TEST_ASSERT(!kira_bus_pattern_valid(NULL), "NULL pattern invalid");
    TEST_ASSERT(!kira_bus_pattern_valid(""), "empty pattern invalid");
    TEST_ASSERT(!kira_bus_pattern_valid("power.*a"), "partial wildcard invalid");
    TEST_ASSERT(!kira_bus_pattern_valid("power.a*"), "suffix wildcard invalid");
    TEST_ASSERT(!kira_bus_pattern_valid("power.**"), "double star invalid");
    TEST_ASSERT(!kira_bus_pattern_valid("power..*"), "empty segment invalid");

    /* Exact matching */
    TEST_ASSERT(kira_bus_topic_match("net.link", "net.link"), "exact match");
    TEST_ASSERT(!kira_bus_topic_match("net.link", "net.link.up"), "exact rejects child");
    TEST_ASSERT(!kira_bus_topic_match("net.link", "net.links"), "exact rejects prefix");
    TEST_ASSERT(!kira_bus_topic_match("net.link", "net"), "exact rejects parent");

    /* Global wildcard '*' */
    TEST_ASSERT(kira_bus_topic_match("*", "power"), "* matches 1 segment");
    TEST_ASSERT(kira_bus_topic_match("*", "net.link"), "* matches 2 segments");
    TEST_ASSERT(kira_bus_topic_match("*", "a.b.c.d"), "* matches deep topic");
    TEST_ASSERT(!kira_bus_topic_match("*", "bad..topic"), "* rejects invalid topic");

    /* Prefix wildcard 'power.*' */
    TEST_ASSERT(kira_bus_topic_match("power.*", "power.ac"), "power.* matches power.ac");
    TEST_ASSERT(kira_bus_topic_match("power.*", "power.battery.low"),
                "power.* matches nested power.battery.low");
    TEST_ASSERT(!kira_bus_topic_match("power.*", "power"),
                "power.* does not match bare power");
    TEST_ASSERT(!kira_bus_topic_match("power.*", "powerhouse.ac"),
                "power.* does not match powerhouse.ac");

    /* Single-segment wildcard 'net.*.state' */
    TEST_ASSERT(kira_bus_topic_match("net.*.state", "net.eth0.state"),
                "net.*.state matches eth0");
    TEST_ASSERT(kira_bus_topic_match("net.*.state", "net.wlan0.state"),
                "net.*.state matches wlan0");
    TEST_ASSERT(!kira_bus_topic_match("net.*.state", "net.eth0.v4.state"),
                "net.*.state rejects 2 middle segments");
    TEST_ASSERT(!kira_bus_topic_match("net.*.state", "net.state"),
                "net.*.state rejects missing middle segment");

    /* Combined single + prefix wildcard 'net.*.rx.*' */
    TEST_ASSERT(kira_bus_topic_match("net.*.rx.*", "net.eth0.rx.bytes"),
                "combined wildcard matches 1 tail seg");
    TEST_ASSERT(kira_bus_topic_match("net.*.rx.*", "net.wlan0.rx.pkts.dropped"),
                "combined wildcard matches multi tail seg");
    TEST_ASSERT(!kira_bus_topic_match("net.*.rx.*", "net.wlan0.tx.bytes"),
                "combined wildcard rejects tx");
    return 0;
}

static int test_sync_callback_dispatch_and_wildcards(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    cb_capture_t cap_exact  = {0};
    cb_capture_t cap_prefix = {0};
    cb_capture_t cap_all    = {0};

    kira_bus_sub_id_t id_exact  = KIRA_BUS_INVALID_SUB_ID;
    kira_bus_sub_id_t id_prefix = KIRA_BUS_INVALID_SUB_ID;
    kira_bus_sub_id_t id_all    = KIRA_BUS_INVALID_SUB_ID;

    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "net.link", capture_cb,
                                            &cap_exact, &id_exact) == KIRA_BUS_OK,
                "sub exact");
    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "power.*", capture_cb,
                                            &cap_prefix, &id_prefix) == KIRA_BUS_OK,
                "sub prefix");
    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "*", capture_cb,
                                            &cap_all, &id_all) == KIRA_BUS_OK,
                "sub global");

    const char *p1 = "eth0=UP";
    uint64_t seq1 = 0U;
    TEST_ASSERT(kira_bus_publish_ex(&g_bus, "net.link", p1, strlen(p1),
                                    42U, 0x05U, 123456ULL, &seq1) == KIRA_BUS_OK,
                "publish net.link");
    TEST_ASSERT(seq1 == 1U, "seq1 == 1");
    TEST_ASSERT(cap_exact.count == 1U, "exact received 1");
    TEST_ASSERT(cap_prefix.count == 0U, "prefix received 0");
    TEST_ASSERT(cap_all.count == 1U, "all received 1");
    TEST_ASSERT(cap_exact.last_sender == 42U && cap_exact.last_flags == 0x05U &&
                cap_exact.last_ts == 123456ULL, "metadata preserved");
    TEST_ASSERT(cap_exact.last_payload_len == strlen(p1) &&
                memcmp(cap_exact.last_payload, p1, strlen(p1)) == 0,
                "payload preserved");

    const uint8_t p2[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    TEST_ASSERT(kira_bus_publish(&g_bus, "power.battery.low", p2, sizeof(p2)) == KIRA_BUS_OK,
                "publish power.battery.low");
    TEST_ASSERT(cap_exact.count == 1U, "exact still 1");
    TEST_ASSERT(cap_prefix.count == 1U, "prefix received 1");
    TEST_ASSERT(cap_all.count == 2U, "all received 2");
    TEST_ASSERT(strcmp(cap_prefix.last_topic, "power.battery.low") == 0, "topic matches");
    TEST_ASSERT(cap_prefix.last_payload_len == 4U &&
                memcmp(cap_prefix.last_payload, p2, 4U) == 0, "binary payload matches");

    /* Zero-length payload with NULL pointer */
    TEST_ASSERT(kira_bus_publish(&g_bus, "power.ac", NULL, 0U) == KIRA_BUS_OK,
                "zero-len publish");
    TEST_ASSERT(cap_prefix.count == 2U && cap_prefix.last_payload_len == 0U,
                "zero-len received");
    TEST_ASSERT(cap_all.count == 3U, "all received 3");

    kira_bus_stats_t st;
    TEST_ASSERT(kira_bus_get_stats(&g_bus, &st) == KIRA_BUS_OK, "get stats");
    TEST_ASSERT(st.published_count == 3U, "published == 3");
    TEST_ASSERT(st.delivered_count == 6U, "delivered == 6");
    TEST_ASSERT(st.callback_delivered_count == 6U, "cb delivered == 6");
    TEST_ASSERT(st.queued_delivered_count == 0U, "queued delivered == 0");
    TEST_ASSERT(st.dropped_count == 0U, "dropped == 0");
    TEST_ASSERT(st.active_subscribers == 3U && st.peak_subscribers == 3U,
                "3 active / 3 peak subs");
    return 0;
}

static int test_queued_poll_delivery_and_overflow(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    kira_bus_sub_id_t q_drop_new = KIRA_BUS_INVALID_SUB_ID;
    kira_bus_sub_id_t q_drop_old = KIRA_BUS_INVALID_SUB_ID;

    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "sensor.*", 3U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &q_drop_new) == KIRA_BUS_OK,
                "sub queue DROP_NEW cap 3");
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "sensor.*", 3U,
                                         KIRA_BUS_OVERFLOW_DROP_OLD,
                                         &q_drop_old) == KIRA_BUS_OK,
                "sub queue DROP_OLD cap 3");

    /* Publish 5 messages into capacity-3 queues */
    for (uint32_t i = 1U; i <= 5U; i++) {
        TEST_ASSERT(kira_bus_publish(&g_bus, "sensor.imu", &i, sizeof(i)) == KIRA_BUS_OK,
                    "publish sensor.imu");
    }

    size_t pending_new = 0U;
    size_t pending_old = 0U;
    TEST_ASSERT(kira_bus_pending_count(&g_bus, q_drop_new, &pending_new) == KIRA_BUS_OK,
                "pending drop_new");
    TEST_ASSERT(kira_bus_pending_count(&g_bus, q_drop_old, &pending_old) == KIRA_BUS_OK,
                "pending drop_old");
    TEST_ASSERT(pending_new == 3U && pending_old == 3U, "both queues full at 3");

    /* DROP_NEW should retain messages 1, 2, 3 */
    kira_bus_message_t msg;
    for (uint32_t expected = 1U; expected <= 3U; expected++) {
        TEST_ASSERT(kira_bus_poll(&g_bus, q_drop_new, &msg) == KIRA_BUS_OK, "poll drop_new");
        uint32_t val = 0U;
        memcpy(&val, msg.payload, sizeof(val));
        TEST_ASSERT(val == expected, "DROP_NEW FIFO order 1,2,3");
    }
    TEST_ASSERT(kira_bus_poll(&g_bus, q_drop_new, &msg) == KIRA_BUS_ERR_EMPTY,
                "drop_new now empty");

    /* DROP_OLD should retain messages 3, 4, 5 via batch poll */
    kira_bus_message_t batch[4];
    size_t got = 0U;
    TEST_ASSERT(kira_bus_poll_batch(&g_bus, q_drop_old, batch, 4U, &got) == KIRA_BUS_OK,
                "poll_batch drop_old");
    TEST_ASSERT(got == 3U, "batch polled 3");
    for (size_t idx = 0U; idx < 3U; idx++) {
        uint32_t val = 0U;
        memcpy(&val, batch[idx].payload, sizeof(val));
        TEST_ASSERT(val == (uint32_t)(idx + 3U), "DROP_OLD retained 3,4,5");
    }

    /* Verify per-subscriber and global counters */
    kira_bus_sub_stats_t s_new;
    kira_bus_sub_stats_t s_old;
    TEST_ASSERT(kira_bus_get_sub_stats(&g_bus, q_drop_new, &s_new) == KIRA_BUS_OK,
                "sub stats drop_new");
    TEST_ASSERT(kira_bus_get_sub_stats(&g_bus, q_drop_old, &s_old) == KIRA_BUS_OK,
                "sub stats drop_old");

    TEST_ASSERT(s_new.delivered_count == 3U && s_new.dropped_count == 2U &&
                s_new.polled_count == 3U && s_new.peak_queue_depth == 3U,
                "drop_new counters exact");
    TEST_ASSERT(s_old.delivered_count == 5U && s_old.dropped_count == 2U &&
                s_old.polled_count == 3U && s_old.peak_queue_depth == 3U,
                "drop_old counters exact");

    kira_bus_stats_t st;
    TEST_ASSERT(kira_bus_get_stats(&g_bus, &st) == KIRA_BUS_OK, "global stats");
    TEST_ASSERT(st.published_count == 5U, "published == 5");
    TEST_ASSERT(st.delivered_count == 8U, "delivered == 8 (3 + 5)");
    TEST_ASSERT(st.queued_delivered_count == 8U, "queued_delivered == 8");
    TEST_ASSERT(st.dropped_count == 4U, "dropped == 4 (2 + 2)");
    TEST_ASSERT(st.polled_count == 6U, "polled == 6");
    return 0;
}

static int test_hybrid_both_mode_and_drain(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    cb_capture_t cap = {0};
    kira_bus_sub_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.pattern         = "audio.*";
    cfg.mode            = KIRA_BUS_DELIVERY_BOTH;
    cfg.callback        = capture_cb;
    cfg.user_data       = &cap;
    cfg.queue_capacity  = 0U; /* defaults to KIRA_BUS_MAX_QUEUE_DEPTH */
    cfg.overflow_policy = KIRA_BUS_OVERFLOW_DROP_NEW;

    kira_bus_sub_id_t sub_id = KIRA_BUS_INVALID_SUB_ID;
    TEST_ASSERT(kira_bus_subscribe_ex(&g_bus, &cfg, &sub_id) == KIRA_BUS_OK,
                "subscribe BOTH mode");

    TEST_ASSERT(kira_bus_publish(&g_bus, "audio.route", "hdmi", 4U) == KIRA_BUS_OK,
                "publish audio.route");
    TEST_ASSERT(kira_bus_publish(&g_bus, "audio.volume", "80", 2U) == KIRA_BUS_OK,
                "publish audio.volume");

    TEST_ASSERT(cap.count == 2U, "callback saw both messages");
    size_t pending = 0U;
    TEST_ASSERT(kira_bus_pending_count(&g_bus, sub_id, &pending) == KIRA_BUS_OK &&
                pending == 2U, "queue also has 2 messages");

    TEST_ASSERT(kira_bus_drain_queue(&g_bus, sub_id) == KIRA_BUS_OK, "drain queue");
    TEST_ASSERT(kira_bus_pending_count(&g_bus, sub_id, &pending) == KIRA_BUS_OK &&
                pending == 0U, "queue empty after drain");
    return 0;
}

typedef struct {
    kira_bus_t       *bus;
    kira_bus_sub_id_t self_id;
    kira_bus_sub_id_t peer_id;
    uint32_t          calls;
} reentrant_ctx_t;

static void self_unsub_cb(const kira_bus_message_t *msg, void *user_data) {
    (void)msg;
    reentrant_ctx_t *ctx = (reentrant_ctx_t *)user_data;
    ctx->calls++;
    /* Unsubscribe self AND peer during active dispatch */
    (void)kira_bus_unsubscribe(ctx->bus, ctx->self_id);
    if (ctx->peer_id != KIRA_BUS_INVALID_SUB_ID) {
        (void)kira_bus_unsubscribe(ctx->bus, ctx->peer_id);
    }
}

static void peer_cb(const kira_bus_message_t *msg, void *user_data) {
    (void)msg;
    uint32_t *calls = (uint32_t *)user_data;
    (*calls)++;
}

static int test_unsubscribe_and_reentrant_safety(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    reentrant_ctx_t ctx = {&g_bus, KIRA_BUS_INVALID_SUB_ID, KIRA_BUS_INVALID_SUB_ID, 0U};
    uint32_t peer_calls = 0U;

    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "sys.*", self_unsub_cb,
                                            &ctx, &ctx.self_id) == KIRA_BUS_OK,
                "sub self");
    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "sys.*", peer_cb,
                                            &peer_calls, &ctx.peer_id) == KIRA_BUS_OK,
                "sub peer");

    /* First publish triggers self_unsub_cb which unsubscribes both self and peer */
    TEST_ASSERT(kira_bus_publish(&g_bus, "sys.shutdown", NULL, 0U) == KIRA_BUS_OK,
                "publish 1");
    TEST_ASSERT(ctx.calls == 1U, "self called once");
    TEST_ASSERT(peer_calls == 0U, "peer skipped after mid-dispatch unsubscribe");

    /* Second publish matches 0 subscribers */
    TEST_ASSERT(kira_bus_publish(&g_bus, "sys.shutdown", NULL, 0U) == KIRA_BUS_OK,
                "publish 2");
    TEST_ASSERT(ctx.calls == 1U && peer_calls == 0U, "no further calls");

    /* Double unsubscribe returns NOT_FOUND */
    TEST_ASSERT(kira_bus_unsubscribe(&g_bus, ctx.self_id) == KIRA_BUS_ERR_NOT_FOUND,
                "double unsub returns NOT_FOUND");

    kira_bus_stats_t st;
    TEST_ASSERT(kira_bus_get_stats(&g_bus, &st) == KIRA_BUS_OK, "get stats");
    TEST_ASSERT(st.active_subscribers == 0U, "0 active subs");
    TEST_ASSERT(st.total_subscriptions == 2U && st.total_unsubscriptions == 2U,
                "2 sub / 2 unsub");
    TEST_ASSERT(st.unmatched_count == 1U, "1 unmatched publish");
    return 0;
}

typedef struct {
    kira_bus_t *bus;
    uint32_t    depth_reached;
    uint32_t    limit_hits;
} loop_ctx_t;

static void recursive_pub_cb(const kira_bus_message_t *msg, void *user_data) {
    (void)msg;
    loop_ctx_t *ctx = (loop_ctx_t *)user_data;
    ctx->depth_reached++;
    if (kira_bus_publish(ctx->bus, "loop.ping", NULL, 0U) == KIRA_BUS_ERR_RECURSION_LIMIT) {
        ctx->limit_hits++;
    }
}

static int test_recursion_guard_and_capacity_limits(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    loop_ctx_t lctx = {&g_bus, 0U, 0U};
    kira_bus_sub_id_t loop_id = KIRA_BUS_INVALID_SUB_ID;
    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "loop.ping", recursive_pub_cb,
                                            &lctx, &loop_id) == KIRA_BUS_OK,
                "sub loop");

    TEST_ASSERT(kira_bus_publish(&g_bus, "loop.ping", NULL, 0U) == KIRA_BUS_OK,
                "top-level publish ok");
    TEST_ASSERT(lctx.depth_reached == KIRA_BUS_MAX_DISPATCH_DEPTH,
                "stopped at MAX_DISPATCH_DEPTH");
    TEST_ASSERT(lctx.limit_hits == 1U,
                "inner publish hit RECURSION_LIMIT once");

    kira_bus_stats_t st;
    TEST_ASSERT(kira_bus_get_stats(&g_bus, &st) == KIRA_BUS_OK, "get stats");
    TEST_ASSERT(st.dropped_count == 1U, "recursion overflow counted as 1 drop");

    /* Fill all subscriber slots and verify FULL error */
    TEST_ASSERT(kira_bus_reset(&g_bus) == KIRA_BUS_OK, "reset bus");
    kira_bus_sub_id_t ids[KIRA_BUS_MAX_SUBSCRIBERS];
    for (size_t i = 0U; i < KIRA_BUS_MAX_SUBSCRIBERS; i++) {
        TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "bulk.*", 2U,
                                             KIRA_BUS_OVERFLOW_DROP_NEW,
                                             &ids[i]) == KIRA_BUS_OK,
                    "fill subscriber slot");
    }
    kira_bus_sub_id_t extra_id = KIRA_BUS_INVALID_SUB_ID;
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "bulk.*", 2U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &extra_id) == KIRA_BUS_ERR_FULL,
                "exceeding MAX_SUBSCRIBERS returns FULL");

    /* Unsubscribe one slot and verify slot reuse without ID collision */
    kira_bus_sub_id_t old_id = ids[0];
    TEST_ASSERT(kira_bus_unsubscribe(&g_bus, old_id) == KIRA_BUS_OK, "free slot 0");
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "bulk.*", 2U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &extra_id) == KIRA_BUS_OK,
                "reuse freed slot");
    TEST_ASSERT(extra_id != old_id, "new sub ID does not alias freed ID");
    return 0;
}

static int test_error_handling_and_stats_reset(void) {
    TEST_ASSERT(kira_bus_init(NULL) == KIRA_BUS_ERR_INVALID_ARG, "init NULL");
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    kira_bus_sub_id_t id = KIRA_BUS_INVALID_SUB_ID;
    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "a.b", NULL, NULL, &id) ==
                KIRA_BUS_ERR_INVALID_ARG, "NULL callback rejected");
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "a..b", 4U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW, &id) ==
                KIRA_BUS_ERR_INVALID_TOPIC, "bad pattern rejected");
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "a.b", KIRA_BUS_MAX_QUEUE_DEPTH + 1U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW, &id) ==
                KIRA_BUS_ERR_INVALID_ARG, "oversize queue rejected");

    uint8_t big[KIRA_BUS_MAX_PAYLOAD_LEN + 1U];
    memset(big, 0xAB, sizeof(big));
    TEST_ASSERT(kira_bus_publish(&g_bus, "a.b", big, sizeof(big)) ==
                KIRA_BUS_ERR_PAYLOAD_TOO_LARGE, "oversize payload rejected");
    TEST_ASSERT(kira_bus_publish(&g_bus, "a.b", NULL, 4U) ==
                KIRA_BUS_ERR_INVALID_ARG, "NULL non-zero payload rejected");
    TEST_ASSERT(kira_bus_publish(&g_bus, "a.*", "x", 1U) ==
                KIRA_BUS_ERR_INVALID_TOPIC, "wildcard publish rejected");

    /* Subscribe, publish, then reset stats while preserving active subscriber */
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "net.*", 4U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW, &id) == KIRA_BUS_OK,
                "sub net.*");
    TEST_ASSERT(kira_bus_publish(&g_bus, "net.link", "up", 2U) == KIRA_BUS_OK,
                "publish net.link");
    TEST_ASSERT(kira_bus_reset_stats(&g_bus) == KIRA_BUS_OK, "reset stats");

    kira_bus_stats_t st;
    TEST_ASSERT(kira_bus_get_stats(&g_bus, &st) == KIRA_BUS_OK, "get stats");
    TEST_ASSERT(st.published_count == 0U && st.delivered_count == 0U &&
                st.dropped_count == 0U && st.active_subscribers == 1U,
                "stats zeroed while active_subscribers preserved");

    /* Verify status strings are non-empty */
    TEST_ASSERT(strcmp(kira_bus_status_str(KIRA_BUS_OK), "OK") == 0, "OK str");
    TEST_ASSERT(strcmp(kira_bus_status_str(KIRA_BUS_ERR_NOT_FOUND), "NOT_FOUND") == 0,
                "NOT_FOUND str");
    return 0;
}

typedef struct {
    kira_bus_t       *bus;
    kira_bus_status_t reset_status;
    uint32_t          calls;
} reentrant_reset_ctx_t;

static void reentrant_reset_cb(const kira_bus_message_t *msg, void *user_data) {
    (void)msg;
    reentrant_reset_ctx_t *ctx = (reentrant_reset_ctx_t *)user_data;
    ctx->calls++;
    ctx->reset_status = kira_bus_reset(ctx->bus);
}

static int test_reentrant_reset_rejected_and_bus_recovers(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");
    TEST_ASSERT(kira_bus_reset(NULL) == KIRA_BUS_ERR_INVALID_ARG, "reset NULL rejected");

    reentrant_reset_ctx_t rctx = {&g_bus, KIRA_BUS_OK, 0U};
    kira_bus_sub_id_t cb_id = KIRA_BUS_INVALID_SUB_ID;
    kira_bus_sub_id_t q_id  = KIRA_BUS_INVALID_SUB_ID;

    TEST_ASSERT(kira_bus_subscribe_callback(&g_bus, "ctrl.*", reentrant_reset_cb,
                                            &rctx, &cb_id) == KIRA_BUS_OK,
                "sub reentrant reset cb");
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "ctrl.*", 4U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW, &q_id) == KIRA_BUS_OK,
                "sub ctrl queue");

    TEST_ASSERT(kira_bus_publish(&g_bus, "ctrl.reload", "v1", 2U) == KIRA_BUS_OK,
                "publish 1 ok");
    TEST_ASSERT(rctx.calls == 1U, "callback ran once");
    TEST_ASSERT(rctx.reset_status == KIRA_BUS_ERR_RECURSION_LIMIT,
                "reentrant reset rejected with RECURSION_LIMIT");
    TEST_ASSERT(g_bus.dispatch_depth == 0U,
                "dispatch_depth restored to 0 without underflow");

    /* Subsequent publish must succeed (no 0xFFFFFFFFU underflow lockup) */
    TEST_ASSERT(kira_bus_publish(&g_bus, "ctrl.reload", "v2", 2U) == KIRA_BUS_OK,
                "subsequent publish succeeds");
    TEST_ASSERT(rctx.calls == 2U, "callback ran twice");
    TEST_ASSERT(rctx.reset_status == KIRA_BUS_ERR_RECURSION_LIMIT,
                "second reentrant reset also rejected");
    TEST_ASSERT(g_bus.dispatch_depth == 0U, "dispatch_depth still 0");

    size_t pending = 0U;
    TEST_ASSERT(kira_bus_pending_count(&g_bus, q_id, &pending) == KIRA_BUS_OK &&
                pending == 2U,
                "queued subscriber intact and received both messages");

    /* Reset outside dispatch succeeds normally */
    TEST_ASSERT(kira_bus_reset(&g_bus) == KIRA_BUS_OK, "reset outside dispatch ok");
    kira_bus_stats_t st;
    TEST_ASSERT(kira_bus_get_stats(&g_bus, &st) == KIRA_BUS_OK &&
                st.active_subscribers == 0U,
                "reset cleared subscribers");
    return 0;
}

static int test_sub_id_wraparound_collision_avoidance(void) {
    TEST_ASSERT(kira_bus_init(&g_bus) == KIRA_BUS_OK, "init bus");

    kira_bus_sub_id_t ids[7] = {0};
    for (size_t i = 0U; i < 3U; i++) {
        TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "wrap.*", 2U,
                                             KIRA_BUS_OVERFLOW_DROP_NEW,
                                             &ids[i]) == KIRA_BUS_OK,
                    "initial subscribe");
    }
    TEST_ASSERT(ids[0] == 1U && ids[1] == 2U && ids[2] == 3U, "initial IDs 1,2,3");

    /* Force next_sub_id to UINT32_MAX to test wraparound past 0 and active IDs */
    g_bus.next_sub_id = 0xFFFFFFFFU;
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "wrap.*", 2U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &ids[3]) == KIRA_BUS_OK,
                "subscribe at UINT32_MAX");
    TEST_ASSERT(ids[3] == 0xFFFFFFFFU, "assigned UINT32_MAX");
    TEST_ASSERT(g_bus.next_sub_id == 1U, "next_sub_id wrapped past 0 to 1");

    /* Next subscribe must skip active IDs 1, 2, 3 and select 4 */
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "wrap.*", 2U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &ids[4]) == KIRA_BUS_OK,
                "subscribe after wrap skips active 1..3");
    TEST_ASSERT(ids[4] == 4U, "skipped active IDs 1,2,3 -> assigned 4");

    /* Force next_sub_id to KIRA_BUS_INVALID_SUB_ID (0) */
    g_bus.next_sub_id = KIRA_BUS_INVALID_SUB_ID;
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "wrap.*", 2U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &ids[5]) == KIRA_BUS_OK,
                "subscribe from INVALID_SUB_ID skips 0 and 1..4");
    TEST_ASSERT(ids[5] == 5U, "assigned 5");

    /* Force next_sub_id to 0xFFFFFFFFU again while 0xFFFFFFFFU and 1..5 are active */
    g_bus.next_sub_id = 0xFFFFFFFFU;
    TEST_ASSERT(kira_bus_subscribe_queue(&g_bus, "wrap.*", 2U,
                                         KIRA_BUS_OVERFLOW_DROP_NEW,
                                         &ids[6]) == KIRA_BUS_OK,
                "subscribe skips active UINT32_MAX, 0, and 1..5");
    TEST_ASSERT(ids[6] == 6U, "assigned 6");

    /* Verify all 7 subscribers are uniquely addressable and active */
    for (size_t i = 0U; i < 7U; i++) {
        TEST_ASSERT(ids[i] != KIRA_BUS_INVALID_SUB_ID, "non-zero sub ID");
        for (size_t j = i + 1U; j < 7U; j++) {
            TEST_ASSERT(ids[i] != ids[j], "unique sub IDs");
        }
        kira_bus_sub_stats_t ss;
        TEST_ASSERT(kira_bus_get_sub_stats(&g_bus, ids[i], &ss) == KIRA_BUS_OK &&
                    ss.id == ids[i],
                    "each subscriber uniquely queryable");
    }

    for (size_t i = 0U; i < 7U; i++) {
        TEST_ASSERT(kira_bus_unsubscribe(&g_bus, ids[i]) == KIRA_BUS_OK,
                    "unsubscribe each unique ID");
    }
    return 0;
}

int main(void) {
    printf("=== KiraOS v1.5.0 Zero-D-Bus IPC Event Bus Tests ===\n");
    RUN_TEST(test_topic_validation_and_wildcards);
    RUN_TEST(test_sync_callback_dispatch_and_wildcards);
    RUN_TEST(test_queued_poll_delivery_and_overflow);
    RUN_TEST(test_hybrid_both_mode_and_drain);
    RUN_TEST(test_unsubscribe_and_reentrant_safety);
    RUN_TEST(test_recursion_guard_and_capacity_limits);
    RUN_TEST(test_error_handling_and_stats_reset);
    RUN_TEST(test_reentrant_reset_rejected_and_bus_recovers);
    RUN_TEST(test_sub_id_wraparound_collision_avoidance);

    printf("=== Summary: %d/%d tests passed ===\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
