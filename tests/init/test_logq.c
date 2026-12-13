/*
 * test_logq.c — Comprehensive standalone unit tests for KiraOS v1.9.0
 * Structured Log Query & Filter Engine (kira_logq)
 */
#include "kira_logq.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond)                                                       \
    do {                                                                        \
        if (cond) {                                                             \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                     \
    do {                                                                        \
        int _va = (a);                                                          \
        int _vb = (b);                                                          \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%d) != %s (%d)\n",               \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_U64(a, b)                                                     \
    do {                                                                        \
        uint64_t _va = (a);                                                     \
        uint64_t _vb = (b);                                                     \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%llu) != %s (%llu)\n",           \
                    __FILE__, __LINE__, #a,                                     \
                    (unsigned long long)_va, #b, (unsigned long long)_vb);      \
        }                                                                       \
    } while (0)

#define ASSERT_EQ_SIZE(a, b)                                                    \
    do {                                                                        \
        size_t _va = (a);                                                       \
        size_t _vb = (b);                                                       \
        if (_va == _vb) {                                                       \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s (%zu) != %s (%zu)\n",             \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                      \
        }                                                                       \
    } while (0)

#define ASSERT_STREQ(a, b)                                                      \
    do {                                                                        \
        const char *_sa = (a);                                                  \
        const char *_sb = (b);                                                  \
        if (_sa != NULL && _sb != NULL && strcmp(_sa, _sb) == 0) {              \
            g_passed++;                                                         \
        } else {                                                                \
            g_failed++;                                                         \
            fprintf(stderr, "FAIL [%s:%d]: \"%s\" != \"%s\"\n",                 \
                    __FILE__, __LINE__,                                         \
                    _sa ? _sa : "(null)", _sb ? _sb : "(null)");                \
        }                                                                       \
    } while (0)

static void seed_sample_store(kira_logq_store_t *store) {
    ASSERT_EQ_INT(kira_logq_store_push(store, 0u,    KIRA_LOGQ_DEBUG, 100u, "sys.init",   "Boot sequence started"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 120u,  KIRA_LOGQ_INFO,  101u, "net.wifi",   "Scanning 6GHz channels"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 250u,  KIRA_LOGQ_WARN,  101u, "net.wifi",   "WPA3 handshake TIMEOUT on wlan0"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 400u,  KIRA_LOGQ_INFO,  102u, "net.dhcp",   "Lease acquired 192.168.1.42"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 550u,  KIRA_LOGQ_ERROR, 101u, "net.wifi",   "Link down: auth timeout"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 700u,  KIRA_LOGQ_DEBUG, 200u, "gfx.comp",   "Frame pacing 16.6ms"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 850u,  KIRA_LOGQ_WARN,  200u, "gfx.vulkan", "Swapchain suboptimal; recreating"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 1000u, KIRA_LOGQ_ERROR, 300u, "storage.nvme","NVMe command Timeout on queue 2"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 1200u, KIRA_LOGQ_INFO,  102u, "net.dns",    "Resolver ready"), KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_push(store, 1500u, KIRA_LOGQ_ERROR, 100u, "sys.watchdog","Daemon heartbeat timeout exceeded"), KIRA_LOGQ_OK);
}

static void test_level_conversion_and_validation(void) {
    ASSERT_STREQ(kira_logq_level_to_str(KIRA_LOGQ_DEBUG), "DEBUG");
    ASSERT_STREQ(kira_logq_level_to_str(KIRA_LOGQ_INFO),  "INFO");
    ASSERT_STREQ(kira_logq_level_to_str(KIRA_LOGQ_WARN),  "WARN");
    ASSERT_STREQ(kira_logq_level_to_str(KIRA_LOGQ_ERROR), "ERROR");
    ASSERT_STREQ(kira_logq_level_to_str((kira_logq_level_t)99), "UNKNOWN");

    kira_logq_level_t lvl = KIRA_LOGQ_DEBUG;
    ASSERT_EQ_INT(kira_logq_level_from_str("debug", &lvl), KIRA_LOGQ_OK);
    ASSERT_EQ_INT((int)lvl, (int)KIRA_LOGQ_DEBUG);
    ASSERT_EQ_INT(kira_logq_level_from_str("InFo", &lvl), KIRA_LOGQ_OK);
    ASSERT_EQ_INT((int)lvl, (int)KIRA_LOGQ_INFO);
    ASSERT_EQ_INT(kira_logq_level_from_str("WARNING", &lvl), KIRA_LOGQ_OK);
    ASSERT_EQ_INT((int)lvl, (int)KIRA_LOGQ_WARN);
    ASSERT_EQ_INT(kira_logq_level_from_str("err", &lvl), KIRA_LOGQ_OK);
    ASSERT_EQ_INT((int)lvl, (int)KIRA_LOGQ_ERROR);
    ASSERT_EQ_INT(kira_logq_level_from_str("TRACE", &lvl), KIRA_LOGQ_ERR_INVAL);
    ASSERT_EQ_INT(kira_logq_level_from_str(NULL, &lvl), KIRA_LOGQ_ERR_INVAL);

    kira_logq_filter_t f;
    kira_logq_filter_init(&f);
    ASSERT_EQ_INT(kira_logq_validate_filter(&f), KIRA_LOGQ_OK);
    f.since_ms = 500u;
    f.until_ms = 200u;
    ASSERT_EQ_INT(kira_logq_validate_filter(&f), KIRA_LOGQ_ERR_RANGE);

    kira_logq_filter_init(&f);
    f.min_level = KIRA_LOGQ_ERROR;
    f.has_max_level = true;
    f.max_level = KIRA_LOGQ_WARN;
    ASSERT_EQ_INT(kira_logq_validate_filter(&f), KIRA_LOGQ_ERR_RANGE);
}

static void test_severity_filtering(void) {
    kira_logq_entry_t buf[16];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, buf, 16u), KIRA_LOGQ_OK);
    seed_sample_store(&store);

    kira_logq_entry_t out[16];
    kira_logq_result_t res;
    kira_logq_filter_t f;

    /* All entries (DEBUG+) */
    kira_logq_filter_init(&f);
    f.min_level = KIRA_LOGQ_DEBUG;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 10u);
    ASSERT_EQ_SIZE(res.returned, 10u);
    ASSERT_EQ_SIZE(res.matched_by_level[KIRA_LOGQ_DEBUG], 2u);
    ASSERT_EQ_SIZE(res.matched_by_level[KIRA_LOGQ_INFO],  3u);
    ASSERT_EQ_SIZE(res.matched_by_level[KIRA_LOGQ_WARN],  2u);
    ASSERT_EQ_SIZE(res.matched_by_level[KIRA_LOGQ_ERROR], 3u);
    ASSERT_TRUE(!res.has_more);

    /* INFO+ */
    f.min_level = KIRA_LOGQ_INFO;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 8u);

    /* WARN+ */
    f.min_level = KIRA_LOGQ_WARN;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 5u);
    for (size_t i = 0; i < res.returned; i++) {
        ASSERT_TRUE(out[i].level >= KIRA_LOGQ_WARN);
    }

    /* ERROR only */
    f.min_level = KIRA_LOGQ_ERROR;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 3u);
    ASSERT_EQ_U64(out[0].seq, 5u);
    ASSERT_EQ_U64(out[1].seq, 8u);
    ASSERT_EQ_U64(out[2].seq, 10u);

    /* Bounded severity band: INFO..WARN */
    kira_logq_filter_init(&f);
    f.min_level = KIRA_LOGQ_INFO;
    f.has_max_level = true;
    f.max_level = KIRA_LOGQ_WARN;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 5u);
}

static void test_unit_prefix_filtering(void) {
    kira_logq_entry_t buf[16];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, buf, 16u), KIRA_LOGQ_OK);
    seed_sample_store(&store);

    kira_logq_entry_t out[16];
    kira_logq_result_t res;
    kira_logq_filter_t f;

    /* Prefix "net." matches net.wifi (x3), net.dhcp, net.dns => 5 entries */
    kira_logq_filter_init(&f);
    f.unit_prefix = "net.";
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 5u);
    ASSERT_STREQ(out[0].unit, "net.wifi");
    ASSERT_STREQ(out[4].unit, "net.dns");

    /* Exact narrower prefix "net.wifi" => 3 entries */
    f.unit_prefix = "net.wifi";
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 3u);

    /* Case-sensitive default rejects "NET." */
    f.unit_prefix = "NET.";
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 0u);

    /* Optional case-insensitive prefix accepts "NET." */
    f.unit_case_insensitive = true;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 5u);
}

static void test_time_range_filtering(void) {
    kira_logq_entry_t buf[16];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, buf, 16u), KIRA_LOGQ_OK);
    seed_sample_store(&store);

    kira_logq_entry_t out[16];
    kira_logq_result_t res;
    kira_logq_filter_t f;

    /* Inclusive [250, 850] -> seq 3 (250), 4 (400), 5 (550), 6 (700), 7 (850) */
    kira_logq_filter_init(&f);
    f.since_ms = 250u;
    f.until_ms = 850u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 5u);
    ASSERT_EQ_U64(out[0].mono_ms, 250u);
    ASSERT_EQ_U64(out[4].mono_ms, 850u);

    /* Lower bound only [1000, inf) -> seq 8, 9, 10 */
    kira_logq_filter_init(&f);
    f.since_ms = 1000u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 3u);
    ASSERT_EQ_U64(out[0].mono_ms, 1000u);
    ASSERT_EQ_U64(out[2].mono_ms, 1500u);

    /* Explicit until_ms == 0 using has_until_ms -> only seq 1 (mono_ms == 0) */
    kira_logq_filter_init(&f);
    f.has_until_ms = true;
    f.until_ms = 0u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 1u);
    ASSERT_EQ_U64(out[0].seq, 1u);
    ASSERT_EQ_U64(out[0].mono_ms, 0u);

    /* Inverted range [900, 300] -> 0 matches cleanly */
    kira_logq_filter_init(&f);
    f.since_ms = 900u;
    f.until_ms = 300u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 0u);
}

static void test_case_insensitive_substring(void) {
    kira_logq_entry_t buf[16];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, buf, 16u), KIRA_LOGQ_OK);
    seed_sample_store(&store);

    kira_logq_entry_t out[16];
    kira_logq_result_t res;
    kira_logq_filter_t f;

    /* "timeout" matches "TIMEOUT", "timeout", "Timeout", "timeout" -> 4 entries */
    kira_logq_filter_init(&f);
    f.msg_substr = "tImEoUt";
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 4u);
    ASSERT_EQ_U64(out[0].seq, 3u);
    ASSERT_EQ_U64(out[1].seq, 5u);
    ASSERT_EQ_U64(out[2].seq, 8u);
    ASSERT_EQ_U64(out[3].seq, 10u);

    /* Combined: ERROR + unit "net." + [200, 1200] + "TIMEOUT" -> only seq 5 */
    kira_logq_filter_init(&f);
    f.min_level = KIRA_LOGQ_ERROR;
    f.unit_prefix = "net.";
    f.since_ms = 200u;
    f.until_ms = 1200u;
    f.msg_substr = "TIMEOUT";
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 16u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 1u);
    ASSERT_EQ_U64(out[0].seq, 5u);
}

static void test_pagination_and_ordering(void) {
    kira_logq_entry_t buf[16];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, buf, 16u), KIRA_LOGQ_OK);
    seed_sample_store(&store);

    kira_logq_entry_t out[4];
    kira_logq_result_t res;
    kira_logq_filter_t f;

    /* Page 1: offset=0, limit=3 out of 10 */
    kira_logq_filter_init(&f);
    f.offset = 0u;
    f.limit = 3u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 10u);
    ASSERT_EQ_SIZE(res.skipped, 0u);
    ASSERT_EQ_SIZE(res.returned, 3u);
    ASSERT_TRUE(res.has_more);
    ASSERT_EQ_U64(out[0].seq, 1u);
    ASSERT_EQ_U64(out[2].seq, 3u);

    /* Page 2: offset=3, limit=3 */
    f.offset = 3u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 10u);
    ASSERT_EQ_SIZE(res.skipped, 3u);
    ASSERT_EQ_SIZE(res.returned, 3u);
    ASSERT_TRUE(res.has_more);
    ASSERT_EQ_U64(out[0].seq, 4u);
    ASSERT_EQ_U64(out[2].seq, 6u);

    /* Final partial page: offset=9, limit=3 -> returns 1, has_more == false */
    f.offset = 9u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 10u);
    ASSERT_EQ_SIZE(res.skipped, 9u);
    ASSERT_EQ_SIZE(res.returned, 1u);
    ASSERT_TRUE(!res.has_more);
    ASSERT_EQ_U64(out[0].seq, 10u);

    /* Offset beyond total matches -> returns 0, has_more == false */
    f.offset = 50u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 10u);
    ASSERT_EQ_SIZE(res.skipped, 10u);
    ASSERT_EQ_SIZE(res.returned, 0u);
    ASSERT_TRUE(!res.has_more);

    /* Reverse chronological pagination: offset=1, limit=2 -> seq 9, 8 */
    kira_logq_filter_init(&f);
    f.reverse = true;
    f.offset = 1u;
    f.limit = 2u;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.returned, 2u);
    ASSERT_TRUE(res.has_more);
    ASSERT_EQ_U64(out[0].seq, 9u);
    ASSERT_EQ_U64(out[1].seq, 8u);

    /* Count-only query (out_entries == NULL, out_cap == 0) */
    kira_logq_filter_init(&f);
    f.min_level = KIRA_LOGQ_WARN;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, NULL, 0u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 5u);
    ASSERT_EQ_SIZE(res.returned, 0u);
    ASSERT_TRUE(res.has_more);
}

static void test_ring_eviction_and_slice_query(void) {
    kira_logq_entry_t ring[4];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, ring, 4u), KIRA_LOGQ_OK);

    for (uint64_t i = 0; i < 7u; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "event #%llu\nline2", (unsigned long long)(i + 1u));
        ASSERT_EQ_INT(kira_logq_store_push(&store, (i + 1u) * 100u,
                                           (kira_logq_level_t)(i % 4u),
                                           (uint32_t)(10u + i),
                                           (i % 2u == 0u) ? "svc.a" : "svc.b",
                                           msg),
                      KIRA_LOGQ_OK);
    }

    ASSERT_EQ_SIZE(kira_logq_store_count(&store), 4u);
    kira_logq_stats_t stats;
    ASSERT_EQ_INT(kira_logq_store_stats(&store, &stats), KIRA_LOGQ_OK);
    ASSERT_EQ_U64(stats.total_pushed, 7u);
    ASSERT_EQ_U64(stats.total_evicted, 3u);
    ASSERT_EQ_U64(stats.oldest_ms, 400u);
    ASSERT_EQ_U64(stats.newest_ms, 700u);

    /* Remaining sequences should be 4, 5, 6, 7 in chronological order */
    kira_logq_entry_t out[4];
    kira_logq_result_t res;
    ASSERT_EQ_INT(kira_logq_store_query(&store, NULL, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.returned, 4u);
    ASSERT_EQ_U64(out[0].seq, 4u);
    ASSERT_EQ_U64(out[3].seq, 7u);
    /* Embedded newline was sanitized to space */
    ASSERT_STREQ(out[0].message, "event #4 line2");

    /* Stateless slice query over out[0..3] */
    kira_logq_filter_t f;
    kira_logq_filter_init(&f);
    f.unit_prefix = "svc.a";
    kira_logq_entry_t slice_out[4];
    ASSERT_EQ_INT(kira_logq_query_slice(out, 4u, &f, slice_out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 2u);
    ASSERT_EQ_U64(slice_out[0].seq, 5u);
    ASSERT_EQ_U64(slice_out[1].seq, 7u);

    /* Clear preserves sequence continuity */
    kira_logq_store_clear(&store);
    ASSERT_EQ_SIZE(kira_logq_store_count(&store), 0u);
    ASSERT_EQ_INT(kira_logq_store_push(&store, 800u, KIRA_LOGQ_INFO, 1u, NULL, "after clear"), KIRA_LOGQ_OK);
    const kira_logq_entry_t *e = kira_logq_store_get(&store, 0u);
    ASSERT_TRUE(e != NULL);
    ASSERT_EQ_U64(e->seq, 8u);
    ASSERT_STREQ(e->unit, "core");
}

static void test_query_string_parser(void) {
    kira_logq_entry_t buf[16];
    kira_logq_store_t store;
    ASSERT_EQ_INT(kira_logq_store_init(&store, buf, 16u), KIRA_LOGQ_OK);
    seed_sample_store(&store);

    char scratch[256];
    kira_logq_filter_t f;
    int rc = kira_logq_parse_query(
        "level=warn unit=net. since=200 until=1000 msg=\"timeout\" limit=2 offset=0 order=desc",
        &f, scratch, sizeof(scratch));
    ASSERT_EQ_INT(rc, KIRA_LOGQ_OK);
    ASSERT_EQ_INT((int)f.min_level, (int)KIRA_LOGQ_WARN);
    ASSERT_STREQ(f.unit_prefix, "net.");
    ASSERT_EQ_U64(f.since_ms, 200u);
    ASSERT_EQ_U64(f.until_ms, 1000u);
    ASSERT_TRUE(f.has_until_ms);
    ASSERT_STREQ(f.msg_substr, "timeout");
    ASSERT_EQ_SIZE(f.limit, 2u);
    ASSERT_EQ_SIZE(f.offset, 0u);
    ASSERT_TRUE(f.reverse);

    kira_logq_entry_t out[4];
    kira_logq_result_t res;
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 2u);
    ASSERT_EQ_SIZE(res.returned, 2u);
    /* Reverse order: seq 5 (550ms) then seq 3 (250ms) */
    ASSERT_EQ_U64(out[0].seq, 5u);
    ASSERT_EQ_U64(out[1].seq, 3u);

    /* Quoted message with spaces & escapes */
    rc = kira_logq_parse_query("msg=\"auth timeout\"", &f, scratch, sizeof(scratch));
    ASSERT_EQ_INT(rc, KIRA_LOGQ_OK);
    ASSERT_EQ_INT(kira_logq_store_query(&store, &f, out, 4u, &res), KIRA_LOGQ_OK);
    ASSERT_EQ_SIZE(res.total_matched, 1u);
    ASSERT_EQ_U64(out[0].seq, 5u);

    /* Syntax & error handling */
    ASSERT_EQ_INT(kira_logq_parse_query("badtoken", &f, scratch, sizeof(scratch)), KIRA_LOGQ_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_logq_parse_query("unknown=123", &f, scratch, sizeof(scratch)), KIRA_LOGQ_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_logq_parse_query("msg=\"unterminated", &f, scratch, sizeof(scratch)), KIRA_LOGQ_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_logq_parse_query("since=abc", &f, scratch, sizeof(scratch)), KIRA_LOGQ_ERR_INVAL);
    ASSERT_EQ_INT(kira_logq_parse_query("since=500 until=100", &f, scratch, sizeof(scratch)), KIRA_LOGQ_ERR_RANGE);
    ASSERT_EQ_INT(kira_logq_parse_query("unit=net.wifi", &f, scratch, 4u), KIRA_LOGQ_ERR_NOMEM);
}

static void test_formatting(void) {
    kira_logq_entry_t e;
    memset(&e, 0, sizeof(e));
    e.seq = 42u;
    e.mono_ms = 12345u;
    e.level = KIRA_LOGQ_WARN;
    e.pid = 777u;
    strcpy(e.unit, "net.wifi");
    strcpy(e.message, "Quote \"here\" and \\slash\t!");

    char line[KIRA_LOGQ_LINE_MAX];
    int n = kira_logq_format_entry(&e, line, sizeof(line));
    ASSERT_TRUE(n > 0);
    ASSERT_TRUE(strstr(line, "[    12.345]") != NULL);
    ASSERT_TRUE(strstr(line, "#000042") != NULL);
    ASSERT_TRUE(strstr(line, "[WARN ]") != NULL);
    ASSERT_TRUE(strstr(line, "[net.wifi]") != NULL);
    ASSERT_TRUE(strstr(line, "(pid=777)") != NULL);

    /* Too-small buffer returns KIRA_LOGQ_ERR_NOMEM */
    ASSERT_EQ_INT(kira_logq_format_entry(&e, line, 10u), KIRA_LOGQ_ERR_NOMEM);

    char json[512];
    int jn = kira_logq_format_json(&e, json, sizeof(json));
    ASSERT_TRUE(jn > 0);
    ASSERT_STREQ(json,
        "{\"seq\":42,\"mono_ms\":12345,\"level\":\"WARN\",\"pid\":777,"
        "\"unit\":\"net.wifi\",\"message\":\"Quote \\\"here\\\" and \\\\slash\\t!\"}");

    ASSERT_EQ_INT(kira_logq_format_json(&e, json, 16u), KIRA_LOGQ_ERR_NOMEM);
}

int main(void) {
    test_level_conversion_and_validation();
    test_severity_filtering();
    test_unit_prefix_filtering();
    test_time_range_filtering();
    test_case_insensitive_substring();
    test_pagination_and_ordering();
    test_ring_eviction_and_slice_query();
    test_query_string_parser();
    test_formatting();

    printf("test_logq: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
