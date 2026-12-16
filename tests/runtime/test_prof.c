#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_prof.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

static double dabs(double x) {
    return (x < 0.0) ? -x : x;
}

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

static int test_init_and_invalid_args(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    kira_prof_stats_t st;
    char buf[128];

    TEST_ASSERT(kira_prof_init(NULL) == KIRA_PROF_ERR_INVALID, "init NULL rejected");
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init succeeds");
    TEST_ASSERT(kira_prof_span_count(prof) == 0U, "initial span count is 0");
    TEST_ASSERT(kira_prof_span_count(NULL) == 0U, "NULL span count is 0");

    TEST_ASSERT(kira_prof_record_us(NULL, "a", 10U) == KIRA_PROF_ERR_INVALID, "record NULL prof");
    TEST_ASSERT(kira_prof_record_us(prof, NULL, 10U) == KIRA_PROF_ERR_INVALID, "record NULL name");
    TEST_ASSERT(kira_prof_record_us(prof, "", 10U) == KIRA_PROF_ERR_INVALID, "record empty name");

    TEST_ASSERT(kira_prof_get_stats(prof, "missing", &st) == KIRA_PROF_ERR_NOTFOUND, "missing span");
    TEST_ASSERT(kira_prof_get_stats(prof, "missing", NULL) == KIRA_PROF_ERR_INVALID, "NULL out_stats");
    TEST_ASSERT(kira_prof_get_stats_at(prof, 0U, &st) == KIRA_PROF_ERR_NOTFOUND, "index 0 empty");

    TEST_ASSERT(kira_prof_format_report(NULL, buf, sizeof(buf)) == KIRA_PROF_ERR_INVALID, "report NULL prof");
    TEST_ASSERT(kira_prof_format_report(prof, NULL, sizeof(buf)) == KIRA_PROF_ERR_INVALID, "report NULL buf");
    TEST_ASSERT(kira_prof_format_report(prof, buf, 0U) == KIRA_PROF_ERR_INVALID, "report 0 size");

    /* Uninitialized struct rejected */
    kira_prof_t *uninit = (kira_prof_t *)calloc(1, sizeof(*uninit));
    TEST_ASSERT(uninit != NULL, "alloc uninit");
    TEST_ASSERT(kira_prof_record_us(uninit, "x", 5U) == KIRA_PROF_ERR_INVALID, "uninit record rejected");
    free(uninit);
    free(prof);
    return 0;
}

static int test_monotonic_clock_progresses(void) {
    uint64_t t0 = kira_prof_now_us();
    TEST_ASSERT(t0 > 0U, "monotonic timestamp is non-zero");

    struct timespec req;
    req.tv_sec  = 0;
    req.tv_nsec = 2000000L; /* 2 ms */
    (void)nanosleep(&req, NULL);

    uint64_t t1 = kira_prof_now_us();
    TEST_ASSERT(t1 >= t0, "monotonic clock never goes backwards");
    TEST_ASSERT((t1 - t0) >= 1000U, "2ms sleep advances clock by at least 1000us");
    return 0;
}

static int test_single_sample_and_exact_percentiles(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    kira_prof_stats_t st;
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    TEST_ASSERT(kira_prof_record_us(prof, "render.frame", 420U) == KIRA_PROF_OK, "record single");
    TEST_ASSERT(kira_prof_span_count(prof) == 1U, "span count 1");
    TEST_ASSERT(kira_prof_get_stats(prof, "render.frame", &st) == KIRA_PROF_OK, "get stats");

    TEST_ASSERT(strcmp(st.name, "render.frame") == 0, "span name matches");
    TEST_ASSERT(st.count == 1U, "count == 1");
    TEST_ASSERT(st.window_count == 1U, "window_count == 1");
    TEST_ASSERT(st.min_us == 420U, "min == 420");
    TEST_ASSERT(st.max_us == 420U, "max == 420");
    TEST_ASSERT(dabs(st.avg_us - 420.0) < 0.001, "avg == 420.0");
    TEST_ASSERT(st.p50_us == 420U, "p50 == 420");
    TEST_ASSERT(st.p95_us == 420U, "p95 == 420");
    TEST_ASSERT(st.p99_us == 420U, "p99 == 420");
    free(prof);
    return 0;
}

static int test_100_samples_exact_percentiles(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    kira_prof_stats_t st;
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    /* Insert 1..100 in scrambled order to verify sorting */
    for (uint64_t i = 0U; i < 100U; i++) {
        uint64_t val = ((i * 37U) % 100U) + 1U;
        TEST_ASSERT(kira_prof_record_us(prof, "ipc.dispatch", val) == KIRA_PROF_OK, "record");
    }

    TEST_ASSERT(kira_prof_get_stats(prof, "ipc.dispatch", &st) == KIRA_PROF_OK, "get stats");
    TEST_ASSERT(st.count == 100U, "count == 100");
    TEST_ASSERT(st.window_count == 100U, "window_count == 100");
    TEST_ASSERT(st.total_us == 5050U, "sum 1..100 == 5050");
    TEST_ASSERT(st.min_us == 1U, "min == 1");
    TEST_ASSERT(st.max_us == 100U, "max == 100");
    TEST_ASSERT(dabs(st.avg_us - 50.5) < 0.001, "avg == 50.5");
    TEST_ASSERT(st.p50_us == 50U, "p50 == 50");
    TEST_ASSERT(st.p95_us == 95U, "p95 == 95");
    TEST_ASSERT(st.p99_us == 99U, "p99 == 99");
    free(prof);
    return 0;
}

static int test_ring_buffer_wraparound(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    kira_prof_stats_t st;
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    /* Push 100 old slow samples (5000us) */
    for (size_t i = 0U; i < 100U; i++) {
        TEST_ASSERT(kira_prof_record_us(prof, "audio.mix", 5000U) == KIRA_PROF_OK, "record slow");
    }

    /* Push full ring capacity (256) of fast samples (10..265 us) so all slow samples age out */
    for (uint64_t i = 0U; i < KIRA_PROF_RING_CAPACITY; i++) {
        TEST_ASSERT(kira_prof_record_us(prof, "audio.mix", 10U + i) == KIRA_PROF_OK, "record fast");
    }

    TEST_ASSERT(kira_prof_get_stats(prof, "audio.mix", &st) == KIRA_PROF_OK, "get stats");
    TEST_ASSERT(st.count == 100U + KIRA_PROF_RING_CAPACITY, "lifetime count preserved");
    TEST_ASSERT(st.window_count == KIRA_PROF_RING_CAPACITY, "ring buffer capped at capacity");
    TEST_ASSERT(st.min_us == 10U, "lifetime min == 10");
    TEST_ASSERT(st.max_us == 5000U, "lifetime max == 5000");

    /* Percentiles reflect only the 256 recent ring-buffered samples (10..265) */
    TEST_ASSERT(st.p50_us == 137U, "ring p50 == 137");
    TEST_ASSERT(st.p95_us == 253U, "ring p95 == 253");
    TEST_ASSERT(st.p99_us == 263U, "ring p99 == 263");
    TEST_ASSERT(st.min_us <= st.p50_us && st.p50_us <= st.p95_us &&
                st.p95_us <= st.p99_us && st.p99_us <= st.max_us,
                "min <= p50 <= p95 <= p99 <= max");
    free(prof);
    return 0;
}

static int test_scoped_timing_and_macro(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    kira_prof_stats_t st;
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    /* Manual begin/end */
    kira_prof_scope_t sc = kira_prof_begin(prof, "fs.sync");
    struct timespec req = { 0, 1000000L }; /* 1 ms */
    (void)nanosleep(&req, NULL);
    TEST_ASSERT(kira_prof_end(&sc) == KIRA_PROF_OK, "end succeeds");
    TEST_ASSERT(kira_prof_end(&sc) == KIRA_PROF_ERR_INVALID, "double-end rejected");

    /* Scoped macro */
    int body_runs = 0;
    KIRA_PROF_SCOPE(prof, "fs.sync") {
        body_runs++;
        (void)nanosleep(&req, NULL);
    }
    TEST_ASSERT(body_runs == 1, "KIRA_PROF_SCOPE executes body once");

    /* Scoped macro with NULL profiler still executes body once */
    int null_runs = 0;
    KIRA_PROF_SCOPE(NULL, "ignored") {
        null_runs++;
    }
    TEST_ASSERT(null_runs == 1, "KIRA_PROF_SCOPE with NULL executes body once");

    TEST_ASSERT(kira_prof_get_stats(prof, "fs.sync", &st) == KIRA_PROF_OK, "get fs.sync stats");
    TEST_ASSERT(st.count == 2U, "two scoped samples recorded");
    TEST_ASSERT(st.min_us >= 500U, "recorded elapsed time is realistic");
    free(prof);
    return 0;
}

static int test_max_spans_and_reset(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    char name[32];
    for (size_t i = 0U; i < KIRA_PROF_MAX_SPANS; i++) {
        snprintf(name, sizeof(name), "span_%02zu", i);
        TEST_ASSERT(kira_prof_record_us(prof, name, (uint64_t)(i + 1U) * 10U) == KIRA_PROF_OK,
                    "record up to max spans");
    }
    TEST_ASSERT(kira_prof_span_count(prof) == KIRA_PROF_MAX_SPANS, "span count == max");
    TEST_ASSERT(kira_prof_record_us(prof, "overflow_span", 99U) == KIRA_PROF_ERR_FULL,
                "exceeding max spans returns FULL");

    /* Recording to existing span still works when full */
    TEST_ASSERT(kira_prof_record_us(prof, "span_00", 25U) == KIRA_PROF_OK,
                "existing span still accepts samples when full");

    /* Reset single span */
    TEST_ASSERT(kira_prof_reset_span(prof, "span_00") == KIRA_PROF_OK, "reset single span");
    TEST_ASSERT(kira_prof_reset_span(prof, "nonexistent") == KIRA_PROF_ERR_NOTFOUND,
                "reset missing span");

    kira_prof_stats_t st;
    TEST_ASSERT(kira_prof_get_stats(prof, "span_00", &st) == KIRA_PROF_OK, "get reset span");
    TEST_ASSERT(st.count == 0U && st.window_count == 0U && st.p99_us == 0U, "reset span zeroed");

    /* Full reset */
    kira_prof_reset(prof);
    TEST_ASSERT(kira_prof_span_count(prof) == 0U, "full reset clears all spans");
    free(prof);
    return 0;
}

static int test_report_formatting(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    char buf[4096];
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    /* Empty report */
    int len = kira_prof_format_report(prof, buf, sizeof(buf));
    TEST_ASSERT(len > 0, "empty report succeeds");
    TEST_ASSERT(strstr(buf, "(no spans recorded)") != NULL, "empty report message present");

    /* Populated report */
    TEST_ASSERT(kira_prof_record_us(prof, "compositor.draw", 120U) == KIRA_PROF_OK, "rec 1");
    TEST_ASSERT(kira_prof_record_us(prof, "compositor.draw", 240U) == KIRA_PROF_OK, "rec 2");
    TEST_ASSERT(kira_prof_record_us(prof, "compositor.draw", 360U) == KIRA_PROF_OK, "rec 3");
    TEST_ASSERT(kira_prof_record_us(prof, "net.mdns_probe", 55U) == KIRA_PROF_OK, "rec 4");

    len = kira_prof_format_report(prof, buf, sizeof(buf));
    TEST_ASSERT(len > 0, "populated report succeeds");
    TEST_ASSERT(strstr(buf, "Span") != NULL, "header has Span");
    TEST_ASSERT(strstr(buf, "P50(us)") != NULL, "header has P50(us)");
    TEST_ASSERT(strstr(buf, "P95(us)") != NULL, "header has P95(us)");
    TEST_ASSERT(strstr(buf, "P99(us)") != NULL, "header has P99(us)");
    TEST_ASSERT(strstr(buf, "compositor.draw") != NULL, "row has compositor.draw");
    TEST_ASSERT(strstr(buf, "net.mdns_probe") != NULL, "row has net.mdns_probe");

    /* Small buffer triggers NOMEM cleanly and stays NUL-terminated */
    char tiny[32];
    TEST_ASSERT(kira_prof_format_report(prof, tiny, sizeof(tiny)) == KIRA_PROF_ERR_NOMEM,
                "tiny buffer returns NOMEM");
    TEST_ASSERT(tiny[sizeof(tiny) - 1U] == '\0', "tiny buffer is NUL-terminated");

    printf("\n--- Sample Profiler Report ---\n%s------------------------------\n", buf);
    free(prof);
    return 0;
}

static int test_adversarial_overflow_and_corrupted_indices(void) {
    kira_prof_t *prof = (kira_prof_t *)calloc(1, sizeof(*prof));
    TEST_ASSERT(prof != NULL, "alloc prof");
    kira_prof_stats_t st;
    char buf[1024];
    TEST_ASSERT(kira_prof_init(prof) == KIRA_PROF_OK, "init");

    /* Saturating total_us and finite avg_us */
    TEST_ASSERT(kira_prof_record_us(prof, "sat.span", UINT64_MAX) == KIRA_PROF_OK, "rec max 1");
    TEST_ASSERT(kira_prof_record_us(prof, "sat.span", UINT64_MAX) == KIRA_PROF_OK, "rec max 2");
    TEST_ASSERT(kira_prof_get_stats(prof, "sat.span", &st) == KIRA_PROF_OK, "get sat stats");
    TEST_ASSERT(st.total_us == UINT64_MAX, "total_us saturates at UINT64_MAX");
    TEST_ASSERT(isfinite(st.avg_us) && st.avg_us >= 0.0, "avg_us is finite and non-negative");

    /* total_count saturates at UINT64_MAX without wrapping to 0 */
    prof->spans[0].total_count = UINT64_MAX;
    TEST_ASSERT(kira_prof_record_us(prof, "sat.span", 42U) == KIRA_PROF_OK, "rec at max count");
    TEST_ASSERT(kira_prof_get_stats(prof, "sat.span", &st) == KIRA_PROF_OK, "get max count stats");
    TEST_ASSERT(st.count == UINT64_MAX, "total_count saturates at UINT64_MAX");
    TEST_ASSERT(st.min_us == 42U && st.max_us == UINT64_MAX, "min/max preserved on saturation");

    /* Corrupted ring_head and ring_count do not OOB */
    prof->spans[0].ring_head = 99999U;
    prof->spans[0].ring_count = 99999U;
    TEST_ASSERT(kira_prof_record_us(prof, "sat.span", 77U) == KIRA_PROF_OK, "rec with corrupt ring_head");
    TEST_ASSERT(prof->spans[0].ring_head < KIRA_PROF_RING_CAPACITY, "ring_head normalized");
    TEST_ASSERT(kira_prof_get_stats(prof, "sat.span", &st) == KIRA_PROF_OK, "stats with corrupt ring_count");
    TEST_ASSERT(st.window_count == KIRA_PROF_RING_CAPACITY, "window_count clamped");

    /* Corrupted span_count does not OOB */
    prof->span_count = 9999U;
    TEST_ASSERT(kira_prof_span_count(prof) == KIRA_PROF_MAX_SPANS, "span_count clamped");
    TEST_ASSERT(kira_prof_get_stats_at(prof, KIRA_PROF_MAX_SPANS, &st) == KIRA_PROF_ERR_NOTFOUND,
                "get_stats_at rejects OOB index");
    TEST_ASSERT(kira_prof_format_report(prof, buf, sizeof(buf)) > 0, "report safe with corrupt span_count");
    free(prof);
    return 0;
}

int main(void) {
    printf("Running KiraOS Scoped Latency Profiler tests...\n");
    RUN_TEST(test_init_and_invalid_args);
    RUN_TEST(test_monotonic_clock_progresses);
    RUN_TEST(test_single_sample_and_exact_percentiles);
    RUN_TEST(test_100_samples_exact_percentiles);
    RUN_TEST(test_ring_buffer_wraparound);
    RUN_TEST(test_scoped_timing_and_macro);
    RUN_TEST(test_max_spans_and_reset);
    RUN_TEST(test_report_formatting);
    RUN_TEST(test_adversarial_overflow_and_corrupted_indices);

    printf("\nResults: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
