/*
 * test_log.c — Unit & integration tests for KiraOS v0.7.0 kira-journal
 *
 * Verifies:
 *  - Initialization, severity string/parsing helpers, and invalid argument guards
 *  - Fixed-capacity ring buffer wrap-around (256 entries) and drop accounting
 *  - Monotonic timestamps (CLOCK_MONOTONIC) non-decreasing ordering
 *  - Message sanitization (CR/LF normalization) and default tag fallback
 *  - Ingestion min_level filtering and stats accounting
 *  - Chronological query/filter by min_level, subsystem tag, timestamp, and seq
 *  - Formatted dump to file and size-based rotation (with /tmp cleanup)
 */
#define _POSIX_C_SOURCE 200809L

#include "kira_log.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static size_t file_size_bytes(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) {
        return 0u;
    }
    return (size_t)st.st_size;
}

static void cleanup_log_files(const char *base_path, unsigned int max_rotations) {
    unlink(base_path);
    char buf[512];
    for (unsigned int i = 1u; i <= max_rotations + 2u; ++i) {
        snprintf(buf, sizeof(buf), "%s.%u", base_path, i);
        unlink(buf);
    }
}

static void test_levels_and_validation(void) {
    assert(strcmp(kira_log_level_str(KIRA_LOG_DEBUG), "DEBUG") == 0);
    assert(strcmp(kira_log_level_str(KIRA_LOG_INFO),  "INFO")  == 0);
    assert(strcmp(kira_log_level_str(KIRA_LOG_WARN),  "WARN")  == 0);
    assert(strcmp(kira_log_level_str(KIRA_LOG_ERROR), "ERROR") == 0);
    assert(strcmp(kira_log_level_str((kira_log_level_t)99), "UNKNOWN") == 0);

    kira_log_level_t lvl = KIRA_LOG_DEBUG;
    assert(kira_log_parse_level("debug", &lvl) == 0 && lvl == KIRA_LOG_DEBUG);
    assert(kira_log_parse_level("INFO", &lvl)  == 0 && lvl == KIRA_LOG_INFO);
    assert(kira_log_parse_level("Warn", &lvl)  == 0 && lvl == KIRA_LOG_WARN);
    assert(kira_log_parse_level("warning", &lvl) == 0 && lvl == KIRA_LOG_WARN);
    assert(kira_log_parse_level("err", &lvl)   == 0 && lvl == KIRA_LOG_ERROR);
    assert(kira_log_parse_level("ERROR", &lvl) == 0 && lvl == KIRA_LOG_ERROR);
    assert(kira_log_parse_level("fatal", &lvl) == -EINVAL);
    assert(kira_log_parse_level(NULL, &lvl)    == -EINVAL);
    assert(kira_log_parse_level("INFO", NULL)  == -EINVAL);

    kira_log_t log;
    kira_log_init(&log);
    assert(kira_log_count(&log) == 0u);
    assert(kira_log_get(&log, 0u) == NULL);
    assert(kira_log_get_min_level(&log) == KIRA_LOG_DEBUG);

    assert(kira_log_write(NULL, KIRA_LOG_INFO, "init", "hi") == -EINVAL);
    assert(kira_log_write(&log, (kira_log_level_t)42, "init", "hi") == -EINVAL);
    assert(kira_log_write(&log, KIRA_LOG_INFO, "init", NULL) == -EINVAL);
    assert(kira_log_set_min_level(&log, (kira_log_level_t)-1) == -EINVAL);
    assert(kira_log_set_min_level(NULL, KIRA_LOG_INFO) == -EINVAL);

    printf("[PASS] test_levels_and_validation\n");
}

static void test_basic_logging_and_monotonic_time(void) {
    kira_log_t log;
    kira_log_init(&log);

    assert(KIRA_LOG_D(&log, "init", "boot stage %d", 1) == 1);
    assert(KIRA_LOG_I(&log, "wm", "compositor online (%dx%d)", 1920, 1080) == 1);
    assert(KIRA_LOG_W(&log, NULL, "fallback\ntag\r\nmultiline") == 1);
    assert(KIRA_LOG_E(&log, "net", "dhcp timeout") == 1);

    assert(kira_log_count(&log) == 4u);

    const kira_log_entry_t *e0 = kira_log_get(&log, 0u);
    const kira_log_entry_t *e1 = kira_log_get(&log, 1u);
    const kira_log_entry_t *e2 = kira_log_get(&log, 2u);
    const kira_log_entry_t *e3 = kira_log_get(&log, 3u);

    assert(e0 != NULL && e1 != NULL && e2 != NULL && e3 != NULL);
    assert(e0->seq == 1u && e1->seq == 2u && e2->seq == 3u && e3->seq == 4u);
    assert(e0->mono_ns > 0u);
    assert(e0->mono_ns <= e1->mono_ns);
    assert(e1->mono_ns <= e2->mono_ns);
    assert(e2->mono_ns <= e3->mono_ns);

    assert(strcmp(e0->tag, "init") == 0);
    assert(strcmp(e0->message, "boot stage 1") == 0);
    assert(strcmp(e1->tag, "wm") == 0);
    assert(strcmp(e1->message, "compositor online (1920x1080)") == 0);
    assert(strcmp(e2->tag, "core") == 0);
    assert(strchr(e2->message, '\n') == NULL);
    assert(strchr(e2->message, '\r') == NULL);
    assert(strcmp(e3->tag, "net") == 0);
    assert(e3->level == KIRA_LOG_ERROR);

    char line[KIRA_LOG_LINE_MAX];
    int len = kira_log_format_entry(e1, line, sizeof(line));
    assert(len > 0);
    assert(strstr(line, "#000002") != NULL);
    assert(strstr(line, "[INFO ]") != NULL);
    assert(strstr(line, "[wm]") != NULL);
    assert(strstr(line, "compositor online (1920x1080)") != NULL);

    printf("[PASS] test_basic_logging_and_monotonic_time\n");
}

static void test_ring_wraparound_and_stats(void) {
    kira_log_t log;
    kira_log_init(&log);

    const size_t total_writes = KIRA_LOG_RING_CAPACITY + 75u;
    for (size_t i = 0u; i < total_writes; ++i) {
        kira_log_level_t lvl = (kira_log_level_t)(i % 4u);
        int rc = kira_log_write(&log, lvl, "ring", "entry-%zu", i + 1u);
        assert(rc == 1);
    }

    assert(kira_log_count(&log) == KIRA_LOG_RING_CAPACITY);

    const kira_log_entry_t *oldest = kira_log_get(&log, 0u);
    const kira_log_entry_t *newest = kira_log_get(&log, KIRA_LOG_RING_CAPACITY - 1u);
    assert(oldest != NULL && newest != NULL);
    assert(oldest->seq == 76u);
    assert(newest->seq == total_writes);
    assert(strcmp(oldest->message, "entry-76") == 0);
    assert(strcmp(newest->message, "entry-331") == 0);

    kira_log_stats_t stats;
    assert(kira_log_get_stats(&log, &stats) == 0);
    assert(stats.capacity == KIRA_LOG_RING_CAPACITY);
    assert(stats.count == KIRA_LOG_RING_CAPACITY);
    assert(stats.total_logged == total_writes);
    assert(stats.total_dropped == 75u);
    assert(stats.total_filtered == 0u);
    assert(stats.active_by_level[KIRA_LOG_DEBUG] == 64u);
    assert(stats.active_by_level[KIRA_LOG_INFO]  == 64u);
    assert(stats.active_by_level[KIRA_LOG_WARN]  == 64u);
    assert(stats.active_by_level[KIRA_LOG_ERROR] == 64u);

    kira_log_clear(&log);
    assert(kira_log_count(&log) == 0u);
    assert(KIRA_LOG_I(&log, "ring", "after-clear") == 1);
    assert(kira_log_get(&log, 0u)->seq == total_writes + 1u);

    printf("[PASS] test_ring_wraparound_and_stats\n");
}

static void test_ingestion_and_query_filters(void) {
    kira_log_t log;
    kira_log_init(&log);

    assert(kira_log_set_min_level(&log, KIRA_LOG_INFO) == 0);
    assert(KIRA_LOG_D(&log, "audio", "ignored debug") == 0);
    assert(KIRA_LOG_I(&log, "audio", "alsa init") == 1);
    assert(KIRA_LOG_W(&log, "audio", "buffer underrun") == 1);
    assert(KIRA_LOG_I(&log, "net",   "eth0 link up") == 1);
    assert(KIRA_LOG_E(&log, "net",   "dns unreachable") == 1);
    assert(KIRA_LOG_W(&log, "wm",    "frame drop") == 1);

    kira_log_stats_t stats;
    assert(kira_log_get_stats(&log, &stats) == 0);
    assert(stats.total_filtered == 1u);
    assert(stats.total_logged == 5u);

    /* Count-only query for WARN and above */
    kira_log_filter_t f_warn = {
        .min_level = KIRA_LOG_WARN,
        .tag       = NULL,
        .since_mono_ns = 0u,
        .since_seq = 0u
    };
    assert(kira_log_query(&log, &f_warn, NULL, 0u) == 3u);

    kira_log_entry_t results[8];
    size_t n = kira_log_query(&log, &f_warn, results, 8u);
    assert(n == 3u);
    assert(strcmp(results[0].tag, "audio") == 0 && results[0].level == KIRA_LOG_WARN);
    assert(strcmp(results[1].tag, "net")   == 0 && results[1].level == KIRA_LOG_ERROR);
    assert(strcmp(results[2].tag, "wm")    == 0 && results[2].level == KIRA_LOG_WARN);

    /* Filter by subsystem tag + min level */
    kira_log_filter_t f_net_err = {
        .min_level = KIRA_LOG_ERROR,
        .tag       = "net",
        .since_mono_ns = 0u,
        .since_seq = 0u
    };
    n = kira_log_query(&log, &f_net_err, results, 8u);
    assert(n == 1u);
    assert(strcmp(results[0].message, "dns unreachable") == 0);

    /* Filter by since_seq */
    kira_log_filter_t f_seq = {
        .min_level = KIRA_LOG_DEBUG,
        .tag       = NULL,
        .since_mono_ns = 0u,
        .since_seq = 4u
    };
    n = kira_log_query(&log, &f_seq, results, 8u);
    assert(n == 2u);
    assert(results[0].seq == 4u);
    assert(results[1].seq == 5u);

    /* Bounded output buffer returns total matches while clamping copies */
    kira_log_entry_t single[1];
    n = kira_log_query(&log, NULL, single, 1u);
    assert(n == 5u);
    assert(single[0].seq == 1u);

    printf("[PASS] test_ingestion_and_query_filters\n");
}

static void test_dump_and_rotation(void) {
    kira_log_t log;
    kira_log_init(&log);

    char base_path[256];
    snprintf(base_path, sizeof(base_path), "/tmp/kira_journal_test_%ld.log", (long)getpid());
    cleanup_log_files(base_path, 4u);

    for (int i = 0; i < 40; ++i) {
        kira_log_level_t lvl = (i % 5 == 0) ? KIRA_LOG_ERROR : KIRA_LOG_INFO;
        const char *tag = (i % 2 == 0) ? "svc" : "fs";
        assert(kira_log_write(&log, lvl, tag,
                              "structured journal payload number %03d", i + 1) == 1);
    }

    /* Small threshold (512 bytes) with max_rotations = 3 forces multiple rotations */
    const size_t max_bytes = 512u;
    const unsigned int max_rot = 3u;
    int written = kira_log_dump_file(&log, base_path, NULL, max_bytes, max_rot);
    assert(written == 40);

    char r1[300], r2[300], r3[300], r4[300];
    snprintf(r1, sizeof(r1), "%s.1", base_path);
    snprintf(r2, sizeof(r2), "%s.2", base_path);
    snprintf(r3, sizeof(r3), "%s.3", base_path);
    snprintf(r4, sizeof(r4), "%s.4", base_path);

    assert(file_exists(base_path));
    assert(file_exists(r1));
    assert(file_exists(r2));
    assert(file_exists(r3));
    assert(!file_exists(r4));

    assert(file_size_bytes(base_path) > 0u && file_size_bytes(base_path) <= max_bytes);
    assert(file_size_bytes(r1) > 0u && file_size_bytes(r1) <= max_bytes);
    assert(file_size_bytes(r2) > 0u && file_size_bytes(r2) <= max_bytes);
    assert(file_size_bytes(r3) > 0u && file_size_bytes(r3) <= max_bytes);

    /* Verify filtered dump writes only matching ERROR entries */
    cleanup_log_files(base_path, 4u);
    kira_log_filter_t f_err = {
        .min_level = KIRA_LOG_ERROR,
        .tag       = NULL,
        .since_mono_ns = 0u,
        .since_seq = 0u
    };
    written = kira_log_dump_file(&log, base_path, &f_err, 0u, 0u);
    assert(written == 8);
    assert(file_exists(base_path));
    assert(!file_exists(r1));

    /* Verify in-place truncation mode (max_rotations == 0, small max_bytes) */
    cleanup_log_files(base_path, 4u);
    written = kira_log_dump_file(&log, base_path, NULL, 256u, 0u);
    assert(written == 40);
    assert(file_exists(base_path));
    assert(file_size_bytes(base_path) > 0u && file_size_bytes(base_path) <= 256u);
    assert(!file_exists(r1));

    cleanup_log_files(base_path, 4u);
    assert(!file_exists(base_path));

    printf("[PASS] test_dump_and_rotation\n");
}

int main(void) {
    test_levels_and_validation();
    test_basic_logging_and_monotonic_time();
    test_ring_wraparound_and_stats();
    test_ingestion_and_query_filters();
    test_dump_and_rotation();

    printf("ALL kira-journal TESTS PASSED (5/5)\n");
    return 0;
}
