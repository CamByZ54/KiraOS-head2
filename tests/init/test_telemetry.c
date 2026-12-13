#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_telemetry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static double abs_d(double x) {
    return x < 0.0 ? -x : x;
}

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_SIZE(actual, expected, msg) do { \
    size_t _a = (actual); \
    size_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %zu, expected %zu)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_U64(actual, expected, msg) do { \
    uint64_t _a = (actual); \
    uint64_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %llu, expected %llu)\n", \
                __FILE__, __LINE__, (msg), \
                (unsigned long long)_a, (unsigned long long)_e); \
    } \
} while (0)

#define EXPECT_NEAR(actual, expected, tol, msg) do { \
    double _a = (actual); \
    double _e = (expected); \
    if (abs_d(_a - _e) <= (tol)) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, expected %.6f +/- %.6f)\n", \
                __FILE__, __LINE__, (msg), _a, _e, (tol)); \
    } \
} while (0)

#define EXPECT_STREQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n  got:      [%s]\n  expected: [%s]\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

static char *read_entire_file(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);

    char *buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    size_t n = 0;
    if (sz > 0) {
        n = fread(buf, 1, (size_t)sz, fp);
    }
    buf[n] = '\0';
    fclose(fp);
    if (out_len != NULL) {
        *out_len = n;
    }
    return buf;
}

/* --------------------------------------------------------------------------
 * Test 1: Ring buffer lifecycle, wrap-around, and statistics
 * -------------------------------------------------------------------------- */
static void test_ring_buffer_and_stats(void) {
    kira_telem_frame_t storage[3];
    kira_telem_ring_t ring;

    EXPECT_EQ_INT(kira_telem_ring_init(NULL, storage, 3), KIRA_TELEM_ERR_INVALID,
                  "init rejects NULL ring");
    EXPECT_EQ_INT(kira_telem_ring_init(&ring, NULL, 3), KIRA_TELEM_ERR_INVALID,
                  "init rejects NULL storage");
    EXPECT_EQ_INT(kira_telem_ring_init(&ring, storage, 0), KIRA_TELEM_ERR_INVALID,
                  "init rejects zero capacity");

    EXPECT_EQ_INT(kira_telem_ring_init(&ring, storage, 3), KIRA_TELEM_OK,
                  "static ring init succeeds");
    EXPECT_EQ_SIZE(kira_telem_ring_capacity(&ring), 3, "ring capacity is 3");
    EXPECT_EQ_SIZE(kira_telem_ring_count(&ring), 0, "ring starts empty");

    kira_telem_frame_t f;
    EXPECT_EQ_INT(kira_telem_ring_latest(&ring, &f), KIRA_TELEM_ERR_EMPTY,
                  "latest on empty ring returns EMPTY");

    kira_telem_stats_t st;
    EXPECT_EQ_INT(kira_telem_ring_stats(&ring, &st), KIRA_TELEM_ERR_EMPTY,
                  "stats on empty ring returns EMPTY");

    /* Push 5 frames into capacity-3 ring -> oldest 2 overwritten */
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 1000, 10.0, 2048, 45.0, 60.0, 15000, "boot"),
                  KIRA_TELEM_OK, "record frame 1");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 2000, 25.5, 3072, 52.5, 59.5, 22000, "idle"),
                  KIRA_TELEM_OK, "record frame 2");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 3000, 50.0, 4096, 65.0, 120.0, 45000, "game"),
                  KIRA_TELEM_OK, "record frame 3");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 4000, 80.0, 6144, 72.5, 118.5, 65000, "game"),
                  KIRA_TELEM_OK, "record frame 4 (wrap 1)");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 5000, 95.0, 8192, 78.5, 91.5, 75000, "load"),
                  KIRA_TELEM_OK, "record frame 5 (wrap 2)");

    EXPECT_EQ_SIZE(kira_telem_ring_count(&ring), 3, "count capped at capacity 3");
    EXPECT_EQ_U64(kira_telem_ring_total(&ring), 5, "total recorded is 5");
    EXPECT_EQ_U64(kira_telem_ring_dropped(&ring), 2, "dropped count is 2");

    EXPECT_EQ_INT(kira_telem_ring_get(&ring, 0, &f), KIRA_TELEM_OK, "get index 0");
    EXPECT_EQ_U64(f.timestamp_ms, 3000, "oldest retained frame is ts=3000");
    EXPECT_STREQ(f.tag, "game", "oldest retained tag is game");

    EXPECT_EQ_INT(kira_telem_ring_latest(&ring, &f), KIRA_TELEM_OK, "get latest");
    EXPECT_EQ_U64(f.timestamp_ms, 5000, "latest frame is ts=5000");
    EXPECT_STREQ(f.tag, "load", "latest tag is load");

    EXPECT_EQ_INT(kira_telem_ring_get(&ring, 3, &f), KIRA_TELEM_ERR_OUT_OF_RANGE,
                  "index == count returns OUT_OF_RANGE");

    EXPECT_EQ_INT(kira_telem_ring_stats(&ring, &st), KIRA_TELEM_OK, "stats succeeds");
    EXPECT_EQ_SIZE(st.sample_count, 3, "stats sample_count == 3");
    EXPECT_EQ_U64(st.first_ts_ms, 3000, "stats first_ts_ms == 3000");
    EXPECT_EQ_U64(st.last_ts_ms, 5000, "stats last_ts_ms == 5000");
    EXPECT_NEAR(st.cpu_min, 50.0, 1e-6, "cpu_min == 50.0");
    EXPECT_NEAR(st.cpu_max, 95.0, 1e-6, "cpu_max == 95.0");
    EXPECT_NEAR(st.cpu_avg, 75.0, 1e-6, "cpu_avg == 75.0");
    EXPECT_EQ_U64(st.ram_min_mb, 4096, "ram_min == 4096");
    EXPECT_EQ_U64(st.ram_max_mb, 8192, "ram_max == 8192");
    EXPECT_NEAR(st.ram_avg_mb, 6144.0, 1e-6, "ram_avg == 6144.0");
    EXPECT_NEAR(st.gpu_temp_min_c, 65.0, 1e-6, "gpu_temp_min == 65.0");
    EXPECT_NEAR(st.gpu_temp_max_c, 78.5, 1e-6, "gpu_temp_max == 78.5");
    EXPECT_NEAR(st.gpu_temp_avg_c, 72.0, 1e-6, "gpu_temp_avg == 72.0");
    EXPECT_NEAR(st.fps_min, 91.5, 1e-6, "fps_min == 91.5");
    EXPECT_NEAR(st.fps_max, 120.0, 1e-6, "fps_max == 120.0");
    EXPECT_NEAR(st.fps_avg, 110.0, 1e-6, "fps_avg == 110.0");
    EXPECT_EQ_U64(st.power_min_mw, 45000, "power_min == 45000");
    EXPECT_EQ_U64(st.power_max_mw, 75000, "power_max == 75000");
    EXPECT_NEAR(st.power_avg_mw, 61666.666667, 1e-3, "power_avg == 61666.666667");

    /* Range query */
    kira_telem_frame_t range_out[2];
    size_t matched = 0;
    EXPECT_EQ_INT(kira_telem_ring_query_range(&ring, 3500, 4500, range_out, 2, &matched),
                  KIRA_TELEM_OK, "query_range [3500, 4500]");
    EXPECT_EQ_SIZE(matched, 1, "matched 1 frame in [3500, 4500]");
    EXPECT_EQ_U64(range_out[0].timestamp_ms, 4000, "matched frame ts=4000");

    /* Invalid range */
    EXPECT_EQ_INT(kira_telem_ring_query_range(&ring, 5000, 3000, range_out, 2, &matched),
                  KIRA_TELEM_ERR_INVALID, "query_range rejects start > end");

    /* Clear ring */
    EXPECT_EQ_INT(kira_telem_ring_clear(&ring), KIRA_TELEM_OK, "clear succeeds");
    EXPECT_EQ_SIZE(kira_telem_ring_count(&ring), 0, "count is 0 after clear");
    EXPECT_EQ_U64(kira_telem_ring_dropped(&ring), 0, "dropped is 0 after clear");
}

/* --------------------------------------------------------------------------
 * Test 2: Validation (NaN, Inf, negative values) & heap-backed ring
 * -------------------------------------------------------------------------- */
static void test_validation_and_heap_ring(void) {
    kira_telem_ring_t ring;
    EXPECT_EQ_INT(kira_telem_ring_create(&ring, 1), KIRA_TELEM_OK,
                  "heap create capacity 1 succeeds");

    volatile double zero = 0.0;
    double nan_val = zero / zero;
    double inf_val = 1.0 / zero;

    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, nan_val, 1024, 50.0, 60.0, 10000, "bad"),
                  KIRA_TELEM_ERR_INVALID, "rejects NaN cpu_pct");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, inf_val, 1024, 50.0, 60.0, 10000, "bad"),
                  KIRA_TELEM_ERR_INVALID, "rejects Inf cpu_pct");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, -1.0, 1024, 50.0, 60.0, 10000, "bad"),
                  KIRA_TELEM_ERR_INVALID, "rejects negative cpu_pct");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, 10.0, 1024, -300.0, 60.0, 10000, "bad"),
                  KIRA_TELEM_ERR_INVALID, "rejects below-absolute-zero gpu_temp_c");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, 10.0, 1024, 50.0, -5.0, 10000, "bad"),
                  KIRA_TELEM_ERR_INVALID, "rejects negative fps");

    /* Capacity-1 wrap-around */
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, 12.0, 512, -10.5, 30.0, 5000, "cryo"),
                  KIRA_TELEM_OK, "accepts negative Celsius above absolute zero");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 200, 22.0, 1024, 40.0, 60.0, 8000, "warm"),
                  KIRA_TELEM_OK, "capacity-1 overwrites cleanly");
    EXPECT_EQ_SIZE(kira_telem_ring_count(&ring), 1, "capacity-1 count == 1");
    EXPECT_EQ_U64(kira_telem_ring_dropped(&ring), 1, "capacity-1 dropped == 1");

    kira_telem_frame_t latest;
    EXPECT_EQ_INT(kira_telem_ring_latest(&ring, &latest), KIRA_TELEM_OK, "latest in cap-1");
    EXPECT_EQ_U64(latest.timestamp_ms, 200, "latest ts == 200");

    kira_telem_ring_destroy(&ring);
    EXPECT_EQ_SIZE(kira_telem_ring_capacity(&ring), 0, "destroy zeroes capacity");
}

/* --------------------------------------------------------------------------
 * Test 3: RFC 4180 CSV escaping & JSON string escaping + bounds checks
 * -------------------------------------------------------------------------- */
static void test_escaping_and_bounds(void) {
    char buf[128];
    size_t len = 0;

    /* Plain CSV field (no quotes needed) */
    EXPECT_EQ_INT(kira_telem_csv_escape_field("gaming", buf, sizeof(buf), &len),
                  KIRA_TELEM_OK, "plain CSV field");
    EXPECT_STREQ(buf, "gaming", "plain CSV unchanged");
    EXPECT_EQ_SIZE(len, 6, "plain CSV len == 6");

    /* CSV field with comma, quotes, and newline */
    const char *tricky_csv = "gpu, \"turbo\"\nmode";
    const char *expect_csv = "\"gpu, \"\"turbo\"\"\nmode\"";
    EXPECT_EQ_INT(kira_telem_csv_escape_field(tricky_csv, NULL, 0, &len),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "CSV size query returns BUFFER_TOO_SMALL");
    EXPECT_EQ_SIZE(len, strlen(expect_csv), "CSV size query matches exact length");

    /* Exact off-by-one buffer check */
    EXPECT_EQ_INT(kira_telem_csv_escape_field(tricky_csv, buf, len, &len),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "CSV buffer == len (no NUL room) fails");
    /* Exact fit buffer check */
    EXPECT_EQ_INT(kira_telem_csv_escape_field(tricky_csv, buf, len + 1, &len),
                  KIRA_TELEM_OK, "CSV buffer == len + 1 succeeds");
    EXPECT_STREQ(buf, expect_csv, "RFC 4180 CSV escaped string matches");

    /* JSON escaping: quotes, backslash, tab, newline, control char 0x07 */
    const char *tricky_json = "a\"b\\c\td\ne\x07";
    const char *expect_json = "a\\\"b\\\\c\\td\\ne\\u0007";
    EXPECT_EQ_INT(kira_telem_json_escape_string(tricky_json, NULL, 0, &len),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "JSON size query returns BUFFER_TOO_SMALL");
    EXPECT_EQ_SIZE(len, strlen(expect_json), "JSON size query matches exact length");
    EXPECT_EQ_INT(kira_telem_json_escape_string(tricky_json, buf, len, &len),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "JSON buffer == len fails");
    EXPECT_EQ_INT(kira_telem_json_escape_string(tricky_json, buf, len + 1, &len),
                  KIRA_TELEM_OK, "JSON buffer == len + 1 succeeds");
    EXPECT_STREQ(buf, expect_json, "JSON escaped string matches");
}

/* --------------------------------------------------------------------------
 * Test 4: CSV & JSONL string export + exact bounds & filtering
 * -------------------------------------------------------------------------- */
static void test_string_exports(void) {
    kira_telem_ring_t ring;
    EXPECT_EQ_INT(kira_telem_ring_create(&ring, 8), KIRA_TELEM_OK, "create ring");

    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 1700000000000ULL, 12.34, 4096, 55.50, 60.00, 18500, "idle"),
                  KIRA_TELEM_OK, "record 1");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 1700000001000ULL, 87.65, 8192, 74.25, 144.00, 62300, "render, \"4K\""),
                  KIRA_TELEM_OK, "record 2");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 1700000002000ULL, 33.33, 5120, 61.00, 120.50, 31000, ""),
                  KIRA_TELEM_OK, "record 3 (empty tag)");

    const char *expected_csv =
        "timestamp_ms,cpu_pct,ram_used_mb,gpu_temp_c,fps,power_mw,tag\r\n"
        "1700000000000,12.34,4096,55.50,60.00,18500,idle\r\n"
        "1700000001000,87.65,8192,74.25,144.00,62300,\"render, \"\"4K\"\"\"\r\n"
        "1700000002000,33.33,5120,61.00,120.50,31000,\r\n";

    size_t req = 0;
    EXPECT_EQ_INT(kira_telem_export_csv_string(&ring, NULL, NULL, 0, &req),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "CSV two-pass size query");
    EXPECT_EQ_SIZE(req, strlen(expected_csv), "CSV required size exact");

    char *csv_buf = (char *)malloc(req + 1);
    EXPECT_TRUE(csv_buf != NULL, "malloc csv_buf");

    /* Test tight truncation boundary */
    EXPECT_EQ_INT(kira_telem_export_csv_string(&ring, NULL, csv_buf, req, &req),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "CSV exact off-by-one fails safely");
    EXPECT_EQ_INT(kira_telem_export_csv_string(&ring, NULL, csv_buf, req + 1, &req),
                  KIRA_TELEM_OK, "CSV exact-fit succeeds");
    EXPECT_STREQ(csv_buf, expected_csv, "CSV output matches RFC 4180 exactly");
    free(csv_buf);

    /* CSV without header, LF endings, no tag, time-filtered */
    kira_telem_csv_opts_t copts;
    kira_telem_csv_opts_default(&copts);
    copts.include_header = false;
    copts.use_crlf = false;
    copts.include_tag = false;
    copts.start_ts_ms = 1700000001000ULL;
    copts.end_ts_ms = 1700000001000ULL;

    char small_buf[256];
    EXPECT_EQ_INT(kira_telem_export_csv_string(&ring, &copts, small_buf, sizeof(small_buf), &req),
                  KIRA_TELEM_OK, "filtered CSV export succeeds");
    EXPECT_STREQ(small_buf, "1700000001000,87.65,8192,74.25,144.00,62300\n",
                 "filtered LF no-tag CSV exact");

    /* JSONL default export */
    const char *expected_jsonl =
        "{\"timestamp_ms\":1700000000000,\"cpu_pct\":12.34,\"ram_used_mb\":4096,\"gpu_temp_c\":55.50,\"fps\":60.00,\"power_mw\":18500,\"tag\":\"idle\"}\n"
        "{\"timestamp_ms\":1700000001000,\"cpu_pct\":87.65,\"ram_used_mb\":8192,\"gpu_temp_c\":74.25,\"fps\":144.00,\"power_mw\":62300,\"tag\":\"render, \\\"4K\\\"\"}\n"
        "{\"timestamp_ms\":1700000002000,\"cpu_pct\":33.33,\"ram_used_mb\":5120,\"gpu_temp_c\":61.00,\"fps\":120.50,\"power_mw\":31000,\"tag\":\"\"}\n";

    EXPECT_EQ_INT(kira_telem_export_jsonl_string(&ring, NULL, NULL, 0, &req),
                  KIRA_TELEM_ERR_BUFFER_TOO_SMALL, "JSONL two-pass size query");
    EXPECT_EQ_SIZE(req, strlen(expected_jsonl), "JSONL required size exact");

    char *jsonl_buf = (char *)malloc(req + 1);
    EXPECT_TRUE(jsonl_buf != NULL, "malloc jsonl_buf");
    EXPECT_EQ_INT(kira_telem_export_jsonl_string(&ring, NULL, jsonl_buf, req + 1, &req),
                  KIRA_TELEM_OK, "JSONL exact-fit succeeds");
    EXPECT_STREQ(jsonl_buf, expected_jsonl, "JSONL output matches RFC 8259 exactly");
    free(jsonl_buf);

    /* JSONL with omit_empty_tag = true */
    kira_telem_jsonl_opts_t jopts;
    kira_telem_jsonl_opts_default(&jopts);
    jopts.omit_empty_tag = true;
    jopts.start_ts_ms = 1700000002000ULL;

    EXPECT_EQ_INT(kira_telem_export_jsonl_string(&ring, &jopts, small_buf, sizeof(small_buf), &req),
                  KIRA_TELEM_OK, "JSONL omit_empty_tag succeeds");
    EXPECT_STREQ(small_buf,
                 "{\"timestamp_ms\":1700000002000,\"cpu_pct\":33.33,\"ram_used_mb\":5120,\"gpu_temp_c\":61.00,\"fps\":120.50,\"power_mw\":31000}\n",
                 "JSONL omits empty tag key cleanly");

    kira_telem_ring_destroy(&ring);
}

/* --------------------------------------------------------------------------
 * Test 5: File exports (CSV & JSONL) and I/O error handling
 * -------------------------------------------------------------------------- */
static void test_file_exports(void) {
    kira_telem_ring_t ring;
    EXPECT_EQ_INT(kira_telem_ring_create(&ring, 4), KIRA_TELEM_OK, "create ring for file export");

    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 100, 42.5, 2048, 60.0, 90.0, 25000, "scene\t1"),
                  KIRA_TELEM_OK, "record file frame 1");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 200, 55.0, 2560, 63.5, 88.0, 28500, "scene,2"),
                  KIRA_TELEM_OK, "record file frame 2");

    const char *csv_path = "/tmp/kira_test_telemetry.csv";
    const char *jsonl_path = "/tmp/kira_test_telemetry.jsonl";

    EXPECT_EQ_INT(kira_telem_export_csv_file(&ring, NULL, csv_path),
                  KIRA_TELEM_OK, "export CSV file succeeds");
    EXPECT_EQ_INT(kira_telem_export_jsonl_file(&ring, NULL, jsonl_path),
                  KIRA_TELEM_OK, "export JSONL file succeeds");

    /* Verify strict 0600 permissions on exported files */
    struct stat st;
    EXPECT_EQ_INT(lstat(csv_path, &st), 0, "lstat exported CSV file");
    EXPECT_EQ_INT((int)(st.st_mode & 0777), 0600, "exported CSV file has mode 0600");
    EXPECT_EQ_INT(lstat(jsonl_path, &st), 0, "lstat exported JSONL file");
    EXPECT_EQ_INT((int)(st.st_mode & 0777), 0600, "exported JSONL file has mode 0600");

    /* Verify file contents match string exports byte-for-byte */
    char expected[1024];
    size_t exp_len = 0;
    EXPECT_EQ_INT(kira_telem_export_csv_string(&ring, NULL, expected, sizeof(expected), &exp_len),
                  KIRA_TELEM_OK, "CSV string reference");

    size_t file_len = 0;
    char *file_data = read_entire_file(csv_path, &file_len);
    EXPECT_TRUE(file_data != NULL, "read back CSV file");
    if (file_data != NULL) {
        EXPECT_EQ_SIZE(file_len, exp_len, "CSV file byte length matches");
        EXPECT_STREQ(file_data, expected, "CSV file content matches byte-for-byte");
        free(file_data);
    }

    EXPECT_EQ_INT(kira_telem_export_jsonl_string(&ring, NULL, expected, sizeof(expected), &exp_len),
                  KIRA_TELEM_OK, "JSONL string reference");
    file_data = read_entire_file(jsonl_path, &file_len);
    EXPECT_TRUE(file_data != NULL, "read back JSONL file");
    if (file_data != NULL) {
        EXPECT_EQ_SIZE(file_len, exp_len, "JSONL file byte length matches");
        EXPECT_STREQ(file_data, expected, "JSONL file content matches byte-for-byte");
        free(file_data);
    }

    /* Clean up temp files */
    (void)remove(csv_path);
    (void)remove(jsonl_path);

    /* Error cases */
    EXPECT_EQ_INT(kira_telem_export_csv_file(&ring, NULL, "/nonexistent_kira_dir_xyz/out.csv"),
                  KIRA_TELEM_ERR_IO, "CSV export to bad directory returns ERR_IO");
    EXPECT_EQ_INT(kira_telem_export_jsonl_file(&ring, NULL, ""),
                  KIRA_TELEM_ERR_INVALID, "JSONL export to empty path returns ERR_INVALID");

    EXPECT_STREQ(kira_telem_err_str(KIRA_TELEM_OK), "OK", "err_str OK");
    EXPECT_STREQ(kira_telem_err_str(KIRA_TELEM_ERR_BUFFER_TOO_SMALL),
                 "output buffer too small", "err_str BUFFER_TOO_SMALL");

    kira_telem_ring_destroy(&ring);
}

/* --------------------------------------------------------------------------
 * Test 6: Symlink rejection on atomic 0600 export
 * -------------------------------------------------------------------------- */
static void test_export_symlink_rejection(void) {
    kira_telem_ring_t ring;
    EXPECT_EQ_INT(kira_telem_ring_create(&ring, 2), KIRA_TELEM_OK, "create ring for symlink test");
    EXPECT_EQ_INT(kira_telem_ring_record(&ring, 500, 10.0, 1024, 45.0, 60.0, 12000, "safe"),
                  KIRA_TELEM_OK, "record frame for symlink test");

    const char *victim_path = "./build/kira_telem_symlink_victim.txt";
    const char *link_path = "./build/kira_telem_symlink_target.csv";
    (void)unlink(link_path);
    (void)unlink(victim_path);

    FILE *fp = fopen(victim_path, "wb");
    EXPECT_TRUE(fp != NULL, "create victim file");
    if (fp != NULL) {
        fputs("DO_NOT_OVERWRITE", fp);
        fclose(fp);
    }

    EXPECT_EQ_INT(symlink(victim_path, link_path), 0, "create symlink at export path");

    EXPECT_EQ_INT(kira_telem_export_csv_file(&ring, NULL, link_path),
                  KIRA_TELEM_ERR_IO, "CSV export rejects pre-existing symlink");
    EXPECT_EQ_INT(kira_telem_export_jsonl_file(&ring, NULL, link_path),
                  KIRA_TELEM_ERR_IO, "JSONL export rejects pre-existing symlink");

    /* Verify victim file is untouched and symlink still points to it */
    struct stat st;
    EXPECT_EQ_INT(lstat(link_path, &st), 0, "symlink still exists");
    EXPECT_TRUE(S_ISLNK(st.st_mode), "path is still a symlink");

    char *victim_data = read_entire_file(victim_path, NULL);
    EXPECT_TRUE(victim_data != NULL, "read victim file");
    if (victim_data != NULL) {
        EXPECT_STREQ(victim_data, "DO_NOT_OVERWRITE", "victim file untouched");
        free(victim_data);
    }

    (void)unlink(link_path);
    (void)unlink(victim_path);
    kira_telem_ring_destroy(&ring);
}

/* --------------------------------------------------------------------------
 * Test 7: Bounded frame->tag formatting without NUL terminator
 * -------------------------------------------------------------------------- */
static void test_bounded_unterminated_tag(void) {
    struct {
        kira_telem_frame_t frame;
        char sentinel[16];
    } box;

    memset(&box, 0, sizeof(box));
    box.frame.timestamp_ms = 999;
    box.frame.cpu_pct = 25.0;
    box.frame.ram_used_mb = 2048;
    box.frame.gpu_temp_c = 50.0;
    box.frame.fps = 60.0;
    box.frame.power_mw = 20000;
    /* Fill entire tag buffer with non-NUL bytes and put sentinel right after */
    memset(box.frame.tag, 'X', KIRA_TELEM_TAG_MAX);
    memcpy(box.sentinel, "SENTINEL_LEAK!!", 16);

    char expected_tag[KIRA_TELEM_TAG_MAX + 1];
    memset(expected_tag, 'X', KIRA_TELEM_TAG_MAX);
    expected_tag[KIRA_TELEM_TAG_MAX] = '\0';

    char out[512];
    size_t out_len = 0;

    EXPECT_EQ_INT(kira_telem_format_frame_csv(&box.frame, false, true, out, sizeof(out), &out_len),
                  KIRA_TELEM_OK, "format_frame_csv handles unterminated tag");
    char expected_csv[256];
    snprintf(expected_csv, sizeof(expected_csv),
             "999,25.00,2048,50.00,60.00,20000,%s\n", expected_tag);
    EXPECT_STREQ(out, expected_csv, "CSV row tag bounded to KIRA_TELEM_TAG_MAX");
    EXPECT_TRUE(strstr(out, "SENTINEL") == NULL, "CSV row does not leak sentinel bytes");

    EXPECT_EQ_INT(kira_telem_format_frame_jsonl(&box.frame, true, false, out, sizeof(out), &out_len),
                  KIRA_TELEM_OK, "format_frame_jsonl handles unterminated tag");
    char expected_jsonl[320];
    snprintf(expected_jsonl, sizeof(expected_jsonl),
             "{\"timestamp_ms\":999,\"cpu_pct\":25.00,\"ram_used_mb\":2048,"
             "\"gpu_temp_c\":50.00,\"fps\":60.00,\"power_mw\":20000,\"tag\":\"%s\"}\n",
             expected_tag);
    EXPECT_STREQ(out, expected_jsonl, "JSONL row tag bounded to KIRA_TELEM_TAG_MAX");
    EXPECT_TRUE(strstr(out, "SENTINEL") == NULL, "JSONL row does not leak sentinel bytes");
}

/* --------------------------------------------------------------------------
 * Test 8: Rotating 2-file 0600 JSONL audit ring
 * -------------------------------------------------------------------------- */
static void test_audit_append_jsonl_rotation(void) {
    const char *base = "./build/kira_telem_audit_ring.jsonl";
    const char *rot1 = "./build/kira_telem_audit_ring.jsonl.1";
    const char *rot2 = "./build/kira_telem_audit_ring.jsonl.2";

    (void)unlink(base);
    (void)unlink(rot1);
    (void)unlink(rot2);

    /* Invalid arguments */
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(NULL, 64, "{\"a\":1}"),
                  KIRA_TELEM_ERR_INVALID, "audit rejects NULL path");
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl("", 64, "{\"a\":1}"),
                  KIRA_TELEM_ERR_INVALID, "audit rejects empty path");
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(base, 0, "{\"a\":1}"),
                  KIRA_TELEM_ERR_INVALID, "audit rejects zero max_bytes");
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(base, 64, NULL),
                  KIRA_TELEM_ERR_INVALID, "audit rejects NULL json_line");
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(base, 64, ""),
                  KIRA_TELEM_ERR_INVALID, "audit rejects empty json_line");

    /* Line 1 (24 bytes + '\n' = 25 bytes) fits within max_bytes=40 */
    const char *line1 = "{\"seq\":1,\"ev\":\"boot_ok\"}";
    const char *line2 = "{\"seq\":2,\"ev\":\"auth_ok\"}\n";
    const char *line3 = "{\"seq\":3,\"ev\":\"sync_ok\"}";

    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(base, 40, line1),
                  KIRA_TELEM_OK, "audit append line 1");

    struct stat st;
    EXPECT_EQ_INT(lstat(base, &st), 0, "base audit file exists");
    EXPECT_EQ_INT((int)(st.st_mode & 0777), 0600, "base audit file has mode 0600");
    EXPECT_TRUE(lstat(rot1, &st) != 0, "no .1 file before rotation");

    char *data = read_entire_file(base, NULL);
    EXPECT_STREQ(data, "{\"seq\":1,\"ev\":\"boot_ok\"}\n", "line 1 newline-terminated");
    free(data);

    /* Line 2 (25 bytes): 25 + 25 = 50 > 40 -> rotates line 1 to .1, writes line 2 to base */
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(base, 40, line2),
                  KIRA_TELEM_OK, "audit append line 2 triggers rotation 1");

    EXPECT_EQ_INT(lstat(base, &st), 0, "base exists after rotation 1");
    EXPECT_EQ_INT((int)(st.st_mode & 0777), 0600, "base mode is 0600 after rotation 1");
    EXPECT_EQ_INT(lstat(rot1, &st), 0, ".1 exists after rotation 1");
    EXPECT_EQ_INT((int)(st.st_mode & 0777), 0600, ".1 mode is 0600 after rotation 1");

    data = read_entire_file(base, NULL);
    EXPECT_STREQ(data, "{\"seq\":2,\"ev\":\"auth_ok\"}\n", "base holds line 2 (no double newline)");
    free(data);
    data = read_entire_file(rot1, NULL);
    EXPECT_STREQ(data, "{\"seq\":1,\"ev\":\"boot_ok\"}\n", ".1 holds line 1");
    free(data);

    /* Line 3 (25 bytes): rotates line 2 to .1 (overwriting line 1), writes line 3 to base */
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(base, 40, line3),
                  KIRA_TELEM_OK, "audit append line 3 triggers rotation 2");

    EXPECT_TRUE(lstat(rot2, &st) != 0, "no .2 file created (capped 2-file ring)");
    data = read_entire_file(base, NULL);
    EXPECT_STREQ(data, "{\"seq\":3,\"ev\":\"sync_ok\"}\n", "base holds line 3");
    free(data);
    data = read_entire_file(rot1, NULL);
    EXPECT_STREQ(data, "{\"seq\":2,\"ev\":\"auth_ok\"}\n", ".1 holds line 2");
    free(data);

    /* Symlink rejection on audit path */
    const char *sym_audit = "./build/kira_telem_audit_sym.jsonl";
    (void)unlink(sym_audit);
    EXPECT_EQ_INT(symlink(base, sym_audit), 0, "create audit symlink");
    EXPECT_EQ_INT(kira_telem_audit_append_jsonl(sym_audit, 64, line1),
                  KIRA_TELEM_ERR_IO, "audit append rejects symlink path");
    (void)unlink(sym_audit);

    (void)unlink(base);
    (void)unlink(rot1);
    (void)unlink(rot2);
}

int main(void) {
    test_ring_buffer_and_stats();
    test_validation_and_heap_ring();
    test_escaping_and_bounds();
    test_string_exports();
    test_file_exports();
    test_export_symlink_rejection();
    test_bounded_unterminated_tag();
    test_audit_append_jsonl_rotation();

    printf("kira_telemetry tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
