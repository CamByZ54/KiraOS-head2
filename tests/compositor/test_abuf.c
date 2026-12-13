/*
 * KiraOS v0.1.0-alpha Low-Latency PCM Audio Ring Buffer & Xrun Monitor Test Suite
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_abuf.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

static int approx_eq(double a, double b, double eps) {
    double diff = a - b;
    if (diff < 0.0) {
        diff = -diff;
    }
    return diff <= eps;
}

static void test_init_and_validation(void) {
    kira_abuf_t rb;
    int16_t     storage[64 * 2];

    check_cond("power_of_two rejects 0", !kira_abuf_is_power_of_two(0U));
    check_cond("power_of_two accepts 2, 16, 1024",
               kira_abuf_is_power_of_two(2U) &&
               kira_abuf_is_power_of_two(16U) &&
               kira_abuf_is_power_of_two(1024U));
    check_cond("power_of_two rejects 3, 48, 100",
               !kira_abuf_is_power_of_two(3U) &&
               !kira_abuf_is_power_of_two(48U) &&
               !kira_abuf_is_power_of_two(100U));

    check_cond("init rejects NULL rb",
               kira_abuf_init(NULL, storage, 64U, 2U, 48000U) == KIRA_ABUF_ERR_ARGS);
    check_cond("init rejects NULL storage",
               kira_abuf_init(&rb, NULL, 64U, 2U, 48000U) == KIRA_ABUF_ERR_ARGS);
    check_cond("init rejects 0 channels",
               kira_abuf_init(&rb, storage, 64U, 0U, 48000U) == KIRA_ABUF_ERR_ARGS);
    check_cond("init rejects >8 channels",
               kira_abuf_init(&rb, storage, 64U, 9U, 48000U) == KIRA_ABUF_ERR_ARGS);
    check_cond("init rejects non-power-of-two capacity (48)",
               kira_abuf_init(&rb, storage, 48U, 2U, 48000U) == KIRA_ABUF_ERR_CAPACITY);
    check_cond("init rejects capacity 1",
               kira_abuf_init(&rb, storage, 1U, 2U, 48000U) == KIRA_ABUF_ERR_CAPACITY);

    check_cond("init succeeds for 64-frame stereo @ 48kHz",
               kira_abuf_init(&rb, storage, 64U, 2U, 48000U) == KIRA_ABUF_OK);
    check_cond("initial state is empty with full write space",
               kira_abuf_is_empty(&rb) &&
               !kira_abuf_is_full(&rb) &&
               kira_abuf_capacity_frames(&rb) == 64U &&
               kira_abuf_available_read(&rb) == 0U &&
               kira_abuf_available_write(&rb) == 64U);
    check_cond("initial fill level is 0.0% and 0 permille",
               approx_eq(kira_abuf_fill_percent(&rb), 0.0, 1e-9) &&
               kira_abuf_fill_permille(&rb) == 0U &&
               kira_abuf_buffered_us(&rb) == 0U);
}

static void test_wraparound_read_write_and_peek(void) {
    kira_abuf_t rb;
    int16_t     storage[8 * 2]; /* 8 stereo frames */
    int16_t     in[6 * 2];
    int16_t     out[6 * 2];
    int16_t     peek_buf[6 * 2];

    check_cond("wrap test init (8 stereo frames)",
               kira_abuf_init(&rb, storage, 8U, 2U, 48000U) == KIRA_ABUF_OK);

    /* Phase 1: Write 6 frames (indices 0..5), read 5 frames (indices 0..4) */
    for (int i = 0; i < 6; i++) {
        in[i * 2]     = (int16_t)(1000 + i * 10);
        in[i * 2 + 1] = (int16_t)(-1000 - i * 10);
    }
    check_cond("write 6 frames succeeds", kira_abuf_write(&rb, in, 6U) == 6U);
    check_cond("fill is 75.0% (6/8)",
               approx_eq(kira_abuf_fill_percent(&rb), 75.0, 1e-9) &&
               kira_abuf_fill_permille(&rb) == 750U);

    memset(out, 0, sizeof(out));
    check_cond("read 5 frames succeeds", kira_abuf_read(&rb, out, 5U, true) == 5U);
    int match1 = 1;
    for (int i = 0; i < 5 * 2; i++) {
        if (out[i] != in[i]) {
            match1 = 0;
            break;
        }
    }
    check_cond("first 5 frames match written PCM", match1);
    check_cond("1 frame remains buffered", kira_abuf_available_read(&rb) == 1U);

    /* Phase 2: Write 6 more frames -> wraps across indices 6,7,0,1,2,3 */
    int16_t in2[6 * 2];
    for (int i = 0; i < 6; i++) {
        in2[i * 2]     = (int16_t)(2000 + i * 100);
        in2[i * 2 + 1] = (int16_t)(-2000 - i * 100);
    }
    check_cond("wrap-around write of 6 frames succeeds",
               kira_abuf_write(&rb, in2, 6U) == 6U);
    check_cond("available_read is 7 frames, available_write is 1 frame",
               kira_abuf_available_read(&rb) == 7U &&
               kira_abuf_available_write(&rb) == 1U);

    /* Peek 6 frames across wrap boundary without advancing read_pos */
    memset(peek_buf, 0, sizeof(peek_buf));
    check_cond("wrap-around peek returns 6 frames without consuming",
               kira_abuf_peek(&rb, peek_buf, 6U) == 6U &&
               kira_abuf_available_read(&rb) == 7U);

    /* Read all 7 frames across wrap boundary */
    int16_t out2[7 * 2];
    memset(out2, 0, sizeof(out2));
    check_cond("wrap-around read returns 7 frames",
               kira_abuf_read(&rb, out2, 7U, false) == 7U);

    /* Verify frame 0 of out2 is frame 5 of in, and frames 1..6 are in2[0..5] */
    int match2 = (out2[0] == in[10] && out2[1] == in[11]);
    for (int i = 0; i < 6 * 2; i++) {
        if (out2[2 + i] != in2[i]) {
            match2 = 0;
            break;
        }
    }
    check_cond("wrap-around read data matches exact sequence", match2);
    check_cond("peek matched first 6 frames of read",
               memcmp(peek_buf, out2, 6U * 2U * sizeof(int16_t)) == 0);
    check_cond("buffer empty after draining", kira_abuf_is_empty(&rb));
}

static void test_xrun_overrun_and_underrun(void) {
    kira_abuf_t            rb;
    kira_abuf_xrun_stats_t stats;
    int16_t                storage[16]; /* 16 mono frames */
    int16_t                in[24];
    int16_t                out[20];

    for (int i = 0; i < 24; i++) {
        in[i] = (int16_t)(i + 1);
    }

    check_cond("xrun test init (16 mono frames @ 16kHz)",
               kira_abuf_init(&rb, storage, 16U, 1U, 16000U) == KIRA_ABUF_OK);

    /* Attempt to write 24 frames into 16-frame buffer -> 16 written, 8 overrun */
    size_t written = kira_abuf_write(&rb, in, 24U);
    check_cond("overrun write caps at 16 frames and marks buffer full",
               written == 16U && kira_abuf_is_full(&rb));
    check_cond("fill is 100.0% and buffered_us is 1000 us",
               approx_eq(kira_abuf_fill_percent(&rb), 100.0, 1e-9) &&
               kira_abuf_fill_permille(&rb) == 1000U &&
               kira_abuf_buffered_us(&rb) == 1000U);

    /* Second overrun on already-full buffer */
    check_cond("write on full buffer returns 0",
               kira_abuf_write(&rb, in, 4U) == 0U);

    /* Fill out with sentinel before reading 20 frames (4 short -> underrun + zero pad) */
    for (int i = 0; i < 20; i++) {
        out[i] = 12345;
    }
    size_t read_n = kira_abuf_read(&rb, out, 20U, true);
    check_cond("underrun read returns 16 valid frames", read_n == 16U);

    int pad_ok = 1;
    for (int i = 0; i < 16; i++) {
        if (out[i] != (int16_t)(i + 1)) {
            pad_ok = 0;
        }
    }
    for (int i = 16; i < 20; i++) {
        if (out[i] != 0) {
            pad_ok = 0;
        }
    }
    check_cond("underrun zero-pads tail frames cleanly", pad_ok);

    /* Underrun on empty buffer without zero-pad */
    out[0] = 777;
    check_cond("read on empty buffer returns 0 and preserves out when zero_pad=false",
               kira_abuf_read(&rb, out, 3U, false) == 0U && out[0] == 777);

    check_cond("get_stats succeeds", kira_abuf_get_stats(&rb, &stats) == KIRA_ABUF_OK);
    check_cond("overrun counters accurate (2 events, 12 dropped frames)",
               stats.overrun_events == 2U && stats.overrun_frames == 12U);
    check_cond("underrun counters accurate (2 events, 7 shortfall frames)",
               stats.underrun_events == 2U && stats.underrun_frames == 7U);
    check_cond("total frames and watermarks accurate",
               stats.total_frames_written == 16U &&
               stats.total_frames_read == 16U &&
               stats.high_water_frames == 16U &&
               stats.low_water_frames == 0U);

    /* Reset stats and verify */
    kira_abuf_reset_stats(&rb);
    check_cond("reset_stats clears xrun counters",
               kira_abuf_get_stats(&rb, &stats) == KIRA_ABUF_OK &&
               stats.overrun_events == 0U &&
               stats.underrun_events == 0U &&
               stats.total_frames_written == 0U);
}

static void test_peak_amplitude_meter_and_wrap_scan(void) {
    kira_abuf_t            rb;
    kira_abuf_peak_meter_t meter;
    int16_t                storage[8 * 2]; /* 8 stereo frames */

    /* Direct peak calculation with INT16_MIN (-32768) and half-scale (+16384) */
    int16_t samples[4 * 2] = {
        0,      0,
        16384, -8192,
        -16384, 16384,
        1000,   INT16_MIN
    };
    check_cond("compute_peak succeeds on stereo buffer with INT16_MIN",
               kira_abuf_compute_peak(samples, 4U, 2U, &meter) == KIRA_ABUF_OK);
    check_cond("overall peak handles INT16_MIN as 32768 without overflow",
               meter.overall_peak == 32768U &&
               meter.peak_permille == 1000U &&
               meter.clipping == true);
    check_cond("per-channel peaks accurate (L=16384/500pm, R=32768/1000pm)",
               meter.channel_peak[0] == 16384U &&
               meter.channel_permille[0] == 500U &&
               meter.channel_peak[1] == 32768U &&
               meter.channel_permille[1] == 1000U);

    /* Non-clipping stereo signal */
    int16_t quiet[2 * 2] = { 8192, -4096, -8192, 4096 };
    check_cond("compute_peak non-clipping signal accurate",
               kira_abuf_compute_peak(quiet, 2U, 2U, &meter) == KIRA_ABUF_OK &&
               meter.overall_peak == 8192U &&
               meter.peak_permille == 250U &&
               meter.channel_permille[0] == 250U &&
               meter.channel_permille[1] == 125U &&
               meter.clipping == false);

    /* Wrapped buffered peak measurement */
    check_cond("wrap peak init (8 stereo frames)",
               kira_abuf_init(&rb, storage, 8U, 2U, 48000U) == KIRA_ABUF_OK);

    int16_t filler[6 * 2];
    memset(filler, 0, sizeof(filler));
    (void)kira_abuf_write(&rb, filler, 6U);
    check_cond("skip 5 frames advances read_pos to 5",
               kira_abuf_skip(&rb, 5U) == 5U &&
               kira_abuf_available_read(&rb) == 1U);

    /* Write 4 frames across wrap boundary (indices 6,7,0,1) */
    check_cond("write 4 stereo frames across wrap boundary",
               kira_abuf_write(&rb, samples, 4U) == 4U);
    check_cond("last_write_meter captured INT16_MIN clipping",
               rb.last_write_meter.overall_peak == 32768U &&
               rb.last_write_meter.clipping == true);

    check_cond("measure_buffered_peak scans wrapped ring buffer accurately",
               kira_abuf_measure_buffered_peak(&rb, &meter) == KIRA_ABUF_OK &&
               meter.overall_peak == 32768U &&
               meter.channel_peak[0] == 16384U &&
               meter.channel_peak[1] == 32768U &&
               meter.clipping == true);

    /* Reset buffer -> buffered peak should be 0 */
    kira_abuf_reset(&rb);
    check_cond("buffered peak after reset is 0 and non-clipping",
               kira_abuf_measure_buffered_peak(&rb, &meter) == KIRA_ABUF_OK &&
               meter.overall_peak == 0U &&
               meter.peak_permille == 0U &&
               meter.clipping == false);
}

static void test_continuous_streaming_stress(void) {
    kira_abuf_t rb;
    int16_t     storage[64 * 2];
    int16_t     tx[17 * 2];
    int16_t     rx[17 * 2];

    check_cond("stress test init (64 stereo frames @ 48kHz)",
               kira_abuf_init(&rb, storage, 64U, 2U, 48000U) == KIRA_ABUF_OK);

    /* Stream 500 blocks of prime-sized 17 frames (8,500 frames -> >132 full wraps) */
    int stream_ok = 1;
    uint32_t seq  = 0U;
    for (int block = 0; block < 500; block++) {
        for (size_t i = 0; i < 17U; i++) {
            uint32_t id = seq + (uint32_t)i;
            tx[i * 2]     = (int16_t)((int32_t)(id % 30000U) - 15000);
            tx[i * 2 + 1] = (int16_t)(15000 - (int32_t)(id % 30000U));
        }
        if (kira_abuf_write(&rb, tx, 17U) != 17U) {
            stream_ok = 0;
            break;
        }
        if (kira_abuf_read(&rb, rx, 17U, false) != 17U) {
            stream_ok = 0;
            break;
        }
        if (memcmp(tx, rx, sizeof(tx)) != 0) {
            stream_ok = 0;
            break;
        }
        seq += 17U;
    }

    kira_abuf_xrun_stats_t stats;
    (void)kira_abuf_get_stats(&rb, &stats);
    check_cond("8,500-frame multi-wrap streaming matches bit-for-bit with 0 xruns",
               stream_ok &&
               stats.overrun_events == 0U &&
               stats.underrun_events == 0U &&
               stats.total_frames_written == 8500U &&
               stats.total_frames_read == 8500U);
}

static void test_metering_opt_in_and_spsc_wrap_accounting(void) {
    kira_abuf_t            rb;
    kira_abuf_xrun_stats_t stats;
    int16_t                storage[16 * 2]; /* 16 stereo frames */
    int16_t                loud[4 * 2] = {
        INT16_MIN, INT16_MAX,
        -24000,    24000,
        16384,    -16384,
        32000,    -32000
    };
    int16_t                out[16 * 2];

    check_cond("opt-in metering init (16 stereo frames @ 48kHz)",
               kira_abuf_init(&rb, storage, 16U, 2U, 48000U) == KIRA_ABUF_OK);

    /* Verify 64-byte cache-line alignment of SPSC atomic cursors */
    check_cond("write_pos and read_pos are 64-byte cache-line aligned",
               (((uintptr_t)&rb.write_pos) % 64U) == 0U &&
               (((uintptr_t)&rb.read_pos) % 64U) == 0U &&
               ((uintptr_t)&rb.read_pos - (uintptr_t)&rb.write_pos) >= 64U);

    /* Safe NULL handling for kira_abuf_set_metering */
    kira_abuf_set_metering(NULL, false);

    /* Disable metering -> peak scan must be skipped on both write and read */
    kira_abuf_set_metering(&rb, false);
    memset(out, 0, sizeof(out));
    check_cond("metering=false write still transfers 4 frames",
               kira_abuf_write(&rb, loud, 4U) == 4U);
    check_cond("metering=false skips last_write_meter peak scan",
               rb.last_write_meter.overall_peak == 0U &&
               rb.last_write_meter.peak_permille == 0U &&
               rb.last_write_meter.clipping == false);

    check_cond("metering=false read transfers 4 frames bit-for-bit",
               kira_abuf_read(&rb, out, 4U, false) == 4U &&
               memcmp(out, loud, sizeof(loud)) == 0);
    check_cond("metering=false skips last_read_meter peak scan",
               rb.last_read_meter.overall_peak == 0U &&
               rb.last_read_meter.peak_permille == 0U &&
               rb.last_read_meter.clipping == false);

    /* Multi-wrap SPSC frame accounting with metering disabled */
    const size_t chunk_pattern[4] = { 5U, 11U, 7U, 13U };
    uint64_t expected_written = 4U;
    uint64_t expected_read    = 4U;
    int      wrap_ok          = 1;

    for (int iter = 0; iter < 120; iter++) {
        size_t  n = chunk_pattern[iter % 4];
        int16_t tx[16 * 2];
        int16_t rx[16 * 2];
        for (size_t f = 0; f < n; f++) {
            uint64_t seq = expected_written + (uint64_t)f;
            tx[f * 2]     = (int16_t)((seq * 131U) & 0x7FFFU);
            tx[f * 2 + 1] = (int16_t)(-(int32_t)((seq * 257U) & 0x7FFFU));
        }
        size_t w = kira_abuf_write(&rb, tx, n);
        if (w != n || kira_abuf_available_read(&rb) != (uint32_t)n ||
            kira_abuf_available_write(&rb) != (16U - (uint32_t)n)) {
            wrap_ok = 0;
            break;
        }
        expected_written += (uint64_t)w;

        size_t r = kira_abuf_read(&rb, rx, n, false);
        if (r != n || kira_abuf_available_read(&rb) != 0U ||
            kira_abuf_available_write(&rb) != 16U ||
            memcmp(tx, rx, n * 2U * sizeof(int16_t)) != 0) {
            wrap_ok = 0;
            break;
        }
        expected_read += (uint64_t)r;
    }

    check_cond("wrap-around SPSC accounting stays exact over 120 variable chunks",
               wrap_ok &&
               kira_abuf_get_stats(&rb, &stats) == KIRA_ABUF_OK &&
               stats.total_frames_written == expected_written &&
               stats.total_frames_read == expected_read &&
               stats.overrun_events == 0U &&
               stats.underrun_events == 0U &&
               stats.high_water_frames == 13U &&
               stats.low_water_frames == 0U &&
               rb.last_write_meter.overall_peak == 0U &&
               rb.last_read_meter.overall_peak == 0U);

    /* Re-enable metering -> subsequent write/read populates peak meters */
    kira_abuf_set_metering(&rb, true);
    check_cond("re-enabling metering resumes peak scan on write and read",
               kira_abuf_write(&rb, loud, 4U) == 4U &&
               rb.last_write_meter.overall_peak == 32768U &&
               rb.last_write_meter.clipping == true &&
               kira_abuf_read(&rb, out, 4U, false) == 4U &&
               rb.last_read_meter.overall_peak == 32768U &&
               rb.last_read_meter.clipping == true);
}

int main(void) {
    printf("=== KiraOS v0.1.0-alpha PCM Audio Ring Buffer & Xrun Monitor Tests ===\n");
    test_init_and_validation();
    test_wraparound_read_write_and_peek();
    test_xrun_overrun_and_underrun();
    test_peak_amplitude_meter_and_wrap_scan();
    test_continuous_streaming_stress();
    test_metering_opt_in_and_spsc_wrap_accounting();

    printf("\nSummary: %d/%d tests passed.\n", g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? 0 : 1;
}
