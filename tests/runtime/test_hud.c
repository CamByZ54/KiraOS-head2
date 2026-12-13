#include "kira_hud.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

static double abs_diff(double a, double b) {
    double d = a - b;
    return (d < 0.0) ? -d : d;
}

#define EXPECT_TRUE(cond, msg)                                                 \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_INT(actual, expected, msg)                                   \
    do {                                                                       \
        int _a = (actual);                                                     \
        int _e = (expected);                                                   \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %d, expected %d)\n",        \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_SIZE(actual, expected, msg)                                  \
    do {                                                                       \
        size_t _a = (actual);                                                  \
        size_t _e = (expected);                                                \
        if (_a == _e) {                                                        \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s (got %zu, expected %zu)\n",      \
                    __FILE__, __LINE__, (msg), _a, _e);                        \
        }                                                                      \
    } while (0)

#define EXPECT_NEAR(actual, expected, tol, msg)                                \
    do {                                                                       \
        double _a = (actual);                                                  \
        double _e = (expected);                                                \
        double _t = (tol);                                                     \
        if (abs_diff(_a, _e) <= _t) {                                          \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr,                                                    \
                    "[FAIL] %s:%d: %s (got %.4f, expected %.4f +/- %.4f)\n",   \
                    __FILE__, __LINE__, (msg), _a, _e, _t);                    \
        }                                                                      \
    } while (0)

static void test_init_and_error_handling(void) {
    kira_hud_t hud;
    kira_hud_metrics_t m;
    char buf[128];

    EXPECT_EQ_INT(kira_hud_init(NULL, NULL), KIRA_HUD_ERR_INVALID,
                  "init rejects NULL hud");

    kira_hud_config_t bad_cfg = kira_hud_default_config();
    bad_cfg.min_frame_us = 20000U;
    bad_cfg.max_frame_us = 10000U;
    EXPECT_EQ_INT(kira_hud_init(&hud, &bad_cfg), KIRA_HUD_ERR_INVALID,
                  "init rejects min_frame_us > max_frame_us");

    EXPECT_EQ_INT(kira_hud_init(&hud, NULL), KIRA_HUD_OK,
                  "init with default config succeeds");
    EXPECT_EQ_INT(kira_hud_compute(&hud, &m), KIRA_HUD_ERR_EMPTY,
                  "compute on empty ring returns ERR_EMPTY");
    EXPECT_EQ_INT(m.pacing_grade, KIRA_HUD_PACING_UNKNOWN,
                  "empty metrics grade is UNKNOWN");
    EXPECT_EQ_INT(kira_hud_format_line(&hud, buf, sizeof(buf)), KIRA_HUD_ERR_EMPTY,
                  "format_line on empty ring returns ERR_EMPTY");
    EXPECT_EQ_INT(kira_hud_push_frame_us(&hud, 0U), KIRA_HUD_ERR_INVALID,
                  "push_frame_us rejects 0 us");
    EXPECT_EQ_INT(kira_hud_compute(&hud, NULL), KIRA_HUD_ERR_INVALID,
                  "compute rejects NULL out");
}

static void test_steady_60fps_pacing(void) {
    kira_hud_t hud;
    kira_hud_metrics_t m;
    EXPECT_EQ_INT(kira_hud_init(&hud, NULL), KIRA_HUD_OK, "init default");

    /* Push 120 perfectly paced 16,667 us (~60 FPS) frames */
    for (int i = 0; i < 120; ++i) {
        EXPECT_EQ_INT(kira_hud_push_frame_us(&hud, 16667U), KIRA_HUD_OK,
                      "push steady 60fps frame");
    }

    EXPECT_EQ_INT(kira_hud_compute(&hud, &m), KIRA_HUD_OK, "compute steady");
    EXPECT_EQ_SIZE(m.sample_count, 120U, "sample_count is 120");
    EXPECT_TRUE(m.total_frames == 120U, "total_frames is 120");
    EXPECT_NEAR(m.fps, 60.0, 0.05, "live FPS ~60.0");
    EXPECT_NEAR(m.instant_fps, 60.0, 0.05, "instant FPS ~60.0");
    EXPECT_NEAR(m.avg_frame_ms, 16.667, 0.01, "avg frame time ~16.67ms");
    EXPECT_NEAR(m.min_frame_ms, 16.667, 0.01, "min frame time ~16.67ms");
    EXPECT_NEAR(m.max_spike_ms, 16.667, 0.01, "max spike ~16.67ms");
    EXPECT_NEAR(m.fps_1_low, 60.0, 0.05, "1%-low FPS ~60.0");
    EXPECT_NEAR(m.fps_0_1_low, 60.0, 0.05, "0.1%-low FPS ~60.0");
    EXPECT_NEAR(m.jitter_ms, 0.0, 0.001, "zero jitter on steady frames");
    EXPECT_NEAR(m.stddev_ms, 0.0, 0.001, "zero stddev on steady frames");
    EXPECT_TRUE(m.stutter_count == 0U, "zero stutters");
    EXPECT_EQ_INT(m.pacing_grade, KIRA_HUD_PACING_SMOOTH, "grade is SMOOTH");

    char line[256];
    EXPECT_EQ_INT(kira_hud_format_line(&hud, line, sizeof(line)), KIRA_HUD_OK,
                  "format_line succeeds");
    EXPECT_TRUE(strstr(line, "KiraHUD") != NULL, "HUD contains tag");
    EXPECT_TRUE(strstr(line, "FPS 60.0") != NULL, "HUD contains FPS");
    EXPECT_TRUE(strstr(line, "AVG 16.67ms") != NULL, "HUD contains AVG");
    EXPECT_TRUE(strstr(line, "1%L 60.0") != NULL, "HUD contains 1%L");
    EXPECT_TRUE(strstr(line, "0.1%L 60.0") != NULL, "HUD contains 0.1%L");
    EXPECT_TRUE(strstr(line, "MAX 16.67ms") != NULL, "HUD contains MAX");
    EXPECT_TRUE(strstr(line, "SMOOTH") != NULL, "HUD contains SMOOTH");
    EXPECT_TRUE(strchr(line, '\n') == NULL, "HUD is strictly single-line");

    /* Buffer-too-small check */
    char tiny[16];
    EXPECT_EQ_INT(kira_hud_format_line(&hud, tiny, sizeof(tiny)),
                  KIRA_HUD_ERR_BUFFER_SMALL,
                  "format_line reports ERR_BUFFER_SMALL when truncated");
}

static void test_spikes_percentiles_and_ring_wrap(void) {
    kira_hud_t hud;
    kira_hud_metrics_t m;
    EXPECT_EQ_INT(kira_hud_init(&hud, NULL), KIRA_HUD_OK, "init");

    /* Fill 300 frames (> 256 ring capacity) so the first 44 frames wrap out.
     * Put a massive 200ms spike in frame #5 (which MUST be evicted after wrap). */
    for (int i = 0; i < 300; ++i) {
        uint32_t ft = 10000U; /* 10ms = 100 FPS baseline */
        if (i == 5) {
            ft = 200000U; /* Old spike that should be evicted */
        } else if (i == 290) {
            ft = 100000U; /* 100ms spike (worst 0.1% = 10 FPS) */
        } else if (i == 291 || i == 292) {
            ft = 50000U;  /* 50ms spikes (worst 1% = avg(100,50,50) = 66.67ms => 15 FPS) */
        }
        EXPECT_EQ_INT(kira_hud_push_frame_us(&hud, ft), KIRA_HUD_OK, "push wrap frame");
    }

    EXPECT_EQ_INT(kira_hud_compute(&hud, &m), KIRA_HUD_OK, "compute wrapped");
    EXPECT_EQ_SIZE(m.sample_count, KIRA_HUD_RING_CAPACITY, "ring capped at 256");
    EXPECT_TRUE(m.total_frames == 300U, "total_frames tracks 300");

    /* Old 200ms spike must be gone; current max must be 100ms */
    EXPECT_NEAR(m.max_spike_ms, 100.0, 0.01, "old 200ms evicted, max is 100ms");
    EXPECT_NEAR(m.min_frame_ms, 10.0, 0.01, "min frame is 10ms");

    /* 0.1%-low of 256 frames = worst 1 frame (100ms => 10.0 FPS) */
    EXPECT_NEAR(m.p999_frame_ms, 100.0, 0.01, "p999 is 100ms");
    EXPECT_NEAR(m.fps_0_1_low, 10.0, 0.05, "0.1%-low FPS is 10.0");

    /* 1%-low of 256 frames = ceil(256/100) = worst 3 frames: (100+50+50)/3 = 66.667ms => 15.0 FPS */
    EXPECT_NEAR(m.p99_frame_ms, 66.6667, 0.02, "p99 tail avg is 66.67ms");
    EXPECT_NEAR(m.fps_1_low, 15.0, 0.05, "1%-low FPS is 15.0");

    /* Strict monotonicity invariant */
    EXPECT_TRUE(m.fps_0_1_low <= m.fps_1_low && m.fps_1_low <= m.fps,
                "0.1%-low <= 1%-low <= avg FPS");
    EXPECT_TRUE(m.stutter_count == 3U, "3 stutter frames detected");
    EXPECT_EQ_INT(m.pacing_grade, KIRA_HUD_PACING_SEVERE, "grade is SEVERE");
    EXPECT_TRUE(m.stddev_ms > 5.0, "stddev_ms reflects spikes");
    EXPECT_TRUE(m.jitter_ms > 0.5, "jitter_ms reflects consecutive deltas");
}

static void test_tick_clamping_history_and_graph(void) {
    kira_hud_config_t cfg = kira_hud_default_config();
    cfg.target_fps = 120U;
    cfg.min_frame_us = 1000U;
    cfg.max_frame_us = 50000U;
    cfg.show_graph = true;
    cfg.graph_width = 8U;
    (void)snprintf(cfg.tag, sizeof(cfg.tag), "%s", "VK-120");

    kira_hud_t hud;
    EXPECT_EQ_INT(kira_hud_init(&hud, &cfg), KIRA_HUD_OK, "init custom cfg");

    /* Timestamp-based ticking */
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 1000000U), KIRA_HUD_OK, "first tick baseline");
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 1000000U), KIRA_HUD_ERR_INVALID,
                  "non-monotonic tick rejected");
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 999000U), KIRA_HUD_ERR_INVALID,
                  "backward tick rejected");

    /* Push deltas: 500us (clamped to 1000), 8000us, 8500us, 90000us (clamped to 50000) */
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 1000500U), KIRA_HUD_OK, "tick +500us");
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 1008500U), KIRA_HUD_OK, "tick +8000us");
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 1017000U), KIRA_HUD_OK, "tick +8500us");
    EXPECT_EQ_INT(kira_hud_tick_us(&hud, 1107000U), KIRA_HUD_OK, "tick +90000us");

    uint32_t hist[8];
    size_t n = kira_hud_copy_history(&hud, hist, 8U);
    EXPECT_EQ_SIZE(n, 4U, "history copied 4 frames");
    EXPECT_TRUE(hist[0] == 1000U, "frame 0 clamped to min 1000us");
    EXPECT_TRUE(hist[1] == 8000U, "frame 1 is 8000us");
    EXPECT_TRUE(hist[2] == 8500U, "frame 2 is 8500us");
    EXPECT_TRUE(hist[3] == 50000U, "frame 3 clamped to max 50000us");

    char graph[16];
    EXPECT_EQ_INT(kira_hud_format_frametime_graph(&hud, graph, sizeof(graph), 8U),
                  KIRA_HUD_OK, "graph format succeeds");
    EXPECT_EQ_SIZE(strlen(graph), 8U, "graph width is 8");
    EXPECT_TRUE(graph[7] == '#', "max spike renders as highest level '#'");

    char line[256];
    EXPECT_EQ_INT(kira_hud_format_line(&hud, line, sizeof(line)), KIRA_HUD_OK,
                  "format_line with graph succeeds");
    EXPECT_TRUE(strstr(line, "VK-120") != NULL, "custom tag present");
    EXPECT_TRUE(strstr(line, graph) != NULL, "sparkline embedded in HUD line");
    EXPECT_TRUE(strchr(line, '\n') == NULL, "HUD with graph is single-line");

    /* Reset clears state but preserves config */
    kira_hud_reset(&hud);
    kira_hud_metrics_t m;
    EXPECT_EQ_INT(kira_hud_compute(&hud, &m), KIRA_HUD_ERR_EMPTY,
                  "reset empties buffer");
    EXPECT_TRUE(strcmp(hud.config.tag, "VK-120") == 0, "reset preserves config tag");
}

static void test_nan_inf_and_zero_frametime_safety(void) {
    /* 1. Format metrics containing NaN, +Inf, -Inf, and negative frametimes */
    kira_hud_metrics_t bad_m;
    memset(&bad_m, 0, sizeof(bad_m));
    bad_m.fps          = (double)NAN;
    bad_m.avg_frame_ms = -12.5;
    bad_m.fps_1_low    = (double)INFINITY;
    bad_m.fps_0_1_low  = -(double)INFINITY;
    bad_m.max_spike_ms = (double)NAN;
    bad_m.pacing_grade = KIRA_HUD_PACING_UNKNOWN;

    char line[256];
    EXPECT_EQ_INT(kira_hud_format_metrics(&bad_m, NULL, NULL, line, sizeof(line)),
                  KIRA_HUD_OK, "format_metrics sanitizes NaN/Inf/negative inputs");
    EXPECT_TRUE(strstr(line, "FPS 0.0") != NULL, "NaN FPS sanitized to 0.0");
    EXPECT_TRUE(strstr(line, "AVG 0.00ms") != NULL, "negative AVG sanitized to 0.00ms");
    EXPECT_TRUE(strstr(line, "1%L 0.0") != NULL, "+Inf 1%L sanitized to 0.0");
    EXPECT_TRUE(strstr(line, "0.1%L 0.0") != NULL, "-Inf 0.1%L sanitized to 0.0");
    EXPECT_TRUE(strstr(line, "MAX 0.00ms") != NULL, "NaN MAX sanitized to 0.00ms");
    EXPECT_TRUE(strstr(line, "nan") == NULL && strstr(line, "inf") == NULL,
                "formatted HUD contains no nan/inf");

    /* 2. Zero-frametime ring state must not divide by zero or yield Inf/NaN */
    kira_hud_t hud;
    EXPECT_EQ_INT(kira_hud_init(&hud, NULL), KIRA_HUD_OK, "init zero-frametime test");
    hud.frames_us[0] = 0U;
    hud.head = 1U;
    hud.count = 1U;
    hud.sum_us = 0U;
    hud.last_frame_us = 0U;

    kira_hud_metrics_t out;
    EXPECT_EQ_INT(kira_hud_compute(&hud, &out), KIRA_HUD_OK,
                  "compute handles zero-frametime ring cleanly");
    EXPECT_TRUE(isfinite(out.fps) && out.fps == 0.0, "zero frametime -> 0.0 FPS (no Inf)");
    EXPECT_TRUE(isfinite(out.fps_1_low) && out.fps_1_low == 0.0, "zero frametime -> 0.0 1%L");
    EXPECT_TRUE(isfinite(out.fps_0_1_low) && out.fps_0_1_low == 0.0, "zero frametime -> 0.0 0.1%L");
    EXPECT_TRUE(isfinite(out.stddev_ms) && out.stddev_ms == 0.0, "zero frametime -> 0.0 stddev");
    EXPECT_EQ_INT(out.pacing_grade, KIRA_HUD_PACING_UNKNOWN,
                  "zero frametime pacing grade is UNKNOWN");

    /* 3. Out-of-bounds corrupted ring count rejected cleanly (no stack overflow) */
    hud.count = KIRA_HUD_RING_CAPACITY + 16U;
    EXPECT_EQ_INT(kira_hud_compute(&hud, &out), KIRA_HUD_ERR_INVALID,
                  "compute rejects corrupted count > ring capacity");
}

int main(void) {
    test_init_and_error_handling();
    test_steady_60fps_pacing();
    test_spikes_percentiles_and_ring_wrap();
    test_tick_clamping_history_and_graph();
    test_nan_inf_and_zero_frametime_safety();

    printf("test_hud: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
