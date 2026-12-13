/*
 * KiraOS v1.1.0 — ARGB32 Sparkline & Telemetry Chart Renderer Test Suite
 *
 * Pure C11, 100% self-contained (zero -lm dependency).
 */

#include "kira_chart.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do {                                           \
    if (cond) {                                                               \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));     \
    }                                                                         \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do {                             \
    int _a = (int)(actual);                                                   \
    int _e = (int)(expected);                                                 \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_EQ_U32(actual, expected, msg) do {                             \
    uint32_t _a = (uint32_t)(actual);                                         \
    uint32_t _e = (uint32_t)(expected);                                       \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got 0x%08X, expected 0x%08X)\n",   \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_NEAR(actual, expected, eps, msg) do {                          \
    float _a = (float)(actual);                                               \
    float _e = (float)(expected);                                             \
    float _d = (_a > _e) ? (_a - _e) : (_e - _a);                             \
    if (_d <= (eps)) {                                                        \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.4f, expected %.4f)\n",       \
                __FILE__, __LINE__, (msg), (double)_a, (double)_e);           \
    }                                                                         \
} while (0)

/* -------------------------------------------------------------------------
 * 1. ARGB32 Alpha Blending & Color Interpolation
 * ------------------------------------------------------------------------- */
static void test_blending_and_lerp(void)
{
    uint32_t dst = KIRA_CHART_ARGB(255U, 20U, 40U, 60U);

    /* Transparent source leaves destination untouched */
    EXPECT_EQ_U32(kira_chart_blend_over(dst, KIRA_CHART_ARGB(0U, 255U, 0U, 0U)),
                  dst, "alpha 0 preserves dst");

    /* Opaque source overwrites destination */
    uint32_t opaque_red = KIRA_CHART_ARGB(255U, 255U, 10U, 20U);
    EXPECT_EQ_U32(kira_chart_blend_over(dst, opaque_red),
                  opaque_red, "alpha 255 overwrites dst");

    /* 50% white over opaque black */
    uint32_t black = KIRA_CHART_ARGB(255U, 0U, 0U, 0U);
    uint32_t half_white = KIRA_CHART_ARGB(128U, 255U, 255U, 255U);
    uint32_t mid = kira_chart_blend_over(black, half_white);
    EXPECT_EQ_U32(kira_chart_argb_a(mid), 255U, "blend over opaque keeps alpha 255");
    EXPECT_TRUE(kira_chart_argb_r(mid) >= 127U && kira_chart_argb_r(mid) <= 129U,
                "50% white over black R ~ 128");
    EXPECT_EQ_U32(kira_chart_argb_r(mid), kira_chart_argb_g(mid), "gray R == G");
    EXPECT_EQ_U32(kira_chart_argb_g(mid), kira_chart_argb_b(mid), "gray G == B");

    /* Translucent over transparent destination */
    uint32_t over_clear = kira_chart_blend_over(0U, KIRA_CHART_ARGB(100U, 50U, 150U, 250U));
    EXPECT_EQ_U32(over_clear, KIRA_CHART_ARGB(100U, 50U, 150U, 250U),
                  "translucent over 0x00000000 preserves src");

    /* Color lerp endpoints and midpoint */
    uint32_t c0 = KIRA_CHART_ARGB(0U, 0U, 100U, 200U);
    uint32_t c1 = KIRA_CHART_ARGB(255U, 200U, 100U, 0U);
    EXPECT_EQ_U32(kira_chart_lerp_color(c0, c1, 0U), c0, "lerp t=0 returns c0");
    EXPECT_EQ_U32(kira_chart_lerp_color(c0, c1, 255U), c1, "lerp t=255 returns c1");
    uint32_t cm = kira_chart_lerp_color(c0, c1, 128U);
    EXPECT_TRUE(kira_chart_argb_r(cm) >= 99U && kira_chart_argb_r(cm) <= 101U,
                "lerp midpoint R ~ 100");
    EXPECT_EQ_U32(kira_chart_argb_g(cm), 100U, "lerp midpoint G == 100");
    EXPECT_TRUE(kira_chart_argb_b(cm) >= 99U && kira_chart_argb_b(cm) <= 101U,
                "lerp midpoint B ~ 100");
}

/* -------------------------------------------------------------------------
 * 2. Ring-Buffered Telemetry History (kira_chart_series_t)
 * ------------------------------------------------------------------------- */
static void test_ring_buffer_series(void)
{
    kira_chart_series_t s;
    float v = 0.0f;
    kira_chart_stats_t st;

    /* Invalid init cases */
    EXPECT_EQ_INT(kira_chart_series_init(NULL, 10U, 0.0f, 100.0f, false),
                  KIRA_CHART_ERR_ARGS, "NULL series rejected");
    EXPECT_EQ_INT(kira_chart_series_init(&s, KIRA_CHART_MAX_SAMPLES + 1U, 0.0f, 100.0f, false),
                  KIRA_CHART_ERR_ARGS, "capacity > MAX rejected");
    EXPECT_EQ_INT(kira_chart_series_init(&s, 8U, 100.0f, 50.0f, false),
                  KIRA_CHART_ERR_ARGS, "inverted fixed bounds rejected");

    /* Default capacity when 0 */
    EXPECT_EQ_INT(kira_chart_series_init(&s, 0U, 0.0f, 100.0f, false),
                  KIRA_CHART_OK, "capacity=0 uses default");
    EXPECT_EQ_U32(s.capacity, KIRA_CHART_DEFAULT_SAMPLES, "default capacity applied");
    EXPECT_EQ_INT(kira_chart_series_latest(&s, &v), KIRA_CHART_ERR_EMPTY, "empty latest fails");
    EXPECT_EQ_INT(kira_chart_series_stats(&s, &st), KIRA_CHART_ERR_EMPTY, "empty stats fails");

    /* Small ring buffer of capacity 5 with wrap-around */
    EXPECT_EQ_INT(kira_chart_series_init(&s, 5U, 0.0f, 100.0f, false),
                  KIRA_CHART_OK, "init cap=5");

    for (int i = 1; i <= 8; i++) {
        EXPECT_EQ_INT(kira_chart_series_push(&s, (float)(i * 10)),
                      KIRA_CHART_OK, "push sample");
    }

    EXPECT_EQ_U32(kira_chart_series_count(&s), 5U, "count capped at capacity 5");
    EXPECT_TRUE(s.total_pushed == 8ULL, "total_pushed tracks all 8 pushes");

    /* Expected chronological window: 40, 50, 60, 70, 80 */
    for (uint32_t i = 0U; i < 5U; i++) {
        EXPECT_EQ_INT(kira_chart_series_get(&s, i, &v), KIRA_CHART_OK, "get chronological");
        EXPECT_NEAR(v, (float)((i + 4U) * 10U), 1e-4f, "chronological value after wrap");
    }
    EXPECT_EQ_INT(kira_chart_series_get(&s, 5U, &v), KIRA_CHART_ERR_BOUNDS, "oob index rejected");

    EXPECT_EQ_INT(kira_chart_series_latest(&s, &v), KIRA_CHART_OK, "latest succeeds");
    EXPECT_NEAR(v, 80.0f, 1e-4f, "latest == 80");

    EXPECT_EQ_INT(kira_chart_series_stats(&s, &st), KIRA_CHART_OK, "stats succeeds");
    EXPECT_EQ_U32(st.count, 5U, "stats count == 5");
    EXPECT_NEAR(st.min_val, 40.0f, 1e-4f, "stats min == 40");
    EXPECT_NEAR(st.max_val, 80.0f, 1e-4f, "stats max == 80");
    EXPECT_NEAR(st.avg_val, 60.0f, 1e-4f, "stats avg == 60");
    EXPECT_NEAR(st.latest_val, 80.0f, 1e-4f, "stats latest == 80");
    EXPECT_NEAR(st.delta_val, 40.0f, 1e-4f, "stats delta == 80 - 40 == 40");

    /* Reject NaN and Inf without corrupting ring buffer */
    volatile float zero = 0.0f;
    float nan_val = zero / zero;
    float inf_val = 1.0f / zero;
    EXPECT_EQ_INT(kira_chart_series_push(&s, nan_val), KIRA_CHART_ERR_ARGS, "NaN rejected");
    EXPECT_EQ_INT(kira_chart_series_push(&s, inf_val), KIRA_CHART_ERR_ARGS, "Inf rejected");
    EXPECT_EQ_U32(kira_chart_series_count(&s), 5U, "count unchanged after NaN/Inf");

    /* Clear resets count while preserving capacity */
    kira_chart_series_clear(&s);
    EXPECT_EQ_U32(kira_chart_series_count(&s), 0U, "count == 0 after clear");
    EXPECT_EQ_U32(s.capacity, 5U, "capacity preserved after clear");
}

/* -------------------------------------------------------------------------
 * 3. Sparkline Renderer: Area Fill, AA Stroke, Stride & Guard-Band Clipping
 * ------------------------------------------------------------------------- */
static void test_sparkline_rendering(void)
{
    const uint32_t fb_w = 120U;
    const uint32_t fb_h = 60U;
    const uint32_t fb_stride = 128U; /* > fb_w to test stride handling */
    const uint32_t bg_sentinel = 0xFF000000U;
    const uint32_t pad_sentinel = 0xDEADBEEFU;

    uint32_t *fb = (uint32_t *)malloc((size_t)fb_stride * (size_t)fb_h * sizeof(uint32_t));
    EXPECT_TRUE(fb != NULL, "allocated test framebuffer");
    if (fb == NULL) {
        return;
    }

    for (uint32_t y = 0U; y < fb_h; y++) {
        for (uint32_t x = 0U; x < fb_stride; x++) {
            fb[(size_t)y * fb_stride + x] = (x < fb_w) ? bg_sentinel : pad_sentinel;
        }
    }

    kira_chart_series_t s;
    EXPECT_EQ_INT(kira_chart_series_init(&s, 32U, 0.0f, 100.0f, false),
                  KIRA_CHART_OK, "init sparkline series");

    /* Push an ascending ramp from 10 to 90 */
    for (int i = 0; i < 16; i++) {
        (void)kira_chart_series_push(&s, 10.0f + (float)i * 5.0f);
    }

    kira_chart_sparkline_style_t st;
    kira_chart_sparkline_style_default(&st);
    st.threshold_color = KIRA_CHART_COLOR_AMBER_WARN;
    st.threshold_value = 75.0f;
    st.line_thickness = 2U;

    kira_chart_rect_t rect = { 10, 6, 100, 48 };
    EXPECT_EQ_INT(kira_chart_draw_sparkline(fb, fb_w, fb_h, fb_stride, rect, &s, &st),
                  KIRA_CHART_OK, "draw sparkline succeeded");

    /* Verify pixels outside rect are completely untouched */
    bool outside_clean = true;
    for (uint32_t y = 0U; y < fb_h; y++) {
        for (uint32_t x = 0U; x < fb_stride; x++) {
            if (x >= fb_w) {
                if (fb[(size_t)y * fb_stride + x] != pad_sentinel) {
                    outside_clean = false;
                }
            } else if ((int32_t)x < rect.x || (int32_t)x >= rect.x + rect.w ||
                       (int32_t)y < rect.y || (int32_t)y >= rect.y + rect.h) {
                if (fb[(size_t)y * fb_stride + x] != bg_sentinel) {
                    outside_clean = false;
                }
            }
        }
    }
    EXPECT_TRUE(outside_clean, "sparkline never writes outside rect or into stride padding");

    /* Verify area fill & stroke produced non-background pixels inside the plot */
    uint32_t bright_pixels = 0U;
    for (int32_t y = rect.y + 4; y < rect.y + rect.h - 4; y++) {
        for (int32_t x = rect.x + 4; x < rect.x + rect.w - 4; x++) {
            uint32_t p = fb[(size_t)(uint32_t)y * fb_stride + (size_t)(uint32_t)x];
            if (kira_chart_argb_b(p) > 80U) {
                bright_pixels++;
            }
        }
    }
    EXPECT_TRUE(bright_pixels > 200U, "sparkline rendered visible cyan stroke + area fill");

    /* Verify latest sample dot (top-right of ascending ramp) is bright white */
    int32_t plot_x1 = rect.x + rect.w - 1 - (int32_t)st.padding;
    int32_t plot_y0 = rect.y + (int32_t)st.padding;
    int32_t plot_h  = rect.h - 2 * (int32_t)st.padding;
    /* Latest sample is 85.0 out of [0..100] */
    int32_t expected_dot_y = (plot_y0 + plot_h - 1) - (int32_t)(0.85f * (float)(plot_h - 1) + 0.5f);
    uint32_t dot_px = fb[(size_t)(uint32_t)expected_dot_y * fb_stride + (size_t)(uint32_t)plot_x1];
    EXPECT_EQ_U32(dot_px, KIRA_CHART_COLOR_DOT_WHITE, "latest sample highlight dot is white");

    /* Verify Bresenham (non-AA), single-sample, auto-scale constant, and empty series */
    kira_chart_series_t s_auto;
    EXPECT_EQ_INT(kira_chart_series_init(&s_auto, 16U, 0.0f, 0.0f, true),
                  KIRA_CHART_OK, "init auto-scale series");
    EXPECT_EQ_INT(kira_chart_draw_sparkline(fb, fb_w, fb_h, fb_stride, rect, &s_auto, NULL),
                  KIRA_CHART_OK, "empty series renders cleanly");

    (void)kira_chart_series_push(&s_auto, 42.0f);
    st.antialiased = false;
    EXPECT_EQ_INT(kira_chart_draw_sparkline(fb, fb_w, fb_h, fb_stride, rect, &s_auto, &st),
                  KIRA_CHART_OK, "single-sample auto-scale renders cleanly");

    (void)kira_chart_series_push(&s_auto, 42.0f);
    (void)kira_chart_series_push(&s_auto, 42.0f);
    EXPECT_EQ_INT(kira_chart_draw_sparkline(fb, fb_w, fb_h, fb_stride, rect, &s_auto, &st),
                  KIRA_CHART_OK, "constant multi-sample auto-scale renders cleanly");

    /* Partial off-screen clipping (negative x/y and extending past right/bottom) */
    kira_chart_rect_t oob_rect = { -20, -10, 60, 30 };
    EXPECT_EQ_INT(kira_chart_draw_sparkline(fb, fb_w, fb_h, fb_stride, oob_rect, &s, &st),
                  KIRA_CHART_OK, "negative-origin clipped sparkline succeeds");

    kira_chart_rect_t far_rect = { 500, 500, 80, 40 };
    EXPECT_EQ_INT(kira_chart_draw_sparkline(fb, fb_w, fb_h, fb_stride, far_rect, &s, &st),
                  KIRA_CHART_OK, "fully off-screen sparkline is safe no-op");

    free(fb);
}

/* -------------------------------------------------------------------------
 * 4. Horizontal Usage Meter (kira_chart_draw_bar)
 * ------------------------------------------------------------------------- */
static void test_usage_bar_rendering(void)
{
    const uint32_t fb_w = 140U;
    const uint32_t fb_h = 40U;
    const uint32_t fb_stride = 144U;
    const uint32_t bg = 0xFF000000U;
    const uint32_t pad_sentinel = 0xCAFEBABEU;

    uint32_t *fb = (uint32_t *)malloc((size_t)fb_stride * (size_t)fb_h * sizeof(uint32_t));
    EXPECT_TRUE(fb != NULL, "allocated bar framebuffer");
    if (fb == NULL) {
        return;
    }

    /* Reset helper */
    for (uint32_t y = 0U; y < fb_h; y++) {
        for (uint32_t x = 0U; x < fb_stride; x++) {
            fb[(size_t)y * fb_stride + x] = (x < fb_w) ? bg : pad_sentinel;
        }
    }

    /* Sharp-corner solid bar at 37.5% to verify exact sub-pixel right edge */
    kira_chart_bar_style_t st;
    kira_chart_bar_style_default(&st);
    st.track_color    = KIRA_CHART_ARGB(255U, 0U, 0U, 0U);
    st.fill_color     = KIRA_CHART_ARGB(255U, 0U, 200U, 100U);
    st.fill_end_color = 0U; /* solid */
    st.border_color   = 0U;
    st.corner_radius  = 0U;

    kira_chart_rect_t bar_rect = { 10, 10, 100, 12 };
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect,
                                      37.5f, 0.0f, 100.0f, &st),
                  KIRA_CHART_OK, "draw 37.5% bar succeeded");

    /* Pixel lx=36 (x=46) must be 100% filled green */
    uint32_t p_inside = fb[(size_t)15U * fb_stride + 46U];
    EXPECT_EQ_U32(p_inside, KIRA_CHART_ARGB(255U, 0U, 200U, 100U), "lx=36 is fully filled");

    /* Pixel lx=37 (x=47) must be ~50% anti-aliased edge (G ~ 100, B ~ 50) */
    uint32_t p_edge = fb[(size_t)15U * fb_stride + 47U];
    EXPECT_TRUE(kira_chart_argb_g(p_edge) >= 98U && kira_chart_argb_g(p_edge) <= 102U,
                "lx=37 sub-pixel edge G ~ 100");
    EXPECT_TRUE(kira_chart_argb_b(p_edge) >= 49U && kira_chart_argb_b(p_edge) <= 51U,
                "lx=37 sub-pixel edge B ~ 50");

    /* Pixel lx=38 (x=48) must be unfilled track (black) */
    uint32_t p_track = fb[(size_t)15U * fb_stride + 48U];
    EXPECT_EQ_U32(p_track, KIRA_CHART_ARGB(255U, 0U, 0U, 0U), "lx=38 is track only");

    /* Warning threshold (>= 0.75) switches to amber */
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect,
                                      80.0f, 0.0f, 100.0f, &st),
                  KIRA_CHART_OK, "draw 80% warn bar");
    uint32_t p_warn = fb[(size_t)15U * fb_stride + 20U];
    EXPECT_EQ_U32(p_warn, KIRA_CHART_COLOR_AMBER_WARN, "80% triggers warn_color");

    /* Critical threshold (>= 0.90) switches to coral */
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect,
                                      95.0f, 0.0f, 100.0f, &st),
                  KIRA_CHART_OK, "draw 95% crit bar");
    uint32_t p_crit = fb[(size_t)15U * fb_stride + 20U];
    EXPECT_EQ_U32(p_crit, KIRA_CHART_COLOR_CORAL_CRIT, "95% triggers crit_color");

    /* Rounded corners leave outermost corner pixel untouched */
    for (uint32_t y = 0U; y < fb_h; y++) {
        for (uint32_t x = 0U; x < fb_w; x++) {
            fb[(size_t)y * fb_stride + x] = bg;
        }
    }
    st.corner_radius = 6U;
    st.segments = 4U;
    st.tick_color = KIRA_CHART_ARGB(180U, 255U, 255U, 255U);
    st.border_color = KIRA_CHART_COLOR_PANEL_BORDER;
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect,
                                      60.0f, 0.0f, 100.0f, &st),
                  KIRA_CHART_OK, "draw rounded segmented bar");

    /* Top-left corner pixel (10, 10) is outside radius 6 circle -> stays bg */
    EXPECT_EQ_U32(fb[(size_t)10U * fb_stride + 10U], bg, "rounded corner pixel stays untouched");

    /* Verify stride padding sentinel was never touched */
    bool stride_ok = true;
    for (uint32_t y = 0U; y < fb_h; y++) {
        for (uint32_t x = fb_w; x < fb_stride; x++) {
            if (fb[(size_t)y * fb_stride + x] != pad_sentinel) {
                stride_ok = false;
            }
        }
    }
    EXPECT_TRUE(stride_ok, "usage bar never writes into stride padding");

    /* Edge values: clamped < min, > max, NaN, inverted bounds */
    volatile float zero = 0.0f;
    float nan_val = zero / zero;
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect, -50.0f, 0.0f, 100.0f, NULL),
                  KIRA_CHART_OK, "below-min clamps cleanly");
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect, 250.0f, 0.0f, 100.0f, NULL),
                  KIRA_CHART_OK, "above-max clamps cleanly");
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect, nan_val, 0.0f, 100.0f, NULL),
                  KIRA_CHART_OK, "NaN value degrades safely to 0%");
    EXPECT_EQ_INT(kira_chart_draw_bar(fb, fb_w, fb_h, fb_stride, bar_rect, 50.0f, 100.0f, 100.0f, NULL),
                  KIRA_CHART_OK, "equal min/max degrades safely to 0%");

    free(fb);
}

/* -------------------------------------------------------------------------
 * 5. Argument Validation & Error Paths
 * ------------------------------------------------------------------------- */
static void test_error_handling(void)
{
    uint32_t dummy[16];
    kira_chart_series_t s;
    (void)kira_chart_series_init(&s, 8U, 0.0f, 100.0f, false);
    kira_chart_rect_t ok_rect = { 0, 0, 4, 4 };
    kira_chart_rect_t bad_rect = { 0, 0, 0, 4 };

    EXPECT_EQ_INT(kira_chart_draw_sparkline(NULL, 4U, 4U, 4U, ok_rect, &s, NULL),
                  KIRA_CHART_ERR_ARGS, "sparkline NULL fb");
    EXPECT_EQ_INT(kira_chart_draw_sparkline(dummy, 4U, 4U, 4U, ok_rect, NULL, NULL),
                  KIRA_CHART_ERR_ARGS, "sparkline NULL series");
    EXPECT_EQ_INT(kira_chart_draw_sparkline(dummy, 4U, 4U, 2U, ok_rect, &s, NULL),
                  KIRA_CHART_ERR_ARGS, "sparkline stride < width");
    EXPECT_EQ_INT(kira_chart_draw_sparkline(dummy, 4U, 4U, 4U, bad_rect, &s, NULL),
                  KIRA_CHART_ERR_ARGS, "sparkline zero rect width");

    EXPECT_EQ_INT(kira_chart_draw_bar(NULL, 4U, 4U, 4U, ok_rect, 50.0f, 0.0f, 100.0f, NULL),
                  KIRA_CHART_ERR_ARGS, "bar NULL fb");
    EXPECT_EQ_INT(kira_chart_draw_bar(dummy, 4U, 4U, 2U, ok_rect, 50.0f, 0.0f, 100.0f, NULL),
                  KIRA_CHART_ERR_ARGS, "bar stride < width");
    EXPECT_EQ_INT(kira_chart_draw_bar(dummy, 4U, 4U, 4U, bad_rect, 50.0f, 0.0f, 100.0f, NULL),
                  KIRA_CHART_ERR_ARGS, "bar zero rect width");
}

int main(void)
{
    test_blending_and_lerp();
    test_ring_buffer_series();
    test_sparkline_rendering();
    test_usage_bar_rendering();
    test_error_handling();

    printf("KiraOS v%s Chart Renderer Tests: %d passed, %d failed\n",
           KIRA_CHART_VERSION, g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
