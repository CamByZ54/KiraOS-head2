#include "kira_a11y.h"

#include <stdio.h>
#include <string.h>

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

#define EXPECT_EQ_U32(actual, expected, msg) do { \
    uint32_t _a = (actual); \
    uint32_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got 0x%08X, expected 0x%08X)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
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

#define EXPECT_STR_EQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got \"%s\", expected \"%s\")\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

static void test_wcag_luminance_and_contrast(void) {
    const uint32_t black = KIRA_A11Y_ARGB(0xFF, 0x00, 0x00, 0x00);
    const uint32_t white = KIRA_A11Y_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
    const uint32_t red   = KIRA_A11Y_ARGB(0xFF, 0xFF, 0x00, 0x00);
    const uint32_t green = KIRA_A11Y_ARGB(0xFF, 0x00, 0xFF, 0x00);
    const uint32_t blue  = KIRA_A11Y_ARGB(0xFF, 0x00, 0x00, 0xFF);

    /* Endpoint luminances */
    EXPECT_NEAR(kira_a11y_relative_luminance(black), 0.0, 1e-9, "black luminance == 0.0");
    EXPECT_NEAR(kira_a11y_relative_luminance(white), 1.0, 1e-9, "white luminance == 1.0");
    EXPECT_NEAR(kira_a11y_relative_luminance(red),   0.2126, 1e-6, "red luminance == 0.2126");
    EXPECT_NEAR(kira_a11y_relative_luminance(green), 0.7152, 1e-6, "green luminance == 0.7152");
    EXPECT_NEAR(kira_a11y_relative_luminance(blue),  0.0722, 1e-6, "blue luminance == 0.0722");

    /* Monotonicity of sRGB-to-linear LUT */
    bool monotonic = true;
    for (int i = 1; i < 256; i++) {
        if (!(kira_a11y_channel_linear((uint8_t)i) > kira_a11y_channel_linear((uint8_t)(i - 1)))) {
            monotonic = false;
            break;
        }
    }
    EXPECT_TRUE(monotonic, "sRGB-to-linear LUT is strictly increasing");
    EXPECT_NEAR(kira_a11y_channel_linear(128U), 0.2158605, 1e-6, "sRGB 128 linear value");

    /* Contrast ratios & symmetry */
    EXPECT_NEAR(kira_a11y_contrast_ratio(black, white), 21.0, 1e-6, "black/white ratio == 21:1");
    EXPECT_NEAR(kira_a11y_contrast_ratio(white, black), 21.0, 1e-6, "white/black ratio symmetric");
    EXPECT_NEAR(kira_a11y_contrast_ratio(red, red),     1.0,  1e-6, "identical colors ratio == 1:1");

    /* Reference WCAG pairs:
     * #767676 on #FFFFFF -> ~4.54:1 (passes AA normal, fails AAA normal)
     * #595959 on #FFFFFF -> ~7.00:1 (passes AAA normal)
     * #949494 on #FFFFFF -> ~3.03:1 (passes AA large only, fails AA normal)
     * #CCCCCC on #FFFFFF -> ~1.61:1 (FAIL) */
    const uint32_t gray_aa       = KIRA_A11Y_ARGB(0xFF, 0x76, 0x76, 0x76);
    const uint32_t gray_aaa      = KIRA_A11Y_ARGB(0xFF, 0x59, 0x59, 0x59);
    const uint32_t gray_aa_large = KIRA_A11Y_ARGB(0xFF, 0x94, 0x94, 0x94);
    const uint32_t gray_fail     = KIRA_A11Y_ARGB(0xFF, 0xCC, 0xCC, 0xCC);

    kira_wcag_report_t r_aa = kira_a11y_eval_contrast(gray_aa, white);
    EXPECT_NEAR(r_aa.ratio, 4.542, 0.01, "#767676 on white ~4.54:1");
    EXPECT_TRUE(r_aa.aa_normal && r_aa.aa_large && r_aa.aaa_large && !r_aa.aaa_normal,
                "#767676 meets AA normal & AAA large, not AAA normal");
    EXPECT_EQ_INT((int)r_aa.level, (int)KIRA_WCAG_AA, "#767676 level is AA");
    EXPECT_STR_EQ(kira_a11y_wcag_level_name(r_aa.level), "AA", "AA level name");

    kira_wcag_report_t r_aaa = kira_a11y_eval_contrast(gray_aaa, white);
    EXPECT_TRUE(r_aaa.ratio >= 7.0 && r_aaa.aaa_normal, "#595959 on white meets AAA normal");
    EXPECT_EQ_INT((int)r_aaa.level, (int)KIRA_WCAG_AAA, "#595959 level is AAA");

    kira_wcag_report_t r_large = kira_a11y_eval_contrast(gray_aa_large, white);
    EXPECT_TRUE(r_large.aa_large && !r_large.aa_normal, "#949494 passes AA large only");
    EXPECT_EQ_INT((int)r_large.level, (int)KIRA_WCAG_AA_LARGE_ONLY, "#949494 level is AA-Large");

    kira_wcag_report_t r_fail = kira_a11y_eval_contrast(gray_fail, white);
    EXPECT_TRUE(!r_fail.aa_large && !r_fail.ui_component, "#CCCCCC fails all WCAG checks");
    EXPECT_EQ_INT((int)r_fail.level, (int)KIRA_WCAG_FAIL, "#CCCCCC level is FAIL");

    EXPECT_TRUE(kira_a11y_meets_aa(gray_aa, white, false), "meets_aa normal true");
    EXPECT_TRUE(!kira_a11y_meets_aa(gray_aa_large, white, false), "meets_aa normal false for AA-large");
    EXPECT_TRUE(kira_a11y_meets_aa(gray_aa_large, white, true), "meets_aa large true");
    EXPECT_TRUE(kira_a11y_meets_aaa(gray_aaa, white, false), "meets_aaa normal true");
    EXPECT_TRUE(!kira_a11y_meets_aaa(gray_aa, white, false), "meets_aaa normal false for AA");

    /* Best text color */
    EXPECT_EQ_U32(kira_a11y_best_text_color(white), black, "best text on white is black");
    EXPECT_EQ_U32(kira_a11y_best_text_color(black), white, "best text on black is white");
    EXPECT_EQ_U32(kira_a11y_best_text_color(KIRA_A11Y_ARGB(0xFF, 0xFF, 0xEE, 0x00)),
                  black, "best text on bright yellow is black");
    EXPECT_EQ_U32(kira_a11y_best_text_color(KIRA_A11Y_ARGB(0xFF, 0x10, 0x18, 0x30)),
                  white, "best text on dark navy is white");

    /* Alpha compositing contrast */
    uint32_t half_black = KIRA_A11Y_ARGB(0x80, 0x00, 0x00, 0x00);
    double c_alpha = kira_a11y_contrast_ratio_alpha(half_black, white);
    EXPECT_TRUE(c_alpha > 3.5 && c_alpha < 4.5, "50% alpha black on white yields ~3.9:1 contrast");
}

static void test_color_vision_and_high_contrast_filters(void) {
    const uint32_t black = KIRA_A11Y_ARGB(0xAA, 0x00, 0x00, 0x00);
    const uint32_t white = KIRA_A11Y_ARGB(0x7F, 0xFF, 0xFF, 0xFF);
    const uint32_t gray  = KIRA_A11Y_ARGB(0xCC, 0x80, 0x80, 0x80);
    const uint32_t red   = KIRA_A11Y_ARGB(0x55, 0xFF, 0x00, 0x00);
    const uint32_t green = KIRA_A11Y_ARGB(0x66, 0x00, 0xFF, 0x00);
    const uint32_t blue  = KIRA_A11Y_ARGB(0x77, 0x00, 0x00, 0xFF);

    /* Filter NONE is identity */
    EXPECT_EQ_U32(kira_a11y_filter_pixel(red, KIRA_A11Y_FILTER_NONE), red, "NONE filter is identity");

    /* Dichromacy matrices preserve alpha, black, white, and neutral grays */
    const kira_a11y_filter_t cvd_filters[3] = {
        KIRA_A11Y_FILTER_PROTANOPIA,
        KIRA_A11Y_FILTER_DEUTERANOPIA,
        KIRA_A11Y_FILTER_TRITANOPIA
    };
    for (int i = 0; i < 3; i++) {
        EXPECT_EQ_U32(kira_a11y_filter_pixel(black, cvd_filters[i]), black, "CVD preserves black & alpha");
        EXPECT_EQ_U32(kira_a11y_filter_pixel(white, cvd_filters[i]), white, "CVD preserves white & alpha");
        EXPECT_EQ_U32(kira_a11y_filter_pixel(gray,  cvd_filters[i]), gray,  "CVD preserves neutral gray & alpha");
    }

    /* Protanopia transforms pure red -> olive/yellowish and preserves alpha 0x55 */
    uint32_t p_red = kira_a11y_filter_pixel(red, KIRA_A11Y_FILTER_PROTANOPIA);
    EXPECT_EQ_INT(kira_a11y_argb_a(p_red), 0x55, "protanopia preserves alpha");
    EXPECT_TRUE(kira_a11y_argb_r(p_red) < 160U && kira_a11y_argb_g(p_red) > 130U &&
                kira_a11y_argb_b(p_red) == 0U, "protanopia shifts pure red toward yellow-olive");

    /* Deuteranopia transforms pure green and preserves alpha 0x66 */
    uint32_t d_green = kira_a11y_filter_pixel(green, KIRA_A11Y_FILTER_DEUTERANOPIA);
    EXPECT_EQ_INT(kira_a11y_argb_a(d_green), 0x66, "deuteranopia preserves alpha");
    EXPECT_TRUE(kira_a11y_argb_r(d_green) > 80U && kira_a11y_argb_g(d_green) < 90U &&
                kira_a11y_argb_b(d_green) > 65U, "deuteranopia shifts pure green");

    /* Tritanopia transforms pure blue toward teal/cyan and preserves alpha 0x77 */
    uint32_t t_blue = kira_a11y_filter_pixel(blue, KIRA_A11Y_FILTER_TRITANOPIA);
    EXPECT_EQ_INT(kira_a11y_argb_a(t_blue), 0x77, "tritanopia preserves alpha");
    EXPECT_TRUE(kira_a11y_argb_r(t_blue) == 0U && kira_a11y_argb_g(t_blue) > 135U &&
                kira_a11y_argb_b(t_blue) > 125U, "tritanopia shifts pure blue toward cyan");

    /* High contrast increases separation between dark and light midtones */
    uint32_t dark_mid  = KIRA_A11Y_ARGB(0xFF, 0x50, 0x50, 0x50);
    uint32_t light_mid = KIRA_A11Y_ARGB(0xFF, 0xB0, 0xB0, 0xB0);
    double before_ratio = kira_a11y_contrast_ratio(dark_mid, light_mid);
    uint32_t hc_dark  = kira_a11y_filter_pixel(dark_mid, KIRA_A11Y_FILTER_HIGH_CONTRAST);
    uint32_t hc_light = kira_a11y_filter_pixel(light_mid, KIRA_A11Y_FILTER_HIGH_CONTRAST);
    double after_ratio = kira_a11y_contrast_ratio(hc_dark, hc_light);
    EXPECT_TRUE(after_ratio > before_ratio * 2.0, "high-contrast filter strongly boosts contrast ratio");

    /* Partial strength blending */
    EXPECT_EQ_U32(kira_a11y_filter_pixel_ex(red, KIRA_A11Y_FILTER_PROTANOPIA, 0.0f),
                  red, "strength 0.0 returns original pixel");
    uint32_t half_red = kira_a11y_filter_pixel_ex(red, KIRA_A11Y_FILTER_PROTANOPIA, 0.5f);
    EXPECT_TRUE(kira_a11y_argb_r(half_red) > kira_a11y_argb_r(p_red) &&
                kira_a11y_argb_r(half_red) < 255U, "strength 0.5 interpolates between original and filtered");

    /* Buffer filtering (in-place & out-of-place & error handling) */
    uint32_t buf[4] = { black, white, red, blue };
    uint32_t out[4] = { 0, 0, 0, 0 };
    EXPECT_EQ_INT(kira_a11y_filter_buffer_ex(buf, out, 4U, KIRA_A11Y_FILTER_INVERT, 1.0f),
                  0, "buffer invert succeeds");
    EXPECT_EQ_U32(out[0], KIRA_A11Y_ARGB(0xAA, 0xFF, 0xFF, 0xFF), "invert black -> white preserving alpha");
    EXPECT_EQ_U32(out[1], KIRA_A11Y_ARGB(0x7F, 0x00, 0x00, 0x00), "invert white -> black preserving alpha");

    EXPECT_EQ_INT(kira_a11y_filter_buffer(buf, 4U, KIRA_A11Y_FILTER_ACHROMATOPSIA),
                  0, "in-place achromatopsia succeeds");
    EXPECT_TRUE(kira_a11y_argb_r(buf[2]) == kira_a11y_argb_g(buf[2]) &&
                kira_a11y_argb_g(buf[2]) == kira_a11y_argb_b(buf[2]),
                "achromatopsia produces grayscale pixel");

    EXPECT_EQ_INT(kira_a11y_filter_buffer(NULL, 4U, KIRA_A11Y_FILTER_PROTANOPIA),
                  -1, "NULL buffer with count>0 fails");
    EXPECT_EQ_INT(kira_a11y_filter_buffer(buf, 4U, (kira_a11y_filter_t)99),
                  -1, "invalid filter enum fails");
    EXPECT_STR_EQ(kira_a11y_filter_name(KIRA_A11Y_FILTER_PROTANOPIA), "protanopia", "filter name");
}

static void test_magnifier_viewport(void) {
    kira_a11y_rect_t vp;

    /* Center focus at 2.0x on 1920x1080 */
    kira_a11y_magnifier_t mag = { 1920, 1080, 960, 540, 2.0f };
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(&mag, &vp), 0, "center 2x viewport succeeds");
    EXPECT_EQ_INT(vp.w, 960, "2x viewport width == 960");
    EXPECT_EQ_INT(vp.h, 540, "2x viewport height == 540");
    EXPECT_EQ_INT(vp.x, 480, "2x centered x == 480");
    EXPECT_EQ_INT(vp.y, 270, "2x centered y == 270");

    /* Top-left corner clamping (including negative focus) */
    mag.focus_x = -50;
    mag.focus_y = 10;
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(&mag, &vp), 0, "top-left clamp succeeds");
    EXPECT_EQ_INT(vp.x, 0, "clamped x == 0");
    EXPECT_EQ_INT(vp.y, 0, "clamped y == 0");

    /* Bottom-right corner clamping (beyond screen) */
    mag.focus_x = 2500;
    mag.focus_y = 2000;
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(&mag, &vp), 0, "bottom-right clamp succeeds");
    EXPECT_EQ_INT(vp.x, 960, "clamped x == screen_w - vw");
    EXPECT_EQ_INT(vp.y, 540, "clamped y == screen_h - vh");
    EXPECT_TRUE(vp.x + vp.w == 1920 && vp.y + vp.h == 1080, "viewport stays strictly inside screen");

    /* Zoom <= 1.0 returns full screen */
    mag.zoom = 0.5f;
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(&mag, &vp), 0, "zoom < 1 clamps to 1x");
    EXPECT_TRUE(vp.x == 0 && vp.y == 0 && vp.w == 1920 && vp.h == 1080, "1x returns full screen");

    /* Zoom > MAX clamps to KIRA_A11Y_ZOOM_MAX (16.0x) */
    mag.focus_x = 960;
    mag.focus_y = 540;
    mag.zoom = 100.0f;
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(&mag, &vp), 0, "zoom > max clamps to 16x");
    EXPECT_EQ_INT(vp.w, 120, "16x width == 120");
    EXPECT_EQ_INT(vp.h, 68,  "16x height == 68");

    /* Coordinate mapping */
    mag.zoom = 2.0f;
    kira_a11y_magnifier_viewport(&mag, &vp);
    int32_t mx = 0, my = 0;
    EXPECT_EQ_INT(kira_a11y_magnifier_map_point(&vp, 1920, 1080, 960, 540, &mx, &my),
                  0, "map focus point succeeds");
    EXPECT_EQ_INT(mx, 960, "center focus maps to screen center X");
    EXPECT_EQ_INT(my, 540, "center focus maps to screen center Y");

    /* Invalid inputs */
    kira_a11y_magnifier_t bad = { 0, 1080, 0, 0, 2.0f };
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(&bad, &vp), -1, "zero screen_w fails");
    EXPECT_EQ_INT(kira_a11y_magnifier_viewport(NULL, &vp), -1, "NULL mag fails");
}

static void test_screen_reader_announcements(void) {
    char buf[256];

    /* Simple button */
    kira_a11y_node_t btn = {
        .role = KIRA_A11Y_ROLE_BUTTON,
        .label = "Save",
        .value = NULL,
        .hint = "Press Enter to save",
        .states = KIRA_A11Y_STATE_FOCUSED,
        .pos_in_set = 0,
        .set_size = 0
    };
    int len = kira_a11y_format_announcement(&btn, buf, sizeof(buf));
    EXPECT_TRUE(len > 0, "button announcement non-empty");
    EXPECT_STR_EQ(buf, "Save, button, Press Enter to save", "button announcement format");

    /* Checked checkbox */
    kira_a11y_node_t cb = {
        .role = KIRA_A11Y_ROLE_CHECKBOX,
        .label = "Dark mode",
        .value = NULL,
        .hint = NULL,
        .states = KIRA_A11Y_STATE_CHECKED,
        .pos_in_set = 0,
        .set_size = 0
    };
    kira_a11y_format_announcement(&cb, buf, sizeof(buf));
    EXPECT_STR_EQ(buf, "Dark mode, checkbox, checked", "checked checkbox announcement");

    /* Disabled off toggle */
    kira_a11y_node_t tog = {
        .role = KIRA_A11Y_ROLE_TOGGLE,
        .label = "Bluetooth",
        .value = NULL,
        .hint = NULL,
        .states = KIRA_A11Y_STATE_DISABLED,
        .pos_in_set = 0,
        .set_size = 0
    };
    kira_a11y_format_announcement(&tog, buf, sizeof(buf));
    EXPECT_STR_EQ(buf, "Bluetooth, toggle, off, disabled", "disabled off toggle announcement");

    /* Tab with selected state and set position */
    kira_a11y_node_t tab = {
        .role = KIRA_A11Y_ROLE_TAB,
        .label = "Display",
        .value = NULL,
        .hint = NULL,
        .states = KIRA_A11Y_STATE_SELECTED,
        .pos_in_set = 2,
        .set_size = 5
    };
    kira_a11y_format_announcement(&tab, buf, sizeof(buf));
    EXPECT_STR_EQ(buf, "Display, tab, selected, 2 of 5", "tab set-position announcement");

    /* Slider with value */
    kira_a11y_node_t slider = {
        .role = KIRA_A11Y_ROLE_SLIDER,
        .label = "Volume",
        .value = "75%",
        .hint = NULL,
        .states = KIRA_A11Y_STATE_NONE,
        .pos_in_set = 0,
        .set_size = 0
    };
    kira_a11y_format_announcement(&slider, buf, sizeof(buf));
    EXPECT_STR_EQ(buf, "Volume, slider, 75%", "slider value announcement");

    /* Truncation safety on tiny buffer */
    char tiny[12];
    int tlen = kira_a11y_format_announcement(&btn, tiny, sizeof(tiny));
    EXPECT_EQ_INT(tlen, 11, "tiny buffer truncates cleanly to buf_size - 1");
    EXPECT_TRUE(tiny[11] == '\0', "tiny buffer is NUL-terminated");

    /* Invalid args */
    EXPECT_EQ_INT(kira_a11y_format_announcement(NULL, buf, sizeof(buf)), -1, "NULL node fails");
    EXPECT_EQ_INT(kira_a11y_format_announcement(&btn, buf, 0U), -1, "zero buf_size fails");

    /* Config defaults */
    kira_a11y_config_t cfg;
    kira_a11y_config_default(&cfg);
    EXPECT_EQ_INT((int)cfg.color_filter, (int)KIRA_A11Y_FILTER_NONE, "default filter is NONE");
    EXPECT_NEAR((double)cfg.magnifier_zoom, 1.0, 1e-6, "default zoom is 1.0");
    EXPECT_TRUE(!cfg.screen_reader_enabled && !cfg.high_contrast_ui, "defaults start disabled");
}

int main(void) {
    test_wcag_luminance_and_contrast();
    test_color_vision_and_high_contrast_filters();
    test_magnifier_viewport();
    test_screen_reader_announcements();

    printf("KiraOS A11y v%s tests: %d passed, %d failed\n",
           KIRA_A11Y_VERSION, g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
