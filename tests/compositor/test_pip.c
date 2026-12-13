#include "kira_pip.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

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
        fprintf(stderr, "FAIL [%s:%d]: %s (got %u, expected %u)\n", \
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

/* --------------------------------------------------------------------------
 * 1. Initialization, Insets & Work Area
 * -------------------------------------------------------------------------- */
static void test_init_and_work_area(void) {
    kira_pip_manager_t mgr;
    kira_pip_rect_t vp = {0, 0, 1920, 1080};
    kira_pip_insets_t insets = {
        .topbar = 32,
        .dock = 72,
        .margin_x = 16,
        .margin_y = 12
    };

    EXPECT_EQ_INT(kira_pip_init(NULL, vp, insets), KIRA_PIP_ERR_ARGS,
                  "init rejects NULL mgr");
    EXPECT_EQ_INT(kira_pip_init(&mgr, (kira_pip_rect_t){0, 0, 0, 1080}, insets),
                  KIRA_PIP_ERR_ARGS, "init rejects zero width viewport");
    EXPECT_EQ_INT(kira_pip_init(&mgr, vp, (kira_pip_insets_t){-1, 0, 0, 0}),
                  KIRA_PIP_ERR_ARGS, "init rejects negative inset");
    EXPECT_EQ_INT(kira_pip_init(&mgr, (kira_pip_rect_t){0, 0, 100, 100},
                                (kira_pip_insets_t){60, 50, 0, 0}),
                  KIRA_PIP_ERR_BOUNDS, "init rejects insets exceeding viewport");

    EXPECT_EQ_INT(kira_pip_init(&mgr, vp, insets), KIRA_PIP_OK,
                  "init succeeds with valid 1080p viewport and insets");

    kira_pip_rect_t work = {0};
    EXPECT_EQ_INT(kira_pip_get_work_area(&mgr, &work), KIRA_PIP_OK,
                  "get_work_area succeeds");
    EXPECT_EQ_INT(work.x, 16, "work.x = margin_x");
    EXPECT_EQ_INT(work.y, 44, "work.y = topbar(32) + margin_y(12)");
    EXPECT_EQ_INT(work.width, 1888, "work.width = 1920 - 2*16");
    EXPECT_EQ_INT(work.height, 952, "work.height = 1080 - 32 - 72 - 2*12");
}

/* --------------------------------------------------------------------------
 * 2. Aspect Ratio Normalization & Exact Clamping (16:9, 4:3, 21:9)
 * -------------------------------------------------------------------------- */
static void test_aspect_ratio_clamping(void) {
    kira_pip_aspect_t a16_9 = kira_pip_aspect_normalize(1920U, 1080U);
    EXPECT_EQ_U32(a16_9.num, 16U, "1920:1080 reduces num to 16");
    EXPECT_EQ_U32(a16_9.den, 9U, "1920:1080 reduces den to 9");

    kira_pip_aspect_t a21_9 = kira_pip_aspect_from_preset(KIRA_PIP_ASPECT_21_9);
    EXPECT_EQ_U32(a21_9.num, 7U, "21:9 preset reduces num to 7");
    EXPECT_EQ_U32(a21_9.den, 3U, "21:9 preset reduces den to 3");

    kira_pip_aspect_t a4_3 = kira_pip_aspect_from_preset(KIRA_PIP_ASPECT_4_3);
    EXPECT_EQ_U32(a4_3.num, 4U, "4:3 preset num = 4");
    EXPECT_EQ_U32(a4_3.den, 3U, "4:3 preset den = 3");

    kira_pip_aspect_t invalid = kira_pip_aspect_normalize(16U, 0U);
    EXPECT_EQ_U32(invalid.num, 0U, "zero den returns invalid aspect");

    kira_pip_rect_t work = {16, 44, 1888, 952};
    kira_pip_size_limits_t lim = {160, 90, 640, 480};
    int32_t w = 0, h = 0;

    /* 16:9 min clamp */
    EXPECT_EQ_INT(kira_pip_clamp_size(a16_9, lim, work, 50, 0, false, &w, &h),
                  KIRA_PIP_OK, "16:9 min clamp succeeds");
    EXPECT_EQ_INT(w, 160, "16:9 min clamped width = 160");
    EXPECT_EQ_INT(h, 90, "16:9 min clamped height = 90");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w, h, a16_9), "16:9 min is exact");

    /* 16:9 max clamp */
    EXPECT_EQ_INT(kira_pip_clamp_size(a16_9, lim, work, 1200, 0, false, &w, &h),
                  KIRA_PIP_OK, "16:9 max clamp succeeds");
    EXPECT_EQ_INT(w, 640, "16:9 max clamped width = 640");
    EXPECT_EQ_INT(h, 360, "16:9 max clamped height = 360");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w, h, a16_9), "16:9 max is exact");

    /* 4:3 intermediate & max clamp */
    EXPECT_EQ_INT(kira_pip_clamp_size(a4_3, lim, work, 333, 0, false, &w, &h),
                  KIRA_PIP_OK, "4:3 mid clamp succeeds");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w, h, a4_3), "4:3 mid is exact");
    EXPECT_TRUE(w >= 160 && w <= 640 && h >= 90 && h <= 480, "4:3 within limits");

    EXPECT_EQ_INT(kira_pip_clamp_size(a4_3, lim, work, 999, 0, false, &w, &h),
                  KIRA_PIP_OK, "4:3 max clamp succeeds");
    EXPECT_EQ_INT(w, 640, "4:3 max width = 640");
    EXPECT_EQ_INT(h, 480, "4:3 max height = 480");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w, h, a4_3), "4:3 max is exact");

    /* 21:9 (7:3) min, mid, and max clamps */
    EXPECT_EQ_INT(kira_pip_clamp_size(a21_9, lim, work, 100, 0, false, &w, &h),
                  KIRA_PIP_OK, "21:9 min clamp succeeds");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w, h, a21_9), "21:9 min is exact");
    EXPECT_TRUE(w >= 160 && h >= 90, "21:9 min satisfies both min_w and min_h");
    /* ceil(90/3)=30 -> 30*7=210, 30*3=90 */
    EXPECT_EQ_INT(w, 210, "21:9 min exact width = 210");
    EXPECT_EQ_INT(h, 90, "21:9 min exact height = 90");

    EXPECT_EQ_INT(kira_pip_clamp_size(a21_9, lim, work, 900, 0, false, &w, &h),
                  KIRA_PIP_OK, "21:9 max clamp succeeds");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w, h, a21_9), "21:9 max is exact");
    /* floor(640/7)=91 -> 91*7=637, 91*3=273 */
    EXPECT_EQ_INT(w, 637, "21:9 max exact width = 637");
    EXPECT_EQ_INT(h, 273, "21:9 max exact height = 273");

    /* Height-driven clamping */
    EXPECT_EQ_INT(kira_pip_clamp_size(a16_9, lim, work, 0, 270, true, &w, &h),
                  KIRA_PIP_OK, "16:9 height-driven clamp succeeds");
    EXPECT_EQ_INT(w, 480, "16:9 height=270 -> width=480");
    EXPECT_EQ_INT(h, 270, "16:9 height=270 -> height=270");
}

/* --------------------------------------------------------------------------
 * 3. Corner Snapping Respecting Topbar, Dock & Margin Insets
 * -------------------------------------------------------------------------- */
static void test_magnetic_corner_snapping(void) {
    kira_pip_manager_t mgr;
    kira_pip_rect_t vp = {0, 0, 1920, 1080};
    kira_pip_insets_t insets = {
        .topbar = 40,
        .dock = 80,
        .margin_x = 20,
        .margin_y = 16
    };
    /* Work area: x=20, y=56, w=1880, h=928 -> right=1900, bottom=984 */
    EXPECT_EQ_INT(kira_pip_init(&mgr, vp, insets), KIRA_PIP_OK, "init ok");

    kira_pip_create_params_t p = {
        .title = "YouTube PiP",
        .aspect = kira_pip_aspect_from_preset(KIRA_PIP_ASPECT_16_9),
        .initial_width = 320,
        .initial_corner = KIRA_PIP_CORNER_BOTTOM_RIGHT
    };
    uint32_t id = 0;
    EXPECT_EQ_INT(kira_pip_create(&mgr, &p, &id), KIRA_PIP_OK, "create 16:9 PiP");

    const kira_pip_window_t *w = kira_pip_get(&mgr, id);
    EXPECT_TRUE(w != NULL, "window exists");
    EXPECT_EQ_INT(w->rect.width, 320, "initial width = 320");
    EXPECT_EQ_INT(w->rect.height, 180, "initial height = 180");
    EXPECT_EQ_INT(w->rect.x, 1900 - 320, "BOTTOM_RIGHT x respects right margin");
    EXPECT_EQ_INT(w->rect.y, 984 - 180, "BOTTOM_RIGHT y respects dock + margin_y");

    /* Verify all 4 corner slots explicitly */
    EXPECT_EQ_INT(kira_pip_snap_to_corner(&mgr, id, KIRA_PIP_CORNER_TOP_LEFT, false),
                  KIRA_PIP_OK, "snap TOP_LEFT");
    EXPECT_EQ_INT(w->rect.x, 20, "TOP_LEFT x = margin_x(20)");
    EXPECT_EQ_INT(w->rect.y, 56, "TOP_LEFT y = topbar(40) + margin_y(16)");

    EXPECT_EQ_INT(kira_pip_snap_to_corner(&mgr, id, KIRA_PIP_CORNER_TOP_RIGHT, false),
                  KIRA_PIP_OK, "snap TOP_RIGHT");
    EXPECT_EQ_INT(w->rect.x, 1580, "TOP_RIGHT x = 1900 - 320");
    EXPECT_EQ_INT(w->rect.y, 56, "TOP_RIGHT y = 56");

    EXPECT_EQ_INT(kira_pip_snap_to_corner(&mgr, id, KIRA_PIP_CORNER_BOTTOM_LEFT, false),
                  KIRA_PIP_OK, "snap BOTTOM_LEFT");
    EXPECT_EQ_INT(w->rect.x, 20, "BOTTOM_LEFT x = 20");
    EXPECT_EQ_INT(w->rect.y, 804, "BOTTOM_LEFT y = 984 - 180");

    /* Interactive drag near TOP_LEFT triggers magnetic proximity preview */
    EXPECT_EQ_INT(kira_pip_begin_drag(&mgr, id, 40, 824), KIRA_PIP_OK, "begin drag");
    EXPECT_TRUE(w->dragging && !w->snapped, "window in dragging state");

    /* Drag into center: outside magnetic threshold */
    EXPECT_EQ_INT(kira_pip_update_drag(&mgr, id, 900, 500), KIRA_PIP_OK, "drag center");
    EXPECT_TRUE(!w->magnet_active, "magnet inactive in center");

    /* Drag within 30px of TOP_RIGHT (1580, 56): pointer = (1580 - 20 + 20, 56 + 15 + 20) */
    EXPECT_EQ_INT(kira_pip_update_drag(&mgr, id, 1580, 91), KIRA_PIP_OK, "drag near TOP_RIGHT");
    EXPECT_TRUE(w->magnet_active, "magnet active near TOP_RIGHT");
    EXPECT_EQ_INT((int)w->magnet_corner, (int)KIRA_PIP_CORNER_TOP_RIGHT,
                  "magnet preview targets TOP_RIGHT");

    /* Release with zero velocity -> animated magnetic snap to TOP_RIGHT */
    EXPECT_EQ_INT(kira_pip_end_drag(&mgr, id, 0, 0), KIRA_PIP_OK, "end drag");
    EXPECT_TRUE(!w->dragging && w->snapped && w->animating_snap,
                "snap animation started");
    EXPECT_EQ_INT((int)w->corner, (int)KIRA_PIP_CORNER_TOP_RIGHT, "snapped corner TOP_RIGHT");

    /* Tick halfway through 180ms snap animation */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 90U), KIRA_PIP_OK, "tick 90ms");
    EXPECT_TRUE(w->animating_snap, "still animating at 90ms");
    EXPECT_TRUE(w->rect.x >= 1560 && w->rect.x <= 1580, "x progressing toward target");

    /* Complete snap animation */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 90U), KIRA_PIP_OK, "tick remaining 90ms");
    EXPECT_TRUE(!w->animating_snap, "animation complete at 180ms");
    EXPECT_EQ_INT(w->rect.x, 1580, "arrived at exact TOP_RIGHT x");
    EXPECT_EQ_INT(w->rect.y, 56, "arrived at exact TOP_RIGHT y");

    /* Velocity-assisted fling from center-left toward BOTTOM_RIGHT */
    EXPECT_EQ_INT(kira_pip_move(&mgr, id, 700, 420), KIRA_PIP_OK, "move near center");
    EXPECT_EQ_INT(kira_pip_begin_drag(&mgr, id, 720, 440), KIRA_PIP_OK, "begin fling drag");
    EXPECT_EQ_INT(kira_pip_end_drag(&mgr, id, 4000, 3000), KIRA_PIP_OK, "fling bottom-right");
    EXPECT_EQ_INT((int)w->corner, (int)KIRA_PIP_CORNER_BOTTOM_RIGHT,
                  "fling velocity snaps to BOTTOM_RIGHT");
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 200U), KIRA_PIP_OK, "finish fling snap");
    EXPECT_EQ_INT(w->rect.x, 1580, "fling landed BOTTOM_RIGHT x");
    EXPECT_EQ_INT(w->rect.y, 804, "fling landed BOTTOM_RIGHT y");
}

/* --------------------------------------------------------------------------
 * 4. Corner-Anchored Resize & Dynamic Aspect Switching + Viewport Reflow
 * -------------------------------------------------------------------------- */
static void test_resize_and_reflow(void) {
    kira_pip_manager_t mgr;
    EXPECT_EQ_INT(kira_pip_init(&mgr,
                                (kira_pip_rect_t){0, 0, 1280, 720},
                                (kira_pip_insets_t){24, 56, 12, 12}),
                  KIRA_PIP_OK, "init 720p");

    kira_pip_create_params_t p = {
        .title = "Cinema 21:9",
        .aspect = kira_pip_aspect_from_preset(KIRA_PIP_ASPECT_21_9),
        .initial_width = 420,
        .initial_corner = KIRA_PIP_CORNER_BOTTOM_RIGHT
    };
    uint32_t id = 0;
    EXPECT_EQ_INT(kira_pip_create(&mgr, &p, &id), KIRA_PIP_OK, "create 21:9 PiP");
    const kira_pip_window_t *w = kira_pip_get(&mgr, id);
    EXPECT_EQ_INT(w->rect.width, 420, "21:9 width = 420");
    EXPECT_EQ_INT(w->rect.height, 180, "21:9 height = 180");

    /* Drag TOP_LEFT handle to grow -> BOTTOM_RIGHT stays anchored */
    int32_t br_x = w->rect.x + w->rect.width;
    int32_t br_y = w->rect.y + w->rect.height;
    EXPECT_EQ_INT(kira_pip_resize_from_corner(&mgr, id, KIRA_PIP_CORNER_TOP_LEFT, 560, 240),
                  KIRA_PIP_OK, "resize from TOP_LEFT");
    EXPECT_EQ_INT(w->rect.width, 560, "resized 21:9 width = 560");
    EXPECT_EQ_INT(w->rect.height, 240, "resized 21:9 height = 240");
    EXPECT_EQ_INT(w->rect.x + w->rect.width, br_x, "BOTTOM_RIGHT x stayed anchored");
    EXPECT_EQ_INT(w->rect.y + w->rect.height, br_y, "BOTTOM_RIGHT y stayed anchored");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w->rect.width, w->rect.height, w->aspect),
                "21:9 remains exact after corner resize");

    /* Switch aspect dynamically to 4:3 */
    EXPECT_EQ_INT(kira_pip_set_aspect_preset(&mgr, id, KIRA_PIP_ASPECT_4_3),
                  KIRA_PIP_OK, "switch to 4:3");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w->rect.width, w->rect.height,
                                         kira_pip_aspect_from_preset(KIRA_PIP_ASPECT_4_3)),
                "4:3 exact after switch");
    EXPECT_TRUE(w->rect.width <= 640 && w->rect.height <= 480, "within max limits");

    /* Shrink viewport to small 500x400 -> window auto-clamps and stays in work area */
    EXPECT_EQ_INT(kira_pip_set_viewport(&mgr, (kira_pip_rect_t){0, 0, 500, 400}),
                  KIRA_PIP_OK, "shrink viewport");
    kira_pip_rect_t work = {0};
    EXPECT_EQ_INT(kira_pip_get_work_area(&mgr, &work), KIRA_PIP_OK, "get small work area");
    EXPECT_TRUE(w->rect.width <= work.width && w->rect.height <= work.height,
                "window re-clamped inside smaller work area");
    EXPECT_TRUE(w->rect.x >= work.x && w->rect.y >= work.y &&
                w->rect.x + w->rect.width <= work.x + work.width &&
                w->rect.y + w->rect.height <= work.y + work.height,
                "window position re-snapped inside work area");
    EXPECT_TRUE(kira_pip_aspect_is_exact(w->rect.width, w->rect.height, w->aspect),
                "4:3 remains exact after viewport shrink");
}

/* --------------------------------------------------------------------------
 * 5. Hover-Opacity Fade State Machine
 * -------------------------------------------------------------------------- */
static void test_hover_opacity_fade(void) {
    kira_pip_manager_t mgr;
    EXPECT_EQ_INT(kira_pip_init(&mgr,
                                (kira_pip_rect_t){0, 0, 1920, 1080},
                                (kira_pip_insets_t){32, 64, 16, 16}),
                  KIRA_PIP_OK, "init ok");

    /* Configure deterministic fade: idle=100%, hover=25% (16384), out=200ms, in=200ms */
    kira_pip_fade_config_t fc = {
        .idle_opacity_q16 = KIRA_PIP_Q16_ONE,
        .hover_opacity_q16 = 16384U,
        .fade_out_ms = 200U,
        .fade_in_ms = 200U,
        .hover_delay_ms = 0U
    };
    EXPECT_EQ_INT(kira_pip_set_fade_config(&mgr, fc), KIRA_PIP_OK, "set fade config");

    uint32_t id = 0;
    EXPECT_EQ_INT(kira_pip_create(&mgr, NULL, &id), KIRA_PIP_OK, "create default PiP");
    const kira_pip_window_t *w = kira_pip_get(&mgr, id);

    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_IDLE, "starts IDLE");
    EXPECT_EQ_U32(w->opacity_q16, KIRA_PIP_Q16_ONE, "starts 100% opaque");
    EXPECT_EQ_U32(kira_pip_opacity_to_u8(w->opacity_q16), 255U, "u8 alpha = 255");
    EXPECT_EQ_U32(kira_pip_opacity_to_permille(w->opacity_q16), 1000U, "permille = 1000");

    /* Move pointer inside window -> enters FADING_OUT */
    uint32_t hit = kira_pip_pointer_move(&mgr, w->rect.x + 10, w->rect.y + 10);
    EXPECT_EQ_U32(hit, id, "pointer_move hits PiP window");
    EXPECT_TRUE(w->hovered, "window marked hovered");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADING_OUT, "state = FADING_OUT");

    /* Halfway through fade-out (100ms / 200ms) -> 62.5% = 40960 */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 100U), KIRA_PIP_OK, "tick 100ms fade-out");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADING_OUT, "still FADING_OUT");
    EXPECT_EQ_U32(w->opacity_q16, 40960U, "midpoint opacity = 40960");

    /* Complete fade-out (100ms more) -> FADED at 16384 (25%) */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 100U), KIRA_PIP_OK, "tick 100ms finish fade-out");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADED, "state = FADED");
    EXPECT_EQ_U32(w->opacity_q16, 16384U, "reached hover opacity 16384");
    EXPECT_EQ_U32(kira_pip_opacity_to_permille(w->opacity_q16), 250U, "permille = 250");

    /* Pointer leaves -> enters FADING_IN */
    hit = kira_pip_pointer_move(&mgr, 0, 0);
    EXPECT_EQ_U32(hit, 0U, "pointer_move outside returns 0");
    EXPECT_TRUE(!w->hovered, "window no longer hovered");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADING_IN, "state = FADING_IN");

    /* Tick 100ms -> midpoint 40960, then re-enter mid-fade-in (smooth reversal!) */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 100U), KIRA_PIP_OK, "tick 100ms fade-in");
    EXPECT_EQ_U32(w->opacity_q16, 40960U, "fade-in midpoint = 40960");

    EXPECT_EQ_INT(kira_pip_set_hover(&mgr, id, true), KIRA_PIP_OK, "re-enter mid-fade");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADING_OUT, "reversed to FADING_OUT");
    EXPECT_EQ_U32(w->opacity_q16, 40960U, "no visual jump on reversal");

    /* Begin drag while faded -> immediately restores idle opacity */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 200U), KIRA_PIP_OK, "finish fade-out");
    EXPECT_EQ_U32(w->opacity_q16, 16384U, "faded before drag");
    EXPECT_EQ_INT(kira_pip_begin_drag(&mgr, id, w->rect.x + 20, w->rect.y + 20),
                  KIRA_PIP_OK, "begin drag restores opacity");
    EXPECT_EQ_U32(w->opacity_q16, KIRA_PIP_Q16_ONE, "full opacity during drag");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_IDLE, "IDLE during drag");

    /* End drag while still hovered -> resumes fade-out */
    EXPECT_EQ_INT(kira_pip_end_drag(&mgr, id, 0, 0), KIRA_PIP_OK, "end drag");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADING_OUT,
                  "resumes FADING_OUT after drag when still hovered");

    /* Test hover debounce delay */
    EXPECT_EQ_INT(kira_pip_set_hover(&mgr, id, false), KIRA_PIP_OK, "clear hover");
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 250U), KIRA_PIP_OK, "return to IDLE");
    fc.hover_delay_ms = 100U;
    EXPECT_EQ_INT(kira_pip_set_fade_config(&mgr, fc), KIRA_PIP_OK, "enable 100ms hover delay");

    EXPECT_EQ_INT(kira_pip_set_hover(&mgr, id, true), KIRA_PIP_OK, "hover with delay");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_IDLE, "still IDLE during delay");
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 60U), KIRA_PIP_OK, "tick 60ms (< 100ms delay)");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_IDLE, "still IDLE at 60ms");
    EXPECT_EQ_U32(w->opacity_q16, KIRA_PIP_Q16_ONE, "opacity unchanged during delay");

    /* Tick 140ms: 40ms completes delay, 100ms overflows into FADING_OUT (halfway) */
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 140U), KIRA_PIP_OK, "tick 140ms crosses delay");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_FADING_OUT, "entered FADING_OUT");
    EXPECT_EQ_U32(w->opacity_q16, 40960U, "100ms overflow applied accurately");

    /* Disabling hover fade restores idle opacity */
    EXPECT_EQ_INT(kira_pip_set_hover_fade_enabled(&mgr, id, false), KIRA_PIP_OK,
                  "disable hover fade");
    EXPECT_EQ_INT(kira_pip_tick(&mgr, 250U), KIRA_PIP_OK, "fade back in");
    EXPECT_EQ_INT((int)w->hover_state, (int)KIRA_PIP_HOVER_IDLE, "restored to IDLE");
    EXPECT_EQ_U32(w->opacity_q16, KIRA_PIP_Q16_ONE, "restored to 100%");
}

/* --------------------------------------------------------------------------
 * 6. Multi-Window Z-Order, Hit-Testing & Capacity Limits
 * -------------------------------------------------------------------------- */
static void test_multi_window_and_zorder(void) {
    kira_pip_manager_t mgr;
    EXPECT_EQ_INT(kira_pip_init(&mgr,
                                (kira_pip_rect_t){0, 0, 1920, 1080},
                                (kira_pip_insets_t){24, 48, 12, 12}),
                  KIRA_PIP_OK, "init ok");

    uint32_t ids[KIRA_PIP_MAX_WINDOWS];
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        EXPECT_EQ_INT(kira_pip_create(&mgr, NULL, &ids[i]), KIRA_PIP_OK,
                      "create window up to capacity");
    }
    EXPECT_EQ_SIZE(kira_pip_count(&mgr), KIRA_PIP_MAX_WINDOWS, "count == MAX");

    uint32_t extra = 0;
    EXPECT_EQ_INT(kira_pip_create(&mgr, NULL, &extra), KIRA_PIP_ERR_FULL,
                  "reject create when full");

    /* All windows stacked at BOTTOM_RIGHT: last created is top-most */
    const kira_pip_window_t *w0 = kira_pip_get(&mgr, ids[0]);
    uint32_t hit = kira_pip_hit_test(&mgr, w0->rect.x + 5, w0->rect.y + 5);
    EXPECT_EQ_U32(hit, ids[KIRA_PIP_MAX_WINDOWS - 1], "newest window hit first");

    /* Raise ids[0] -> now top-most */
    EXPECT_EQ_INT(kira_pip_raise(&mgr, ids[0]), KIRA_PIP_OK, "raise window 0");
    hit = kira_pip_hit_test(&mgr, w0->rect.x + 5, w0->rect.y + 5);
    EXPECT_EQ_U32(hit, ids[0], "raised window 0 hit first");

    /* Hide ids[0] -> hit falls through to next top-most */
    EXPECT_EQ_INT(kira_pip_set_visible(&mgr, ids[0], false), KIRA_PIP_OK, "hide window 0");
    hit = kira_pip_hit_test(&mgr, w0->rect.x + 5, w0->rect.y + 5);
    EXPECT_EQ_U32(hit, ids[KIRA_PIP_MAX_WINDOWS - 1], "hidden window skipped by hit_test");

    /* Destroy and reuse slot */
    EXPECT_EQ_INT(kira_pip_destroy(&mgr, ids[0]), KIRA_PIP_OK, "destroy window 0");
    EXPECT_EQ_SIZE(kira_pip_count(&mgr), KIRA_PIP_MAX_WINDOWS - 1U, "count decremented");
    EXPECT_EQ_INT(kira_pip_destroy(&mgr, ids[0]), KIRA_PIP_ERR_NOT_FOUND,
                  "double destroy returns NOT_FOUND");
    EXPECT_EQ_INT(kira_pip_create(&mgr, NULL, &extra), KIRA_PIP_OK,
                  "slot reused after destroy");
    EXPECT_EQ_SIZE(kira_pip_count(&mgr), KIRA_PIP_MAX_WINDOWS, "count back to MAX");
}

int main(void) {
    test_init_and_work_area();
    test_aspect_ratio_clamping();
    test_magnetic_corner_snapping();
    test_resize_and_reflow();
    test_hover_opacity_fade();
    test_multi_window_and_zorder();

    printf("kira_pip tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
