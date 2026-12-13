#include "kira_snapzone.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static bool rect_eq(kira_snap_rect_t a,
                    int32_t x,
                    int32_t y,
                    int32_t w,
                    int32_t h) {
    return a.x == x && a.y == y && a.width == w && a.height == h;
}

static bool rects_overlap(kira_snap_rect_t a, kira_snap_rect_t b) {
    int64_t ax0 = a.x, ay0 = a.y, ax1 = (int64_t)a.x + a.w, ay1 = (int64_t)a.y + a.h;
    int64_t bx0 = b.x, by0 = b.y, bx1 = (int64_t)b.x + b.w, by1 = (int64_t)b.y + b.h;
    return (ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1);
}

/* ------------------------------------------------------------------------- */
/* 1. Initialization, validation & workarea insets                           */
/* ------------------------------------------------------------------------- */

static void test_init_and_insets(void) {
    kira_snap_config_t cfg;
    kira_snapzone_config_default(&cfg, 1920, 1080);
    cfg.insets.top = 32;    /* Topbar */
    cfg.insets.bottom = 64; /* Bottom dock */
    cfg.insets.left = 0;
    cfg.insets.right = 0;

    kira_snapzone_t eng;
    CHECK(kira_snapzone_init(&eng, &cfg) == KIRA_SNAP_OK, "init 1080p with insets");
    CHECK(!eng.ultrawide_active, "1920x1080 is not ultrawide");

    kira_snap_rect_t wa;
    CHECK(kira_snapzone_get_workarea(&eng, &wa) == KIRA_SNAP_OK, "get workarea");
    CHECK(rect_eq(wa, 0, 32, 1920, 984), "workarea respects topbar=32 & dock=64");

    /* Invalid argument checks */
    CHECK(kira_snapzone_init(NULL, &cfg) == KIRA_SNAP_ERR_ARGS, "reject NULL engine");
    CHECK(kira_snapzone_init(&eng, NULL) == KIRA_SNAP_ERR_ARGS, "reject NULL config");

    kira_snap_config_t bad = cfg;
    bad.screen_width = 0;
    CHECK(kira_snapzone_init(&eng, &bad) == KIRA_SNAP_ERR_GEOMETRY,
          "reject zero screen width");

    bad = cfg;
    bad.insets.top = 600;
    bad.insets.bottom = 500;
    CHECK(kira_snapzone_init(&eng, &bad) == KIRA_SNAP_ERR_GEOMETRY,
          "reject insets exceeding screen height");

    bad = cfg;
    bad.edge_threshold = 0;
    CHECK(kira_snapzone_init(&eng, &bad) == KIRA_SNAP_ERR_ARGS,
          "reject non-positive edge_threshold");

    bad = cfg;
    bad.insets.left = -1;
    CHECK(kira_snapzone_init(&eng, &bad) == KIRA_SNAP_ERR_ARGS,
          "reject negative inset");
}

/* ------------------------------------------------------------------------- */
/* 2. Standard 16:9 edge & corner detection with topbar & dock insets        */
/* ------------------------------------------------------------------------- */

static void test_standard_edges_and_corners(void) {
    kira_snap_config_t cfg;
    kira_snapzone_config_default(&cfg, 1920, 1080);
    cfg.insets.top = 32;    /* workarea y: [32, 1016) -> height 984 */
    cfg.insets.bottom = 64;
    cfg.edge_threshold = 20;
    cfg.corner_size = 96;
    cfg.preview_inset = 8;

    kira_snapzone_t eng;
    CHECK(kira_snapzone_init(&eng, &cfg) == KIRA_SNAP_OK, "init 16:9 engine");

    /* Center of desktop -> NONE */
    CHECK(kira_snapzone_detect(&eng, 960, 540) == KIRA_SNAP_ZONE_NONE,
          "center yields NONE");
    /* Inside corner_size x corner_size but outside edge_threshold -> NONE */
    CHECK(kira_snapzone_detect(&eng, 60, 32 + 60) == KIRA_SNAP_ZONE_NONE,
          "deep inside corner box (outside edge_threshold) yields NONE");
    /* Off-screen -> NONE */
    CHECK(kira_snapzone_detect(&eng, -1, 500) == KIRA_SNAP_ZONE_NONE,
          "off-screen left yields NONE");
    CHECK(kira_snapzone_detect(&eng, 1920, 500) == KIRA_SNAP_ZONE_NONE,
          "off-screen right yields NONE");

    /* Top edge -> MAXIMIZE (both inside topbar and within threshold below topbar) */
    CHECK(kira_snapzone_detect(&eng, 960, 10) == KIRA_SNAP_ZONE_MAXIMIZE,
          "pointer in topbar triggers MAXIMIZE");
    CHECK(kira_snapzone_detect(&eng, 960, 32 + 19) == KIRA_SNAP_ZONE_MAXIMIZE,
          "pointer near workarea top triggers MAXIMIZE");
    CHECK(kira_snapzone_detect(&eng, 960, 32 + 20) == KIRA_SNAP_ZONE_NONE,
          "pointer just past top threshold yields NONE");

    /* Left & Right edges -> Halves */
    CHECK(kira_snapzone_detect(&eng, 5, 500) == KIRA_SNAP_ZONE_LEFT_HALF,
          "left edge triggers LEFT_HALF");
    CHECK(kira_snapzone_detect(&eng, 1915, 500) == KIRA_SNAP_ZONE_RIGHT_HALF,
          "right edge triggers RIGHT_HALF");

    /* Bottom center on 16:9 -> NONE (center third is ultrawide-only) */
    CHECK(kira_snapzone_detect(&eng, 960, 1050) == KIRA_SNAP_ZONE_NONE,
          "bottom center on 16:9 yields NONE");

    /* 4 Corners -> Quadrants (both from vertical and horizontal edge approaches) */
    CHECK(kira_snapzone_detect(&eng, 5, 32 + 5) == KIRA_SNAP_ZONE_TOP_LEFT,
          "top-left exact corner");
    CHECK(kira_snapzone_detect(&eng, 80, 12) == KIRA_SNAP_ZONE_TOP_LEFT,
          "top-left L-band along topbar");
    CHECK(kira_snapzone_detect(&eng, 10, 32 + 80) == KIRA_SNAP_ZONE_TOP_LEFT,
          "top-left L-band along left edge");

    CHECK(kira_snapzone_detect(&eng, 1915, 10) == KIRA_SNAP_ZONE_TOP_RIGHT,
          "top-right corner via topbar");
    CHECK(kira_snapzone_detect(&eng, 1910, 32 + 80) == KIRA_SNAP_ZONE_TOP_RIGHT,
          "top-right L-band along right edge");

    CHECK(kira_snapzone_detect(&eng, 10, 1016 - 10) == KIRA_SNAP_ZONE_BOTTOM_LEFT,
          "bottom-left near dock");
    CHECK(kira_snapzone_detect(&eng, 60, 1040) == KIRA_SNAP_ZONE_BOTTOM_LEFT,
          "bottom-left inside dock area");

    CHECK(kira_snapzone_detect(&eng, 1910, 1016 - 5) == KIRA_SNAP_ZONE_BOTTOM_RIGHT,
          "bottom-right near dock");
    CHECK(kira_snapzone_detect(&eng, 1860, 1070) == KIRA_SNAP_ZONE_BOTTOM_RIGHT,
          "bottom-right inside dock area");

    /* Verify exact final and preview rectangles */
    kira_snap_result_t res;
    CHECK(kira_snapzone_evaluate(&eng, 960, 15, &res) == KIRA_SNAP_OK,
          "evaluate MAXIMIZE");
    CHECK(res.zone == KIRA_SNAP_ZONE_MAXIMIZE && res.preview_active,
          "MAXIMIZE active");
    CHECK(rect_eq(res.final_rect, 0, 32, 1920, 984),
          "MAXIMIZE final rect matches workarea");
    CHECK(rect_eq(res.preview_rect, 8, 40, 1904, 968),
          "MAXIMIZE preview rect inset by 8px");

    CHECK(kira_snapzone_evaluate(&eng, 5, 500, &res) == KIRA_SNAP_OK,
          "evaluate LEFT_HALF");
    CHECK(rect_eq(res.final_rect, 0, 32, 960, 984), "LEFT_HALF final rect");
    CHECK(rect_eq(res.preview_rect, 8, 40, 944, 968), "LEFT_HALF preview rect");

    CHECK(kira_snapzone_evaluate(&eng, 1915, 500, &res) == KIRA_SNAP_OK,
          "evaluate RIGHT_HALF");
    CHECK(rect_eq(res.final_rect, 960, 32, 960, 984), "RIGHT_HALF final rect");
    CHECK(rect_eq(res.preview_rect, 968, 40, 944, 968), "RIGHT_HALF preview rect");

    /* Quadrants: 960x492 each */
    kira_snap_rect_t tl, tr, bl, br;
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_TOP_LEFT, NULL, &tl) == KIRA_SNAP_OK,
          "compute TOP_LEFT");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_TOP_RIGHT, NULL, &tr) == KIRA_SNAP_OK,
          "compute TOP_RIGHT");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_BOTTOM_LEFT, NULL, &bl) == KIRA_SNAP_OK,
          "compute BOTTOM_LEFT");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_BOTTOM_RIGHT, NULL, &br) == KIRA_SNAP_OK,
          "compute BOTTOM_RIGHT");

    CHECK(rect_eq(tl, 0, 32, 960, 492), "TOP_LEFT exact rect");
    CHECK(rect_eq(tr, 960, 32, 960, 492), "TOP_RIGHT exact rect");
    CHECK(rect_eq(bl, 0, 524, 960, 492), "BOTTOM_LEFT exact rect");
    CHECK(rect_eq(br, 960, 524, 960, 492), "BOTTOM_RIGHT exact rect");
}

/* ------------------------------------------------------------------------- */
/* 3. Ultrawide 3-column mode (aspect >= 21:9)                               */
/* ------------------------------------------------------------------------- */

static void test_ultrawide_three_column(void) {
    /* Aspect ratio boundary tests */
    CHECK(!kira_snapzone_is_ultrawide_aspect(1920, 1080), "16:9 is not ultrawide");
    CHECK(!kira_snapzone_is_ultrawide_aspect(2560, 1440), "16:9 QHD is not ultrawide");
    CHECK(!kira_snapzone_is_ultrawide_aspect(2560, 1600), "16:10 is not ultrawide");
    CHECK(kira_snapzone_is_ultrawide_aspect(2520, 1080), "exact 21:9 is ultrawide");
    CHECK(kira_snapzone_is_ultrawide_aspect(2560, 1080), "2560x1080 is ultrawide");
    CHECK(kira_snapzone_is_ultrawide_aspect(3440, 1440), "3440x1440 is ultrawide");
    CHECK(kira_snapzone_is_ultrawide_aspect(3840, 1600), "3840x1600 is ultrawide");
    CHECK(kira_snapzone_is_ultrawide_aspect(5120, 1440), "32:9 is ultrawide");
    CHECK(!kira_snapzone_is_ultrawide_aspect(0, 1440), "zero width is not ultrawide");
    CHECK(!kira_snapzone_is_ultrawide_aspect(3440, 0), "zero height is not ultrawide");

    /* 3440x1440 ultrawide with topbar=36, bottom dock=56, left panel=48 */
    kira_snap_config_t cfg;
    kira_snapzone_config_default(&cfg, 3440, 1440);
    cfg.insets.top = 36;
    cfg.insets.bottom = 56;
    cfg.insets.left = 48;
    cfg.preview_inset = 10;

    kira_snapzone_t eng;
    CHECK(kira_snapzone_init(&eng, &cfg) == KIRA_SNAP_OK, "init 3440x1440 ultrawide");
    CHECK(eng.ultrawide_active, "ultrawide 3-column mode auto-enabled");

    /* Workarea: x=48, y=36, width=3392, height=1348 */
    kira_snap_rect_t wa;
    CHECK(kira_snapzone_get_workarea(&eng, &wa) == KIRA_SNAP_OK, "get ultrawide workarea");
    CHECK(rect_eq(wa, 48, 36, 3392, 1348), "ultrawide workarea with top/bottom/left insets");

    /* Edge detection on ultrawide */
    CHECK(kira_snapzone_detect(&eng, 1700, 10) == KIRA_SNAP_ZONE_MAXIMIZE,
          "ultrawide top -> MAXIMIZE");
    CHECK(kira_snapzone_detect(&eng, 20, 700) == KIRA_SNAP_ZONE_LEFT_THIRD,
          "ultrawide left inset -> LEFT_THIRD");
    CHECK(kira_snapzone_detect(&eng, 55, 700) == KIRA_SNAP_ZONE_LEFT_THIRD,
          "ultrawide near workarea left -> LEFT_THIRD");
    CHECK(kira_snapzone_detect(&eng, 3430, 700) == KIRA_SNAP_ZONE_RIGHT_THIRD,
          "ultrawide right -> RIGHT_THIRD");
    CHECK(kira_snapzone_detect(&eng, 1700, 1410) == KIRA_SNAP_ZONE_CENTER_THIRD,
          "ultrawide bottom center -> CENTER_THIRD");
    CHECK(kira_snapzone_detect(&eng, 55, 45) == KIRA_SNAP_ZONE_TOP_LEFT,
          "ultrawide top-left corner -> TOP_LEFT");
    CHECK(kira_snapzone_detect(&eng, 3435, 1410) == KIRA_SNAP_ZONE_BOTTOM_RIGHT,
          "ultrawide bottom-right corner -> BOTTOM_RIGHT");

    /* Verify exact pixel-perfect 3-column partition of width=3392:
     * 3392 / 3 = 1130, rem 2 -> col0=1130, col1=1131, col2=1131 (sum=3392) */
    kira_snap_rect_t p0, f0, p1, f1, p2, f2;
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_LEFT_THIRD, &p0, &f0) == KIRA_SNAP_OK,
          "compute LEFT_THIRD");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_CENTER_THIRD, &p1, &f1) == KIRA_SNAP_OK,
          "compute CENTER_THIRD");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_RIGHT_THIRD, &p2, &f2) == KIRA_SNAP_OK,
          "compute RIGHT_THIRD");

    CHECK(rect_eq(f0, 48, 36, 1130, 1348), "LEFT_THIRD exact final rect");
    CHECK(rect_eq(f1, 1178, 36, 1131, 1348), "CENTER_THIRD exact final rect");
    CHECK(rect_eq(f2, 2309, 36, 1131, 1348), "RIGHT_THIRD exact final rect");
    CHECK(f0.width + f1.width + f2.width == wa.width,
          "3 columns tile exact workarea width with zero cracks");
    CHECK(f0.x + f0.width == f1.x && f1.x + f1.width == f2.x &&
          f2.x + f2.width == wa.x + wa.width,
          "3 columns are strictly contiguous");

    /* Preview insets (10px) */
    CHECK(rect_eq(p0, 58, 46, 1110, 1328), "LEFT_THIRD preview rect");
    CHECK(rect_eq(p1, 1188, 46, 1111, 1328), "CENTER_THIRD preview rect");
    CHECK(rect_eq(p2, 2319, 46, 1111, 1328), "RIGHT_THIRD preview rect");

    /* Manual override: FORCE_OFF on 3440x1440 falls back to halves */
    cfg.ultrawide_mode = KIRA_SNAP_ULTRAWIDE_FORCE_OFF;
    CHECK(kira_snapzone_reconfigure(&eng, &cfg) == KIRA_SNAP_OK,
          "reconfigure FORCE_OFF");
    CHECK(!eng.ultrawide_active, "FORCE_OFF disables ultrawide mode");
    CHECK(kira_snapzone_detect(&eng, 55, 700) == KIRA_SNAP_ZONE_LEFT_HALF,
          "FORCE_OFF left edge yields LEFT_HALF");
}

/* ------------------------------------------------------------------------- */
/* 4. Multi-monitor origin, odd dimensions & outer/inner tiling gaps         */
/* ------------------------------------------------------------------------- */

static void test_multimonitor_and_gaps(void) {
    kira_snap_config_t cfg;
    kira_snapzone_config_default(&cfg, 1365, 767); /* Odd dimensions */
    cfg.screen_x = 1920;                           /* Secondary monitor to right */
    cfg.screen_y = 100;
    cfg.insets.top = 24;
    cfg.insets.bottom = 40;
    cfg.outer_gap = 12;
    cfg.inner_gap = 8;
    cfg.preview_inset = 0;

    kira_snapzone_t eng;
    CHECK(kira_snapzone_init(&eng, &cfg) == KIRA_SNAP_OK,
          "init secondary odd-sized monitor with gaps");

    /* Workarea: x=1920, y=124, w=1365, h=703 */
    /* Usable inside outer_gap=12: ux=1932, uy=136, uw=1341, uh=679 */
    /* 2-col with inner_gap=8: avail=1333 -> left=666, right=667 */
    /* 2-row with inner_gap=8: avail=671  -> top=335, bot=336 */
    kira_snap_rect_t lf, rf, tl, br, lp;
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_LEFT_HALF, &lp, &lf) == KIRA_SNAP_OK,
          "compute gapped LEFT_HALF");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_RIGHT_HALF, NULL, &rf) == KIRA_SNAP_OK,
          "compute gapped RIGHT_HALF");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_TOP_LEFT, NULL, &tl) == KIRA_SNAP_OK,
          "compute gapped TOP_LEFT");
    CHECK(kira_snapzone_compute_rects(&eng, KIRA_SNAP_ZONE_BOTTOM_RIGHT, NULL, &br) == KIRA_SNAP_OK,
          "compute gapped BOTTOM_RIGHT");

    CHECK(rect_eq(lf, 1932, 136, 666, 679), "gapped LEFT_HALF exact rect");
    CHECK(rect_eq(lp, 1932, 136, 666, 679), "preview_inset=0 matches final rect");
    CHECK(rect_eq(rf, 1932 + 666 + 8, 136, 667, 679), "gapped RIGHT_HALF exact rect");
    CHECK(rf.x + rf.width == 1920 + 1365 - 12, "right outer gap exact");
    CHECK(rect_eq(tl, 1932, 136, 666, 335), "gapped TOP_LEFT exact rect");
    CHECK(rect_eq(br, 1932 + 666 + 8, 136 + 335 + 8, 667, 336),
          "gapped BOTTOM_RIGHT exact rect");

    /* Pointer on primary monitor (x=100) must not trigger secondary monitor */
    CHECK(kira_snapzone_detect(&eng, 100, 300) == KIRA_SNAP_ZONE_NONE,
          "pointer on primary monitor ignored by secondary");
    CHECK(kira_snapzone_detect(&eng, 1925, 400) == KIRA_SNAP_ZONE_LEFT_HALF,
          "pointer on secondary left edge triggers LEFT_HALF");
}

/* ------------------------------------------------------------------------- */
/* 5. Stateful drag lifecycle, hysteresis, animation & restore rect          */
/* ------------------------------------------------------------------------- */

static void test_drag_lifecycle_hysteresis_and_animation(void) {
    kira_snap_config_t cfg;
    kira_snapzone_config_default(&cfg, 1920, 1080);
    cfg.insets.top = 32;
    cfg.insets.bottom = 48;
    cfg.edge_threshold = 20;
    cfg.hysteresis = 15;
    cfg.anim_duration_ms = 100U;
    cfg.preview_inset = 8;

    kira_snapzone_t eng;
    CHECK(kira_snapzone_init(&eng, &cfg) == KIRA_SNAP_OK, "init drag test engine");

    kira_snap_result_t res;
    CHECK(kira_snapzone_update_drag(&eng, 10, 500, 16U, &res) == KIRA_SNAP_ERR_STATE,
          "update_drag before begin_drag fails with ERR_STATE");
    CHECK(kira_snapzone_commit_drag(&eng, NULL, NULL) == KIRA_SNAP_ERR_STATE,
          "commit_drag before begin_drag fails with ERR_STATE");

    kira_snap_rect_t orig = { .x = 300, .y = 200, .w = 800, .h = 600 };
    CHECK(kira_snapzone_begin_drag(&eng, 42U, orig, 500, 220) == KIRA_SNAP_OK,
          "begin_drag valid window");

    /* Drag in open desktop -> no preview */
    CHECK(kira_snapzone_update_drag(&eng, 400, 400, 16U, &res) == KIRA_SNAP_OK,
          "update_drag in center");
    CHECK(!res.preview_active && res.zone == KIRA_SNAP_ZONE_NONE,
          "no preview in center");

    /* Enter left edge (x=10 < 20) -> LEFT_HALF preview starts animating */
    CHECK(kira_snapzone_update_drag(&eng, 10, 500, 0U, &res) == KIRA_SNAP_OK,
          "enter left edge");
    CHECK(res.preview_active && res.zone == KIRA_SNAP_ZONE_LEFT_HALF,
          "LEFT_HALF active");
    CHECK(res.progress_q16 == 0, "initial animation progress is 0");
    CHECK(rect_eq(res.final_rect, 0, 32, 960, 1000), "LEFT_HALF final rect");
    CHECK(rect_eq(res.preview_rect, 8, 40, 944, 984), "LEFT_HALF target preview rect");

    /* Advance 50ms -> cubic ease-out at t=0.5 is 1 - 0.5^3 = 0.875 (57344) */
    CHECK(kira_snapzone_update_drag(&eng, 10, 500, 50U, &res) == KIRA_SNAP_OK,
          "advance animation 50ms");
    CHECK(res.progress_q16 == 57344, "cubic ease-out at t=0.5 is 57344 (0.875)");

    /* Hysteresis test: step to x=28 (outside edge_threshold=20, inside 20+15=35) */
    CHECK(kira_snapzone_update_drag(&eng, 28, 500, 50U, &res) == KIRA_SNAP_OK,
          "step into hysteresis band");
    CHECK(res.zone == KIRA_SNAP_ZONE_LEFT_HALF && res.preview_active,
          "hysteresis holds LEFT_HALF at x=28");
    CHECK(res.progress_q16 == KIRA_SNAP_Q16_ONE, "animation completed at 100ms");
    CHECK(rect_eq(res.animated_rect, 8, 40, 944, 984),
          "animated rect reached exact preview rect");

    /* Step beyond hysteresis band (x=40 >= 35) -> drops to NONE */
    CHECK(kira_snapzone_update_drag(&eng, 40, 500, 16U, &res) == KIRA_SNAP_OK,
          "step outside hysteresis band");
    CHECK(res.zone == KIRA_SNAP_ZONE_NONE && !res.preview_active,
          "exiting hysteresis band clears preview");

    /* Move to top-right corner and commit */
    CHECK(kira_snapzone_update_drag(&eng, 1915, 10, 16U, &res) == KIRA_SNAP_OK,
          "move to top-right corner");
    CHECK(res.zone == KIRA_SNAP_ZONE_TOP_RIGHT, "TOP_RIGHT active");

    kira_snap_zone_t committed_zone = KIRA_SNAP_ZONE_NONE;
    kira_snap_rect_t committed_rect;
    CHECK(kira_snapzone_commit_drag(&eng, &committed_zone, &committed_rect) == KIRA_SNAP_OK,
          "commit TOP_RIGHT drag");
    CHECK(committed_zone == KIRA_SNAP_ZONE_TOP_RIGHT, "committed zone is TOP_RIGHT");
    CHECK(rect_eq(committed_rect, 960, 32, 960, 500),
          "committed final rect matches TOP_RIGHT quadrant");

    /* Restore rect preserved for subsequent unsnap */
    kira_snap_rect_t restored;
    CHECK(kira_snapzone_get_restore_rect(&eng, &restored) == KIRA_SNAP_OK,
          "get restore rect");
    CHECK(rect_eq(restored, 300, 200, 800, 600),
          "restore rect matches pre-snap window rect");

    /* Cancel drag test */
    CHECK(kira_snapzone_begin_drag(&eng, 43U, orig, 500, 500) == KIRA_SNAP_OK,
          "begin second drag");
    CHECK(kira_snapzone_update_drag(&eng, 960, 5, 16U, &res) == KIRA_SNAP_OK,
          "hover top edge");
    CHECK(res.zone == KIRA_SNAP_ZONE_MAXIMIZE, "MAXIMIZE hovered");
    CHECK(kira_snapzone_cancel_drag(&eng) == KIRA_SNAP_OK, "cancel drag");
    CHECK(!eng.dragging && eng.active_zone == KIRA_SNAP_ZONE_NONE,
          "cancel clears dragging & active zone");
    CHECK(strcmp(kira_snapzone_zone_name(KIRA_SNAP_ZONE_CENTER_THIRD),
                 "CENTER_THIRD") == 0,
          "zone name helper");
}

/* ------------------------------------------------------------------------- */
/* 6. RFC-W22-T2 / X3 Multi-Preset Rects & 330px Minimum Width Floor         */
/* ------------------------------------------------------------------------- */

static void test_preset_rects_1080p_and_min_width_floor(void) {
    CHECK(KIRA_SNAP_MIN_WIN_WIDTH == 330, "KIRA_SNAP_MIN_WIN_WIDTH is 330px");

    kira_snap_rect_t rects[4];
    int n;

    /* 1920x1080 workarea with topbar=32, dock=48 -> y=32, h=1000, gap=8 */
    /* 50/50: avail_w = 1912 -> w0=956, w1=956 */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 32, 1920, 1000, 8, rects, 4);
    CHECK(n == 2, "1080p 50/50 returns 2 rects");
    CHECK(rects[0].x == 0 && rects[0].y == 32 && rects[0].w == 956 && rects[0].h == 1000,
          "1080p 50/50 left rect exact");
    CHECK(rects[1].x == 964 && rects[1].y == 32 && rects[1].w == 956 && rects[1].h == 1000,
          "1080p 50/50 right rect exact");
    CHECK(!rects_overlap(rects[0], rects[1]), "1080p 50/50 non-overlapping");
    CHECK(rects[0].w >= KIRA_SNAP_MIN_WIN_WIDTH && rects[1].w >= KIRA_SNAP_MIN_WIN_WIDTH,
          "1080p 50/50 respects 330px floor");

    /* 66/33 on 1920x1080, gap=0: w0=1280, w1=640 */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_66_33, 0, 0, 1920, 1080, 0, rects, 4);
    CHECK(n == 2, "1080p 66/33 returns 2 rects");
    CHECK(rects[0].x == 0 && rects[0].y == 0 && rects[0].w == 1280 && rects[0].h == 1080,
          "1080p 66/33 primary 2/3 rect exact");
    CHECK(rects[1].x == 1280 && rects[1].y == 0 && rects[1].w == 640 && rects[1].h == 1080,
          "1080p 66/33 secondary 1/3 rect exact");
    CHECK(!rects_overlap(rects[0], rects[1]), "1080p 66/33 non-overlapping");

    /* 3COL on 1920x1080, gap=12: avail_w=1896 -> w0=632, w1=632, w2=632 */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_3COL, 0, 0, 1920, 1080, 12, rects, 4);
    CHECK(n == 3, "1080p 3COL returns 3 rects");
    CHECK(rects[0].x == 0 && rects[0].w == 632 && rects[0].h == 1080, "1080p 3COL col0");
    CHECK(rects[1].x == 644 && rects[1].w == 632 && rects[1].h == 1080, "1080p 3COL col1");
    CHECK(rects[2].x == 1288 && rects[2].w == 632 && rects[2].h == 1080, "1080p 3COL col2");
    CHECK(rects[2].x + rects[2].w == 1920, "1080p 3COL reaches exact right edge");
    CHECK(!rects_overlap(rects[0], rects[1]) &&
          !rects_overlap(rects[1], rects[2]) &&
          !rects_overlap(rects[0], rects[2]),
          "1080p 3COL pairwise non-overlapping");

    /* 2X2 on 1920x1080, gap=10: avail_w=1910 -> 955/955, avail_h=1070 -> 535/535 */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_2X2, 100, 40, 1920, 1080, 10, rects, 4);
    CHECK(n == 4, "1080p 2X2 returns 4 rects");
    CHECK(rects[0].x == 100 && rects[0].y == 40 && rects[0].w == 955 && rects[0].h == 535,
          "1080p 2X2 top-left");
    CHECK(rects[1].x == 1065 && rects[1].y == 40 && rects[1].w == 955 && rects[1].h == 535,
          "1080p 2X2 top-right");
    CHECK(rects[2].x == 100 && rects[2].y == 585 && rects[2].w == 955 && rects[2].h == 535,
          "1080p 2X2 bottom-left");
    CHECK(rects[3].x == 1065 && rects[3].y == 585 && rects[3].w == 955 && rects[3].h == 535,
          "1080p 2X2 bottom-right");
    for (int i = 0; i < 4; i++) {
        for (int j = i + 1; j < 4; j++) {
            CHECK(!rects_overlap(rects[i], rects[j]), "1080p 2X2 quadrants non-overlapping");
        }
    }

    /* Narrow-screen <330px floor rejection tests */
    /* 660px width, gap=0 -> 50/50 yields 330/330 (exact boundary: accepted) */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 660, 800, 0, rects, 4);
    CHECK(n == 2 && rects[0].w == 330 && rects[1].w == 330,
          "660px 50/50 exact 330px boundary accepted");

    /* 659px width, gap=0 -> 50/50 yields 329/330 -> rejected (-1) */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 659, 800, 0, rects, 4);
    CHECK(n == -1, "659px 50/50 rejected (<330px floor)");

    /* 660px width with gap=8 -> avail_w=652 -> 326/326 -> rejected (-1) */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 660, 800, 8, rects, 4);
    CHECK(n == -1, "660px with gap=8 50/50 rejected (<330px floor)");

    /* 900px width, gap=0 -> 50/50 & 2X2 valid (450px), 66/33 & 3COL rejected (300px < 330px) */
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 900, 800, 0, rects, 4) == 2,
          "900px 50/50 accepted (450px >= 330px)");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_2X2, 0, 0, 900, 800, 0, rects, 4) == 4,
          "900px 2X2 accepted (450px >= 330px)");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_66_33, 0, 0, 900, 800, 0, rects, 4) == -1,
          "900px 66/33 rejected (right cell 300px < 330px)");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_3COL, 0, 0, 900, 800, 0, rects, 4) == -1,
          "900px 3COL rejected (300px < 330px)");

    /* 990px width, gap=0 -> 3COL yields 330/330/330 (exact boundary: accepted) */
    n = kira_snapzone_preset_rects(KIRA_SNAP_PRESET_3COL, 0, 0, 990, 800, 0, rects, 4);
    CHECK(n == 3 && rects[0].w == 330 && rects[1].w == 330 && rects[2].w == 330,
          "990px 3COL exact 330px boundary accepted");

    /* 989px width, gap=0 -> 3COL yields 329/330/330 -> rejected (-1) */
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_3COL, 0, 0, 989, 800, 0, rects, 4) == -1,
          "989px 3COL rejected (329px < 330px)");

    /* 640px narrow screen -> 2X2 rejected (320px < 330px) */
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_2X2, 0, 0, 640, 800, 0, rects, 4) == -1,
          "640px 2X2 rejected (320px < 330px)");

    /* Argument & capacity validation */
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 1920, 1080, 0, NULL, 4) == -1,
          "reject NULL out_rects");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 1920, 1080, 0, rects, 1) == -1,
          "reject insufficient max_rects for 50/50");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_3COL, 0, 0, 1920, 1080, 0, rects, 2) == -1,
          "reject insufficient max_rects for 3COL");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_2X2, 0, 0, 1920, 1080, 0, rects, 3) == -1,
          "reject insufficient max_rects for 2X2");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 1920, 1080, -4, rects, 4) == -1,
          "reject negative gap");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_50_50, 0, 0, 0, 1080, 0, rects, 4) == -1,
          "reject zero work_w");
    CHECK(kira_snapzone_preset_rects(KIRA_SNAP_PRESET_2X2, 0, 0, 1920, 1, 0, rects, 4) == -1,
          "reject 2X2 with work_h too small for 2 rows");
    CHECK(kira_snapzone_preset_rects((kira_snap_preset_t)99, 0, 0, 1920, 1080, 0, rects, 4) == -1,
          "reject invalid preset enum");
}

int main(void) {
    test_init_and_insets();
    test_standard_edges_and_corners();
    test_ultrawide_three_column();
    test_multimonitor_and_gaps();
    test_drag_lifecycle_hysteresis_and_animation();
    test_preset_rects_1080p_and_min_width_floor();

    printf("test_snapzone: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
