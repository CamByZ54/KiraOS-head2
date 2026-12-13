#include "kira_touch.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

static double test_abs(double x) {
    return x < 0.0 ? -x : x;
}

#define TEST_ASSERT(cond, msg)                                                  \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define TEST_NEAR(a, b, eps, msg)                                             \
    do {                                                                      \
        double _va = (a);                                                     \
        double _vb = (b);                                                     \
        if (test_abs(_va - _vb) > (eps)) {                                    \
            fprintf(stderr,                                                   \
                    "  [FAIL] %s:%d: %s (got %.6f, expected %.6f)\n",         \
                    __FILE__,                                                 \
                    __LINE__,                                                 \
                    (msg),                                                    \
                    _va,                                                      \
                    _vb);                                                     \
            return 1;                                                         \
        }                                                                     \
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

/* -------------------------------------------------------------------------
 * 1. Affine Calibration Matrix Tests
 * ------------------------------------------------------------------------- */

static int test_affine_identity_and_bounds(void) {
    kira_touch_affine_t m;
    double              x = 0.0;
    double              y = 0.0;

    kira_touch_affine_identity(&m);
    TEST_ASSERT(kira_touch_affine_apply(&m, 123.5, 456.25, &x, &y) ==
                    KIRA_TOUCH_OK,
                "identity apply");
    TEST_NEAR(x, 123.5, 1e-9, "identity x");
    TEST_NEAR(y, 456.25, 1e-9, "identity y");

    /* Map 12-bit digitizer [0..4095]x[0..4095] -> 1920x1080 */
    TEST_ASSERT(kira_touch_affine_from_bounds(&m,
                                              0.0,
                                              4095.0,
                                              0.0,
                                              4095.0,
                                              1920.0,
                                              1080.0,
                                              false,
                                              false,
                                              false) == KIRA_TOUCH_OK,
                "bounds linear");
    TEST_ASSERT(kira_touch_affine_apply(&m, 0.0, 0.0, &x, &y) == KIRA_TOUCH_OK,
                "bounds origin");
    TEST_NEAR(x, 0.0, 1e-9, "origin x");
    TEST_NEAR(y, 0.0, 1e-9, "origin y");

    TEST_ASSERT(kira_touch_affine_apply(&m, 4095.0, 4095.0, &x, &y) ==
                    KIRA_TOUCH_OK,
                "bounds max");
    TEST_NEAR(x, 1920.0, 1e-9, "max x");
    TEST_NEAR(y, 1080.0, 1e-9, "max y");

    /* Swapped X/Y with inverted X (common handheld portrait digitizer) */
    TEST_ASSERT(kira_touch_affine_from_bounds(&m,
                                              100.0,
                                              4100.0,
                                              200.0,
                                              2200.0,
                                              1280.0,
                                              800.0,
                                              true,
                                              true,
                                              false) == KIRA_TOUCH_OK,
                "bounds swap + invert_x");
    /* raw_x=100 -> y=0; raw_y=200 -> u=0 -> inverted -> x=1280 */
    TEST_ASSERT(kira_touch_affine_apply(&m, 100.0, 200.0, &x, &y) ==
                    KIRA_TOUCH_OK,
                "apply swap+invert min");
    TEST_NEAR(x, 1280.0, 1e-9, "swap+invert x");
    TEST_NEAR(y, 0.0, 1e-9, "swap+invert y");

    /* Degenerate span must fail with SINGULAR */
    TEST_ASSERT(kira_touch_affine_from_bounds(&m,
                                              100.0,
                                              100.0,
                                              0.0,
                                              4095.0,
                                              1280.0,
                                              800.0,
                                              false,
                                              false,
                                              false) == KIRA_TOUCH_ERR_SINGULAR,
                "degenerate span rejected");
    return 0;
}

static int test_affine_solve_3pt_and_invert(void) {
    /* True transform with scale, shear, and offset */
    kira_touch_affine_t truth = {0.45, -0.02, 18.0, 0.015, 0.26, -12.0};
    kira_touch_cal_point_t pts[3];
    kira_touch_affine_t    solved;
    kira_touch_affine_t    inv;
    double                 rms = 999.0;
    double                 rx  = 0.0;
    double                 ry  = 0.0;
    double                 sx  = 0.0;
    double                 sy  = 0.0;
    size_t                 i;

    pts[0].raw_x = 300.0;
    pts[0].raw_y = 400.0;
    pts[1].raw_x = 3700.0;
    pts[1].raw_y = 600.0;
    pts[2].raw_x = 1800.0;
    pts[2].raw_y = 3600.0;

    for (i = 0U; i < 3U; ++i) {
        TEST_ASSERT(kira_touch_affine_apply(&truth,
                                            pts[i].raw_x,
                                            pts[i].raw_y,
                                            &pts[i].screen_x,
                                            &pts[i].screen_y) == KIRA_TOUCH_OK,
                    "generate ground-truth point");
    }

    TEST_ASSERT(kira_touch_affine_solve(pts, 3U, &solved) == KIRA_TOUCH_OK,
                "3-point solve");
    TEST_NEAR(solved.a, truth.a, 1e-9, "solved a");
    TEST_NEAR(solved.b, truth.b, 1e-9, "solved b");
    TEST_NEAR(solved.c, truth.c, 1e-6, "solved c");
    TEST_NEAR(solved.d, truth.d, 1e-9, "solved d");
    TEST_NEAR(solved.e, truth.e, 1e-9, "solved e");
    TEST_NEAR(solved.f, truth.f, 1e-6, "solved f");

    TEST_ASSERT(kira_touch_calibration_rms_error(&solved, pts, 3U, &rms) ==
                    KIRA_TOUCH_OK,
                "rms error");
    TEST_NEAR(rms, 0.0, 1e-8, "exact 3-pt rms == 0");

    /* Matrix inversion round-trip */
    TEST_ASSERT(kira_touch_affine_invert(&solved, &inv) == KIRA_TOUCH_OK,
                "invert solved");
    TEST_ASSERT(kira_touch_affine_apply(&solved, 2048.0, 1536.0, &sx, &sy) ==
                    KIRA_TOUCH_OK,
                "forward");
    TEST_ASSERT(kira_touch_affine_apply(&inv, sx, sy, &rx, &ry) == KIRA_TOUCH_OK,
                "inverse");
    TEST_NEAR(rx, 2048.0, 1e-6, "round-trip raw_x");
    TEST_NEAR(ry, 1536.0, 1e-6, "round-trip raw_y");

    return 0;
}

static int test_affine_solve_5pt_least_squares_and_singular(void) {
    /* 5-point handheld calibration with slight symmetric measurement noise */
    kira_touch_cal_point_t pts[5] = {
        { 400.0,  400.0,  200.5,  150.0},
        {3600.0,  400.0, 1799.5,  150.2},
        { 400.0, 3600.0,  200.2,  950.0},
        {3600.0, 3600.0, 1800.0,  949.8},
        {2000.0, 2000.0, 1000.0,  550.0}
    };
    kira_touch_affine_t solved;
    double              rms = 999.0;
    double              x   = 0.0;
    double              y   = 0.0;

    TEST_ASSERT(kira_touch_affine_solve(pts, 5U, &solved) == KIRA_TOUCH_OK,
                "5-point least squares");
    TEST_ASSERT(kira_touch_calibration_rms_error(&solved, pts, 5U, &rms) ==
                    KIRA_TOUCH_OK,
                "5-point rms");
    TEST_ASSERT(rms < 0.5, "5-point rms < 0.5px");

    TEST_ASSERT(kira_touch_affine_apply(&solved, 2000.0, 2000.0, &x, &y) ==
                    KIRA_TOUCH_OK,
                "center map");
    TEST_NEAR(x, 1000.0, 0.5, "center x");
    TEST_NEAR(y, 550.0, 0.5, "center y");

    /* Collinear points must fail with KIRA_TOUCH_ERR_SINGULAR */
    kira_touch_cal_point_t collinear[3] = {
        {100.0, 100.0, 10.0, 10.0},
        {200.0, 200.0, 20.0, 20.0},
        {300.0, 300.0, 30.0, 30.0}
    };
    TEST_ASSERT(kira_touch_affine_solve(collinear, 3U, &solved) ==
                    KIRA_TOUCH_ERR_SINGULAR,
                "collinear points singular");

    /* Fewer than 3 points rejected */
    TEST_ASSERT(kira_touch_affine_solve(pts, 2U, &solved) ==
                    KIRA_TOUCH_ERR_INVALID_ARG,
                "fewer than 3 points rejected");

    return 0;
}

/* -------------------------------------------------------------------------
 * 2. 0 / 90 / 180 / 270-Degree Display Rotation Tests
 * ------------------------------------------------------------------------- */

static int test_rotation_all_angles_and_inverse(void) {
    const double          W       = 1920.0;
    const double          H       = 1080.0;
    const double          px      = 320.0;
    const double          py      = 240.0;
    kira_touch_rotation_t rots[4] = {KIRA_TOUCH_ROT_0,
                                     KIRA_TOUCH_ROT_90,
                                     KIRA_TOUCH_ROT_180,
                                     KIRA_TOUCH_ROT_270};
    double                rx      = 0.0;
    double                ry      = 0.0;
    double                ux      = 0.0;
    double                uy      = 0.0;
    double                lw      = 0.0;
    double                lh      = 0.0;
    size_t                i;

    /* 0 deg */
    TEST_ASSERT(kira_touch_logical_dimensions(W, H, KIRA_TOUCH_ROT_0, &lw, &lh) ==
                    KIRA_TOUCH_OK,
                "dim 0");
    TEST_NEAR(lw, 1920.0, 1e-9, "dim 0 w");
    TEST_NEAR(lh, 1080.0, 1e-9, "dim 0 h");
    TEST_ASSERT(kira_touch_rotate_point(px, py, W, H, KIRA_TOUCH_ROT_0, &rx, &ry) ==
                    KIRA_TOUCH_OK,
                "rot 0");
    TEST_NEAR(rx, 320.0, 1e-9, "rot 0 x");
    TEST_NEAR(ry, 240.0, 1e-9, "rot 0 y");

    /* 90 deg: logical (H, W) = (1080, 1920), rx = y, ry = W - x */
    TEST_ASSERT(kira_touch_logical_dimensions(W, H, KIRA_TOUCH_ROT_90, &lw, &lh) ==
                    KIRA_TOUCH_OK,
                "dim 90");
    TEST_NEAR(lw, 1080.0, 1e-9, "dim 90 w");
    TEST_NEAR(lh, 1920.0, 1e-9, "dim 90 h");
    TEST_ASSERT(kira_touch_rotate_point(px, py, W, H, KIRA_TOUCH_ROT_90, &rx, &ry) ==
                    KIRA_TOUCH_OK,
                "rot 90");
    TEST_NEAR(rx, 240.0, 1e-9, "rot 90 x");
    TEST_NEAR(ry, 1600.0, 1e-9, "rot 90 y");

    /* 180 deg: logical (W, H), rx = W - x, ry = H - y */
    TEST_ASSERT(kira_touch_rotate_point(px, py, W, H, KIRA_TOUCH_ROT_180, &rx, &ry) ==
                    KIRA_TOUCH_OK,
                "rot 180");
    TEST_NEAR(rx, 1600.0, 1e-9, "rot 180 x");
    TEST_NEAR(ry, 840.0, 1e-9, "rot 180 y");

    /* 270 deg: logical (H, W), rx = H - y, ry = x */
    TEST_ASSERT(kira_touch_logical_dimensions(W, H, KIRA_TOUCH_ROT_270, &lw, &lh) ==
                    KIRA_TOUCH_OK,
                "dim 270");
    TEST_NEAR(lw, 1080.0, 1e-9, "dim 270 w");
    TEST_NEAR(lh, 1920.0, 1e-9, "dim 270 h");
    TEST_ASSERT(kira_touch_rotate_point(px, py, W, H, KIRA_TOUCH_ROT_270, &rx, &ry) ==
                    KIRA_TOUCH_OK,
                "rot 270");
    TEST_NEAR(rx, 840.0, 1e-9, "rot 270 x");
    TEST_NEAR(ry, 320.0, 1e-9, "rot 270 y");

    /* Unrotate round-trip for every angle */
    for (i = 0U; i < 4U; ++i) {
        TEST_ASSERT(kira_touch_rotate_point(px, py, W, H, rots[i], &rx, &ry) ==
                        KIRA_TOUCH_OK,
                    "forward rotate");
        TEST_ASSERT(kira_touch_unrotate_point(rx, ry, W, H, rots[i], &ux, &uy) ==
                        KIRA_TOUCH_OK,
                    "inverse unrotate");
        TEST_NEAR(ux, px, 1e-9, "unrotate x");
        TEST_NEAR(uy, py, 1e-9, "unrotate y");
    }

    /* Group closure: applying 90 deg 4 times returns to origin point */
    double cx = px;
    double cy = py;
    double cw = W;
    double ch = H;
    for (i = 0U; i < 4U; ++i) {
        double nx = 0.0;
        double ny = 0.0;
        double nw = 0.0;
        double nh = 0.0;
        TEST_ASSERT(kira_touch_rotate_point(cx, cy, cw, ch, KIRA_TOUCH_ROT_90, &nx, &ny) ==
                        KIRA_TOUCH_OK,
                    "quad-90 step");
        TEST_ASSERT(kira_touch_logical_dimensions(cw, ch, KIRA_TOUCH_ROT_90, &nw, &nh) ==
                        KIRA_TOUCH_OK,
                    "quad-90 dims");
        cx = nx;
        cy = ny;
        cw = nw;
        ch = nh;
    }
    TEST_NEAR(cx, px, 1e-9, "R90^4 x == x");
    TEST_NEAR(cy, py, 1e-9, "R90^4 y == y");

    /* Stylus tilt rotation */
    double tx = 0.0;
    double ty = 0.0;
    TEST_ASSERT(kira_touch_rotate_tilt(15.0, -30.0, KIRA_TOUCH_ROT_90, &tx, &ty) ==
                    KIRA_TOUCH_OK,
                "tilt 90");
    TEST_NEAR(tx, -30.0, 1e-9, "tilt 90 x");
    TEST_NEAR(ty, -15.0, 1e-9, "tilt 90 y");
    TEST_ASSERT(kira_touch_rotate_tilt(15.0, -30.0, KIRA_TOUCH_ROT_180, &tx, &ty) ==
                    KIRA_TOUCH_OK,
                "tilt 180");
    TEST_NEAR(tx, -15.0, 1e-9, "tilt 180 x");
    TEST_NEAR(ty, 30.0, 1e-9, "tilt 180 y");
    TEST_ASSERT(kira_touch_rotate_tilt(15.0, -30.0, KIRA_TOUCH_ROT_270, &tx, &ty) ==
                    KIRA_TOUCH_OK,
                "tilt 270");
    TEST_NEAR(tx, 30.0, 1e-9, "tilt 270 x");
    TEST_NEAR(ty, 15.0, 1e-9, "tilt 270 y");

    /* Invalid rotation angle rejected */
    TEST_ASSERT(!kira_touch_rotation_is_valid((kira_touch_rotation_t)45),
                "45 deg invalid");
    TEST_ASSERT(kira_touch_rotate_point(px, py, W, H, (kira_touch_rotation_t)45, &rx, &ry) ==
                    KIRA_TOUCH_ERR_INVALID_ARG,
                "45 deg rotate error");

    return 0;
}

/* -------------------------------------------------------------------------
 * 3. Stylus Pressure Normalization Tests (0..4095 -> 0.0..1.0)
 * ------------------------------------------------------------------------- */

static int test_stylus_pressure_normalization(void) {
    kira_touch_pressure_config_t cfg;

    /* Default linear 0..4095 */
    TEST_NEAR(kira_touch_normalize_pressure(0U, NULL), 0.0, 1e-9, "p=0");
    TEST_NEAR(kira_touch_normalize_pressure(4095U, NULL), 1.0, 1e-9, "p=4095");
    TEST_NEAR(kira_touch_normalize_pressure(2047U, NULL),
              2047.0 / 4095.0,
              1e-9,
              "p=2047");
    /* Clamp above 4095 */
    TEST_NEAR(kira_touch_normalize_pressure(5000U, NULL), 1.0, 1e-9, "p>4095 clamp");

    /* Deadzone + gamma curve */
    kira_touch_pressure_config_default(&cfg);
    cfg.deadzone_raw = 95U; /* effective span: 95..4095 = 4000 */
    cfg.gamma        = 2.0; /* quadratic firm curve */

    TEST_NEAR(kira_touch_normalize_pressure(0U, &cfg), 0.0, 1e-9, "below deadzone");
    TEST_NEAR(kira_touch_normalize_pressure(95U, &cfg), 0.0, 1e-9, "at deadzone");
    /* Midpoint: (2095 - 95) / 4000 = 0.5 -> 0.5^2 = 0.25 */
    TEST_NEAR(kira_touch_normalize_pressure(2095U, &cfg),
              0.25,
              1e-6,
              "gamma=2.0 midpoint");
    TEST_NEAR(kira_touch_normalize_pressure(4095U, &cfg), 1.0, 1e-9, "gamma max");

    /* Soft curve gamma=0.5: 0.25^0.5 = 0.5 */
    cfg.gamma = 0.5;
    TEST_NEAR(kira_touch_normalize_pressure(1095U, &cfg),
              0.5,
              1e-6,
              "gamma=0.5 quarter");

    return 0;
}

/* -------------------------------------------------------------------------
 * 4. Palm-Rejection Contact Area Filter & Engine Integration Tests
 * ------------------------------------------------------------------------- */

static int test_palm_rejection_area_major_edge_and_sticky(void) {
    kira_touch_config_t    cfg;
    kira_touch_engine_t    eng;
    kira_touch_raw_event_t raw;
    kira_touch_event_t     ev;
    kira_touch_stats_t     stats;

    kira_touch_config_default(&cfg, 1920.0, 1080.0);
    TEST_ASSERT(kira_touch_engine_init(&eng, &cfg) == KIRA_TOUCH_OK, "init");

    /* Check contact area helper: 10mm x 10mm circle = pi * 25 ~= 78.5398 */
    TEST_NEAR(kira_touch_contact_area(10.0, 10.0), 78.539816, 1e-4, "circle area");
    TEST_NEAR(kira_touch_contact_area(10.0, 0.0), 78.539816, 1e-4, "minor=0 circle");
    TEST_NEAR(kira_touch_contact_area(20.0, 16.0), 251.327412, 1e-4, "ellipse area");

    /* 1. Normal fingertip in center -> accepted */
    memset(&raw, 0, sizeof(raw));
    raw.slot_id      = 0U;
    raw.tool         = KIRA_TOUCH_TOOL_FINGER;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 960.0;
    raw.raw_y        = 540.0;
    raw.touch_major  = 10.0;
    raw.touch_minor  = 8.0; /* area ~= 62.83 <= 250 */
    raw.timestamp_ms = 100ULL;

    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "normal finger down");
    TEST_ASSERT(!ev.rejected, "normal finger accepted");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_NONE, "reason NONE");

    /* 2. Large palm contact area (> 250 mm^2) on slot 1 -> rejected */
    raw.slot_id      = 1U;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 500.0;
    raw.raw_y        = 500.0;
    raw.touch_major  = 21.0;
    raw.touch_minor  = 18.0; /* area ~= 296.88 > 250 */
    raw.timestamp_ms = 110ULL;

    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "palm area down");
    TEST_ASSERT(ev.rejected, "palm rejected by area");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_AREA, "reason AREA");

    /* 3. Sticky slot rejection: slot 1 shrinks during MOVE, stays rejected */
    raw.phase        = KIRA_TOUCH_PHASE_MOVE;
    raw.touch_major  = 9.0;
    raw.touch_minor  = 8.0;
    raw.timestamp_ms = 120ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "sticky palm move");
    TEST_ASSERT(ev.rejected, "sticky palm stays rejected");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_STICKY_PALM,
                "reason STICKY_PALM");

    /* Lifting slot 1 clears sticky state for future contacts */
    raw.phase        = KIRA_TOUCH_PHASE_UP;
    raw.timestamp_ms = 130ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "sticky palm up");

    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.touch_major  = 9.0;
    raw.touch_minor  = 8.0;
    raw.timestamp_ms = 140ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "slot 1 reused as finger");
    TEST_ASSERT(!ev.rejected, "slot 1 accepted after UP");

    /* 4. Elongated palm exceeding max_major_axis (> 22mm) even if area < 250 */
    raw.slot_id      = 2U;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 800.0;
    raw.raw_y        = 600.0;
    raw.touch_major  = 28.0;
    raw.touch_minor  = 6.0; /* area ~= 131.9 < 250, but major 28 > 22 */
    raw.timestamp_ms = 150ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "major axis palm");
    TEST_ASSERT(ev.rejected, "rejected by major axis");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_MAJOR_AXIS,
                "reason MAJOR_AXIS");

    /* 5. Edge palm rejection: within 24px bezel, area 160 (> 120, < 250) */
    raw.slot_id      = 3U;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 10.0;
    raw.raw_y        = 540.0;
    raw.touch_major  = 16.0;
    raw.touch_minor  = 13.0; /* area ~= 163.36 */
    raw.timestamp_ms = 160ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "edge palm");
    TEST_ASSERT(ev.rejected, "rejected as edge palm");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_EDGE_PALM,
                "reason EDGE_PALM");

    /* 6. Explicit PALM tool classification */
    raw.slot_id      = 4U;
    raw.tool         = KIRA_TOUCH_TOOL_PALM;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 700.0;
    raw.raw_y        = 500.0;
    raw.touch_major  = 5.0;
    raw.touch_minor  = 5.0;
    raw.timestamp_ms = 170ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "explicit palm tool");
    TEST_ASSERT(ev.rejected, "explicit palm rejected");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_PALM_TOOL,
                "reason PALM_TOOL");

    TEST_ASSERT(kira_touch_engine_get_stats(&eng, &stats) == KIRA_TOUCH_OK,
                "get stats");
    TEST_ASSERT(stats.active_finger_count == 2U, "2 active fingers (slots 0 & 1)");
    TEST_ASSERT(stats.rejected_palm_events == 6U, "6 rejected palm events");

    return 0;
}

static int test_stylus_priority_grace_period_and_full_pipeline(void) {
    kira_touch_config_t    cfg;
    kira_touch_engine_t    eng;
    kira_touch_raw_event_t raw;
    kira_touch_event_t     ev;
    kira_touch_cal_point_t cal_pts[4] = {
        {   0.0,    0.0,    0.0,    0.0},
        {4095.0,    0.0, 1920.0,    0.0},
        {   0.0, 4095.0,    0.0, 1080.0},
        {4095.0, 4095.0, 1920.0, 1080.0}
    };
    double rms = 999.0;

    kira_touch_config_default(&cfg, 1920.0, 1080.0);
    cfg.rotation = KIRA_TOUCH_ROT_90; /* logical 1080 x 1920 */
    TEST_ASSERT(kira_touch_engine_init(&eng, &cfg) == KIRA_TOUCH_OK, "init");
    TEST_ASSERT(kira_touch_engine_calibrate(&eng, cal_pts, 4U, &rms) ==
                    KIRA_TOUCH_OK,
                "4-pt calibrate");
    TEST_NEAR(rms, 0.0, 1e-6, "4-pt exact rms");

    /* Stylus DOWN at center-left of raw digitizer: (1023.75, 2047.5)
     * -> natural panel (480, 540)
     * -> 90 deg rotated: rx = 540, ry = 1920 - 480 = 1440 */
    memset(&raw, 0, sizeof(raw));
    raw.slot_id      = 0U;
    raw.tool         = KIRA_TOUCH_TOOL_STYLUS;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 1023.75;
    raw.raw_y        = 2047.5;
    raw.raw_pressure = 2047U;
    raw.tilt_x       = 20.0;
    raw.tilt_y       = 10.0;
    raw.buttons      = 0x01U;
    raw.timestamp_ms = 1000ULL;

    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "stylus down");
    TEST_ASSERT(!ev.rejected, "stylus accepted");
    TEST_NEAR(ev.unrotated_x, 480.0, 1e-4, "unrotated x");
    TEST_NEAR(ev.unrotated_y, 540.0, 1e-4, "unrotated y");
    TEST_NEAR(ev.screen_x, 540.0, 1e-4, "rotated 90 x");
    TEST_NEAR(ev.screen_y, 1440.0, 1e-4, "rotated 90 y");
    TEST_NEAR(ev.pressure, 2047.0 / 4095.0, 1e-6, "normalized pressure");
    TEST_NEAR(ev.tilt_x, 10.0, 1e-6, "rotated tilt_x");
    TEST_NEAR(ev.tilt_y, -20.0, 1e-6, "rotated tilt_y");
    TEST_ASSERT(ev.buttons == 0x01U, "buttons preserved");

    /* Finger touch while stylus is active -> rejected (STYLUS_ACTIVE) */
    memset(&raw, 0, sizeof(raw));
    raw.slot_id      = 0U;
    raw.tool         = KIRA_TOUCH_TOOL_FINGER;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 2048.0;
    raw.raw_y        = 2048.0;
    raw.touch_major  = 8.0;
    raw.touch_minor  = 8.0;
    raw.timestamp_ms = 1050ULL;

    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "finger during stylus");
    TEST_ASSERT(ev.rejected, "finger rejected during stylus");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_STYLUS_ACTIVE,
                "reason STYLUS_ACTIVE");

    /* Lift stylus at t=1100ms */
    memset(&raw, 0, sizeof(raw));
    raw.tool         = KIRA_TOUCH_TOOL_STYLUS;
    raw.phase        = KIRA_TOUCH_PHASE_UP;
    raw.raw_x        = 1023.75;
    raw.raw_y        = 2047.5;
    raw.raw_pressure = 0U;
    raw.timestamp_ms = 1100ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "stylus up");
    TEST_NEAR(ev.pressure, 0.0, 1e-9, "stylus up pressure 0");

    /* Finger touch at t=1250ms (within 300ms grace period) -> still rejected */
    memset(&raw, 0, sizeof(raw));
    raw.slot_id      = 1U;
    raw.tool         = KIRA_TOUCH_TOOL_FINGER;
    raw.phase        = KIRA_TOUCH_PHASE_DOWN;
    raw.raw_x        = 2048.0;
    raw.raw_y        = 2048.0;
    raw.touch_major  = 8.0;
    raw.touch_minor  = 8.0;
    raw.timestamp_ms = 1250ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "finger in grace window");
    TEST_ASSERT(ev.rejected, "rejected during stylus grace period");
    TEST_ASSERT(ev.reject_reason == KIRA_TOUCH_REJECT_STYLUS_ACTIVE,
                "grace reason STYLUS_ACTIVE");

    /* Finger touch at t=1500ms (past 300ms grace period) -> accepted */
    raw.slot_id      = 2U;
    raw.timestamp_ms = 1500ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "finger after grace window");
    TEST_ASSERT(!ev.rejected, "accepted after stylus grace window");

    return 0;
}

static int test_error_handling_and_clamping(void) {
    kira_touch_config_t    cfg;
    kira_touch_engine_t    eng;
    kira_touch_raw_event_t raw;
    kira_touch_event_t     ev;

    kira_touch_config_default(&cfg, 1280.0, 800.0);
    TEST_ASSERT(kira_touch_engine_init(NULL, &cfg) == KIRA_TOUCH_ERR_INVALID_ARG,
                "null engine");
    TEST_ASSERT(kira_touch_engine_init(&eng, NULL) == KIRA_TOUCH_ERR_INVALID_ARG,
                "null cfg");
    TEST_ASSERT(kira_touch_engine_init(&eng, &cfg) == KIRA_TOUCH_OK, "valid init");

    /* Out-of-range slot ID */
    memset(&raw, 0, sizeof(raw));
    raw.slot_id = KIRA_TOUCH_MAX_SLOTS;
    raw.tool    = KIRA_TOUCH_TOOL_FINGER;
    raw.phase   = KIRA_TOUCH_PHASE_DOWN;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) ==
                    KIRA_TOUCH_ERR_SLOT_RANGE,
                "slot range check");

    /* Out-of-bounds raw coordinates clamped to [0..1280] x [0..800] */
    raw.slot_id      = 0U;
    raw.raw_x        = -50.0;
    raw.raw_y        = 9999.0;
    raw.touch_major  = 6.0;
    raw.touch_minor  = 6.0;
    raw.timestamp_ms = 10ULL;
    TEST_ASSERT(kira_touch_engine_process(&eng, &raw, &ev) == KIRA_TOUCH_OK,
                "clamped process");
    TEST_NEAR(ev.screen_x, 0.0, 1e-9, "clamped min x");
    TEST_NEAR(ev.screen_y, 800.0, 1e-9, "clamped max y");

    /* Reset slots */
    TEST_ASSERT(kira_touch_engine_reset_slots(&eng) == KIRA_TOUCH_OK,
                "reset slots");
    TEST_ASSERT(eng.stats.active_finger_count == 0U, "0 active fingers after reset");

    return 0;
}

int main(void) {
    printf("=== KiraOS v%s Touchscreen & Stylus Engine Tests ===\n",
           KIRA_TOUCH_VERSION);

    RUN_TEST(test_affine_identity_and_bounds);
    RUN_TEST(test_affine_solve_3pt_and_invert);
    RUN_TEST(test_affine_solve_5pt_least_squares_and_singular);
    RUN_TEST(test_rotation_all_angles_and_inverse);
    RUN_TEST(test_stylus_pressure_normalization);
    RUN_TEST(test_palm_rejection_area_major_edge_and_sticky);
    RUN_TEST(test_stylus_priority_grace_period_and_full_pipeline);
    RUN_TEST(test_error_handling_and_clamping);

    printf("Result: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
