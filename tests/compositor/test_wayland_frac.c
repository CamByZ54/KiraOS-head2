#include "kira_wayland_frac.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static bool near_eq(double a, double b, double eps) {
    double d = a - b;
    if (d < 0.0) {
        d = -d;
    }
    return d <= eps;
}

static void test_scale_conversions(void) {
    CHECK(kira_frac_scale_is_valid(KIRA_FRAC_SCALE_100));
    CHECK(kira_frac_scale_is_valid(KIRA_FRAC_SCALE_125));
    CHECK(kira_frac_scale_is_valid(KIRA_FRAC_SCALE_150));
    CHECK(kira_frac_scale_is_valid(KIRA_FRAC_SCALE_175));
    CHECK(kira_frac_scale_is_valid(KIRA_FRAC_SCALE_200));
    CHECK(!kira_frac_scale_is_valid(0U));
    CHECK(!kira_frac_scale_is_valid(KIRA_FRAC_SCALE_MAX + 1U));

    CHECK(kira_frac_scale_from_double(1.0)  == 120U);
    CHECK(kira_frac_scale_from_double(1.25) == 150U);
    CHECK(kira_frac_scale_from_double(1.5)  == 180U);
    CHECK(kira_frac_scale_from_double(1.75) == 210U);
    CHECK(kira_frac_scale_from_double(2.0)  == 240U);
    CHECK(kira_frac_scale_from_double(-1.0) == 0U);

    CHECK(near_eq(kira_frac_scale_to_double(150U), 1.25, 1e-12));
    CHECK(near_eq(kira_frac_scale_to_double(180U), 1.50, 1e-12));
    CHECK(near_eq(kira_frac_scale_to_double(210U), 1.75, 1e-12));

    CHECK(kira_frac_scale_ceil_int(120U) == 1);
    CHECK(kira_frac_scale_ceil_int(121U) == 2);
    CHECK(kira_frac_scale_ceil_int(180U) == 2);
    CHECK(kira_frac_scale_ceil_int(240U) == 2);
    CHECK(kira_frac_scale_ceil_int(241U) == 3);
}

static void test_logical_to_phys_size(void) {
    int32_t pw = 0, ph = 0;

    /* 1.0x */
    CHECK(kira_frac_logical_to_phys_size(1920, 1080, 120U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 1920 && ph == 1080);

    /* 1.25x: 1536x864 -> 1920x1080 exact */
    CHECK(kira_frac_logical_to_phys_size(1536, 864, 150U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 1920 && ph == 1080);

    /* 1.5x: 1280x720 -> 1920x1080 exact */
    CHECK(kira_frac_logical_to_phys_size(1280, 720, 180U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 1920 && ph == 1080);

    /* 1.5x half-up rounding: 1 * 180 + 60 = 240 -> 2; 3 * 180 + 60 = 600 -> 5 */
    CHECK(kira_frac_logical_to_phys_size(1, 3, 180U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 2 && ph == 5);

    /* 1.75x: 1097 * 210 + 60 = 230430 / 120 = 1920 */
    CHECK(kira_frac_logical_to_phys_size(1097, 617, 210U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 1920 && ph == 1080);

    /* 2.0x: 4K 1920x1080 -> 3840x2160 */
    CHECK(kira_frac_logical_to_phys_size(1920, 1080, 240U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 3840 && ph == 2160);

    /* Zero size */
    CHECK(kira_frac_logical_to_phys_size(0, 0, 180U, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 0 && ph == 0);

    /* Inverse phys -> logical */
    int32_t lw = 0, lh = 0;
    CHECK(kira_frac_phys_to_logical_size(1920, 1080, 150U, &lw, &lh) == KIRA_FRAC_OK);
    CHECK(lw == 1536 && lh == 864);
    CHECK(kira_frac_phys_to_logical_size(1920, 1080, 180U, &lw, &lh) == KIRA_FRAC_OK);
    CHECK(lw == 1280 && lh == 720);

    /* Error cases */
    CHECK(kira_frac_logical_to_phys_size(100, 100, 0U, &pw, &ph) == KIRA_FRAC_ERR_INVALID_SCALE);
    CHECK(kira_frac_logical_to_phys_size(-1, 100, 150U, &pw, &ph) == KIRA_FRAC_ERR_BAD_VALUE);
    CHECK(kira_frac_logical_to_phys_size(100, 100, 150U, NULL, &ph) == KIRA_FRAC_ERR_INVALID_ARG);
}

static void test_edge_snapped_tiling_zero_gaps(void) {
    /*
     * Stress-test adjacent tiled windows across tricky fractional scales
     * (1.1x, 1.25x, 1.333x, 1.5x, 1.75x, 2.25x, 2.5x) including negative
     * multi-monitor coordinates. Verify ZERO 1-pixel gaps and ZERO overlaps.
     */
    const uint32_t scales[] = { 120U, 132U, 150U, 160U, 180U, 210U, 240U, 270U, 300U };
    const size_t n_scales = sizeof(scales) / sizeof(scales[0]);

    for (size_t si = 0; si < n_scales; ++si) {
        uint32_t s = scales[si];

        /* 5 horizontally tiled panes with odd widths summing to 1280 */
        const int32_t widths[5] = { 255, 257, 255, 257, 256 };
        kira_frac_rect_t phys[5];
        int32_t cur_x = 0;

        for (int i = 0; i < 5; ++i) {
            kira_frac_rect_t logical = { cur_x, 0, widths[i], 720 };
            CHECK(kira_frac_logical_rect_to_phys(logical, s, &phys[i]) == KIRA_FRAC_OK);
            cur_x += widths[i];
        }

        /* Every adjacent pair must share the exact same physical boundary */
        for (int i = 0; i < 4; ++i) {
            CHECK(phys[i].x + phys[i].w == phys[i + 1].x);
        }

        /* Total spanned physical width must match single full-width logical_to_phys */
        int32_t full_pw = 0, full_ph = 0;
        CHECK(kira_frac_logical_to_phys_size(1280, 720, s, &full_pw, &full_ph) == KIRA_FRAC_OK);
        CHECK(phys[0].x == 0);
        CHECK(phys[4].x + phys[4].w == full_pw);
        CHECK(phys[0].h == full_ph);

        /* 2x2 grid crossing negative -> positive coordinate boundary */
        kira_frac_rect_t tl = { -333, -199, 333, 199 };
        kira_frac_rect_t tr = {    0, -199, 333, 199 };
        kira_frac_rect_t bl = { -333,    0, 333, 199 };
        kira_frac_rect_t br = {    0,    0, 333, 199 };
        kira_frac_rect_t ptl, ptr, pbl, pbr;

        CHECK(kira_frac_logical_rect_to_phys(tl, s, &ptl) == KIRA_FRAC_OK);
        CHECK(kira_frac_logical_rect_to_phys(tr, s, &ptr) == KIRA_FRAC_OK);
        CHECK(kira_frac_logical_rect_to_phys(bl, s, &pbl) == KIRA_FRAC_OK);
        CHECK(kira_frac_logical_rect_to_phys(br, s, &pbr) == KIRA_FRAC_OK);

        /* Horizontal & vertical seam invariance */
        CHECK(ptl.x + ptl.w == ptr.x);
        CHECK(pbl.x + pbl.w == pbr.x);
        CHECK(ptl.y + ptl.h == pbl.y);
        CHECK(ptr.y + ptr.h == pbr.y);
        CHECK(ptr.x == 0 && pbl.y == 0 && pbr.x == 0 && pbr.y == 0);
    }

    /* Sub-pixel pointer roundtrip */
    kira_frac_point_t pt_in = { 640.5, 360.25 };
    kira_frac_point_t pt_phys = { 0.0, 0.0 };
    kira_frac_point_t pt_back = { 0.0, 0.0 };
    CHECK(kira_frac_logical_point_to_phys(pt_in, KIRA_FRAC_SCALE_150, &pt_phys) == KIRA_FRAC_OK);
    CHECK(near_eq(pt_phys.x, 960.75, 1e-9));
    CHECK(near_eq(pt_phys.y, 540.375, 1e-9));
    CHECK(kira_frac_phys_point_to_logical(pt_phys, KIRA_FRAC_SCALE_150, &pt_back) == KIRA_FRAC_OK);
    CHECK(near_eq(pt_back.x, pt_in.x, 1e-9));
    CHECK(near_eq(pt_back.y, pt_in.y, 1e-9));
}

static void test_wp_viewporter_uv(void) {
    kira_frac_uv_t uv;

    /* 1. Typical 1.5x HiDPI downscale: 1920x1080 buffer -> 1280x720 logical dst, unset src */
    CHECK(kira_frac_apply_viewport(
        1920, 1080,
        KIRA_FRAC_FIXED_UNSET, KIRA_FRAC_FIXED_UNSET,
        KIRA_FRAC_FIXED_UNSET, KIRA_FRAC_FIXED_UNSET,
        1280, 720, &uv) == KIRA_FRAC_OK);
    CHECK(near_eq(uv.u0, 0.0, 1e-12) && near_eq(uv.v0, 0.0, 1e-12));
    CHECK(near_eq(uv.u1, 1.0, 1e-12) && near_eq(uv.v1, 1.0, 1e-12));
    CHECK(uv.dst_w == 1280 && uv.dst_h == 720);
    CHECK(near_eq(uv.scale_x, 1280.0 / 1920.0, 1e-12));
    CHECK(near_eq(uv.scale_y,  720.0 / 1080.0, 1e-12));
    CHECK(!uv.is_cropped && uv.is_scaled);

    /* 2. Sub-pixel crop + scale: 1000x500 buffer, src=(125.5, 62.5, 500.5, 250.5) -> dst=(800, 400) */
    CHECK(kira_frac_apply_viewport(
        1000, 500,
        kira_frac_fixed_from_double(125.5),
        kira_frac_fixed_from_double(62.5),
        kira_frac_fixed_from_double(500.5),
        kira_frac_fixed_from_double(250.5),
        800, 400, &uv) == KIRA_FRAC_OK);
    CHECK(near_eq(uv.u0, 0.1255, 1e-9));
    CHECK(near_eq(uv.v0, 0.1250, 1e-9));
    CHECK(near_eq(uv.u1, 0.6260, 1e-9));
    CHECK(near_eq(uv.v1, 0.6260, 1e-9));
    CHECK(uv.dst_w == 800 && uv.dst_h == 400);
    CHECK(uv.is_cropped && uv.is_scaled);

    /* 3. Integer crop with unset destination: valid, dst inherits integer src size */
    CHECK(kira_frac_apply_viewport(
        1000, 800,
        kira_frac_fixed_from_int(100), kira_frac_fixed_from_int(50),
        kira_frac_fixed_from_int(400), kira_frac_fixed_from_int(300),
        KIRA_FRAC_DST_UNSET, KIRA_FRAC_DST_UNSET, &uv) == KIRA_FRAC_OK);
    CHECK(uv.dst_w == 400 && uv.dst_h == 300);
    CHECK(near_eq(uv.u0, 0.1, 1e-12) && near_eq(uv.u1, 0.5, 1e-12));
    CHECK(uv.is_cropped && !uv.is_scaled);

    /* 4. Fractional source width with unset destination -> BAD_SIZE per wp_viewporter spec */
    CHECK(kira_frac_apply_viewport(
        1000, 800,
        kira_frac_fixed_from_int(0), kira_frac_fixed_from_int(0),
        kira_frac_fixed_from_double(400.5), kira_frac_fixed_from_int(300),
        KIRA_FRAC_DST_UNSET, KIRA_FRAC_DST_UNSET, &uv) == KIRA_FRAC_ERR_BAD_SIZE);

    /* 5. Source extends past buffer -> OUT_OF_BUFFER */
    CHECK(kira_frac_apply_viewport(
        1000, 800,
        kira_frac_fixed_from_int(600), kira_frac_fixed_from_int(0),
        kira_frac_fixed_from_int(401), kira_frac_fixed_from_int(300),
        400, 300, &uv) == KIRA_FRAC_ERR_OUT_OF_BUFFER);

    /* 6. Negative src or non-positive dst -> BAD_VALUE */
    CHECK(kira_frac_apply_viewport(
        1000, 800,
        kira_frac_fixed_from_int(-1), kira_frac_fixed_from_int(0),
        kira_frac_fixed_from_int(100), kira_frac_fixed_from_int(100),
        100, 100, &uv) == KIRA_FRAC_ERR_BAD_VALUE);
    CHECK(kira_frac_apply_viewport(
        1000, 800,
        KIRA_FRAC_FIXED_UNSET, KIRA_FRAC_FIXED_UNSET,
        KIRA_FRAC_FIXED_UNSET, KIRA_FRAC_FIXED_UNSET,
        100, 0, &uv) == KIRA_FRAC_ERR_BAD_VALUE);
}

static void test_surface_lifecycle_and_outputs(void) {
    kira_frac_surface_t surf;
    CHECK(kira_frac_surface_init(&surf, 42U) == KIRA_FRAC_OK);

    /* Duplicate bindings must fail with ALREADY_EXISTS */
    CHECK(kira_frac_surface_bind_fractional_scale(&surf) == KIRA_FRAC_OK);
    CHECK(kira_frac_surface_bind_fractional_scale(&surf) == KIRA_FRAC_ERR_ALREADY_EXISTS);
    CHECK(kira_frac_surface_bind_viewport(&surf) == KIRA_FRAC_OK);
    CHECK(kira_frac_surface_bind_viewport(&surf) == KIRA_FRAC_ERR_ALREADY_EXISTS);

    /* Multi-output preferred_scale selection: spans 1.25x and 1.75x monitors -> picks 1.75x (210) */
    const kira_frac_output_t outputs[2] = {
        { 1U, {    0, 0, 1536, 864 }, KIRA_FRAC_SCALE_125 },
        { 2U, { 1536, 0, 1097, 617 }, KIRA_FRAC_SCALE_175 }
    };
    kira_frac_rect_t straddling = { 1400, 100, 400, 300 };
    uint32_t chosen = kira_frac_select_output_scale(straddling, outputs, 2U);
    CHECK(chosen == KIRA_FRAC_SCALE_175);

    bool emit = false;
    CHECK(kira_frac_surface_set_preferred_scale(&surf, chosen, &emit) == KIRA_FRAC_OK);
    CHECK(emit == true);
    /* Redundant same-scale update should not re-emit preferred_scale event */
    CHECK(kira_frac_surface_set_preferred_scale(&surf, chosen, &emit) == KIRA_FRAC_OK);
    CHECK(emit == false);

    /* Client renders at 1.75x physical size for 400x300 logical window -> 700x525 */
    int32_t pw = 0, ph = 0;
    CHECK(kira_frac_logical_to_phys_size(400, 300, chosen, &pw, &ph) == KIRA_FRAC_OK);
    CHECK(pw == 700 && ph == 525);

    CHECK(kira_frac_surface_set_buffer(&surf, pw, ph, 1) == KIRA_FRAC_OK);
    CHECK(kira_frac_surface_set_destination(&surf, 400, 300) == KIRA_FRAC_OK);

    kira_frac_uv_t committed_uv;
    CHECK(kira_frac_surface_commit(&surf, &committed_uv) == KIRA_FRAC_OK);
    CHECK(surf.commit_count == 1U);
    CHECK(committed_uv.dst_w == 400 && committed_uv.dst_h == 300);
    CHECK(near_eq(committed_uv.scale_x, 400.0 / 700.0, 1e-12));
    CHECK(near_eq(committed_uv.scale_y, 300.0 / 525.0, 1e-12));
    CHECK(kira_frac_status_str(KIRA_FRAC_OK)[0] == 'O');
}

static void test_uv_to_drm_src_rect(void) {
    kira_frac_drm_src_t drm;
    kira_frac_uv_t uv;

    /* 1. Full-frame UV [0,1]x[0,1] on 1920x1080 buffer */
    uv.u0 = 0.0; uv.v0 = 0.0;
    uv.u1 = 1.0; uv.v1 = 1.0;
    uv.dst_w = 1920; uv.dst_h = 1080;
    uv.scale_x = 1.0; uv.scale_y = 1.0;
    uv.is_cropped = false; uv.is_scaled = false;

    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) == 0);
    CHECK(drm.src_x_16_16 == 0U);
    CHECK(drm.src_y_16_16 == 0U);
    CHECK(drm.src_w_16_16 == (1920U << 16));
    CHECK(drm.src_h_16_16 == (1080U << 16));

    /* 2. Cropped sub-rect from wp_viewporter (24.8 sub-pixel -> 16.16 DRM) */
    CHECK(kira_frac_apply_viewport(
        1000, 500,
        kira_frac_fixed_from_double(125.5),
        kira_frac_fixed_from_double(62.5),
        kira_frac_fixed_from_double(500.5),
        kira_frac_fixed_from_double(250.5),
        800, 400, &uv) == KIRA_FRAC_OK);
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1000U, 500U, &drm) == 0);
    CHECK(drm.src_x_16_16 == ((125U << 16) + 32768U));
    CHECK(drm.src_y_16_16 == ((62U << 16) + 32768U));
    CHECK(drm.src_w_16_16 == ((500U << 16) + 32768U));
    CHECK(drm.src_h_16_16 == ((250U << 16) + 32768U));
    CHECK((uint64_t)drm.src_x_16_16 + (uint64_t)drm.src_w_16_16 <= ((uint64_t)1000U << 16));
    CHECK((uint64_t)drm.src_y_16_16 + (uint64_t)drm.src_h_16_16 <= ((uint64_t)500U << 16));

    /* 3. Overflow/bounds clamping when buf_w or buf_h exceeds 16-bit integer range */
    uv.u0 = 0.0; uv.v0 = 0.0;
    uv.u1 = 1.0; uv.v1 = 1.0;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 70000U, 70000U, &drm) == 0);
    CHECK(drm.src_x_16_16 == 0U && drm.src_y_16_16 == 0U);
    CHECK(drm.src_w_16_16 == UINT32_MAX && drm.src_h_16_16 == UINT32_MAX);

    /* 4. Out-of-range UV and invalid input rejection */
    CHECK(kira_frac_uv_to_drm_src_rect(NULL, 1920U, 1080U, &drm) < 0);
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, NULL) < 0);
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 0U, 1080U, &drm) < 0);
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 0U, &drm) < 0);

    uv.u0 = -0.01; uv.u1 = 0.5; uv.v0 = 0.0; uv.v1 = 1.0;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    uv.u0 = 0.0; uv.u1 = 1.01; uv.v0 = 0.0; uv.v1 = 1.0;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    uv.u0 = 0.5; uv.u1 = 0.5; uv.v0 = 0.0; uv.v1 = 1.0;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    uv.u0 = 0.7; uv.u1 = 0.3; uv.v0 = 0.0; uv.v1 = 1.0;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    uv.u0 = 0.0; uv.u1 = 1.0; uv.v0 = -0.1; uv.v1 = 0.8;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    uv.u0 = 0.0; uv.u1 = 1.0; uv.v0 = 0.2; uv.v1 = 1.2;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    uv.u0 = 0.0; uv.u1 = 1.0; uv.v0 = 0.8; uv.v1 = 0.4;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);

    /* NaN rejection */
    double nan_val = 0.0 / 0.0;
    uv.u0 = nan_val; uv.u1 = 1.0; uv.v0 = 0.0; uv.v1 = 1.0;
    CHECK(kira_frac_uv_to_drm_src_rect(&uv, 1920U, 1080U, &drm) < 0);
}

static void test_nan_and_buffer_scale_guards(void) {
    double nan_val = NAN;
    double pos_inf = INFINITY;
    double neg_inf = -INFINITY;

    /* NaN and +/-Inf scale inputs must return 0 (invalid) without UB */
    CHECK(kira_frac_scale_from_double(nan_val) == 0U);
    CHECK(kira_frac_scale_from_double(pos_inf) == 0U);
    CHECK(kira_frac_scale_from_double(neg_inf) == 0U);
    CHECK(kira_frac_scale_from_double(0.0) == 0U);

    /* NaN and +/-Inf fixed-point conversion inputs must return 0 cleanly */
    CHECK(kira_frac_fixed_from_double(nan_val) == 0);
    CHECK(kira_frac_fixed_from_double(pos_inf) == 0);
    CHECK(kira_frac_fixed_from_double(neg_inf) == 0);

    /* Non-finite sub-pixel point coordinates must be rejected */
    kira_frac_point_t pt_out = { 0.0, 0.0 };
    kira_frac_point_t bad_pt = { nan_val, 10.0 };
    CHECK(kira_frac_logical_point_to_phys(bad_pt, KIRA_FRAC_SCALE_150, &pt_out) == KIRA_FRAC_ERR_BAD_VALUE);
    CHECK(kira_frac_phys_point_to_logical(bad_pt, KIRA_FRAC_SCALE_150, &pt_out) == KIRA_FRAC_ERR_BAD_VALUE);
    bad_pt.x = 10.0;
    bad_pt.y = pos_inf;
    CHECK(kira_frac_logical_point_to_phys(bad_pt, KIRA_FRAC_SCALE_150, &pt_out) == KIRA_FRAC_ERR_BAD_VALUE);
    CHECK(kira_frac_phys_point_to_logical(bad_pt, KIRA_FRAC_SCALE_150, &pt_out) == KIRA_FRAC_ERR_BAD_VALUE);

    /* buffer_scale <= 0 must be rejected in both set_buffer and commit */
    kira_frac_surface_t surf;
    CHECK(kira_frac_surface_init(&surf, 99U) == KIRA_FRAC_OK);
    CHECK(kira_frac_surface_set_buffer(&surf, 1920, 1080, 0) == KIRA_FRAC_ERR_BAD_VALUE);
    CHECK(kira_frac_surface_set_buffer(&surf, 1920, 1080, -2) == KIRA_FRAC_ERR_BAD_VALUE);

    /* Direct commit guard against zero/negative buffer_scale (prevents division by zero) */
    CHECK(kira_frac_surface_set_buffer(&surf, 1920, 1080, 1) == KIRA_FRAC_OK);
    surf.buffer_scale = 0;
    kira_frac_uv_t uv;
    CHECK(kira_frac_surface_commit(&surf, &uv) == KIRA_FRAC_ERR_BAD_VALUE);
    surf.buffer_scale = -1;
    CHECK(kira_frac_surface_commit(&surf, &uv) == KIRA_FRAC_ERR_BAD_VALUE);
}

static void test_output_scale_hysteresis(void) {
    uint32_t out_id = 0U;
    uint32_t scale = 0U;

    /* 1. 55% overlap without pointer stays on current output */
    const kira_frac_output_cand_t cands_55_no_ptr[2] = {
        { 1U, KIRA_FRAC_SCALE_100, 45U, false },
        { 2U, KIRA_FRAC_SCALE_200, 55U, false }
    };
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_100, cands_55_no_ptr, 2U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_100);
    CHECK(out_id == 1U);

    /* 2. 65% overlap without pointer switches to candidate output */
    const kira_frac_output_cand_t cands_65[2] = {
        { 1U, KIRA_FRAC_SCALE_100, 35U, false },
        { 2U, KIRA_FRAC_SCALE_200, 65U, false }
    };
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_100, cands_65, 2U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_200);
    CHECK(out_id == 2U);

    /* 3. 52% overlap WITH pointer_inside=true switches to candidate output */
    const kira_frac_output_cand_t cands_52_ptr[2] = {
        { 1U, KIRA_FRAC_SCALE_100, 48U, false },
        { 2U, KIRA_FRAC_SCALE_150, 52U, true }
    };
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_100, cands_52_ptr, 2U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_150);
    CHECK(out_id == 2U);

    /* 4. 45% overlap WITH pointer_inside=true stays on current output */
    const kira_frac_output_cand_t cands_45_ptr[2] = {
        { 1U, KIRA_FRAC_SCALE_100, 55U, false },
        { 2U, KIRA_FRAC_SCALE_150, 45U, true }
    };
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_100, cands_45_ptr, 2U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_100);
    CHECK(out_id == 1U);

    /* 5. Boundary checks: 60% switches without pointer; 50% with pointer stays */
    const kira_frac_output_cand_t cand_60[1] = {
        { 2U, KIRA_FRAC_SCALE_175, 60U, false }
    };
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_125, cand_60, 1U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_175);
    CHECK(out_id == 2U);

    const kira_frac_output_cand_t cand_50_ptr[1] = {
        { 2U, KIRA_FRAC_SCALE_175, 50U, true }
    };
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_125, cand_50_ptr, 1U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_125);
    CHECK(out_id == 1U);

    /* 6. NULL/0 candidates and NULL out_output_id handled gracefully */
    out_id = 99U;
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_150, NULL, 2U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_150);
    CHECK(out_id == 1U);

    out_id = 99U;
    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_150, cands_65, 0U, &out_id);
    CHECK(scale == KIRA_FRAC_SCALE_150);
    CHECK(out_id == 1U);

    scale = kira_frac_select_output_scale_hysteresis(
        1U, KIRA_FRAC_SCALE_100, cands_65, 2U, NULL);
    CHECK(scale == KIRA_FRAC_SCALE_200);
}

int main(void) {
    test_scale_conversions();
    test_logical_to_phys_size();
    test_edge_snapped_tiling_zero_gaps();
    test_wp_viewporter_uv();
    test_surface_lifecycle_and_outputs();
    test_uv_to_drm_src_rect();
    test_nan_and_buffer_scale_guards();
    test_output_scale_hysteresis();

    printf("PASS: test_wayland_frac (%d checks: wp_fractional_scale_v1 1/120th, edge-snapped zero-gap tiling, wp_viewporter UV)\n",
           g_checks);
    return 0;
}
