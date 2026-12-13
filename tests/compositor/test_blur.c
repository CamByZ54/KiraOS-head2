/*
 * KiraOS v2.0.0 — Fast Integer Separable ARGB32 Glass Blur Engine Test Suite
 *
 * Pure C11, 100% self-contained (zero external libraries, zero -lm dependency).
 */

#include "kira_blur.h"

#include <limits.h>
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

#define EXPECT_EQ_I32(actual, expected, msg) do {                             \
    int32_t _a = (actual);                                                    \
    int32_t _e = (expected);                                                  \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_EQ_U32(actual, expected, msg) do {                             \
    uint32_t _a = (actual);                                                   \
    uint32_t _e = (expected);                                                 \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got 0x%08X, expected 0x%08X)\n",   \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

static void fill_fb(uint32_t *buf, int32_t stride, int32_t w, int32_t h, uint32_t color)
{
    for (int32_t y = 0; y < h; y++) {
        for (int32_t x = 0; x < w; x++) {
            buf[(size_t)y * (size_t)stride + (size_t)x] = color;
        }
    }
}

/* =========================================================================
 * 1. Exact Constant-Color Preservation Across Radii & Passes
 * ========================================================================= */
static void test_constant_color_preservation(void)
{
    enum { W = 64, H = 48 };
    uint32_t pixels[W * H];
    const uint32_t colors[] = {
        KIRA_ARGB32(0, 0, 0, 0),
        KIRA_ARGB32(255, 255, 255, 255),
        KIRA_ARGB32(128, 37, 173, 241),
        KIRA_ARGB32(1, 2, 3, 4),
        KIRA_ARGB32(254, 199, 127, 63)
    };
    const int32_t radii[] = { 1, 2, 5, 16, 40, 100 };

    kira_blur_fb_t fb = { pixels, W, H, W };
    kira_blur_rect_t full = { 0, 0, W, H };

    for (size_t ci = 0; ci < sizeof(colors) / sizeof(colors[0]); ci++) {
        for (size_t ri = 0; ri < sizeof(radii) / sizeof(radii[0]); ri++) {
            fill_fb(pixels, W, W, H, colors[ci]);
            kira_blur_status_t st = kira_blur_region(&fb, full, radii[ri], 3);
            EXPECT_EQ_I32((int32_t)st, (int32_t)KIRA_BLUR_OK, "constant blur status");
            bool all_exact = true;
            for (int32_t i = 0; i < W * H; i++) {
                if (pixels[i] != colors[ci]) {
                    all_exact = false;
                    break;
                }
            }
            EXPECT_TRUE(all_exact, "constant color preserved bit-exactly");
        }
    }
}

/* =========================================================================
 * 2. Reference Brute-Force Equivalence (1-Pass & 3-Pass)
 * ========================================================================= */
static void reference_box_1d(const uint32_t *src, uint32_t *dst, int32_t n, int32_t r)
{
    int32_t w = 2 * r + 1;
    for (int32_t i = 0; i < n; i++) {
        uint32_t sa = 0, sr = 0, sg = 0, sb = 0;
        for (int32_t k = -r; k <= r; k++) {
            int32_t idx = i + k;
            if (idx < 0) { idx = 0; }
            if (idx >= n) { idx = n - 1; }
            uint32_t px = src[idx];
            sa += kira_argb32_a(px);
            sr += kira_argb32_r(px);
            sg += kira_argb32_g(px);
            sb += kira_argb32_b(px);
        }
        dst[i] = KIRA_ARGB32((sa + (uint32_t)r) / (uint32_t)w,
                             (sr + (uint32_t)r) / (uint32_t)w,
                             (sg + (uint32_t)r) / (uint32_t)w,
                             (sb + (uint32_t)r) / (uint32_t)w);
    }
}

static void reference_blur(uint32_t *buf, int32_t w, int32_t h, int32_t r, int32_t passes)
{
    uint32_t *tmp = (uint32_t *)malloc((size_t)w * (size_t)h * sizeof(uint32_t));
    uint32_t *col_in  = (uint32_t *)malloc((size_t)h * sizeof(uint32_t));
    uint32_t *col_out = (uint32_t *)malloc((size_t)h * sizeof(uint32_t));

    for (int32_t p = 0; p < passes; p++) {
        for (int32_t y = 0; y < h; y++) {
            reference_box_1d(buf + (size_t)y * (size_t)w, tmp + (size_t)y * (size_t)w, w, r);
        }
        for (int32_t x = 0; x < w; x++) {
            for (int32_t y = 0; y < h; y++) {
                col_in[y] = tmp[(size_t)y * (size_t)w + (size_t)x];
            }
            reference_box_1d(col_in, col_out, h, r);
            for (int32_t y = 0; y < h; y++) {
                buf[(size_t)y * (size_t)w + (size_t)x] = col_out[y];
            }
        }
    }

    free(tmp);
    free(col_in);
    free(col_out);
}

static void test_reference_equivalence(void)
{
    /* Test both wide (w > 2r+1) and narrow (w <= 2r+1) dimensions */
    const int32_t dims[][2] = { { 37, 29 }, { 5, 7 }, { 1, 13 }, { 13, 1 }, { 1, 1 } };
    const int32_t radii[] = { 1, 3, 7, 12 };

    for (size_t di = 0; di < sizeof(dims) / sizeof(dims[0]); di++) {
        int32_t w = dims[di][0];
        int32_t h = dims[di][1];
        uint32_t *fast = (uint32_t *)malloc((size_t)w * (size_t)h * sizeof(uint32_t));
        uint32_t *ref  = (uint32_t *)malloc((size_t)w * (size_t)h * sizeof(uint32_t));

        for (size_t ri = 0; ri < sizeof(radii) / sizeof(radii[0]); ri++) {
            uint32_t seed = 0x13579BDFU + (uint32_t)(di * 17 + ri * 31);
            for (int32_t i = 0; i < w * h; i++) {
                seed = seed * 1664525U + 1013904223U;
                fast[i] = seed;
                ref[i]  = seed;
            }

            kira_blur_fb_t fb = { fast, w, h, w };
            kira_blur_rect_t rect = { 0, 0, w, h };
            kira_blur_status_t st = kira_blur_region(&fb, rect, radii[ri], 3);
            EXPECT_EQ_I32((int32_t)st, (int32_t)KIRA_BLUR_OK, "ref equiv status");

            reference_blur(ref, w, h, radii[ri], 3);

            bool bit_exact = (memcmp(fast, ref, (size_t)w * (size_t)h * sizeof(uint32_t)) == 0);
            EXPECT_TRUE(bit_exact, "fast O(1) reciprocal blur matches brute-force bit-for-bit");
        }

        free(fast);
        free(ref);
    }
}

/* =========================================================================
 * 3. Sharp Step-Edge Smoothing & Monotonicity
 * ========================================================================= */
static void test_sharp_edge_smoothing(void)
{
    enum { W = 64, H = 32 };
    uint32_t pixels[W * H];
    for (int32_t y = 0; y < H; y++) {
        for (int32_t x = 0; x < W; x++) {
            pixels[y * W + x] = (x < W / 2)
                ? KIRA_ARGB32(255, 0, 0, 0)
                : KIRA_ARGB32(255, 255, 255, 255);
        }
    }

    kira_blur_fb_t fb = { pixels, W, H, W };
    kira_blur_rect_t rect = { 0, 0, W, H };
    EXPECT_EQ_I32((int32_t)kira_blur_region(&fb, rect, 4, 3), (int32_t)KIRA_BLUR_OK, "step edge blur");

    /* Middle row must be monotonically non-decreasing from 0 to 255 */
    int32_t mid_y = H / 2;
    bool monotonic = true;
    int32_t distinct_midtones = 0;
    for (int32_t x = 1; x < W; x++) {
        uint8_t prev = kira_argb32_r(pixels[mid_y * W + x - 1]);
        uint8_t curr = kira_argb32_r(pixels[mid_y * W + x]);
        if (curr < prev) {
            monotonic = false;
        }
        if (curr > 10 && curr < 245 && curr != prev) {
            distinct_midtones++;
        }
    }
    EXPECT_TRUE(monotonic, "blurred step edge is monotonically non-decreasing");
    EXPECT_TRUE(distinct_midtones >= 8, "blurred step edge has smooth multi-level gradient");
    EXPECT_EQ_I32((int32_t)kira_argb32_r(pixels[mid_y * W + 0]), 0, "far left remains black");
    EXPECT_EQ_I32((int32_t)kira_argb32_r(pixels[mid_y * W + W - 1]), 255, "far right remains white");

    /* Symmetry around the step boundary (W/2 - 1 and W/2 should sum close to 255) */
    int32_t left_mid  = (int32_t)kira_argb32_r(pixels[mid_y * W + (W / 2 - 1)]);
    int32_t right_mid = (int32_t)kira_argb32_r(pixels[mid_y * W + (W / 2)]);
    EXPECT_TRUE(left_mid + right_mid >= 253 && left_mid + right_mid <= 257,
                "step edge transition is symmetric around boundary");
}

/* =========================================================================
 * 4. Clipped Sub-Rectangle Isolation & Custom Stride
 * ========================================================================= */
static void test_clipped_subrect_and_stride(void)
{
    enum { W = 40, H = 30, STRIDE = 48 };
    uint32_t pixels[STRIDE * H];
    const uint32_t sentinel = KIRA_ARGB32(0xAA, 0x11, 0x22, 0x33);

    /* Fill entire buffer including stride padding with sentinel */
    for (int32_t i = 0; i < STRIDE * H; i++) {
        pixels[i] = sentinel;
    }

    /* Draw checkerboard inside visible framebuffer */
    for (int32_t y = 0; y < H; y++) {
        for (int32_t x = 0; x < W; x++) {
            pixels[y * STRIDE + x] = ((x + y) & 1)
                ? KIRA_ARGB32(255, 240, 200, 160)
                : KIRA_ARGB32(255, 20, 40, 60);
        }
    }

    uint32_t backup[STRIDE * H];
    memcpy(backup, pixels, sizeof(pixels));

    /* Region partially off top-left edge: [-5, -4, 20, 18] -> clipped to [0, 0, 15, 14] */
    kira_blur_fb_t fb = { pixels, W, H, STRIDE };
    kira_blur_rect_t partial = { -5, -4, 20, 18 };
    kira_blur_rect_t clipped;
    EXPECT_TRUE(kira_blur_clip_rect(partial, W, H, &clipped), "partial rect clips non-empty");
    EXPECT_EQ_I32(clipped.x, 0, "clipped x");
    EXPECT_EQ_I32(clipped.y, 0, "clipped y");
    EXPECT_EQ_I32(clipped.w, 15, "clipped w");
    EXPECT_EQ_I32(clipped.h, 14, "clipped h");

    EXPECT_EQ_I32((int32_t)kira_blur_region(&fb, partial, 3, 3), (int32_t)KIRA_BLUR_OK,
                  "partial off-screen blur succeeds");

    /* Verify every pixel outside clipped region AND all stride padding is untouched */
    bool outside_untouched = true;
    for (int32_t y = 0; y < H; y++) {
        for (int32_t x = 0; x < STRIDE; x++) {
            bool inside = (x >= clipped.x && x < clipped.x + clipped.w &&
                           y >= clipped.y && y < clipped.y + clipped.h);
            if (!inside && pixels[y * STRIDE + x] != backup[y * STRIDE + x]) {
                outside_untouched = false;
                break;
            }
        }
    }
    EXPECT_TRUE(outside_untouched, "pixels outside clipped sub-rect and stride padding untouched");

    /* Verify interior of clipped region actually blurred (contrast reduced) */
    uint8_t c0 = kira_argb32_r(pixels[7 * STRIDE + 7]);
    uint8_t c1 = kira_argb32_r(pixels[7 * STRIDE + 8]);
    int32_t diff = (c0 > c1) ? (c0 - c1) : (c1 - c0);
    EXPECT_TRUE(diff < 20, "checkerboard inside clipped region smoothed");
}

/* =========================================================================
 * 5. Edge Halo Sampling, Alpha Preservation & Scratch Reuse
 * ========================================================================= */
static void test_edge_modes_alpha_and_scratch(void)
{
    enum { W = 48, H = 48 };
    uint32_t pixels_clamp[W * H];
    uint32_t pixels_halo[W * H];

    /* Left half white (R=255), right half black (R=0), alpha varies */
    for (int32_t y = 0; y < H; y++) {
        for (int32_t x = 0; x < W; x++) {
            uint8_t a = (uint8_t)((x * 5 + y * 3) & 0xFF);
            uint32_t px = (x < 24) ? KIRA_ARGB32(a, 255, 255, 255)
                                   : KIRA_ARGB32(a, 0, 0, 0);
            pixels_clamp[y * W + x] = px;
            pixels_halo[y * W + x]  = px;
        }
    }

    kira_blur_scratch_t scratch;
    kira_blur_scratch_init(&scratch);

    /* Blur strictly the right-half sub-rect [24, 10, 16, 20] */
    kira_blur_rect_t sub = { 24, 10, 16, 20 };

    kira_blur_fb_t fb_clamp = { pixels_clamp, W, H, W };
    kira_blur_params_t p_clamp = { 4, 3, KIRA_BLUR_EDGE_CLAMP, true };
    EXPECT_EQ_I32((int32_t)kira_blur_region_ex(&fb_clamp, sub, &p_clamp, &scratch),
                  (int32_t)KIRA_BLUR_OK, "clamp blur with scratch");

    /* Under CLAMP mode, sub-rect is all black -> remains R=0, alpha preserved */
    EXPECT_EQ_I32((int32_t)kira_argb32_r(pixels_clamp[15 * W + 24]), 0,
                  "clamp mode does not bleed outside white");

    kira_blur_fb_t fb_halo = { pixels_halo, W, H, W };
    kira_blur_params_t p_halo = { 4, 3, KIRA_BLUR_EDGE_SAMPLE_FB, true };
    EXPECT_EQ_I32((int32_t)kira_blur_region_ex(&fb_halo, sub, &p_halo, &scratch),
                  (int32_t)KIRA_BLUR_OK, "halo blur with reused scratch");

    /* Under SAMPLE_FB mode, x=24 bleeds light from x<24 white pixels */
    EXPECT_TRUE(kira_argb32_r(pixels_halo[15 * W + 24]) > 80,
                "halo mode smoothly samples surrounding framebuffer");

    /* Verify original alpha preserved bit-for-bit in both modes */
    bool alpha_ok = true;
    for (int32_t y = 10; y < 30; y++) {
        for (int32_t x = 24; x < 40; x++) {
            uint8_t expected_a = (uint8_t)((x * 5 + y * 3) & 0xFF);
            if (kira_argb32_a(pixels_clamp[y * W + x]) != expected_a ||
                kira_argb32_a(pixels_halo[y * W + x]) != expected_a) {
                alpha_ok = false;
            }
        }
    }
    EXPECT_TRUE(alpha_ok, "preserve_alpha keeps exact original alpha channel");

    /* Verify pixels outside sub-rect untouched in halo mode too */
    EXPECT_EQ_I32((int32_t)kira_argb32_r(pixels_halo[15 * W + 23]), 255,
                  "halo mode never modifies pixels outside region");

    kira_blur_scratch_free(&scratch);
}

/* =========================================================================
 * 6. Integer Gaussian Radii Decomposition & Glass Panel Helper
 * ========================================================================= */
static void test_gaussian_radii_and_glass(void)
{
    int32_t radii[3] = { -1, -1, -1 };
    EXPECT_EQ_I32((int32_t)kira_blur_gaussian_radii(48, 3, radii), (int32_t)KIRA_BLUR_OK,
                  "gaussian radii for sigma=3.0 (48/16)");
    EXPECT_TRUE(radii[0] >= 1 && radii[2] >= radii[0] && radii[2] <= 5,
                "sigma=3.0 3-pass radii in expected range");

    int32_t zero_r[3] = { 9, 9, 9 };
    EXPECT_EQ_I32((int32_t)kira_blur_gaussian_radii(0, 3, zero_r), (int32_t)KIRA_BLUR_OK,
                  "gaussian radii for sigma=0");
    EXPECT_EQ_I32(zero_r[0], 0, "sigma=0 radius[0]");
    EXPECT_EQ_I32(zero_r[2], 0, "sigma=0 radius[2]");

    /* Glass panel over black background with 50% white tint + opaque border */
    enum { W = 32, H = 32 };
    uint32_t pixels[W * H];
    fill_fb(pixels, W, W, H, KIRA_ARGB32(255, 0, 0, 0));

    kira_blur_fb_t fb = { pixels, W, H, W };
    kira_blur_rect_t panel = { 6, 6, 20, 20 };
    kira_blur_glass_params_t gp;
    gp.blur        = kira_blur_params_default(3);
    gp.tint_argb   = KIRA_ARGB32(128, 255, 255, 255);
    gp.border_argb = KIRA_ARGB32(255, 100, 180, 255);

    EXPECT_EQ_I32((int32_t)kira_blur_glass_region(&fb, panel, &gp, NULL),
                  (int32_t)KIRA_BLUR_OK, "glass region succeeds");

    /* Border pixel has border_argb, interior has ~128 gray, outside stays black */
    EXPECT_EQ_U32(pixels[6 * W + 6], gp.border_argb, "glass top-left border applied");
    EXPECT_EQ_U32(pixels[25 * W + 25], gp.border_argb, "glass bottom-right border applied");
    EXPECT_EQ_I32((int32_t)kira_argb32_r(pixels[16 * W + 16]), 128, "glass interior tinted");
    EXPECT_EQ_U32(pixels[0], KIRA_ARGB32(255, 0, 0, 0), "outside glass panel untouched");
}

/* =========================================================================
 * 7. Error Handling, Overflow Safety & Edge Cases
 * ========================================================================= */
static void test_error_handling_and_edge_cases(void)
{
    uint32_t px[16];
    memset(px, 0, sizeof(px));
    kira_blur_fb_t valid_fb = { px, 4, 4, 4 };
    kira_blur_rect_t r = { 0, 0, 4, 4 };

    /* Invalid arguments */
    EXPECT_EQ_I32((int32_t)kira_blur_region(NULL, r, 2, 3),
                  (int32_t)KIRA_BLUR_ERR_INVALID_ARG, "NULL fb rejected");
    kira_blur_fb_t bad_stride = { px, 4, 4, 2 };
    EXPECT_EQ_I32((int32_t)kira_blur_region(&bad_stride, r, 2, 3),
                  (int32_t)KIRA_BLUR_ERR_INVALID_ARG, "stride < width rejected");
    EXPECT_EQ_I32((int32_t)kira_blur_region(&valid_fb, r, -1, 3),
                  (int32_t)KIRA_BLUR_ERR_RANGE, "negative radius rejected");
    EXPECT_EQ_I32((int32_t)kira_blur_region(&valid_fb, r, KIRA_BLUR_MAX_RADIUS + 1, 3),
                  (int32_t)KIRA_BLUR_ERR_RANGE, "radius > max rejected");
    EXPECT_EQ_I32((int32_t)kira_blur_region(&valid_fb, r, 2, KIRA_BLUR_MAX_PASSES + 1),
                  (int32_t)KIRA_BLUR_ERR_RANGE, "passes > max rejected");

    /* Clean no-ops: radius=0, passes=0, out-of-bounds, overflowed rect */
    EXPECT_EQ_I32((int32_t)kira_blur_region(&valid_fb, r, 0, 3),
                  (int32_t)KIRA_BLUR_OK, "radius=0 is clean no-op");
    EXPECT_EQ_I32((int32_t)kira_blur_region(&valid_fb, r, 2, 0),
                  (int32_t)KIRA_BLUR_OK, "passes=0 is clean no-op");

    kira_blur_rect_t oob = { 100, 100, 10, 10 };
    EXPECT_EQ_I32((int32_t)kira_blur_region(&valid_fb, oob, 2, 3),
                  (int32_t)KIRA_BLUR_OK, "out-of-bounds rect is clean no-op");

    kira_blur_rect_t huge = { INT32_MAX - 2, 0, 100, 4 };
    kira_blur_rect_t clipped;
    EXPECT_TRUE(!kira_blur_clip_rect(huge, 4, 4, &clipped), "overflowed rect clips safely");

    EXPECT_TRUE(strcmp(kira_blur_status_str(KIRA_BLUR_OK), "OK") == 0, "status_str OK");
}

/* =========================================================================
 * 8. Surface Skip Policy (Occluded / Secure) & 4x4 Mip WCAG Contrast Solver
 * ========================================================================= */
static void test_surface_policy_and_wcag_solver(void)
{
    /* Surface skip policy tests */
    uint32_t solid = 0xDEADBEEFU;
    EXPECT_TRUE(!kira_blur_should_skip_pass(NULL, &solid), "NULL policy does not skip");
    EXPECT_EQ_U32(solid, 0xDEADBEEFU, "NULL policy leaves out_solid_argb untouched");

    kira_blur_surface_policy_t active_pol = { false, false, false, KIRA_ARGB32(255, 24, 28, 36) };
    EXPECT_TRUE(!kira_blur_should_skip_pass(&active_pol, &solid), "visible non-secure surface runs blur");
    EXPECT_EQ_U32(solid, 0xDEADBEEFU, "non-skip leaves out_solid_argb untouched");

    kira_blur_surface_policy_t idle_pol = { false, false, true, KIRA_ARGB32(255, 24, 28, 36) };
    EXPECT_TRUE(!kira_blur_should_skip_pass(&idle_pol, &solid), "idle visible non-secure surface does not force solid fallback");

    kira_blur_surface_policy_t occ_pol = { true, false, false, KIRA_ARGB32(255, 18, 20, 26) };
    EXPECT_TRUE(kira_blur_should_skip_pass(&occ_pol, &solid), "occluded surface skips blur pass");
    EXPECT_EQ_U32(solid, occ_pol.solid_fallback_argb, "occluded surface writes solid_fallback_argb");

    kira_blur_surface_policy_t sec_pol = { false, true, false, KIRA_ARGB32(255, 10, 12, 16) };
    EXPECT_TRUE(kira_blur_should_skip_pass(&sec_pol, &solid), "secure surface skips blur pass");
    EXPECT_EQ_U32(solid, sec_pol.solid_fallback_argb, "secure surface writes solid_fallback_argb");
    EXPECT_TRUE(kira_blur_should_skip_pass(&sec_pol, NULL), "secure surface allows NULL out_solid_argb");

    /* WCAG >= 4.5:1 tint solver across #FFFFFF, #808080, #000000 backdrops */
    enum { W = 32, H = 32 };
    uint32_t fb[W * H];
    const uint32_t backdrops[] = {
        KIRA_ARGB32(255, 255, 255, 255), /* #FFFFFF */
        KIRA_ARGB32(255, 128, 128, 128), /* #808080 */
        KIRA_ARGB32(255,   0,   0,   0)  /* #000000 */
    };

    /* Dark glass tint with white foreground text */
    const uint32_t dark_base_tint = KIRA_ARGB32(48, 16, 18, 24);
    const uint32_t white_fg       = KIRA_ARGB32(255, 255, 255, 255);

    for (size_t i = 0; i < sizeof(backdrops) / sizeof(backdrops[0]); i++) {
        fill_fb(fb, W, W, H, backdrops[i]);
        kira_blur_luma_result_t res;
        memset(&res, 0, sizeof(res));
        int rc = kira_blur_solve_wcag_tint(fb, W, H, 4, 4, 24, 24,
                                           dark_base_tint, white_fg, &res);
        EXPECT_EQ_I32(rc, (int32_t)KIRA_BLUR_OK, "wcag dark-tint solver ok");
        EXPECT_TRUE(res.met_wcag_aa, "wcag dark-tint met AA");
        EXPECT_TRUE(res.contrast_x10 >= 45U, "wcag dark-tint contrast_x10 >= 45");
        EXPECT_TRUE(kira_argb32_a(res.adjusted_tint_argb) >= kira_argb32_a(dark_base_tint),
                    "wcag dark-tint alpha >= base alpha");
        if (i == 0) {
            EXPECT_EQ_I32((int32_t)res.bg_luma_u8, 255, "#FFFFFF bg_luma_u8 == 255");
            EXPECT_TRUE(kira_argb32_a(res.adjusted_tint_argb) > kira_argb32_a(dark_base_tint),
                        "#FFFFFF backdrop boosts dark tint alpha");
        } else if (i == 1) {
            EXPECT_TRUE(res.bg_luma_u8 > 30 && res.bg_luma_u8 < 100,
                        "#808080 bg_luma_u8 in linear mid-low range");
        } else {
            EXPECT_EQ_I32((int32_t)res.bg_luma_u8, 0, "#000000 bg_luma_u8 == 0");
            EXPECT_EQ_U32(res.adjusted_tint_argb, dark_base_tint,
                          "#000000 backdrop keeps base dark tint unchanged");
        }
    }

    /* Light glass tint with black foreground text */
    const uint32_t light_base_tint = KIRA_ARGB32(48, 245, 247, 250);
    const uint32_t black_fg        = KIRA_ARGB32(255, 0, 0, 0);

    for (size_t i = 0; i < sizeof(backdrops) / sizeof(backdrops[0]); i++) {
        fill_fb(fb, W, W, H, backdrops[i]);
        kira_blur_luma_result_t res;
        memset(&res, 0, sizeof(res));
        int rc = kira_blur_solve_wcag_tint(fb, W, H, 0, 0, W, H,
                                           light_base_tint, black_fg, &res);
        EXPECT_EQ_I32(rc, (int32_t)KIRA_BLUR_OK, "wcag light-tint solver ok");
        EXPECT_TRUE(res.met_wcag_aa, "wcag light-tint met AA");
        EXPECT_TRUE(res.contrast_x10 >= 45U, "wcag light-tint contrast_x10 >= 45");
    }

    /* Unsolvable combination (white tint + white fg on white backdrop) reports met_wcag_aa == false */
    fill_fb(fb, W, W, H, KIRA_ARGB32(255, 255, 255, 255));
    kira_blur_luma_result_t unsolvable;
    memset(&unsolvable, 0, sizeof(unsolvable));
    EXPECT_EQ_I32(kira_blur_solve_wcag_tint(fb, W, H, 0, 0, W, H,
                                            KIRA_ARGB32(64, 255, 255, 255), white_fg, &unsolvable),
                  (int32_t)KIRA_BLUR_OK, "unsolvable wcag returns OK with met_wcag_aa=false");
    EXPECT_TRUE(!unsolvable.met_wcag_aa, "unsolvable wcag sets met_wcag_aa=false");
    EXPECT_TRUE(unsolvable.contrast_x10 < 45U, "unsolvable wcag contrast_x10 < 45");

    /* Invalid args & out-of-bounds checks */
    EXPECT_EQ_I32(kira_blur_solve_wcag_tint(NULL, W, H, 0, 0, W, H, dark_base_tint, white_fg, &unsolvable),
                  (int32_t)KIRA_BLUR_ERR_INVALID_ARG, "wcag NULL fb rejected");
    EXPECT_EQ_I32(kira_blur_solve_wcag_tint(fb, W, H, 0, 0, W, H, dark_base_tint, white_fg, NULL),
                  (int32_t)KIRA_BLUR_ERR_INVALID_ARG, "wcag NULL out rejected");
    EXPECT_EQ_I32(kira_blur_solve_wcag_tint(fb, W, H, W, 0, 4, 4, dark_base_tint, white_fg, &unsolvable),
                  (int32_t)KIRA_BLUR_ERR_RANGE, "wcag x >= fb_w rejected");
}

/* =========================================================================
 * 9. K6 Thermal Blur-Shedding (RFC-W27-T2)
 * ========================================================================= */
static void test_thermal_blur_shedding(void)
{
    kira_blur_set_opaque_mode(false);

    kira_thermal_shm_t shm;
    memset(&shm, 0, sizeof(shm));

    /* NULL shm with manual opaque off -> false */
    EXPECT_TRUE(!kira_blur_effective_opaque(NULL),
                "NULL thermal shm is not opaque when manual opaque is off");

    /* NOMINAL (60000 mC) -> effective opaque false, Kawase keeps passes > 0 */
    kira_thermal_shm_update_sustain(&shm, 60000U);
    EXPECT_EQ_U32((uint32_t)shm.sustain_state, (uint32_t)KIRA_THERMAL_NOMINAL,
                  "60000 mC evaluates to KIRA_THERMAL_NOMINAL");
    bool opaque_nominal = kira_blur_effective_opaque(&shm);
    EXPECT_TRUE(!opaque_nominal, "NOMINAL (60000 mC) does not shed blur");

    kira_blur_kawase_plan_t plan;
    memset(&plan, 0, sizeof(plan));
    EXPECT_EQ_I32(kira_blur_plan_kawase(24U, opaque_nominal, 0x202830U, 0xFFFFFFU, &plan),
                  (int32_t)KIRA_BLUR_OK, "kawase plan under NOMINAL succeeds");
    EXPECT_TRUE(!plan.opaque_bypass, "NOMINAL plan does not enable opaque_bypass");
    EXPECT_TRUE(plan.passes > 0U, "NOMINAL plan retains non-zero Kawase passes");

    /* FAIR (70000 mC) -> effective opaque false */
    kira_thermal_shm_update_sustain(&shm, 70000U);
    EXPECT_EQ_U32((uint32_t)shm.sustain_state, (uint32_t)KIRA_THERMAL_FAIR,
                  "70000 mC evaluates to KIRA_THERMAL_FAIR");
    EXPECT_TRUE(!kira_blur_effective_opaque(&shm), "FAIR (70000 mC) does not shed blur");

    /* SERIOUS (80000 mC) -> effective opaque true, Kawase yields passes == 0 */
    kira_thermal_shm_update_sustain(&shm, 80000U);
    EXPECT_EQ_U32((uint32_t)shm.sustain_state, (uint32_t)KIRA_THERMAL_SERIOUS,
                  "80000 mC evaluates to KIRA_THERMAL_SERIOUS");
    bool opaque_serious = kira_blur_effective_opaque(&shm);
    EXPECT_TRUE(opaque_serious, "SERIOUS (80000 mC) triggers thermal blur shedding");

    memset(&plan, 0, sizeof(plan));
    EXPECT_EQ_I32(kira_blur_plan_kawase(24U, opaque_serious, 0x202830U, 0xFFFFFFU, &plan),
                  (int32_t)KIRA_BLUR_OK, "kawase plan under SERIOUS succeeds");
    EXPECT_TRUE(plan.opaque_bypass, "SERIOUS plan enables opaque_bypass");
    EXPECT_EQ_U32(plan.passes, 0U, "SERIOUS plan yields passes == 0");
    EXPECT_EQ_U32(plan.downsample_factor, 1U, "SERIOUS plan yields downsample_factor == 1");
    EXPECT_TRUE(plan.contrast_x10 >= 45U, "SERIOUS opaque fallback preserves WCAG AA");

    /* CRITICAL (90000 mC) -> effective opaque true, Kawase yields passes == 0 */
    kira_thermal_shm_update_sustain(&shm, 90000U);
    EXPECT_EQ_U32((uint32_t)shm.sustain_state, (uint32_t)KIRA_THERMAL_CRITICAL,
                  "90000 mC evaluates to KIRA_THERMAL_CRITICAL");
    bool opaque_critical = kira_blur_effective_opaque(&shm);
    EXPECT_TRUE(opaque_critical, "CRITICAL (90000 mC) triggers thermal blur shedding");

    memset(&plan, 0, sizeof(plan));
    EXPECT_EQ_I32(kira_blur_plan_kawase(24U, opaque_critical, 0x202830U, 0xFFFFFFU, &plan),
                  (int32_t)KIRA_BLUR_OK, "kawase plan under CRITICAL succeeds");
    EXPECT_TRUE(plan.opaque_bypass, "CRITICAL plan enables opaque_bypass");
    EXPECT_EQ_U32(plan.passes, 0U, "CRITICAL plan yields passes == 0");
    EXPECT_EQ_U32(plan.downsample_factor, 1U, "CRITICAL plan yields downsample_factor == 1");
    EXPECT_TRUE(plan.contrast_x10 >= 45U, "CRITICAL opaque fallback preserves WCAG AA");

    /* Manual opaque mode overrides NOMINAL and NULL */
    kira_thermal_shm_update_sustain(&shm, 60000U);
    kira_blur_set_opaque_mode(true);
    EXPECT_TRUE(kira_blur_effective_opaque(&shm), "manual opaque mode forces true on NOMINAL");
    EXPECT_TRUE(kira_blur_effective_opaque(NULL), "manual opaque mode forces true on NULL");
    kira_blur_set_opaque_mode(false);
}

int main(void)
{
    test_constant_color_preservation();
    test_reference_equivalence();
    test_sharp_edge_smoothing();
    test_clipped_subrect_and_stride();
    test_edge_modes_alpha_and_scratch();
    test_gaussian_radii_and_glass();
    test_error_handling_and_edge_cases();
    test_surface_policy_and_wcag_solver();
    test_thermal_blur_shedding();

    printf("KiraOS v%s Blur Engine Tests: %d passed, %d failed\n",
           KIRA_BLUR_VERSION, g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
