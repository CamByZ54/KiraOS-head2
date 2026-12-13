/*
 * KiraOS v2.9.0 — Unit & QA Test Suite for FSR-Style Upscaler & RCAS Kernel
 */

#include "kira_fsr_upscale.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            g_failed++;                                                        \
        }                                                                      \
    } while (0)

/* -------------------------------------------------------------------------
 * 1. Preset Render-Resolution Calculator Tests
 * ------------------------------------------------------------------------- */
static void test_preset_render_res(void) {
    uint32_t rw = 0, rh = 0;

    CHECK(fabsf(kira_fsr_preset_scale(KIRA_FSR_PRESET_ULTRA_QUALITY) - 1.3f) < 1e-6f, "ULTRA_QUALITY scale == 1.3");
    CHECK(fabsf(kira_fsr_preset_scale(KIRA_FSR_PRESET_QUALITY)       - 1.5f) < 1e-6f, "QUALITY scale == 1.5");
    CHECK(fabsf(kira_fsr_preset_scale(KIRA_FSR_PRESET_BALANCED)      - 1.7f) < 1e-6f, "BALANCED scale == 1.7");
    CHECK(fabsf(kira_fsr_preset_scale(KIRA_FSR_PRESET_PERFORMANCE)   - 2.0f) < 1e-6f, "PERFORMANCE scale == 2.0");
    CHECK(kira_fsr_preset_scale((kira_fsr_preset_t)99) == 0.0f, "invalid preset returns 0.0");
    CHECK(strcmp(kira_fsr_preset_name(KIRA_FSR_PRESET_QUALITY), "QUALITY") == 0, "preset name QUALITY");

    /* 1080p checks */
    CHECK(kira_fsr_calc_render_res(1920, 1080, KIRA_FSR_PRESET_ULTRA_QUALITY, &rw, &rh) == KIRA_FSR_OK, "1080p UQ ok");
    CHECK((rw & 1U) == 0U && (rh & 1U) == 0U, "1080p UQ even aligned");
    CHECK(rw == 1476U && rh == 830U, "1080p UQ == 1476x830");

    CHECK(kira_fsr_calc_render_res(1920, 1080, KIRA_FSR_PRESET_QUALITY, &rw, &rh) == KIRA_FSR_OK, "1080p Quality ok");
    CHECK(rw == 1280U && rh == 720U, "1080p Quality == 1280x720");

    CHECK(kira_fsr_calc_render_res(1920, 1080, KIRA_FSR_PRESET_BALANCED, &rw, &rh) == KIRA_FSR_OK, "1080p Balanced ok");
    CHECK((rw & 1U) == 0U && (rh & 1U) == 0U, "1080p Balanced even aligned");
    CHECK(rw == 1130U && rh == 636U, "1080p Balanced == 1130x636");

    CHECK(kira_fsr_calc_render_res(1920, 1080, KIRA_FSR_PRESET_PERFORMANCE, &rw, &rh) == KIRA_FSR_OK, "1080p Perf ok");
    CHECK(rw == 960U && rh == 540U, "1080p Performance == 960x540");

    /* 4K checks */
    CHECK(kira_fsr_calc_render_res(3840, 2160, KIRA_FSR_PRESET_QUALITY, &rw, &rh) == KIRA_FSR_OK, "4K Quality ok");
    CHECK(rw == 2560U && rh == 1440U, "4K Quality == 2560x1440");

    CHECK(kira_fsr_calc_render_res(3840, 2160, KIRA_FSR_PRESET_PERFORMANCE, &rw, &rh) == KIRA_FSR_OK, "4K Perf ok");
    CHECK(rw == 1920U && rh == 1080U, "4K Performance == 1920x1080");

    /* Small / odd display resolution even clamping */
    CHECK(kira_fsr_calc_render_res(3, 3, KIRA_FSR_PRESET_PERFORMANCE, &rw, &rh) == KIRA_FSR_OK, "3x3 perf ok");
    CHECK(rw == 2U && rh == 2U, "3x3 perf clamps to minimum even 2x2");

    /* Error cases */
    CHECK(kira_fsr_calc_render_res(1920, 1080, KIRA_FSR_PRESET_QUALITY, NULL, &rh) == KIRA_FSR_ERR_INVALID_ARG, "NULL out_w rejected");
    CHECK(kira_fsr_calc_render_res(1, 1080, KIRA_FSR_PRESET_QUALITY, &rw, &rh) == KIRA_FSR_ERR_RANGE, "dim < 2 rejected");
    CHECK(kira_fsr_calc_render_res(1920, 1080, (kira_fsr_preset_t)42, &rw, &rh) == KIRA_FSR_ERR_INVALID_ARG, "bad preset rejected");
}

/* -------------------------------------------------------------------------
 * 2. Upscaler Constant Field, Identity, and Anti-Ringing 2x2 Clamping Tests
 * ------------------------------------------------------------------------- */
static void test_upscale_flat_and_identity(void) {
    const uint32_t sw = 32, sh = 24;
    const uint32_t dw = 64, dh = 48;
    uint32_t *src = (uint32_t *)malloc((size_t)sw * sh * sizeof(uint32_t));
    uint32_t *dst = (uint32_t *)malloc((size_t)dw * dh * sizeof(uint32_t));
    uint32_t *id  = (uint32_t *)malloc((size_t)sw * sh * sizeof(uint32_t));
    CHECK(src && dst && id, "alloc flat/identity buffers");

    /* Constant color preservation */
    uint32_t fill = KIRA_FSR_ARGB32(210, 42, 137, 245);
    for (uint32_t i = 0; i < sw * sh; ++i) src[i] = fill;

    CHECK(kira_fsr_upscale_argb32(src, sw, sh, dst, dw, dh) == KIRA_FSR_OK, "flat upscale ok");
    int flat_exact = 1;
    for (uint32_t i = 0; i < dw * dh; ++i) {
        if (dst[i] != fill) { flat_exact = 0; break; }
    }
    CHECK(flat_exact, "constant color frame preserved bit-for-bit after 2x upscale");

    /* 1:1 identity preservation on varied pattern */
    for (uint32_t y = 0; y < sh; ++y) {
        for (uint32_t x = 0; x < sw; ++x) {
            src[y * sw + x] = KIRA_FSR_ARGB32(255, (x * 7) & 255, (y * 11) & 255, ((x ^ y) * 13) & 255);
        }
    }
    CHECK(kira_fsr_upscale_argb32(src, sw, sh, id, sw, sh) == KIRA_FSR_OK, "1:1 identity upscale ok");
    CHECK(memcmp(src, id, (size_t)sw * sh * sizeof(uint32_t)) == 0, "1:1 upscale matches source bit-exact");

    free(src);
    free(dst);
    free(id);
}

static void test_upscale_anti_ringing_step_edge(void) {
    /*
     * Sharp step edge from 40 to 220: an unclamped Catmull-Rom kernel
     * produces negative-lobe undershoot (< 40) and overshoot (> 220).
     * Strict 2x2 neighborhood clamping MUST keep every output pixel strictly
     * inside [40, 220] with zero haloing, while triggering clamping telemetry.
     */
    const uint32_t sw = 40, sh = 30;
    const uint32_t dw = 80, dh = 60;
    uint32_t *src = (uint32_t *)malloc((size_t)sw * sh * sizeof(uint32_t));
    uint32_t *dst = (uint32_t *)malloc((size_t)dw * dh * sizeof(uint32_t));
    CHECK(src && dst, "alloc step-edge buffers");

    const uint8_t lo = 40, hi = 220;
    for (uint32_t y = 0; y < sh; ++y) {
        for (uint32_t x = 0; x < sw; ++x) {
            /* Combine vertical edge + diagonal edge */
            uint8_t v = (x < sw / 2 && (x + y) < (sw / 2 + sh / 2)) ? lo : hi;
            src[y * sw + x] = KIRA_FSR_ARGB32(255, v, v, v);
        }
    }

    kira_fsr_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    CHECK(kira_fsr_upscale_argb32_ex(src, sw, sh, sw, dst, dw, dh, dw, &stats) == KIRA_FSR_OK,
          "step-edge upscale_ex ok");

    int halo_violations = 0;
    for (uint32_t i = 0; i < dw * dh; ++i) {
        uint8_t r = kira_fsr_argb32_r(dst[i]);
        uint8_t g = kira_fsr_argb32_g(dst[i]);
        uint8_t b = kira_fsr_argb32_b(dst[i]);
        if (r < lo || r > hi || g < lo || g > hi || b < lo || b > hi) {
            halo_violations++;
        }
    }
    CHECK(halo_violations == 0, "zero halo/ringing violations outside [lo, hi]");
    CHECK(stats.pixels_processed == (uint64_t)dw * dh, "stats.pixels_processed matches dst");
    CHECK(stats.pixels_clamped > 0ULL, "anti-ringing clamping actually engaged on step edge");

    free(src);
    free(dst);
}

static void test_upscale_strict_local_2x2_bounds(void) {
    /* Verify EVERY single output pixel lies strictly inside its exact local 2x2 [min, max] */
    const uint32_t sw = 24, sh = 18;
    const uint32_t dw = 41, dh = 31; /* Non-integer ratio (1.708x) */
    uint32_t *src = (uint32_t *)malloc((size_t)sw * sh * sizeof(uint32_t));
    uint32_t *dst = (uint32_t *)malloc((size_t)dw * dh * sizeof(uint32_t));
    CHECK(src && dst, "alloc local-2x2 buffers");

    uint32_t seed = 0x12345678U;
    for (uint32_t i = 0; i < sw * sh; ++i) {
        seed = seed * 1664525U + 1013904223U;
        uint8_t a = (uint8_t)(seed >> 24);
        seed = seed * 1664525U + 1013904223U;
        uint8_t r = (uint8_t)(seed >> 24);
        seed = seed * 1664525U + 1013904223U;
        uint8_t g = (uint8_t)(seed >> 24);
        seed = seed * 1664525U + 1013904223U;
        uint8_t b = (uint8_t)(seed >> 24);
        src[i] = KIRA_FSR_ARGB32(a, r, g, b);
    }

    CHECK(kira_fsr_upscale_argb32(src, sw, sh, dst, dw, dh) == KIRA_FSR_OK, "random-noise upscale ok");

    int bound_violations = 0;
    float scale_x = (float)sw / (float)dw;
    float scale_y = (float)sh / (float)dh;
    for (uint32_t dy = 0; dy < dh; ++dy) {
        float sy = ((float)dy + 0.5f) * scale_y - 0.5f;
        int iy = (int)floorf(sy);
        int y0 = iy < 0 ? 0 : (iy >= (int)sh ? (int)sh - 1 : iy);
        int y1 = (iy + 1) < 0 ? 0 : ((iy + 1) >= (int)sh ? (int)sh - 1 : (iy + 1));

        for (uint32_t dx = 0; dx < dw; ++dx) {
            float sx = ((float)dx + 0.5f) * scale_x - 0.5f;
            int ix = (int)floorf(sx);
            int x0 = ix < 0 ? 0 : (ix >= (int)sw ? (int)sw - 1 : ix);
            int x1 = (ix + 1) < 0 ? 0 : ((ix + 1) >= (int)sw ? (int)sw - 1 : (ix + 1));

            uint32_t n[4] = {
                src[y0 * (int)sw + x0], src[y0 * (int)sw + x1],
                src[y1 * (int)sw + x0], src[y1 * (int)sw + x1]
            };
            uint32_t out = dst[dy * dw + dx];

            for (int shift = 0; shift <= 24; shift += 8) {
                uint8_t lo = 255, hi = 0;
                for (int k = 0; k < 4; ++k) {
                    uint8_t c = (uint8_t)((n[k] >> shift) & 0xFFU);
                    if (c < lo) lo = c;
                    if (c > hi) hi = c;
                }
                uint8_t oc = (uint8_t)((out >> shift) & 0xFFU);
                if (oc < lo || oc > hi) {
                    bound_violations++;
                }
            }
        }
    }
    CHECK(bound_violations == 0, "every channel of every pixel lies strictly in local 2x2 [min, max]");

    free(src);
    free(dst);
}

/* -------------------------------------------------------------------------
 * 3. RCAS 5-Tap Cross Filter Tests
 * ------------------------------------------------------------------------- */
static void test_rcas_sharpening(void) {
    const uint32_t w = 32, h = 32;
    uint32_t *src      = (uint32_t *)malloc((size_t)w * h * sizeof(uint32_t));
    uint32_t *dst_zero = (uint32_t *)malloc((size_t)w * h * sizeof(uint32_t));
    uint32_t *dst_mid  = (uint32_t *)malloc((size_t)w * h * sizeof(uint32_t));
    uint32_t *dst_hi   = (uint32_t *)malloc((size_t)w * h * sizeof(uint32_t));
    uint32_t *inplace  = (uint32_t *)malloc((size_t)w * h * sizeof(uint32_t));
    CHECK(src && dst_zero && dst_mid && dst_hi && inplace, "alloc RCAS buffers");

    /* Build a soft gray edge (left=90, transition=115/145, right=170) with unique alpha */
    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            uint8_t v = 90;
            if (x == 15) v = 115;
            else if (x == 16) v = 145;
            else if (x > 16) v = 170;
            uint8_t a = (uint8_t)((x * 5 + y * 3) & 0xFFU);
            src[y * w + x] = KIRA_FSR_ARGB32(a, v, v, v);
        }
    }

    /* Sharpness 0.0 => exact identity */
    CHECK(kira_fsr_rcas_argb32(src, dst_zero, w, h, 0.0f) == KIRA_FSR_OK, "RCAS sharpness=0.0 ok");
    CHECK(memcmp(src, dst_zero, (size_t)w * h * sizeof(uint32_t)) == 0, "RCAS sharpness=0.0 is bit-exact identity");

    /* Sharpness 0.5 and 1.0 => boosts edge contrast monotonically while preserving flat regions & alpha */
    CHECK(kira_fsr_rcas_argb32(src, dst_mid, w, h, 0.5f) == KIRA_FSR_OK, "RCAS sharpness=0.5 ok");
    CHECK(kira_fsr_rcas_argb32(src, dst_hi,  w, h, 1.0f) == KIRA_FSR_OK, "RCAS sharpness=1.0 ok");

    /* In-place matches out-of-place bit-for-bit */
    memcpy(inplace, src, (size_t)w * h * sizeof(uint32_t));
    CHECK(kira_fsr_rcas_argb32(inplace, inplace, w, h, 1.0f) == KIRA_FSR_OK, "RCAS in-place ok");
    CHECK(memcmp(inplace, dst_hi, (size_t)w * h * sizeof(uint32_t)) == 0, "RCAS in-place matches out-of-place");

    uint32_t mid_row = 16;
    uint8_t orig_l = kira_fsr_argb32_r(src[mid_row * w + 15]);
    uint8_t orig_r = kira_fsr_argb32_r(src[mid_row * w + 16]);
    uint8_t mid_l  = kira_fsr_argb32_r(dst_mid[mid_row * w + 15]);
    uint8_t mid_r  = kira_fsr_argb32_r(dst_mid[mid_row * w + 16]);
    uint8_t hi_l   = kira_fsr_argb32_r(dst_hi[mid_row * w + 15]);
    uint8_t hi_r   = kira_fsr_argb32_r(dst_hi[mid_row * w + 16]);

    int orig_diff = (int)orig_r - (int)orig_l;
    int mid_diff  = (int)mid_r  - (int)mid_l;
    int hi_diff   = (int)hi_r   - (int)hi_l;
    CHECK(mid_diff > orig_diff, "RCAS 0.5 increases edge contrast");
    CHECK(hi_diff  >= mid_diff && hi_diff > orig_diff, "RCAS 1.0 increases edge contrast >= 0.5");

    /* Flat interior pixels remain unchanged */
    CHECK(kira_fsr_argb32_r(dst_hi[mid_row * w + 5])  == 90,  "RCAS preserves flat dark interior");
    CHECK(kira_fsr_argb32_r(dst_hi[mid_row * w + 25]) == 170, "RCAS preserves flat bright interior");

    /* Alpha channel preserved verbatim everywhere */
    int alpha_ok = 1;
    for (uint32_t i = 0; i < w * h; ++i) {
        if (kira_fsr_argb32_a(dst_hi[i]) != kira_fsr_argb32_a(src[i])) {
            alpha_ok = 0;
            break;
        }
    }
    CHECK(alpha_ok, "RCAS preserves alpha channel verbatim");

    /* Range validation */
    CHECK(kira_fsr_rcas_argb32(src, dst_hi, w, h, -0.1f) == KIRA_FSR_ERR_RANGE, "RCAS rejects sharpness < 0");
    CHECK(kira_fsr_rcas_argb32(src, dst_hi, w, h,  1.1f) == KIRA_FSR_ERR_RANGE, "RCAS rejects sharpness > 1");
    CHECK(kira_fsr_rcas_argb32(NULL, dst_hi, w, h, 0.5f) == KIRA_FSR_ERR_INVALID_ARG, "RCAS rejects NULL src");

    free(src);
    free(dst_zero);
    free(dst_mid);
    free(dst_hi);
    free(inplace);
}

/* -------------------------------------------------------------------------
 * 4. Full Pipeline End-to-End Test (Render Res -> Upscale -> RCAS)
 * ------------------------------------------------------------------------- */
static void test_full_pipeline(void) {
    uint32_t rw = 0, rh = 0;
    const uint32_t dw = 320, dh = 180;
    CHECK(kira_fsr_calc_render_res(dw, dh, KIRA_FSR_PRESET_QUALITY, &rw, &rh) == KIRA_FSR_OK, "pipeline res ok");

    uint32_t *src = (uint32_t *)malloc((size_t)rw * rh * sizeof(uint32_t));
    uint32_t *dst = (uint32_t *)malloc((size_t)dw * dh * sizeof(uint32_t));
    CHECK(src && dst, "alloc pipeline buffers");

    /* Render a diagonal checker/gradient gaming test scene */
    for (uint32_t y = 0; y < rh; ++y) {
        for (uint32_t x = 0; x < rw; ++x) {
            uint8_t r = (uint8_t)((x * 255U) / rw);
            uint8_t g = (uint8_t)((y * 255U) / rh);
            uint8_t b = ((x / 8U + y / 8U) & 1U) ? 200U : 55U;
            src[y * rw + x] = KIRA_FSR_ARGB32(255, r, g, b);
        }
    }

    kira_fsr_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    CHECK(kira_fsr_pipeline_argb32(src, rw, rh, dst, dw, dh, 0.8f, &stats) == KIRA_FSR_OK, "full pipeline ok");
    CHECK(stats.src_w == rw && stats.src_h == rh, "pipeline stats src dims");
    CHECK(stats.dst_w == dw && stats.dst_h == dh, "pipeline stats dst dims");
    CHECK(stats.pixels_processed == (uint64_t)dw * dh, "pipeline stats pixel count");
    CHECK(fabsf(stats.sharpness - 0.8f) < 1e-6f, "pipeline stats sharpness");

    free(src);
    free(dst);
}

int main(void) {
    test_preset_render_res();
    test_upscale_flat_and_identity();
    test_upscale_anti_ringing_step_edge();
    test_upscale_strict_local_2x2_bounds();
    test_rcas_sharpening();
    test_full_pipeline();

    if (g_failed != 0) {
        fprintf(stderr, "FAIL: test_fsr_upscale (%d/%d checks failed)\n", g_failed, g_checks);
        return 1;
    }

    printf("PASS: test_fsr_upscale (%d/%d checks passed: presets, EASU+Catmull-Rom 2x2 anti-ringing, RCAS 5-tap, full pipeline)\n",
           g_checks, g_checks);
    return 0;
}
