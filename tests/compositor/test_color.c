/*
 * KiraOS v1.0.0 — Display Color Management, Night Light & Tone-Mapping Test Suite
 *
 * Pure C11, 100% self-contained (zero -lm dependency).
 */

#include "kira_color.h"

#include <stdio.h>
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

#define EXPECT_EQ_U32(actual, expected, msg) do {                             \
    uint32_t _a = (uint32_t)(actual);                                         \
    uint32_t _e = (uint32_t)(expected);                                       \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %u [0x%08X], expected %u [0x%08X])\n", \
                __FILE__, __LINE__, (msg), _a, _a, _e, _e);                   \
    }                                                                         \
} while (0)

/* -------------------------------------------------------------------------
 * 1. Night Light Kelvin Color-Temperature Gains (1900K..6500K)
 * ------------------------------------------------------------------------- */
static void test_kelvin_gains(void)
{
    kira_color_gains_t g;

    /* Exact D65 identity at 6500K */
    kira_color_kelvin_to_gains(6500U, &g);
    EXPECT_EQ_U32(g.kelvin, 6500U, "6500K preserved");
    EXPECT_EQ_U32(g.r_q12, KIRA_COLOR_GAIN_ONE, "6500K R gain == 4096");
    EXPECT_EQ_U32(g.g_q12, KIRA_COLOR_GAIN_ONE, "6500K G gain == 4096");
    EXPECT_EQ_U32(g.b_q12, KIRA_COLOR_GAIN_ONE, "6500K B gain == 4096");

    /* Warmest Night Light at 1900K */
    kira_color_kelvin_to_gains(1900U, &g);
    EXPECT_EQ_U32(g.kelvin, 1900U, "1900K preserved");
    EXPECT_EQ_U32(g.r_q12, KIRA_COLOR_GAIN_ONE, "1900K R gain == 4096");
    EXPECT_TRUE(g.g_q12 > 1800U && g.g_q12 < 2400U, "1900K G gain in amber range");
    EXPECT_EQ_U32(g.b_q12, 0U, "1900K B gain == 0 (full blue-light cut)");

    /* Out-of-range clamping */
    kira_color_gains_t g_lo, g_hi;
    kira_color_kelvin_to_gains(500U, &g_lo);
    EXPECT_EQ_U32(g_lo.kelvin, 1900U, "below-min Kelvin clamps to 1900K");
    EXPECT_EQ_U32(g_lo.b_q12, 0U, "clamped low Kelvin has 0 blue");

    kira_color_kelvin_to_gains(12000U, &g_hi);
    EXPECT_EQ_U32(g_hi.kelvin, 6500U, "above-max Kelvin clamps to 6500K");
    EXPECT_EQ_U32(g_hi.b_q12, KIRA_COLOR_GAIN_ONE, "clamped high Kelvin is identity");

    /* Strict monotonicity across the entire 1900K..6500K sweep (step 25K) */
    kira_color_gains_t prev;
    kira_color_kelvin_to_gains(1900U, &prev);
    bool monotonic = true;
    for (uint32_t k = 1925U; k <= 6500U; k += 25U) {
        kira_color_gains_t cur;
        kira_color_kelvin_to_gains(k, &cur);
        if (cur.r_q12 != KIRA_COLOR_GAIN_ONE ||
            cur.g_q12 < prev.g_q12 ||
            cur.b_q12 < prev.b_q12 ||
            cur.b_q12 > cur.g_q12 ||
            cur.g_q12 > cur.r_q12) {
            monotonic = false;
            break;
        }
        prev = cur;
    }
    EXPECT_TRUE(monotonic, "Kelvin gains are monotonic and R >= G >= B over 1900K..6500K");

    /* Midpoint interpolation check at 3300K (halfway between 3200K and 3400K) */
    kira_color_gains_t g32, g33, g34;
    kira_color_kelvin_to_gains(3200U, &g32);
    kira_color_kelvin_to_gains(3300U, &g33);
    kira_color_kelvin_to_gains(3400U, &g34);
    EXPECT_TRUE(g33.g_q12 > g32.g_q12 && g33.g_q12 < g34.g_q12, "3300K G interpolated cleanly");
    EXPECT_TRUE(g33.b_q12 > g32.b_q12 && g33.b_q12 < g34.b_q12, "3300K B interpolated cleanly");

    /* Blend transition: strength 0 == neutral, 256 == full target, 128 == midpoint */
    kira_color_gains_t b0, b128, b256;
    kira_color_kelvin_blend_gains(2400U, 0U, &b0);
    kira_color_kelvin_blend_gains(2400U, 128U, &b128);
    kira_color_kelvin_blend_gains(2400U, 256U, &b256);
    EXPECT_EQ_U32(b0.b_q12, KIRA_COLOR_GAIN_ONE, "blend strength 0 is neutral");
    EXPECT_TRUE(b128.b_q12 < b0.b_q12 && b128.b_q12 > b256.b_q12, "blend strength 128 is intermediate");
    kira_color_gains_t g24;
    kira_color_kelvin_to_gains(2400U, &g24);
    EXPECT_EQ_U32(b256.b_q12, g24.b_q12, "blend strength 256 matches target Kelvin");
}

/* -------------------------------------------------------------------------
 * 2. Brightness & Contrast LUTs
 * ------------------------------------------------------------------------- */
static void test_brightness_contrast_luts(void)
{
    uint8_t lut[256];

    /* Identity: brightness=0, contrast=256 (1.0x) */
    kira_color_build_bc_lut(0, 256U, lut);
    bool exact_id = true;
    for (int i = 0; i < 256; ++i) {
        if (lut[i] != (uint8_t)i) {
            exact_id = false;
            break;
        }
    }
    EXPECT_TRUE(exact_id, "brightness=0, contrast=1.0x produces exact identity LUT");

    /* Positive brightness shift (+40) */
    kira_color_build_bc_lut(40, 256U, lut);
    EXPECT_EQ_U32(lut[0], 40U, "brightness +40 lifts black to 40");
    EXPECT_EQ_U32(lut[100], 140U, "brightness +40 shifts midtone by +40");
    EXPECT_EQ_U32(lut[230], 255U, "brightness +40 saturates highlights cleanly");

    /* Negative brightness shift (-50) */
    kira_color_build_bc_lut(-50, 256U, lut);
    EXPECT_EQ_U32(lut[30], 0U, "brightness -50 clamps shadows to 0");
    EXPECT_EQ_U32(lut[128], 78U, "brightness -50 shifts 128 to 78");
    EXPECT_EQ_U32(lut[255], 205U, "brightness -50 lowers white to 205");

    /* Zero contrast collapses all inputs to midpoint 128 */
    kira_color_build_bc_lut(0, 0U, lut);
    EXPECT_EQ_U32(lut[0], 128U, "contrast 0 maps 0 to 128");
    EXPECT_EQ_U32(lut[128], 128U, "contrast 0 keeps 128 at 128");
    EXPECT_EQ_U32(lut[255], 128U, "contrast 0 maps 255 to 128");

    /* 2.0x contrast (512 Q8) expands around 128 */
    kira_color_build_bc_lut(0, 512U, lut);
    EXPECT_EQ_U32(lut[128], 128U, "2.0x contrast keeps midpoint 128 fixed");
    EXPECT_EQ_U32(lut[160], 192U, "2.0x contrast maps 160 -> 192");
    EXPECT_EQ_U32(lut[96], 64U, "2.0x contrast maps 96 -> 64");
    EXPECT_EQ_U32(lut[200], 255U, "2.0x contrast saturates 200 -> 255");
    EXPECT_EQ_U32(lut[40], 0U, "2.0x contrast clamps 40 -> 0");

    /* Monotonicity of any valid BC LUT */
    kira_color_build_bc_lut(12, 340U, lut);
    bool mono = true;
    for (int i = 1; i < 256; ++i) {
        if (lut[i] < lut[i - 1]) {
            mono = false;
            break;
        }
    }
    EXPECT_TRUE(mono, "brightness/contrast LUT is monotonically non-decreasing");
}

/* -------------------------------------------------------------------------
 * 3. Integer Reinhard & Extended Reinhard Tone-Mapping
 * ------------------------------------------------------------------------- */
static void test_reinhard_tonemapping(void)
{
    /* Classic Reinhard: L / (1 + L) */
    EXPECT_EQ_U32(kira_color_reinhard_u8(0U), 0U, "Reinhard(0) == 0");
    /* L = 1.0 (256) => 0.5 * 255 = 127.5 -> 128 */
    EXPECT_EQ_U32(kira_color_reinhard_u8(256U), 128U, "Reinhard(1.0) == 128");
    /* L = 2.0 (512) => 2/3 * 255 = 170 */
    EXPECT_EQ_U32(kira_color_reinhard_u8(512U), 170U, "Reinhard(2.0) == 170");
    /* L = 4.0 (1024) => 4/5 * 255 = 204 */
    EXPECT_EQ_U32(kira_color_reinhard_u8(1024U), 204U, "Reinhard(4.0) == 204");
    /* Very large HDR value approaches 255 without overflow */
    uint8_t extreme = kira_color_reinhard_u8(65535U);
    EXPECT_TRUE(extreme >= 253U, "Reinhard(256.0) saturates near 255");

    /* Strict monotonicity across HDR range */
    uint8_t prev = 0U;
    bool mono = true;
    for (uint32_t l = 0U; l <= 4096U; l += 16U) {
        uint8_t cur = kira_color_reinhard_u8(l);
        if (cur < prev) {
            mono = false;
            break;
        }
        prev = cur;
    }
    EXPECT_TRUE(mono, "Classic Reinhard is monotonically non-decreasing");

    /* Extended Reinhard with Lw = 2.0 (512 Q8) */
    EXPECT_EQ_U32(kira_color_reinhard_extended_u8(0U, 512U), 0U, "ExtReinhard(0) == 0");
    /* At L = 1.0, W = 2.0: 1*(1 + 1/4)/(1 + 1) = 0.625 * 255 = 159.375 -> 159 */
    EXPECT_EQ_U32(kira_color_reinhard_extended_u8(256U, 512U), 159U, "ExtReinhard(1.0, W=2.0) == 159");
    /* At L == W, Extended Reinhard reaches exact white (255) */
    EXPECT_EQ_U32(kira_color_reinhard_extended_u8(512U, 512U), 255U, "ExtReinhard(W, W) == 255");
    EXPECT_EQ_U32(kira_color_reinhard_extended_u8(1024U, 512U), 255U, "ExtReinhard(L>W, W) clamps to 255");

    /* Luminance-preserving HDR RGB tone-mapping preserves channel ratios (hue) */
    uint8_t r, g, b;
    kira_color_tonemap_rgb_hdr(512U, 256U, 128U,
                               KIRA_TONEMAP_REINHARD,
                               256U, 512U,
                               &r, &g, &b);
    EXPECT_TRUE(r > g && g > b && b > 0U, "HDR RGB Reinhard preserves R > G > B ordering");
    /* Expected ratio R:G:B == 4:2:1 => r ~= 2*g, g ~= 2*b */
    EXPECT_TRUE((r >= (uint8_t)(g * 2U - 2U)) && (r <= (uint8_t)(g * 2U + 2U)),
                "HDR RGB Reinhard preserves R:G ~ 2:1 ratio");
    EXPECT_TRUE((g >= (uint8_t)(b * 2U - 2U)) && (g <= (uint8_t)(b * 2U + 2U)),
                "HDR RGB Reinhard preserves G:B ~ 2:1 ratio");

    /* Black HDR input stays exact black */
    kira_color_tonemap_rgb_hdr(0U, 0U, 0U, KIRA_TONEMAP_REINHARD_EXTENDED, 512U, 512U, &r, &g, &b);
    EXPECT_EQ_U32(r, 0U, "HDR black R == 0");
    EXPECT_EQ_U32(g, 0U, "HDR black G == 0");
    EXPECT_EQ_U32(b, 0U, "HDR black B == 0");
}

/* -------------------------------------------------------------------------
 * 4. Fast In-Place ARGB32 Scanline, Copy & Dirty-Rect Transforms
 * ------------------------------------------------------------------------- */
static void test_scanline_and_rect(void)
{
    kira_color_pipeline_t pipe;
    kira_color_init(&pipe);
    EXPECT_TRUE(pipe.is_identity, "default pipeline sets is_identity fast-path");
    EXPECT_EQ_U32(pipe.generation, 1U, "initial generation == 1");

    /* Identity scanline leaves pixels completely untouched */
    uint32_t line[11] = {
        KIRA_COLOR_ARGB(0x00, 0x00, 0x00, 0x00),
        KIRA_COLOR_ARGB(0x80, 0xFF, 0xFF, 0xFF),
        KIRA_COLOR_ARGB(0xFF, 0x12, 0x34, 0x56),
        KIRA_COLOR_ARGB(0xCC, 0xAA, 0xBB, 0xCC),
        KIRA_COLOR_ARGB(0x40, 0xF0, 0x80, 0x10),
        KIRA_COLOR_ARGB(0xFF, 0xFF, 0x00, 0x00),
        KIRA_COLOR_ARGB(0xFF, 0x00, 0xFF, 0x00),
        KIRA_COLOR_ARGB(0xFF, 0x00, 0x00, 0xFF),
        KIRA_COLOR_ARGB(0x7F, 0x7F, 0x7F, 0x7F),
        KIRA_COLOR_ARGB(0x01, 0xFE, 0x01, 0xFE),
        KIRA_COLOR_ARGB(0xAB, 0xCD, 0xEF, 0x23)
    };
    uint32_t saved[11];
    memcpy(saved, line, sizeof(line));

    kira_color_apply_scanline(&pipe, line, 11U);
    EXPECT_TRUE(memcmp(line, saved, sizeof(line)) == 0, "identity scanline is exact no-op");

    /* Enable 1900K Night Light -> red stays 255, green drops, blue becomes 0, alpha preserved */
    kira_color_set_night_light(&pipe, true, 1900U);
    EXPECT_TRUE(!pipe.is_identity, "Night Light disables identity fast-path");
    EXPECT_EQ_U32(pipe.generation, 2U, "rebuilding LUT increments generation");

    uint32_t out_copy[11];
    kira_color_apply_scanline_copy(&pipe, saved, out_copy, 11U);
    kira_color_apply_scanline(&pipe, line, 11U);
    EXPECT_TRUE(memcmp(line, out_copy, sizeof(line)) == 0,
                "in-place scanline matches copy scanline identically");

    /* Verify pixel-by-pixel against kira_color_apply_pixel (covers unrolled 4x + tail 3) */
    bool matches_pixel = true;
    for (size_t i = 0; i < 11U; ++i) {
        if (line[i] != kira_color_apply_pixel(&pipe, saved[i])) {
            matches_pixel = false;
            break;
        }
        /* Alpha must be preserved */
        if (kira_color_argb_a(line[i]) != kira_color_argb_a(saved[i])) {
            matches_pixel = false;
            break;
        }
        /* At 1900K, blue must be 0 for every pixel */
        if (kira_color_argb_b(line[i]) != 0U) {
            matches_pixel = false;
            break;
        }
    }
    EXPECT_TRUE(matches_pixel, "scanline matches per-pixel LUT, preserves alpha, cuts blue at 1900K");

    /* White pixel (0x80FFFFFF) at 1900K keeps A=0x80, R=0xFF, G<0xFF, B=0x00 */
    EXPECT_EQ_U32(kira_color_argb_a(line[1]), 0x80U, "alpha 0x80 preserved on white");
    EXPECT_EQ_U32(kira_color_argb_r(line[1]), 0xFFU, "red 0xFF preserved at 1900K");
    EXPECT_TRUE(kira_color_argb_g(line[1]) < 150U && kira_color_argb_g(line[1]) > 120U,
                "green reduced to amber at 1900K");
    EXPECT_EQ_U32(kira_color_argb_b(line[1]), 0x00U, "blue eliminated at 1900K");

    /* preserve_alpha == false forces alpha to 0xFF */
    kira_color_config_t cfg = pipe.config;
    cfg.preserve_alpha = false;
    kira_color_set_config(&pipe, &cfg);
    uint32_t alpha_px = KIRA_COLOR_ARGB(0x22, 0xFF, 0x80, 0x40);
    kira_color_apply_scanline(&pipe, &alpha_px, 1U);
    EXPECT_EQ_U32(kira_color_argb_a(alpha_px), 0xFFU, "preserve_alpha=false forces opaque 0xFF");

    /* Dirty-rect transform modifies ONLY pixels inside [x..x+w, y..y+h) */
    uint32_t fb[8 * 6];
    const uint32_t sentinel = KIRA_COLOR_ARGB(0xFF, 0xCC, 0xCC, 0xCC);
    for (size_t i = 0; i < 8U * 6U; ++i) {
        fb[i] = sentinel;
    }
    kira_color_init_preset(&pipe, KIRA_COLOR_PRESET_NIGHT_LIGHT);
    kira_color_apply_rect(&pipe, fb, 8U, 2U, 1U, 3U, 2U);

    uint32_t expected_inside = kira_color_apply_pixel(&pipe, sentinel);
    bool rect_ok = true;
    for (uint32_t y = 0; y < 6U; ++y) {
        for (uint32_t x = 0; x < 8U; ++x) {
            bool inside = (x >= 2U && x < 5U && y >= 1U && y < 3U);
            uint32_t want = inside ? expected_inside : sentinel;
            if (fb[y * 8U + x] != want) {
                rect_ok = false;
                break;
            }
        }
    }
    EXPECT_TRUE(rect_ok, "kira_color_apply_rect transforms only target dirty rectangle");
}

/* -------------------------------------------------------------------------
 * 5. Presets & Combined Multi-Stage Pipeline
 * ------------------------------------------------------------------------- */
static void test_presets_and_combined_pipeline(void)
{
    kira_color_pipeline_t p;

    kira_color_init_preset(&p, KIRA_COLOR_PRESET_STANDARD);
    EXPECT_TRUE(p.is_identity, "STANDARD preset is identity");

    kira_color_init_preset(&p, KIRA_COLOR_PRESET_NIGHT_LIGHT);
    EXPECT_TRUE(!p.is_identity && p.config.night_light_enabled && p.config.kelvin == 3400U,
                "NIGHT_LIGHT preset configures 3400K");

    kira_color_init_preset(&p, KIRA_COLOR_PRESET_DEEP_NIGHT);
    EXPECT_TRUE(p.lut_b[255] < p.lut_g[255] && p.lut_g[255] < p.lut_r[255],
                "DEEP_NIGHT preset produces warm R > G > B white point");

    kira_color_init_preset(&p, KIRA_COLOR_PRESET_VIVID);
    EXPECT_EQ_U32(p.config.tonemap_mode, KIRA_TONEMAP_REINHARD_EXTENDED,
                  "VIVID preset enables extended Reinhard");

    kira_color_init_preset(&p, KIRA_COLOR_PRESET_CINEMA);
    EXPECT_TRUE(p.config.night_light_enabled && p.config.kelvin == 5800U,
                "CINEMA preset configures 5800K warm white");

    kira_color_init_preset(&p, KIRA_COLOR_PRESET_READING);
    EXPECT_TRUE(p.config.contrast_q8 < KIRA_COLOR_Q8_ONE && p.config.kelvin == 4500U,
                "READING preset softens contrast at 4500K");

    /* Combined: brightness + contrast + Reinhard + Night Light (3000K) */
    kira_color_init(&p);
    kira_color_set_brightness_contrast(&p, 10, 300U);
    kira_color_set_tonemap(&p, KIRA_TONEMAP_REINHARD, 320U, 512U);
    kira_color_set_night_light(&p, true, 3000U);

    bool lut_mono = true;
    for (int i = 1; i < 256; ++i) {
        if (p.lut_r[i] < p.lut_r[i - 1] ||
            p.lut_g[i] < p.lut_g[i - 1] ||
            p.lut_b[i] < p.lut_b[i - 1]) {
            lut_mono = false;
            break;
        }
    }
    EXPECT_TRUE(lut_mono, "combined BC + Reinhard + Night Light LUTs remain monotonic");
    EXPECT_TRUE(p.lut_r[255] > p.lut_g[255] && p.lut_g[255] > p.lut_b[255],
                "combined 3000K pipeline maintains warm white point");

    /* Large 1920-pixel Full HD scanline sanity check */
    uint32_t hd_row[1920];
    for (size_t i = 0; i < 1920U; ++i) {
        uint8_t v = (uint8_t)(i & 0xFFU);
        hd_row[i] = KIRA_COLOR_ARGB(0xFFU, v, (uint8_t)(255U - v), (uint8_t)(v >> 1));
    }
    kira_color_apply_scanline(&p, hd_row, 1920U);
    EXPECT_EQ_U32(kira_color_argb_a(hd_row[0]), 0xFFU, "1920px scanline head alpha ok");
    EXPECT_EQ_U32(kira_color_argb_a(hd_row[1919]), 0xFFU, "1920px scanline tail alpha ok");
    EXPECT_EQ_U32(kira_color_argb_r(hd_row[255]), p.lut_r[255], "1920px scanline pixel 255 R ok");

    /* Null-safety checks (must not crash) */
    kira_color_kelvin_to_gains(3400U, NULL);
    kira_color_kelvin_blend_gains(3400U, 128U, NULL);
    kira_color_build_bc_lut(0, 256U, NULL);
    kira_color_apply_scanline(NULL, hd_row, 10U);
    kira_color_apply_scanline(&p, NULL, 10U);
    kira_color_apply_scanline(&p, hd_row, 0U);
    kira_color_apply_rect(NULL, hd_row, 1920U, 0U, 0U, 10U, 1U);
    EXPECT_EQ_U32(kira_color_apply_pixel(NULL, 0x11223344U), 0x11223344U,
                  "NULL pipeline apply_pixel returns input unchanged");
}

int main(void)
{
    test_kelvin_gains();
    test_brightness_contrast_luts();
    test_reinhard_tonemapping();
    test_scanline_and_rect();
    test_presets_and_combined_pipeline();

    printf("[KIRA_COLOR] %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
