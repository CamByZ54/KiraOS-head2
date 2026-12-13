/*
 * KiraOS v1.5.0 — Adaptive Wallpaper Color Palette Extractor Test Suite
 *                 (Silk-Aurora Dynamic Accent Engine)
 *
 * Pure C11, 100% self-contained (zero -lm dependency).
 */

#include "kira_palette.h"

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

#define EXPECT_EQ_I32(actual, expected, msg) do {                             \
    int32_t _a = (int32_t)(actual);                                           \
    int32_t _e = (int32_t)(expected);                                         \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

/* -------------------------------------------------------------------------
 * 1. 4x4x4 Quantization Bucket Indexing & ARGB Pack/Unpack
 * ------------------------------------------------------------------------- */
static void test_bucket_indexing(void)
{
    EXPECT_EQ_U32(kira_palette_bucket_index(0U, 0U, 0U), 0U,
                  "black maps to bucket 0");
    EXPECT_EQ_U32(kira_palette_bucket_index(255U, 255U, 255U), 63U,
                  "white maps to bucket 63");
    EXPECT_EQ_U32(kira_palette_bucket_index(255U, 0U, 0U), 48U,
                  "pure red maps to bucket 48 (3<<4)");
    EXPECT_EQ_U32(kira_palette_bucket_index(0U, 255U, 0U), 12U,
                  "pure green maps to bucket 12 (3<<2)");
    EXPECT_EQ_U32(kira_palette_bucket_index(0U, 0U, 255U), 3U,
                  "pure blue maps to bucket 3");
    EXPECT_EQ_U32(kira_palette_bucket_index(64U, 128U, 192U), (1U << 4) | (2U << 2) | 3U,
                  "mid-bucket (1,2,3) index matches 4x4x4 layout");

    uint32_t c = KIRA_PALETTE_ARGB(0xCCU, 0x12U, 0x34U, 0x56U);
    EXPECT_EQ_U32(kira_palette_a(c), 0xCCU, "unpack alpha");
    EXPECT_EQ_U32(kira_palette_r(c), 0x12U, "unpack red");
    EXPECT_EQ_U32(kira_palette_g(c), 0x34U, "unpack green");
    EXPECT_EQ_U32(kira_palette_b(c), 0x56U, "unpack blue");
}

/* -------------------------------------------------------------------------
 * 2. WCAG 2.1 Relative Luminance, Contrast Ratio & Universal AA Guarantee
 * ------------------------------------------------------------------------- */
static void test_wcag_luminance_and_contrast(void)
{
    /* Endpoints */
    EXPECT_EQ_U32(kira_palette_relative_luminance(0xFF000000U), 0U,
                  "black luminance == 0");
    EXPECT_EQ_U32(kira_palette_relative_luminance(0xFFFFFFFFU), 65535U,
                  "white luminance == 65535");

    /* Exact 21.00:1 for black vs white, 1.00:1 for identical colors */
    EXPECT_EQ_U32(kira_palette_contrast_ratio_x100(0xFFFFFFFFU, 0xFF000000U), 2100U,
                  "white vs black contrast == 21.00:1");
    EXPECT_EQ_U32(kira_palette_contrast_ratio_x100(0xFF000000U, 0xFFFFFFFFU), 2100U,
                  "contrast ratio is symmetric");
    EXPECT_EQ_U32(kira_palette_contrast_ratio_x100(0xFF4F8CFFU, 0xFF4F8CFFU), 100U,
                  "identical color contrast == 1.00:1");

    /* Known sRGB channel weights: G > R > B */
    uint16_t lr = kira_palette_relative_luminance(0xFFFF0000U);
    uint16_t lg = kira_palette_relative_luminance(0xFF00FF00U);
    uint16_t lb = kira_palette_relative_luminance(0xFF0000FFU);
    EXPECT_TRUE(lg > lr && lr > lb, "WCAG luminance ordering: green > red > blue");

    /* White ink on dark blue, dark ink on bright yellow */
    EXPECT_EQ_U32(kira_palette_pick_on_color(0xFF0B1F4BU), KIRA_PALETTE_ON_DARK_WHITE,
                  "dark navy gets white on_accent");
    uint32_t on_yellow = kira_palette_pick_on_color(0xFFFFEA00U);
    EXPECT_TRUE(on_yellow == KIRA_PALETTE_ON_LIGHT_DARK ||
                on_yellow == KIRA_PALETTE_ON_LIGHT_BLACK,
                "bright yellow gets dark on_accent");

    /* Exhaustive sweep across a 16x16x16 RGB lattice (4096 colors):
     * every single color MUST achieve >= 4.50:1 (WCAG AA) with pick_on_color */
    uint32_t min_cr = 99999U;
    for (uint32_t r = 0U; r <= 255U; r += 17U) {
        for (uint32_t g = 0U; g <= 255U; g += 17U) {
            for (uint32_t b = 0U; b <= 255U; b += 17U) {
                uint32_t bg = KIRA_PALETTE_RGB(r, g, b);
                uint32_t fg = kira_palette_pick_on_color(bg);
                uint32_t cr = kira_palette_contrast_ratio_x100(fg, bg);
                if (cr < min_cr) {
                    min_cr = cr;
                }
            }
        }
    }
    EXPECT_TRUE(min_cr >= KIRA_PALETTE_WCAG_AA_NORMAL,
                "every color in 16x16x16 RGB cube achieves >= 4.50:1 WCAG AA");
}

/* -------------------------------------------------------------------------
 * 3. Integer RGB <-> HSL Roundtrip
 * ------------------------------------------------------------------------- */
static void test_rgb_hsl_conversion(void)
{
    kira_palette_hsl_t hsl;

    /* Pure red */
    kira_palette_rgb_to_hsl(0xFFFF0000U, &hsl);
    EXPECT_EQ_U32(hsl.h, 0U, "red hue == 0");
    EXPECT_EQ_U32(hsl.s, 1000U, "red sat == 1000");
    EXPECT_EQ_U32(hsl.l, 500U, "red light == 500");
    EXPECT_EQ_U32(kira_palette_hsl_to_rgb(hsl, 0xFFU), 0xFFFF0000U, "red roundtrip");

    /* Pure green */
    kira_palette_rgb_to_hsl(0xFF00FF00U, &hsl);
    EXPECT_EQ_U32(hsl.h, 120U, "green hue == 120");
    EXPECT_EQ_U32(kira_palette_hsl_to_rgb(hsl, 0xFFU), 0xFF00FF00U, "green roundtrip");

    /* Pure blue */
    kira_palette_rgb_to_hsl(0xFF0000FFU, &hsl);
    EXPECT_EQ_U32(hsl.h, 240U, "blue hue == 240");
    EXPECT_EQ_U32(kira_palette_hsl_to_rgb(hsl, 0xFFU), 0xFF0000FFU, "blue roundtrip");

    /* Mid-gray */
    kira_palette_rgb_to_hsl(0xFF808080U, &hsl);
    EXPECT_EQ_U32(hsl.s, 0U, "gray saturation == 0");
    uint32_t gray_rt = kira_palette_hsl_to_rgb(hsl, 0xAAU);
    EXPECT_EQ_U32(kira_palette_a(gray_rt), 0xAAU, "alpha preserved in hsl_to_rgb");
    int32_t diff = (int32_t)kira_palette_r(gray_rt) - 0x80;
    EXPECT_TRUE(diff >= -1 && diff <= 1, "gray roundtrip within +/-1");
}

/* -------------------------------------------------------------------------
 * 4. Wallpaper Extraction: Dark Slate Background + Vivid Aurora Accent
 * ------------------------------------------------------------------------- */
static void test_dark_wallpaper_with_vibrant_accent(void)
{
    /* 64x64 wallpaper: 85% dark slate (#1A202C) + 15% vibrant cyan (#00D4FF) */
    enum { W = 64, H = 64 };
    uint32_t buf[W * H];

    for (uint32_t y = 0U; y < H; ++y) {
        for (uint32_t x = 0U; x < W; ++x) {
            /* Bottom-right aurora ribbon (~15% of pixels) */
            if (y >= 54U) {
                buf[y * W + x] = 0xFF00D4FFU;
            } else {
                buf[y * W + x] = 0xFF1A202CU;
            }
        }
    }

    kira_palette_t pal;
    int rc = kira_palette_extract(buf, W, H, NULL, &pal);
    EXPECT_EQ_I32(rc, KIRA_PALETTE_OK, "extract succeeds on dark+cyan wallpaper");
    EXPECT_EQ_U32(pal.dominant, 0xFF1A202CU, "dominant matches 85% slate background");
    EXPECT_EQ_U32(pal.vibrant_accent, 0xFF00D4FFU, "vibrant_accent picks 15% vivid cyan");
    EXPECT_TRUE(!pal.is_monochrome, "wallpaper is chromatic");
    EXPECT_TRUE(pal.is_dark_wallpaper, "dark slate wallpaper flagged as dark");
    EXPECT_EQ_U32(pal.active_buckets, 2U, "exactly 2 quantized buckets populated");
    EXPECT_EQ_U32(pal.swatch_count, 2U, "top_swatches has 2 entries");
    EXPECT_EQ_U32(pal.top_swatches[0].color, 0xFF1A202CU, "top swatch 0 is dominant");
    EXPECT_EQ_U32(pal.top_swatches[1].color, 0xFF00D4FFU, "top swatch 1 is accent");

    /* WCAG legibility checks on accent and synthesized surfaces */
    EXPECT_TRUE(pal.accent_contrast_x100 >= KIRA_PALETTE_WCAG_AA_NORMAL,
                "on_accent meets WCAG AA (>= 4.50:1)");
    EXPECT_TRUE(pal.dark_surface_contrast_x100 >= KIRA_PALETTE_WCAG_AAA_NORMAL,
                "dark_surface ink meets WCAG AAA (>= 7.00:1)");
    EXPECT_TRUE(pal.light_surface_contrast_x100 >= KIRA_PALETTE_WCAG_AAA_NORMAL,
                "light_surface ink meets WCAG AAA (>= 7.00:1)");

    /* Surface luminance separation */
    EXPECT_TRUE(kira_palette_relative_luminance(pal.dark_surface) <
                kira_palette_relative_luminance(pal.light_surface),
                "dark_surface is darker than light_surface");
    EXPECT_EQ_U32(kira_palette_a(pal.dark_glass), KIRA_PALETTE_DEFAULT_GLASS_ALPHA,
                  "dark_glass has default glass alpha");
    EXPECT_EQ_U32(kira_palette_a(pal.light_glass), KIRA_PALETTE_DEFAULT_GLASS_ALPHA,
                  "light_glass has default glass alpha");
}

/* -------------------------------------------------------------------------
 * 5. Multi-Color Sunset Wallpaper: Centroid Averaging & Vibrancy Ranking
 * ------------------------------------------------------------------------- */
static void test_sunset_gradient_wallpaper(void)
{
    /* 64x64 wallpaper:
     *   Top 50%: deep dusk indigo (varying slightly inside bucket (0,0,1))
     *   Mid 30%: muted warm gray
     *   Bottom 20%: vivid sunset coral/orange (#FF5A2C / #F45224) */
    enum { W = 64, H = 64 };
    uint32_t buf[W * H];

    for (uint32_t y = 0U; y < H; ++y) {
        for (uint32_t x = 0U; x < W; ++x) {
            if (y < 32U) {
                buf[y * W + x] = (x & 1U) ? 0xFF141844U : 0xFF1C2050U;
            } else if (y < 51U) {
                buf[y * W + x] = 0xFF706C6AU;
            } else {
                buf[y * W + x] = (x & 1U) ? 0xFFFF5A2CU : 0xFFF45224U;
            }
        }
    }

    kira_palette_t pal;
    int rc = kira_palette_extract(buf, W, H, NULL, &pal);
    EXPECT_EQ_I32(rc, KIRA_PALETTE_OK, "extract succeeds on sunset wallpaper");

    /* Dominant should be the centroid of 0x141844 and 0x1C2050 -> 0x181C4A */
    EXPECT_EQ_U32(pal.dominant, 0xFF181C4AU, "dominant is exact bucket centroid");

    /* Vibrant accent should pick the vivid coral-orange centroid (~#FA5628) */
    EXPECT_TRUE(kira_palette_r(pal.vibrant_accent) >= 240U &&
                kira_palette_g(pal.vibrant_accent) >= 75U &&
                kira_palette_g(pal.vibrant_accent) <= 95U &&
                kira_palette_b(pal.vibrant_accent) <= 50U,
                "vibrant_accent picks sunset coral centroid");
    EXPECT_TRUE(pal.accent_contrast_x100 >= KIRA_PALETTE_WCAG_AA_NORMAL,
                "sunset on_accent meets WCAG AA");
}

/* -------------------------------------------------------------------------
 * 6. Monochrome Wallpaper Fallback & Toggle
 * ------------------------------------------------------------------------- */
static void test_monochrome_wallpaper(void)
{
    enum { W = 32, H = 32 };
    uint32_t buf[W * H];
    for (uint32_t i = 0U; i < W * H; ++i) {
        buf[i] = (i < (W * H * 3U) / 4U) ? 0xFFE6E6E6U : 0xFF404040U;
    }

    /* Default: fallback_on_monochrome == true -> Silk-Aurora sapphire accent */
    kira_palette_t pal_fb;
    EXPECT_EQ_I32(kira_palette_extract(buf, W, H, NULL, &pal_fb), KIRA_PALETTE_OK,
                  "monochrome extraction succeeds");
    EXPECT_TRUE(pal_fb.is_monochrome, "grayscale wallpaper detected as monochrome");
    EXPECT_TRUE(!pal_fb.is_dark_wallpaper, "light gray wallpaper not flagged dark");
    EXPECT_EQ_U32(pal_fb.dominant, 0xFFE6E6E6U, "dominant is light gray");
    EXPECT_EQ_U32(pal_fb.vibrant_accent, KIRA_PALETTE_DEFAULT_ACCENT,
                  "monochrome uses Silk-Aurora fallback accent");

    /* Opt-out: fallback_on_monochrome == false -> accent stays dominant gray */
    kira_palette_config_t cfg;
    kira_palette_config_default(&cfg);
    cfg.fallback_on_monochrome = false;
    kira_palette_t pal_raw;
    EXPECT_EQ_I32(kira_palette_extract(buf, W, H, &cfg, &pal_raw), KIRA_PALETTE_OK,
                  "monochrome opt-out succeeds");
    EXPECT_EQ_U32(pal_raw.vibrant_accent, 0xFFE6E6E6U,
                  "monochrome opt-out keeps dominant gray as accent");
    EXPECT_TRUE(pal_raw.accent_contrast_x100 >= KIRA_PALETTE_WCAG_AA_NORMAL,
                "gray accent still gets WCAG AA on_accent");
}

/* -------------------------------------------------------------------------
 * 7. Stride, Subsampling Step, Transparency & Error Handling
 * ------------------------------------------------------------------------- */
static void test_stride_sampling_and_edge_cases(void)
{
    /* Invalid args */
    kira_palette_t pal;
    uint32_t px = 0xFF336699U;
    EXPECT_EQ_I32(kira_palette_extract(NULL, 1U, 1U, NULL, &pal),
                  KIRA_PALETTE_ERR_ARGS, "NULL pixels rejected");
    EXPECT_EQ_I32(kira_palette_extract(&px, 1U, 1U, NULL, NULL),
                  KIRA_PALETTE_ERR_ARGS, "NULL out rejected");
    EXPECT_EQ_I32(kira_palette_extract(&px, 0U, 1U, NULL, &pal),
                  KIRA_PALETTE_ERR_ARGS, "zero width rejected");
    EXPECT_EQ_I32(kira_palette_extract(&px, 1U, 0U, NULL, &pal),
                  KIRA_PALETTE_ERR_ARGS, "zero height rejected");

    /* Stride < width rejected */
    kira_palette_config_t bad_cfg;
    kira_palette_config_default(&bad_cfg);
    bad_cfg.stride_px = 4U;
    EXPECT_EQ_I32(kira_palette_extract(&px, 8U, 1U, &bad_cfg, &pal),
                  KIRA_PALETTE_ERR_ARGS, "stride < width rejected");

    /* Padded stride (width=8, stride=12) with garbage in padding columns */
    uint32_t padded[12 * 8];
    for (uint32_t y = 0U; y < 8U; ++y) {
        for (uint32_t x = 0U; x < 12U; ++x) {
            padded[y * 12U + x] = (x < 8U) ? 0xFF22AA44U : 0xFFFF00FFU;
        }
    }
    kira_palette_config_t cfg;
    kira_palette_config_default(&cfg);
    cfg.stride_px   = 12U;
    cfg.sample_step = 2U;
    EXPECT_EQ_I32(kira_palette_extract(padded, 8U, 8U, &cfg, &pal),
                  KIRA_PALETTE_OK, "padded stride + subsampling succeeds");
    EXPECT_EQ_U32(pal.sampled_pixels, 16U, "step=2 on 8x8 visits 4x4=16 pixels");
    EXPECT_EQ_U32(pal.dominant, 0xFF22AA44U, "padding columns completely ignored");

    /* Fully transparent buffer returns KIRA_PALETTE_ERR_EMPTY with safe fallback */
    uint32_t trans[16];
    for (uint32_t i = 0U; i < 16U; ++i) {
        trans[i] = 0x20FF0000U; /* alpha 0x20 < default min_alpha 128 */
    }
    EXPECT_EQ_I32(kira_palette_extract(trans, 4U, 4U, NULL, &pal),
                  KIRA_PALETTE_ERR_EMPTY, "all-transparent returns ERR_EMPTY");
    EXPECT_EQ_U32(pal.opaque_pixels, 0U, "zero opaque pixels counted");
    EXPECT_EQ_U32(pal.vibrant_accent, KIRA_PALETTE_DEFAULT_ACCENT,
                  "empty buffer still yields safe fallback accent");
    EXPECT_TRUE(pal.accent_contrast_x100 >= KIRA_PALETTE_WCAG_AA_NORMAL,
                "fallback accent still meets WCAG AA");
}

/* -------------------------------------------------------------------------
 * 8. Smooth Compositor Palette Transition (`kira_palette_lerp`)
 * ------------------------------------------------------------------------- */
static void test_palette_lerp_transition(void)
{
    uint32_t wall_a[16];
    uint32_t wall_b[16];
    for (uint32_t i = 0U; i < 16U; ++i) {
        wall_a[i] = 0xFF0A2463U; /* Deep royal blue */
        wall_b[i] = 0xFFFFD166U; /* Warm sunlit gold */
    }

    kira_palette_t pa, pb, mid;
    EXPECT_EQ_I32(kira_palette_extract(wall_a, 4U, 4U, NULL, &pa), KIRA_PALETTE_OK, "extract A");
    EXPECT_EQ_I32(kira_palette_extract(wall_b, 4U, 4U, NULL, &pb), KIRA_PALETTE_OK, "extract B");

    /* Endpoints match exactly */
    EXPECT_EQ_I32(kira_palette_lerp(&pa, &pb, 0U, &mid), KIRA_PALETTE_OK, "lerp t=0");
    EXPECT_EQ_U32(mid.vibrant_accent, pa.vibrant_accent, "t=0 equals from");

    EXPECT_EQ_I32(kira_palette_lerp(&pa, &pb, 255U, &mid), KIRA_PALETTE_OK, "lerp t=255");
    EXPECT_EQ_U32(mid.vibrant_accent, pb.vibrant_accent, "t=255 equals to");

    /* Every step across the crossfade preserves WCAG AA legibility on_accent */
    bool all_legible = true;
    for (uint32_t t = 0U; t <= 255U; t += 15U) {
        if (kira_palette_lerp(&pa, &pb, (uint8_t)t, &mid) != KIRA_PALETTE_OK ||
            mid.accent_contrast_x100 < KIRA_PALETTE_WCAG_AA_NORMAL ||
            mid.dark_surface_contrast_x100 < KIRA_PALETTE_WCAG_AAA_NORMAL ||
            mid.light_surface_contrast_x100 < KIRA_PALETTE_WCAG_AAA_NORMAL) {
            all_legible = false;
            break;
        }
    }
    EXPECT_TRUE(all_legible, "every crossfade step preserves WCAG AA/AAA legibility");
    EXPECT_EQ_I32(kira_palette_lerp(NULL, &pb, 128U, &mid), KIRA_PALETTE_ERR_ARGS,
                  "lerp NULL arg rejected");
}

int main(void)
{
    test_bucket_indexing();
    test_wcag_luminance_and_contrast();
    test_rgb_hsl_conversion();
    test_dark_wallpaper_with_vibrant_accent();
    test_sunset_gradient_wallpaper();
    test_monochrome_wallpaper();
    test_stride_sampling_and_edge_cases();
    test_palette_lerp_transition();

    printf("KiraOS v%s Adaptive Wallpaper Palette Tests: %d passed, %d failed\n",
           KIRA_PALETTE_VERSION, g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
