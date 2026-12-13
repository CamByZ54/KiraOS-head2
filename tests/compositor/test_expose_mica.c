#include "kira_expose_mica.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int g_failures = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            g_failures++;                                                      \
        }                                                                      \
    } while (0)

static int64_t i64_abs(int64_t v)
{
    return v < 0 ? -v : v;
}

static bool rect_overlaps(const kira_expose_tile_t *a, const kira_expose_tile_t *b)
{
    int64_t ax0 = (int64_t)a->dst_x;
    int64_t ay0 = (int64_t)a->dst_y;
    int64_t ax1 = ax0 + (int64_t)a->dst_w;
    int64_t ay1 = ay0 + (int64_t)a->dst_h;

    int64_t bx0 = (int64_t)b->dst_x;
    int64_t by0 = (int64_t)b->dst_y;
    int64_t bx1 = bx0 + (int64_t)b->dst_w;
    int64_t by1 = by0 + (int64_t)b->dst_h;

    if (ax1 <= bx0 || bx1 <= ax0) {
        return false;
    }
    if (ay1 <= by0 || by1 <= ay0) {
        return false;
    }
    return true;
}

static bool rect_respects_gap(const kira_expose_tile_t *a,
                              const kira_expose_tile_t *b,
                              int32_t gap)
{
    int64_t g = (int64_t)gap;
    int64_t ax0 = (int64_t)a->dst_x;
    int64_t ay0 = (int64_t)a->dst_y;
    int64_t ax1 = ax0 + (int64_t)a->dst_w;
    int64_t ay1 = ay0 + (int64_t)a->dst_h;

    int64_t bx0 = (int64_t)b->dst_x;
    int64_t by0 = (int64_t)b->dst_y;
    int64_t bx1 = bx0 + (int64_t)b->dst_w;
    int64_t by1 = by0 + (int64_t)b->dst_h;

    return (ax1 + g <= bx0) || (bx1 + g <= ax0) ||
           (ay1 + g <= by0) || (by1 + g <= ay0);
}

static uint32_t compute_rec709_luma_x1000(uint8_t r, uint8_t g, uint8_t b)
{
    uint64_t num = 2126ULL * (uint64_t)r
                 + 7152ULL * (uint64_t)g
                 +  722ULL * (uint64_t)b;
    uint32_t luma = (uint32_t)(num / 2550ULL);
    return luma > 1000U ? 1000U : luma;
}

static bool verify_wcag_aa_contrast(const kira_mica_tint_t *tint)
{
    uint32_t bg = compute_rec709_luma_x1000(tint->r, tint->g, tint->b);
    if (tint->dark_surface) {
        /* White text (1000) over dark tint: (1000 + 50) / (bg + 50) >= 4.5 */
        return (2U * (1000U + 50U)) >= (9U * (bg + 50U));
    }
    /* Black text (0) over light tint: (bg + 50) / (0 + 50) >= 4.5 */
    return (2U * (bg + 50U)) >= (9U * (0U + 50U));
}

static void test_expose_grid_packing(void)
{
    const int32_t vp_w = 1920;
    const int32_t vp_h = 1080;
    const int32_t top_inset = 32;
    const int32_t bottom_inset = 76;
    const int32_t gap = 20;

    static const size_t counts[] = { 1U, 2U, 4U, 6U, 9U, 16U };
    static const int32_t aspects[][2] = {
        { 1920, 1080 }, /* 16:9 */
        { 1280,  800 }, /* 16:10 */
        { 1024,  768 }, /* 4:3 */
        {  800, 1200 }, /* 2:3 portrait */
        { 1000, 1000 }, /* 1:1 square */
        { 2560, 1080 }, /* 21:9 ultrawide */
        {    0,    0 }, /* fallback 16:10 */
        {  640,  480 }  /* 4:3 */
    };
    const size_t num_aspects = sizeof(aspects) / sizeof(aspects[0]);

    for (size_t ci = 0U; ci < sizeof(counts) / sizeof(counts[0]); ci++) {
        size_t count = counts[ci];
        kira_expose_tile_t tiles[KIRA_EXPOSE_MAX_WINDOWS];

        for (size_t i = 0U; i < count; i++) {
            tiles[i].id = (uint32_t)(100U + i);
            tiles[i].src_w = aspects[i % num_aspects][0];
            tiles[i].src_h = aspects[i % num_aspects][1];
            tiles[i].dst_x = -1;
            tiles[i].dst_y = -1;
            tiles[i].dst_w = -1;
            tiles[i].dst_h = -1;
        }

        int rc = kira_expose_pack_grid(vp_w, vp_h, top_inset, bottom_inset, gap,
                                       tiles, count);
        EXPECT(rc == 0, "kira_expose_pack_grid succeeds for valid count on 1920x1080");

        for (size_t i = 0U; i < count; i++) {
            const kira_expose_tile_t *t = &tiles[i];

            /* Tile ID preserved */
            EXPECT(t->id == (uint32_t)(100U + i), "tile id preserved");

            /* Positive dimensions */
            EXPECT(t->dst_w > 0 && t->dst_h > 0, "tile dimensions strictly positive");

            /* Strict viewport and inset bounds (including outer gap margin) */
            EXPECT(t->dst_x >= gap, "tile left edge >= gap");
            EXPECT(t->dst_x + t->dst_w <= vp_w - gap, "tile right edge <= vp_w - gap");
            EXPECT(t->dst_y >= top_inset + gap, "tile top edge >= top_inset + gap");
            EXPECT(t->dst_y + t->dst_h <= vp_h - bottom_inset - gap,
                   "tile bottom edge <= vp_h - bottom_inset - gap");

            /* Aspect ratio preservation within 1-pixel integer floor tolerance */
            int64_t eff_sw = t->src_w;
            int64_t eff_sh = t->src_h;
            if (eff_sw <= 0 || eff_sh <= 0) {
                eff_sw = 16;
                eff_sh = 10;
            }
            int64_t cross_err = i64_abs((int64_t)t->dst_w * eff_sh -
                                        (int64_t)t->dst_h * eff_sw);
            int64_t max_side = eff_sw > eff_sh ? eff_sw : eff_sh;
            EXPECT(cross_err <= max_side,
                   "tile preserves source aspect ratio within 1px rounding");

            /* Zero pairwise overlap and minimum gap separation */
            for (size_t j = i + 1U; j < count; j++) {
                EXPECT(!rect_overlaps(t, &tiles[j]),
                       "zero pairwise overlap between packed tiles");
                EXPECT(rect_respects_gap(t, &tiles[j], gap),
                       "pairwise separation respects grid gap");
            }
        }
    }
}

static void test_invalid_inputs(void)
{
    kira_expose_tile_t tiles[KIRA_EXPOSE_MAX_WINDOWS + 1U];
    for (size_t i = 0U; i < KIRA_EXPOSE_MAX_WINDOWS + 1U; i++) {
        tiles[i].id = (uint32_t)(i + 1U);
        tiles[i].src_w = 1280;
        tiles[i].src_h = 720;
        tiles[i].dst_x = 0;
        tiles[i].dst_y = 0;
        tiles[i].dst_w = 0;
        tiles[i].dst_h = 0;
    }

    /* Required invalid Exposé cases */
    EXPECT(kira_expose_pack_grid(1920, 1080, 32, 76, 20, tiles, 0U) == -1,
           "count=0 returns -1");
    EXPECT(kira_expose_pack_grid(1920, 1080, 32, 76, 20, tiles, 17U) == -1,
           "count=17 (> KIRA_EXPOSE_MAX_WINDOWS) returns -1");
    EXPECT(kira_expose_pack_grid(0, 1080, 32, 76, 20, tiles, 4U) == -1,
           "vp_w=0 returns -1");
    EXPECT(kira_expose_pack_grid(1920, 1080, 32, 76, 20, NULL, 4U) == -1,
           "tiles=NULL returns -1");

    /* Additional boundary invalid Exposé cases */
    EXPECT(kira_expose_pack_grid(-1920, 1080, 32, 76, 20, tiles, 1U) == -1,
           "negative vp_w returns -1");
    EXPECT(kira_expose_pack_grid(1920, 0, 32, 76, 20, tiles, 1U) == -1,
           "vp_h=0 returns -1");
    EXPECT(kira_expose_pack_grid(1920, 1080, -1, 76, 20, tiles, 1U) == -1,
           "negative top_inset returns -1");
    EXPECT(kira_expose_pack_grid(1920, 1080, 32, -1, 20, tiles, 1U) == -1,
           "negative bottom_inset returns -1");
    EXPECT(kira_expose_pack_grid(1920, 1080, 32, 76, -1, tiles, 1U) == -1,
           "negative gap returns -1");
    EXPECT(kira_expose_pack_grid(1920, 108, 32, 76, 20, tiles, 1U) == -1,
           "insets exhausting viewport height returns -1");
    EXPECT(kira_expose_pack_grid(60, 1080, 32, 76, 30, tiles, 1U) == -1,
           "gap exhausting viewport width returns -1");

    /* Invalid Mica sampler inputs */
    uint8_t dummy_px[3] = { 128U, 128U, 128U };
    kira_mica_tint_t tint;
    EXPECT(kira_mica_sample_oneshot(NULL, 1U, &tint) == -1,
           "mica rgb24=NULL returns -1");
    EXPECT(kira_mica_sample_oneshot(dummy_px, 0U, &tint) == -1,
           "mica pixel_count=0 returns -1");
    EXPECT(kira_mica_sample_oneshot(dummy_px, 1U, NULL) == -1,
           "mica out=NULL returns -1");
}

static void fill_solid_rgb24(uint8_t *buf, size_t pixel_count,
                             uint8_t r, uint8_t g, uint8_t b)
{
    for (size_t i = 0U; i < pixel_count; i++) {
        buf[i * 3U + 0U] = r;
        buf[i * 3U + 1U] = g;
        buf[i * 3U + 2U] = b;
    }
}

static void test_mica_oneshot_sampling(void)
{
    enum { WALL_PIXELS = 256 };
    uint8_t wall[WALL_PIXELS * 3];
    kira_mica_tint_t tint;

    /* 1. Dark wallpaper: #0A0F1E (10, 15, 30) */
    fill_solid_rgb24(wall, WALL_PIXELS, 0x0AU, 0x0FU, 0x1EU);
    EXPECT(kira_mica_sample_oneshot(wall, WALL_PIXELS, &tint) == 0,
           "dark #0A0F1E mica sample succeeds");
    uint32_t expected_dark_luma = compute_rec709_luma_x1000(0x0AU, 0x0FU, 0x1EU);
    EXPECT(tint.luma_x1000 == expected_dark_luma,
           "dark #0A0F1E luma_x1000 matches Rec.709 (58)");
    EXPECT(tint.luma_x1000 < 100U, "dark #0A0F1E luma_x1000 < 100");
    EXPECT(tint.dark_surface == true, "dark #0A0F1E selects dark_surface");
    EXPECT(tint.wcag_aa_ok == true, "dark #0A0F1E reports wcag_aa_ok");
    EXPECT(verify_wcag_aa_contrast(&tint),
           "dark #0A0F1E tint satisfies >= 4.5:1 WCAG AA contrast");

    /* 2. Light wallpaper: #F0F4FA (240, 244, 250) */
    fill_solid_rgb24(wall, WALL_PIXELS, 0xF0U, 0xF4U, 0xFAU);
    EXPECT(kira_mica_sample_oneshot(wall, WALL_PIXELS, &tint) == 0,
           "light #F0F4FA mica sample succeeds");
    uint32_t expected_light_luma = compute_rec709_luma_x1000(0xF0U, 0xF4U, 0xFAU);
    EXPECT(tint.luma_x1000 == expected_light_luma,
           "light #F0F4FA luma_x1000 matches Rec.709 (955)");
    EXPECT(tint.luma_x1000 > 900U, "light #F0F4FA luma_x1000 > 900");
    EXPECT(tint.dark_surface == false, "light #F0F4FA selects light surface");
    EXPECT(tint.wcag_aa_ok == true, "light #F0F4FA reports wcag_aa_ok");
    EXPECT(verify_wcag_aa_contrast(&tint),
           "light #F0F4FA tint satisfies >= 4.5:1 WCAG AA contrast");

    /* 3a. Mid-tone aurora wallpaper (4 horizontal bands, dark-leaning luma=467) */
    static const uint8_t aurora_dark[4][3] = {
        {  40U, 112U, 138U }, /* deep boreal teal */
        {  60U, 168U, 150U }, /* aurora emerald */
        { 104U, 100U, 180U }, /* aurora violet */
        {  64U, 144U, 160U }  /* cyan mist */
    };
    for (size_t i = 0U; i < WALL_PIXELS; i++) {
        const uint8_t *c = aurora_dark[i / 64U];
        wall[i * 3U + 0U] = c[0];
        wall[i * 3U + 1U] = c[1];
        wall[i * 3U + 2U] = c[2];
    }
    EXPECT(kira_mica_sample_oneshot(wall, WALL_PIXELS, &tint) == 0,
           "mid-tone dark-leaning aurora mica sample succeeds");
    EXPECT(tint.luma_x1000 == 467U,
           "dark-leaning aurora luma_x1000 equals 467 across 4 banded hues");
    EXPECT(tint.dark_surface == true,
           "dark-leaning aurora selects dark_surface");
    EXPECT(tint.wcag_aa_ok == true,
           "dark-leaning aurora reports wcag_aa_ok");
    EXPECT(verify_wcag_aa_contrast(&tint),
           "dark-leaning aurora tint satisfies >= 4.5:1 WCAG AA contrast");

    /* 3b. Mid-tone aurora wallpaper (4 horizontal bands, light-leaning luma=631) */
    static const uint8_t aurora_light[4][3] = {
        { 104U, 164U, 182U }, /* bright teal */
        { 120U, 196U, 174U }, /* bright mint */
        { 148U, 140U, 212U }, /* soft lavender */
        { 126U, 176U, 192U }  /* ice cyan */
    };
    for (size_t i = 0U; i < WALL_PIXELS; i++) {
        const uint8_t *c = aurora_light[i / 64U];
        wall[i * 3U + 0U] = c[0];
        wall[i * 3U + 1U] = c[1];
        wall[i * 3U + 2U] = c[2];
    }
    EXPECT(kira_mica_sample_oneshot(wall, WALL_PIXELS, &tint) == 0,
           "mid-tone light-leaning aurora mica sample succeeds");
    EXPECT(tint.luma_x1000 == 631U,
           "light-leaning aurora luma_x1000 equals 631 across 4 banded hues");
    EXPECT(tint.dark_surface == false,
           "light-leaning aurora selects light surface");
    EXPECT(tint.wcag_aa_ok == true,
           "light-leaning aurora reports wcag_aa_ok");
    EXPECT(verify_wcag_aa_contrast(&tint),
           "light-leaning aurora tint satisfies >= 4.5:1 WCAG AA contrast");
}

static void test_selftest(void)
{
    EXPECT(kira_expose_mica_selftest() == 0, "kira_expose_mica_selftest() == 0");
}

int main(void)
{
    test_expose_grid_packing();
    test_invalid_inputs();
    test_mica_oneshot_sampling();
    test_selftest();

    if (g_failures > 0) {
        fprintf(stderr, "test_expose_mica: %d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }

    printf("test_expose_mica: ALL PASSED\n");
    return EXIT_SUCCESS;
}
