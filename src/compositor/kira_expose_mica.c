#include "kira_expose_mica.h"

#include <limits.h>

static int32_t expose_ceil_sqrt(size_t n)
{
    int32_t c = 1;
    while ((int64_t)c * (int64_t)c < (int64_t)n) {
        c++;
    }
    return c;
}

static uint32_t mica_rec709_luma_x1000(uint32_t r, uint32_t g, uint32_t b)
{
    uint64_t num = 2126ULL * (uint64_t)r
                 + 7152ULL * (uint64_t)g
                 +  722ULL * (uint64_t)b;
    uint32_t luma = (uint32_t)(num / 2550ULL);
    if (luma > 1000U) {
        luma = 1000U;
    }
    return luma;
}

static uint8_t clamp_u8(uint32_t v, uint8_t lo, uint8_t hi)
{
    if (v < (uint32_t)lo) {
        return lo;
    }
    if (v > (uint32_t)hi) {
        return hi;
    }
    return (uint8_t)v;
}

/*
 * Verify >= 4.5:1 WCAG AA contrast ratio using relative luminance in [0..1000]:
 *   CR = (L_light + 50) / (L_dark + 50) >= 4.5
 *   <=> 2 * (L_light + 50) >= 9 * (L_dark + 50)
 *
 * Dark surface pairs with white foreground text (L = 1000).
 * Light surface pairs with black foreground text (L = 0).
 */
static bool mica_check_wcag_aa(uint8_t r, uint8_t g, uint8_t b, bool dark_surface)
{
    uint32_t bg_luma = mica_rec709_luma_x1000(r, g, b);
    if (dark_surface) {
        return (2U * (1000U + 50U)) >= (9U * (bg_luma + 50U));
    }
    return (2U * (bg_luma + 50U)) >= (9U * (0U + 50U));
}

int kira_expose_pack_grid(int32_t vp_w, int32_t vp_h,
                          int32_t top_inset, int32_t bottom_inset,
                          int32_t gap, kira_expose_tile_t *tiles,
                          size_t count)
{
    if (vp_w <= 0 || vp_h <= 0 || tiles == NULL ||
        count == 0U || count > KIRA_EXPOSE_MAX_WINDOWS ||
        top_inset < 0 || bottom_inset < 0 || gap < 0) {
        return -1;
    }

    int64_t avail_h = (int64_t)vp_h - (int64_t)top_inset - (int64_t)bottom_inset;
    if (avail_h <= 0) {
        return -1;
    }

    int32_t cols = expose_ceil_sqrt(count);
    int32_t rows = (int32_t)(((int64_t)count + (int64_t)cols - 1) / (int64_t)cols);

    int64_t total_gap_x = (int64_t)(cols + 1) * (int64_t)gap;
    int64_t total_gap_y = (int64_t)(rows + 1) * (int64_t)gap;
    int64_t usable_w = (int64_t)vp_w - total_gap_x;
    int64_t usable_h = avail_h - total_gap_y;

    if (usable_w < (int64_t)cols || usable_h < (int64_t)rows) {
        return -1;
    }

    int64_t cell_w = usable_w / (int64_t)cols;
    int64_t cell_h = usable_h / (int64_t)rows;
    if (cell_w <= 0 || cell_h <= 0) {
        return -1;
    }

    int64_t grid_span_h = (int64_t)rows * cell_h + (int64_t)(rows - 1) * (int64_t)gap;
    int64_t grid_y0 = (int64_t)top_inset + (avail_h - grid_span_h) / 2;

    for (int32_t r = 0; r < rows; r++) {
        int32_t row_start = r * cols;
        int32_t row_items = (int32_t)count - row_start;
        if (row_items > cols) {
            row_items = cols;
        }

        int64_t row_span_w = (int64_t)row_items * cell_w
                           + (int64_t)(row_items - 1) * (int64_t)gap;
        int64_t row_x0 = ((int64_t)vp_w - row_span_w) / 2;
        int64_t cell_y = grid_y0 + (int64_t)r * (cell_h + (int64_t)gap);

        for (int32_t c = 0; c < row_items; c++) {
            size_t idx = (size_t)(row_start + c);
            int64_t cell_x = row_x0 + (int64_t)c * (cell_w + (int64_t)gap);

            int64_t sw = tiles[idx].src_w;
            int64_t sh = tiles[idx].src_h;
            if (sw <= 0 || sh <= 0) {
                sw = 16;
                sh = 10;
            }

            int64_t dst_w;
            int64_t dst_h;
            if (sw * cell_h >= sh * cell_w) {
                dst_w = cell_w;
                dst_h = (cell_w * sh) / sw;
            } else {
                dst_h = cell_h;
                dst_w = (cell_h * sw) / sh;
            }

            if (dst_w < 1) {
                dst_w = 1;
            }
            if (dst_h < 1) {
                dst_h = 1;
            }
            if (dst_w > cell_w) {
                dst_w = cell_w;
            }
            if (dst_h > cell_h) {
                dst_h = cell_h;
            }

            int64_t dst_x = cell_x + (cell_w - dst_w) / 2;
            int64_t dst_y = cell_y + (cell_h - dst_h) / 2;

            tiles[idx].dst_x = (int32_t)dst_x;
            tiles[idx].dst_y = (int32_t)dst_y;
            tiles[idx].dst_w = (int32_t)dst_w;
            tiles[idx].dst_h = (int32_t)dst_h;
        }
    }

    return 0;
}

int kira_mica_sample_oneshot(const uint8_t *rgb24, size_t pixel_count,
                             kira_mica_tint_t *out)
{
    if (rgb24 == NULL || pixel_count == 0U || out == NULL) {
        return -1;
    }

    size_t samples = pixel_count < KIRA_MICA_MAX_SAMPLES
                   ? pixel_count
                   : KIRA_MICA_MAX_SAMPLES;
    size_t stride = pixel_count / samples;
    size_t rem = pixel_count % samples;

    uint64_t sum_r = 0U;
    uint64_t sum_g = 0U;
    uint64_t sum_b = 0U;

    for (size_t s = 0U; s < samples; s++) {
        size_t px = s * stride + (s * rem) / samples;
        const uint8_t *p = rgb24 + (px * 3U);
        sum_r += (uint64_t)p[0];
        sum_g += (uint64_t)p[1];
        sum_b += (uint64_t)p[2];
    }

    uint32_t avg_r = (uint32_t)(sum_r / samples);
    uint32_t avg_g = (uint32_t)(sum_g / samples);
    uint32_t avg_b = (uint32_t)(sum_b / samples);

    uint64_t luma_num = 2126ULL * sum_r + 7152ULL * sum_g + 722ULL * sum_b;
    uint32_t luma_x1000 = (uint32_t)(luma_num / (2550ULL * (uint64_t)samples));
    if (luma_x1000 > 1000U) {
        luma_x1000 = 1000U;
    }

    bool dark_surface = (luma_x1000 < 500U);
    uint8_t tint_r;
    uint8_t tint_g;
    uint8_t tint_b;
    uint8_t tint_a;

    if (dark_surface) {
        /* Dark frosted glass base (22, 24, 28) with subtle 8% wallpaper bleed */
        tint_r = clamp_u8((22U * 92U + avg_r * 8U) / 100U, 16U, 42U);
        tint_g = clamp_u8((24U * 92U + avg_g * 8U) / 100U, 16U, 42U);
        tint_b = clamp_u8((28U * 92U + avg_b * 8U) / 100U, 16U, 42U);
        tint_a = 224U;
    } else {
        /* Light frosted glass base (238, 240, 244) with subtle 8% wallpaper bleed */
        tint_r = clamp_u8((238U * 92U + avg_r * 8U) / 100U, 224U, 248U);
        tint_g = clamp_u8((240U * 92U + avg_g * 8U) / 100U, 224U, 248U);
        tint_b = clamp_u8((244U * 92U + avg_b * 8U) / 100U, 224U, 248U);
        tint_a = 230U;
    }

    out->r = tint_r;
    out->g = tint_g;
    out->b = tint_b;
    out->alpha = tint_a;
    out->luma_x1000 = luma_x1000;
    out->dark_surface = dark_surface;
    out->wcag_aa_ok = mica_check_wcag_aa(tint_r, tint_g, tint_b, dark_surface);

    return 0;
}

static bool tiles_overlap(const kira_expose_tile_t *a, const kira_expose_tile_t *b)
{
    int64_t a_x1 = (int64_t)a->dst_x + (int64_t)a->dst_w;
    int64_t a_y1 = (int64_t)a->dst_y + (int64_t)a->dst_h;
    int64_t b_x1 = (int64_t)b->dst_x + (int64_t)b->dst_w;
    int64_t b_y1 = (int64_t)b->dst_y + (int64_t)b->dst_h;

    if (a_x1 <= (int64_t)b->dst_x || b_x1 <= (int64_t)a->dst_x) {
        return false;
    }
    if (a_y1 <= (int64_t)b->dst_y || b_y1 <= (int64_t)a->dst_y) {
        return false;
    }
    return true;
}

int kira_expose_mica_selftest(void)
{
    kira_expose_tile_t tiles[KIRA_EXPOSE_MAX_WINDOWS];

    /* 1. Reject invalid Exposé arguments */
    if (kira_expose_pack_grid(0, 1080, 32, 64, 16, tiles, 1U) == 0) {
        return -1;
    }
    if (kira_expose_pack_grid(1920, -1, 32, 64, 16, tiles, 1U) == 0) {
        return -2;
    }
    if (kira_expose_pack_grid(1920, 1080, 32, 64, 16, NULL, 1U) == 0) {
        return -3;
    }
    if (kira_expose_pack_grid(1920, 1080, 32, 64, 16, tiles, 0U) == 0) {
        return -4;
    }
    if (kira_expose_pack_grid(1920, 1080, 32, 64, 16, tiles, KIRA_EXPOSE_MAX_WINDOWS + 1U) == 0) {
        return -5;
    }
    if (kira_expose_pack_grid(1920, 100, 60, 40, 8, tiles, 1U) == 0) {
        return -6;
    }

    /* 2. Exhaustively verify packing for counts 1..16 */
    const int32_t vp_w = 1920;
    const int32_t vp_h = 1080;
    const int32_t top_inset = 32;
    const int32_t bottom_inset = 72;
    const int32_t gap = 24;

    static const int32_t sample_dims[8][2] = {
        { 1920, 1080 },
        { 1280,  800 },
        {  800, 1200 },
        { 1000, 1000 },
        { 2560, 1080 },
        {    0,    0 }, /* defaults to 16:10 */
        { -100,  500 }, /* defaults to 16:10 */
        {  640,  480 }
    };

    for (size_t count = 1U; count <= KIRA_EXPOSE_MAX_WINDOWS; count++) {
        for (size_t i = 0U; i < count; i++) {
            tiles[i].id = (uint32_t)(i + 1U);
            tiles[i].src_w = sample_dims[i % 8U][0];
            tiles[i].src_h = sample_dims[i % 8U][1];
            tiles[i].dst_x = 0;
            tiles[i].dst_y = 0;
            tiles[i].dst_w = 0;
            tiles[i].dst_h = 0;
        }

        if (kira_expose_pack_grid(vp_w, vp_h, top_inset, bottom_inset, gap,
                                  tiles, count) != 0) {
            return -10;
        }

        for (size_t i = 0U; i < count; i++) {
            if (tiles[i].dst_w <= 0 || tiles[i].dst_h <= 0) {
                return -11;
            }
            if (tiles[i].dst_x < 0 ||
                tiles[i].dst_x + tiles[i].dst_w > vp_w) {
                return -12;
            }
            if (tiles[i].dst_y < top_inset ||
                tiles[i].dst_y + tiles[i].dst_h > vp_h - bottom_inset) {
                return -13;
            }
            for (size_t j = i + 1U; j < count; j++) {
                if (tiles_overlap(&tiles[i], &tiles[j])) {
                    return -14;
                }
            }
        }
    }

    /* 3. Verify 16:10 default aspect ratio on <= 0 source dimensions */
    tiles[0].id = 1U;
    tiles[0].src_w = 0;
    tiles[0].src_h = -5;
    if (kira_expose_pack_grid(1000, 1000, 0, 0, 20, tiles, 1U) != 0) {
        return -15;
    }
    /* In 960x960 cell, 16:10 yields 960x600 */
    if (tiles[0].dst_w != 960 || tiles[0].dst_h != 600) {
        return -16;
    }

    /* 4. Verify Mica one-shot sampling & WCAG AA contrast */
    kira_mica_tint_t tint;
    uint8_t dark_px[3] = { 0U, 0U, 0U };
    uint8_t light_px[3] = { 255U, 255U, 255U };

    if (kira_mica_sample_oneshot(NULL, 1U, &tint) == 0) {
        return -20;
    }
    if (kira_mica_sample_oneshot(dark_px, 0U, &tint) == 0) {
        return -21;
    }
    if (kira_mica_sample_oneshot(dark_px, 1U, NULL) == 0) {
        return -22;
    }

    if (kira_mica_sample_oneshot(dark_px, 1U, &tint) != 0 ||
        tint.luma_x1000 != 0U || !tint.dark_surface || !tint.wcag_aa_ok) {
        return -23;
    }

    if (kira_mica_sample_oneshot(light_px, 1U, &tint) != 0 ||
        tint.luma_x1000 != 1000U || tint.dark_surface || !tint.wcag_aa_ok) {
        return -24;
    }

    /* Strided sampling over 256 pixels (> 64) */
    uint8_t wall[256 * 3];
    for (size_t i = 0U; i < 256U; i++) {
        wall[i * 3U + 0U] = 30U;
        wall[i * 3U + 1U] = 90U;
        wall[i * 3U + 2U] = 180U;
    }
    if (kira_mica_sample_oneshot(wall, 256U, &tint) != 0 ||
        !tint.dark_surface || !tint.wcag_aa_ok || tint.luma_x1000 > 500U) {
        return -25;
    }

    for (size_t i = 0U; i < 256U; i++) {
        wall[i * 3U + 0U] = 240U;
        wall[i * 3U + 1U] = 230U;
        wall[i * 3U + 2U] = 200U;
    }
    if (kira_mica_sample_oneshot(wall, 256U, &tint) != 0 ||
        tint.dark_surface || !tint.wcag_aa_ok || tint.luma_x1000 < 500U) {
        return -26;
    }

    return 0;
}
