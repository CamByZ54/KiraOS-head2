/*
 * KiraOS v2.0.0 — Fast Integer Separable ARGB32 Glass Blur Engine
 *
 * Pure C11, 100% self-contained (zero external libraries, zero -lm dependency).
 */

#include "kira_blur.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal Integer Math Helpers
 * ========================================================================= */

/*
 * Exact fixed-point reciprocal for window size W = 2*r + 1 (r <= 256 -> W <= 513).
 * For any sum S in [0, 255 * W], ((uint64_t)(S + r) * recip) >> 32 is
 * mathematically bit-identical to (S + r) / W with zero division instructions
 * in the hot pixel loops.
 */
static inline uint64_t blur_make_recip(int32_t radius)
{
    uint64_t w = (uint64_t)(2 * radius + 1);
    return (((uint64_t)1U << 32) + w - 1U) / w;
}

static inline uint32_t blur_div_round(uint32_t sum, uint32_t half, uint64_t recip)
{
    return (uint32_t)(((uint64_t)(sum + half) * recip) >> 32);
}

static inline uint32_t blur_pack(uint32_t a, uint32_t r, uint32_t g, uint32_t b)
{
    return ((a & 0xFFU) << 24) |
           ((r & 0xFFU) << 16) |
           ((g & 0xFFU) <<  8) |
           ( b & 0xFFU);
}

static uint32_t blur_isqrt64(uint64_t n)
{
    if (n == 0U) {
        return 0U;
    }
    uint64_t x = n;
    uint64_t y = (x + 1U) >> 1;
    while (y < x) {
        x = y;
        y = (x + n / x) >> 1;
    }
    return (uint32_t)x;
}

static inline uint32_t blur_blend_over(uint32_t dst, uint32_t src)
{
    uint32_t sa = (src >> 24) & 0xFFU;
    if (sa == 0U) {
        return dst;
    }
    if (sa == 255U) {
        return src;
    }

    uint32_t inv_a = 255U - sa;
    uint32_t da = (dst >> 24) & 0xFFU;
    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >>  8) & 0xFFU;
    uint32_t db =  dst        & 0xFFU;

    uint32_t sr = (src >> 16) & 0xFFU;
    uint32_t sg = (src >>  8) & 0xFFU;
    uint32_t sb =  src        & 0xFFU;

    uint32_t oa = sa + ((da * inv_a + 127U) / 255U);
    uint32_t or_ = (dr * inv_a + sr * sa + 127U) / 255U;
    uint32_t og = (dg * inv_a + sg * sa + 127U) / 255U;
    uint32_t ob = (db * inv_a + sb * sa + 127U) / 255U;

    return blur_pack(oa, or_, og, ob);
}

/* =========================================================================
 * Validation & Clipping
 * ========================================================================= */

static bool blur_validate_fb(const kira_blur_fb_t *fb, int32_t *out_stride)
{
    if (!fb || !fb->pixels || fb->width <= 0 || fb->height <= 0) {
        return false;
    }
    int32_t stride = (fb->stride == 0) ? fb->width : fb->stride;
    if (stride < fb->width) {
        return false;
    }
    *out_stride = stride;
    return true;
}

const char *kira_blur_status_str(kira_blur_status_t status)
{
    switch (status) {
        case KIRA_BLUR_OK:              return "OK";
        case KIRA_BLUR_ERR_INVALID_ARG: return "INVALID_ARG";
        case KIRA_BLUR_ERR_RANGE:       return "OUT_OF_RANGE";
        case KIRA_BLUR_ERR_NOMEM:       return "OUT_OF_MEMORY";
        default:                        return "UNKNOWN";
    }
}

kira_blur_params_t kira_blur_params_default(int32_t radius)
{
    kira_blur_params_t p;
    p.radius         = radius;
    p.passes         = KIRA_BLUR_DEFAULT_PASSES;
    p.edge_mode      = KIRA_BLUR_EDGE_CLAMP;
    p.preserve_alpha = false;
    return p;
}

bool kira_blur_clip_rect(kira_blur_rect_t  region,
                         int32_t           fb_width,
                         int32_t           fb_height,
                         kira_blur_rect_t *out_clipped)
{
    if (fb_width <= 0 || fb_height <= 0 || region.w <= 0 || region.h <= 0) {
        if (out_clipped) {
            out_clipped->x = 0;
            out_clipped->y = 0;
            out_clipped->w = 0;
            out_clipped->h = 0;
        }
        return false;
    }

    int64_t x0 = (int64_t)region.x;
    int64_t y0 = (int64_t)region.y;
    int64_t x1 = x0 + (int64_t)region.w;
    int64_t y1 = y0 + (int64_t)region.h;

    if (x0 < 0) { x0 = 0; }
    if (y0 < 0) { y0 = 0; }
    if (x1 > (int64_t)fb_width)  { x1 = (int64_t)fb_width; }
    if (y1 > (int64_t)fb_height) { y1 = (int64_t)fb_height; }

    if (x0 >= x1 || y0 >= y1) {
        if (out_clipped) {
            out_clipped->x = 0;
            out_clipped->y = 0;
            out_clipped->w = 0;
            out_clipped->h = 0;
        }
        return false;
    }

    if (out_clipped) {
        out_clipped->x = (int32_t)x0;
        out_clipped->y = (int32_t)y0;
        out_clipped->w = (int32_t)(x1 - x0);
        out_clipped->h = (int32_t)(y1 - y0);
    }
    return true;
}

/* =========================================================================
 * Scratch Workspace Management
 * ========================================================================= */

void kira_blur_scratch_init(kira_blur_scratch_t *scratch)
{
    if (!scratch) {
        return;
    }
    scratch->buf_a     = NULL;
    scratch->buf_b     = NULL;
    scratch->col_sums  = NULL;
    scratch->pixel_cap = 0U;
    scratch->width_cap = 0U;
}

void kira_blur_scratch_free(kira_blur_scratch_t *scratch)
{
    if (!scratch) {
        return;
    }
    free(scratch->buf_a);
    free(scratch->buf_b);
    free(scratch->col_sums);
    kira_blur_scratch_init(scratch);
}

kira_blur_status_t kira_blur_scratch_reserve(kira_blur_scratch_t *scratch,
                                             int32_t              width,
                                             int32_t              height)
{
    if (!scratch || width <= 0 || height <= 0) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }

    uint64_t pixels64 = (uint64_t)width * (uint64_t)height;
    if (pixels64 > SIZE_MAX / sizeof(uint32_t)) {
        return KIRA_BLUR_ERR_NOMEM;
    }
    size_t need_pixels = (size_t)pixels64;
    size_t need_width  = (size_t)width;

    if (need_pixels > scratch->pixel_cap) {
        uint32_t *new_a = (uint32_t *)malloc(need_pixels * sizeof(uint32_t));
        uint32_t *new_b = (uint32_t *)malloc(need_pixels * sizeof(uint32_t));
        if (!new_a || !new_b) {
            free(new_a);
            free(new_b);
            return KIRA_BLUR_ERR_NOMEM;
        }
        free(scratch->buf_a);
        free(scratch->buf_b);
        scratch->buf_a     = new_a;
        scratch->buf_b     = new_b;
        scratch->pixel_cap = need_pixels;
    }

    if (need_width > scratch->width_cap) {
        if (need_width > SIZE_MAX / (4U * sizeof(uint32_t))) {
            return KIRA_BLUR_ERR_NOMEM;
        }
        uint32_t *new_sums = (uint32_t *)malloc(need_width * 4U * sizeof(uint32_t));
        if (!new_sums) {
            return KIRA_BLUR_ERR_NOMEM;
        }
        free(scratch->col_sums);
        scratch->col_sums  = new_sums;
        scratch->width_cap = need_width;
    }

    return KIRA_BLUR_OK;
}

/* =========================================================================
 * Integer Gaussian-to-Box Radii Decomposition (Kovesi, zero -lm)
 * ========================================================================= */

kira_blur_status_t kira_blur_gaussian_radii(int32_t  sigma_x16,
                                            int32_t  passes,
                                            int32_t *out_radii)
{
    if (!out_radii) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }
    if (sigma_x16 < 0 || passes < 1 || passes > KIRA_BLUR_MAX_PASSES) {
        return KIRA_BLUR_ERR_RANGE;
    }
    if (sigma_x16 == 0) {
        for (int32_t i = 0; i < passes; i++) {
            out_radii[i] = 0;
        }
        return KIRA_BLUR_OK;
    }

    uint64_t s = (uint64_t)sigma_x16;
    uint64_t n = (uint64_t)passes;

    /* w_ideal^2 = (12 * sigma^2 / n) + 1, with sigma = s / 16 -> 12/256 = 3/64 */
    uint64_t w_sq = (3U * s * s) / (64U * n) + 1U;
    int32_t  wl   = (int32_t)blur_isqrt64(w_sq);
    if ((wl & 1) == 0 && wl > 1) {
        wl--;
    }
    if (wl < 1) {
        wl = 1;
    }
    int32_t wu = wl + 2;

    /*
     * m = round((12*sigma^2 - n*wl^2 - 4*n*wl - 3*n) / (-4*wl - 4))
     * Scale numerator and denominator by 64:
     *   num = 64 * (n*wl^2 + 4*n*wl + 3*n) - 3*s^2
     *   den = 64 * (4*wl + 4) = 256 * (wl + 1)
     */
    int64_t term = (int64_t)n * ((int64_t)wl * (int64_t)wl + 4 * (int64_t)wl + 3);
    int64_t num  = 64 * term - 3 * (int64_t)(s * s);
    int64_t den  = 256 * ((int64_t)wl + 1);
    int64_t m    = (num >= 0) ? ((num + den / 2) / den) : -((-num + den / 2) / den);

    if (m < 0) {
        m = 0;
    } else if (m > (int64_t)passes) {
        m = (int64_t)passes;
    }

    int32_t rl = (wl - 1) / 2;
    int32_t ru = (wu - 1) / 2;
    if (rl > KIRA_BLUR_MAX_RADIUS) { rl = KIRA_BLUR_MAX_RADIUS; }
    if (ru > KIRA_BLUR_MAX_RADIUS) { ru = KIRA_BLUR_MAX_RADIUS; }

    for (int32_t i = 0; i < passes; i++) {
        out_radii[i] = (i < (int32_t)m) ? rl : ru;
    }
    return KIRA_BLUR_OK;
}

/* =========================================================================
 * O(1)-Per-Pixel Separable Sliding-Window Passes
 * ========================================================================= */

static void blur_pass_horizontal(const uint32_t *src,
                                 uint32_t       *dst,
                                 int32_t         w,
                                 int32_t         h,
                                 int32_t         r)
{
    const uint32_t half  = (uint32_t)r;
    const uint64_t recip = blur_make_recip(r);

    for (int32_t y = 0; y < h; y++) {
        const uint32_t *srow = src + (size_t)y * (size_t)w;
        uint32_t       *drow = dst + (size_t)y * (size_t)w;

        uint32_t first = srow[0];
        uint32_t sa = ((uint32_t)r + 1U) * ((first >> 24) & 0xFFU);
        uint32_t sr = ((uint32_t)r + 1U) * ((first >> 16) & 0xFFU);
        uint32_t sg = ((uint32_t)r + 1U) * ((first >>  8) & 0xFFU);
        uint32_t sb = ((uint32_t)r + 1U) * ( first        & 0xFFU);

        for (int32_t k = 1; k <= r; k++) {
            int32_t  idx = (k < w) ? k : (w - 1);
            uint32_t px  = srow[idx];
            sa += (px >> 24) & 0xFFU;
            sr += (px >> 16) & 0xFFU;
            sg += (px >>  8) & 0xFFU;
            sb +=  px        & 0xFFU;
        }

        if (w > 2 * r + 1) {
            int32_t x = 0;
            /* Left border: outgoing pixel clamped to 0 */
            for (; x < r; x++) {
                drow[x] = blur_pack(blur_div_round(sa, half, recip),
                                    blur_div_round(sr, half, recip),
                                    blur_div_round(sg, half, recip),
                                    blur_div_round(sb, half, recip));
                uint32_t pin = srow[x + r + 1];
                sa += ((pin >> 24) & 0xFFU) - ((first >> 24) & 0xFFU);
                sr += ((pin >> 16) & 0xFFU) - ((first >> 16) & 0xFFU);
                sg += ((pin >>  8) & 0xFFU) - ((first >>  8) & 0xFFU);
                sb += ( pin        & 0xFFU) - ( first        & 0xFFU);
            }
            /* Fast branchless interior */
            int32_t mid_end = w - r - 1;
            for (; x < mid_end; x++) {
                drow[x] = blur_pack(blur_div_round(sa, half, recip),
                                    blur_div_round(sr, half, recip),
                                    blur_div_round(sg, half, recip),
                                    blur_div_round(sb, half, recip));
                uint32_t pin  = srow[x + r + 1];
                uint32_t pout = srow[x - r];
                sa += ((pin >> 24) & 0xFFU) - ((pout >> 24) & 0xFFU);
                sr += ((pin >> 16) & 0xFFU) - ((pout >> 16) & 0xFFU);
                sg += ((pin >>  8) & 0xFFU) - ((pout >>  8) & 0xFFU);
                sb += ( pin        & 0xFFU) - ( pout        & 0xFFU);
            }
            /* Right border: incoming pixel clamped to w - 1 */
            uint32_t last = srow[w - 1];
            for (; x < w; x++) {
                drow[x] = blur_pack(blur_div_round(sa, half, recip),
                                    blur_div_round(sr, half, recip),
                                    blur_div_round(sg, half, recip),
                                    blur_div_round(sb, half, recip));
                if (x + 1 < w) {
                    uint32_t pout = srow[x - r];
                    sa += ((last >> 24) & 0xFFU) - ((pout >> 24) & 0xFFU);
                    sr += ((last >> 16) & 0xFFU) - ((pout >> 16) & 0xFFU);
                    sg += ((last >>  8) & 0xFFU) - ((pout >>  8) & 0xFFU);
                    sb += ( last        & 0xFFU) - ( pout        & 0xFFU);
                }
            }
        } else {
            /* Narrow region where w <= 2*r + 1 */
            for (int32_t x = 0; x < w; x++) {
                drow[x] = blur_pack(blur_div_round(sa, half, recip),
                                    blur_div_round(sr, half, recip),
                                    blur_div_round(sg, half, recip),
                                    blur_div_round(sb, half, recip));
                if (x + 1 < w) {
                    int32_t  out_i = (x - r < 0) ? 0 : (x - r);
                    int32_t  in_i  = (x + r + 1 >= w) ? (w - 1) : (x + r + 1);
                    uint32_t pin   = srow[in_i];
                    uint32_t pout  = srow[out_i];
                    sa += ((pin >> 24) & 0xFFU) - ((pout >> 24) & 0xFFU);
                    sr += ((pin >> 16) & 0xFFU) - ((pout >> 16) & 0xFFU);
                    sg += ((pin >>  8) & 0xFFU) - ((pout >>  8) & 0xFFU);
                    sb += ( pin        & 0xFFU) - ( pout        & 0xFFU);
                }
            }
        }
    }
}

/*
 * Row-major vertical sliding-window pass: iterates rows sequentially so every
 * memory access is unit-stride contiguous.
 */
static void blur_pass_vertical(const uint32_t *src,
                               uint32_t       *dst,
                               uint32_t       *col_sums,
                               int32_t         w,
                               int32_t         h,
                               int32_t         r)
{
    const uint32_t half  = (uint32_t)r;
    const uint64_t recip = blur_make_recip(r);

    uint32_t *sum_a = col_sums;
    uint32_t *sum_r = sum_a + (size_t)w;
    uint32_t *sum_g = sum_r + (size_t)w;
    uint32_t *sum_b = sum_g + (size_t)w;

    const uint32_t *row0 = src;
    for (int32_t x = 0; x < w; x++) {
        uint32_t px = row0[x];
        sum_a[x] = ((uint32_t)r + 1U) * ((px >> 24) & 0xFFU);
        sum_r[x] = ((uint32_t)r + 1U) * ((px >> 16) & 0xFFU);
        sum_g[x] = ((uint32_t)r + 1U) * ((px >>  8) & 0xFFU);
        sum_b[x] = ((uint32_t)r + 1U) * ( px        & 0xFFU);
    }

    for (int32_t k = 1; k <= r; k++) {
        int32_t         ry  = (k < h) ? k : (h - 1);
        const uint32_t *row = src + (size_t)ry * (size_t)w;
        for (int32_t x = 0; x < w; x++) {
            uint32_t px = row[x];
            sum_a[x] += (px >> 24) & 0xFFU;
            sum_r[x] += (px >> 16) & 0xFFU;
            sum_g[x] += (px >>  8) & 0xFFU;
            sum_b[x] +=  px        & 0xFFU;
        }
    }

    for (int32_t y = 0; y < h; y++) {
        uint32_t *drow = dst + (size_t)y * (size_t)w;
        for (int32_t x = 0; x < w; x++) {
            drow[x] = blur_pack(blur_div_round(sum_a[x], half, recip),
                                blur_div_round(sum_r[x], half, recip),
                                blur_div_round(sum_g[x], half, recip),
                                blur_div_round(sum_b[x], half, recip));
        }

        if (y + 1 < h) {
            int32_t         out_y   = (y - r < 0) ? 0 : (y - r);
            int32_t         in_y    = (y + r + 1 >= h) ? (h - 1) : (y + r + 1);
            const uint32_t *out_row = src + (size_t)out_y * (size_t)w;
            const uint32_t *in_row  = src + (size_t)in_y  * (size_t)w;
            for (int32_t x = 0; x < w; x++) {
                uint32_t pin  = in_row[x];
                uint32_t pout = out_row[x];
                sum_a[x] += ((pin >> 24) & 0xFFU) - ((pout >> 24) & 0xFFU);
                sum_r[x] += ((pin >> 16) & 0xFFU) - ((pout >> 16) & 0xFFU);
                sum_g[x] += ((pin >>  8) & 0xFFU) - ((pout >>  8) & 0xFFU);
                sum_b[x] += ( pin        & 0xFFU) - ( pout        & 0xFFU);
            }
        }
    }
}

/* =========================================================================
 * Public Blur & Glassmorphic API
 * ========================================================================= */

kira_blur_status_t kira_blur_region_radii(kira_blur_fb_t      *fb,
                                          kira_blur_rect_t     region,
                                          const int32_t       *radii,
                                          int32_t              passes,
                                          kira_blur_edge_t     edge_mode,
                                          bool                 preserve_alpha,
                                          kira_blur_scratch_t *scratch)
{
    int32_t stride = 0;
    if (!blur_validate_fb(fb, &stride)) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }
    if (passes < 0 || passes > KIRA_BLUR_MAX_PASSES) {
        return KIRA_BLUR_ERR_RANGE;
    }
    if (edge_mode != KIRA_BLUR_EDGE_CLAMP && edge_mode != KIRA_BLUR_EDGE_SAMPLE_FB) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }
    if (passes == 0) {
        return KIRA_BLUR_OK;
    }
    if (!radii) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }

    int32_t total_radius = 0;
    for (int32_t i = 0; i < passes; i++) {
        if (radii[i] < 0 || radii[i] > KIRA_BLUR_MAX_RADIUS) {
            return KIRA_BLUR_ERR_RANGE;
        }
        total_radius += radii[i];
    }
    if (total_radius == 0) {
        return KIRA_BLUR_OK;
    }

    kira_blur_rect_t clip;
    if (!kira_blur_clip_rect(region, fb->width, fb->height, &clip)) {
        return KIRA_BLUR_OK;
    }

    /* Determine working rectangle (expanded by halo when sampling surrounding FB) */
    kira_blur_rect_t work = clip;
    if (edge_mode == KIRA_BLUR_EDGE_SAMPLE_FB) {
        int64_t wx0 = (int64_t)clip.x - (int64_t)total_radius;
        int64_t wy0 = (int64_t)clip.y - (int64_t)total_radius;
        int64_t wx1 = (int64_t)clip.x + (int64_t)clip.w + (int64_t)total_radius;
        int64_t wy1 = (int64_t)clip.y + (int64_t)clip.h + (int64_t)total_radius;

        if (wx0 < 0) { wx0 = 0; }
        if (wy0 < 0) { wy0 = 0; }
        if (wx1 > (int64_t)fb->width)  { wx1 = (int64_t)fb->width; }
        if (wy1 > (int64_t)fb->height) { wy1 = (int64_t)fb->height; }

        work.x = (int32_t)wx0;
        work.y = (int32_t)wy0;
        work.w = (int32_t)(wx1 - wx0);
        work.h = (int32_t)(wy1 - wy0);
    }

    kira_blur_scratch_t  local_scratch;
    kira_blur_scratch_t *ws = scratch;
    if (!ws) {
        kira_blur_scratch_init(&local_scratch);
        ws = &local_scratch;
    }

    kira_blur_status_t st = kira_blur_scratch_reserve(ws, work.w, work.h);
    if (st != KIRA_BLUR_OK) {
        if (!scratch) {
            kira_blur_scratch_free(&local_scratch);
        }
        return st;
    }

    /* Copy working rectangle into contiguous buf_a */
    for (int32_t y = 0; y < work.h; y++) {
        const uint32_t *src_row = fb->pixels + (size_t)(work.y + y) * (size_t)stride + (size_t)work.x;
        uint32_t       *dst_row = ws->buf_a  + (size_t)y * (size_t)work.w;
        memcpy(dst_row, src_row, (size_t)work.w * sizeof(uint32_t));
    }

    /* Execute separable H -> V passes (buf_a -> buf_b -> buf_a) */
    for (int32_t p = 0; p < passes; p++) {
        int32_t r = radii[p];
        if (r == 0) {
            continue;
        }
        blur_pass_horizontal(ws->buf_a, ws->buf_b, work.w, work.h, r);
        blur_pass_vertical(ws->buf_b, ws->buf_a, ws->col_sums, work.w, work.h, r);
    }

    /* Write back strictly the clipped target rectangle into framebuffer */
    int32_t off_x = clip.x - work.x;
    int32_t off_y = clip.y - work.y;
    for (int32_t y = 0; y < clip.h; y++) {
        const uint32_t *src_row = ws->buf_a  + (size_t)(off_y + y) * (size_t)work.w + (size_t)off_x;
        uint32_t       *dst_row = fb->pixels + (size_t)(clip.y + y) * (size_t)stride + (size_t)clip.x;
        if (preserve_alpha) {
            for (int32_t x = 0; x < clip.w; x++) {
                dst_row[x] = (dst_row[x] & 0xFF000000U) | (src_row[x] & 0x00FFFFFFU);
            }
        } else {
            memcpy(dst_row, src_row, (size_t)clip.w * sizeof(uint32_t));
        }
    }

    if (!scratch) {
        kira_blur_scratch_free(&local_scratch);
    }
    return KIRA_BLUR_OK;
}

kira_blur_status_t kira_blur_region_ex(kira_blur_fb_t           *fb,
                                       kira_blur_rect_t          region,
                                       const kira_blur_params_t *params,
                                       kira_blur_scratch_t      *scratch)
{
    if (!params) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }
    if (params->radius < 0 || params->radius > KIRA_BLUR_MAX_RADIUS ||
        params->passes < 0 || params->passes > KIRA_BLUR_MAX_PASSES) {
        return KIRA_BLUR_ERR_RANGE;
    }

    int32_t radii[KIRA_BLUR_MAX_PASSES];
    for (int32_t i = 0; i < params->passes; i++) {
        radii[i] = params->radius;
    }
    return kira_blur_region_radii(fb, region, radii, params->passes,
                                  params->edge_mode, params->preserve_alpha, scratch);
}

kira_blur_status_t kira_blur_region(kira_blur_fb_t  *fb,
                                    kira_blur_rect_t region,
                                    int32_t          radius,
                                    int32_t          passes)
{
    kira_blur_params_t p;
    p.radius         = radius;
    p.passes         = passes;
    p.edge_mode      = KIRA_BLUR_EDGE_CLAMP;
    p.preserve_alpha = false;
    return kira_blur_region_ex(fb, region, &p, NULL);
}

kira_blur_status_t kira_blur_glass_region(kira_blur_fb_t                 *fb,
                                          kira_blur_rect_t                region,
                                          const kira_blur_glass_params_t *params,
                                          kira_blur_scratch_t            *scratch)
{
    int32_t stride = 0;
    if (!blur_validate_fb(fb, &stride) || !params) {
        return KIRA_BLUR_ERR_INVALID_ARG;
    }

    if (params->blur.radius < 0 || params->blur.radius > KIRA_BLUR_MAX_RADIUS ||
        params->blur.passes < 0 || params->blur.passes > KIRA_BLUR_MAX_PASSES) {
        return KIRA_BLUR_ERR_RANGE;
    }

    if (kira_blur_is_opaque_mode()) {
        kira_blur_rect_t clip;
        if (!kira_blur_clip_rect(region, fb->width, fb->height, &clip)) {
            return KIRA_BLUR_OK;
        }

        /* Bypass Gaussian/Kawase blur with WCAG-verified opaque tint (zero glReadPixels) */
        uint32_t tint_rgb    = params->tint_argb & 0x00FFFFFFU;
        uint32_t opaque_tint = 0xFF000000U | tint_rgb;
        uint32_t tint_luma   = ((uint32_t)kira_argb32_r(opaque_tint) * 2126U +
                                (uint32_t)kira_argb32_g(opaque_tint) * 7152U +
                                (uint32_t)kira_argb32_b(opaque_tint) *  722U) / 10000U;
        uint32_t ref_fg      = (tint_luma < 128U) ? 0xFFFFFFFFU : 0xFF000000U;
        uint32_t synth_bg    = opaque_tint;
        kira_blur_luma_result_t wcag;
        if (kira_blur_solve_wcag_tint(&synth_bg, 1U, 1U, 0U, 0U, 1U, 1U,
                                      opaque_tint, ref_fg, &wcag) == (int)KIRA_BLUR_OK &&
            wcag.met_wcag_aa) {
            opaque_tint = 0xFF000000U | (wcag.adjusted_tint_argb & 0x00FFFFFFU);
        } else {
            opaque_tint = (tint_luma < 128U) ? 0xFF10141CU : 0xFFF4F6FAU;
        }

        for (int32_t y = 0; y < clip.h; y++) {
            uint32_t *row = fb->pixels + (size_t)(clip.y + y) * (size_t)stride + (size_t)clip.x;
            for (int32_t x = 0; x < clip.w; x++) {
                row[x] = opaque_tint;
            }
        }

        uint32_t border_a = (params->border_argb >> 24) & 0xFFU;
        if (border_a > 0U) {
            int64_t rx0 = (int64_t)region.x;
            int64_t ry0 = (int64_t)region.y;
            int64_t rx1 = rx0 + (int64_t)region.w - 1;
            int64_t ry1 = ry0 + (int64_t)region.h - 1;

            for (int32_t y = 0; y < clip.h; y++) {
                int64_t   py  = (int64_t)(clip.y + y);
                uint32_t *row = fb->pixels + (size_t)py * (size_t)stride + (size_t)clip.x;
                bool      top_or_bot = (py == ry0 || py == ry1);
                if (top_or_bot) {
                    for (int32_t x = 0; x < clip.w; x++) {
                        row[x] = blur_blend_over(row[x], params->border_argb);
                    }
                } else {
                    if ((int64_t)clip.x == rx0) {
                        row[0] = blur_blend_over(row[0], params->border_argb);
                    }
                    if ((int64_t)(clip.x + clip.w - 1) == rx1 && clip.w > 1) {
                        row[clip.w - 1] = blur_blend_over(row[clip.w - 1], params->border_argb);
                    }
                }
            }
        }
        return KIRA_BLUR_OK;
    }

    kira_blur_status_t st = kira_blur_region_ex(fb, region, &params->blur, scratch);
    if (st != KIRA_BLUR_OK) {
        return st;
    }

    kira_blur_rect_t clip;
    if (!kira_blur_clip_rect(region, fb->width, fb->height, &clip)) {
        return KIRA_BLUR_OK;
    }

    /* Apply frosted tint overlay */
    uint32_t tint_a = (params->tint_argb >> 24) & 0xFFU;
    if (tint_a > 0U) {
        for (int32_t y = 0; y < clip.h; y++) {
            uint32_t *row = fb->pixels + (size_t)(clip.y + y) * (size_t)stride + (size_t)clip.x;
            for (int32_t x = 0; x < clip.w; x++) {
                row[x] = blur_blend_over(row[x], params->tint_argb);
            }
        }
    }

    /* Apply optional 1px inner border highlight along the original region edges */
    uint32_t border_a = (params->border_argb >> 24) & 0xFFU;
    if (border_a > 0U) {
        int64_t rx0 = (int64_t)region.x;
        int64_t ry0 = (int64_t)region.y;
        int64_t rx1 = rx0 + (int64_t)region.w - 1;
        int64_t ry1 = ry0 + (int64_t)region.h - 1;

        for (int32_t y = 0; y < clip.h; y++) {
            int64_t   py  = (int64_t)(clip.y + y);
            uint32_t *row = fb->pixels + (size_t)py * (size_t)stride + (size_t)clip.x;
            bool      top_or_bot = (py == ry0 || py == ry1);
            if (top_or_bot) {
                for (int32_t x = 0; x < clip.w; x++) {
                    row[x] = blur_blend_over(row[x], params->border_argb);
                }
            } else {
                if ((int64_t)clip.x == rx0) {
                    row[0] = blur_blend_over(row[0], params->border_argb);
                }
                if ((int64_t)(clip.x + clip.w - 1) == rx1 && clip.w > 1) {
                    row[clip.w - 1] = blur_blend_over(row[clip.w - 1], params->border_argb);
                }
            }
        }
    }

    return KIRA_BLUR_OK;
}

/* =========================================================================
 * Surface Blur Skip Policy & Integer 4x4 Mip WCAG Contrast Solver
 * (RFC-W20-T2-A + RFC-W21-T2-B)
 * ========================================================================= */

static inline uint32_t blur_luma_10000(uint8_t r, uint8_t g, uint8_t b)
{
    /* Pure-integer gamma-2.0 linear approximation (zero -lm), scaled 0..10000 */
    uint32_t rl = ((uint32_t)r * (uint32_t)r * 10000U + 32512U) / 65025U;
    uint32_t gl = ((uint32_t)g * (uint32_t)g * 10000U + 32512U) / 65025U;
    uint32_t bl = ((uint32_t)b * (uint32_t)b * 10000U + 32512U) / 65025U;
    return (2126U * rl + 7152U * gl + 722U * bl + 5000U) / 10000U;
}

static inline uint16_t blur_wcag_contrast_x10(uint32_t l1, uint32_t l2)
{
    uint32_t hi = (l1 >= l2) ? l1 : l2;
    uint32_t lo = (l1 >= l2) ? l2 : l1;
    /* Floor integer division guarantees contrast_x10 >= 45 implies CR >= 4.5:1 */
    return (uint16_t)(((hi + 500U) * 10U) / (lo + 500U));
}

bool kira_blur_should_skip_pass(const kira_blur_surface_policy_t *pol,
                                uint32_t                         *out_solid_argb)
{
    if (!pol) {
        return false;
    }
    if (pol->is_occluded || pol->is_secure_surface || kira_blur_is_opaque_mode()) {
        if (out_solid_argb) {
            *out_solid_argb = pol->solid_fallback_argb;
        }
        return true;
    }
    return false;
}

int kira_blur_solve_wcag_tint(const uint32_t          *fb_argb,
                              uint32_t                 fb_w,
                              uint32_t                 fb_h,
                              uint32_t                 x,
                              uint32_t                 y,
                              uint32_t                 w,
                              uint32_t                 h,
                              uint32_t                 base_tint_argb,
                              uint32_t                 fg_argb,
                              kira_blur_luma_result_t *out)
{
    if (!fb_argb || !out || fb_w == 0U || fb_h == 0U || w == 0U || h == 0U) {
        return (int)KIRA_BLUR_ERR_INVALID_ARG;
    }
    if (x >= fb_w || y >= fb_h) {
        return (int)KIRA_BLUR_ERR_RANGE;
    }

    uint64_t x1 = (uint64_t)x + (uint64_t)w;
    uint64_t y1 = (uint64_t)y + (uint64_t)h;
    if (x1 > (uint64_t)fb_w) { x1 = (uint64_t)fb_w; }
    if (y1 > (uint64_t)fb_h) { y1 = (uint64_t)fb_h; }

    uint32_t cw = (uint32_t)(x1 - (uint64_t)x);
    uint32_t ch = (uint32_t)(y1 - (uint64_t)y);

    /* Fast 4x4 grid downsample across clipped region (16 cell-center taps) */
    uint32_t sum_r = 0U;
    uint32_t sum_g = 0U;
    uint32_t sum_b = 0U;
    for (uint32_t gy = 0U; gy < 4U; gy++) {
        uint32_t sy = y + (uint32_t)(((uint64_t)(gy * 2U + 1U) * (uint64_t)ch) / 8U);
        const uint32_t *row = fb_argb + (size_t)sy * (size_t)fb_w;
        for (uint32_t gx = 0U; gx < 4U; gx++) {
            uint32_t sx = x + (uint32_t)(((uint64_t)(gx * 2U + 1U) * (uint64_t)cw) / 8U);
            uint32_t px = row[sx];
            sum_r += (px >> 16) & 0xFFU;
            sum_g += (px >>  8) & 0xFFU;
            sum_b +=  px        & 0xFFU;
        }
    }

    uint8_t bg_r = (uint8_t)((sum_r + 8U) >> 4);
    uint8_t bg_g = (uint8_t)((sum_g + 8U) >> 4);
    uint8_t bg_b = (uint8_t)((sum_b + 8U) >> 4);

    uint32_t bg_luma_10000 = blur_luma_10000(bg_r, bg_g, bg_b);
    out->bg_luma_u8 = (uint8_t)((bg_luma_10000 * 255U + 5000U) / 10000U);

    uint32_t fg_luma_10000 = blur_luma_10000(kira_argb32_r(fg_argb),
                                             kira_argb32_g(fg_argb),
                                             kira_argb32_b(fg_argb));

    uint32_t base_a = (base_tint_argb >> 24) & 0xFFU;
    uint32_t tr     = (base_tint_argb >> 16) & 0xFFU;
    uint32_t tg     = (base_tint_argb >>  8) & 0xFFU;
    uint32_t tb     =  base_tint_argb        & 0xFFU;

    uint32_t best_a        = base_a;
    uint16_t best_contrast = 0U;
    bool     met_aa        = false;

    for (uint32_t a = base_a; a <= 255U; a++) {
        uint32_t inv_a = 255U - a;
        uint8_t cr = (uint8_t)(((uint32_t)bg_r * inv_a + tr * a + 127U) / 255U);
        uint8_t cg = (uint8_t)(((uint32_t)bg_g * inv_a + tg * a + 127U) / 255U);
        uint8_t cb = (uint8_t)(((uint32_t)bg_b * inv_a + tb * a + 127U) / 255U);

        uint32_t comp_luma = blur_luma_10000(cr, cg, cb);
        uint16_t c_x10     = blur_wcag_contrast_x10(comp_luma, fg_luma_10000);

        if (c_x10 >= 45U) {
            best_a        = a;
            best_contrast = c_x10;
            met_aa        = true;
            break;
        }
        if (c_x10 > best_contrast) {
            best_a        = a;
            best_contrast = c_x10;
        }
    }

    out->adjusted_tint_argb = KIRA_ARGB32(best_a, tr, tg, tb);
    out->contrast_x10       = best_contrast;
    out->met_wcag_aa        = met_aa;
    return (int)KIRA_BLUR_OK;
}

/* =========================================================================
 * Z6 KiraSpatialGlass — Opaque Mode & Dual-Kawase Planner (RFC-W25-T2)
 * ========================================================================= */

/* -1 = read KIRA_GLASS_OPAQUE env var, 0 = forced off, 1 = forced on */
static int g_kira_opaque_override = -1;

static bool blur_env_is_truthy(const char *val)
{
    if (!val || val[0] == '\0') {
        return false;
    }
    if (strcmp(val, "0") == 0 ||
        strcmp(val, "false") == 0 || strcmp(val, "FALSE") == 0 ||
        strcmp(val, "no") == 0 || strcmp(val, "NO") == 0 ||
        strcmp(val, "off") == 0 || strcmp(val, "OFF") == 0) {
        return false;
    }
    return true;
}

bool kira_blur_is_opaque_mode(void)
{
    if (g_kira_opaque_override >= 0) {
        return g_kira_opaque_override != 0;
    }
    return blur_env_is_truthy(getenv("KIRA_GLASS_OPAQUE"));
}

void kira_blur_set_opaque_mode(bool enabled)
{
    g_kira_opaque_override = enabled ? 1 : 0;
}

bool kira_blur_effective_opaque(const kira_thermal_shm_t *shm)
{
    if (kira_blur_is_opaque_mode()) {
        return true;
    }
    if (shm != NULL && kira_thermal_should_shed_blur(shm->sustain_state)) {
        return true;
    }
    return false;
}

int kira_blur_plan_kawase(uint32_t                 radius_px,
                          bool                     opaque_mode,
                          uint32_t                 bg_rgb,
                          uint32_t                 fg_rgb,
                          kira_blur_kawase_plan_t *out)
{
    if (!out) {
        return (int)KIRA_BLUR_ERR_INVALID_ARG;
    }
    if (radius_px > (uint32_t)KIRA_BLUR_MAX_RADIUS) {
        return (int)KIRA_BLUR_ERR_RANGE;
    }

    bool effective_opaque = opaque_mode || kira_blur_is_opaque_mode();

    /* Synthesize 1x1 background pixel from bg_rgb (zero CPU glReadPixels) */
    uint32_t bg_px   = 0xFF000000U | (bg_rgb & 0x00FFFFFFU);
    uint32_t fg_argb = 0xFF000000U | (fg_rgb & 0x00FFFFFFU);

    uint32_t fg_luma = blur_luma_10000(kira_argb32_r(fg_argb),
                                       kira_argb32_g(fg_argb),
                                       kira_argb32_b(fg_argb));

    /* Choose contrasting glass tint (dark glass for light fg, light glass for dark fg) */
    uint32_t base_a    = effective_opaque ? 255U : 153U;
    uint32_t tint_rgb  = (fg_luma >= 1790U) ? 0x0010141CU : 0x00F4F6FAU;
    uint32_t base_tint = (base_a << 24) | tint_rgb;

    kira_blur_luma_result_t wcag;
    int st = kira_blur_solve_wcag_tint(&bg_px, 1U, 1U, 0U, 0U, 1U, 1U,
                                       base_tint, fg_argb, &wcag);
    if (st != (int)KIRA_BLUR_OK) {
        return st;
    }

    /* Guarantee contrast_x10 >= 45 across the entire RGB cube including mid-gray fg */
    if (!wcag.met_wcag_aa || wcag.contrast_x10 < 45U) {
        uint32_t fallback_rgb  = (fg_luma >= 1790U) ? 0x00000000U : 0x00FFFFFFU;
        uint32_t fallback_tint = (base_a << 24) | fallback_rgb;
        st = kira_blur_solve_wcag_tint(&bg_px, 1U, 1U, 0U, 0U, 1U, 1U,
                                       fallback_tint, fg_argb, &wcag);
        if (st != (int)KIRA_BLUR_OK) {
            return st;
        }
    }

    out->opaque_bypass = effective_opaque;
    out->contrast_x10  = wcag.contrast_x10;

    if (effective_opaque || radius_px == 0U) {
        out->passes            = 0U;
        out->downsample_factor = 1U;
        out->radius_px         = 0U;
        return (int)KIRA_BLUR_OK;
    }

    /* Dual-Kawase pyramid pass & downsample schedule */
    out->radius_px = radius_px;
    if (radius_px <= 4U) {
        out->passes            = 1U;
        out->downsample_factor = 2U;
    } else if (radius_px <= 12U) {
        out->passes            = 2U;
        out->downsample_factor = 2U;
    } else if (radius_px <= 28U) {
        out->passes            = 3U;
        out->downsample_factor = 4U;
    } else if (radius_px <= 64U) {
        out->passes            = 4U;
        out->downsample_factor = 4U;
    } else if (radius_px <= 128U) {
        out->passes            = 5U;
        out->downsample_factor = 8U;
    } else {
        out->passes            = 6U;
        out->downsample_factor = 8U;
    }

    return (int)KIRA_BLUR_OK;
}

int kira_blur_spatial_selftest(void)
{
    int saved_override = g_kira_opaque_override;
    int rc             = (int)KIRA_BLUR_OK;

    /* 1. Explicit opaque mode setter/getter */
    kira_blur_set_opaque_mode(false);
    if (kira_blur_is_opaque_mode()) {
        rc = (int)KIRA_BLUR_ERR_INVALID_ARG;
        goto cleanup;
    }
    kira_blur_set_opaque_mode(true);
    if (!kira_blur_is_opaque_mode()) {
        rc = (int)KIRA_BLUR_ERR_INVALID_ARG;
        goto cleanup;
    }
    kira_blur_set_opaque_mode(false);

    /* 2. Argument validation */
    kira_blur_kawase_plan_t plan;
    if (kira_blur_plan_kawase(16U, false, 0x202830U, 0xFFFFFFU, NULL) !=
        (int)KIRA_BLUR_ERR_INVALID_ARG) {
        rc = (int)KIRA_BLUR_ERR_INVALID_ARG;
        goto cleanup;
    }
    if (kira_blur_plan_kawase((uint32_t)KIRA_BLUR_MAX_RADIUS + 1U, false,
                              0x202830U, 0xFFFFFFU, &plan) !=
        (int)KIRA_BLUR_ERR_RANGE) {
        rc = (int)KIRA_BLUR_ERR_RANGE;
        goto cleanup;
    }

    /* 3. Translucent Dual-Kawase plan with WCAG AA contrast >= 4.5:1 */
    if (kira_blur_plan_kawase(24U, false, 0x202830U, 0xFFFFFFU, &plan) != (int)KIRA_BLUR_OK ||
        plan.opaque_bypass ||
        plan.passes == 0U || plan.passes > (uint32_t)KIRA_BLUR_MAX_PASSES ||
        plan.downsample_factor < 2U ||
        plan.radius_px != 24U ||
        plan.contrast_x10 < 45U) {
        rc = (int)KIRA_BLUR_ERR_RANGE;
        goto cleanup;
    }

    /* 4. Opaque bypass plan on adversarial low-contrast mid-gray pair */
    if (kira_blur_plan_kawase(24U, true, 0x808080U, 0x7A7A7AU, &plan) != (int)KIRA_BLUR_OK ||
        !plan.opaque_bypass ||
        plan.passes != 0U ||
        plan.downsample_factor != 1U ||
        plan.contrast_x10 < 45U) {
        rc = (int)KIRA_BLUR_ERR_RANGE;
        goto cleanup;
    }

    /* 5. WCAG AA contrast guarantee across dark, boundary mid-gray, and light fg */
    const uint32_t fg_cases[4] = { 0x000000U, 0x6C6C6CU, 0x767676U, 0xFFFFFFU };
    for (size_t i = 0U; i < 4U; i++) {
        if (kira_blur_plan_kawase(12U, false, fg_cases[i], fg_cases[i], &plan) !=
                (int)KIRA_BLUR_OK ||
            plan.contrast_x10 < 45U) {
            rc = (int)KIRA_BLUR_ERR_RANGE;
            goto cleanup;
        }
    }

    /* 6. Global opaque mode bypasses Gaussian blur in kira_blur_glass_region */
    kira_blur_set_opaque_mode(true);
    uint32_t pixels[64];
    for (size_t i = 0U; i < 64U; i++) {
        pixels[i] = (i & 1U) ? 0xFFFFFFFFU : 0xFF000000U;
    }
    kira_blur_fb_t fb = { pixels, 8, 8, 8 };
    kira_blur_rect_t rect = { 0, 0, 8, 8 };
    kira_blur_glass_params_t gp;
    gp.blur        = kira_blur_params_default(4);
    gp.tint_argb   = KIRA_ARGB32(128, 16, 20, 28);
    gp.border_argb = 0U;

    if (kira_blur_glass_region(&fb, rect, &gp, NULL) != KIRA_BLUR_OK) {
        rc = (int)KIRA_BLUR_ERR_INVALID_ARG;
        goto cleanup;
    }
    uint32_t first_px = pixels[0];
    if (kira_argb32_a(first_px) != 0xFFU) {
        rc = (int)KIRA_BLUR_ERR_RANGE;
        goto cleanup;
    }
    for (size_t i = 1U; i < 64U; i++) {
        if (pixels[i] != first_px) {
            rc = (int)KIRA_BLUR_ERR_RANGE;
            goto cleanup;
        }
    }

cleanup:
    g_kira_opaque_override = saved_override;
    return rc;
}
