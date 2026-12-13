/*
 * KiraOS v1.7.0 ARGB32 Screenshot Annotation & Privacy Redaction Engine
 * Pure C11, 100% self-contained, zero external libraries, zero -lm dependency.
 */

#include "kira_annotate.h"

#include <limits.h>

static bool validate_fb(const uint32_t *fb, uint32_t w, uint32_t h) {
    if (fb == NULL || w == 0U || h == 0U) {
        return false;
    }
    if (w > KIRA_ANNOT_MAX_DIM || h > KIRA_ANNOT_MAX_DIM) {
        return false;
    }
    return true;
}

static bool validate_thickness(uint32_t thickness) {
    return (thickness >= 1U && thickness <= KIRA_ANNOT_MAX_THICKNESS);
}

static int64_t round_double_to_i64(double v) {
    return (v >= 0.0) ? (int64_t)(v + 0.5) : (int64_t)(v - 0.5);
}

static int64_t clamp_i64(int64_t v, int64_t lo, int64_t hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static int64_t abs_i64(int64_t v) {
    return (v < 0) ? -v : v;
}

/* Exact bit-by-bit integer square root for uint64_t (zero -lm dependency) */
static uint64_t isqrt64(uint64_t n) {
    uint64_t res = 0U;
    uint64_t bit = (uint64_t)1U << 62;

    while (bit > n) {
        bit >>= 2;
    }
    while (bit != 0U) {
        if (n >= res + bit) {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return res;
}

/* Signed integer division rounded to nearest integer (half away from zero) */
static int64_t div_round_i64(int64_t num, int64_t den) {
    if (den == 0) {
        return 0;
    }
    if (den < 0) {
        num = -num;
        den = -den;
    }
    if (num >= 0) {
        return (num + den / 2) / den;
    }
    return -((-num + den / 2) / den);
}

uint32_t kira_annot_blend_pixel(uint32_t dst, uint32_t src) {
    uint32_t sa = (src >> 24) & 0xFFU;
    if (sa == 0U) {
        return dst;
    }
    if (sa == 255U) {
        return src;
    }

    uint32_t da = (dst >> 24) & 0xFFU;
    uint32_t inv_sa = 255U - sa;

    uint32_t sr = (src >> 16) & 0xFFU;
    uint32_t sg = (src >> 8) & 0xFFU;
    uint32_t sb = src & 0xFFU;

    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >> 8) & 0xFFU;
    uint32_t db = dst & 0xFFU;

    if (da == 255U) {
        uint32_t r = (sr * sa + dr * inv_sa + 127U) / 255U;
        uint32_t g = (sg * sa + dg * inv_sa + 127U) / 255U;
        uint32_t b = (sb * sa + db * inv_sa + 127U) / 255U;
        return (0xFFU << 24) | (r << 16) | (g << 8) | b;
    }

    uint32_t out_a_255 = sa * 255U + da * inv_sa;
    if (out_a_255 == 0U) {
        return 0U;
    }

    uint32_t half = out_a_255 / 2U;
    uint32_t out_a = (out_a_255 + 127U) / 255U;
    uint32_t sa_255 = sa * 255U;
    uint32_t da_inv = da * inv_sa;

    uint32_t r = (sr * sa_255 + dr * da_inv + half) / out_a_255;
    uint32_t g = (sg * sa_255 + dg * da_inv + half) / out_a_255;
    uint32_t b = (sb * sa_255 + db * da_inv + half) / out_a_255;

    return (out_a << 24) | (r << 16) | (g << 8) | b;
}

static bool clip_rect64(int64_t x, int64_t y, int64_t rw, int64_t rh,
                        uint32_t fb_w, uint32_t fb_h,
                        kira_annot_rect_t *out) {
    if (rw <= 0 || rh <= 0 || fb_w == 0U || fb_h == 0U) {
        return false;
    }

    int64_t x0 = x;
    int64_t y0 = y;
    int64_t x1 = x + rw;
    int64_t y1 = y + rh;

    if (x0 < 0) {
        x0 = 0;
    }
    if (y0 < 0) {
        y0 = 0;
    }
    if (x1 > (int64_t)fb_w) {
        x1 = (int64_t)fb_w;
    }
    if (y1 > (int64_t)fb_h) {
        y1 = (int64_t)fb_h;
    }

    if (x0 >= x1 || y0 >= y1) {
        return false;
    }

    if (out != NULL) {
        out->x = (int32_t)x0;
        out->y = (int32_t)y0;
        out->w = (int32_t)(x1 - x0);
        out->h = (int32_t)(y1 - y0);
    }
    return true;
}

bool kira_annot_clip_rect(int32_t x, int32_t y, int32_t rw, int32_t rh,
                          uint32_t fb_w, uint32_t fb_h,
                          kira_annot_rect_t *out_clipped) {
    return clip_rect64((int64_t)x, (int64_t)y, (int64_t)rw, (int64_t)rh,
                       fb_w, fb_h, out_clipped);
}

static bool liang_barsky_edge(double p, double q, double *t0, double *t1) {
    if (p == 0.0) {
        return (q >= 0.0);
    }
    double r = q / p;
    if (p < 0.0) {
        if (r > *t1) {
            return false;
        }
        if (r > *t0) {
            *t0 = r;
        }
    } else {
        if (r < *t0) {
            return false;
        }
        if (r < *t1) {
            *t1 = r;
        }
    }
    return true;
}

static bool clip_line_box(int64_t x0, int64_t y0, int64_t x1, int64_t y1,
                          int64_t min_x, int64_t min_y,
                          int64_t max_x, int64_t max_y,
                          int64_t *ox0, int64_t *oy0,
                          int64_t *ox1, int64_t *oy1) {
    if (min_x > max_x || min_y > max_y) {
        return false;
    }

    /* Fast path: already completely inside bounds */
    if (x0 >= min_x && x0 <= max_x && y0 >= min_y && y0 <= max_y &&
        x1 >= min_x && x1 <= max_x && y1 >= min_y && y1 <= max_y) {
        if (ox0 != NULL) { *ox0 = x0; }
        if (oy0 != NULL) { *oy0 = y0; }
        if (ox1 != NULL) { *ox1 = x1; }
        if (oy1 != NULL) { *oy1 = y1; }
        return true;
    }

    double dx = (double)x1 - (double)x0;
    double dy = (double)y1 - (double)y0;
    double t0 = 0.0;
    double t1 = 1.0;

    if (!liang_barsky_edge(-dx, (double)x0 - (double)min_x, &t0, &t1)) { return false; }
    if (!liang_barsky_edge( dx, (double)max_x - (double)x0, &t0, &t1)) { return false; }
    if (!liang_barsky_edge(-dy, (double)y0 - (double)min_y, &t0, &t1)) { return false; }
    if (!liang_barsky_edge( dy, (double)max_y - (double)y0, &t0, &t1)) { return false; }

    int64_t cx0 = (t0 == 0.0) ? x0 : clamp_i64(round_double_to_i64((double)x0 + t0 * dx), min_x, max_x);
    int64_t cy0 = (t0 == 0.0) ? y0 : clamp_i64(round_double_to_i64((double)y0 + t0 * dy), min_y, max_y);
    int64_t cx1 = (t1 == 1.0) ? x1 : clamp_i64(round_double_to_i64((double)x0 + t1 * dx), min_x, max_x);
    int64_t cy1 = (t1 == 1.0) ? y1 : clamp_i64(round_double_to_i64((double)y0 + t1 * dy), min_y, max_y);

    if (ox0 != NULL) { *ox0 = cx0; }
    if (oy0 != NULL) { *oy0 = cy0; }
    if (ox1 != NULL) { *ox1 = cx1; }
    if (oy1 != NULL) { *oy1 = cy1; }
    return true;
}

bool kira_annot_clip_line(int32_t x0, int32_t y0, int32_t x1, int32_t y1,
                          uint32_t fb_w, uint32_t fb_h,
                          int32_t *ox0, int32_t *oy0,
                          int32_t *ox1, int32_t *oy1) {
    if (fb_w == 0U || fb_h == 0U) {
        return false;
    }
    int64_t cx0 = 0, cy0 = 0, cx1 = 0, cy1 = 0;
    if (!clip_line_box((int64_t)x0, (int64_t)y0, (int64_t)x1, (int64_t)y1,
                       0, 0, (int64_t)fb_w - 1, (int64_t)fb_h - 1,
                       &cx0, &cy0, &cx1, &cy1)) {
        return false;
    }
    if (ox0 != NULL) { *ox0 = (int32_t)cx0; }
    if (oy0 != NULL) { *oy0 = (int32_t)cy0; }
    if (ox1 != NULL) { *ox1 = (int32_t)cx1; }
    if (oy1 != NULL) { *oy1 = (int32_t)cy1; }
    return true;
}

static inline void plot_pixel_unchecked(uint32_t *fb, uint32_t w,
                                        uint32_t x, uint32_t y, uint32_t argb) {
    size_t idx = (size_t)y * (size_t)w + (size_t)x;
    fb[idx] = kira_annot_blend_pixel(fb[idx], argb);
}

static inline void plot_pixel_clipped(uint32_t *fb, uint32_t w, uint32_t h,
                                      int64_t x, int64_t y, uint32_t argb) {
    if (x >= 0 && y >= 0 && x < (int64_t)w && y < (int64_t)h) {
        plot_pixel_unchecked(fb, w, (uint32_t)x, (uint32_t)y, argb);
    }
}

static void blend_rect64(uint32_t *fb, uint32_t w, uint32_t h,
                         int64_t x, int64_t y, int64_t rw, int64_t rh,
                         uint32_t argb) {
    if (kira_annot_alpha(argb) == 0U) {
        return;
    }
    kira_annot_rect_t r;
    if (!clip_rect64(x, y, rw, rh, w, h, &r)) {
        return;
    }

    uint32_t x0 = (uint32_t)r.x;
    uint32_t y0 = (uint32_t)r.y;
    uint32_t x1 = x0 + (uint32_t)r.w;
    uint32_t y1 = y0 + (uint32_t)r.h;
    bool opaque = (kira_annot_alpha(argb) == 255U);

    for (uint32_t py = y0; py < y1; py++) {
        uint32_t *row = fb + (size_t)py * (size_t)w;
        if (opaque) {
            for (uint32_t px = x0; px < x1; px++) {
                row[px] = argb;
            }
        } else {
            for (uint32_t px = x0; px < x1; px++) {
                row[px] = kira_annot_blend_pixel(row[px], argb);
            }
        }
    }
}

kira_annot_status_t kira_annot_put_pixel(uint32_t *fb, uint32_t w, uint32_t h,
                                         int32_t x, int32_t y, uint32_t argb) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    plot_pixel_clipped(fb, w, h, (int64_t)x, (int64_t)y, argb);
    return KIRA_ANNOT_OK;
}

kira_annot_status_t kira_annot_highlight_rect(uint32_t *fb, uint32_t w, uint32_t h,
                                              int32_t x, int32_t y,
                                              int32_t rw, int32_t rh,
                                              uint32_t argb) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    blend_rect64(fb, w, h, (int64_t)x, (int64_t)y, (int64_t)rw, (int64_t)rh, argb);
    return KIRA_ANNOT_OK;
}

kira_annot_status_t kira_annot_redact_solid(uint32_t *fb, uint32_t w, uint32_t h,
                                            int32_t x, int32_t y,
                                            int32_t rw, int32_t rh,
                                            uint32_t argb) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    uint32_t opaque_color = (argb & 0x00FFFFFFU) | 0xFF000000U;
    blend_rect64(fb, w, h, (int64_t)x, (int64_t)y, (int64_t)rw, (int64_t)rh, opaque_color);
    return KIRA_ANNOT_OK;
}

kira_annot_status_t kira_annot_pixelate_rect(uint32_t *fb, uint32_t w, uint32_t h,
                                             int32_t x, int32_t y,
                                             int32_t rw, int32_t rh,
                                             uint32_t block_size) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    if (block_size < KIRA_ANNOT_MOSAIC_MIN_BLOCK ||
        block_size > KIRA_ANNOT_MOSAIC_MAX_BLOCK) {
        return KIRA_ANNOT_ERR_RANGE;
    }

    kira_annot_rect_t r;
    if (!clip_rect64((int64_t)x, (int64_t)y, (int64_t)rw, (int64_t)rh, w, h, &r)) {
        return KIRA_ANNOT_OK;
    }

    uint32_t rx0 = (uint32_t)r.x;
    uint32_t ry0 = (uint32_t)r.y;
    uint32_t rx1 = rx0 + (uint32_t)r.w;
    uint32_t ry1 = ry0 + (uint32_t)r.h;

    for (uint32_t by = ry0; by < ry1; by += block_size) {
        uint32_t ty1 = by + block_size;
        if (ty1 > ry1) {
            ty1 = ry1;
        }
        for (uint32_t bx = rx0; bx < rx1; bx += block_size) {
            uint32_t tx1 = bx + block_size;
            if (tx1 > rx1) {
                tx1 = rx1;
            }

            uint64_t sum_a = 0U, sum_r = 0U, sum_g = 0U, sum_b = 0U;
            uint64_t count = 0U;

            for (uint32_t py = by; py < ty1; py++) {
                const uint32_t *row = fb + (size_t)py * (size_t)w;
                for (uint32_t px = bx; px < tx1; px++) {
                    uint32_t c = row[px];
                    sum_a += (uint64_t)((c >> 24) & 0xFFU);
                    sum_r += (uint64_t)((c >> 16) & 0xFFU);
                    sum_g += (uint64_t)((c >> 8) & 0xFFU);
                    sum_b += (uint64_t)(c & 0xFFU);
                    count++;
                }
            }

            if (count == 0U) {
                continue;
            }

            uint64_t half = count / 2U;
            uint8_t avg_a = (uint8_t)((sum_a + half) / count);
            uint8_t avg_r = (uint8_t)((sum_r + half) / count);
            uint8_t avg_g = (uint8_t)((sum_g + half) / count);
            uint8_t avg_b = (uint8_t)((sum_b + half) / count);
            uint32_t avg_color = kira_annot_argb(avg_a, avg_r, avg_g, avg_b);

            for (uint32_t py = by; py < ty1; py++) {
                uint32_t *row = fb + (size_t)py * (size_t)w;
                for (uint32_t px = bx; px < tx1; px++) {
                    row[px] = avg_color;
                }
            }
        }
    }

    return KIRA_ANNOT_OK;
}

kira_annot_status_t kira_annot_callout_frame(uint32_t *fb, uint32_t w, uint32_t h,
                                             int32_t x, int32_t y,
                                             int32_t rw, int32_t rh,
                                             uint32_t thickness,
                                             uint32_t border_argb,
                                             uint32_t fill_argb) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    if (!validate_thickness(thickness)) {
        return KIRA_ANNOT_ERR_RANGE;
    }
    if (rw <= 0 || rh <= 0) {
        return KIRA_ANNOT_OK;
    }

    int64_t rx = (int64_t)x;
    int64_t ry = (int64_t)y;
    int64_t w64 = (int64_t)rw;
    int64_t h64 = (int64_t)rh;
    int64_t t = (int64_t)thickness;

    if (2 * t >= w64 || 2 * t >= h64) {
        blend_rect64(fb, w, h, rx, ry, w64, h64, border_argb);
        return KIRA_ANNOT_OK;
    }

    /* Non-overlapping border strips prevent double alpha-blending at corners */
    blend_rect64(fb, w, h, rx, ry, w64, t, border_argb);                               /* Top */
    blend_rect64(fb, w, h, rx, ry + h64 - t, w64, t, border_argb);                     /* Bottom */
    blend_rect64(fb, w, h, rx, ry + t, t, h64 - 2 * t, border_argb);                   /* Left */
    blend_rect64(fb, w, h, rx + w64 - t, ry + t, t, h64 - 2 * t, border_argb);         /* Right */

    if (kira_annot_alpha(fill_argb) > 0U) {
        blend_rect64(fb, w, h, rx + t, ry + t, w64 - 2 * t, h64 - 2 * t, fill_argb);
    }

    return KIRA_ANNOT_OK;
}

/* Classic integer Bresenham 1px line; optionally skips the start pixel (x0, y0) */
static void draw_bresenham_1px(uint32_t *fb, uint32_t w, uint32_t h,
                               int64_t x0, int64_t y0,
                               int64_t x1, int64_t y1,
                               uint32_t argb, bool skip_start) {
    int64_t cx0 = 0, cy0 = 0, cx1 = 0, cy1 = 0;
    if (!clip_line_box(x0, y0, x1, y1,
                       0, 0, (int64_t)w - 1, (int64_t)h - 1,
                       &cx0, &cy0, &cx1, &cy1)) {
        return;
    }

    int64_t dx = abs_i64(cx1 - cx0);
    int64_t dy = abs_i64(cy1 - cy0);
    int64_t sx = (cx0 < cx1) ? 1 : -1;
    int64_t sy = (cy0 < cy1) ? 1 : -1;
    int64_t err = dx - dy;

    int64_t px = cx0;
    int64_t py = cy0;

    for (;;) {
        if (!(skip_start && px == x0 && py == y0)) {
            plot_pixel_unchecked(fb, w, (uint32_t)px, (uint32_t)py, argb);
        }
        if (px == cx1 && py == cy1) {
            break;
        }
        int64_t e2 = 2 * err;
        if (e2 > -dy) {
            err -= dy;
            px += sx;
        }
        if (e2 < dx) {
            err += dx;
            py += sy;
        }
    }
}

/* Stamp a filled disk of diameter `thickness` centered at (cx, cy) with bounds clipping */
static void stamp_disk_opaque(uint32_t *fb, uint32_t w, uint32_t h,
                              int64_t cx, int64_t cy,
                              uint32_t thickness, uint32_t argb) {
    int64_t r = (int64_t)(thickness / 2U);
    int64_t r2_4 = (int64_t)thickness * (int64_t)thickness;

    int64_t y_lo = clamp_i64(cy - r, 0, (int64_t)h - 1);
    int64_t y_hi = clamp_i64(cy + r, 0, (int64_t)h - 1);
    int64_t x_lo = clamp_i64(cx - r, 0, (int64_t)w - 1);
    int64_t x_hi = clamp_i64(cx + r, 0, (int64_t)w - 1);

    if (cy + r < 0 || cy - r >= (int64_t)h || cx + r < 0 || cx - r >= (int64_t)w) {
        return;
    }

    for (int64_t py = y_lo; py <= y_hi; py++) {
        int64_t dy2 = 2 * (py - cy);
        int64_t dy2_sq = dy2 * dy2;
        uint32_t *row = fb + (size_t)py * (size_t)w;
        for (int64_t px = x_lo; px <= x_hi; px++) {
            int64_t dx2 = 2 * (px - cx);
            if (dx2 * dx2 + dy2_sq <= r2_4) {
                row[px] = argb;
            }
        }
    }
}

/* Single-pass thick translucent line (each covered pixel blended strictly once) */
static void draw_thick_line_translucent(uint32_t *fb, uint32_t w, uint32_t h,
                                        int64_t cx0, int64_t cy0,
                                        int64_t cx1, int64_t cy1,
                                        uint32_t thickness, uint32_t argb) {
    int64_t pad = (int64_t)(thickness / 2U) + 1;
    int64_t bb_x0 = (cx0 < cx1 ? cx0 : cx1) - pad;
    int64_t bb_y0 = (cy0 < cy1 ? cy0 : cy1) - pad;
    int64_t bb_x1 = (cx0 > cx1 ? cx0 : cx1) + pad;
    int64_t bb_y1 = (cy0 > cy1 ? cy0 : cy1) + pad;

    if (bb_x0 < 0) { bb_x0 = 0; }
    if (bb_y0 < 0) { bb_y0 = 0; }
    if (bb_x1 >= (int64_t)w) { bb_x1 = (int64_t)w - 1; }
    if (bb_y1 >= (int64_t)h) { bb_y1 = (int64_t)h - 1; }
    if (bb_x0 > bb_x1 || bb_y0 > bb_y1) {
        return;
    }

    int64_t dx = cx1 - cx0;
    int64_t dy = cy1 - cy0;
    int64_t len2 = dx * dx + dy * dy;
    int64_t r2_4 = (int64_t)thickness * (int64_t)thickness;

    for (int64_t py = bb_y0; py <= bb_y1; py++) {
        uint32_t *row = fb + (size_t)py * (size_t)w;
        int64_t vy = py - cy0;
        for (int64_t px = bb_x0; px <= bb_x1; px++) {
            int64_t vx = px - cx0;
            bool inside = false;

            if (len2 == 0) {
                inside = (4 * (vx * vx + vy * vy) <= r2_4);
            } else {
                int64_t proj = vx * dx + vy * dy;
                if (proj <= 0) {
                    inside = (4 * (vx * vx + vy * vy) <= r2_4);
                } else if (proj >= len2) {
                    int64_t ex = px - cx1;
                    int64_t ey = py - cy1;
                    inside = (4 * (ex * ex + ey * ey) <= r2_4);
                } else {
                    int64_t cross = vx * dy - vy * dx;
                    inside = (4 * cross * cross <= r2_4 * len2);
                }
            }

            if (inside) {
                row[px] = kira_annot_blend_pixel(row[px], argb);
            }
        }
    }
}

static void draw_line_i64(uint32_t *fb, uint32_t w, uint32_t h,
                          int64_t x0, int64_t y0,
                          int64_t x1, int64_t y1,
                          uint32_t thickness, uint32_t argb,
                          bool skip_start_1px) {
    uint8_t alpha = kira_annot_alpha(argb);
    if (alpha == 0U) {
        return;
    }

    if (thickness == 1U) {
        draw_bresenham_1px(fb, w, h, x0, y0, x1, y1, argb, skip_start_1px);
        return;
    }

    int64_t pad = (int64_t)thickness;
    int64_t cx0 = 0, cy0 = 0, cx1 = 0, cy1 = 0;
    if (!clip_line_box(x0, y0, x1, y1,
                       -pad, -pad,
                       (int64_t)w - 1 + pad, (int64_t)h - 1 + pad,
                       &cx0, &cy0, &cx1, &cy1)) {
        return;
    }

    if (alpha < 255U) {
        draw_thick_line_translucent(fb, w, h, cx0, cy0, cx1, cy1, thickness, argb);
        return;
    }

    int64_t dx = abs_i64(cx1 - cx0);
    int64_t dy = abs_i64(cy1 - cy0);
    int64_t sx = (cx0 < cx1) ? 1 : -1;
    int64_t sy = (cy0 < cy1) ? 1 : -1;
    int64_t err = dx - dy;

    int64_t px = cx0;
    int64_t py = cy0;

    for (;;) {
        stamp_disk_opaque(fb, w, h, px, py, thickness, argb);
        if (px == cx1 && py == cy1) {
            break;
        }
        int64_t e2 = 2 * err;
        if (e2 > -dy) {
            err -= dy;
            px += sx;
        }
        if (e2 < dx) {
            err += dx;
            py += sy;
        }
    }
}

kira_annot_status_t kira_annot_line(uint32_t *fb, uint32_t w, uint32_t h,
                                    int32_t x0, int32_t y0,
                                    int32_t x1, int32_t y1,
                                    uint32_t thickness, uint32_t argb) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    if (!validate_thickness(thickness)) {
        return KIRA_ANNOT_ERR_RANGE;
    }
    draw_line_i64(fb, w, h, (int64_t)x0, (int64_t)y0,
                  (int64_t)x1, (int64_t)y1, thickness, argb, false);
    return KIRA_ANNOT_OK;
}

kira_annot_status_t kira_annot_arrow(uint32_t *fb, uint32_t w, uint32_t h,
                                     int32_t x0, int32_t y0,
                                     int32_t x1, int32_t y1,
                                     uint32_t thickness, uint32_t head_len,
                                     uint32_t argb) {
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    if (!validate_thickness(thickness) || head_len > KIRA_ANNOT_MAX_ARROW_HEAD) {
        return KIRA_ANNOT_ERR_RANGE;
    }

    if (head_len == 0U) {
        head_len = KIRA_ANNOT_DEFAULT_ARROW_HEAD;
    }

    /* Draw main shaft */
    draw_line_i64(fb, w, h, (int64_t)x0, (int64_t)y0,
                  (int64_t)x1, (int64_t)y1, thickness, argb, false);

    if (x0 == x1 && y0 == y1) {
        return KIRA_ANNOT_OK;
    }

    int64_t dx = (int64_t)x1 - (int64_t)x0;
    int64_t dy = (int64_t)y1 - (int64_t)y0;

    /* Scale down huge vectors to keep integer products safely inside int64_t */
    while (abs_i64(dx) > 1000000 || abs_i64(dy) > 1000000) {
        dx /= 2;
        dy /= 2;
    }

    uint64_t dist2 = (uint64_t)(dx * dx) + (uint64_t)(dy * dy);
    uint64_t len_u = isqrt64(dist2);
    if (len_u == 0U) {
        return KIRA_ANNOT_OK;
    }

    int64_t len = (int64_t)len_u;
    int64_t hl = (int64_t)head_len;
    int64_t denom = len * 1000;

    /*
     * 30-degree half-angle arrowhead wings:
     *   cos(30 deg) ~= 866 / 1000
     *   sin(30 deg)  = 500 / 1000
     */
    int64_t back_x = div_round_i64(dx * hl * 866, denom);
    int64_t back_y = div_round_i64(dy * hl * 866, denom);
    int64_t perp_x = div_round_i64(-dy * hl * 500, denom);
    int64_t perp_y = div_round_i64( dx * hl * 500, denom);

    int64_t base_x = (int64_t)x1 - back_x;
    int64_t base_y = (int64_t)y1 - back_y;

    int64_t lx = base_x + perp_x;
    int64_t ly = base_y + perp_y;
    int64_t rx = base_x - perp_x;
    int64_t ry = base_y - perp_y;

    bool skip_tip = (thickness == 1U && kira_annot_alpha(argb) < 255U);
    draw_line_i64(fb, w, h, (int64_t)x1, (int64_t)y1, lx, ly, thickness, argb, skip_tip);
    draw_line_i64(fb, w, h, (int64_t)x1, (int64_t)y1, rx, ry, thickness, argb, skip_tip);

    return KIRA_ANNOT_OK;
}

kira_annot_status_t kira_annot_apply_batch(uint32_t *fb, uint32_t w, uint32_t h,
                                           const kira_annot_op_t *ops, size_t count,
                                           size_t *out_applied) {
    if (out_applied != NULL) {
        *out_applied = 0U;
    }
    if (!validate_fb(fb, w, h)) {
        return KIRA_ANNOT_ERR_ARGS;
    }
    if (count > 0U && ops == NULL) {
        return KIRA_ANNOT_ERR_ARGS;
    }

    size_t applied = 0U;
    for (size_t i = 0U; i < count; i++) {
        kira_annot_status_t st = KIRA_ANNOT_OK;
        const kira_annot_op_t *op = &ops[i];

        switch (op->type) {
            case KIRA_ANNOT_OP_HIGHLIGHT:
                st = kira_annot_highlight_rect(fb, w, h,
                                               op->u.rect.x, op->u.rect.y,
                                               op->u.rect.w, op->u.rect.h,
                                               op->u.rect.argb);
                break;
            case KIRA_ANNOT_OP_PIXELATE:
                st = kira_annot_pixelate_rect(fb, w, h,
                                              op->u.pixelate.x, op->u.pixelate.y,
                                              op->u.pixelate.w, op->u.pixelate.h,
                                              op->u.pixelate.block_size);
                break;
            case KIRA_ANNOT_OP_REDACT_SOLID:
                st = kira_annot_redact_solid(fb, w, h,
                                             op->u.rect.x, op->u.rect.y,
                                             op->u.rect.w, op->u.rect.h,
                                             op->u.rect.argb);
                break;
            case KIRA_ANNOT_OP_CALLOUT:
                st = kira_annot_callout_frame(fb, w, h,
                                              op->u.callout.x, op->u.callout.y,
                                              op->u.callout.w, op->u.callout.h,
                                              op->u.callout.thickness,
                                              op->u.callout.border_argb,
                                              op->u.callout.fill_argb);
                break;
            case KIRA_ANNOT_OP_LINE:
                st = kira_annot_line(fb, w, h,
                                     op->u.stroke.x0, op->u.stroke.y0,
                                     op->u.stroke.x1, op->u.stroke.y1,
                                     op->u.stroke.thickness,
                                     op->u.stroke.argb);
                break;
            case KIRA_ANNOT_OP_ARROW:
                st = kira_annot_arrow(fb, w, h,
                                      op->u.stroke.x0, op->u.stroke.y0,
                                      op->u.stroke.x1, op->u.stroke.y1,
                                      op->u.stroke.thickness,
                                      op->u.stroke.head_len,
                                      op->u.stroke.argb);
                break;
            default:
                st = KIRA_ANNOT_ERR_OP;
                break;
        }

        if (st != KIRA_ANNOT_OK) {
            if (out_applied != NULL) {
                *out_applied = applied;
            }
            return st;
        }
        applied++;
    }

    if (out_applied != NULL) {
        *out_applied = applied;
    }
    return KIRA_ANNOT_OK;
}

const char *kira_annot_strerror(kira_annot_status_t st) {
    switch (st) {
        case KIRA_ANNOT_OK:        return "ok";
        case KIRA_ANNOT_ERR_ARGS:  return "invalid arguments";
        case KIRA_ANNOT_ERR_RANGE: return "parameter out of valid range";
        case KIRA_ANNOT_ERR_OP:    return "unknown annotation operation";
        default:                   return "unknown error";
    }
}
