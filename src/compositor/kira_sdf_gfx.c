#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "novaos/types.h"
#include "novaos/fb.h"
#include "novaos/kira_sdf_gfx.h"

/* =========================================================================
 * KiraOS Bare-Metal 2D SDF Graphics & Smooth Typography Engine (ksdf_*)
 * Pure freestanding C11, zero libc, zero FPU/SSE, zero dynamic allocation,
 * zero mutable globals (0 B .bss, 0 B .data).
 * ========================================================================= */

#define KSDF_MAX_SPAN     4096U
#define KSDF_FP_SHIFT     8U
#define KSDF_FP_ONE       256
#define KSDF_FP_HALF      128
#define KSDF_WU_SHIFT     16U
#define KSDF_FONT_FIRST   32U
#define KSDF_FONT_LAST    126U
#define KSDF_FONT_COUNT   95U
#define KSDF_GLYPH_W      8U
#define KSDF_GLYPH_H      12U
#define KSDF_HI_W         18U
#define KSDF_HI_H         26U
#define KSDF_AA_W         10U
#define KSDF_AA_H         14U
#define KSDF_SELFTEST_DIM 64U
#define KSDF_MAX_FP_RAD   0x003FFFFFU

typedef struct {
    u32 *pixels;
    u32  width;
    u32  height;
    u32  stride;
} ksdf_surface_t;

/* Compile-time reciprocal lookup table for 1D box blur windows (2*r + 1) */
static const u32 g_ksdf_blur_inv[KSDF_MAX_BLUR_RADIUS + 1U] = {
    16777216U, 5592406U, 3355444U, 2396746U, 1864136U, 1525202U, 1290556U, 1118482U,
    986896U, 883012U, 798916U, 729445U, 671089U, 621379U, 578525U, 541201U,
    508401U, 479350U, 453439U, 430186U, 409201U, 390168U, 372828U, 356963U,
    342393U, 328966U, 316552U, 305041U, 294338U, 284360U, 275037U, 266306U,
    258112U, 250407U, 243149U, 236299U, 229825U, 223697U, 217886U, 212370U,
    207127U, 202136U, 197380U, 192842U, 188509U, 184366U, 180401U, 176603U,
    172961U, 169467U, 166112U, 162886U, 159784U, 156797U, 153920U, 151147U,
    148471U, 145889U, 143396U, 140986U, 138655U, 136401U, 134218U, 132105U,
    130056U
};

/* =========================================================================
 * Volatile memory helpers & pure integer fixed-point math
 * ========================================================================= */

static void ksdf_zero_u8(u8 *dst, usize count) {
    volatile u8 *p = (volatile u8 *)dst;
    for (usize i = 0U; i < count; i++) p[i] = 0U;
}

static void ksdf_fill_u32_vol(u32 *dst, usize count, u32 val) {
    volatile u32 *p = (volatile u32 *)dst;
    for (usize i = 0U; i < count; i++) p[i] = val;
}

static inline u32 ksdf_min_u32(u32 a, u32 b) { return (a < b) ? a : b; }
static inline i32 ksdf_abs_i32(i32 v) {
    return (v < 0) ? ((v == INT32_MIN) ? INT32_MAX : -v) : v;
}

static inline i32 ksdf_clamp_i32(i32 v, i32 lo, i32 hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static inline i32 ksdf_clamp_i64_to_i32(i64 v, i32 lo, i32 hi) {
    if (v < (i64)lo) return lo;
    if (v > (i64)hi) return hi;
    return (i32)v;
}

static inline u32 ksdf_add_sat_u32(u32 a, u32 b) {
    return (a <= UINT32_MAX - b) ? (a + b) : UINT32_MAX;
}

static inline bool ksdf_rect_safe(u32 x, u32 y, u32 w, u32 h) {
    return (w > 0U && h > 0U &&
            x <= 0x7FFFFFFFU && y <= 0x7FFFFFFFU &&
            w <= 0x7FFFFFFFU - x && h <= 0x7FFFFFFFU - y);
}

static inline u32 ksdf_div255(u32 v) {
    u32 t = v + 128U;
    return (t + (t >> 8)) >> 8;
}

static u32 ksdf_isqrt64(u64 n) {
    if (n == 0ULL) return 0U;
    u64 bit = 1ULL << 62;
    while (bit > n) bit >>= 2;
    u64 res = 0ULL;
    while (bit != 0ULL) {
        if (n >= res + bit) {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return (u32)res;
}

static bool ksdf_get_fb_surface(ksdf_surface_t *out) {
    if (!out) return false;
    const fb_info_t *info = fb_get_info();
    if (!info || !info->pixels || info->width == 0U || info->height == 0U ||
        info->width > 0x3FFFFFFFU || info->height > 0x3FFFFFFFU) {
        out->pixels = NULL;
        out->width  = 0U;
        out->height = 0U;
        out->stride = 0U;
        return false;
    }
    u32 stride = info->width;
    if (info->pitch >= info->width * 4U && (info->pitch & 3U) == 0U) {
        stride = info->pitch >> 2;
    }
    if (stride < info->width) {
        out->pixels = NULL;
        out->width  = 0U;
        out->height = 0U;
        out->stride = 0U;
        return false;
    }
    out->pixels = info->pixels;
    out->width  = info->width;
    out->height = info->height;
    out->stride = stride;
    return true;
}

/* =========================================================================
 * Color & Porter-Duff ARGB blending primitives
 * ========================================================================= */

u32 ksdf_blend_argb(u32 dst, u32 src) {
    u32 sa = (src >> 24) & 0xFFU;
    if (sa == 0xFFU) return src;
    if (sa == 0U)    return dst;

    u32 inv = 255U - sa;
    u32 rr  = ksdf_div255(((src >> 16) & 0xFFU) * sa + ((dst >> 16) & 0xFFU) * inv);
    u32 rg  = ksdf_div255(((src >> 8)  & 0xFFU) * sa + ((dst >> 8)  & 0xFFU) * inv);
    u32 rb  = ksdf_div255((src & 0xFFU)         * sa + (dst & 0xFFU)         * inv);
    return 0xFF000000U | (rr << 16) | (rg << 8) | rb;
}

u32 ksdf_scale_alpha(u32 argb, u32 cov_0_255) {
    if (cov_0_255 >= 255U) return argb;
    if (cov_0_255 == 0U)   return argb & 0x00FFFFFFU;
    u32 na = ksdf_div255(((argb >> 24) & 0xFFU) * cov_0_255);
    return (na << 24) | (argb & 0x00FFFFFFU);
}

u32 ksdf_lerp_argb(u32 c0, u32 c1, u32 t_0_255) {
    if (t_0_255 == 0U)   return c0;
    if (t_0_255 >= 255U) return c1;
    u32 inv = 255U - t_0_255;
    u32 a = ksdf_div255(((c0 >> 24) & 0xFFU) * inv + ((c1 >> 24) & 0xFFU) * t_0_255);
    u32 r = ksdf_div255(((c0 >> 16) & 0xFFU) * inv + ((c1 >> 16) & 0xFFU) * t_0_255);
    u32 g = ksdf_div255(((c0 >> 8)  & 0xFFU) * inv + ((c1 >> 8)  & 0xFFU) * t_0_255);
    u32 b = ksdf_div255((c0 & 0xFFU)         * inv + (c1 & 0xFFU)         * t_0_255);
    return (a << 24) | (r << 16) | (g << 8) | b;
}

static inline void ksdf_put_cov_surf(const ksdf_surface_t *s,
                                     i32 x, i32 y, u32 argb, u32 cov) {
    if (!s || !s->pixels || cov == 0U || x < 0 || y < 0) return;
    u32 ux = (u32)x;
    u32 uy = (u32)y;
    if (ux >= s->width || uy >= s->height) return;
    u32 scaled = (cov >= 255U) ? argb : ksdf_scale_alpha(argb, cov);
    u32 sa = (scaled >> 24) & 0xFFU;
    if (sa == 0U) return;
    usize idx = (usize)uy * (usize)s->stride + (usize)ux;
    s->pixels[idx] = (sa == 0xFFU) ? scaled : ksdf_blend_argb(s->pixels[idx], scaled);
}

static void ksdf_fill_span_surf(const ksdf_surface_t *s,
                                u32 x0, u32 x1_excl, u32 y, u32 argb) {
    if (!s || !s->pixels || y >= s->height || x0 >= x1_excl || x0 >= s->width) return;
    u32 ex = ksdf_min_u32(x1_excl, s->width);
    u32 sa = (argb >> 24) & 0xFFU;
    if (sa == 0U) return;
    u32 *row = s->pixels + (usize)y * (usize)s->stride;
    if (sa == 0xFFU) {
        volatile u32 *vrow = (volatile u32 *)row;
        for (u32 x = x0; x < ex; x++) vrow[x] = argb;
    } else {
        for (u32 x = x0; x < ex; x++) row[x] = ksdf_blend_argb(row[x], argb);
    }
}

/* =========================================================================
 * Fast 2-pass separable O(1)/pixel box blur (Liquid Glass / Acrylic)
 * ========================================================================= */

static inline u32 ksdf_get_blur_inv(u32 radius) {
    if (radius <= KSDF_MAX_BLUR_RADIUS) {
        return g_ksdf_blur_inv[radius];
    }
    u32 win = 2U * KSDF_MAX_BLUR_RADIUS + 1U;
    return (u32)(((1ULL << 24) + (u64)win - 1ULL) / (u64)win);
}

static inline u32 ksdf_blur_avg(u32 sum, u32 inv) {
    u32 v = (u32)(((u64)sum * (u64)inv) >> 24);
    return (v > 255U) ? 255U : v;
}

static void ksdf_blur_1d_pass(u32 *base, u32 *scratch, u32 len,
                              usize step, u32 rad, u32 inv) {
    if (!base || !scratch || len <= 1U || len > KSDF_MAX_SPAN) return;

    volatile u32 *dst_scratch = (volatile u32 *)scratch;
    for (u32 i = 0U; i < len; i++) {
        dst_scratch[i] = base[(usize)i * step];
    }

    u32 p0  = scratch[0];
    u32 rep = rad + 1U;
    u32 sa  = ((p0 >> 24) & 0xFFU) * rep;
    u32 sr  = ((p0 >> 16) & 0xFFU) * rep;
    u32 sg  = ((p0 >> 8)  & 0xFFU) * rep;
    u32 sb  = (p0 & 0xFFU)         * rep;

    for (u32 k = 1U; k <= rad; k++) {
        u32 idx = (k < len) ? k : (len - 1U);
        u32 px  = scratch[idx];
        sa += (px >> 24) & 0xFFU;
        sr += (px >> 16) & 0xFFU;
        sg += (px >> 8)  & 0xFFU;
        sb += px & 0xFFU;
    }

    for (u32 i = 0U; i < len; i++) {
        u32 oa  = ksdf_blur_avg(sa, inv);
        u32 or_ = ksdf_blur_avg(sr, inv);
        u32 og  = ksdf_blur_avg(sg, inv);
        u32 ob  = ksdf_blur_avg(sb, inv);
        base[(usize)i * step] = (oa << 24) | (or_ << 16) | (og << 8) | ob;

        u32 add_idx = (i + rad + 1U < len) ? (i + rad + 1U) : (len - 1U);
        u32 rem_idx = (i > rad) ? (i - rad) : 0U;
        u32 padd    = scratch[add_idx];
        u32 prem    = scratch[rem_idx];

        sa = sa + ((padd >> 24) & 0xFFU) - ((prem >> 24) & 0xFFU);
        sr = sr + ((padd >> 16) & 0xFFU) - ((prem >> 16) & 0xFFU);
        sg = sg + ((padd >> 8)  & 0xFFU) - ((prem >> 8)  & 0xFFU);
        sb = sb + (padd & 0xFFU)         - (prem & 0xFFU);
    }
}

static void ksdf_blur_rect_surf(const ksdf_surface_t *s,
                                u32 x, u32 y, u32 w, u32 h, u32 radius) {
    if (!s || !s->pixels || w == 0U || h == 0U || radius == 0U) return;
    if (x >= s->width || y >= s->height) return;

    u32 cw = ksdf_min_u32(w, s->width - x);
    u32 ch = ksdf_min_u32(h, s->height - y);
    if (cw > KSDF_MAX_SPAN) cw = KSDF_MAX_SPAN;
    if (ch > KSDF_MAX_SPAN) ch = KSDF_MAX_SPAN;
    if (cw <= 1U && ch <= 1U) return;

    u32 rad = (radius > KSDF_MAX_BLUR_RADIUS) ? KSDF_MAX_BLUR_RADIUS : radius;
    u32 inv = ksdf_get_blur_inv(rad);
    u32 scratch_line[KSDF_MAX_SPAN];

    /* Pass 1: Horizontal O(1)/pixel running sum */
    if (cw > 1U) {
        for (u32 row = 0U; row < ch; row++) {
            u32 *fb_row = s->pixels + (usize)(y + row) * (usize)s->stride + (usize)x;
            ksdf_blur_1d_pass(fb_row, scratch_line, cw, 1U, rad, inv);
        }
    }

    /* Pass 2: Vertical O(1)/pixel running sum */
    if (ch > 1U) {
        for (u32 col = 0U; col < cw; col++) {
            u32 *fb_col = s->pixels + (usize)y * (usize)s->stride + (usize)(x + col);
            ksdf_blur_1d_pass(fb_col, scratch_line, ch, (usize)s->stride, rad, inv);
        }
    }
}

void ksdf_blur_rect(u32 x, u32 y, u32 w, u32 h, u32 radius) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_blur_rect_surf(&surf, x, y, w, h, radius);
}

/* =========================================================================
 * Analytical SDF anti-aliased rounded rectangles, borders, gradients, shadows
 * ========================================================================= */

static inline u32 ksdf_dist_to_fill_cov(i32 dist_fp) {
    if (dist_fp <= -KSDF_FP_HALF) return 255U;
    if (dist_fp >=  KSDF_FP_HALF) return 0U;
    i32 cov = KSDF_FP_HALF - dist_fp;
    return (cov >= 255) ? 255U : ((cov <= 0) ? 0U : (u32)cov);
}

static inline u32 ksdf_dist_to_ring_cov(i32 dist_fp, i32 half_width_fp) {
    return ksdf_dist_to_fill_cov(ksdf_abs_i32(dist_fp) - half_width_fp);
}

static inline i32 ksdf_corner_dist_fp(i32 dx_fp, i32 dy_fp, i32 r_fp) {
    u64 d2 = (u64)((i64)dx_fp * (i64)dx_fp + (i64)dy_fp * (i64)dy_fp);
    return (i32)ksdf_isqrt64(d2) - r_fp;
}

static void ksdf_plot_4corners(const ksdf_surface_t *s, u32 x, u32 y,
                               u32 w, u32 h, u32 col, u32 row,
                               u32 argb, u32 cov) {
    u32 px_l   = x + col;
    u32 px_r   = x + w - 1U - col;
    u32 py_top = y + row;
    u32 py_bot = y + h - 1U - row;
    ksdf_put_cov_surf(s, (i32)px_l, (i32)py_top, argb, cov);
    if (px_r != px_l) ksdf_put_cov_surf(s, (i32)px_r, (i32)py_top, argb, cov);
    if (py_bot != py_top) {
        ksdf_put_cov_surf(s, (i32)px_l, (i32)py_bot, argb, cov);
        if (px_r != px_l) ksdf_put_cov_surf(s, (i32)px_r, (i32)py_bot, argb, cov);
    }
}

static void ksdf_fill_rrect_aa_surf(const ksdf_surface_t *s,
                                    u32 x, u32 y, u32 w, u32 h, u32 r, u32 argb) {
    if (!s || !s->pixels || ((argb >> 24) & 0xFFU) == 0U) return;
    if (!ksdf_rect_safe(x, y, w, h) || x >= s->width || y >= s->height) return;

    u32 rad = ksdf_min_u32(r, ksdf_min_u32(w >> 1, h >> 1));
    if (rad > KSDF_MAX_FP_RAD) rad = KSDF_MAX_FP_RAD;
    if (rad == 0U) {
        u32 ey = ksdf_min_u32(y + h, s->height);
        for (u32 py = y; py < ey; py++) ksdf_fill_span_surf(s, x, x + w, py, argb);
        return;
    }

    u32 mid_y0 = y + rad;
    u32 mid_y1 = y + h - rad;
    if (mid_y1 > mid_y0) {
        u32 ey = ksdf_min_u32(mid_y1, s->height);
        for (u32 py = mid_y0; py < ey; py++) ksdf_fill_span_surf(s, x, x + w, py, argb);
    }

    i32 r_fp = (i32)(rad << KSDF_FP_SHIFT);
    u32 cx_l = x + rad;
    u32 cx_r = x + w - rad;

    for (u32 row = 0U; row < rad; row++) {
        u32 py_top = y + row;
        u32 py_bot = y + h - 1U - row;
        i32 dy_fp  = (i32)((rad - row) << KSDF_FP_SHIFT) - KSDF_FP_HALF;

        if (cx_r > cx_l) {
            if (py_top < s->height) ksdf_fill_span_surf(s, cx_l, cx_r, py_top, argb);
            if (py_bot < s->height && py_bot != py_top) {
                ksdf_fill_span_surf(s, cx_l, cx_r, py_bot, argb);
            }
        }
        for (u32 col = 0U; col < rad; col++) {
            i32 dx_fp = (i32)((rad - col) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
            u32 cov   = ksdf_dist_to_fill_cov(ksdf_corner_dist_fp(dx_fp, dy_fp, r_fp));
            if (cov != 0U) ksdf_plot_4corners(s, x, y, w, h, col, row, argb, cov);
        }
    }
}

void ksdf_fill_rrect_aa(u32 x, u32 y, u32 w, u32 h, u32 r, u32 argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_fill_rrect_aa_surf(&surf, x, y, w, h, r, argb);
}

static void ksdf_draw_rrect_border_aa_surf(const ksdf_surface_t *s,
                                           u32 x, u32 y, u32 w, u32 h, u32 r, u32 argb) {
    if (!s || !s->pixels || w < 2U || h < 2U || ((argb >> 24) & 0xFFU) == 0U) return;
    if (!ksdf_rect_safe(x, y, w, h) || x >= s->width || y >= s->height) return;

    u32 rad = ksdf_min_u32(r, ksdf_min_u32(w >> 1, h >> 1));
    u32 hx0 = x + rad;
    u32 hx1 = x + w - rad;
    if (hx1 > hx0) {
        ksdf_fill_span_surf(s, hx0, hx1, y, argb);
        ksdf_fill_span_surf(s, hx0, hx1, y + h - 1U, argb);
    }

    u32 vy0 = y + rad;
    u32 vy1 = y + h - rad;
    for (u32 py = vy0; py < vy1 && py < s->height; py++) {
        ksdf_put_cov_surf(s, (i32)x, (i32)py, argb, 255U);
        ksdf_put_cov_surf(s, (i32)(x + w - 1U), (i32)py, argb, 255U);
    }
    if (rad == 0U || rad > KSDF_MAX_FP_RAD) return;

    i32 r_mid_fp = (i32)(rad << KSDF_FP_SHIFT) - KSDF_FP_HALF;
    for (u32 row = 0U; row < rad; row++) {
        i32 dy_fp = (i32)((rad - row) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
        for (u32 col = 0U; col < rad; col++) {
            i32 dx_fp = (i32)((rad - col) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
            i32 dist  = ksdf_corner_dist_fp(dx_fp, dy_fp, r_mid_fp);
            u32 cov   = ksdf_dist_to_ring_cov(dist, KSDF_FP_HALF);
            if (cov != 0U) ksdf_plot_4corners(s, x, y, w, h, col, row, argb, cov);
        }
    }
}

void ksdf_draw_rrect_border_aa(u32 x, u32 y, u32 w, u32 h, u32 r, u32 argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_draw_rrect_border_aa_surf(&surf, x, y, w, h, r, argb);
}

static void ksdf_draw_rrect_stroke_aa_surf(const ksdf_surface_t *s,
                                           u32 x, u32 y, u32 w, u32 h, u32 r,
                                           u32 thickness, u32 argb) {
    if (!s || !s->pixels || ((argb >> 24) & 0xFFU) == 0U) return;
    if (!ksdf_rect_safe(x, y, w, h) || x >= s->width || y >= s->height) return;

    u32 t = (thickness == 0U) ? 1U : thickness;
    u32 half_w = w >> 1;
    u32 half_h = h >> 1;
    u32 rad = ksdf_min_u32(r, ksdf_min_u32(half_w, half_h));

    if (t >= half_w + (w & 1U) || t >= half_h + (h & 1U)) {
        ksdf_fill_rrect_aa_surf(s, x, y, w, h, rad, argb);
        return;
    }

    u32 corner_dim = (rad > t) ? rad : t;

    u32 hx0 = x + corner_dim;
    u32 hx1 = x + w - corner_dim;
    if (hx1 > hx0) {
        for (u32 k = 0U; k < t; k++) {
            ksdf_fill_span_surf(s, hx0, hx1, y + k, argb);
            ksdf_fill_span_surf(s, hx0, hx1, y + h - 1U - k, argb);
        }
    }

    u32 vy0 = y + corner_dim;
    u32 vy1 = y + h - corner_dim;
    if (vy1 > vy0) {
        u32 ey = ksdf_min_u32(vy1, s->height);
        u32 rx0 = x + w - t;
        for (u32 py = vy0; py < ey; py++) {
            ksdf_fill_span_surf(s, x, x + t, py, argb);
            ksdf_fill_span_surf(s, rx0, x + w, py, argb);
        }
    }

    if (rad == 0U) {
        for (u32 k = 0U; k < t; k++) {
            ksdf_fill_span_surf(s, x, x + t, y + k, argb);
            ksdf_fill_span_surf(s, x + w - t, x + w, y + k, argb);
            ksdf_fill_span_surf(s, x, x + t, y + h - 1U - k, argb);
            ksdf_fill_span_surf(s, x + w - t, x + w, y + h - 1U - k, argb);
        }
        return;
    }

    if (rad > KSDF_MAX_FP_RAD || t > KSDF_MAX_FP_RAD) return;

    i32 r_fp      = (i32)rad * KSDF_FP_ONE;
    i32 half_t_fp = (i32)t * KSDF_FP_HALF;
    for (u32 row = 0U; row < corner_dim; row++) {
        i32 dy_fp = ((i32)rad - (i32)row) * KSDF_FP_ONE - KSDF_FP_HALF;
        for (u32 col = 0U; col < corner_dim; col++) {
            i32 dx_fp = ((i32)rad - (i32)col) * KSDF_FP_ONE - KSDF_FP_HALF;
            i32 sd_outer_fp;
            if (dx_fp > 0 && dy_fp > 0) {
                sd_outer_fp = ksdf_corner_dist_fp(dx_fp, dy_fp, r_fp);
            } else {
                i32 max_d = (dx_fp > dy_fp) ? dx_fp : dy_fp;
                sd_outer_fp = max_d - r_fp;
            }
            u32 cov = ksdf_dist_to_ring_cov(sd_outer_fp + half_t_fp, half_t_fp);
            if (cov != 0U) {
                ksdf_plot_4corners(s, x, y, w, h, col, row, argb, cov);
            }
        }
    }
}

void ksdf_draw_rrect_stroke_aa(u32 x, u32 y, u32 w, u32 h, u32 r,
                               u32 thickness, u32 argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_draw_rrect_stroke_aa_surf(&surf, x, y, w, h, r, thickness, argb);
}

static void ksdf_draw_focus_dual_ring_aa_surf(const ksdf_surface_t *s,
                                              u32 x, u32 y, u32 w, u32 h, u32 r,
                                              u32 outer_px, u32 inner_px,
                                              u32 outer_argb, u32 inner_argb) {
    if (!s || !s->pixels || !ksdf_rect_safe(x, y, w, h)) return;
    if (x >= s->width || y >= s->height) return;

    if (outer_px > 0U) {
        ksdf_draw_rrect_stroke_aa_surf(s, x, y, w, h, r, outer_px, outer_argb);
    }

    if (inner_px > 0U) {
        if (outer_px <= 0x7FFFFFFFU - x && outer_px <= 0x7FFFFFFFU - y &&
            outer_px < (w >> 1) + (w & 1U) && outer_px < (h >> 1) + (h & 1U)) {
            u32 inset2 = outer_px << 1;
            u32 ix = x + outer_px;
            u32 iy = y + outer_px;
            u32 iw = w - inset2;
            u32 ih = h - inset2;
            u32 ir = (r > outer_px) ? (r - outer_px) : 0U;
            ksdf_draw_rrect_stroke_aa_surf(s, ix, iy, iw, ih, ir, inner_px, inner_argb);
        }
    }
}

void ksdf_draw_focus_dual_ring_aa(u32 x, u32 y, u32 w, u32 h, u32 r,
                                  u32 outer_px, u32 inner_px,
                                  u32 outer_argb, u32 inner_argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_draw_focus_dual_ring_aa_surf(&surf, x, y, w, h, r,
                                      outer_px, inner_px,
                                      outer_argb, inner_argb);
}

void ksdf_fill_rrect_gradient_v_aa(u32 x, u32 y, u32 w, u32 h, u32 r,
                                   u32 top_argb, u32 bot_argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf) || !ksdf_rect_safe(x, y, w, h)) return;
    if (x >= surf.width || y >= surf.height) return;

    u32 rad   = ksdf_min_u32(r, ksdf_min_u32(w >> 1, h >> 1));
    if (rad > KSDF_MAX_FP_RAD) rad = KSDF_MAX_FP_RAD;
    i32 r_fp  = (i32)(rad << KSDF_FP_SHIFT);
    u32 denom = (h > 1U) ? (h - 1U) : 1U;

    for (u32 row = 0U; row < h; row++) {
        u32 py = y + row;
        if (py >= surf.height) break;
        u32 t_val    = (u32)(((u64)row * 255ULL) / (u64)denom);
        u32 col_argb = ksdf_lerp_argb(top_argb, bot_argb, t_val);

        if (rad == 0U || (row >= rad && row < h - rad)) {
            ksdf_fill_span_surf(&surf, x, x + w, py, col_argb);
        } else {
            u32 rel_y = (row < rad) ? row : (h - 1U - row);
            i32 dy_fp = (i32)((rad - rel_y) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
            if (w > 2U * rad) ksdf_fill_span_surf(&surf, x + rad, x + w - rad, py, col_argb);
            for (u32 col = 0U; col < rad; col++) {
                i32 dx_fp = (i32)((rad - col) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
                u32 cov   = ksdf_dist_to_fill_cov(ksdf_corner_dist_fp(dx_fp, dy_fp, r_fp));
                if (cov == 0U) continue;
                ksdf_put_cov_surf(&surf, (i32)(x + col), (i32)py, col_argb, cov);
                ksdf_put_cov_surf(&surf, (i32)(x + w - 1U - col), (i32)py, col_argb, cov);
            }
        }
    }
}

void ksdf_fill_rrect_shadow(u32 x, u32 y, u32 w, u32 h, u32 r,
                            u32 spread, u32 shadow_argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf) || spread == 0U) return;
    if (!ksdf_rect_safe(x, y, w, h) || ((shadow_argb >> 24) & 0xFFU) == 0U) return;
    if (surf.width == 0U || surf.height == 0U) return;

    u32 sp    = ksdf_min_u32(spread, 32U);
    u32 rad   = ksdf_min_u32(r, ksdf_min_u32(w >> 1, h >> 1));
    if (rad > KSDF_MAX_FP_RAD) rad = KSDF_MAX_FP_RAD;

    i32 min_x = ksdf_clamp_i64_to_i32((i64)x - (i64)sp, 0, (i32)surf.width - 1);
    i32 min_y = ksdf_clamp_i64_to_i32((i64)y - (i64)sp, 0, (i32)surf.height - 1);
    i32 max_x = ksdf_clamp_i64_to_i32((i64)x + (i64)w + (i64)sp, 0, (i32)surf.width);
    i32 max_y = ksdf_clamp_i64_to_i32((i64)y + (i64)h + (i64)sp, 0, (i32)surf.height);
    if (min_x >= max_x || min_y >= max_y) return;

    i32 ix0 = (i32)(x + rad), ix1 = (i32)(x + w - rad);
    i32 iy0 = (i32)(y + rad), iy1 = (i32)(y + h - rad);
    i32 r_fp  = (i32)(rad << KSDF_FP_SHIFT);
    i32 sp_fp = (i32)(sp << KSDF_FP_SHIFT);

    for (i32 py = min_y; py < max_y; py++) {
        i32 dy = (py < iy0) ? (iy0 - py) : ((py >= iy1) ? (py - iy1 + 1) : 0);
        if (dy > (i32)KSDF_MAX_FP_RAD) continue;
        for (i32 px = min_x; px < max_x; px++) {
            i32 dx = (px < ix0) ? (ix0 - px) : ((px >= ix1) ? (px - ix1 + 1) : 0);
            if (dx > (i32)KSDF_MAX_FP_RAD) continue;
            i32 dist_fp = ksdf_corner_dist_fp(dx << KSDF_FP_SHIFT,
                                              dy << KSDF_FP_SHIFT, r_fp);
            if (dist_fp <= 0 || dist_fp >= sp_fp) continue;
            u32 t   = ((u32)(sp_fp - dist_fp) * 255U) / (u32)sp_fp;
            u32 cov = ksdf_div255(t * t);
            if (cov != 0U) ksdf_put_cov_surf(&surf, px, py, shadow_argb, cov);
        }
    }
}

static void ksdf_draw_glass_specular_top_surf(const ksdf_surface_t *s,
                                              u32 x, u32 y, u32 w, u32 h, u32 r,
                                              u32 border_argb) {
    if (!s || !s->pixels || w < 6U || h < 6U) return;
    if (!ksdf_rect_safe(x, y, w, h) || x >= s->width || y >= s->height) return;
    u32 ba = (border_argb >> 24) & 0xFFU;
    if (ba == 0U) return;
    u32 spec_a = ksdf_div255(ba * 116U);
    if (spec_a == 0U) return;
    u32 spec_argb = (spec_a << 24) | 0x00FFFFFFU;

    u32 ix = x + 1U;
    u32 iy = y + 1U;
    u32 iw = w - 2U;
    u32 ih = h - 2U;
    u32 ir = (r > 1U) ? ksdf_min_u32(r - 1U, ksdf_min_u32(iw >> 1, ih >> 1)) : 0U;

    u32 hx0 = ix + ir;
    u32 hx1 = ix + iw - ir;
    if (hx1 > hx0) {
        ksdf_fill_span_surf(s, hx0, hx1, iy, spec_argb);
        if (ih >= 8U) {
            u32 bot_a = spec_a >> 2;
            if (bot_a > 0U) {
                ksdf_fill_span_surf(s, hx0, hx1, iy + ih - 1U, (bot_a << 24) | 0x00FFFFFFU);
            }
        }
    }
    if (ir == 0U || ir > KSDF_MAX_FP_RAD) return;

    i32 r_mid_fp = (i32)(ir << KSDF_FP_SHIFT) - KSDF_FP_HALF;
    for (u32 row = 0U; row < ir; row++) {
        u32 lin  = ((ir - row) * 255U) / ir;
        u32 fade = ksdf_div255(lin * (128U + (lin >> 1)));
        i32 dy_fp = (i32)((ir - row) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
        for (u32 col = 0U; col < ir; col++) {
            i32 dx_fp = (i32)((ir - col) << KSDF_FP_SHIFT) - KSDF_FP_HALF;
            i32 dist  = ksdf_corner_dist_fp(dx_fp, dy_fp, r_mid_fp);
            u32 cov   = ksdf_dist_to_ring_cov(dist, KSDF_FP_HALF);
            if (cov == 0U) continue;
            u32 scov = ksdf_div255(cov * fade);
            if (scov == 0U) continue;
            u32 px_l = ix + col;
            u32 px_r = ix + iw - 1U - col;
            u32 py   = iy + row;
            ksdf_put_cov_surf(s, (i32)px_l, (i32)py, spec_argb, scov);
            if (px_r != px_l) ksdf_put_cov_surf(s, (i32)px_r, (i32)py, spec_argb, scov);
        }
    }
}

static void ksdf_fill_rrect_glass_surf(const ksdf_surface_t *s,
                                       u32 x, u32 y, u32 w, u32 h, u32 r,
                                       u32 tint_argb, u32 border_argb, u32 blur_radius) {
    if (!s || !s->pixels || !ksdf_rect_safe(x, y, w, h)) return;
    if (blur_radius > 0U) ksdf_blur_rect_surf(s, x, y, w, h, blur_radius);
    ksdf_fill_rrect_aa_surf(s, x, y, w, h, r, tint_argb);
    ksdf_draw_glass_specular_top_surf(s, x, y, w, h, r, border_argb);
    ksdf_draw_rrect_border_aa_surf(s, x, y, w, h, r, border_argb);
}

void ksdf_fill_rrect_glass(u32 x, u32 y, u32 w, u32 h, u32 r,
                           u32 tint_argb, u32 border_argb, u32 blur_radius) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_fill_rrect_glass_surf(&surf, x, y, w, h, r, tint_argb, border_argb, blur_radius);
}

/* =========================================================================
 * Anti-aliased circles, rings, and Xiaolin Wu integer lines
 * ========================================================================= */

static void ksdf_fill_circle_aa_surf(const ksdf_surface_t *s,
                                     i32 cx, i32 cy, i32 r, u32 argb) {
    if (!s || !s->pixels || r <= 0 || r > (i32)KSDF_MAX_FP_RAD) return;
    if (((argb >> 24) & 0xFFU) == 0U) return;

    i32 y0 = ksdf_clamp_i64_to_i32((i64)cy - (i64)r - 1, 0, (i32)s->height);
    i32 y1 = ksdf_clamp_i64_to_i32((i64)cy + (i64)r + 2, 0, (i32)s->height);
    i32 x0 = ksdf_clamp_i64_to_i32((i64)cx - (i64)r - 1, 0, (i32)s->width);
    i32 x1 = ksdf_clamp_i64_to_i32((i64)cx + (i64)r + 2, 0, (i32)s->width);
    if (x0 >= x1 || y0 >= y1) return;

    i32 r_fp     = r << KSDF_FP_SHIFT;
    i64 inner_r2 = (r > 1) ? ((i64)(r - 1) * (i64)(r - 1)) : 0;
    i64 outer_r2 = (i64)(r + 1) * (i64)(r + 1);

    for (i32 py = y0; py < y1; py++) {
        i64 dy  = (i64)py - (i64)cy;
        i64 dy2 = dy * dy;
        for (i32 px = x0; px < x1; px++) {
            i64 dx = (i64)px - (i64)cx;
            i64 d2 = dx * dx + dy2;
            if (d2 <= inner_r2) {
                ksdf_put_cov_surf(s, px, py, argb, 255U);
            } else if (d2 <= outer_r2) {
                i32 dist = ksdf_corner_dist_fp((i32)(dx * KSDF_FP_ONE),
                                               (i32)(dy * KSDF_FP_ONE), r_fp);
                u32 cov  = ksdf_dist_to_fill_cov(dist);
                if (cov != 0U) ksdf_put_cov_surf(s, px, py, argb, cov);
            }
        }
    }
}

void ksdf_fill_circle_aa(i32 cx, i32 cy, i32 r, u32 argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_fill_circle_aa_surf(&surf, cx, cy, r, argb);
}

void ksdf_draw_ring_aa(i32 cx, i32 cy, i32 r, u32 thickness, u32 argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf) || r <= 0 || r > (i32)KSDF_MAX_FP_RAD) return;
    if (thickness == 0U || thickness > KSDF_MAX_FP_RAD) return;
    if (((argb >> 24) & 0xFFU) == 0U) return;

    i32 half_t = (i32)(thickness << (KSDF_FP_SHIFT - 1U));
    i64 pad    = (i64)((thickness + 3U) >> 1) + 1;
    i32 y0     = ksdf_clamp_i64_to_i32((i64)cy - (i64)r - pad, 0, (i32)surf.height);
    i32 y1     = ksdf_clamp_i64_to_i32((i64)cy + (i64)r + pad + 1, 0, (i32)surf.height);
    i32 x0     = ksdf_clamp_i64_to_i32((i64)cx - (i64)r - pad, 0, (i32)surf.width);
    i32 x1     = ksdf_clamp_i64_to_i32((i64)cx + (i64)r + pad + 1, 0, (i32)surf.width);
    if (x0 >= x1 || y0 >= y1) return;
    i32 r_fp   = r << KSDF_FP_SHIFT;

    for (i32 py = y0; py < y1; py++) {
        i64 dy = (i64)py - (i64)cy;
        if (dy < -(i64)KSDF_MAX_FP_RAD || dy > (i64)KSDF_MAX_FP_RAD) continue;
        i32 dy_fp = (i32)(dy * KSDF_FP_ONE);
        for (i32 px = x0; px < x1; px++) {
            i64 dx = (i64)px - (i64)cx;
            if (dx < -(i64)KSDF_MAX_FP_RAD || dx > (i64)KSDF_MAX_FP_RAD) continue;
            i32 dist = ksdf_corner_dist_fp((i32)(dx * KSDF_FP_ONE), dy_fp, r_fp);
            u32 cov  = ksdf_dist_to_ring_cov(dist, half_t);
            if (cov != 0U) ksdf_put_cov_surf(&surf, px, py, argb, cov);
        }
    }
}

static void ksdf_draw_line_aa_surf(const ksdf_surface_t *s,
                                   i32 x0, i32 y0, i32 x1, i32 y1, u32 argb) {
    if (!s || !s->pixels || ((argb >> 24) & 0xFFU) == 0U) return;
    i64 dx = (i64)x1 - (i64)x0;
    i64 dy = (i64)y1 - (i64)y0;
    if (dx < 0) dx = -dx;
    if (dy < 0) dy = -dy;
    if (dx == 0 && dy == 0) {
        ksdf_put_cov_surf(s, x0, y0, argb, 255U);
        return;
    }

    bool steep = (dy > dx);
    if (steep) { i32 t = x0; x0 = y0; y0 = t; t = x1; x1 = y1; y1 = t; }
    if (x0 > x1) { i32 t = x0; x0 = x1; x1 = t; t = y0; y0 = y1; y1 = t; }

    i64 span = (i64)x1 - (i64)x0;
    if (span <= 0) return;
    i64 main_lim  = (i64)(steep ? s->height : s->width);
    i64 cross_lim = (i64)(steep ? s->width  : s->height);
    if (main_lim <= 0 || cross_lim <= 0) return;
    i64 xs = ((i64)x0 < 0) ? 0 : (i64)x0;
    i64 xe = ((i64)x1 >= main_lim) ? (main_lim - 1) : (i64)x1;
    if (xs > xe) return;
    i64 wu_one = 1LL << KSDF_WU_SHIFT;
    i64 grad   = (((i64)y1 - (i64)y0) * wu_one) / span;
    i64 intery = (i64)y0 * wu_one + grad * (xs - (i64)x0);

    for (i64 x = xs; x <= xe; x++) {
        i64 iy64 = (intery >= 0) ? (intery >> KSDF_WU_SHIFT)
                 : -(((-intery) + wu_one - 1) >> KSDF_WU_SHIFT);
        if (iy64 >= -1 && iy64 < cross_lim) {
            i32 ix   = (i32)x;
            i32 iy   = (i32)iy64;
            u32 frac = (u32)(((u64)intery >> (KSDF_WU_SHIFT - 8U)) & 0xFFU);
            if (steep) {
                ksdf_put_cov_surf(s, iy,     ix, argb, 255U - frac);
                ksdf_put_cov_surf(s, iy + 1, ix, argb, frac);
            } else {
                ksdf_put_cov_surf(s, ix, iy,     argb, 255U - frac);
                ksdf_put_cov_surf(s, ix, iy + 1, argb, frac);
            }
        }
        intery += grad;
    }
}

void ksdf_draw_line_aa(i32 x0, i32 y0, i32 x1, i32 y1, u32 argb) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_draw_line_aa_surf(&surf, x0, y0, x1, y1, argb);
}

/* =========================================================================
 * Smooth proportional anti-aliased typography (8x12 master -> 2x EPX + AA)
 * ========================================================================= */

/* Compile-time proportional left-side-bearing & advance tables (ASCII 32..126).
 * Every inked glyph guarantees >= 1px optical air (no narrow glyph collisions
 * on i, l, 1, ', ., :, |, ,, !) while keeping wide glyphs (M, W, m, w) crisp. */
static const uint8_t g_ksdf_glyph_lsb[KSDF_FONT_COUNT] = {
    0U, 2U, 1U, 0U, 1U, 0U, 0U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 2U, 0U,
    1U, 1U, 1U, 1U, 0U, 1U, 1U, 1U, 1U, 1U, 2U, 1U, 1U, 1U, 1U, 1U,
    1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 2U, 1U, 1U, 1U, 0U, 1U, 1U,
    1U, 1U, 1U, 1U, 1U, 1U, 1U, 0U, 1U, 1U, 1U, 2U, 0U, 2U, 1U, 1U,
    2U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 1U, 0U, 1U, 1U,
    1U, 1U, 1U, 1U, 1U, 1U, 1U, 0U, 1U, 1U, 1U, 1U, 1U, 1U, 1U
};

static const uint8_t g_ksdf_glyph_adv[KSDF_FONT_COUNT] = {
    4U, 3U, 6U, 8U, 7U, 8U, 8U, 4U, 5U, 5U, 7U, 7U, 4U, 6U, 3U, 7U,
    7U, 7U, 7U, 7U, 8U, 7U, 7U, 7U, 7U, 7U, 3U, 4U, 6U, 7U, 6U, 7U,
    7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 7U, 5U, 7U, 7U, 7U, 8U, 7U, 7U,
    7U, 7U, 7U, 7U, 7U, 7U, 7U, 8U, 7U, 7U, 7U, 5U, 7U, 5U, 7U, 7U,
    5U, 7U, 7U, 7U, 7U, 7U, 6U, 7U, 7U, 5U, 5U, 7U, 5U, 8U, 7U, 7U,
    7U, 7U, 7U, 7U, 6U, 7U, 7U, 8U, 7U, 7U, 7U, 6U, 5U, 6U, 7U
};

static const u8 g_ksdf_font8x12[KSDF_FONT_COUNT][KSDF_GLYPH_H] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* ' ' */
    {0x00,0x30,0x30,0x30,0x30,0x30,0x30,0x00,0x30,0x30,0x00,0x00}, /* '!' */
    {0x00,0x6C,0x6C,0x6C,0x24,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* '"' */
    {0x00,0x24,0x24,0x7E,0x48,0x48,0xFC,0x48,0x48,0x00,0x00,0x00}, /* '#' */
    {0x18,0x3C,0x66,0x60,0x3C,0x06,0x06,0x66,0x3C,0x18,0x00,0x00}, /* '$' */
    {0x00,0x62,0x64,0x08,0x10,0x20,0x4C,0x8C,0x00,0x00,0x00,0x00}, /* '%' */
    {0x00,0x38,0x6C,0x6C,0x38,0x76,0xDC,0xCC,0x76,0x00,0x00,0x00}, /* '&' */
    {0x00,0x30,0x30,0x60,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* ''' */
    {0x00,0x18,0x30,0x60,0x60,0x60,0x60,0x30,0x18,0x00,0x00,0x00}, /* '(' */
    {0x00,0x60,0x30,0x18,0x18,0x18,0x18,0x30,0x60,0x00,0x00,0x00}, /* ')' */
    {0x00,0x00,0x18,0x7E,0x3C,0x7E,0x18,0x00,0x00,0x00,0x00,0x00}, /* '*' */
    {0x00,0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00,0x00,0x00,0x00}, /* '+' */
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x30,0x60,0x00,0x00}, /* ',' */
    {0x00,0x00,0x00,0x00,0x00,0x7C,0x00,0x00,0x00,0x00,0x00,0x00}, /* '-' */
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x30,0x00,0x00,0x00}, /* '.' */
    {0x00,0x04,0x0C,0x18,0x18,0x30,0x30,0x60,0xC0,0x00,0x00,0x00}, /* '/' */
    {0x00,0x3C,0x66,0x6E,0x76,0x66,0x66,0x66,0x3C,0x00,0x00,0x00}, /* '0' */
    {0x00,0x18,0x38,0x78,0x18,0x18,0x18,0x18,0x7E,0x00,0x00,0x00}, /* '1' */
    {0x00,0x3C,0x66,0x06,0x0C,0x18,0x30,0x60,0x7E,0x00,0x00,0x00}, /* '2' */
    {0x00,0x3C,0x66,0x06,0x1C,0x06,0x06,0x66,0x3C,0x00,0x00,0x00}, /* '3' */
    {0x00,0x0C,0x1C,0x3C,0x6C,0xCC,0xFE,0x0C,0x0C,0x00,0x00,0x00}, /* '4' */
    {0x00,0x7E,0x60,0x60,0x7C,0x06,0x06,0x66,0x3C,0x00,0x00,0x00}, /* '5' */
    {0x00,0x3C,0x60,0x60,0x7C,0x66,0x66,0x66,0x3C,0x00,0x00,0x00}, /* '6' */
    {0x00,0x7E,0x66,0x0C,0x0C,0x18,0x18,0x30,0x30,0x00,0x00,0x00}, /* '7' */
    {0x00,0x3C,0x66,0x66,0x3C,0x66,0x66,0x66,0x3C,0x00,0x00,0x00}, /* '8' */
    {0x00,0x3C,0x66,0x66,0x66,0x3E,0x06,0x0C,0x38,0x00,0x00,0x00}, /* '9' */
    {0x00,0x00,0x00,0x30,0x30,0x00,0x00,0x30,0x30,0x00,0x00,0x00}, /* ':' */
    {0x00,0x00,0x00,0x30,0x30,0x00,0x00,0x30,0x30,0x60,0x00,0x00}, /* ';' */
    {0x00,0x0C,0x18,0x30,0x60,0x30,0x18,0x0C,0x00,0x00,0x00,0x00}, /* '<' */
    {0x00,0x00,0x00,0x7E,0x00,0x00,0x7E,0x00,0x00,0x00,0x00,0x00}, /* '=' */
    {0x00,0x60,0x30,0x18,0x0C,0x18,0x30,0x60,0x00,0x00,0x00,0x00}, /* '>' */
    {0x00,0x3C,0x66,0x06,0x0C,0x18,0x18,0x00,0x18,0x00,0x00,0x00}, /* '?' */
    {0x00,0x3C,0x66,0x6E,0x6E,0x6E,0x60,0x66,0x3C,0x00,0x00,0x00}, /* '@' */
    {0x00,0x18,0x3C,0x66,0x66,0x7E,0x66,0x66,0x66,0x00,0x00,0x00}, /* 'A' */
    {0x00,0x7C,0x66,0x66,0x7C,0x66,0x66,0x66,0x7C,0x00,0x00,0x00}, /* 'B' */
    {0x00,0x3C,0x66,0x60,0x60,0x60,0x60,0x66,0x3C,0x00,0x00,0x00}, /* 'C' */
    {0x00,0x78,0x6C,0x66,0x66,0x66,0x66,0x6C,0x78,0x00,0x00,0x00}, /* 'D' */
    {0x00,0x7E,0x60,0x60,0x7C,0x60,0x60,0x60,0x7E,0x00,0x00,0x00}, /* 'E' */
    {0x00,0x7E,0x60,0x60,0x7C,0x60,0x60,0x60,0x60,0x00,0x00,0x00}, /* 'F' */
    {0x00,0x3C,0x66,0x60,0x60,0x6E,0x66,0x66,0x3E,0x00,0x00,0x00}, /* 'G' */
    {0x00,0x66,0x66,0x66,0x7E,0x66,0x66,0x66,0x66,0x00,0x00,0x00}, /* 'H' */
    {0x00,0x3C,0x18,0x18,0x18,0x18,0x18,0x18,0x3C,0x00,0x00,0x00}, /* 'I' */
    {0x00,0x1E,0x0C,0x0C,0x0C,0x0C,0x6C,0x6C,0x38,0x00,0x00,0x00}, /* 'J' */
    {0x00,0x66,0x6C,0x78,0x70,0x78,0x6C,0x66,0x66,0x00,0x00,0x00}, /* 'K' */
    {0x00,0x60,0x60,0x60,0x60,0x60,0x60,0x60,0x7E,0x00,0x00,0x00}, /* 'L' */
    {0x00,0xC6,0xEE,0xFE,0xD6,0xC6,0xC6,0xC6,0xC6,0x00,0x00,0x00}, /* 'M' */
    {0x00,0x66,0x76,0x7E,0x7E,0x6E,0x66,0x66,0x66,0x00,0x00,0x00}, /* 'N' */
    {0x00,0x3C,0x66,0x66,0x66,0x66,0x66,0x66,0x3C,0x00,0x00,0x00}, /* 'O' */
    {0x00,0x7C,0x66,0x66,0x66,0x7C,0x60,0x60,0x60,0x00,0x00,0x00}, /* 'P' */
    {0x00,0x3C,0x66,0x66,0x66,0x66,0x6A,0x6C,0x36,0x00,0x00,0x00}, /* 'Q' */
    {0x00,0x7C,0x66,0x66,0x7C,0x6C,0x66,0x66,0x66,0x00,0x00,0x00}, /* 'R' */
    {0x00,0x3C,0x66,0x60,0x3C,0x06,0x06,0x66,0x3C,0x00,0x00,0x00}, /* 'S' */
    {0x00,0x7E,0x18,0x18,0x18,0x18,0x18,0x18,0x18,0x00,0x00,0x00}, /* 'T' */
    {0x00,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x3C,0x00,0x00,0x00}, /* 'U' */
    {0x00,0x66,0x66,0x66,0x66,0x66,0x66,0x3C,0x18,0x00,0x00,0x00}, /* 'V' */
    {0x00,0xC6,0xC6,0xC6,0xC6,0xD6,0xFE,0xEE,0xC6,0x00,0x00,0x00}, /* 'W' */
    {0x00,0x66,0x66,0x3C,0x18,0x18,0x3C,0x66,0x66,0x00,0x00,0x00}, /* 'X' */
    {0x00,0x66,0x66,0x66,0x3C,0x18,0x18,0x18,0x18,0x00,0x00,0x00}, /* 'Y' */
    {0x00,0x7E,0x06,0x0C,0x18,0x30,0x60,0x60,0x7E,0x00,0x00,0x00}, /* 'Z' */
    {0x00,0x3C,0x30,0x30,0x30,0x30,0x30,0x30,0x3C,0x00,0x00,0x00}, /* '[' */
    {0x00,0xC0,0x60,0x30,0x30,0x18,0x18,0x0C,0x04,0x00,0x00,0x00}, /* '\' */
    {0x00,0x3C,0x0C,0x0C,0x0C,0x0C,0x0C,0x0C,0x3C,0x00,0x00,0x00}, /* ']' */
    {0x00,0x18,0x3C,0x66,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* '^' */
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7E,0x00,0x00}, /* '_' */
    {0x00,0x30,0x18,0x0C,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* '`' */
    {0x00,0x00,0x00,0x3C,0x06,0x3E,0x66,0x66,0x3E,0x00,0x00,0x00}, /* 'a' */
    {0x00,0x60,0x60,0x7C,0x66,0x66,0x66,0x66,0x7C,0x00,0x00,0x00}, /* 'b' */
    {0x00,0x00,0x00,0x3C,0x66,0x60,0x60,0x66,0x3C,0x00,0x00,0x00}, /* 'c' */
    {0x00,0x06,0x06,0x3E,0x66,0x66,0x66,0x66,0x3E,0x00,0x00,0x00}, /* 'd' */
    {0x00,0x00,0x00,0x3C,0x66,0x7E,0x60,0x66,0x3C,0x00,0x00,0x00}, /* 'e' */
    {0x00,0x1C,0x30,0x7C,0x30,0x30,0x30,0x30,0x30,0x00,0x00,0x00}, /* 'f' */
    {0x00,0x00,0x00,0x3E,0x66,0x66,0x66,0x3E,0x06,0x66,0x3C,0x00}, /* 'g' */
    {0x00,0x60,0x60,0x7C,0x66,0x66,0x66,0x66,0x66,0x00,0x00,0x00}, /* 'h' */
    {0x00,0x30,0x00,0x70,0x30,0x30,0x30,0x30,0x78,0x00,0x00,0x00}, /* 'i' */
    {0x00,0x18,0x00,0x38,0x18,0x18,0x18,0x18,0x18,0x58,0x30,0x00}, /* 'j' */
    {0x00,0x60,0x60,0x66,0x6C,0x78,0x6C,0x66,0x66,0x00,0x00,0x00}, /* 'k' */
    {0x00,0x70,0x30,0x30,0x30,0x30,0x30,0x30,0x78,0x00,0x00,0x00}, /* 'l' */
    {0x00,0x00,0x00,0xEC,0xFE,0xD6,0xC6,0xC6,0xC6,0x00,0x00,0x00}, /* 'm' */
    {0x00,0x00,0x00,0x7C,0x66,0x66,0x66,0x66,0x66,0x00,0x00,0x00}, /* 'n' */
    {0x00,0x00,0x00,0x3C,0x66,0x66,0x66,0x66,0x3C,0x00,0x00,0x00}, /* 'o' */
    {0x00,0x00,0x00,0x7C,0x66,0x66,0x66,0x7C,0x60,0x60,0x60,0x00}, /* 'p' */
    {0x00,0x00,0x00,0x3E,0x66,0x66,0x66,0x3E,0x06,0x06,0x06,0x00}, /* 'q' */
    {0x00,0x00,0x00,0x7C,0x66,0x60,0x60,0x60,0x60,0x00,0x00,0x00}, /* 'r' */
    {0x00,0x00,0x00,0x3E,0x60,0x3C,0x06,0x66,0x3C,0x00,0x00,0x00}, /* 's' */
    {0x00,0x30,0x30,0x7C,0x30,0x30,0x30,0x34,0x18,0x00,0x00,0x00}, /* 't' */
    {0x00,0x00,0x00,0x66,0x66,0x66,0x66,0x66,0x3E,0x00,0x00,0x00}, /* 'u' */
    {0x00,0x00,0x00,0x66,0x66,0x66,0x66,0x3C,0x18,0x00,0x00,0x00}, /* 'v' */
    {0x00,0x00,0x00,0xC6,0xC6,0xD6,0xD6,0xFE,0x6C,0x00,0x00,0x00}, /* 'w' */
    {0x00,0x00,0x00,0x66,0x3C,0x18,0x3C,0x66,0x66,0x00,0x00,0x00}, /* 'x' */
    {0x00,0x00,0x00,0x66,0x66,0x66,0x66,0x3E,0x06,0x66,0x3C,0x00}, /* 'y' */
    {0x00,0x00,0x00,0x7E,0x0C,0x18,0x30,0x60,0x7E,0x00,0x00,0x00}, /* 'z' */
    {0x00,0x1C,0x30,0x30,0x60,0x30,0x30,0x30,0x1C,0x00,0x00,0x00}, /* '{' */
    {0x00,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x30,0x00,0x00,0x00}, /* '|' */
    {0x00,0x70,0x18,0x18,0x0C,0x18,0x18,0x18,0x70,0x00,0x00,0x00}, /* '}' */
    {0x00,0x00,0x00,0x36,0x6C,0x00,0x00,0x00,0x00,0x00,0x00,0x00}  /* '~' */
};

static inline u32 ksdf_char_to_gi(char c) {
    u8 ch = (u8)c;
    return (ch >= KSDF_FONT_FIRST && ch <= KSDF_FONT_LAST)
           ? (u32)(ch - KSDF_FONT_FIRST) : (u32)('?' - KSDF_FONT_FIRST);
}

static inline u8 ksdf_glyph_bit(u32 gi, i32 col, i32 row) {
    if (gi >= KSDF_FONT_COUNT || col < 0 || col >= (i32)KSDF_GLYPH_W ||
        row < 0 || row >= (i32)KSDF_GLYPH_H) {
        return 0U;
    }
    return (u8)((g_ksdf_font8x12[gi][row] >> (7 - col)) & 1U);
}

static void ksdf_rasterize_glyph_aa(u32 gi,
                                    u8 glyph_hi[KSDF_HI_H][KSDF_HI_W],
                                    u8 glyph_aa[KSDF_AA_H][KSDF_AA_W]) {
    ksdf_zero_u8(&glyph_hi[0][0], KSDF_HI_H * KSDF_HI_W);
    ksdf_zero_u8(&glyph_aa[0][0], KSDF_AA_H * KSDF_AA_W);

    for (i32 r = 0; r < (i32)KSDF_GLYPH_H; r++) {
        for (i32 c = 0; c < (i32)KSDF_GLYPH_W; c++) {
            u8 p = ksdf_glyph_bit(gi, c, r);
            u8 a = ksdf_glyph_bit(gi, c, r - 1);
            u8 b = ksdf_glyph_bit(gi, c + 1, r);
            u8 d = ksdf_glyph_bit(gi, c, r + 1);
            u8 l = ksdf_glyph_bit(gi, c - 1, r);
            u8 e0 = p, e1 = p, e2 = p, e3 = p;
            if (a != d && l != b) {
                if (l == a) e0 = a;
                if (a == b) e1 = b;
                if (l == d) e2 = d;
                if (d == b) e3 = d;
            }
            u32 hr = (u32)(r * 2 + 1), hc = (u32)(c * 2 + 1);
            if (hr + 1U < KSDF_HI_H && hc + 1U < KSDF_HI_W) {
                glyph_hi[hr][hc]           = (e0 != 0U) ? 255U : 0U;
                glyph_hi[hr][hc + 1U]      = (e1 != 0U) ? 255U : 0U;
                glyph_hi[hr + 1U][hc]      = (e2 != 0U) ? 255U : 0U;
                glyph_hi[hr + 1U][hc + 1U] = (e3 != 0U) ? 255U : 0U;
            }
        }
    }

    /* Align 2x2 downsample grid to EPX glyph cells (2*r+1, 2*c+1) so horizontal
     * baselines lock cleanly to integer pixel rows while [1,7,7,1]/16 horizontal
     * sub-pixel taps preserve crisp stems and smooth diagonal edges. */
    for (u32 ay = 0U; ay < KSDF_AA_H; ay++) {
        if (ay == 0U || ay > KSDF_GLYPH_H) {
            for (u32 ax = 0U; ax < KSDF_AA_W; ax++) glyph_aa[ay][ax] = 0U;
            continue;
        }
        u32 hy = ay * 2U - 1U;
        for (u32 ax = 0U; ax < KSDF_AA_W; ax++) {
            i32 hx  = (i32)ax * 2 - 1;
            u32 sum = 0U;
            for (u32 dy = 0U; dy < 2U; dy++) {
                u32 ry = hy + dy;
                if (hx - 1 >= 0 && hx - 1 < (i32)KSDF_HI_W) sum += (u32)glyph_hi[ry][hx - 1];
                if (hx     >= 0 && hx     < (i32)KSDF_HI_W) sum += (u32)glyph_hi[ry][hx] * 7U;
                if (hx + 1 >= 0 && hx + 1 < (i32)KSDF_HI_W) sum += (u32)glyph_hi[ry][hx + 1] * 7U;
                if (hx + 2 >= 0 && hx + 2 < (i32)KSDF_HI_W) sum += (u32)glyph_hi[ry][hx + 2];
            }
            u32 cov = (sum + 16U) >> 5;
            glyph_aa[ay][ax] = (u8)((cov > 255U) ? 255U : cov);
        }
    }
}

static inline u32 ksdf_clamp_scale(u32 scale) {
    if (scale == 0U) return 1U;
    return (scale > KSDF_MAX_TEXT_SCALE) ? KSDF_MAX_TEXT_SCALE : scale;
}

static u32 ksdf_sample_hi_bilinear(const u8 glyph_hi[KSDF_HI_H][KSDF_HI_W],
                                   u32 u_fp, u32 v_fp) {
    u32 x0 = u_fp >> KSDF_FP_SHIFT;
    u32 y0 = v_fp >> KSDF_FP_SHIFT;
    u32 fx = u_fp & 0xFFU;
    u32 fy = v_fp & 0xFFU;
    if (x0 >= KSDF_HI_W) x0 = KSDF_HI_W - 1U;
    if (y0 >= KSDF_HI_H) y0 = KSDF_HI_H - 1U;
    u32 x1 = (x0 + 1U < KSDF_HI_W) ? (x0 + 1U) : (KSDF_HI_W - 1U);
    u32 y1 = (y0 + 1U < KSDF_HI_H) ? (y0 + 1U) : (KSDF_HI_H - 1U);

    u32 top = (u32)glyph_hi[y0][x0] * (256U - fx) + (u32)glyph_hi[y0][x1] * fx;
    u32 bot = (u32)glyph_hi[y1][x0] * (256U - fx) + (u32)glyph_hi[y1][x1] * fx;
    u32 val = (top * (256U - fy) + bot * fy + 32768U) >> 16;
    return (val > 255U) ? 255U : val;
}

static u32 ksdf_draw_glyph_surf(const ksdf_surface_t *s,
                                u32 x, u32 y, char c, u32 fg, u32 scale) {
    u32 gi  = ksdf_char_to_gi(c);
    u32 adv = (u32)g_ksdf_glyph_adv[gi] * scale;
    u32 out_w = KSDF_AA_W * scale, out_h = KSDF_AA_H * scale;
    if (!s || !s->pixels || c == ' ' ||
        x > 0x7FFFFFFFU - out_w || y > 0x7FFFFFFFU - out_h) return adv;

    i32 ox = (i32)x - ((i32)g_ksdf_glyph_lsb[gi] + 1) * (i32)scale;
    i32 oy = (i32)y - (i32)scale;
    if (ox >= (i32)s->width || oy >= (i32)s->height ||
        ox + (i32)out_w <= 0 || oy + (i32)out_h <= 0) return adv;
    u8 glyph_hi[KSDF_HI_H][KSDF_HI_W];
    u8 glyph_aa[KSDF_AA_H][KSDF_AA_W];
    ksdf_rasterize_glyph_aa(gi, glyph_hi, glyph_aa);

    if (scale == 1U) {
        for (u32 ay = 0U; ay < KSDF_AA_H; ay++) {
            for (u32 ax = 0U; ax < KSDF_AA_W; ax++) {
                u32 cov = glyph_aa[ay][ax];
                if (cov != 0U) ksdf_put_cov_surf(s, ox + (i32)ax, oy + (i32)ay, fg, cov);
            }
        }
    } else {
        i32 max_u = (i32)((KSDF_HI_W - 1U) << KSDF_FP_SHIFT);
        i32 max_v = (i32)((KSDF_HI_H - 1U) << KSDF_FP_SHIFT);
        i32 bias  = KSDF_FP_ONE + KSDF_FP_HALF;
        for (u32 py = 0U; py < out_h; py++) {
            i32 v_fp = (i32)(((2U * py + 1U) << KSDF_FP_SHIFT) / scale) - bias;
            if (v_fp < 0 || v_fp > max_v) continue;
            for (u32 px = 0U; px < out_w; px++) {
                i32 u_fp = (i32)(((2U * px + 1U) << KSDF_FP_SHIFT) / scale) - bias;
                if (u_fp < 0 || u_fp > max_u) continue;
                u32 cov  = ksdf_sample_hi_bilinear(glyph_hi, (u32)u_fp, (u32)v_fp);
                if (cov != 0U) ksdf_put_cov_surf(s, ox + (i32)px, oy + (i32)py, fg, cov);
            }
        }
    }
    return adv;
}

int kira_sdf_kerning_pair_adjust(char prev, char curr) {
    static const struct { char a; char b; int8_t adj; } pairs[] = {
        /* Uppercase diagonal & overhang pairs */
        {'A','V',-1}, {'V','A',-1}, {'A','W',-1}, {'W','A',-1},
        {'A','Y',-1}, {'Y','A',-1}, {'A','T',-1}, {'T','A',-1},
        {'A','J',-1}, {'L','T',-1}, {'L','V',-1}, {'L','W',-1},
        {'L','Y',-1}, {'F','A',-1}, {'P','A',-1}, {'O','S',-1},
        {'i','O',-1},
        /* Mixed-case overhang & wide-glyph pairs */
        {'A','v',-1}, {'A','w',-1}, {'A','y',-1},
        {'T','a',-1}, {'T','c',-1}, {'T','e',-1}, {'T','i',-1}, {'T','o',-1}, {'T','r',-1}, {'T','s',-1}, {'T','u',-1}, {'T','v',-1}, {'T','w',-1}, {'T','x',-1}, {'T','y',-1}, {'T','z',-1},
        {'V','a',-1}, {'V','e',-1}, {'V','i',-1}, {'V','o',-1}, {'V','u',-1},
        {'W','a',-1}, {'W','e',-1}, {'W','i',-1}, {'W','o',-1}, {'W','r',-1}, {'W','u',-1}, {'W','y',-1},
        {'Y','a',-1}, {'Y','e',-1}, {'Y','i',-1}, {'Y','o',-1}, {'Y','u',-1},
        {'F','a',-1}, {'F','c',-1}, {'F','e',-1}, {'F','i',-1}, {'F','o',-1}, {'F','r',-1}, {'F','s',-1}, {'F','u',-1}, {'F','y',-1},
        {'P','a',-1}, {'P','e',-1}, {'P','o',-1},
        {'K','a',-1}, {'K','e',-1}, {'K','i',-1}, {'K','o',-1},
        {'M','a',-1}, {'M','e',-1}, {'M','o',-1},
        {'L','t',-1}, {'L','v',-1}, {'L','y',-1},
        /* Lowercase ligature-like & optical pairs */
        {'f','a',-1}, {'f','e',-1}, {'f','i',-1}, {'f','l',-1}, {'f','o',-1},
        {'l','t',-1}, {'r','t',-1}, {'r','a',-1}, {'r','e',-1}, {'r','o',-1},
        {'t','a',-1}, {'t','o',-1}, {'v','a',-1}, {'v','o',-1},
        {'w','a',-1}, {'w','e',-1}, {'w','o',-1},
        {'y','a',-1}, {'y','o',-1},
        /* Narrow numeric, slash & optical punctuation pairs */
        {'r','/',-1}, {'/',' ',-1},
        {'1','1',-1}, {'1','.',-1}, {'1',':',-1}, {':','1',-1},
        {'7','.',-1}, {'7',',',-1}, {'7','4',-1}, {'4','7',-1},
        {'r','.',-1}, {'r',',',-1}, {'v','.',-1}, {'v',',',-1},
        {'w','.',-1}, {'w',',',-1}, {'y','.',-1}, {'y',',',-1},
        {'T','.',-1}, {'T',',',-1}, {'V','.',-1}, {'V',',',-1},
        {'W','.',-1}, {'W',',',-1}, {'Y','.',-1}, {'Y',',',-1},
        {'P','.',-1}, {'P',',',-1}, {'F','.',-1}, {'F',',',-1}
    };
    for (usize i = 0U; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        if (pairs[i].a == prev && pairs[i].b == curr) return (int)pairs[i].adj;
    }
    return 0;
}

static inline u32 ksdf_apply_kern_width(u32 cur_w, char prev, char curr, u32 sc) {
    if (prev == '\0') return cur_w;
    i32 kern = (i32)kira_sdf_kerning_pair_adjust(prev, curr) * (i32)sc;
    if (kern < 0) {
        u32 ka = (u32)(-kern);
        return (cur_w > ka) ? (cur_w - ka) : 0U;
    }
    if (kern > 0) {
        return ksdf_add_sat_u32(cur_w, (u32)kern);
    }
    return cur_w;
}

static void ksdf_draw_text_smooth_surf(const ksdf_surface_t *s,
                                       u32 x, u32 y, const char *str,
                                       u32 fg, u32 scale) {
    if (!s || !s->pixels || !str || ((fg >> 24) & 0xFFU) == 0U) return;
    u32 sc = ksdf_clamp_scale(scale);
    u32 rel_x = 0U, cy = y, lh = KSDF_LINE_HEIGHT_1X * sc;
    u32 tabw = (u32)g_ksdf_glyph_adv[0] * sc * 4U;
    char prev = '\0';

    for (usize i = 0U; str[i] != '\0'; i++) {
        char c = str[i];
        if (c == '\n')      { rel_x = 0U; cy = ksdf_add_sat_u32(cy, lh); prev = '\0'; }
        else if (c == '\r') { rel_x = 0U; prev = '\0'; }
        else if (c == '\t') { rel_x = ksdf_add_sat_u32(rel_x, tabw); prev = '\0'; }
        else {
            rel_x = ksdf_apply_kern_width(rel_x, prev, c, sc);
            u32 adv = ksdf_draw_glyph_surf(s, ksdf_add_sat_u32(x, rel_x), cy, c, fg, sc);
            rel_x = ksdf_add_sat_u32(rel_x, adv);
            prev = c;
        }
    }
}

void ksdf_draw_text_smooth(u32 x, u32 y, const char *s, u32 fg, u32 scale) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_draw_text_smooth_surf(&surf, x, y, s, fg, scale);
}

static u32 ksdf_draw_text_clipped_surf(const ksdf_surface_t *s,
                                       u32 x, u32 y, u32 max_width,
                                       const char *str, u32 fg, u32 scale) {
    if (!s || !s->pixels || !str || str[0] == '\0' || max_width == 0U) return 0U;
    if (((fg >> 24) & 0xFFU) == 0U) return 0U;

    u32 sc   = ksdf_clamp_scale(scale);
    u32 tabw = (u32)g_ksdf_glyph_adv[0] * sc * 4U;
    ksdf_surface_t clip_s = *s;
    u32 clip_x1 = ksdf_add_sat_u32(x, max_width);
    if (clip_x1 < clip_s.width) clip_s.width = clip_x1;

    /* Pass 1: measure single-line width up to NUL / CR / LF */
    usize line_len = 0U;
    u32   full_w   = 0U;
    char  prev     = '\0';
    for (; str[line_len] != '\0' && str[line_len] != '\n' && str[line_len] != '\r'; line_len++) {
        char c = str[line_len];
        if (c == '\t') {
            full_w = ksdf_add_sat_u32(full_w, tabw);
            prev = '\0';
        } else {
            full_w = ksdf_apply_kern_width(full_w, prev, c, sc);
            u32 adv = (u32)g_ksdf_glyph_adv[ksdf_char_to_gi(c)] * sc;
            full_w = ksdf_add_sat_u32(full_w, adv);
            prev = c;
        }
    }

    if (line_len == 0U) return 0U;

    /* Full line fits cleanly within max_width */
    if (full_w <= max_width) {
        u32 rel_x = 0U;
        prev = '\0';
        for (usize i = 0U; i < line_len; i++) {
            char c = str[i];
            if (c == '\t') {
                rel_x = ksdf_add_sat_u32(rel_x, tabw);
                prev = '\0';
            } else {
                rel_x = ksdf_apply_kern_width(rel_x, prev, c, sc);
                u32 adv = ksdf_draw_glyph_surf(&clip_s, ksdf_add_sat_u32(x, rel_x), y, c, fg, sc);
                rel_x = ksdf_add_sat_u32(rel_x, adv);
                prev = c;
            }
        }
        return rel_x;
    }

    /* Line overflows: reserve space for clean "..." ellipsis */
    u32 dot_adv = (u32)g_ksdf_glyph_adv[ksdf_char_to_gi('.')] * sc;
    u32 ell_w   = (dot_adv <= UINT32_MAX / 3U) ? (dot_adv * 3U) : UINT32_MAX;

    if (max_width < ell_w) {
        u32 drawn = 0U;
        while (dot_adv > 0U && max_width - drawn >= dot_adv) {
            (void)ksdf_draw_glyph_surf(&clip_s, ksdf_add_sat_u32(x, drawn), y, '.', fg, sc);
            drawn += dot_adv;
        }
        return drawn;
    }

    /* Find longest prefix such that prefix + kern(last, '.') + "..." <= max_width */
    usize fit_len = 0U;
    u32   cur_w   = 0U;
    prev = '\0';
    for (usize i = 0U; i < line_len; i++) {
        char c = str[i];
        u32 next_w = cur_w;
        if (c == '\t') {
            next_w = ksdf_add_sat_u32(next_w, tabw);
            prev = '\0';
        } else {
            next_w = ksdf_apply_kern_width(next_w, prev, c, sc);
            u32 adv = (u32)g_ksdf_glyph_adv[ksdf_char_to_gi(c)] * sc;
            next_w = ksdf_add_sat_u32(next_w, adv);
            prev = c;
        }
        u32 with_ell = ksdf_add_sat_u32(ksdf_apply_kern_width(next_w, prev, '.', sc), ell_w);
        if (with_ell > max_width) break;
        cur_w = next_w;
        fit_len = i + 1U;
    }

    /* Trim trailing whitespace immediately preceding the ellipsis */
    while (fit_len > 0U && (str[fit_len - 1U] == ' ' || str[fit_len - 1U] == '\t')) {
        fit_len--;
    }

    /* Render trimmed prefix */
    u32 rel_x = 0U;
    prev = '\0';
    for (usize i = 0U; i < fit_len; i++) {
        char c = str[i];
        if (c == '\t') {
            rel_x = ksdf_add_sat_u32(rel_x, tabw);
            prev = '\0';
        } else {
            rel_x = ksdf_apply_kern_width(rel_x, prev, c, sc);
            u32 adv = ksdf_draw_glyph_surf(&clip_s, ksdf_add_sat_u32(x, rel_x), y, c, fg, sc);
            rel_x = ksdf_add_sat_u32(rel_x, adv);
            prev = c;
        }
    }

    /* Render 3-dot ellipsis without ever exceeding max_width */
    for (u32 d = 0U; d < 3U; d++) {
        u32 next_x = ksdf_apply_kern_width(rel_x, prev, '.', sc);
        if (next_x > max_width || max_width - next_x < dot_adv) break;
        rel_x = next_x;
        (void)ksdf_draw_glyph_surf(&clip_s, ksdf_add_sat_u32(x, rel_x), y, '.', fg, sc);
        rel_x += dot_adv;
        prev = '.';
    }
    return rel_x;
}

u32 ksdf_draw_text_clipped(u32 x, u32 y, u32 max_width, const char *s,
                           u32 fg, u32 scale) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return 0U;
    return ksdf_draw_text_clipped_surf(&surf, x, y, max_width, s, fg, scale);
}

void ksdf_measure_text_bounds(const char *s, u32 scale,
                              ksdf_text_bounds_t *out_bounds) {
    if (!out_bounds) return;
    out_bounds->width = 0U; out_bounds->height = 0U; out_bounds->lines = 0U;
    if (!s || s[0] == '\0') return;

    u32 sc = ksdf_clamp_scale(scale), cur_w = 0U, max_w = 0U, lines = 1U;
    u32 lh = KSDF_LINE_HEIGHT_1X * sc;
    u32 tabw = (u32)g_ksdf_glyph_adv[0] * sc * 4U;
    char prev = '\0';

    for (usize i = 0U; s[i] != '\0'; i++) {
        char c = s[i];
        if (c == '\n') {
            if (cur_w > max_w) max_w = cur_w;
            cur_w = 0U; lines++; prev = '\0';
        } else if (c == '\r') {
            if (cur_w > max_w) max_w = cur_w;
            cur_w = 0U; prev = '\0';
        } else if (c == '\t') {
            cur_w = ksdf_add_sat_u32(cur_w, tabw);
            prev = '\0';
        } else {
            cur_w = ksdf_apply_kern_width(cur_w, prev, c, sc);
            u32 adv = (u32)g_ksdf_glyph_adv[ksdf_char_to_gi(c)] * sc;
            cur_w = ksdf_add_sat_u32(cur_w, adv);
            prev = c;
        }
    }
    if (cur_w > max_w) max_w = cur_w;
    out_bounds->width  = max_w;
    out_bounds->lines  = lines;
    out_bounds->height = (lines <= UINT32_MAX / lh) ? (lines * lh) : UINT32_MAX;
}

u32 ksdf_measure_text(const char *s, u32 scale) {
    ksdf_text_bounds_t b;
    ksdf_measure_text_bounds(s, scale, &b);
    return b.width;
}

/* =========================================================================
 * Anti-aliased modern arrow cursor (SDF polygon: shadow + white rim + core)
 * ========================================================================= */

static i32 ksdf_seg_dist_fp(i32 px, i32 py, i32 ax, i32 ay, i32 bx, i32 by) {
    i64 pax = (i64)(px - ax), pay = (i64)(py - ay);
    i64 bax = (i64)(bx - ax), bay = (i64)(by - ay);
    i64 ba2 = bax * bax + bay * bay;
    if (ba2 == 0) return (i32)ksdf_isqrt64((u64)(pax * pax + pay * pay));
    i64 h = ((pax * bax + pay * bay) * KSDF_FP_ONE) / ba2;
    if (h < 0) h = 0;
    if (h > KSDF_FP_ONE) h = KSDF_FP_ONE;
    i64 dx = pax - ((bax * h) >> KSDF_FP_SHIFT);
    i64 dy = pay - ((bay * h) >> KSDF_FP_SHIFT);
    return (i32)ksdf_isqrt64((u64)(dx * dx + dy * dy));
}

static i32 ksdf_cursor_sdf_fp(i32 px_fp, i32 py_fp) {
    static const i16 vx[7] = { 1,  1,  5,  8, 10,  7, 12 };
    static const i16 vy[7] = { 1, 16, 12, 19, 18, 11, 11 };
    i32 min_d = 0x7FFFFFFF;
    bool inside = false;

    for (u32 i = 0U, j = 6U; i < 7U; j = i++) {
        i32 ax = ((i32)vx[i]) << KSDF_FP_SHIFT, ay = ((i32)vy[i]) << KSDF_FP_SHIFT;
        i32 bx = ((i32)vx[j]) << KSDF_FP_SHIFT, by = ((i32)vy[j]) << KSDF_FP_SHIFT;
        i32 d = ksdf_seg_dist_fp(px_fp, py_fp, ax, ay, bx, by);
        if (d < min_d) min_d = d;
        if ((ay > py_fp) != (by > py_fp)) {
            i64 x_int = (i64)ax + ((i64)(py_fp - ay) * (i64)(bx - ax)) / (i64)(by - ay);
            if ((i64)px_fp < x_int) inside = !inside;
        }
    }
    return inside ? -min_d : min_d;
}

static void ksdf_draw_cursor_surf(const ksdf_surface_t *s, u32 x, u32 y) {
    if (!s || !s->pixels || x >= s->width || y >= s->height) return;
    if (x > 0x7FFFFFFFU - KSDF_CURSOR_WIDTH || y > 0x7FFFFFFFU - KSDF_CURSOR_HEIGHT) return;
    const u32 col_shadow = 0x58000000U;
    const u32 col_border = 0xFFFFFFFFU;
    const u32 col_core   = 0xFF14171FU;

    for (u32 dy = 0U; dy < KSDF_CURSOR_HEIGHT; dy++) {
        for (u32 dx = 0U; dx < KSDF_CURSOR_WIDTH; dx++) {
            i32 px_fp = (i32)(dx << KSDF_FP_SHIFT) + KSDF_FP_HALF;
            i32 py_fp = (i32)(dy << KSDF_FP_SHIFT) + KSDF_FP_HALF;

            i32 sd_sh = ksdf_cursor_sdf_fp(px_fp - 384, py_fp - 512) - 256;
            if (sd_sh < 640) {
                u32 sh_cov = (sd_sh <= -128) ? 255U
                           : (u32)(((640 - sd_sh) * 255) / 768);
                ksdf_put_cov_surf(s, (i32)(x + dx), (i32)(y + dy), col_shadow, sh_cov);
            }
            i32 sd = ksdf_cursor_sdf_fp(px_fp, py_fp);
            u32 rim_cov = ksdf_dist_to_fill_cov(sd - 280);
            if (rim_cov != 0U) ksdf_put_cov_surf(s, (i32)(x + dx), (i32)(y + dy), col_border, rim_cov);
            u32 core_cov = ksdf_dist_to_fill_cov(sd);
            if (core_cov != 0U) ksdf_put_cov_surf(s, (i32)(x + dx), (i32)(y + dy), col_core, core_cov);
        }
    }
}

void ksdf_draw_cursor(u32 x, u32 y) {
    ksdf_surface_t surf;
    if (!ksdf_get_fb_surface(&surf)) return;
    ksdf_draw_cursor_surf(&surf, x, y);
}

/* =========================================================================
 * Initialization, stats & comprehensive built-in self-test
 * ========================================================================= */

int ksdf_init(void) {
    return NOVA_OK;
}

void ksdf_get_stats(ksdf_stats_t *out_stats) {
    if (!out_stats) return;
    out_stats->init_done       = 1U;
    out_stats->selftest_passed = 0U;
    out_stats->blur_calls      = 0ULL;
    out_stats->rrect_calls     = 0ULL;
    out_stats->text_calls      = 0ULL;
}

int ksdf_selftest(void) {
    u32 selftest_fb[KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM];
    ksdf_surface_t s;
    s.pixels = selftest_fb;
    s.width  = KSDF_SELFTEST_DIM;
    s.height = KSDF_SELFTEST_DIM;
    s.stride = KSDF_SELFTEST_DIM;

    /* 1. Math & blending */
    if (ksdf_isqrt64(65536ULL) != 256U) return -1;
    if (ksdf_blend_argb(0xFF000000U, 0x80FFFFFFU) == 0xFF000000U) return -2;
    if (ksdf_blend_argb(0xFF112233U, 0x00FFFFFFU) != 0xFF112233U) return -3;

    /* 2. Separable 2-pass blur: uniform invariance + edge smoothing */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF204080U);
    ksdf_blur_rect_surf(&s, 4U, 4U, 32U, 32U, 4U);
    if (s.pixels[20U * s.stride + 20U] != 0xFF204080U) return -4;

    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    for (u32 row = 0U; row < KSDF_SELFTEST_DIM; row++) {
        for (u32 col = 32U; col < KSDF_SELFTEST_DIM; col++) {
            s.pixels[row * s.stride + col] = 0xFFFFFFFFU;
        }
    }
    ksdf_blur_rect_surf(&s, 8U, 8U, 48U, 48U, 5U);
    u32 mid_r = (s.pixels[32U * s.stride + 31U] >> 16) & 0xFFU;
    if (mid_r <= 20U || mid_r >= 235U) return -5;

    /* 3. AA rounded rectangle fill */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_fill_rrect_aa_surf(&s, 8U, 8U, 48U, 48U, 12U, 0xFFFFFFFFU);
    if (s.pixels[32U * s.stride + 32U] != 0xFFFFFFFFU) return -6;
    if (s.pixels[8U * s.stride + 8U]   != 0xFF000000U) return -7;
    u32 aa_count = 0U;
    for (u32 py = 8U; py < 20U; py++) {
        for (u32 px = 8U; px < 20U; px++) {
            u32 ch = s.pixels[py * s.stride + px] & 0xFFU;
            if (ch > 0U && ch < 255U) aa_count++;
        }
    }
    if (aa_count < 4U) return -8;

    /* 4. AA border hollow center + lit edge */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_draw_rrect_border_aa_surf(&s, 8U, 8U, 48U, 48U, 10U, 0xFFFFFFFFU);
    if (s.pixels[32U * s.stride + 32U] != 0xFF000000U) return -9;
    if (s.pixels[8U * s.stride + 32U]  != 0xFFFFFFFFU) return -10;

    /* 5. AA filled circle */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_fill_circle_aa_surf(&s, 32, 32, 16, 0xFF00FF00U);
    if (s.pixels[32U * s.stride + 32U] != 0xFF00FF00U) return -11;
    if (s.pixels[0U] != 0xFF000000U) return -12;

    /* 6. Xiaolin Wu AA line */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_draw_line_aa_surf(&s, 4, 4, 58, 28, 0xFFFFFFFFU);
    u32 line_aa = 0U;
    for (u32 i = 0U; i < KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM; i++) {
        u32 v = s.pixels[i] & 0xFFU;
        if (v > 0U && v < 255U) line_aa++;
    }
    if (line_aa < 10U) return -13;

    /* 7. Smooth proportional text & metrics */
    u32 w_narrow = ksdf_measure_text("iii", 1U);
    u32 w_wide   = ksdf_measure_text("WWW", 1U);
    if (w_narrow == 0U || w_wide <= w_narrow) return -14;

    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_draw_text_smooth_surf(&s, 4U, 4U, "KiraOS", 0xFFFFFFFFU, 1U);
    u32 text_aa = 0U;
    for (u32 i = 0U; i < KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM; i++) {
        u32 v = s.pixels[i] & 0xFFU;
        if (v > 0U && v < 255U) text_aa++;
    }
    if (text_aa < 8U) return -15;

    /* 8. Modern cursor: shadow, white rim, dark core */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF808080U);
    ksdf_draw_cursor_surf(&s, 10U, 10U);
    bool saw_white = false, saw_dark = false;
    for (u32 py = 10U; py < 34U; py++) {
        for (u32 px = 10U; px < 28U; px++) {
            u32 r = (s.pixels[py * s.stride + px] >> 16) & 0xFFU;
            if (r > 235U) saw_white = true;
            if (r < 35U)  saw_dark  = true;
        }
    }
    if (!saw_white || !saw_dark) return -16;

    /* 9. WCAG 2.2 SC 2.4.13 >=2px AA stroke & dual focus ring */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_draw_rrect_stroke_aa_surf(&s, 6U, 6U, 52U, 52U, 10U, 3U, 0xFFFFFFFFU);
    if (s.pixels[32U * s.stride + 32U] != 0xFF000000U) return -17;
    if (s.pixels[6U * s.stride + 32U]  != 0xFFFFFFFFU) return -18;
    if (s.pixels[8U * s.stride + 32U]  != 0xFFFFFFFFU) return -19;
    if (s.pixels[9U * s.stride + 32U]  != 0xFF000000U) return -20;

    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_draw_focus_dual_ring_aa_surf(&s, 6U, 6U, 52U, 52U, 10U, 2U, 2U,
                                      0xFF0080FFU, 0xFFFFFFFFU);
    if (s.pixels[6U * s.stride + 32U]  != 0xFF0080FFU) return -21;
    if (s.pixels[8U * s.stride + 32U]  != 0xFFFFFFFFU) return -22;
    if (s.pixels[10U * s.stride + 32U] != 0xFF000000U) return -23;
    if (s.pixels[32U * s.stride + 32U] != 0xFF000000U) return -24;

    /* 10. Baseline lock, extended kerning pairs & glass-border AA polish */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    ksdf_draw_text_smooth_surf(&s, 8U, 4U, "E", 0xFFFFFFFFU, 1U);
    if ((s.pixels[12U * s.stride + 10U] & 0xFFU) != 255U) return -25;
    if ((s.pixels[13U * s.stride + 10U] & 0xFFU) != 0U)   return -26;

    static const char ext_pairs[26][3] = {
        "Yo", "fi", "fl", "lt", "rt", "OS", "iO", "ra",
        "Va", "Ve", "Vi", "Vo", "Te", "Wi", "Ty", "Ly",
        "Av", "Aw", "Ay", "r/", "/ ", "1.", "P.", "V.",
        "LT", "LV"
    };
    for (usize i = 0U; i < 26U; i++) {
        if (kira_sdf_kerning_pair_adjust(ext_pairs[i][0], ext_pairs[i][1]) >= 0) return -27;
    }

    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF102040U);
    ksdf_fill_rrect_glass_surf(&s, 8U, 8U, 48U, 48U, 10U, 0x60203050U, 0x80FFFFFFU, 2U);
    if (s.pixels[8U * s.stride + 32U] == 0xFF102040U) return -28;
    if (s.pixels[9U * s.stride + 32U] == s.pixels[32U * s.stride + 32U]) return -29;

    /* 11. Clipped-width ellipsis draw helper & proportional spacing invariants */
    ksdf_fill_u32_vol(s.pixels, KSDF_SELFTEST_DIM * KSDF_SELFTEST_DIM, 0xFF000000U);
    u32 fit_w = ksdf_draw_text_clipped_surf(&s, 4U, 4U, 56U, "Kira", 0xFFFFFFFFU, 1U);
    if (fit_w != ksdf_measure_text("Kira", 1U)) return -30;

    u32 clip_w = ksdf_draw_text_clipped_surf(&s, 4U, 20U, 44U, "Control Center Status", 0xFFFFFFFFU, 1U);
    if (clip_w == 0U || clip_w > 44U) return -31;

    u32 tiny_w = ksdf_draw_text_clipped_surf(&s, 4U, 36U, 5U, "LongTitle", 0xFFFFFFFFU, 1U);
    if (tiny_w > 5U) return -32;
    for (u32 py = 35U; py < 50U; py++) {
        if (s.pixels[py * s.stride + 9U] != 0xFF000000U) return -33;
    }
    ksdf_draw_line_aa_surf(&s, -1000000, -500000, 1000000, 500000, 0xFFFFFFFFU);
    ksdf_draw_text_smooth_surf(&s, 0xFFFFFFFCU, 4U, "AV", 0xFFFFFFFFU, 2U);

    return NOVA_OK;
}

int kira_sdf_w48_selftest(void) {
    u32 w_W = ksdf_measure_text("W", 1U);
    if (ksdf_measure_text("i", 1U) >= w_W || ksdf_measure_text("l", 1U) >= w_W) return -1;
    if (ksdf_measure_text("1", 1U) >= w_W || ksdf_measure_text(".:!'", 1U) >= w_W * 4U) return -2;
    if (ksdf_measure_text("|", 1U) < 5U) return -3;

    static const char kpairs[10][3] = {
        "AV", "VA", "To", "Tr", "Ta", "We", "Wa", "Ki", "Fi", "Lt"
    };
    for (usize i = 0U; i < 10U; i++) {
        if (kira_sdf_kerning_pair_adjust(kpairs[i][0], kpairs[i][1]) >= 0) return -4;
    }
    if (kira_sdf_kerning_pair_adjust('A', 'B') != 0) return -5;
    if (ksdf_measure_text("AV", 1U) >= ksdf_measure_text("A", 1U) + ksdf_measure_text("V", 1U)) return -6;
    if (ksdf_measure_text("AV", 2U) != ksdf_measure_text("AV", 1U) * 2U) return -7;
    if (ksdf_measure_text(NULL, 1U) != 0U || ksdf_measure_text("", 1U) != 0U) return -8;
    if (ksdf_measure_text("To|Wa", 0U) != ksdf_measure_text("To|Wa", 1U) ||
        ksdf_measure_text("To|Wa", 999U) != ksdf_measure_text("To|Wa", KSDF_MAX_TEXT_SCALE)) return -9;

    ksdf_text_bounds_t b;
    ksdf_measure_text_bounds("To\nAV\r\nKi|Fi", 2U, &b);
    if (b.lines != 3U || b.width == 0U || b.width >= 200U ||
        b.height != 3U * KSDF_LINE_HEIGHT_1X * 2U) return -10;
    return NOVA_OK;
}
