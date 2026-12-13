/*
 * KiraOS Bare-Metal Vector Icon & Flagship UI Widget Renderer
 * Clean-room, zero-libc, fixed-point SDF anti-aliased vector graphics engine
 * operating directly on fb_get_info() 32-bit ARGB framebuffer memory.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "novaos/types.h"
#include "novaos/fb.h"
#include "novaos/kira_vector_icons.h"

/* Fixed-point Q8 format: 1.0 pixel == 256 subpixel units */
#define KICO_FP_SHIFT 8
#define KICO_FP_ONE   256
#define KICO_FP_HALF  128
#define KICO_MAX_SIZE 512U

typedef struct {
    bool initialized;
    u32  icon_draws;
    u32  glyph_draws;
    u32  slider_draws;
    i32  last_selftest;
} kico_state_t;

static kico_state_t g_kico_state;

/* Quarter-wave sine LUT in Q8 fixed-point: sin(deg) * 256 for deg in [0..90] */
static const u16 g_kico_sin_lut[91] = {
      0U,   4U,   9U,  13U,  18U,  22U,  27U,  31U,  36U,  40U,
     44U,  49U,  53U,  58U,  62U,  66U,  71U,  75U,  79U,  83U,
     88U,  92U,  96U, 100U, 104U, 108U, 112U, 116U, 120U, 124U,
    128U, 132U, 136U, 139U, 143U, 147U, 150U, 154U, 158U, 161U,
    165U, 168U, 171U, 175U, 178U, 181U, 184U, 187U, 190U, 193U,
    196U, 199U, 202U, 204U, 207U, 210U, 212U, 215U, 217U, 219U,
    222U, 224U, 226U, 228U, 230U, 232U, 234U, 236U, 237U, 239U,
    241U, 242U, 243U, 245U, 246U, 247U, 248U, 249U, 250U, 251U,
    252U, 253U, 254U, 254U, 255U, 255U, 255U, 256U, 256U, 256U,
    256U
};

static const char *const g_kico_icon_names[KICO_ICON_COUNT] = {
    "Kira Gem", "Files", "Browser", "Games", "Terminal",
    "Settings", "KiraAI", "App Store", "Music", "System Monitor"
};

static const char *const g_kico_glyph_names[KGLYPH_COUNT] = {
    "Wi-Fi", "Bluetooth", "Battery", "Search",
    "Brightness", "Speaker", "Control Center"
};

/* ============================================================================
 * Volatile Memory & Fixed-Point Integer Math Helpers
 * ============================================================================ */

static void kico_zero_mem(volatile u8 *dst, usize len) {
    for (usize i = 0; i < len; i++) dst[i] = 0U;
}

static inline i32 kico_abs32(i32 v) { return (v < 0) ? -v : v; }
static inline i32 kico_min32(i32 a, i32 b) { return (a < b) ? a : b; }
static inline i32 kico_max32(i32 a, i32 b) { return (a > b) ? a : b; }

static inline i32 kico_clamp32(i32 v, i32 lo, i32 hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static inline u32 kico_clamp_u32(u32 v, u32 lo, u32 hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

/* Exact 64-bit integer square root via bit-shifting algorithm */
static u32 kico_isqrt64(u64 n) {
    u64 res = 0ULL;
    u64 bit = 1ULL << 62;
    while (bit > n) bit >>= 2;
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

/* Sine in Q8 [-256..256] for any integer degree */
static i32 kico_sin256(i32 deg) {
    i32 d = deg % 360;
    if (d < 0) d += 360;
    if (d <= 90) return (i32)g_kico_sin_lut[(u32)d];
    if (d <= 180) {
        u32 idx = (u32)(180 - d);
        return (idx <= 90U) ? (i32)g_kico_sin_lut[idx] : 0;
    }
    if (d <= 270) {
        u32 idx = (u32)(d - 180);
        return (idx <= 90U) ? -(i32)g_kico_sin_lut[idx] : 0;
    }
    u32 idx = (u32)(360 - d);
    return (idx <= 90U) ? -(i32)g_kico_sin_lut[idx] : 0;
}

static i32 kico_cos256(i32 deg) { return kico_sin256(deg + 90); }

/* Fast integer octant atan2 returning angle in degrees [0..359] */
static i32 kico_atan2_deg(i32 dy, i32 dx) {
    if (dx == 0 && dy == 0) return 0;
    i32 ax = kico_abs32(dx);
    i32 ay = kico_abs32(dy);
    i32 mn = (ax < ay) ? ax : ay;
    i32 mx = (ax > ay) ? ax : ay;
    i32 r256 = (mx > 0) ? (i32)(((i64)mn * 256LL) / (i64)mx) : 0;
    i32 comp = ((256 - r256) * r256) >> 8;
    i32 deg = ((45 * r256) + (16 * comp) + 128) >> 8;
    if (ay > ax) deg = 90 - deg;
    if (dx < 0)  deg = 180 - deg;
    if (dy < 0)  deg = 360 - deg;
    if (deg >= 360) deg -= 360;
    if (deg < 0)    deg += 360;
    return deg;
}

/* ============================================================================
 * ARGB Color Composition & Direct Framebuffer Blending
 * ============================================================================ */

static inline u32 kico_argb(u32 a, u32 r, u32 g, u32 b) {
    return ((a & 0xFFU) << 24) | ((r & 0xFFU) << 16) |
           ((g & 0xFFU) << 8)  |  (b & 0xFFU);
}

static inline u32 kico_lerp_u8(u32 a, u32 b, u32 t255) {
    return (a * (255U - t255) + b * t255 + 127U) / 255U;
}

static u32 kico_lerp_color(u32 c0, u32 c1, u32 t255) {
    u32 t = (t255 > 255U) ? 255U : t255;
    u32 a = kico_lerp_u8((c0 >> 24) & 0xFFU, (c1 >> 24) & 0xFFU, t);
    u32 r = kico_lerp_u8((c0 >> 16) & 0xFFU, (c1 >> 16) & 0xFFU, t);
    u32 g = kico_lerp_u8((c0 >>  8) & 0xFFU, (c1 >>  8) & 0xFFU, t);
    u32 b = kico_lerp_u8( c0        & 0xFFU,  c1        & 0xFFU, t);
    return kico_argb(a, r, g, b);
}

static inline u32 kico_mod_alpha(u32 argb, u32 cov255) {
    u32 a = (((argb >> 24) & 0xFFU) * cov255 + 127U) / 255U;
    return (argb & 0x00FFFFFFU) | (a << 24);
}

static u32 kico_blend_over(u32 dst, u32 src) {
    u32 sa = (src >> 24) & 0xFFU;
    if (sa == 0U) return dst;
    if (sa == 255U) return src;
    u32 inv = 255U - sa;
    u32 r = (((src >> 16) & 0xFFU) * sa + ((dst >> 16) & 0xFFU) * inv + 127U) / 255U;
    u32 g = (((src >>  8) & 0xFFU) * sa + ((dst >>  8) & 0xFFU) * inv + 127U) / 255U;
    u32 b = (( src        & 0xFFU) * sa + ( dst        & 0xFFU) * inv + 127U) / 255U;
    return 0xFF000000U | (r << 16) | (g << 8) | b;
}

static inline void kico_put_px(const fb_info_t *fb, i32 x, i32 y, u32 argb) {
    if (!fb || !fb->pixels || x < 0 || y < 0) return;
    u32 ux = (u32)x, uy = (u32)y;
    if (ux >= fb->width || uy >= fb->height) return;
    u32 sa = (argb >> 24) & 0xFFU;
    if (sa == 0U) return;
    usize idx = (usize)uy * (usize)fb->width + (usize)ux;
    fb->pixels[idx] = (sa == 255U) ? argb : kico_blend_over(fb->pixels[idx], argb);
}

static inline u32 kico_sdf_cov(i32 dist_fp) {
    if (dist_fp <= -KICO_FP_HALF) return 255U;
    if (dist_fp >=  KICO_FP_HALF) return 0U;
    return (u32)kico_clamp32(((KICO_FP_HALF - dist_fp) * 255) / KICO_FP_ONE, 0, 255);
}

/* ============================================================================
 * Fixed-Point Q8 Signed Distance Field (SDF) Primitives
 * ============================================================================ */

static i32 kico_sdf_circle(i32 px, i32 py, i32 cx, i32 cy, i32 r) {
    i64 dx = (i64)(px - cx);
    i64 dy = (i64)(py - cy);
    return (i32)kico_isqrt64((u64)(dx * dx + dy * dy)) - r;
}

static i32 kico_sdf_round_rect(i32 px, i32 py, i32 cx, i32 cy,
                               i32 hx, i32 hy, i32 r) {
    i32 cr = kico_min32(r, kico_min32(hx, hy));
    i32 qx = kico_abs32(px - cx) - (hx - cr);
    i32 qy = kico_abs32(py - cy) - (hy - cr);
    i32 ox = kico_max32(qx, 0);
    i32 oy = kico_max32(qy, 0);
    i32 outside = (i32)kico_isqrt64((u64)((i64)ox * ox + (i64)oy * oy));
    return outside + kico_min32(kico_max32(qx, qy), 0) - cr;
}

/* Smooth macOS/iOS-style continuous-curvature squircle SDF */
static i32 kico_sdf_squircle(i32 px, i32 py, i32 cx, i32 cy, i32 half, i32 r) {
    i32 ax = kico_abs32(px - cx);
    i32 ay = kico_abs32(py - cy);
    i32 inner = half - r;
    if (ax > inner && ay > inner) {
        i32 dx = ax - inner;
        i32 dy = ay - inner;
        i32 l1 = ((dx + dy) * 181) >> 8;
        i32 l2 = (i32)kico_isqrt64((u64)((i64)dx * dx + (i64)dy * dy));
        return ((l2 * 212 + l1 * 44) >> 8) - r;
    }
    return kico_sdf_round_rect(px, py, cx, cy, half, half, r);
}

/* Unsigned distance from point (px,py) to line segment (ax,ay)-(bx,by) in Q8 */
static i32 kico_sdf_segment(i32 px, i32 py, i32 ax, i32 ay, i32 bx, i32 by) {
    i64 pax = (i64)(px - ax), pay = (i64)(py - ay);
    i64 bax = (i64)(bx - ax), bay = (i64)(by - ay);
    i64 len2 = bax * bax + bay * bay;
    i64 h256 = 0;
    if (len2 > 0) {
        h256 = ((pax * bax + pay * bay) << 8) / len2;
        if (h256 < 0) h256 = 0;
        if (h256 > 256) h256 = 256;
    }
    i64 dx = pax - ((bax * h256) >> 8);
    i64 dy = pay - ((bay * h256) >> 8);
    return (i32)kico_isqrt64((u64)(dx * dx + dy * dy));
}

/* Signed distance to triangle (ax,ay)-(bx,by)-(cx,cy) in Q8 (neg=inside) */
static i32 kico_sdf_triangle(i32 px, i32 py,
                             i32 ax, i32 ay, i32 bx, i32 by, i32 cx, i32 cy) {
    i32 d0 = kico_sdf_segment(px, py, ax, ay, bx, by);
    i32 d1 = kico_sdf_segment(px, py, bx, by, cx, cy);
    i32 d2 = kico_sdf_segment(px, py, cx, cy, ax, ay);
    i32 d = kico_min32(d0, kico_min32(d1, d2));
    i64 c0 = (i64)(bx - ax) * (i64)(py - ay) - (i64)(by - ay) * (i64)(px - ax);
    i64 c1 = (i64)(cx - bx) * (i64)(py - by) - (i64)(cy - by) * (i64)(px - bx);
    i64 c2 = (i64)(ax - cx) * (i64)(py - cy) - (i64)(ay - cy) * (i64)(px - cx);
    bool inside = ((c0 >= 0 && c1 >= 0 && c2 >= 0) ||
                   (c0 <= 0 && c1 <= 0 && c2 <= 0));
    return inside ? -d : d;
}

/* ============================================================================
 * Anti-Aliased Vector Rasterizers (Bounding-Box Scoped)
 * ============================================================================ */

static void kico_clip_bbox(const fb_info_t *fb, i32 x0, i32 y0, i32 x1, i32 y1,
                           i32 *ox0, i32 *oy0, i32 *ox1, i32 *oy1) {
    if (!fb || fb->width == 0U || fb->height == 0U) {
        *ox0 = 0; *oy0 = 0; *ox1 = -1; *oy1 = -1;
        return;
    }
    i32 mw = (i32)fb->width - 1, mh = (i32)fb->height - 1;
    *ox0 = kico_clamp32(x0, 0, mw);
    *oy0 = kico_clamp32(y0, 0, mh);
    *ox1 = kico_clamp32(x1, 0, mw);
    *oy1 = kico_clamp32(y1, 0, mh);
}

static void kico_draw_circle_aa(const fb_info_t *fb,
                                i32 cx_fp, i32 cy_fp, i32 r_fp, u32 color) {
    i32 x0, y0, x1, y1, pad = r_fp + KICO_FP_ONE;
    kico_clip_bbox(fb, (cx_fp - pad) >> 8, (cy_fp - pad) >> 8,
                       (cx_fp + pad) >> 8, (cy_fp + pad) >> 8,
                       &x0, &y0, &x1, &y1);
    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        for (i32 x = x0; x <= x1; x++) {
            u32 cov = kico_sdf_cov(kico_sdf_circle((x << 8) + KICO_FP_HALF, py, cx_fp, cy_fp, r_fp));
            if (cov > 0U) kico_put_px(fb, x, y, kico_mod_alpha(color, cov));
        }
    }
}

static void kico_draw_ring_aa(const fb_info_t *fb, i32 cx_fp, i32 cy_fp,
                              i32 r_fp, i32 half_w_fp, u32 color) {
    i32 x0, y0, x1, y1, pad = r_fp + half_w_fp + KICO_FP_ONE;
    kico_clip_bbox(fb, (cx_fp - pad) >> 8, (cy_fp - pad) >> 8,
                       (cx_fp + pad) >> 8, (cy_fp + pad) >> 8,
                       &x0, &y0, &x1, &y1);
    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        for (i32 x = x0; x <= x1; x++) {
            i32 d = kico_abs32(kico_sdf_circle((x << 8) + KICO_FP_HALF, py, cx_fp, cy_fp, r_fp)) - half_w_fp;
            u32 cov = kico_sdf_cov(d);
            if (cov > 0U) kico_put_px(fb, x, y, kico_mod_alpha(color, cov));
        }
    }
}

static void kico_draw_capsule_aa(const fb_info_t *fb, i32 ax_fp, i32 ay_fp,
                                 i32 bx_fp, i32 by_fp, i32 r_fp, u32 color) {
    i32 x0, y0, x1, y1, pad = r_fp + KICO_FP_ONE;
    kico_clip_bbox(fb, (kico_min32(ax_fp, bx_fp) - pad) >> 8,
                       (kico_min32(ay_fp, by_fp) - pad) >> 8,
                       (kico_max32(ax_fp, bx_fp) + pad) >> 8,
                       (kico_max32(ay_fp, by_fp) + pad) >> 8,
                       &x0, &y0, &x1, &y1);
    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        for (i32 x = x0; x <= x1; x++) {
            i32 d = kico_sdf_segment((x << 8) + KICO_FP_HALF, py, ax_fp, ay_fp, bx_fp, by_fp) - r_fp;
            u32 cov = kico_sdf_cov(d);
            if (cov > 0U) kico_put_px(fb, x, y, kico_mod_alpha(color, cov));
        }
    }
}

static void kico_draw_tri_aa(const fb_info_t *fb, i32 ax, i32 ay,
                             i32 bx, i32 by, i32 cx, i32 cy, u32 color) {
    i32 x0, y0, x1, y1;
    kico_clip_bbox(fb, (kico_min32(ax, kico_min32(bx, cx)) - KICO_FP_ONE) >> 8,
                       (kico_min32(ay, kico_min32(by, cy)) - KICO_FP_ONE) >> 8,
                       (kico_max32(ax, kico_max32(bx, cx)) + KICO_FP_ONE) >> 8,
                       (kico_max32(ay, kico_max32(by, cy)) + KICO_FP_ONE) >> 8,
                       &x0, &y0, &x1, &y1);
    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        for (i32 x = x0; x <= x1; x++) {
            u32 cov = kico_sdf_cov(kico_sdf_triangle((x << 8) + KICO_FP_HALF, py,
                                                     ax, ay, bx, by, cx, cy));
            if (cov > 0U) kico_put_px(fb, x, y, kico_mod_alpha(color, cov));
        }
    }
}

static void kico_draw_round_rect_grad(const fb_info_t *fb, i32 cx_fp, i32 cy_fp,
                                      i32 hx_fp, i32 hy_fp, i32 r_fp,
                                      u32 col_top, u32 col_bot) {
    i32 x0, y0, x1, y1;
    kico_clip_bbox(fb, (cx_fp - hx_fp - KICO_FP_ONE) >> 8,
                       (cy_fp - hy_fp - KICO_FP_ONE) >> 8,
                       (cx_fp + hx_fp + KICO_FP_ONE) >> 8,
                       (cy_fp + hy_fp + KICO_FP_ONE) >> 8,
                       &x0, &y0, &x1, &y1);
    i32 span = (hy_fp * 2 > 0) ? (hy_fp * 2) : 1;
    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        i32 t = ((py - (cy_fp - hy_fp)) * 255) / span;
        u32 row_col = kico_lerp_color(col_top, col_bot, (u32)kico_clamp32(t, 0, 255));
        for (i32 x = x0; x <= x1; x++) {
            u32 cov = kico_sdf_cov(kico_sdf_round_rect((x << 8) + KICO_FP_HALF, py,
                                                       cx_fp, cy_fp, hx_fp, hy_fp, r_fp));
            if (cov > 0U) kico_put_px(fb, x, y, kico_mod_alpha(row_col, cov));
        }
    }
}

/* Draw anti-aliased circular arc with rounded endcaps (deg in [0..359]) */
static void kico_draw_arc_aa(const fb_info_t *fb, i32 cx_fp, i32 cy_fp,
                             i32 r_fp, i32 half_w_fp, i32 deg_start,
                             i32 deg_end, u32 color) {
    i32 x0, y0, x1, y1, pad = r_fp + half_w_fp + KICO_FP_ONE;
    kico_clip_bbox(fb, (cx_fp - pad) >> 8, (cy_fp - pad) >> 8,
                       (cx_fp + pad) >> 8, (cy_fp + pad) >> 8,
                       &x0, &y0, &x1, &y1);
    i32 ex0 = cx_fp + ((r_fp * kico_cos256(deg_start)) >> 8);
    i32 ey0 = cy_fp + ((r_fp * kico_sin256(deg_start)) >> 8);
    i32 ex1 = cx_fp + ((r_fp * kico_cos256(deg_end)) >> 8);
    i32 ey1 = cy_fp + ((r_fp * kico_sin256(deg_end)) >> 8);

    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        for (i32 x = x0; x <= x1; x++) {
            i32 px = (x << 8) + KICO_FP_HALF;
            i32 ang = kico_atan2_deg(py - cy_fp, px - cx_fp);
            bool in_arc = (deg_start <= deg_end)
                        ? (ang >= deg_start && ang <= deg_end)
                        : (ang >= deg_start || ang <= deg_end);
            i32 d;
            if (in_arc) {
                d = kico_abs32(kico_sdf_circle(px, py, cx_fp, cy_fp, r_fp)) - half_w_fp;
            } else {
                d = kico_min32(kico_sdf_circle(px, py, ex0, ey0, half_w_fp),
                               kico_sdf_circle(px, py, ex1, ey1, half_w_fp));
            }
            u32 cov = kico_sdf_cov(d);
            if (cov > 0U) kico_put_px(fb, x, y, kico_mod_alpha(color, cov));
        }
    }
}

/* ============================================================================
 * Squircle App Tile Backdrop with Specular Glass Highlight & Inner Rim
 * ============================================================================ */

static void kico_draw_squircle_tile(const fb_info_t *fb, u32 x, u32 y, u32 size,
                                    u32 col_tl, u32 col_br, u32 rim_col) {
    i32 s_fp = (i32)size << 8;
    i32 half = (s_fp * 120) >> 8;
    i32 r_fp = (half * 116) >> 8;
    i32 cx = ((i32)x << 8) + (s_fp >> 1);
    i32 cy = ((i32)y << 8) + (s_fp >> 1);
    i32 sh_off = kico_max32(KICO_FP_ONE, s_fp >> 5);
    i32 span = kico_max32(half * 2, 1);
    i32 gloss_h = (half * 215) >> 8;

    i32 x0, y0, x1, y1;
    kico_clip_bbox(fb, (i32)x - 2, (i32)y - 2,
                       (i32)(x + size) + 2, (i32)(y + size) + 4,
                       &x0, &y0, &x1, &y1);

    for (i32 py_i = y0; py_i <= y1; py_i++) {
        i32 py = (py_i << 8) + KICO_FP_HALF;
        for (i32 px_i = x0; px_i <= x1; px_i++) {
            i32 px = (px_i << 8) + KICO_FP_HALF;

            /* Soft drop shadow beneath squircle */
            i32 d_sh = kico_sdf_squircle(px, py - sh_off, cx, cy, half, r_fp);
            if (d_sh < (KICO_FP_ONE * 2)) {
                i32 sc = kico_clamp32(((KICO_FP_ONE * 2 - d_sh) * 72) / (KICO_FP_ONE * 3), 0, 72);
                if (sc > 0) kico_put_px(fb, px_i, py_i, kico_argb((u32)sc, 4U, 8U, 18U));
            }

            /* Main squircle tile SDF */
            i32 d = kico_sdf_squircle(px, py, cx, cy, half, r_fp);
            u32 cov = kico_sdf_cov(d);
            if (cov == 0U) continue;

            i32 gx = ((px - (cx - half)) * 128) / span;
            i32 gy = ((py - (cy - half)) * 128) / span;
            u32 base = kico_lerp_color(col_tl, col_br, (u32)kico_clamp32(gx + gy, 0, 255));

            /* Top specular glass sheen across upper 42% of tile */
            i32 rel_y = py - (cy - half);
            if (rel_y >= 0 && rel_y < gloss_h) {
                u32 sheen = (u32)(((gloss_h - rel_y) * 52) / kico_max32(gloss_h, 1));
                base = kico_blend_over(base, kico_argb(sheen, 255U, 255U, 255U));
            }

            /* Crisp 1.2px specular inner rim bevel */
            if (d > -(KICO_FP_ONE + 76) && d <= 0) {
                u32 rim_a = (py < cy) ? 108U : 42U;
                u32 rim = (py < cy) ? rim_col : 0xFF060B14U;
                base = kico_blend_over(base, kico_mod_alpha(rim, rim_a));
            }

            kico_put_px(fb, px_i, py_i, kico_mod_alpha(base, cov));
        }
    }
}

static inline i32 kico_nx(u32 x, u32 s, i32 u) { return ((i32)x << 8) + (((i32)s * u * KICO_FP_ONE) / 1000); }
static inline i32 kico_ny(u32 y, u32 s, i32 v) { return ((i32)y << 8) + (((i32)s * v * KICO_FP_ONE) / 1000); }
static inline i32 kico_ns(u32 s, i32 k)        { return ((i32)s * k * KICO_FP_ONE) / 1000; }

/* ============================================================================
 * 10 Flagship Vector App Icons (100% Pure Geometric SDFs, ZERO Text)
 * ============================================================================ */

/* 0: KICO_KIRA_GEM — Faceted luminous cyan-violet crystal diamond */
static void kico_icon_kira_gem(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF1E1B4BU, 0xFF0E7490U, 0xFFA5F3FCU);

    i32 top_l = kico_nx(x, s, 320), top_r = kico_nx(x, s, 680), top_y = kico_ny(y, s, 265);
    i32 mid_l = kico_nx(x, s, 195), mid_r = kico_nx(x, s, 805), mid_y = kico_ny(y, s, 435);
    i32 cr_l  = kico_nx(x, s, 395), cr_r  = kico_nx(x, s, 605);
    i32 bot_x = kico_nx(x, s, 500), bot_y = kico_ny(y, s, 795);

    kico_draw_circle_aa(fb, bot_x, kico_ny(y, s, 500), kico_ns(s, 330), 0x3822D3EEU);

    /* Crown facets */
    kico_draw_tri_aa(fb, top_l, top_y, mid_l, mid_y, cr_l, mid_y, 0xFF67E8F9U);
    kico_draw_tri_aa(fb, top_l, top_y, cr_l,  mid_y, top_r, top_y, 0xFFE0F2FEU);
    kico_draw_tri_aa(fb, top_r, top_y, cr_l,  mid_y, cr_r,  mid_y, 0xFFBAE6FDU);
    kico_draw_tri_aa(fb, top_r, top_y, cr_r,  mid_y, mid_r, mid_y, 0xFFC084FCU);

    /* Pavilion facets */
    kico_draw_tri_aa(fb, mid_l, mid_y, cr_l, mid_y, bot_x, bot_y, 0xFF06B6D4U);
    kico_draw_tri_aa(fb, cr_l,  mid_y, cr_r, mid_y, bot_x, bot_y, 0xFF38BDF8U);
    kico_draw_tri_aa(fb, cr_r,  mid_y, mid_r, mid_y, bot_x, bot_y, 0xFF9333EAU);

    /* Crisp luminous facet ridges & crown specular glint */
    i32 re = kico_max32(KICO_FP_HALF, kico_ns(s, 14));
    kico_draw_capsule_aa(fb, mid_l, mid_y, mid_r, mid_y, re, 0xAAFFFFFFU);
    kico_draw_capsule_aa(fb, top_l, top_y, cr_l,  mid_y, re, 0x99FFFFFFU);
    kico_draw_capsule_aa(fb, top_r, top_y, cr_r,  mid_y, re, 0x88F5D0FEU);
    kico_draw_circle_aa(fb, kico_nx(x, s, 355), kico_ny(y, s, 325),
                        kico_max32(KICO_FP_ONE, kico_ns(s, 36)), 0xE6FFFFFFU);
}

/* 1: KICO_FILES — Modern macOS/Fluent layered blue folder with tab */
static void kico_icon_files(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFFE0F2FEU, 0xFFBAE6FDU, 0xFFFFFFFFU);

    kico_draw_round_rect_grad(fb, kico_nx(x, s, 345), kico_ny(y, s, 315),
                              kico_ns(s, 165), kico_ns(s, 72), kico_ns(s, 45),
                              0xFF0284C7U, 0xFF0369A1U);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 500), kico_ny(y, s, 470),
                              kico_ns(s, 320), kico_ns(s, 195), kico_ns(s, 58),
                              0xFF0284C7U, 0xFF075985U);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 505), kico_ny(y, s, 430),
                              kico_ns(s, 270), kico_ns(s, 110), kico_ns(s, 32),
                              0xFFFFFFFFU, 0xFFE2E8F0U);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 500), kico_ny(y, s, 590),
                              kico_ns(s, 326), kico_ns(s, 175), kico_ns(s, 60),
                              0x44002B4EU, 0x10002B4EU);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 500), kico_ny(y, s, 575),
                              kico_ns(s, 325), kico_ns(s, 175), kico_ns(s, 60),
                              0xFF38BDF8U, 0xFF0284C7U);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 235), kico_ny(y, s, 422),
                         kico_nx(x, s, 765), kico_ny(y, s, 422),
                         kico_max32(KICO_FP_HALF, kico_ns(s, 14)), 0x88E0F2FEU);
}

/* 2: KICO_BROWSER — Compass / globe with meridian arcs & dual-tone needle */
static void kico_icon_browser(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF38BDF8U, 0xFF1D4ED8U, 0xFFBAE6FDU);

    i32 cx = kico_nx(x, s, 500), cy = kico_ny(y, s, 500);
    i32 rg = kico_ns(s, 325);
    i32 rw = kico_max32(KICO_FP_HALF, kico_ns(s, 20));
    i32 th = kico_max32(KICO_FP_HALF, kico_ns(s, 13));

    kico_draw_circle_aa(fb, cx, cy, rg, 0x2E0F172AU);
    kico_draw_ring_aa(fb, cx, cy, rg, rw, 0xE6FFFFFFU);
    kico_draw_capsule_aa(fb, cx - rg + rw, cy, cx + rg - rw, cy, th, 0x88E0F2FEU);
    kico_draw_capsule_aa(fb, cx, cy - rg + rw, cx, cy + rg - rw, th, 0x88E0F2FEU);

    kico_draw_arc_aa(fb, cx - kico_ns(s, 190), cy, kico_ns(s, 340), th, 315, 45,  0x80BAE6FDU);
    kico_draw_arc_aa(fb, cx + kico_ns(s, 190), cy, kico_ns(s, 340), th, 135, 225, 0x80BAE6FDU);
    kico_draw_arc_aa(fb, cx, cy - kico_ns(s, 250), kico_ns(s, 360), th, 45,  135, 0x70BAE6FDU);
    kico_draw_arc_aa(fb, cx, cy + kico_ns(s, 250), kico_ns(s, 360), th, 225, 315, 0x70BAE6FDU);

    i32 wl = kico_nx(x, s, 435), wy_l = kico_ny(y, s, 435);
    i32 wr = kico_nx(x, s, 565), wy_r = kico_ny(y, s, 565);
    kico_draw_tri_aa(fb, kico_nx(x, s, 705), kico_ny(y, s, 295), wl, wy_l, wr, wy_r, 0xFFF43F5EU);
    kico_draw_tri_aa(fb, kico_nx(x, s, 295), kico_ny(y, s, 705), wl, wy_l, wr, wy_r, 0xFFF8FAFCU);
    kico_draw_circle_aa(fb, cx, cy, kico_max32(KICO_FP_ONE, kico_ns(s, 42)), 0xFF0F172AU);
    kico_draw_circle_aa(fb, cx, cy, kico_max32(KICO_FP_HALF, kico_ns(s, 20)), 0xFFFFFFFFU);
}

/* 3: KICO_GAMES — Modern gamepad controller silhouette with D-pad & ABXY */
static void kico_icon_games(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF6366F1U, 0xFF4C1D95U, 0xFFC7D2FEU);

    i32 gr = kico_ns(s, 118);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 305), kico_ny(y, s, 465),
                         kico_nx(x, s, 245), kico_ny(y, s, 665), gr, 0xFFF8FAFCU);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 695), kico_ny(y, s, 465),
                         kico_nx(x, s, 755), kico_ny(y, s, 665), gr, 0xFFF8FAFCU);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 500), kico_ny(y, s, 465),
                              kico_ns(s, 255), kico_ns(s, 128), kico_ns(s, 95),
                              0xFFFFFFFFU, 0xFFE2E8F0U);

    i32 dr = kico_max32(KICO_FP_HALF, kico_ns(s, 24));
    kico_draw_capsule_aa(fb, kico_nx(x, s, 275), kico_ny(y, s, 470),
                         kico_nx(x, s, 395), kico_ny(y, s, 470), dr, 0xFF312E81U);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 335), kico_ny(y, s, 410),
                         kico_nx(x, s, 335), kico_ny(y, s, 530), dr, 0xFF312E81U);

    i32 br = kico_max32(KICO_FP_ONE, kico_ns(s, 36));
    kico_draw_circle_aa(fb, kico_nx(x, s, 665), kico_ny(y, s, 412), br, 0xFFF59E0BU);
    kico_draw_circle_aa(fb, kico_nx(x, s, 725), kico_ny(y, s, 470), br, 0xFFF43F5EU);
    kico_draw_circle_aa(fb, kico_nx(x, s, 665), kico_ny(y, s, 528), br, 0xFF10B981U);
    kico_draw_circle_aa(fb, kico_nx(x, s, 605), kico_ny(y, s, 470), br, 0xFF38BDF8U);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 470), kico_ny(y, s, 470),
                         kico_nx(x, s, 530), kico_ny(y, s, 470),
                         kico_max32(KICO_FP_HALF, kico_ns(s, 14)), 0xFF94A3B8U);
}

/* 4: KICO_TERMINAL — Sleek dark tile with crisp emerald >_ chevron & underscore */
static void kico_icon_terminal(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF1E293BU, 0xFF090D16U, 0xFF34D399U);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 500), kico_ny(y, s, 500),
                              kico_ns(s, 365), kico_ns(s, 330), kico_ns(s, 85),
                              0xFF0F172AU, 0xFF020617U);

    i32 gr = kico_max32(KICO_FP_ONE * 2, kico_ns(s, 68));
    i32 sr = kico_max32(KICO_FP_ONE, kico_ns(s, 38));
    i32 lx = kico_nx(x, s, 275), mx = kico_nx(x, s, 455);
    i32 ty = kico_ny(y, s, 360), my = kico_ny(y, s, 500), by = kico_ny(y, s, 640);
    i32 ux0 = kico_nx(x, s, 520), ux1 = kico_nx(x, s, 745), uy = kico_ny(y, s, 645);

    kico_draw_capsule_aa(fb, lx, ty, mx, my, gr, 0x2610B981U);
    kico_draw_capsule_aa(fb, mx, my, lx, by, gr, 0x2610B981U);
    kico_draw_capsule_aa(fb, ux0, uy, ux1, uy, gr, 0x2610B981U);

    kico_draw_capsule_aa(fb, lx, ty, mx, my, sr, 0xFF34D399U);
    kico_draw_capsule_aa(fb, mx, my, lx, by, sr, 0xFF10B981U);
    kico_draw_capsule_aa(fb, ux0, uy, ux1, uy, sr, 0xFF6EE7B7U);
}

/* 5: KICO_SETTINGS — Anti-aliased 8-tooth precision gear with center hub */
static void kico_icon_settings(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF64748BU, 0xFF1E293BU, 0xFFE2E8F0U);

    i32 cx = kico_nx(x, s, 500), cy = kico_ny(y, s, 500);
    i32 r_base = kico_ns(s, 238), r_tooth = kico_ns(s, 78), r_bore = kico_ns(s, 110);
    i32 pad = r_base + r_tooth + KICO_FP_ONE * 2;
    i32 span = kico_max32((r_base + r_tooth) * 2, 1);

    i32 x0, y0, x1, y1;
    kico_clip_bbox(fb, (cx - pad) >> 8, (cy - pad) >> 8,
                       (cx + pad) >> 8, (cy + pad) >> 8,
                       &x0, &y0, &x1, &y1);

    for (i32 py_i = y0; py_i <= y1; py_i++) {
        i32 py = (py_i << 8) + KICO_FP_HALF;
        for (i32 px_i = x0; px_i <= x1; px_i++) {
            i32 px = (px_i << 8) + KICO_FP_HALF;
            i32 dx = px - cx, dy = py - cy;
            i32 dist = (i32)kico_isqrt64((u64)((i64)dx * dx + (i64)dy * dy));
            if (dist > r_base + r_tooth + KICO_FP_ONE) continue;

            i32 wave = kico_cos256(kico_atan2_deg(dy, dx) * 8);
            i32 tf = kico_clamp32(wave * 2 + 128, 0, 256);
            i32 r_eff = r_base + ((r_tooth * tf) >> 8);
            u32 cov = kico_sdf_cov(kico_max32(dist - r_eff, r_bore - dist));
            if (cov == 0U) continue;

            i32 t = ((py - (cy - r_base - r_tooth)) * 255) / span;
            u32 metal = kico_lerp_color(0xFFF8FAFCU, 0xFF94A3B8U,
                                        (u32)kico_clamp32(t, 0, 255));
            kico_put_px(fb, px_i, py_i, kico_mod_alpha(metal, cov));
        }
    }
    kico_draw_ring_aa(fb, cx, cy, kico_ns(s, 148),
                      kico_max32(KICO_FP_HALF, kico_ns(s, 16)), 0x66334155U);
}

/* Helper: 4-point luminous astroid/hyperbolic star sparkle */
static void kico_draw_sparkle_4pt(const fb_info_t *fb, i32 cx, i32 cy, i32 rad,
                                  u32 col_core, u32 col_tip) {
    i32 x0, y0, x1, y1, pad = rad + KICO_FP_ONE;
    i32 rad_safe = kico_max32(rad, 1);
    kico_clip_bbox(fb, (cx - pad) >> 8, (cy - pad) >> 8,
                       (cx + pad) >> 8, (cy + pad) >> 8,
                       &x0, &y0, &x1, &y1);
    for (i32 y = y0; y <= y1; y++) {
        i32 py = (y << 8) + KICO_FP_HALF;
        for (i32 x = x0; x <= x1; x++) {
            i32 ax = kico_abs32(((x << 8) + KICO_FP_HALF) - cx);
            i32 ay = kico_abs32(py - cy);
            if (ax > pad || ay > pad) continue;
            u32 sx = kico_isqrt64((u64)ax << 8);
            u32 sy = kico_isqrt64((u64)ay << 8);
            i32 star_r = (i32)(((u64)(sx + sy) * (u64)(sx + sy)) >> 8);
            u32 cov = kico_sdf_cov(((star_r * 204 + (ax + ay) * 52) >> 8) - rad);
            if (cov == 0U) continue;
            i32 dc = (i32)kico_isqrt64((u64)((i64)ax * ax + (i64)ay * ay));
            u32 t = (u32)kico_clamp32((dc * 255) / rad_safe, 0, 255);
            kico_put_px(fb, x, y, kico_mod_alpha(kico_lerp_color(col_core, col_tip, t), cov));
        }
    }
}

/* 6: KICO_KIRAAI — 4-point luminous star/sparkle constellation */
static void kico_icon_kiraai(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF7C3AEDU, 0xFFDB2777U, 0xFFF5D0FEU);
    kico_draw_circle_aa(fb, kico_nx(x, s, 465), kico_ny(y, s, 520),
                        kico_ns(s, 300), 0x30F0ABFCU);
    kico_draw_sparkle_4pt(fb, kico_nx(x, s, 455), kico_ny(y, s, 525),
                          kico_ns(s, 295), 0xFFFFFFFFU, 0xFFBAE6FDU);
    kico_draw_sparkle_4pt(fb, kico_nx(x, s, 725), kico_ny(y, s, 290),
                          kico_ns(s, 130), 0xFFFFFFFFU, 0xFFFCE7F3U);
    kico_draw_sparkle_4pt(fb, kico_nx(x, s, 265), kico_ny(y, s, 275),
                          kico_ns(s, 82), 0xFFE0F2FEU, 0xFFC4B5FDU);
}

/* 7: KICO_APPSTORE — Universal multi-OS A-frame & 4-tile launch grid */
static void kico_icon_appstore(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF2563EBU, 0xFF06B6D4U, 0xFFBAE6FDU);

    i32 th = kico_ns(s, 120), tr = kico_ns(s, 42);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 350), kico_ny(y, s, 355), th, th, tr, 0x70FFFFFFU, 0x35BAE6FDU);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 650), kico_ny(y, s, 355), th, th, tr, 0x70FFFFFFU, 0x35BAE6FDU);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 350), kico_ny(y, s, 645), th, th, tr, 0x55FFFFFFU, 0x28BAE6FDU);
    kico_draw_round_rect_grad(fb, kico_nx(x, s, 650), kico_ny(y, s, 645), th, th, tr, 0x55FFFFFFU, 0x28BAE6FDU);

    i32 br = kico_max32(KICO_FP_ONE, kico_ns(s, 36));
    kico_draw_capsule_aa(fb, kico_nx(x, s, 500), kico_ny(y, s, 235),
                         kico_nx(x, s, 280), kico_ny(y, s, 725), br, 0xFFFFFFFFU);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 500), kico_ny(y, s, 235),
                         kico_nx(x, s, 720), kico_ny(y, s, 725), br, 0xFFFFFFFFU);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 255), kico_ny(y, s, 610),
                         kico_nx(x, s, 745), kico_ny(y, s, 610),
                         kico_max32(KICO_FP_ONE, kico_ns(s, 30)), 0xFFF0F9FFU);
}

/* 8: KICO_MUSIC — Sleek coral-pink audio waveform & beamed music note */
static void kico_icon_music(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFFFB7185U, 0xFFE11D48U, 0xFFFECDD3U);

    i32 er = kico_max32(KICO_FP_HALF, kico_ns(s, 22));
    kico_draw_capsule_aa(fb, kico_nx(x, s, 225), kico_ny(y, s, 430),
                         kico_nx(x, s, 225), kico_ny(y, s, 570), er, 0x66FFE4E6U);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 785), kico_ny(y, s, 410),
                         kico_nx(x, s, 785), kico_ny(y, s, 590), er, 0x66FFE4E6U);

    i32 sr = kico_max32(KICO_FP_ONE, kico_ns(s, 30));
    i32 br = kico_max32(KICO_FP_ONE, kico_ns(s, 42));
    kico_draw_capsule_aa(fb, kico_nx(x, s, 415), kico_ny(y, s, 320),
                         kico_nx(x, s, 680), kico_ny(y, s, 260), br, 0xFFFFFFFFU);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 415), kico_ny(y, s, 320),
                         kico_nx(x, s, 415), kico_ny(y, s, 675), sr, 0xFFFFFFFFU);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 680), kico_ny(y, s, 260),
                         kico_nx(x, s, 680), kico_ny(y, s, 615), sr, 0xFFFFFFFFU);

    i32 hr = kico_max32(KICO_FP_ONE * 2, kico_ns(s, 82));
    kico_draw_circle_aa(fb, kico_nx(x, s, 355), kico_ny(y, s, 685), hr, 0xFFFFFFFFU);
    kico_draw_circle_aa(fb, kico_nx(x, s, 620), kico_ny(y, s, 625), hr, 0xFFFFFFFFU);
}

/* 9: KICO_SYSTEM — Emerald/cyan pulse monitor waveform */
static void kico_icon_system(const fb_info_t *fb, u32 x, u32 y, u32 s) {
    kico_draw_squircle_tile(fb, x, y, s, 0xFF0F172AU, 0xFF064E3BU, 0xFF5EEAD4U);

    i32 gl = kico_max32(KICO_FP_HALF / 2, kico_ns(s, 9));
    kico_draw_capsule_aa(fb, kico_nx(x, s, 190), kico_ny(y, s, 350), kico_nx(x, s, 810), kico_ny(y, s, 350), gl, 0x2434D399U);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 190), kico_ny(y, s, 535), kico_nx(x, s, 810), kico_ny(y, s, 535), gl, 0x2434D399U);
    kico_draw_capsule_aa(fb, kico_nx(x, s, 190), kico_ny(y, s, 700), kico_nx(x, s, 810), kico_ny(y, s, 700), gl, 0x2434D399U);

    i32 p0x = kico_nx(x, s, 175), p0y = kico_ny(y, s, 535);
    i32 p1x = kico_nx(x, s, 325), p1y = kico_ny(y, s, 535);
    i32 p2x = kico_nx(x, s, 390), p2y = kico_ny(y, s, 635);
    i32 p3x = kico_nx(x, s, 495), p3y = kico_ny(y, s, 265);
    i32 p4x = kico_nx(x, s, 595), p4y = kico_ny(y, s, 710);
    i32 p5x = kico_nx(x, s, 665), p5y = kico_ny(y, s, 480);
    i32 p6x = kico_nx(x, s, 815), p6y = kico_ny(y, s, 535);

    i32 gr = kico_max32(KICO_FP_ONE * 2, kico_ns(s, 58));
    kico_draw_capsule_aa(fb, p2x, p2y, p3x, p3y, gr, 0x2E2DD4BFU);
    kico_draw_capsule_aa(fb, p3x, p3y, p4x, p4y, gr, 0x2E2DD4BFU);

    i32 wr = kico_max32(KICO_FP_ONE, kico_ns(s, 30));
    kico_draw_capsule_aa(fb, p0x, p0y, p1x, p1y, wr, 0xFF10B981U);
    kico_draw_capsule_aa(fb, p1x, p1y, p2x, p2y, wr, 0xFF2DD4BFU);
    kico_draw_capsule_aa(fb, p2x, p2y, p3x, p3y, wr, 0xFF5EEAD4U);
    kico_draw_capsule_aa(fb, p3x, p3y, p4x, p4y, wr, 0xFF2DD4BFU);
    kico_draw_capsule_aa(fb, p4x, p4y, p5x, p5y, wr, 0xFF34D399U);
    kico_draw_capsule_aa(fb, p5x, p5y, p6x, p6y, wr, 0xFF6EE7B7U);
    kico_draw_circle_aa(fb, p6x, p6y, kico_max32(KICO_FP_ONE, kico_ns(s, 44)), 0xFFFFFFFFU);
}

void kico_draw_app_icon(u32 x, u32 y, u32 size, u32 icon_id) {
    const fb_info_t *fb = fb_get_info();
    if (!fb || !fb->pixels || fb->width == 0U || fb->height == 0U) return;
    if (size < 8U || size > KICO_MAX_SIZE || icon_id >= KICO_ICON_COUNT) return;
    if (x >= fb->width || y >= fb->height) return;

    switch (icon_id) {
        case KICO_KIRA_GEM: kico_icon_kira_gem(fb, x, y, size); break;
        case KICO_FILES:    kico_icon_files(fb, x, y, size);    break;
        case KICO_BROWSER:  kico_icon_browser(fb, x, y, size);  break;
        case KICO_GAMES:    kico_icon_games(fb, x, y, size);    break;
        case KICO_TERMINAL: kico_icon_terminal(fb, x, y, size); break;
        case KICO_SETTINGS: kico_icon_settings(fb, x, y, size); break;
        case KICO_KIRAAI:   kico_icon_kiraai(fb, x, y, size);   break;
        case KICO_APPSTORE: kico_icon_appstore(fb, x, y, size); break;
        case KICO_MUSIC:    kico_icon_music(fb, x, y, size);    break;
        case KICO_SYSTEM:   kico_icon_system(fb, x, y, size);   break;
        default: break;
    }
    g_kico_state.icon_draws++;
}

/* ============================================================================
 * 7 Crisp 16x16 Menubar & Control Center Vector Glyphs
 * ============================================================================ */

static inline i32 kico_gx(u32 x, i32 px16) { return ((i32)x << 8) + px16; }
static inline i32 kico_gy(u32 y, i32 py16) { return ((i32)y << 8) + py16; }

/* KGLYPH_WIFI: 3 curved concentric signal arcs + solid base dot */
static void kico_glyph_wifi(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    i32 cx = kico_gx(x, 8 * KICO_FP_ONE), cy = kico_gy(y, 13 * KICO_FP_ONE);
    kico_draw_arc_aa(fb, cx, cy, 9 * KICO_FP_ONE,      200, 226, 314, color);
    kico_draw_arc_aa(fb, cx, cy, 6 * KICO_FP_ONE,      200, 224, 316, color);
    kico_draw_arc_aa(fb, cx, cy, 3 * KICO_FP_ONE + 64, 200, 222, 318, color);
    kico_draw_circle_aa(fb, cx, cy, 330, color);
}

/* KGLYPH_BT: Crisp geometric Bluetooth rune */
static void kico_glyph_bt(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    i32 r  = 175;
    i32 mx = kico_gx(x, 8 * KICO_FP_ONE);
    i32 lx = kico_gx(x, 4 * KICO_FP_ONE + 128);
    i32 rx = kico_gx(x, 11 * KICO_FP_ONE + 128);
    i32 ty = kico_gy(y, 2 * KICO_FP_ONE + 64);
    i32 uy = kico_gy(y, 5 * KICO_FP_ONE + 64);
    i32 ly = kico_gy(y, 10 * KICO_FP_ONE + 192);
    i32 by = kico_gy(y, 13 * KICO_FP_ONE + 192);

    kico_draw_capsule_aa(fb, mx, ty, mx, by, r, color);
    kico_draw_capsule_aa(fb, mx, ty, rx, uy, r, color);
    kico_draw_capsule_aa(fb, rx, uy, lx, ly, r, color);
    kico_draw_capsule_aa(fb, lx, uy, rx, ly, r, color);
    kico_draw_capsule_aa(fb, rx, ly, mx, by, r, color);
}

/* KGLYPH_BATTERY: Rounded battery outline + charge fill + terminal nub */
static void kico_glyph_battery(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    i32 cx = kico_gx(x, 7 * KICO_FP_ONE), cy = kico_gy(y, 8 * KICO_FP_ONE);
    i32 hx = 6 * KICO_FP_ONE, hy = 4 * KICO_FP_ONE, cr = 2 * KICO_FP_ONE;
    i32 x0, y0, x1, y1;
    kico_clip_bbox(fb, (i32)x, (i32)y + 2, (i32)x + 15, (i32)y + 13, &x0, &y0, &x1, &y1);
    for (i32 py_i = y0; py_i <= y1; py_i++) {
        i32 py = (py_i << 8) + KICO_FP_HALF;
        for (i32 px_i = x0; px_i <= x1; px_i++) {
            i32 d = kico_abs32(kico_sdf_round_rect((px_i << 8) + KICO_FP_HALF, py, cx, cy, hx, hy, cr)) - 150;
            u32 cov = kico_sdf_cov(d);
            if (cov > 0U) kico_put_px(fb, px_i, py_i, kico_mod_alpha(color, cov));
        }
    }
    kico_draw_round_rect_grad(fb, kico_gx(x, 6 * KICO_FP_ONE), cy,
                              3 * KICO_FP_ONE + 128, 2 * KICO_FP_ONE + 32, 192, color, color);
    kico_draw_round_rect_grad(fb, kico_gx(x, 14 * KICO_FP_ONE + 64), cy,
                              220, 1 * KICO_FP_ONE + 128, 160, color, color);
}

/* KGLYPH_SEARCH: Magnifying glass ring + diagonal handle */
static void kico_glyph_search(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    kico_draw_ring_aa(fb, kico_gx(x, 6 * KICO_FP_ONE + 192),
                      kico_gy(y, 6 * KICO_FP_ONE + 192), 4 * KICO_FP_ONE + 64, 210, color);
    kico_draw_capsule_aa(fb, kico_gx(x, 10 * KICO_FP_ONE), kico_gy(y, 10 * KICO_FP_ONE),
                         kico_gx(x, 13 * KICO_FP_ONE + 192), kico_gy(y, 13 * KICO_FP_ONE + 192),
                         230, color);
}

/* KGLYPH_SUN: Brightness sun disc + 8 radial rays */
static void kico_glyph_sun(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    i32 cx = kico_gx(x, 8 * KICO_FP_ONE), cy = kico_gy(y, 8 * KICO_FP_ONE);
    kico_draw_circle_aa(fb, cx, cy, 2 * KICO_FP_ONE + 210, color);
    for (i32 deg = 0; deg < 360; deg += 45) {
        i32 cs = kico_cos256(deg), sn = kico_sin256(deg);
        i32 ax = cx + (((4 * KICO_FP_ONE + 160) * cs) >> 8);
        i32 ay = cy + (((4 * KICO_FP_ONE + 160) * sn) >> 8);
        i32 bx = cx + (((6 * KICO_FP_ONE + 128) * cs) >> 8);
        i32 by = cy + (((6 * KICO_FP_ONE + 128) * sn) >> 8);
        kico_draw_capsule_aa(fb, ax, ay, bx, by, 170, color);
    }
}

/* KGLYPH_SPEAKER: Speaker cone + 2 curved sound wave arcs */
static void kico_glyph_speaker(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    i32 wy = kico_gy(y, 8 * KICO_FP_ONE);
    kico_draw_round_rect_grad(fb, kico_gx(x, 3 * KICO_FP_ONE + 64), wy,
                              1 * KICO_FP_ONE + 160, 2 * KICO_FP_ONE + 64, 180, color, color);
    kico_draw_tri_aa(fb, kico_gx(x, 3 * KICO_FP_ONE + 128), wy,
                     kico_gx(x, 8 * KICO_FP_ONE + 128), kico_gy(y, 3 * KICO_FP_ONE + 64),
                     kico_gx(x, 8 * KICO_FP_ONE + 128), kico_gy(y, 12 * KICO_FP_ONE + 192), color);
    i32 wx = kico_gx(x, 8 * KICO_FP_ONE + 128);
    kico_draw_arc_aa(fb, wx, wy, 3 * KICO_FP_ONE,      180, 318, 42, color);
    kico_draw_arc_aa(fb, wx, wy, 5 * KICO_FP_ONE + 96, 180, 315, 45, color);
}

/* KGLYPH_SLIDERS: Control Center dual toggle pills */
static void kico_glyph_sliders(const fb_info_t *fb, u32 x, u32 y, u32 color) {
    i32 cx = kico_gx(x, 8 * KICO_FP_ONE);
    i32 ty = kico_gy(y, 4 * KICO_FP_ONE + 192);
    i32 by = kico_gy(y, 11 * KICO_FP_ONE + 64);
    u32 track = kico_mod_alpha(color, 95U);

    kico_draw_round_rect_grad(fb, cx, ty, 6 * KICO_FP_ONE, 2 * KICO_FP_ONE + 64,
                              2 * KICO_FP_ONE + 64, track, track);
    kico_draw_circle_aa(fb, kico_gx(x, 11 * KICO_FP_ONE + 128), ty, 2 * KICO_FP_ONE + 32, color);

    kico_draw_round_rect_grad(fb, cx, by, 6 * KICO_FP_ONE, 2 * KICO_FP_ONE + 64,
                              2 * KICO_FP_ONE + 64, track, track);
    kico_draw_circle_aa(fb, kico_gx(x, 4 * KICO_FP_ONE + 128), by, 2 * KICO_FP_ONE + 32, color);
}

void kico_draw_menubar_glyph(u32 x, u32 y, u32 glyph_id, u32 color) {
    const fb_info_t *fb = fb_get_info();
    if (!fb || !fb->pixels || fb->width == 0U || fb->height == 0U) return;
    if (glyph_id >= KGLYPH_COUNT || x >= fb->width || y >= fb->height) return;

    switch (glyph_id) {
        case KGLYPH_WIFI:    kico_glyph_wifi(fb, x, y, color);    break;
        case KGLYPH_BT:      kico_glyph_bt(fb, x, y, color);      break;
        case KGLYPH_BATTERY: kico_glyph_battery(fb, x, y, color); break;
        case KGLYPH_SEARCH:  kico_glyph_search(fb, x, y, color);  break;
        case KGLYPH_SUN:     kico_glyph_sun(fb, x, y, color);     break;
        case KGLYPH_SPEAKER: kico_glyph_speaker(fb, x, y, color); break;
        case KGLYPH_SLIDERS: kico_glyph_sliders(fb, x, y, color); break;
        default: break;
    }
    g_kico_state.glyph_draws++;
}

/* ============================================================================
 * Flagship macOS/iOS-Style Pill Slider Widget
 * ============================================================================ */

void kico_draw_slider(u32 x, u32 y, u32 w, u32 h, u32 pct, u32 fill_col) {
    const fb_info_t *fb = fb_get_info();
    if (!fb || !fb->pixels || fb->width == 0U || fb->height == 0U) return;
    if (w < 12U || h < 6U || x >= fb->width || y >= fb->height) return;

    u32 clamped_pct = kico_clamp_u32(pct, 0U, 100U);
    i32 w_fp = (i32)w << 8, h_fp = (i32)h << 8;
    i32 hx_fp = w_fp >> 1, hy_fp = h_fp >> 1;
    i32 cx_fp = ((i32)x << 8) + hx_fp;
    i32 cy_fp = ((i32)y << 8) + hy_fp;
    i32 r_fp  = hy_fp;

    /* Translucent dark-glass pill track */
    kico_draw_round_rect_grad(fb, cx_fp, cy_fp, hx_fp, hy_fp, r_fp, 0x781E293BU, 0x900F172AU);

    /* Thumb center along track */
    i32 thumb_r = kico_max32(KICO_FP_ONE * 2, hy_fp - 192);
    i32 min_tx  = ((i32)x << 8) + hy_fp;
    i32 max_tx  = ((i32)(x + w) << 8) - hy_fp;
    i32 travel  = kico_max32(max_tx - min_tx, 0);
    i32 thumb_x = min_tx + (i32)(((i64)travel * (i64)clamped_pct) / 100LL);

    /* Active filled pill segment from left edge through thumb */
    i32 fill_w = kico_clamp32((thumb_x - ((i32)x << 8)) + hy_fp, h_fp, w_fp);
    i32 fill_hx = fill_w >> 1;
    u32 fill_hi = kico_lerp_color(fill_col, 0xFFFFFFFFU, 44U);
    kico_draw_round_rect_grad(fb, ((i32)x << 8) + fill_hx, cy_fp, fill_hx, hy_fp,
                              r_fp, fill_hi, fill_col);

    /* Subtle 1px outer glass rim around track */
    i32 x0, y0, x1, y1;
    kico_clip_bbox(fb, (i32)x - 1, (i32)y - 1, (i32)(x + w) + 1, (i32)(y + h) + 1,
                   &x0, &y0, &x1, &y1);
    for (i32 py_i = y0; py_i <= y1; py_i++) {
        i32 py = (py_i << 8) + KICO_FP_HALF;
        for (i32 px_i = x0; px_i <= x1; px_i++) {
            i32 d = kico_abs32(kico_sdf_round_rect((px_i << 8) + KICO_FP_HALF, py,
                                                   cx_fp, cy_fp, hx_fp, hy_fp, r_fp)) - 128;
            u32 cov = kico_sdf_cov(d);
            if (cov > 0U) kico_put_px(fb, px_i, py_i, kico_mod_alpha(0x40FFFFFFU, cov));
        }
    }

    /* Subtle drop shadow + crisp white circular thumb */
    kico_draw_circle_aa(fb, thumb_x, cy_fp + 220, thumb_r + 160, 0x48000000U);
    kico_draw_circle_aa(fb, thumb_x, cy_fp, thumb_r, 0xFFFFFFFFU);
    kico_draw_ring_aa(fb, thumb_x, cy_fp, thumb_r, 110, 0x280F172AU);
    g_kico_state.slider_draws++;
}

/* ============================================================================
 * Initialization, Metadata & Self-Test
 * ============================================================================ */

const char *kico_icon_name(u32 icon_id) {
    return (icon_id < KICO_ICON_COUNT) ? g_kico_icon_names[icon_id] : "Unknown";
}

const char *kico_glyph_name(u32 glyph_id) {
    return (glyph_id < KGLYPH_COUNT) ? g_kico_glyph_names[glyph_id] : "Unknown";
}

u32 kico_get_draw_count(void) {
    return g_kico_state.icon_draws + g_kico_state.glyph_draws + g_kico_state.slider_draws;
}

int kico_init(void) {
    kico_zero_mem((volatile u8 *)&g_kico_state, sizeof(g_kico_state));
    g_kico_state.initialized = true;
    g_kico_state.last_selftest = -1;
    return NOVA_OK;
}

int kico_selftest(void) {
    if (!g_kico_state.initialized) (void)kico_init();

    /* 1. Verify exact integer sqrt */
    if (kico_isqrt64(0ULL) != 0U) return -1;
    if (kico_isqrt64(65536ULL) != 256U) return -2;
    if (kico_isqrt64(1000000ULL) != 1000U) return -3;

    /* 2. Verify trig LUT symmetry & cardinal values */
    if (kico_sin256(0) != 0 || kico_sin256(90) != 256) return -4;
    if (kico_sin256(180) != 0 || kico_sin256(270) != -256) return -5;
    if (kico_cos256(0) != 256 || kico_cos256(180) != -256) return -6;

    /* 3. Verify octant atan2 cardinal angles */
    if (kico_atan2_deg(0, 256) != 0) return -7;
    if (kico_atan2_deg(256, 0) != 90) return -8;
    if (kico_atan2_deg(0, -256) != 180) return -9;
    if (kico_atan2_deg(-256, 0) != 270) return -10;

    /* 4. Verify SDF circle, squircle, segment & triangle sign invariants */
    if (kico_sdf_circle(1024, 1024, 1024, 1024, 512) != -512) return -11;
    if (kico_sdf_circle(2048, 1024, 1024, 1024, 512) != 512) return -12;
    if (kico_sdf_squircle(1024, 1024, 1024, 1024, 512, 200) >= 0) return -13;
    if (kico_sdf_squircle(2048, 1024, 1024, 1024, 512, 200) <= 0) return -14;
    if (kico_sdf_segment(512, 256, 0, 0, 1024, 0) != 256) return -15;
    if (kico_sdf_triangle(512, 512, 0, 0, 1024, 0, 512, 1024) >= 0) return -16;
    if (kico_sdf_triangle(2048, 512, 0, 0, 1024, 0, 512, 1024) <= 0) return -17;

    /* 5. Verify AA coverage & Porter-Duff alpha blending */
    if (kico_sdf_cov(-256) != 255U || kico_sdf_cov(256) != 0U) return -18;
    u32 mid_cov = kico_sdf_cov(0);
    if (mid_cov < 126U || mid_cov > 129U) return -19;
    u32 blend = kico_blend_over(0xFF000000U, 0x80FFFFFFU);
    u32 ch_r = (blend >> 16) & 0xFFU;
    if (ch_r < 126U || ch_r > 130U) return -20;

    /* 6. Verify out-of-bounds & invalid-ID calls are safe no-ops */
    u32 before = kico_get_draw_count();
    kico_draw_app_icon(0U, 0U, 0U, KICO_KIRA_GEM);
    kico_draw_app_icon(0U, 0U, 48U, KICO_ICON_COUNT + 5U);
    kico_draw_menubar_glyph(0U, 0U, KGLYPH_COUNT + 3U, 0xFFFFFFFFU);
    kico_draw_slider(0U, 0U, 4U, 4U, 50U, 0xFF38BDF8U);
    if (kico_get_draw_count() != before) return -21;

    g_kico_state.last_selftest = NOVA_OK;
    return NOVA_OK;
}
