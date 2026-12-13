#include "kira_w42_render_polish.h"

#include <limits.h>
#include <stddef.h>

/* =========================================================================
 * KiraOS Wave 42 Render Polish Implementation
 * Pure ISO C11, 0 B static .bss, zero malloc, zero libm.
 * ========================================================================= */

static inline uint32_t w42_div255(uint32_t v) {
    uint32_t t = v + 128U;
    return (t + (t >> 8)) >> 8;
}

static inline uint32_t w42_blend_argb(uint32_t dst, uint32_t src) {
    uint32_t sa = (src >> 24) & 0xFFU;
    if (sa == 0xFFU) {
        return src;
    }
    if (sa == 0U) {
        return dst;
    }
    uint32_t inv = 255U - sa;
    uint32_t rr = w42_div255(((src >> 16) & 0xFFU) * sa + ((dst >> 16) & 0xFFU) * inv);
    uint32_t rg = w42_div255(((src >> 8) & 0xFFU) * sa + ((dst >> 8) & 0xFFU) * inv);
    uint32_t rb = w42_div255((src & 0xFFU) * sa + (dst & 0xFFU) * inv);
    return 0xFF000000U | (rr << 16) | (rg << 8) | rb;
}

static inline uint32_t w42_scale_alpha(uint32_t argb, uint32_t cov_0_255) {
    if (cov_0_255 >= 255U) {
        return argb;
    }
    if (cov_0_255 == 0U) {
        return argb & 0x00FFFFFFU;
    }
    uint32_t na = w42_div255(((argb >> 24) & 0xFFU) * cov_0_255);
    return (na << 24) | (argb & 0x00FFFFFFU);
}

static inline uint32_t w42_lerp_argb(uint32_t c0, uint32_t c1, uint32_t t_0_255) {
    if (t_0_255 == 0U) {
        return c0;
    }
    if (t_0_255 >= 255U) {
        return c1;
    }
    uint32_t inv = 255U - t_0_255;
    uint32_t a = w42_div255(((c0 >> 24) & 0xFFU) * inv + ((c1 >> 24) & 0xFFU) * t_0_255);
    uint32_t r = w42_div255(((c0 >> 16) & 0xFFU) * inv + ((c1 >> 16) & 0xFFU) * t_0_255);
    uint32_t g = w42_div255(((c0 >> 8) & 0xFFU) * inv + ((c1 >> 8) & 0xFFU) * t_0_255);
    uint32_t b = w42_div255((c0 & 0xFFU) * inv + (c1 & 0xFFU) * t_0_255);
    return (a << 24) | (r << 16) | (g << 8) | b;
}

static uint32_t w42_isqrt64(uint64_t n) {
    if (n == 0ULL) {
        return 0U;
    }
    uint64_t bit = 1ULL << 62;
    while (bit > n) {
        bit >>= 2;
    }
    uint64_t res = 0ULL;
    while (bit != 0ULL) {
        if (n >= res + bit) {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return (uint32_t)res;
}

static inline void w42_put_blend_checked(uint32_t *fb, uint32_t fb_w, uint32_t fb_h,
                                         int64_t px, int64_t py, uint32_t argb) {
    if (px < 0 || py < 0 || px >= (int64_t)fb_w || py >= (int64_t)fb_h) {
        return;
    }
    if (((argb >> 24) & 0xFFU) == 0U) {
        return;
    }
    size_t idx = (size_t)py * (size_t)fb_w + (size_t)px;
    fb[idx] = w42_blend_argb(fb[idx], argb);
}

/* =========================================================================
 * Proportional SDF/Bitmap Kerning
 * ========================================================================= */

int32_t kira_w42_sdf_kern_advance(char prev_ch, char curr_ch, int32_t base_advance) {
    if (base_advance <= 0) {
        return 0;
    }
    if (base_advance == 1) {
        return 1;
    }

    int64_t base = (int64_t)base_advance;
    int64_t tighten_pct = 0;

    /* Narrow glyph proportional tightening based on prev_ch */
    switch (prev_ch) {
        case 'i':
        case 'l':
        case '1':
        case '.':
        case ':':
        case ',':
        case ';':
        case '!':
        case '|':
        case '\'':
            tighten_pct += 30;
            break;
        case 'I':
        case 'j':
        case 't':
        case 'f':
        case 'r':
        case '(':
        case ')':
        case '[':
        case ']':
            tighten_pct += 16;
            break;
        default:
            break;
    }

    /* Classic typographic kerning pairs */
    int64_t pair_pct = 0;
    if ((prev_ch == 'A' && (curr_ch == 'V' || curr_ch == 'W' || curr_ch == 'Y' || curr_ch == 'T')) ||
        (prev_ch == 'V' && curr_ch == 'A') ||
        (prev_ch == 'W' && curr_ch == 'A') ||
        (prev_ch == 'Y' && curr_ch == 'A') ||
        (prev_ch == 'L' && (curr_ch == 'T' || curr_ch == 'V' || curr_ch == 'W' || curr_ch == 'Y'))) {
        pair_pct = 20;
    } else if ((prev_ch == 'T' && (curr_ch == 'o' || curr_ch == 'a' || curr_ch == 'e' ||
                                   curr_ch == 'r' || curr_ch == 'u' || curr_ch == 'y' ||
                                   curr_ch == 'A' || curr_ch == '.' || curr_ch == ',')) ||
               (prev_ch == 'F' && (curr_ch == 'i' || curr_ch == 'a' || curr_ch == 'e' ||
                                   curr_ch == 'o' || curr_ch == 'r' || curr_ch == 'A' ||
                                   curr_ch == '.' || curr_ch == ',')) ||
               (prev_ch == 'W' && (curr_ch == 'a' || curr_ch == 'e' || curr_ch == 'o' ||
                                   curr_ch == 'r' || curr_ch == 'i')) ||
               (prev_ch == 'V' && (curr_ch == 'a' || curr_ch == 'e' || curr_ch == 'o')) ||
               (prev_ch == 'Y' && (curr_ch == 'a' || curr_ch == 'e' || curr_ch == 'o'))) {
        pair_pct = 16;
    } else if ((prev_ch == 'P' && (curr_ch == 'a' || curr_ch == 'e' || curr_ch == 'o' ||
                                   curr_ch == 'A' || curr_ch == '.' || curr_ch == ',')) ||
               (prev_ch == 'K' && (curr_ch == 'o' || curr_ch == 'e' || curr_ch == 'u')) ||
               ((prev_ch == 'r' || prev_ch == 'v' || prev_ch == 'w' || prev_ch == 'y') &&
                (curr_ch == '.' || curr_ch == ','))) {
        pair_pct = 12;
    }

    int64_t total_pct = tighten_pct + pair_pct;
    if (total_pct > 45) {
        total_pct = 45;
    }

    int64_t delta = (base * total_pct + 50) / 100;
    if (total_pct > 0 && delta == 0 && base >= 4) {
        delta = 1;
    }

    int64_t adv = base - delta;
    int64_t min_adv = (base >= 3) ? ((base + 1) / 2) : 1;
    if (adv < min_adv) {
        adv = min_adv;
    }
    if (adv > base) {
        adv = base;
    }
    return (int32_t)adv;
}

/* =========================================================================
 * Anti-Aliased Dynamic Island Pill (Obsidian + Liquid Glass Rim + Emerald LED)
 * ========================================================================= */

void kira_w42_draw_dynamic_island_fb(uint32_t *fb, uint32_t fb_w, uint32_t fb_h,
                                     int32_t x, int32_t y, int32_t w, int32_t h) {
    if (!fb || fb_w == 0U || fb_h == 0U || w <= 0 || h <= 0) {
        return;
    }

    int64_t x0 = (int64_t)x;
    int64_t y0 = (int64_t)y;
    int64_t x1 = x0 + (int64_t)w;
    int64_t y1 = y0 + (int64_t)h;

    int64_t clip_x0 = (x0 < 0) ? 0 : x0;
    int64_t clip_y0 = (y0 < 0) ? 0 : y0;
    int64_t clip_x1 = (x1 > (int64_t)fb_w) ? (int64_t)fb_w : x1;
    int64_t clip_y1 = (y1 > (int64_t)fb_h) ? (int64_t)fb_h : y1;
    if (clip_x0 >= clip_x1 || clip_y0 >= clip_y1) {
        return;
    }

    /* 8.8 fixed-point geometry for capsule SDF */
    int64_t min_dim = (w < h) ? (int64_t)w : (int64_t)h;
    int64_t r_fp = (min_dim * 256) / 2;
    int64_t cx_fp = x0 * 256 + (int64_t)w * 128;
    int64_t cy_fp = y0 * 256 + (int64_t)h * 128;
    int64_t bx_fp = (int64_t)w * 128 - r_fp;
    int64_t by_fp = (int64_t)h * 128 - r_fp;
    if (bx_fp < 0) {
        bx_fp = 0;
    }
    if (by_fp < 0) {
        by_fp = 0;
    }

    /* Emerald active status LED placed cleanly inside the right endcap */
    int led_enabled = (w >= 12 && h >= 6);
    int64_t led_cx_fp = x1 * 256 - r_fp;
    int64_t led_cy_fp = cy_fp;
    int64_t led_r_fp = ((int64_t)h * 256) / 5;
    if (led_r_fp < 256) {
        led_r_fp = 256;
    }
    if (led_r_fp > 4 * 256) {
        led_r_fp = 4 * 256;
    }
    int64_t led_halo_r_fp = led_r_fp * 2;

    const uint32_t col_top_obsidian = 0xF210141CU;
    const uint32_t col_bot_obsidian = 0xF506080DU;
    const uint32_t col_top_rim      = 0xB8E6F2FFU;
    const uint32_t col_bot_rim      = 0x3894A3B8U;
    const uint32_t col_led_core     = 0xFF34D399U;
    const uint32_t col_led_halo     = 0x5810B981U;

    for (int64_t py = clip_y0; py < clip_y1; py++) {
        int64_t py_fp = py * 256 + 128;
        int64_t ady = py_fp - cy_fp;
        if (ady < 0) {
            ady = -ady;
        }
        int64_t dy = ady - by_fp;
        int64_t qy = (dy > 0) ? dy : 0;
        uint64_t qy2 = (uint64_t)qy * (uint64_t)qy;

        uint32_t v_t = (h > 1) ? (uint32_t)(((py - y0) * 255) / (int64_t)(h - 1)) : 0U;
        uint32_t fill_col = w42_lerp_argb(col_top_obsidian, col_bot_obsidian, v_t);
        size_t row_off = (size_t)py * (size_t)fb_w;

        for (int64_t px = clip_x0; px < clip_x1; px++) {
            int64_t px_fp = px * 256 + 128;
            int64_t adx = px_fp - cx_fp;
            if (adx < 0) {
                adx = -adx;
            }
            int64_t dx = adx - bx_fp;
            int64_t qx = (dx > 0) ? dx : 0;

            uint32_t out_dist = (qx > 0 || qy > 0)
                                    ? w42_isqrt64((uint64_t)qx * (uint64_t)qx + qy2)
                                    : 0U;
            int64_t in_dist = (dx > dy) ? dx : dy;
            if (in_dist > 0) {
                in_dist = 0;
            }
            int64_t sdf = (int64_t)out_dist + in_dist - r_fp;

            if (sdf >= 128) {
                continue;
            }

            uint32_t cov;
            if (sdf <= -128) {
                cov = 255U;
            } else {
                cov = (uint32_t)(((128 - sdf) * 255) / 256);
            }
            if (cov == 0U) {
                continue;
            }

            uint32_t dst = fb[row_off + (size_t)px];
            uint32_t out_px = w42_blend_argb(dst, w42_scale_alpha(fill_col, cov));

            /* 1px Liquid Glass specular rim (brightest along top edge) */
            if (sdf >= -320 && sdf < 128) {
                int64_t rim_center = -96;
                int64_t rim_dist = sdf - rim_center;
                if (rim_dist < 0) {
                    rim_dist = -rim_dist;
                }
                if (rim_dist < 224) {
                    uint32_t rim_cov = (uint32_t)(((224 - rim_dist) * 255) / 224);
                    rim_cov = w42_div255(rim_cov * cov);
                    if (py_fp <= cy_fp) {
                        uint32_t top_weight = (uint32_t)(255 - (v_t / 2U));
                        uint32_t final_cov = w42_div255(rim_cov * top_weight);
                        out_px = w42_blend_argb(out_px, w42_scale_alpha(col_top_rim, final_cov));
                    } else {
                        out_px = w42_blend_argb(out_px, w42_scale_alpha(col_bot_rim, rim_cov));
                    }
                }
            }

            /* Emerald active status LED + soft halo inside pill */
            if (led_enabled && sdf <= -128) {
                int64_t ldx = px_fp - led_cx_fp;
                int64_t ldy = py_fp - led_cy_fp;
                int64_t aldx = (ldx < 0) ? -ldx : ldx;
                int64_t aldy = (ldy < 0) ? -ldy : ldy;
                if (aldx <= led_halo_r_fp + 128 && aldy <= led_halo_r_fp + 128) {
                    uint32_t ldist = w42_isqrt64((uint64_t)aldx * (uint64_t)aldx +
                                                 (uint64_t)aldy * (uint64_t)aldy);
                    if ((int64_t)ldist < led_halo_r_fp) {
                        uint32_t h_cov = (uint32_t)(((led_halo_r_fp - (int64_t)ldist) * 255) /
                                                    led_halo_r_fp);
                        out_px = w42_blend_argb(out_px, w42_scale_alpha(col_led_halo, h_cov));
                    }
                    int64_t led_sdf = (int64_t)ldist - led_r_fp;
                    if (led_sdf < 128) {
                        uint32_t l_cov = (led_sdf <= -128)
                                             ? 255U
                                             : (uint32_t)(((128 - led_sdf) * 255) / 256);
                        out_px = w42_blend_argb(out_px, w42_scale_alpha(col_led_core, l_cov));
                    }
                }
            }

            fb[row_off + (size_t)px] = out_px;
        }
    }
}

/* =========================================================================
 * 1px Liquid Glass Specular Window / Dock Border
 * ========================================================================= */

void kira_w42_draw_specular_border_fb(uint32_t *fb, uint32_t fb_w, uint32_t fb_h,
                                      int32_t x, int32_t y, int32_t w, int32_t h,
                                      uint8_t alpha) {
    if (!fb || fb_w == 0U || fb_h == 0U || w <= 0 || h <= 0 || alpha == 0U) {
        return;
    }

    int64_t x0 = (int64_t)x;
    int64_t y0 = (int64_t)y;
    int64_t x1 = x0 + (int64_t)w - 1;
    int64_t y1 = y0 + (int64_t)h - 1;

    int64_t clip_x0 = (x0 < 0) ? 0 : x0;
    int64_t clip_x1 = (x1 >= (int64_t)fb_w) ? ((int64_t)fb_w - 1) : x1;

    uint32_t top_col = ((uint32_t)alpha << 24) | 0x00F0F7FFU;
    uint32_t bot_a = w42_div255((uint32_t)alpha * 96U);
    if (bot_a == 0U) {
        bot_a = 1U;
    }
    uint32_t bot_col = (bot_a << 24) | 0x00B8D4F0U;

    /* Top specular highlight edge */
    if (y0 >= 0 && y0 < (int64_t)fb_h && clip_x0 <= clip_x1) {
        for (int64_t px = clip_x0; px <= clip_x1; px++) {
            w42_put_blend_checked(fb, fb_w, fb_h, px, y0, top_col);
        }
    }

    /* Bottom catchlight edge */
    if (y1 > y0 && y1 >= 0 && y1 < (int64_t)fb_h && clip_x0 <= clip_x1) {
        for (int64_t px = clip_x0; px <= clip_x1; px++) {
            w42_put_blend_checked(fb, fb_w, fb_h, px, y1, bot_col);
        }
    }

    /* Left and right vertical edges (excluding corners to prevent double-blend) */
    if (h > 2) {
        int64_t vy0 = y0 + 1;
        int64_t vy1 = y1 - 1;
        int64_t clip_vy0 = (vy0 < 0) ? 0 : vy0;
        int64_t clip_vy1 = (vy1 >= (int64_t)fb_h) ? ((int64_t)fb_h - 1) : vy1;
        int64_t span = (y1 > y0) ? (y1 - y0) : 1;

        for (int64_t py = clip_vy0; py <= clip_vy1; py++) {
            uint32_t t = (uint32_t)(((py - y0) * 255) / span);
            uint32_t side_scale = 216U - w42_div255(t * 114U);
            uint32_t side_a = w42_div255((uint32_t)alpha * side_scale);
            if (side_a == 0U) {
                side_a = 1U;
            }
            uint32_t side_col = (side_a << 24) | 0x00DCEBFFU;

            w42_put_blend_checked(fb, fb_w, fb_h, x0, py, side_col);
            if (x1 > x0) {
                w42_put_blend_checked(fb, fb_w, fb_h, x1, py, side_col);
            }
        }
    }
}

/* =========================================================================
 * Self-Test (Zero Static .bss, Stack Framebuffer Only)
 * ========================================================================= */

int kira_w42_render_polish_selftest(void) {
    /* 1. Kerning narrow glyph and classic pair verification */
    int32_t adv_i = kira_w42_sdf_kern_advance('i', 'n', 8);
    int32_t adv_l = kira_w42_sdf_kern_advance('l', 'o', 8);
    int32_t adv_1 = kira_w42_sdf_kern_advance('1', '2', 8);
    int32_t adv_dot = kira_w42_sdf_kern_advance('.', ' ', 8);
    int32_t adv_col = kira_w42_sdf_kern_advance(':', '0', 8);
    if (adv_i >= 8 || adv_i < 4 || adv_l >= 8 || adv_l < 4 ||
        adv_1 >= 8 || adv_1 < 4 || adv_dot >= 8 || adv_dot < 4 ||
        adv_col >= 8 || adv_col < 4) {
        return 1;
    }

    int32_t adv_av = kira_w42_sdf_kern_advance('A', 'V', 10);
    int32_t adv_to = kira_w42_sdf_kern_advance('T', 'o', 10);
    int32_t adv_fi = kira_w42_sdf_kern_advance('F', 'i', 10);
    int32_t adv_wa = kira_w42_sdf_kern_advance('W', 'a', 10);
    int32_t adv_mm = kira_w42_sdf_kern_advance('M', 'M', 10);
    if (adv_av >= 10 || adv_to >= 10 || adv_fi >= 10 || adv_wa >= 10 || adv_mm != 10) {
        return 2;
    }

    if (kira_w42_sdf_kern_advance('A', 'V', 0) != 0 ||
        kira_w42_sdf_kern_advance('A', 'V', -4) != 0 ||
        kira_w42_sdf_kern_advance('i', 'l', 1) != 1) {
        return 3;
    }

    int32_t adv_max = kira_w42_sdf_kern_advance('A', 'V', INT32_MAX);
    if (adv_max <= 0 || adv_max >= INT32_MAX) {
        return 4;
    }

    /* 2. Small stack framebuffer tests (48x24 = 4,608 bytes, 0 B .bss) */
    enum { ST_W = 48, ST_H = 24 };
    uint32_t fb[ST_W * ST_H];
    const uint32_t bg = 0xFF283040U;

    for (size_t i = 0U; i < (size_t)(ST_W * ST_H); i++) {
        fb[i] = bg;
    }

    /* Draw centered Dynamic Island pill */
    kira_w42_draw_dynamic_island_fb(fb, ST_W, ST_H, 6, 4, 36, 14);

    /* Interior center pixel (24, 11) must be darkened to obsidian */
    uint32_t center_px = fb[11U * ST_W + 24U];
    if (center_px == bg || ((center_px >> 16) & 0xFFU) >= ((bg >> 16) & 0xFFU)) {
        return 5;
    }

    /* Top specular rim pixel (24, 4) must be brighter than interior obsidian */
    uint32_t rim_px = fb[4U * ST_W + 24U];
    if (((rim_px >> 16) & 0xFFU) <= ((center_px >> 16) & 0xFFU)) {
        return 6;
    }

    /* Emerald LED center near right endcap (x=35, y=11) must have dominant green */
    uint32_t led_px = fb[11U * ST_W + 35U];
    uint32_t led_r = (led_px >> 16) & 0xFFU;
    uint32_t led_g = (led_px >> 8) & 0xFFU;
    if (led_g <= led_r || led_g < 120U) {
        return 7;
    }

    /* Corner outside pill (0, 0) must remain untouched */
    if (fb[0] != bg) {
        return 8;
    }

    /* Bounds safety: negative coords, off-screen, zero dims, NULL fb */
    kira_w42_draw_dynamic_island_fb(NULL, ST_W, ST_H, 0, 0, 10, 10);
    kira_w42_draw_dynamic_island_fb(fb, ST_W, ST_H, -10, -4, 16, 10);
    kira_w42_draw_dynamic_island_fb(fb, ST_W, ST_H, 100, 100, 20, 10);
    kira_w42_draw_dynamic_island_fb(fb, ST_W, ST_H, 4, 4, 0, 10);

    /* 3. Specular border verification */
    for (size_t i = 0U; i < (size_t)(ST_W * ST_H); i++) {
        fb[i] = bg;
    }
    kira_w42_draw_specular_border_fb(fb, ST_W, ST_H, 4, 4, 40, 16, 180U);

    uint32_t b_top = fb[4U * ST_W + 20U];
    uint32_t b_bot = fb[19U * ST_W + 20U];
    uint32_t b_left = fb[10U * ST_W + 4U];
    uint32_t b_right = fb[10U * ST_W + 43U];
    uint32_t b_inner = fb[10U * ST_W + 20U];

    if (b_top == bg || b_bot == bg || b_left == bg || b_right == bg || b_inner != bg) {
        return 9;
    }
    if (((b_top >> 16) & 0xFFU) <= ((b_bot >> 16) & 0xFFU)) {
        return 10;
    }

    /* Border bounds safety */
    kira_w42_draw_specular_border_fb(NULL, ST_W, ST_H, 0, 0, 10, 10, 128U);
    kira_w42_draw_specular_border_fb(fb, ST_W, ST_H, -4, -4, 10, 10, 200U);
    kira_w42_draw_specular_border_fb(fb, ST_W, ST_H, 4, 4, 10, 10, 0U);
    kira_w42_draw_specular_border_fb(fb, ST_W, ST_H, 60, 60, 10, 10, 200U);

    return 0;
}
