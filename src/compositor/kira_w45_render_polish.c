#include "kira_w45_render_polish.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static uint32_t w45_blend_rgb(uint32_t dst, uint32_t src_rgb, uint8_t alpha) {
    uint32_t a = (uint32_t)alpha;
    uint32_t inv_a = 255U - a;

    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >> 8) & 0xFFU;
    uint32_t db = dst & 0xFFU;

    uint32_t sr = (src_rgb >> 16) & 0xFFU;
    uint32_t sg = (src_rgb >> 8) & 0xFFU;
    uint32_t sb = src_rgb & 0xFFU;

    uint32_t r = (sr * a + dr * inv_a + 127U) / 255U;
    uint32_t g = (sg * a + dg * inv_a + 127U) / 255U;
    uint32_t b = (sb * a + db * inv_a + 127U) / 255U;

    return 0xFF000000U | (r << 16) | (g << 8) | b;
}

static uint32_t w45_mix_rgb(uint32_t c0, uint32_t c1, uint8_t weight_c1) {
    uint32_t w1 = (uint32_t)weight_c1;
    uint32_t w0 = 255U - w1;

    uint32_t r0 = (c0 >> 16) & 0xFFU;
    uint32_t g0 = (c0 >> 8) & 0xFFU;
    uint32_t b0 = c0 & 0xFFU;

    uint32_t r1 = (c1 >> 16) & 0xFFU;
    uint32_t g1 = (c1 >> 8) & 0xFFU;
    uint32_t b1 = c1 & 0xFFU;

    uint32_t r = (r0 * w0 + r1 * w1 + 127U) / 255U;
    uint32_t g = (g0 * w0 + g1 * w1 + 127U) / 255U;
    uint32_t b = (b0 * w0 + b1 * w1 + 127U) / 255U;

    return (r << 16) | (g << 8) | b;
}

void kira_w45_draw_dynamic_island_pill(uint32_t *fb,
                                       uint32_t fb_w,
                                       uint32_t fb_h,
                                       int32_t cx,
                                       int32_t y,
                                       uint32_t pill_w,
                                       uint32_t pill_h,
                                       uint32_t accent_rgb,
                                       bool active) {
    if (fb == NULL || fb_w == 0U || fb_h == 0U || pill_w == 0U || pill_h == 0U) {
        return;
    }

    int64_t w = (int64_t)pill_w;
    int64_t h = (int64_t)pill_h;
    int64_t x0 = (int64_t)cx - (w / 2);
    int64_t y0 = (int64_t)y;
    int64_t x1 = x0 + w;
    int64_t y1 = y0 + h;

    int64_t clip_x0 = (x0 < 0) ? 0 : x0;
    int64_t clip_y0 = (y0 < 0) ? 0 : y0;
    int64_t clip_x1 = (x1 > (int64_t)fb_w) ? (int64_t)fb_w : x1;
    int64_t clip_y1 = (y1 > (int64_t)fb_h) ? (int64_t)fb_h : y1;

    if (clip_x0 >= clip_x1 || clip_y0 >= clip_y1) {
        return;
    }

    /* Stadium/capsule SDF in 2x integer pixel-center space:
     * Pixel (lx, ly) has center (2*lx + 1, 2*ly + 1).
     * Capsule radius in 2x space is r2 = min(w, h). */
    int64_t r2 = (w < h) ? w : h;
    int64_t r2_sq = r2 * r2;
    int64_t rim_r = (r2 > 2) ? (r2 - 2) : 0;
    int64_t rim_r_sq = rim_r * rim_r;

    /* Continuity status dot geometry on the left inside the pill (2x space). */
    int64_t dot_cx2 = r2 + 2;
    if (dot_cx2 > w) {
        dot_cx2 = w;
    }
    int64_t dot_cy2 = h;
    int64_t dot_r = (h >= 14) ? 5 : ((h >= 8) ? 3 : 2);
    int64_t dot_r_sq = dot_r * dot_r;
    int64_t halo_r = dot_r + 2;
    int64_t halo_r_sq = halo_r * halo_r;

    uint32_t accent = accent_rgb & 0x00FFFFFFU;
    uint32_t core_top = active ? w45_mix_rgb(0x0E1118U, accent, 22U) : 0x0D1016U;
    uint32_t core_bot = 0x06080CU;
    uint8_t core_alpha = active ? 228U : 208U;

    uint32_t rim_top_rgb = active ? w45_mix_rgb(0xFFFFFFU, accent, 56U) : 0xDCE6F5U;
    uint32_t rim_bot_rgb = 0x7A8799U;

    uint32_t dot_rgb = active ? 0x34E8B8U : 0x24A89CU;
    uint8_t dot_alpha = active ? 236U : 164U;
    uint8_t halo_alpha = active ? 72U : 34U;

    for (int64_t py = clip_y0; py < clip_y1; ++py) {
        int64_t ly = py - y0;
        int64_t qy = 2 * ly + 1;
        int64_t cy_in = (qy < r2) ? r2 : ((qy > (2 * h - r2)) ? (2 * h - r2) : qy);
        int64_t dy = qy - cy_in;
        int64_t dy_sq = dy * dy;

        uint8_t v_frac = (h > 1) ? (uint8_t)((ly * 255) / (h - 1)) : 0U;
        uint32_t core_rgb = w45_mix_rgb(core_top, core_bot, v_frac);

        uint8_t rim_alpha = (uint8_t)(104U - ((uint32_t)v_frac * 64U) / 255U);
        uint32_t rim_rgb = w45_mix_rgb(rim_top_rgb, rim_bot_rgb, v_frac);

        int64_t ddy = qy - dot_cy2;
        int64_t ddy_sq = ddy * ddy;

        size_t row_off = (size_t)py * (size_t)fb_w;

        for (int64_t px = clip_x0; px < clip_x1; ++px) {
            int64_t lx = px - x0;
            int64_t qx = 2 * lx + 1;
            int64_t cx_in = (qx < r2) ? r2 : ((qx > (2 * w - r2)) ? (2 * w - r2) : qx);
            int64_t dx = qx - cx_in;
            int64_t dist2 = dx * dx + dy_sq;

            if (dist2 > r2_sq) {
                continue;
            }

            size_t idx = row_off + (size_t)px;
            uint32_t pixel = w45_blend_rgb(fb[idx], core_rgb, core_alpha);

            /* 1px specular rim highlight along outer capsule boundary. */
            if (dist2 >= rim_r_sq) {
                pixel = w45_blend_rgb(pixel, rim_rgb, rim_alpha);
            }

            /* Subtle green/cyan Continuity status dot on the left. */
            int64_t ddx = qx - dot_cx2;
            int64_t dot_d2 = ddx * ddx + ddy_sq;
            if (dot_d2 <= dot_r_sq) {
                pixel = w45_blend_rgb(pixel, dot_rgb, dot_alpha);
            } else if (dot_d2 <= halo_r_sq) {
                pixel = w45_blend_rgb(pixel, dot_rgb, halo_alpha);
            }

            fb[idx] = pixel;
        }
    }
}

int32_t kira_w45_sdf_kern_delta(char left, char right) {
    switch (left) {
        case 'A':
            if (right == 'V') {
                return -2;
            }
            if (right == 'W' || right == 'Y' || right == 'T') {
                return -1;
            }
            break;
        case 'V':
            if (right == 'A') {
                return -2;
            }
            if (right == 'a' || right == 'e' || right == 'o') {
                return -1;
            }
            break;
        case 'T':
            if (right == 'o') {
                return -2;
            }
            if (right == 'r' || right == 'a' || right == 'e' || right == 'y') {
                return -1;
            }
            break;
        case 'W':
            if (right == 'e' || right == 'a' || right == 'A') {
                return -1;
            }
            break;
        case 'Y':
            if (right == 'o') {
                return -2;
            }
            if (right == 'a' || right == 'e') {
                return -1;
            }
            break;
        case 'L':
            if (right == 'T' || right == 'Y') {
                return -2;
            }
            if (right == 'V' || right == 'W') {
                return -1;
            }
            break;
        case 'F':
            if (right == 'i' || right == 'a' || right == 'o') {
                return -1;
            }
            break;
        case 'P':
            if (right == 'A') {
                return -2;
            }
            if (right == 'a' || right == 'o') {
                return -1;
            }
            break;
        case 'r':
            if (right == 'n' || right == 'f') {
                return 1;
            }
            break;
        default:
            break;
    }
    return 0;
}

int kira_w45_render_polish_selftest(void) {
    enum {
        TEST_W = 32,
        TEST_H = 16,
        GUARD_WORDS = 32,
        FB_PIXELS = TEST_W * TEST_H
    };
    const uint32_t head_canary = 0xDEADBEEFU;
    const uint32_t tail_canary = 0xCAFEBABEU;
    const uint32_t bg_color = 0xFF1A1E24U;

    uint32_t backing[GUARD_WORDS + FB_PIXELS + GUARD_WORDS];
    uint32_t *fb = &backing[GUARD_WORDS];

    for (size_t i = 0U; i < (size_t)GUARD_WORDS; ++i) {
        backing[i] = head_canary;
        backing[(size_t)GUARD_WORDS + (size_t)FB_PIXELS + i] = tail_canary;
    }
    for (size_t i = 0U; i < (size_t)FB_PIXELS; ++i) {
        fb[i] = bg_color;
    }

    /* 1. Draw an in-bounds active Dynamic Island pill and verify pixels update. */
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 16, 3, 20U, 10U, 0x0038BDF8U, true);

    size_t changed = 0U;
    for (size_t i = 0U; i < (size_t)FB_PIXELS; ++i) {
        if (fb[i] != bg_color) {
            ++changed;
        }
    }
    if (changed == 0U) {
        return -1;
    }

    /* 2. Exercise aggressive clipping, off-screen, extreme-coordinate, and null/zero cases. */
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 0, 2, 24U, 10U, 0x0010B981U, false);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 31, 2, 24U, 10U, 0x0010B981U, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 16, -6, 20U, 12U, 0x00F59E0BU, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 16, 12, 20U, 12U, 0x00F59E0BU, false);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, -100, -100, 40U, 20U, 0x00FFFFFFU, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 1000, 1000, 40U, 20U, 0x00FFFFFFU, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, INT32_MIN, INT32_MIN, 64U, 24U, 0U, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, INT32_MAX, INT32_MAX, 64U, 24U, 0U, false);
    kira_w45_draw_dynamic_island_pill(NULL, TEST_W, TEST_H, 16, 3, 20U, 10U, 0U, true);
    kira_w45_draw_dynamic_island_pill(fb, 0U, TEST_H, 16, 3, 20U, 10U, 0U, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, 0U, 16, 3, 20U, 10U, 0U, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 16, 3, 0U, 10U, 0U, true);
    kira_w45_draw_dynamic_island_pill(fb, TEST_W, TEST_H, 16, 3, 20U, 0U, 0U, true);

    /* Verify guard canaries remain untouched (zero OOB writes). */
    for (size_t i = 0U; i < (size_t)GUARD_WORDS; ++i) {
        if (backing[i] != head_canary) {
            return -2;
        }
        if (backing[(size_t)GUARD_WORDS + (size_t)FB_PIXELS + i] != tail_canary) {
            return -3;
        }
    }

    /* 3. Verify optical kerning deltas for all required display pairs and bounds (-2..+1). */
    static const struct {
        char left;
        char right;
        int32_t expected;
    } pairs[] = {
        {'A', 'V', -2},
        {'V', 'A', -2},
        {'T', 'o', -2},
        {'T', 'r', -1},
        {'W', 'e', -1},
        {'Y', 'o', -2},
        {'L', 'T', -2},
        {'F', 'i', -1},
        {'T', 'a', -1},
        {'P', 'A', -2},
        {'r', 'n', 1},
        {'a', 'a', 0},
        {'M', 'K', 0},
    };

    for (size_t i = 0U; i < (sizeof(pairs) / sizeof(pairs[0])); ++i) {
        int32_t delta = kira_w45_sdf_kern_delta(pairs[i].left, pairs[i].right);
        if (delta < -2 || delta > 1 || delta != pairs[i].expected) {
            return -4;
        }
    }

    return 0;
}
