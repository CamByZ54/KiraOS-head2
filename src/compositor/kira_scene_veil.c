#include "kira_scene_veil.h"

kira_veil_mode_t kira_scene_veil_eval(uint32_t surface_flags,
                                      kira_scene_state_t scene_state,
                                      bool is_screencopy) {
    if (is_screencopy && (surface_flags & KIRA_VEIL_FLAG_SCREENCOPY_BLOCK) != 0u) {
        return KIRA_VEIL_SOLID_MASK;
    }
    if (scene_state == KIRA_SCENE_LOCKED) {
        if ((surface_flags & (KIRA_VEIL_FLAG_SENSITIVE | KIRA_VEIL_FLAG_LOCK_REDACT)) != 0u) {
            return KIRA_VEIL_SOLID_MASK;
        }
        return KIRA_VEIL_FROSTED_GLASS;
    }
    if ((surface_flags & KIRA_VEIL_FLAG_SENSITIVE) != 0u &&
        (scene_state == KIRA_SCENE_RESIGN_ACTIVE || scene_state == KIRA_SCENE_APP_SWITCHER)) {
        return KIRA_VEIL_FROSTED_GLASS;
    }
    return KIRA_VEIL_NONE;
}

static uint32_t blend_frosted_pixel(uint32_t dst, uint32_t tint) {
    /* 12.5% original + 87.5% frosted tint: fast shift-only O(1) privacy scrub */
    uint32_t dr = (dst >> 16) & 0xFFu;
    uint32_t dg = (dst >> 8) & 0xFFu;
    uint32_t db = dst & 0xFFu;
    uint32_t tr = (tint >> 16) & 0xFFu;
    uint32_t tg = (tint >> 8) & 0xFFu;
    uint32_t tb = tint & 0xFFu;
    uint32_t r = (dr + tr * 7u) >> 3;
    uint32_t g = (dg + tg * 7u) >> 3;
    uint32_t b = (db + tb * 7u) >> 3;
    return 0xFF000000u | (r << 16) | (g << 8) | b;
}

void kira_scene_veil_apply_rect(uint32_t *fb_argb,
                                uint32_t fb_w,
                                uint32_t fb_h,
                                uint32_t rx,
                                uint32_t ry,
                                uint32_t rw,
                                uint32_t rh,
                                kira_veil_mode_t mode,
                                uint32_t tint_argb) {
    if (fb_argb == NULL || fb_w == 0u || fb_h == 0u || rw == 0u || rh == 0u ||
        mode == KIRA_VEIL_NONE || rx >= fb_w || ry >= fb_h) {
        return;
    }
    uint32_t max_w = fb_w - rx;
    uint32_t max_h = fb_h - ry;
    uint32_t cw = rw < max_w ? rw : max_w;
    uint32_t ch = rh < max_h ? rh : max_h;
    uint32_t solid = 0xFF000000u | (tint_argb & 0x00FFFFFFu);

    for (uint32_t y = 0u; y < ch; ++y) {
        uint32_t *row = fb_argb + (size_t)(ry + y) * (size_t)fb_w + (size_t)rx;
        if (mode == KIRA_VEIL_SOLID_MASK) {
            for (uint32_t x = 0u; x < cw; ++x) {
                row[x] = solid;
            }
        } else {
            for (uint32_t x = 0u; x < cw; ++x) {
                row[x] = blend_frosted_pixel(row[x], solid);
            }
        }
    }
}

int kira_scene_veil_selftest(void) {
    if (kira_scene_veil_eval(KIRA_VEIL_FLAG_SENSITIVE, KIRA_SCENE_ACTIVE, false) != KIRA_VEIL_NONE) {
        return -1;
    }
    if (kira_scene_veil_eval(KIRA_VEIL_FLAG_SENSITIVE, KIRA_SCENE_APP_SWITCHER, false) != KIRA_VEIL_FROSTED_GLASS) {
        return -2;
    }
    if (kira_scene_veil_eval(KIRA_VEIL_FLAG_SCREENCOPY_BLOCK, KIRA_SCENE_ACTIVE, true) != KIRA_VEIL_SOLID_MASK) {
        return -3;
    }
    uint32_t fb[16];
    for (size_t i = 0; i < 16u; ++i) {
        fb[i] = 0xFFFFFFFFu;
    }
    kira_scene_veil_apply_rect(fb, 4u, 4u, 1u, 1u, 2u, 2u, KIRA_VEIL_SOLID_MASK, 0xFF102030u);
    if (fb[0] != 0xFFFFFFFFu || fb[5] != 0xFF102030u || fb[10] != 0xFF102030u) {
        return -4;
    }
    return 0;
}
