/*
 * KiraOS Freestanding Integer-Only Theme & Gradient Wallpaper Renderer
 * Daylight Glass (Light) + Silk Aurora (Dark) + 8 WCAG AA+ Accents,
 * 3-stop diagonal silk gradient + dual radial aurora lobes + 4x4 Bayer dither.
 */

#include "kira_gfx_theme.h"

typedef struct {
    const char *name;
    uint32_t dark_primary;
    uint32_t dark_secondary;
    uint32_t light_primary;
    uint32_t light_secondary;
} kira_accent_def_t;

static const kira_accent_def_t k_accents[KIRA_GFX_ACCENT_COUNT] = {
    { "Blue",    0xFF60A5FAU, 0xFF38BDF8U, 0xFF1D4ED8U, 0xFF2563EBU },
    { "Violet",  0xFFA78BFAU, 0xFFC084FCU, 0xFF6D28D9U, 0xFF7C3AEDU },
    { "Rose",    0xFFFB7185U, 0xFFF472B6U, 0xFFBE123CU, 0xFFE11D48U },
    { "Coral",   0xFFFF7A6BU, 0xFFFB923CU, 0xFFC23B22U, 0xFFEA580CU },
    { "Amber",   0xFFFBBF24U, 0xFFF59E0BU, 0xFFA14A07U, 0xFFB45309U },
    { "Emerald", 0xFF34D399U, 0xFF2DD4BFU, 0xFF047857U, 0xFF059669U },
    { "Teal",    0xFF2DD4BFU, 0xFF38BDF8U, 0xFF0F766EU, 0xFF0D9488U },
    { "Indigo",  0xFF818CF8U, 0xFFA78BFAU, 0xFF4338CAU, 0xFF4F46E5U }
};

static const int8_t k_bayer4x4[4][4] = {
    { -8,  0, -6,  2 },
    {  4, -4,  6, -2 },
    { -5,  3, -7,  1 },
    {  7, -1,  5, -3 }
};

/* Piecewise integer approximation of sRGB->linear (0..65535), zero FP */
static uint32_t srgb_to_lin_u16(uint8_t c) {
    uint32_t v = (uint32_t)c;
    if (v <= 10U) {
        return (v * 65535U) / 3294U;
    }
    /* Approximate ((v + 14) / 269)^2.4 via (u*u*sqrt_approx) -> pure cubic/quadratic blend */
    uint32_t u = (v * 256U) / 255U;          /* 0..256 */
    uint32_t sq = (u * u) >> 8;              /* 0..256 */
    uint32_t cu = (sq * u) >> 8;             /* 0..256 */
    uint32_t lin256 = (sq * 3U + cu * 5U) >> 3; /* Smooth ~2.4 gamma */
    return (lin256 * 65535U) >> 8;
}

uint16_t kira_gfx_relative_luminance(uint32_t argb) {
    uint32_t lr = srgb_to_lin_u16(kira_gfx_r(argb));
    uint32_t lg = srgb_to_lin_u16(kira_gfx_g(argb));
    uint32_t lb = srgb_to_lin_u16(kira_gfx_b(argb));
    uint32_t lum = (2126U * lr + 7152U * lg + 722U * lb + 5000U) / 10000U;
    if (lum > 65535U) {
        lum = 65535U;
    }
    return (uint16_t)lum;
}

uint32_t kira_gfx_contrast_x100(uint32_t fg_argb, uint32_t bg_argb) {
    uint32_t l1 = (uint32_t)kira_gfx_relative_luminance(fg_argb);
    uint32_t l2 = (uint32_t)kira_gfx_relative_luminance(bg_argb);
    if (l1 < l2) {
        uint32_t tmp = l1;
        l1 = l2;
        l2 = tmp;
    }
    /* (L1 + 0.05) / (L2 + 0.05) * 100 in integer arithmetic */
    return ((l1 * 4U + 13107U) * 100U) / (l2 * 4U + 13107U);
}

int kira_gfx_theme_resolve(kira_gfx_mode_t mode, kira_gfx_accent_t accent,
                           kira_gfx_theme_t *out_theme) {
    if (out_theme == NULL || mode >= KIRA_GFX_MODE_COUNT ||
        accent >= KIRA_GFX_ACCENT_COUNT) {
        return KIRA_GFX_ERR_INVAL;
    }

    const kira_accent_def_t *ac = &k_accents[accent];
    out_theme->mode = mode;
    out_theme->accent = accent;
    out_theme->accent_name = ac->name;

    if (mode == KIRA_GFX_MODE_DAYLIGHT_GLASS) {
        out_theme->is_dark = false;
        out_theme->mode_name = "Daylight Glass";
        out_theme->bg_desktop       = 0xFFE8EEF8U;
        out_theme->surface_base     = 0xF0F5F7FCU;
        out_theme->surface_elevated = 0xF8FFFFFFU;
        out_theme->border_subtle    = 0x380F172AU;
        out_theme->border_focused   = ac->light_primary;
        out_theme->accent_primary   = ac->light_primary;
        out_theme->accent_secondary = ac->light_secondary;
        out_theme->text_primary     = 0xFF0F172AU;
        out_theme->text_secondary   = 0xFF334155U;
        out_theme->text_muted       = 0xFF526075U;
        out_theme->text_on_accent   = 0xFFFFFFFFU;
        out_theme->wp_stop_top      = 0xFFEEF4FDU;
        out_theme->wp_stop_mid      = 0xFFE4ECFAU;
        out_theme->wp_stop_bottom   = 0xFFD8E3F4U;
        out_theme->wp_glow_primary  = kira_gfx_lerp_argb(0xFFFFFFFFU, ac->light_primary, 110U);
        out_theme->wp_glow_secondary= kira_gfx_lerp_argb(0xFFFFFFFFU, ac->light_secondary, 95U);
        out_theme->wp_glow_primary_strength   = 72U;
        out_theme->wp_glow_secondary_strength = 56U;
    } else {
        out_theme->is_dark = true;
        out_theme->mode_name = "Silk Aurora";
        out_theme->bg_desktop       = 0xFF0A0E1AU;
        out_theme->surface_base     = 0xE6101626U;
        out_theme->surface_elevated = 0xF0172036U;
        out_theme->border_subtle    = 0x38FFFFFFU;
        out_theme->border_focused   = ac->dark_primary;
        out_theme->accent_primary   = ac->dark_primary;
        out_theme->accent_secondary = ac->dark_secondary;
        out_theme->text_primary     = 0xFFF8FAFCU;
        out_theme->text_secondary   = 0xFFCBD5E1U;
        out_theme->text_muted       = 0xFF94A3B8U;
        out_theme->text_on_accent   = 0xFF020617U;
        out_theme->wp_stop_top      = 0xFF070B16U;
        out_theme->wp_stop_mid      = 0xFF0E1528U;
        out_theme->wp_stop_bottom   = 0xFF131C34U;
        out_theme->wp_glow_primary  = ac->dark_primary;
        out_theme->wp_glow_secondary= ac->dark_secondary;
        out_theme->wp_glow_primary_strength   = 64U;
        out_theme->wp_glow_secondary_strength = 44U;
    }

    out_theme->text_contrast_x100 =
        kira_gfx_contrast_x100(out_theme->text_primary, out_theme->surface_base);
    out_theme->accent_contrast_x100 =
        kira_gfx_contrast_x100(out_theme->text_on_accent, out_theme->accent_primary);
    return KIRA_GFX_OK;
}

static uint32_t radial_lobe_weight(int64_t x, int64_t y,
                                   int64_t cx, int64_t cy,
                                   int64_t r2, uint8_t strength) {
    if (strength == 0U || r2 <= 0) {
        return 0U;
    }
    int64_t dx = x - cx;
    int64_t dy = y - cy;
    int64_t d2 = dx * dx + dy * dy;
    if (d2 >= r2) {
        return 0U;
    }
    uint64_t u = ((uint64_t)(r2 - d2) * 255ULL) / (uint64_t)r2;
    return (uint32_t)((u * u * (uint64_t)strength) / 65025ULL);
}

static uint8_t clamp_u8_i32(int32_t v) {
    if (v < 0) return 0U;
    if (v > 255) return 255U;
    return (uint8_t)v;
}

int kira_gfx_wallpaper_render(kira_fb_t *fb, const kira_gfx_theme_t *theme) {
    if (fb == NULL || fb->base == NULL || theme == NULL ||
        fb->width == 0U || fb->height == 0U) {
        return KIRA_GFX_ERR_INVAL;
    }
    uint32_t w = fb->width;
    uint32_t h = fb->height;
    uint64_t wm1 = (w > 1U) ? (uint64_t)(w - 1U) : 1ULL;
    uint64_t hm1 = (h > 1U) ? (uint64_t)(h - 1U) : 1ULL;

    int64_t max_dim = (w > h) ? (int64_t)w : (int64_t)h;
    int64_t cx1 = ((int64_t)w * 24) / 100;
    int64_t cy1 = ((int64_t)h * 28) / 100;
    int64_t r1  = (max_dim * 58) / 100;
    int64_t r1_2 = (r1 > 0) ? (r1 * r1) : 1;

    int64_t cx2 = ((int64_t)w * 78) / 100;
    int64_t cy2 = ((int64_t)h * 72) / 100;
    int64_t r2  = (max_dim * 52) / 100;
    int64_t r2_2 = (r2 > 0) ? (r2 * r2) : 1;

    for (uint32_t y = 0; y < h; y++) {
        uint32_t *row = (uint32_t *)(void *)(fb->base + (size_t)y * (size_t)fb->pitch_bytes);
        uint64_t py_term = ((uint64_t)y * 384ULL) / hm1;
        for (uint32_t x = 0; x < w; x++) {
            uint64_t p = py_term + (((uint64_t)x * 126ULL) / wm1);
            uint32_t c;
            if (p <= 255ULL) {
                c = kira_gfx_lerp_argb(theme->wp_stop_top, theme->wp_stop_mid, (uint8_t)p);
            } else {
                uint64_t t2 = p - 255ULL;
                if (t2 > 255ULL) t2 = 255ULL;
                c = kira_gfx_lerp_argb(theme->wp_stop_mid, theme->wp_stop_bottom, (uint8_t)t2);
            }

            uint32_t w1 = radial_lobe_weight((int64_t)x, (int64_t)y, cx1, cy1, r1_2,
                                             theme->wp_glow_primary_strength);
            if (w1 > 0U) {
                c = kira_gfx_lerp_argb(c, theme->wp_glow_primary, (uint8_t)(w1 > 255U ? 255U : w1));
            }
            uint32_t w2 = radial_lobe_weight((int64_t)x, (int64_t)y, cx2, cy2, r2_2,
                                             theme->wp_glow_secondary_strength);
            if (w2 > 0U) {
                c = kira_gfx_lerp_argb(c, theme->wp_glow_secondary, (uint8_t)(w2 > 255U ? 255U : w2));
            }

            int32_t d = (int32_t)k_bayer4x4[y & 3U][x & 3U] / 4;
            uint8_t rr = clamp_u8_i32((int32_t)kira_gfx_r(c) + d);
            uint8_t gg = clamp_u8_i32((int32_t)kira_gfx_g(c) + d);
            uint8_t bb = clamp_u8_i32((int32_t)kira_gfx_b(c) + d);
            row[x] = KIRA_GFX_ARGB(255U, rr, gg, bb);
        }
    }
    kira_fb_mark_dirty(fb, 0, 0, (int32_t)w, (int32_t)h);
    return KIRA_GFX_OK;
}
