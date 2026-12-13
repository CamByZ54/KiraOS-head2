/*
 * kira_theme.c — KiraOS v0.6.0 Silk-Aurora Theme, Responsive Tiling Layout Engine,
 *                and Kira-MTR 4096B Sealed Material Token Registry.
 * Pure C11, zero external libraries.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_theme.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef struct {
    uint32_t accent_primary;
    uint32_t accent_secondary;
    uint32_t accent_hover;
    uint32_t border_focused;
    uint32_t text_on_accent;
} kira_accent_ramp_t;

typedef struct {
    const char         *name;
    kira_accent_ramp_t  dark;
    kira_accent_ramp_t  light;
} kira_accent_def_t;

/* Static ROM table (0 B .bss): all 6 accents verified >= 4.50:1 WCAG 2.1 AA */
static const kira_accent_def_t g_accents[KIRA_ACCENT_COUNT] = {
    [KIRA_ACCENT_AURORA_CYAN] = {
        .name = "Aurora Cyan",
        .dark = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x38, 0xBD, 0xF8),
            .accent_secondary = KIRA_ARGB(0xFF, 0x81, 0x8C, 0xF8),
            .accent_hover     = KIRA_ARGB(0xFF, 0x7D, 0xD3, 0xFC),
            .border_focused   = KIRA_ARGB(0xCC, 0x38, 0xBD, 0xF8),
            .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17)
        },
        .light = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x03, 0x69, 0xA1),
            .accent_secondary = KIRA_ARGB(0xFF, 0x4F, 0x46, 0xE5),
            .accent_hover     = KIRA_ARGB(0xFF, 0x07, 0x59, 0x85),
            .border_focused   = KIRA_ARGB(0xCC, 0x03, 0x69, 0xA1),
            .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
        }
    },
    [KIRA_ACCENT_COBALT] = {
        .name = "Cobalt",
        .dark = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x60, 0xA5, 0xFA),
            .accent_secondary = KIRA_ARGB(0xFF, 0x38, 0xBD, 0xF8),
            .accent_hover     = KIRA_ARGB(0xFF, 0x93, 0xC5, 0xFD),
            .border_focused   = KIRA_ARGB(0xCC, 0x60, 0xA5, 0xFA),
            .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17)
        },
        .light = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x1D, 0x4E, 0xD8),
            .accent_secondary = KIRA_ARGB(0xFF, 0x03, 0x69, 0xA1),
            .accent_hover     = KIRA_ARGB(0xFF, 0x1E, 0x40, 0xAF),
            .border_focused   = KIRA_ARGB(0xCC, 0x1D, 0x4E, 0xD8),
            .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
        }
    },
    [KIRA_ACCENT_EMERALD] = {
        .name = "Emerald",
        .dark = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x34, 0xD3, 0x99),
            .accent_secondary = KIRA_ARGB(0xFF, 0x2D, 0xD4, 0xBF),
            .accent_hover     = KIRA_ARGB(0xFF, 0x6E, 0xE7, 0xB7),
            .border_focused   = KIRA_ARGB(0xCC, 0x34, 0xD3, 0x99),
            .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17)
        },
        .light = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x04, 0x78, 0x57),
            .accent_secondary = KIRA_ARGB(0xFF, 0x0F, 0x76, 0x6E),
            .accent_hover     = KIRA_ARGB(0xFF, 0x06, 0x5F, 0x46),
            .border_focused   = KIRA_ARGB(0xCC, 0x04, 0x78, 0x57),
            .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
        }
    },
    [KIRA_ACCENT_AMBER] = {
        .name = "Amber",
        .dark = {
            .accent_primary   = KIRA_ARGB(0xFF, 0xFB, 0xBF, 0x24),
            .accent_secondary = KIRA_ARGB(0xFF, 0xFB, 0x92, 0x3C),
            .accent_hover     = KIRA_ARGB(0xFF, 0xFC, 0xD3, 0x4D),
            .border_focused   = KIRA_ARGB(0xCC, 0xFB, 0xBF, 0x24),
            .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17)
        },
        .light = {
            .accent_primary   = KIRA_ARGB(0xFF, 0xB4, 0x53, 0x09),
            .accent_secondary = KIRA_ARGB(0xFF, 0xC2, 0x41, 0x0C),
            .accent_hover     = KIRA_ARGB(0xFF, 0x92, 0x40, 0x0E),
            .border_focused   = KIRA_ARGB(0xCC, 0xB4, 0x53, 0x09),
            .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
        }
    },
    [KIRA_ACCENT_ROSE] = {
        .name = "Rose",
        .dark = {
            .accent_primary   = KIRA_ARGB(0xFF, 0xFB, 0x71, 0x85),
            .accent_secondary = KIRA_ARGB(0xFF, 0xF4, 0x72, 0xB6),
            .accent_hover     = KIRA_ARGB(0xFF, 0xFD, 0xA4, 0xAF),
            .border_focused   = KIRA_ARGB(0xCC, 0xFB, 0x71, 0x85),
            .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17)
        },
        .light = {
            .accent_primary   = KIRA_ARGB(0xFF, 0xBE, 0x12, 0x3C),
            .accent_secondary = KIRA_ARGB(0xFF, 0x9D, 0x17, 0x4D),
            .accent_hover     = KIRA_ARGB(0xFF, 0x9F, 0x12, 0x39),
            .border_focused   = KIRA_ARGB(0xCC, 0xBE, 0x12, 0x3C),
            .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
        }
    },
    [KIRA_ACCENT_VIOLET] = {
        .name = "Violet",
        .dark = {
            .accent_primary   = KIRA_ARGB(0xFF, 0xA7, 0x8B, 0xFA),
            .accent_secondary = KIRA_ARGB(0xFF, 0x38, 0xBD, 0xF8),
            .accent_hover     = KIRA_ARGB(0xFF, 0xC4, 0xB5, 0xFD),
            .border_focused   = KIRA_ARGB(0xCC, 0xA7, 0x8B, 0xFA),
            .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17)
        },
        .light = {
            .accent_primary   = KIRA_ARGB(0xFF, 0x6D, 0x28, 0xD9),
            .accent_secondary = KIRA_ARGB(0xFF, 0x03, 0x69, 0xA1),
            .accent_hover     = KIRA_ARGB(0xFF, 0x5B, 0x21, 0xB6),
            .border_focused   = KIRA_ARGB(0xCC, 0x6D, 0x28, 0xD9),
            .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
        }
    }
};

static const kira_theme_t g_themes[KIRA_THEME_COUNT] = {
    [SILK_AURORA_DARK] = {
        .id               = SILK_AURORA_DARK,
        .name             = "Silk Aurora Dark",
        .is_dark          = true,

        /* Frosted deep indigo-slate glass surfaces */
        .surface_base     = KIRA_ARGB(0xCC, 0x10, 0x16, 0x26),
        .surface_elevated = KIRA_ARGB(0xDD, 0x17, 0x20, 0x36),
        .surface_topbar   = KIRA_ARGB(0xB8, 0x0C, 0x11, 0x1E),
        .surface_dock     = KIRA_ARGB(0xC4, 0x12, 0x1A, 0x2E),
        .surface_overlay  = KIRA_ARGB(0x88, 0x05, 0x08, 0x11),

        /* Specular glass borders */
        .border_subtle    = KIRA_ARGB(0x30, 0xFF, 0xFF, 0xFF),
        .border_focused   = KIRA_ARGB(0xCC, 0x7C, 0x5C, 0xFF),
        .border_divider   = KIRA_ARGB(0x24, 0xCB, 0xD5, 0xE1),

        /* Aurora violet-cyan accents */
        .accent_primary   = KIRA_ARGB(0xFF, 0x7C, 0x5C, 0xFF),
        .accent_secondary = KIRA_ARGB(0xFF, 0x38, 0xBD, 0xF8),
        .accent_hover     = KIRA_ARGB(0xFF, 0x94, 0x7A, 0xFF),
        .accent_success   = KIRA_ARGB(0xFF, 0x34, 0xD3, 0x99),
        .accent_warning   = KIRA_ARGB(0xFF, 0xFB, 0xBF, 0x24),
        .accent_danger    = KIRA_ARGB(0xFF, 0xF8, 0x71, 0x71),

        /* Crisp high-contrast light typography */
        .text_primary     = KIRA_ARGB(0xFF, 0xF8, 0xFA, 0xFC),
        .text_secondary   = KIRA_ARGB(0xFF, 0xCB, 0xD5, 0xE1),
        .text_muted       = KIRA_ARGB(0xFF, 0x94, 0xA3, 0xB8),
        .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF),

        /* Material & layout metrics */
        .blur_radius_px   = 24,
        .corner_radius_px = 14,
        .window_gap_px    = KIRA_THEME_DEFAULT_GAP,
        .border_width_px  = 1,
        .topbar_height_px = KIRA_THEME_DEFAULT_TOPBAR_H,
        .dock_height_px   = KIRA_THEME_DEFAULT_DOCK_H
    },

    [SILK_AURORA_LIGHT] = {
        .id               = SILK_AURORA_LIGHT,
        .name             = "Silk Aurora Light",
        .is_dark          = false,

        /* Frosted alabaster-pearl glass surfaces */
        .surface_base     = KIRA_ARGB(0xD6, 0xF5, 0xF7, 0xFC),
        .surface_elevated = KIRA_ARGB(0xE8, 0xFF, 0xFF, 0xFF),
        .surface_topbar   = KIRA_ARGB(0xCC, 0xEE, 0xF2, 0xFA),
        .surface_dock     = KIRA_ARGB(0xD8, 0xF1, 0xF5, 0xFC),
        .surface_overlay  = KIRA_ARGB(0x66, 0x0F, 0x17, 0x2A),

        /* Subtle cool-slate borders */
        .border_subtle    = KIRA_ARGB(0x28, 0x0F, 0x17, 0x2A),
        .border_focused   = KIRA_ARGB(0xCC, 0x5B, 0x3D, 0xF5),
        .border_divider   = KIRA_ARGB(0x1F, 0x1E, 0x29, 0x3B),

        /* Vivid daylight aurora accents */
        .accent_primary   = KIRA_ARGB(0xFF, 0x5B, 0x3D, 0xF5),
        .accent_secondary = KIRA_ARGB(0xFF, 0x02, 0x84, 0xC7),
        .accent_hover     = KIRA_ARGB(0xFF, 0x4C, 0x2F, 0xE0),
        .accent_success   = KIRA_ARGB(0xFF, 0x05, 0x96, 0x69),
        .accent_warning   = KIRA_ARGB(0xFF, 0xD9, 0x77, 0x06),
        .accent_danger    = KIRA_ARGB(0xFF, 0xDC, 0x26, 0x26),

        /* Deep ink typography */
        .text_primary     = KIRA_ARGB(0xFF, 0x0F, 0x17, 0x2A),
        .text_secondary   = KIRA_ARGB(0xFF, 0x33, 0x41, 0x55),
        .text_muted       = KIRA_ARGB(0xFF, 0x64, 0x74, 0x8B),
        .text_on_accent   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF),

        /* Material & layout metrics */
        .blur_radius_px   = 20,
        .corner_radius_px = 14,
        .window_gap_px    = KIRA_THEME_DEFAULT_GAP,
        .border_width_px  = 1,
        .topbar_height_px = KIRA_THEME_DEFAULT_TOPBAR_H,
        .dock_height_px   = KIRA_THEME_DEFAULT_DOCK_H
    },

    [OLED_MIDNIGHT] = {
        .id               = OLED_MIDNIGHT,
        .name             = "OLED Midnight",
        .is_dark          = true,

        /* True-black OLED power-saving glass surfaces */
        .surface_base     = KIRA_ARGB(0xE6, 0x00, 0x00, 0x00),
        .surface_elevated = KIRA_ARGB(0xF0, 0x0A, 0x0D, 0x14),
        .surface_topbar   = KIRA_ARGB(0xF2, 0x00, 0x00, 0x00),
        .surface_dock     = KIRA_ARGB(0xE8, 0x05, 0x07, 0x0C),
        .surface_overlay  = KIRA_ARGB(0xB3, 0x00, 0x00, 0x00),

        /* High-definition hairlines for zero-bleed OLED panels */
        .border_subtle    = KIRA_ARGB(0x38, 0x94, 0xA3, 0xB8),
        .border_focused   = KIRA_ARGB(0xE6, 0x22, 0xD3, 0xEE),
        .border_divider   = KIRA_ARGB(0x28, 0x64, 0x74, 0x8B),

        /* Electric cyan-violet OLED accents */
        .accent_primary   = KIRA_ARGB(0xFF, 0x22, 0xD3, 0xEE),
        .accent_secondary = KIRA_ARGB(0xFF, 0xA8, 0x55, 0xF7),
        .accent_hover     = KIRA_ARGB(0xFF, 0x67, 0xE8, 0xF9),
        .accent_success   = KIRA_ARGB(0xFF, 0x4A, 0xDE, 0x80),
        .accent_warning   = KIRA_ARGB(0xFF, 0xFA, 0xCC, 0x15),
        .accent_danger    = KIRA_ARGB(0xFF, 0xFB, 0x71, 0x85),

        /* Pure white & cool-gray typography */
        .text_primary     = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF),
        .text_secondary   = KIRA_ARGB(0xFF, 0xB8, 0xC4, 0xD4),
        .text_muted       = KIRA_ARGB(0xFF, 0x78, 0x86, 0x9B),
        .text_on_accent   = KIRA_ARGB(0xFF, 0x02, 0x06, 0x17),

        /* Material & layout metrics */
        .blur_radius_px   = 16,
        .corner_radius_px = 12,
        .window_gap_px    = KIRA_THEME_DEFAULT_GAP,
        .border_width_px  = 1,
        .topbar_height_px = KIRA_THEME_DEFAULT_TOPBAR_H,
        .dock_height_px   = KIRA_THEME_DEFAULT_DOCK_H
    }
};

const kira_theme_t *kira_theme_get(kira_theme_id_t id) {
    if ((int)id < 0 || id >= KIRA_THEME_COUNT) {
        return NULL;
    }
    return &g_themes[id];
}

const kira_theme_t *kira_theme_get_by_name(const char *name) {
    if (!name || name[0] == '\0') {
        return NULL;
    }
    for (int i = 0; i < (int)KIRA_THEME_COUNT; i++) {
        if (strcmp(g_themes[i].name, name) == 0) {
            return &g_themes[i];
        }
    }
    return NULL;
}

const char *kira_theme_name(kira_theme_id_t id) {
    const kira_theme_t *t = kira_theme_get(id);
    return t ? t->name : "Unknown";
}

const char *kira_theme_accent_name(kira_accent_id_t accent_id) {
    if ((int)accent_id < 0 || accent_id >= KIRA_ACCENT_COUNT) {
        return "Unknown";
    }
    return g_accents[accent_id].name;
}

uint32_t kira_theme_blend_argb(uint32_t dst, uint32_t src) {
    uint32_t sa = kira_argb_a(src);
    if (sa == 0U) {
        return dst;
    }
    if (sa == 255U) {
        return src;
    }

    uint32_t da     = kira_argb_a(dst);
    uint32_t inv_sa = 255U - sa;

    uint32_t out_a = sa + ((da * inv_sa + 127U) / 255U);
    if (out_a == 0U) {
        return 0U;
    }

    uint32_t sr = kira_argb_r(src);
    uint32_t sg = kira_argb_g(src);
    uint32_t sb = kira_argb_b(src);

    uint32_t dr = kira_argb_r(dst);
    uint32_t dg = kira_argb_g(dst);
    uint32_t db = kira_argb_b(dst);

    /* Porter-Duff source-over compositing in integer arithmetic */
    uint32_t da_scaled = (da * inv_sa + 127U) / 255U;
    uint32_t out_r = (sr * sa + dr * da_scaled + (out_a / 2U)) / out_a;
    uint32_t out_g = (sg * sa + dg * da_scaled + (out_a / 2U)) / out_a;
    uint32_t out_b = (sb * sa + db * da_scaled + (out_a / 2U)) / out_a;

    if (out_a > 255U) out_a = 255U;
    if (out_r > 255U) out_r = 255U;
    if (out_g > 255U) out_g = 255U;
    if (out_b > 255U) out_b = 255U;

    return KIRA_ARGB(out_a, out_r, out_g, out_b);
}

uint32_t kira_theme_lerp_argb(uint32_t a, uint32_t b, uint8_t t) {
    uint32_t inv = 255U - (uint32_t)t;
    uint32_t ca  = ((uint32_t)kira_argb_a(a) * inv + (uint32_t)kira_argb_a(b) * (uint32_t)t + 127U) / 255U;
    uint32_t cr  = ((uint32_t)kira_argb_r(a) * inv + (uint32_t)kira_argb_r(b) * (uint32_t)t + 127U) / 255U;
    uint32_t cg  = ((uint32_t)kira_argb_g(a) * inv + (uint32_t)kira_argb_g(b) * (uint32_t)t + 127U) / 255U;
    uint32_t cb  = ((uint32_t)kira_argb_b(a) * inv + (uint32_t)kira_argb_b(b) * (uint32_t)t + 127U) / 255U;
    return KIRA_ARGB(ca, cr, cg, cb);
}

static float clamp_dpi_scale(float dpi_scale) {
    /* Guard against NaN (NaN != NaN) and non-positive values */
    if (!(dpi_scale > 0.0f)) {
        return 1.0f;
    }
    if (dpi_scale < KIRA_DPI_SCALE_MIN) {
        return KIRA_DPI_SCALE_MIN;
    }
    if (dpi_scale > KIRA_DPI_SCALE_MAX) {
        return KIRA_DPI_SCALE_MAX;
    }
    return dpi_scale;
}

int32_t kira_theme_scale(int32_t base_px, float dpi_scale) {
    if (base_px == 0) {
        return 0;
    }
    float s = clamp_dpi_scale(dpi_scale);
    double scaled = (double)base_px * (double)s;
    if (scaled >= 0.0) {
        return (int32_t)(scaled + 0.5);
    }
    return (int32_t)(scaled - 0.5);
}

int32_t kira_theme_scale_from_dpi(int32_t base_px, uint32_t dpi) {
    if (dpi == 0U) {
        return kira_theme_scale(base_px, 1.0f);
    }
    float scale = (float)dpi / (float)KIRA_DPI_BASE;
    return kira_theme_scale(base_px, scale);
}

kira_tile_config_t kira_theme_make_tile_config(int32_t screen_w,
                                               int32_t screen_h,
                                               const kira_theme_t *theme,
                                               float dpi_scale) {
    const kira_theme_t *t = theme ? theme : &g_themes[SILK_AURORA_DARK];
    kira_tile_config_t cfg;
    cfg.screen_w      = screen_w;
    cfg.screen_h      = screen_h;
    cfg.insets.top    = kira_theme_scale(t->topbar_height_px, dpi_scale);
    cfg.insets.bottom = kira_theme_scale(t->dock_height_px, dpi_scale);
    cfg.insets.left   = 0;
    cfg.insets.right  = 0;
    cfg.gap_px        = kira_theme_scale(t->window_gap_px, dpi_scale);
    return cfg;
}

bool kira_theme_calc_work_area(const kira_tile_config_t *cfg, kira_rect_t *out_work) {
    if (!cfg || !out_work) {
        return false;
    }
    if (cfg->screen_w <= 0 || cfg->screen_h <= 0) {
        return false;
    }

    int32_t top    = cfg->insets.top    > 0 ? cfg->insets.top    : 0;
    int32_t bottom = cfg->insets.bottom > 0 ? cfg->insets.bottom : 0;
    int32_t left   = cfg->insets.left   > 0 ? cfg->insets.left   : 0;
    int32_t right  = cfg->insets.right  > 0 ? cfg->insets.right  : 0;

    int64_t work_w = (int64_t)cfg->screen_w - (int64_t)left - (int64_t)right;
    int64_t work_h = (int64_t)cfg->screen_h - (int64_t)top  - (int64_t)bottom;

    if (work_w <= 0 || work_h <= 0) {
        return false;
    }

    out_work->x = left;
    out_work->y = top;
    out_work->w = (int32_t)work_w;
    out_work->h = (int32_t)work_h;
    return true;
}

bool kira_theme_calc_tile(const kira_tile_config_t *cfg,
                          kira_tile_zone_t zone,
                          kira_rect_t *out_rect) {
    if (!cfg || !out_rect) {
        return false;
    }

    kira_rect_t work;
    if (!kira_theme_calc_work_area(cfg, &work)) {
        return false;
    }

    if (zone == TILE_MAXIMIZE) {
        *out_rect = work;
        return true;
    }

    int32_t gap = cfg->gap_px > 0 ? cfg->gap_px : 0;
    /* Ensure outer + inner gaps never collapse the tiled area to <= 0 */
    int32_t max_gap_x = (work.w - 2) / 3;
    int32_t max_gap_y = (work.h - 2) / 3;
    int32_t max_gap   = max_gap_x < max_gap_y ? max_gap_x : max_gap_y;
    if (max_gap < 0) {
        max_gap = 0;
    }
    if (gap > max_gap) {
        gap = max_gap;
    }

    int32_t inner_x = work.x + gap;
    int32_t inner_y = work.y + gap;
    int32_t inner_w = work.w - 2 * gap;
    int32_t inner_h = work.h - 2 * gap;

    if (inner_w <= 0 || inner_h <= 0) {
        return false;
    }

    int32_t left_w  = (inner_w - gap) / 2;
    int32_t right_w = inner_w - gap - left_w;
    int32_t top_h   = (inner_h - gap) / 2;
    int32_t bot_h   = inner_h - gap - top_h;

    switch (zone) {
        case TILE_LEFT:
            if (left_w <= 0) return false;
            out_rect->x = inner_x;
            out_rect->y = inner_y;
            out_rect->w = left_w;
            out_rect->h = inner_h;
            return true;

        case TILE_RIGHT:
            if (right_w <= 0) return false;
            out_rect->x = inner_x + left_w + gap;
            out_rect->y = inner_y;
            out_rect->w = right_w;
            out_rect->h = inner_h;
            return true;

        case TILE_TOP_LEFT:
            if (left_w <= 0 || top_h <= 0) return false;
            out_rect->x = inner_x;
            out_rect->y = inner_y;
            out_rect->w = left_w;
            out_rect->h = top_h;
            return true;

        case TILE_TOP_RIGHT:
            if (right_w <= 0 || top_h <= 0) return false;
            out_rect->x = inner_x + left_w + gap;
            out_rect->y = inner_y;
            out_rect->w = right_w;
            out_rect->h = top_h;
            return true;

        case TILE_BOTTOM_LEFT:
            if (left_w <= 0 || bot_h <= 0) return false;
            out_rect->x = inner_x;
            out_rect->y = inner_y + top_h + gap;
            out_rect->w = left_w;
            out_rect->h = bot_h;
            return true;

        case TILE_BOTTOM_RIGHT:
            if (right_w <= 0 || bot_h <= 0) return false;
            out_rect->x = inner_x + left_w + gap;
            out_rect->y = inner_y + top_h + gap;
            out_rect->w = right_w;
            out_rect->h = bot_h;
            return true;

        case TILE_CENTER: {
            int32_t cw = (int32_t)(((int64_t)inner_w * 70) / 100);
            int32_t ch = (int32_t)(((int64_t)inner_h * 75) / 100);
            if (cw < 1) cw = 1;
            if (ch < 1) ch = 1;
            out_rect->x = inner_x + (inner_w - cw) / 2;
            out_rect->y = inner_y + (inner_h - ch) / 2;
            out_rect->w = cw;
            out_rect->h = ch;
            return true;
        }

        case TILE_MAXIMIZE:
            *out_rect = work;
            return true;

        default:
            return false;
    }
}

bool kira_rect_contains(const kira_rect_t *outer, const kira_rect_t *inner) {
    if (!outer || !inner) {
        return false;
    }
    if (outer->w <= 0 || outer->h <= 0 || inner->w <= 0 || inner->h <= 0) {
        return false;
    }
    int64_t ox2 = (int64_t)outer->x + (int64_t)outer->w;
    int64_t oy2 = (int64_t)outer->y + (int64_t)outer->h;
    int64_t ix2 = (int64_t)inner->x + (int64_t)inner->w;
    int64_t iy2 = (int64_t)inner->y + (int64_t)inner->h;

    return (inner->x >= outer->x) &&
           (inner->y >= outer->y) &&
           (ix2 <= ox2) &&
           (iy2 <= oy2);
}

bool kira_rect_intersects(const kira_rect_t *a, const kira_rect_t *b) {
    if (!a || !b) {
        return false;
    }
    if (a->w <= 0 || a->h <= 0 || b->w <= 0 || b->h <= 0) {
        return false;
    }
    int64_t ax2 = (int64_t)a->x + (int64_t)a->w;
    int64_t ay2 = (int64_t)a->y + (int64_t)a->h;
    int64_t bx2 = (int64_t)b->x + (int64_t)b->w;
    int64_t by2 = (int64_t)b->y + (int64_t)b->h;

    return (a->x < bx2) && (ax2 > b->x) && (a->y < by2) && (ay2 > b->y);
}

/* =========================================================================
 * Kira-MTR (4096B Sealed Material Token Registry)
 * ========================================================================= */

static double srgb_channel_to_linear(uint8_t c) {
    double s = (double)c / 255.0;
    if (s <= 0.04045) {
        return s / 12.92;
    }
    return pow((s + 0.055) / 1.055, 2.4);
}

static double wcag_relative_luminance(uint32_t argb) {
    double r = srgb_channel_to_linear(kira_argb_r(argb));
    double g = srgb_channel_to_linear(kira_argb_g(argb));
    double b = srgb_channel_to_linear(kira_argb_b(argb));
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

uint32_t kira_mtr_wcag_contrast_x100(uint32_t fg_argb, uint32_t surface_argb) {
    double l1 = wcag_relative_luminance(fg_argb);
    double l2 = wcag_relative_luminance(surface_argb);
    double hi = (l1 > l2) ? l1 : l2;
    double lo = (l1 > l2) ? l2 : l1;
    double ratio = (hi + 0.05) / (lo + 0.05);
    return (uint32_t)(ratio * 100.0 + 0.5);
}

int kira_mtr_enforce_wcag_aa(kira_mtr_page_t *page) {
    if (!page) {
        return -EINVAL;
    }

    uint32_t ratio = kira_mtr_wcag_contrast_x100(page->fg_argb, page->surface_argb);
    if (ratio >= KIRA_MTR_WCAG_AA_MIN_X100) {
        page->wcag_contrast_x100 = ratio;
        return 0;
    }

    bool dark = (page->flags & KIRA_MTR_FLAG_DARK_MODE) != 0u;
    uint32_t fg_target = dark ? KIRA_ARGB(kira_argb_a(page->fg_argb), 0xFF, 0xFF, 0xFF)
                              : KIRA_ARGB(kira_argb_a(page->fg_argb), 0x00, 0x00, 0x00);
    uint32_t surf_target = dark ? KIRA_ARGB(kira_argb_a(page->surface_argb), 0x00, 0x00, 0x00)
                                : KIRA_ARGB(kira_argb_a(page->surface_argb), 0xFF, 0xFF, 0xFF);

    uint32_t orig_fg   = page->fg_argb;
    uint32_t orig_surf = page->surface_argb;

    /* First pull foreground toward extreme contrast target */
    for (uint32_t step = 1u; step <= 16u; step++) {
        uint8_t t = (uint8_t)((step * 255u) / 16u);
        uint32_t cand_fg = kira_theme_lerp_argb(orig_fg, fg_target, t);
        ratio = kira_mtr_wcag_contrast_x100(cand_fg, orig_surf);
        if (ratio >= KIRA_MTR_WCAG_AA_MIN_X100) {
            page->fg_argb = cand_fg;
            page->wcag_contrast_x100 = ratio;
            page->flags |= KIRA_MTR_FLAG_WCAG_ADJUSTED;
            return 0;
        }
    }

    /* If foreground alone was insufficient, also pull surface toward opposite extreme */
    page->fg_argb = fg_target;
    for (uint32_t step = 1u; step <= 16u; step++) {
        uint8_t t = (uint8_t)((step * 255u) / 16u);
        uint32_t cand_surf = kira_theme_lerp_argb(orig_surf, surf_target, t);
        ratio = kira_mtr_wcag_contrast_x100(page->fg_argb, cand_surf);
        if (ratio >= KIRA_MTR_WCAG_AA_MIN_X100) {
            page->surface_argb = cand_surf;
            page->wcag_contrast_x100 = ratio;
            page->flags |= KIRA_MTR_FLAG_WCAG_ADJUSTED;
            return 0;
        }
    }

    /* Guaranteed 21.00:1 fallback */
    page->fg_argb = fg_target;
    page->surface_argb = surf_target;
    page->wcag_contrast_x100 = kira_mtr_wcag_contrast_x100(page->fg_argb, page->surface_argb);
    page->flags |= KIRA_MTR_FLAG_WCAG_ADJUSTED;
    return 0;
}

int kira_theme_resolve(kira_theme_id_t base_id,
                       kira_accent_id_t accent_id,
                       bool high_contrast,
                       uint64_t epoch,
                       kira_theme_t *out_theme,
                       kira_mtr_page_t *out_mtr_opt) {
    if (!out_theme) {
        return -EINVAL;
    }
    if ((int)base_id < 0 || base_id >= KIRA_THEME_COUNT) {
        return -EINVAL;
    }
    if ((int)accent_id < 0 || accent_id >= KIRA_ACCENT_COUNT) {
        return -EINVAL;
    }

    *out_theme = g_themes[base_id];

    const kira_accent_def_t  *accent = &g_accents[accent_id];
    const kira_accent_ramp_t *ramp   = out_theme->is_dark ? &accent->dark : &accent->light;

    out_theme->accent_primary   = ramp->accent_primary;
    out_theme->accent_secondary = ramp->accent_secondary;
    out_theme->accent_hover     = ramp->accent_hover;
    out_theme->border_focused   = ramp->border_focused;
    out_theme->text_on_accent   = ramp->text_on_accent;

    if (high_contrast) {
        out_theme->blur_radius_px  = 0;
        out_theme->border_width_px = 2;
        if (out_theme->is_dark) {
            out_theme->surface_base     = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
            out_theme->surface_elevated = KIRA_ARGB(0xFF, 0x0A, 0x0A, 0x0A);
            out_theme->surface_topbar   = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
            out_theme->surface_dock     = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
            out_theme->border_subtle    = KIRA_ARGB(0xFF, 0xD8, 0xE0, 0xEC);
            out_theme->border_divider   = KIRA_ARGB(0xFF, 0xB8, 0xC4, 0xD4);
            out_theme->text_primary     = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
            out_theme->text_secondary   = KIRA_ARGB(0xFF, 0xE2, 0xE8, 0xF0);
            out_theme->text_muted       = KIRA_ARGB(0xFF, 0xD8, 0xE0, 0xEC);
        } else {
            out_theme->surface_base     = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
            out_theme->surface_elevated = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
            out_theme->surface_topbar   = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
            out_theme->surface_dock     = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
            out_theme->border_subtle    = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
            out_theme->border_divider   = KIRA_ARGB(0xFF, 0x1E, 0x29, 0x3B);
            out_theme->text_primary     = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
            out_theme->text_secondary   = KIRA_ARGB(0xFF, 0x0F, 0x17, 0x2A);
            out_theme->text_muted       = KIRA_ARGB(0xFF, 0x26, 0x32, 0x45);
        }
    }

    /* Guarantee WCAG 2.1 AA (>= 4.50:1) on resolved text/accent pairs */
    if (kira_mtr_wcag_contrast_x100(out_theme->text_primary, out_theme->surface_base) <
        KIRA_MTR_WCAG_AA_MIN_X100) {
        out_theme->text_primary = out_theme->is_dark
            ? KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
            : KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
    }
    if (kira_mtr_wcag_contrast_x100(out_theme->text_on_accent, out_theme->accent_primary) <
        KIRA_MTR_WCAG_AA_MIN_X100) {
        uint32_t dark_ink  = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
        uint32_t light_ink = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
        out_theme->text_on_accent =
            (kira_mtr_wcag_contrast_x100(dark_ink, out_theme->accent_primary) >=
             kira_mtr_wcag_contrast_x100(light_ink, out_theme->accent_primary))
                ? dark_ink
                : light_ink;
    }

    if (out_mtr_opt) {
        memset(out_mtr_opt, 0, sizeof(*out_mtr_opt));
        out_mtr_opt->magic   = KIRA_MTR_MAGIC;
        out_mtr_opt->abi_ver = KIRA_MTR_ABI_VER;
        out_mtr_opt->epoch   = epoch;
        out_mtr_opt->flags   = (out_theme->is_dark ? KIRA_MTR_FLAG_DARK_MODE : 0u) |
                               (high_contrast ? KIRA_MTR_FLAG_HIGH_CONTRAST : 0u);

        if (high_contrast) {
            out_mtr_opt->glass_blur_passes = 0u;
            out_mtr_opt->bg_argb           = out_theme->is_dark
                ? KIRA_ARGB(0xFF, 0x00, 0x00, 0x00)
                : KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
            out_mtr_opt->border_argb       = out_theme->is_dark
                ? KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF)
                : KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
        } else {
            out_mtr_opt->glass_blur_passes = (base_id == SILK_AURORA_DARK) ? 3u : 2u;
            if (base_id == OLED_MIDNIGHT) {
                out_mtr_opt->bg_argb = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
            } else if (out_theme->is_dark) {
                out_mtr_opt->bg_argb = KIRA_ARGB(0xFF, 0x0A, 0x0E, 0x1A);
            } else {
                out_mtr_opt->bg_argb = KIRA_ARGB(0xFF, 0xE8, 0xEE, 0xF8);
            }
            out_mtr_opt->border_argb = out_theme->border_focused;
        }

        out_mtr_opt->fg_argb         = out_theme->text_primary;
        out_mtr_opt->surface_argb    = out_theme->surface_base;
        out_mtr_opt->accent_argb     = out_theme->accent_primary;
        out_mtr_opt->text_muted_argb = out_theme->text_muted;
        snprintf(out_mtr_opt->theme_name, sizeof(out_mtr_opt->theme_name),
                 "%s (%s)", out_theme->name, accent->name);

        int rc = kira_mtr_enforce_wcag_aa(out_mtr_opt);
        if (rc != 0) {
            return rc;
        }
        if ((out_mtr_opt->flags & KIRA_MTR_FLAG_WCAG_ADJUSTED) != 0u) {
            out_theme->text_primary = out_mtr_opt->fg_argb;
            out_theme->surface_base = out_mtr_opt->surface_argb;
        }
    }

    return 0;
}

int kira_mtr_build_page(kira_mtr_page_t *out,
                        uint64_t epoch,
                        bool dark_mode,
                        bool high_contrast) {
    if (!out) {
        return -EINVAL;
    }

    memset(out, 0, sizeof(*out));
    out->magic   = KIRA_MTR_MAGIC;
    out->abi_ver = KIRA_MTR_ABI_VER;
    out->epoch   = epoch;
    out->flags   = (dark_mode ? KIRA_MTR_FLAG_DARK_MODE : 0u) |
                   (high_contrast ? KIRA_MTR_FLAG_HIGH_CONTRAST : 0u);

    const kira_theme_t *base = dark_mode
        ? kira_theme_get(high_contrast ? OLED_MIDNIGHT : SILK_AURORA_DARK)
        : kira_theme_get(SILK_AURORA_LIGHT);

    if (dark_mode && !high_contrast) {
        out->glass_blur_passes = 3u;
        out->bg_argb           = KIRA_ARGB(0xFF, 0x0A, 0x0E, 0x1A);
        out->fg_argb           = base->text_primary;
        out->surface_argb      = base->surface_base;
        out->accent_argb       = base->accent_primary;
        out->border_argb       = base->border_focused;
        out->text_muted_argb   = base->text_muted;
        snprintf(out->theme_name, sizeof(out->theme_name), "%s", base->name);
    } else if (!dark_mode && !high_contrast) {
        out->glass_blur_passes = 2u;
        out->bg_argb           = KIRA_ARGB(0xFF, 0xE8, 0xEE, 0xF8);
        out->fg_argb           = base->text_primary;
        out->surface_argb      = base->surface_base;
        out->accent_argb       = base->accent_primary;
        out->border_argb       = base->border_focused;
        out->text_muted_argb   = base->text_muted;
        snprintf(out->theme_name, sizeof(out->theme_name), "%s", base->name);
    } else if (dark_mode && high_contrast) {
        out->glass_blur_passes = 0u;
        out->bg_argb           = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
        out->fg_argb           = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
        out->surface_argb      = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
        out->accent_argb       = base->accent_primary;
        out->border_argb       = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
        out->text_muted_argb   = KIRA_ARGB(0xFF, 0xD8, 0xE0, 0xEC);
        snprintf(out->theme_name, sizeof(out->theme_name), "%s", "Silk Aurora Dark HC");
    } else {
        out->glass_blur_passes = 0u;
        out->bg_argb           = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
        out->fg_argb           = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
        out->surface_argb      = KIRA_ARGB(0xFF, 0xFF, 0xFF, 0xFF);
        out->accent_argb       = KIRA_ARGB(0xFF, 0x2B, 0x18, 0xB8);
        out->border_argb       = KIRA_ARGB(0xFF, 0x00, 0x00, 0x00);
        out->text_muted_argb   = KIRA_ARGB(0xFF, 0x26, 0x32, 0x45);
        snprintf(out->theme_name, sizeof(out->theme_name), "%s", "Silk Aurora Light HC");
    }

    return kira_mtr_enforce_wcag_aa(out);
}

int kira_mtr_publish_sealed_memfd(const kira_mtr_page_t *page) {
    if (!page) {
        return -EINVAL;
    }
    if (page->magic != KIRA_MTR_MAGIC || page->abi_ver != KIRA_MTR_ABI_VER) {
        return -EINVAL;
    }

    int fd = memfd_create("kira-mtr-v1", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) {
        return -errno;
    }

    const uint8_t *src = (const uint8_t *)page;
    size_t remaining = sizeof(*page);
    size_t written_total = 0;

    while (remaining > 0) {
        ssize_t n = write(fd, src + written_total, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (n == 0) {
            close(fd);
            return -EIO;
        }
        written_total += (size_t)n;
        remaining -= (size_t)n;
    }

    if (lseek(fd, 0, SEEK_SET) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    int seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    if (fcntl(fd, F_ADD_SEALS, seals) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    return fd;
}

int kira_mtr_format_json(const kira_mtr_page_t *page, char *buf, size_t cap) {
    if (!page || !buf || cap == 0) {
        return -EINVAL;
    }

    /* Escape theme_name safely in case caller supplied an untrusted page */
    char safe_name[65];
    size_t out_idx = 0;
    for (size_t i = 0; i < sizeof(page->theme_name) && page->theme_name[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)page->theme_name[i];
        if (ch == '"' || ch == '\\') {
            if (out_idx + 2 >= sizeof(safe_name)) {
                break;
            }
            safe_name[out_idx++] = '\\';
            safe_name[out_idx++] = (char)ch;
        } else if (ch >= 0x20 && ch <= 0x7E) {
            if (out_idx + 1 >= sizeof(safe_name)) {
                break;
            }
            safe_name[out_idx++] = (char)ch;
        }
    }
    safe_name[out_idx] = '\0';

    int n = snprintf(
        buf, cap,
        "{\"magic\":\"0x%08x\",\"abi_ver\":%u,\"epoch\":%llu,"
        "\"flags\":%u,\"wcag_contrast_x100\":%u,\"glass_blur_passes\":%u,"
        "\"bg_argb\":\"0x%08x\",\"fg_argb\":\"0x%08x\",\"surface_argb\":\"0x%08x\","
        "\"accent_argb\":\"0x%08x\",\"border_argb\":\"0x%08x\","
        "\"text_muted_argb\":\"0x%08x\",\"theme_name\":\"%s\"}",
        page->magic,
        page->abi_ver,
        (unsigned long long)page->epoch,
        page->flags,
        page->wcag_contrast_x100,
        page->glass_blur_passes,
        page->bg_argb,
        page->fg_argb,
        page->surface_argb,
        page->accent_argb,
        page->border_argb,
        page->text_muted_argb,
        safe_name
    );

    if (n < 0) {
        return -EIO;
    }
    if ((size_t)n >= cap) {
        return -ENOSPC;
    }
    return n;
}
