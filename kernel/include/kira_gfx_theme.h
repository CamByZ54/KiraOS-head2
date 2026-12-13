#ifndef KIRA_KERNEL_GFX_THEME_H
#define KIRA_KERNEL_GFX_THEME_H

#include <stdint.h>
#include <stdbool.h>
#include "kira_gfx.h"

#define KIRA_GFX_WCAG_AA_X100   450U

typedef enum {
    KIRA_GFX_MODE_DAYLIGHT_GLASS = 0, /* Light mode */
    KIRA_GFX_MODE_SILK_AURORA    = 1, /* Dark mode */
    KIRA_GFX_MODE_COUNT          = 2
} kira_gfx_mode_t;

typedef enum {
    KIRA_GFX_ACCENT_BLUE    = 0,
    KIRA_GFX_ACCENT_VIOLET  = 1,
    KIRA_GFX_ACCENT_ROSE    = 2,
    KIRA_GFX_ACCENT_CORAL   = 3,
    KIRA_GFX_ACCENT_AMBER   = 4,
    KIRA_GFX_ACCENT_EMERALD = 5,
    KIRA_GFX_ACCENT_TEAL    = 6,
    KIRA_GFX_ACCENT_INDIGO  = 7,
    KIRA_GFX_ACCENT_COUNT   = 8
} kira_gfx_accent_t;

typedef struct {
    kira_gfx_mode_t   mode;
    kira_gfx_accent_t accent;
    bool              is_dark;
    const char       *mode_name;
    const char       *accent_name;

    uint32_t bg_desktop;
    uint32_t surface_base;
    uint32_t surface_elevated;
    uint32_t border_subtle;
    uint32_t border_focused;

    uint32_t accent_primary;
    uint32_t accent_secondary;
    uint32_t text_primary;
    uint32_t text_secondary;
    uint32_t text_muted;
    uint32_t text_on_accent;

    uint32_t wp_stop_top;
    uint32_t wp_stop_mid;
    uint32_t wp_stop_bottom;
    uint32_t wp_glow_primary;
    uint32_t wp_glow_secondary;
    uint8_t  wp_glow_primary_strength;
    uint8_t  wp_glow_secondary_strength;

    uint32_t text_contrast_x100;
    uint32_t accent_contrast_x100;
} kira_gfx_theme_t;

int      kira_gfx_theme_resolve(kira_gfx_mode_t mode, kira_gfx_accent_t accent,
                                kira_gfx_theme_t *out_theme);
uint16_t kira_gfx_relative_luminance(uint32_t argb);
uint32_t kira_gfx_contrast_x100(uint32_t fg_argb, uint32_t bg_argb);
int      kira_gfx_wallpaper_render(kira_fb_t *fb, const kira_gfx_theme_t *theme);

#endif /* KIRA_KERNEL_GFX_THEME_H */
