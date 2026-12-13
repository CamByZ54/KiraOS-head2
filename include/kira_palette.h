#ifndef KIRA_PALETTE_H
#define KIRA_PALETTE_H

/*
 * KiraOS v1.5.0 — Adaptive Wallpaper Color Palette Extractor
 *                 (Silk-Aurora Dynamic Accent Engine)
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 *
 * Capabilities:
 *   - 4x4x4 RGB color-space quantization (64 histogram buckets) over ARGB32
 *     (0xAARRGGBB) wallpaper buffers with configurable row stride, subsampling
 *     step, and alpha-threshold filtering
 *   - Centroid extraction of `dominant` color and vibrancy-scored
 *     `vibrant_accent` (chroma/saturation + mid-lightness + population weight)
 *   - Silk-Aurora dynamic glass surface synthesis: `dark_surface`,
 *     `light_surface`, translucent `dark_glass`, and `light_glass`
 *   - Exact WCAG 2.1 relative luminance (256-entry sRGB linearization LUT) and
 *     fixed-point contrast ratio computation guaranteeing >= 4.50:1 (AA)
 *     legible `on_accent` (white or dark) for any 24-bit accent color
 *   - Smooth compositor transition interpolation (`kira_palette_lerp`) with
 *     per-frame WCAG `on_accent` re-verification
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_PALETTE_VERSION            "1.5.0"

/* Status / error codes */
#define KIRA_PALETTE_OK                 0
#define KIRA_PALETTE_ERR_ARGS          -1
#define KIRA_PALETTE_ERR_EMPTY         -2

/* 4x4x4 RGB quantization geometry */
#define KIRA_PALETTE_BUCKET_BITS        2U
#define KIRA_PALETTE_BUCKET_AXIS        4U
#define KIRA_PALETTE_BUCKETS            64U   /* 4 * 4 * 4 */
#define KIRA_PALETTE_MAX_SWATCHES       8U

/* Default Silk-Aurora fallback and ink colors (0xAARRGGBB) */
#define KIRA_PALETTE_DEFAULT_ACCENT     0xFF4F8CFFU /* Silk-Aurora sapphire */
#define KIRA_PALETTE_DEFAULT_DOMINANT   0xFF1B2436U /* Deep aurora slate */
#define KIRA_PALETTE_ON_DARK_WHITE      0xFFFFFFFFU /* Pure white ink */
#define KIRA_PALETTE_ON_LIGHT_DARK      0xFF101318U /* Silk obsidian ink */
#define KIRA_PALETTE_ON_LIGHT_BLACK     0xFF000000U /* Fallback pure black ink */

/* Default glass alpha and pixel sampling thresholds */
#define KIRA_PALETTE_DEFAULT_MIN_ALPHA   128U
#define KIRA_PALETTE_DEFAULT_GLASS_ALPHA 0xCCU      /* ~80% translucent glass */

/* WCAG 2.1 contrast ratio thresholds in hundredths (450 == 4.50:1) */
#define KIRA_PALETTE_WCAG_AA_LARGE      300U
#define KIRA_PALETTE_WCAG_AA_NORMAL     450U
#define KIRA_PALETTE_WCAG_AAA_NORMAL    700U

/* Pack / unpack ARGB32 (0xAARRGGBB) */
#define KIRA_PALETTE_ARGB(a, r, g, b) \
    (((uint32_t)((a) & 0xFFU) << 24) | \
     ((uint32_t)((r) & 0xFFU) << 16) | \
     ((uint32_t)((g) & 0xFFU) << 8)  | \
     ((uint32_t)((b) & 0xFFU)))

#define KIRA_PALETTE_RGB(r, g, b) KIRA_PALETTE_ARGB(0xFFU, (r), (g), (b))

static inline uint8_t kira_palette_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_palette_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_palette_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_palette_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* Quantized 4x4x4 RGB bucket index (0..63) */
static inline uint8_t kira_palette_bucket_index(uint8_t r, uint8_t g, uint8_t b)
{
    return (uint8_t)(((uint32_t)(r >> 6) << 4) |
                     ((uint32_t)(g >> 6) << 2) |
                     ((uint32_t)(b >> 6)));
}

/* =========================================================================
 * Types
 * ========================================================================= */

/* Integer HSL color representation (no floating-point required) */
typedef struct {
    uint16_t h; /* Hue in degrees [0..359] */
    uint16_t s; /* Saturation in per-mille [0..1000] */
    uint16_t l; /* Lightness in per-mille [0..1000] */
} kira_palette_hsl_t;

/* Configuration for wallpaper extraction */
typedef struct {
    uint32_t stride_px;             /* Row stride in pixels (0 == width) */
    uint32_t sample_step;           /* Pixel step >= 1 (0 or 1 == every pixel) */
    uint8_t  min_alpha;             /* Minimum pixel alpha to sample (default 128) */
    uint8_t  dark_glass_alpha;      /* Alpha for dark_glass token (default 0xCC) */
    uint8_t  light_glass_alpha;     /* Alpha for light_glass token (default 0xCC) */
    bool     fallback_on_monochrome;/* Use fallback_accent if wallpaper is grayscale */
    uint32_t fallback_accent;       /* Default Silk-Aurora accent (0 == built-in) */
} kira_palette_config_t;

/* Individual quantized 4x4x4 bucket summary swatch */
typedef struct {
    uint32_t color;          /* Centroid ARGB32 (alpha 0xFF) */
    uint32_t pixel_count;    /* Number of sampled pixels in this bucket */
    uint16_t coverage_pm;    /* Coverage in per-mille [0..1000] of opaque pixels */
    uint16_t vibrancy_score; /* Composite vibrancy score [0..1000] */
    uint8_t  bucket_index;   /* 4x4x4 bucket index [0..63] */
} kira_palette_swatch_t;

/* Extracted Silk-Aurora dynamic theme palette */
typedef struct {
    /* Core required dynamic accent & surface tokens (0xFFRRGGBB) */
    uint32_t dominant;
    uint32_t vibrant_accent;
    uint32_t dark_surface;
    uint32_t light_surface;
    uint32_t on_accent;          /* WCAG AA (>= 4.50:1) white or dark ink */

    /* Extended Silk-Aurora glass & surface ink tokens */
    uint32_t on_dark_surface;    /* WCAG-legible light ink on dark_surface */
    uint32_t on_light_surface;   /* WCAG-legible dark ink on light_surface */
    uint32_t dark_glass;         /* Translucent dark glass (dark_glass_alpha) */
    uint32_t light_glass;        /* Translucent light glass (light_glass_alpha) */

    /* Contrast & wallpaper telemetry */
    uint32_t accent_contrast_x100;       /* WCAG contrast(vibrant_accent, on_accent) */
    uint32_t dark_surface_contrast_x100; /* WCAG contrast(dark_surface, on_dark_surface) */
    uint32_t light_surface_contrast_x100;/* WCAG contrast(light_surface, on_light_surface) */

    uint32_t sampled_pixels;     /* Total pixels visited */
    uint32_t opaque_pixels;      /* Sampled pixels with alpha >= min_alpha */
    uint8_t  active_buckets;     /* Non-empty 4x4x4 buckets [0..64] */
    bool     is_monochrome;      /* True if wallpaper lacks chromatic content */
    bool     is_dark_wallpaper;  /* True if dominant luminance < 0.25 */

    /* Top ranked quantized swatches (sorted by pixel_count descending) */
    kira_palette_swatch_t top_swatches[KIRA_PALETTE_MAX_SWATCHES];
    uint8_t               swatch_count;
} kira_palette_t;

/* =========================================================================
 * Public API
 * ========================================================================= */

/* Populate a configuration struct with Silk-Aurora defaults. */
void kira_palette_config_default(kira_palette_config_t *cfg);

/*
 * Extract an adaptive Silk-Aurora palette from an ARGB32 (0xAARRGGBB)
 * wallpaper buffer using 4x4x4 RGB quantization buckets.
 *
 * Passing NULL for `cfg` uses default settings.
 * Returns KIRA_PALETTE_OK on success, KIRA_PALETTE_ERR_ARGS on invalid
 * pointers/dimensions, or KIRA_PALETTE_ERR_EMPTY if all sampled pixels are
 * below `min_alpha` (in which case `out` is still populated with safe
 * Silk-Aurora fallback colors).
 */
int kira_palette_extract(const uint32_t *argb_pixels,
                         uint32_t width,
                         uint32_t height,
                         const kira_palette_config_t *cfg,
                         kira_palette_t *out);

/* =========================================================================
 * Color Space, WCAG 2.1 Contrast & Compositor Transition Utilities
 * ========================================================================= */

/* Exact WCAG 2.1 relative luminance scaled to [0..65535]. */
uint16_t kira_palette_relative_luminance(uint32_t argb);

/*
 * Exact WCAG 2.1 contrast ratio between two colors in hundredths
 * (100 == 1.00:1, 450 == 4.50:1 AA, 2100 == 21.00:1 max).
 */
uint32_t kira_palette_contrast_ratio_x100(uint32_t fg, uint32_t bg);

/*
 * Select a WCAG-legible foreground ink (white or dark) for `background`.
 * Always achieves at least 4.50:1 (WCAG AA) contrast for every 24-bit color.
 */
uint32_t kira_palette_pick_on_color(uint32_t background);

/* Integer RGB <-> HSL conversion (h: 0..359, s: 0..1000, l: 0..1000). */
void     kira_palette_rgb_to_hsl(uint32_t argb, kira_palette_hsl_t *out);
uint32_t kira_palette_hsl_to_rgb(kira_palette_hsl_t hsl, uint8_t alpha);

/* Linear ARGB32 interpolation (t = 0 -> a, t = 255 -> b). */
uint32_t kira_palette_lerp_argb(uint32_t a, uint32_t b, uint8_t t);

/*
 * Smoothly interpolate between two extracted palettes for compositor
 * wallpaper crossfades (t = 0..255), recomputing WCAG-legible ink tokens
 * and contrast metrics at the interpolated state.
 */
int kira_palette_lerp(const kira_palette_t *from,
                      const kira_palette_t *to,
                      uint8_t t,
                      kira_palette_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PALETTE_H */
