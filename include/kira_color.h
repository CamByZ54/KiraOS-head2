#ifndef KIRA_COLOR_H
#define KIRA_COLOR_H

/*
 * KiraOS v1.0.0 — Display Color Management, Night Light & Tone-Mapping Engine
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 * Provides:
 *   - Night Light Planckian Kelvin color-temperature gains (1900K..6500K)
 *     in Q12 fixed-point with smooth piecewise-linear interpolation
 *   - Brightness (-255..+255) and Q8 contrast (0.0x..4.0x) 256-entry LUTs
 *   - Overflow-free integer Reinhard & Extended Reinhard tone-mapping
 *     (per-channel LUT and luminance-preserving HDR RGB)
 *   - Compiled 3-channel 8-bit display pipeline with O(1) identity fast-path
 *   - Fast in-place ARGB32 (0xAARRGGBB) scanline and dirty-rect transforms
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_COLOR_VERSION              "1.0.0"

/* Kelvin temperature bounds for Night Light */
#define KIRA_COLOR_TEMP_MIN_K           1900U
#define KIRA_COLOR_TEMP_MAX_K           6500U
#define KIRA_COLOR_TEMP_DEFAULT_K       6500U
#define KIRA_COLOR_TEMP_NIGHT_DEFAULT_K 3400U

/* Fixed-point scale constants */
#define KIRA_COLOR_GAIN_SHIFT           12U
#define KIRA_COLOR_GAIN_ONE             4096U  /* 1.0 in Q12 */
#define KIRA_COLOR_Q8_SHIFT             8U
#define KIRA_COLOR_Q8_ONE               256U   /* 1.0 in Q8 */

/* Parameter bounds */
#define KIRA_COLOR_BRIGHTNESS_MIN       (-255)
#define KIRA_COLOR_BRIGHTNESS_MAX       255
#define KIRA_COLOR_CONTRAST_MIN_Q8      0U
#define KIRA_COLOR_CONTRAST_MAX_Q8      1024U  /* 4.0x */
#define KIRA_COLOR_EXPOSURE_MIN_Q8      16U    /* 0.0625x */
#define KIRA_COLOR_EXPOSURE_MAX_Q8      2048U  /* 8.0x */
#define KIRA_COLOR_WHITE_POINT_MIN_Q8   256U   /* 1.0 */
#define KIRA_COLOR_WHITE_POINT_MAX_Q8   4096U  /* 16.0 */

/* Pack/unpack 0xAARRGGBB color channels */
#define KIRA_COLOR_ARGB(a, r, g, b) \
    (((uint32_t)((a) & 0xFFU) << 24) | \
     ((uint32_t)((r) & 0xFFU) << 16) | \
     ((uint32_t)((g) & 0xFFU) << 8)  | \
     ((uint32_t)((b) & 0xFFU)))

static inline uint8_t kira_color_argb_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_color_argb_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_color_argb_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_color_argb_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* =========================================================================
 * Types & Presets
 * ========================================================================= */

typedef enum {
    KIRA_TONEMAP_NONE = 0,          /* Linear bypass */
    KIRA_TONEMAP_REINHARD,          /* Classic integer Reinhard: L / (1 + L) */
    KIRA_TONEMAP_REINHARD_EXTENDED  /* Extended Reinhard with white point Lw */
} kira_tonemap_mode_t;

typedef enum {
    KIRA_COLOR_PRESET_STANDARD = 0, /* 6500K neutral, identity LUT */
    KIRA_COLOR_PRESET_NIGHT_LIGHT,  /* 3400K warm Night Light */
    KIRA_COLOR_PRESET_DEEP_NIGHT,   /* 2200K ultra-warm amber */
    KIRA_COLOR_PRESET_VIVID,        /* 6500K, contrast 1.15x, gentle Reinhard */
    KIRA_COLOR_PRESET_CINEMA,       /* 5800K, extended Reinhard highlight rolloff */
    KIRA_COLOR_PRESET_READING       /* 4500K, softened contrast for text */
} kira_color_preset_t;

/* Q12 RGB channel gains (4096 == 1.0) */
typedef struct {
    uint32_t kelvin;
    uint16_t r_q12;
    uint16_t g_q12;
    uint16_t b_q12;
} kira_color_gains_t;

/* Display color pipeline configuration */
typedef struct {
    uint32_t            kelvin;              /* Clamped to [1900, 6500] */
    bool                night_light_enabled; /* Apply Kelvin gains when true */
    int16_t             brightness;          /* Additive offset [-255, +255] */
    uint16_t            contrast_q8;         /* Q8 contrast around 128 (256 == 1.0x) */
    kira_tonemap_mode_t tonemap_mode;        /* Tone-mapping operator */
    uint16_t            exposure_q8;         /* Q8 pre-tonemap exposure (256 == 1.0x) */
    uint16_t            white_point_q8;      /* Q8 Lw for extended Reinhard (512 == 2.0) */
    bool                preserve_alpha;      /* True: keep A; False: force 0xFF */
} kira_color_config_t;

/* Compiled 3x256 LUT display color pipeline */
typedef struct {
    kira_color_config_t config;
    kira_color_gains_t  gains;
    uint8_t             lut_r[256];
    uint8_t             lut_g[256];
    uint8_t             lut_b[256];
    bool                is_identity;
    uint32_t            generation;
} kira_color_pipeline_t;

/* =========================================================================
 * Night Light Kelvin Gains
 * ========================================================================= */

/*
 * Computes normalized Q12 RGB gains (4096 == 1.0) for a color temperature in
 * [1900K, 6500K]. Values outside range are clamped. At 6500K returns exact
 * identity (4096, 4096, 4096); at 1900K blue is 0.
 */
void kira_color_kelvin_to_gains(uint32_t kelvin, kira_color_gains_t *out_gains);

/*
 * Linearly blends between neutral (6500K) and target Kelvin gains using
 * strength_q8 in [0, 256] (0 = neutral, 256 = full target warmth).
 * Useful for smooth sunset/sunrise Night Light transitions.
 */
void kira_color_kelvin_blend_gains(uint32_t target_kelvin,
                                   uint16_t strength_q8,
                                   kira_color_gains_t *out_gains);

/* =========================================================================
 * Brightness / Contrast LUT & Integer Reinhard Tone-Mapping
 * ========================================================================= */

/*
 * Builds a standalone 256-entry brightness/contrast LUT:
 *   out = clamp(round((in - 128) * contrast_q8 / 256) + 128 + brightness, 0, 255)
 */
void kira_color_build_bc_lut(int16_t brightness,
                             uint16_t contrast_q8,
                             uint8_t out_lut[256]);

/*
 * Classic integer Reinhard tone-mapping: L_out = L / (1 + L).
 * Input L_q8 is in Q8 fixed-point (256 == 1.0, up to 65535 == ~256.0).
 * Returns mapped 8-bit SDR value in [0, 255].
 */
uint8_t kira_color_reinhard_u8(uint32_t l_q8);

/*
 * Extended integer Reinhard tone-mapping with white point Lw:
 *   L_out = L * (1 + L / Lw^2) / (1 + L)
 * Inputs l_q8 and white_point_q8 are in Q8 fixed-point (256 == 1.0).
 * Exact white_point_q8 maps to 255. Returns clamped 8-bit SDR value in [0, 255].
 */
uint8_t kira_color_reinhard_extended_u8(uint32_t l_q8, uint16_t white_point_q8);

/*
 * Luminance-preserving integer Reinhard tone-mapping for HDR RGB values in Q8
 * (256 == 1.0, up to 65535). Uses Rec. 709 integer luminance weights
 * (54/256, 183/256, 19/256) to compress highlights while preserving hue.
 */
void kira_color_tonemap_rgb_hdr(uint16_t r_q8,
                                uint16_t g_q8,
                                uint16_t b_q8,
                                kira_tonemap_mode_t mode,
                                uint16_t exposure_q8,
                                uint16_t white_point_q8,
                                uint8_t *out_r,
                                uint8_t *out_g,
                                uint8_t *out_b);

/* =========================================================================
 * Pipeline Lifecycle & Configuration
 * ========================================================================= */

void kira_color_config_default(kira_color_config_t *cfg);
void kira_color_config_preset(kira_color_config_t *cfg, kira_color_preset_t preset);

void kira_color_init(kira_color_pipeline_t *pipe);
void kira_color_init_config(kira_color_pipeline_t *pipe, const kira_color_config_t *cfg);
void kira_color_init_preset(kira_color_pipeline_t *pipe, kira_color_preset_t preset);

void kira_color_set_config(kira_color_pipeline_t *pipe, const kira_color_config_t *cfg);
void kira_color_set_night_light(kira_color_pipeline_t *pipe, bool enabled, uint32_t kelvin);
void kira_color_set_brightness_contrast(kira_color_pipeline_t *pipe,
                                        int16_t brightness,
                                        uint16_t contrast_q8);
void kira_color_set_tonemap(kira_color_pipeline_t *pipe,
                            kira_tonemap_mode_t mode,
                            uint16_t exposure_q8,
                            uint16_t white_point_q8);

/* Explicitly rebuilds lut_r/lut_g/lut_b and refreshes is_identity. */
void kira_color_rebuild_luts(kira_color_pipeline_t *pipe);

/* =========================================================================
 * Fast ARGB32 Pixel, Scanline & Dirty-Rect Transforms
 * ========================================================================= */

/* Transforms a single ARGB32 (0xAARRGGBB) pixel through the compiled LUTs. */
uint32_t kira_color_apply_pixel(const kira_color_pipeline_t *pipe, uint32_t argb);

/*
 * Fast in-place ARGB32 (0xAARRGGBB) scanline transform.
 * Performs O(1) early exit when pipe->is_identity is true.
 */
void kira_color_apply_scanline(const kira_color_pipeline_t *pipe,
                               uint32_t *pixels,
                               size_t count);

/* Out-of-place ARGB32 scanline transform (src and dst may alias). */
void kira_color_apply_scanline_copy(const kira_color_pipeline_t *pipe,
                                    const uint32_t *src,
                                    uint32_t *dst,
                                    size_t count);

/*
 * In-place ARGB32 transform over a rectangular region of a framebuffer
 * with row stride `stride_px` (in pixels).
 */
void kira_color_apply_rect(const kira_color_pipeline_t *pipe,
                           uint32_t *framebuffer,
                           uint32_t stride_px,
                           uint32_t x,
                           uint32_t y,
                           uint32_t width,
                           uint32_t height);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_COLOR_H */
