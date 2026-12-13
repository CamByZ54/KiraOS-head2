#ifndef KIRA_FSR_UPSCALE_H
#define KIRA_FSR_UPSCALE_H

/*
 * KiraOS v2.9.0 — FSR-Style Edge-Adaptive Spatial Upscaler & RCAS Kernel
 *
 * Pure C11 ARGB32 (0xAARRGGBB) gaming upscaling pipeline:
 *   1. Preset render-resolution calculator (`kira_fsr_calc_render_res`)
 *      supporting ULTRA_QUALITY (1.3x), QUALITY (1.5x), BALANCED (1.7x),
 *      and PERFORMANCE (2.0x) aligned to even pixel dimensions.
 *   2. Edge-Adaptive Catmull-Rom / bicubic-clamped anti-ringing spatial
 *      upscaler (`kira_fsr_upscale_argb32`) that steers directional filtering
 *      along local luminance gradients and strictly clamps every output
 *      channel to the local 2x2 neighborhood [min, max] to eliminate haloing.
 *   3. Robust Contrast-Adaptive Sharpening (`kira_fsr_rcas_argb32`) 5-tap
 *      cross filter with self-limiting negative lobe and noise suppression
 *      for sharpness in [0.0, 1.0].
 *
 * All public symbols are prefixed with `kira_fsr_` / `KIRA_FSR_` to avoid
 * collisions with `kira_blur`, `kira_color`, and `kira_gprof`.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FSR_VERSION           "2.9.0"
#define KIRA_FSR_MAX_DIM           16384U
#define KIRA_FSR_RCAS_LIMIT        0.1875f /* 0.25 - 1/16, AMD FSR RCAS limit */

#define KIRA_FSR_SCALE_ULTRA_QUALITY 1.3f
#define KIRA_FSR_SCALE_QUALITY       1.5f
#define KIRA_FSR_SCALE_BALANCED      1.7f
#define KIRA_FSR_SCALE_PERFORMANCE   2.0f

/* =========================================================================
 * ARGB32 Pixel Helpers (0xAARRGGBB)
 * ========================================================================= */

#define KIRA_FSR_ARGB32(a, r, g, b)                                            \
    ((((uint32_t)(a) & 0xFFU) << 24) |                                         \
     (((uint32_t)(r) & 0xFFU) << 16) |                                         \
     (((uint32_t)(g) & 0xFFU) <<  8) |                                         \
     (((uint32_t)(b) & 0xFFU)))

static inline uint8_t kira_fsr_argb32_a(uint32_t px) { return (uint8_t)((px >> 24) & 0xFFU); }
static inline uint8_t kira_fsr_argb32_r(uint32_t px) { return (uint8_t)((px >> 16) & 0xFFU); }
static inline uint8_t kira_fsr_argb32_g(uint32_t px) { return (uint8_t)((px >>  8) & 0xFFU); }
static inline uint8_t kira_fsr_argb32_b(uint32_t px) { return (uint8_t)( px        & 0xFFU); }

/* =========================================================================
 * Status Codes, Presets, and Telemetry
 * ========================================================================= */

typedef enum {
    KIRA_FSR_OK              =  0,
    KIRA_FSR_ERR_INVALID_ARG = -1,
    KIRA_FSR_ERR_RANGE       = -2,
    KIRA_FSR_ERR_NOMEM       = -3
} kira_fsr_status_t;

typedef enum {
    KIRA_FSR_PRESET_ULTRA_QUALITY = 0, /* 1.3x scale factor */
    KIRA_FSR_PRESET_QUALITY       = 1, /* 1.5x scale factor */
    KIRA_FSR_PRESET_BALANCED      = 2, /* 1.7x scale factor */
    KIRA_FSR_PRESET_PERFORMANCE   = 3  /* 2.0x scale factor */
} kira_fsr_preset_t;

typedef struct {
    uint32_t src_w;
    uint32_t src_h;
    uint32_t dst_w;
    uint32_t dst_h;
    uint64_t pixels_processed;
    uint64_t pixels_clamped;
    float    sharpness;
} kira_fsr_stats_t;

/* =========================================================================
 * Preset & Render-Resolution API
 * ========================================================================= */

/*
 * Returns the scale factor for a preset (1.3, 1.5, 1.7, 2.0),
 * or 0.0f if `preset` is invalid.
 */
float kira_fsr_preset_scale(kira_fsr_preset_t preset);

/*
 * Returns a human-readable string name for `preset`, or "UNKNOWN".
 */
const char *kira_fsr_preset_name(kira_fsr_preset_t preset);

/*
 * Computes the internal render resolution for a target display resolution
 * and quality preset, rounded and aligned to even dimensions (>= 2).
 */
kira_fsr_status_t kira_fsr_calc_render_res(uint32_t          display_w,
                                           uint32_t          display_h,
                                           kira_fsr_preset_t preset,
                                           uint32_t         *out_render_w,
                                           uint32_t         *out_render_h);

/* =========================================================================
 * Edge-Adaptive Spatial Upscaler (EASU-Style Catmull-Rom + 2x2 Clamp)
 * ========================================================================= */

/*
 * Upscales a tightly-packed ARGB32 frame from (src_w x src_h) to
 * (dst_w x dst_h) using edge-adaptive directional + Catmull-Rom bicubic
 * reconstruction with strict local 2x2 [min, max] anti-ringing clamping.
 * `src` and `dst` must not overlap.
 */
kira_fsr_status_t kira_fsr_upscale_argb32(const uint32_t *src,
                                          uint32_t        src_w,
                                          uint32_t        src_h,
                                          uint32_t       *dst,
                                          uint32_t        dst_w,
                                          uint32_t        dst_h);

/*
 * Extended upscaler supporting custom row strides (in pixels; 0 means
 * tightly packed) and optional telemetry output (`out_stats`).
 */
kira_fsr_status_t kira_fsr_upscale_argb32_ex(const uint32_t   *src,
                                             uint32_t          src_w,
                                             uint32_t          src_h,
                                             uint32_t          src_stride,
                                             uint32_t         *dst,
                                             uint32_t          dst_w,
                                             uint32_t          dst_h,
                                             uint32_t          dst_stride,
                                             kira_fsr_stats_t *out_stats);

/* =========================================================================
 * Robust Contrast-Adaptive Sharpening (RCAS 5-Tap Cross Filter)
 * ========================================================================= */

/*
 * Applies a 5-tap cross RCAS sharpening pass to an ARGB32 frame (w x h).
 * `sharpness` must be in [0.0f, 1.0f]:
 *   - 0.0f: exact identity pass-through
 *   - 1.0f: maximum contrast-adaptive sharpening (self-limited to avoid clipping)
 * Preserves the source alpha channel verbatim. Supports both out-of-place
 * (zero allocation) and in-place (`src == dst`) execution.
 */
kira_fsr_status_t kira_fsr_rcas_argb32(const uint32_t *src,
                                       uint32_t       *dst,
                                       uint32_t        w,
                                       uint32_t        h,
                                       float           sharpness);

/*
 * Combined FSR pipeline: edge-adaptive spatial upscale followed by in-place
 * RCAS sharpening when `sharpness > 0.0f`.
 */
kira_fsr_status_t kira_fsr_pipeline_argb32(const uint32_t   *src,
                                           uint32_t          src_w,
                                           uint32_t          src_h,
                                           uint32_t         *dst,
                                           uint32_t          dst_w,
                                           uint32_t          dst_h,
                                           float             sharpness,
                                           kira_fsr_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FSR_UPSCALE_H */
