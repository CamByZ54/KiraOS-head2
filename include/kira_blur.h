#ifndef KIRA_BLUR_H
#define KIRA_BLUR_H

/*
 * KiraOS v2.0.0 — Fast Integer Separable ARGB32 Glass Blur Engine
 *
 * Pure C11, 100% self-contained (zero external libraries, zero -lm dependency).
 * Provides:
 *   - O(1)-per-pixel sliding-window separable horizontal + vertical box blur
 *     with exact fixed-point reciprocal division (no division in inner loops)
 *   - Row-major vertical pass for unit-stride sequential cache locality
 *   - Multi-pass box blur approximating Gaussian (including integer Kovesi
 *     sigma-to-box-radii decomposition without floating-point sqrt)
 *   - Arbitrary clipped sub-rectangle blurring on ARGB32 framebuffers with
 *     custom row strides, clamp-to-region or framebuffer-halo edge sampling,
 *     and optional alpha preservation
 *   - Reusable scratch workspace for zero-allocation per-frame compositing
 *   - Frosted glassmorphic blur + integer tint/border overlay helper
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_thermal_router.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_BLUR_VERSION        "2.0.0"
#define KIRA_BLUR_MAX_RADIUS     256
#define KIRA_BLUR_MAX_PASSES     8
#define KIRA_BLUR_DEFAULT_PASSES 3

/* =========================================================================
 * ARGB32 Pixel Helpers (0xAARRGGBB)
 * ========================================================================= */

#define KIRA_ARGB32(a, r, g, b)                                                \
    ((((uint32_t)(a) & 0xFFU) << 24) |                                         \
     (((uint32_t)(r) & 0xFFU) << 16) |                                         \
     (((uint32_t)(g) & 0xFFU) <<  8) |                                         \
     (((uint32_t)(b) & 0xFFU)))

static inline uint8_t kira_argb32_a(uint32_t px) { return (uint8_t)((px >> 24) & 0xFFU); }
static inline uint8_t kira_argb32_r(uint32_t px) { return (uint8_t)((px >> 16) & 0xFFU); }
static inline uint8_t kira_argb32_g(uint32_t px) { return (uint8_t)((px >>  8) & 0xFFU); }
static inline uint8_t kira_argb32_b(uint32_t px) { return (uint8_t)( px        & 0xFFU); }

/* =========================================================================
 * Status, Enums, and Data Structures
 * ========================================================================= */

typedef enum {
    KIRA_BLUR_OK              =  0,
    KIRA_BLUR_ERR_INVALID_ARG = -1,
    KIRA_BLUR_ERR_RANGE       = -2,
    KIRA_BLUR_ERR_NOMEM       = -3
} kira_blur_status_t;

typedef enum {
    /* Repeat border pixels of the clipped blur region (self-contained). */
    KIRA_BLUR_EDGE_CLAMP     = 0,
    /* Sample surrounding framebuffer pixels as a halo, writing back only the region. */
    KIRA_BLUR_EDGE_SAMPLE_FB = 1
} kira_blur_edge_t;

typedef struct {
    uint32_t *pixels; /* ARGB32 framebuffer memory */
    int32_t   width;  /* Width in pixels (> 0) */
    int32_t   height; /* Height in pixels (> 0) */
    int32_t   stride; /* Row stride in pixels (>= width; 0 means width) */
} kira_blur_fb_t;

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_blur_rect_t;

typedef struct {
    int32_t          radius;         /* Box radius in pixels [0..KIRA_BLUR_MAX_RADIUS] */
    int32_t          passes;         /* Number of H+V passes [0..KIRA_BLUR_MAX_PASSES] */
    kira_blur_edge_t edge_mode;      /* Boundary handling mode */
    bool             preserve_alpha; /* Keep original destination alpha unchanged */
} kira_blur_params_t;

typedef struct {
    kira_blur_params_t blur;        /* Underlying blur configuration */
    uint32_t           tint_argb;   /* Frosted glass tint overlay (A = opacity 0..255) */
    uint32_t           border_argb; /* Optional 1px inner border highlight (A = 0 disables) */
} kira_blur_glass_params_t;

typedef struct {
    uint32_t *buf_a;      /* Ping-pong buffer A (pixel_cap elements) */
    uint32_t *buf_b;      /* Ping-pong buffer B (pixel_cap elements) */
    uint32_t *col_sums;   /* 4 * width_cap running column sums for vertical pass */
    size_t    pixel_cap;  /* Allocated pixel capacity per ping-pong buffer */
    size_t    width_cap;  /* Allocated width capacity for col_sums */
} kira_blur_scratch_t;

/* =========================================================================
 * Utility & Workspace Functions
 * ========================================================================= */

const char        *kira_blur_status_str(kira_blur_status_t status);
kira_blur_params_t kira_blur_params_default(int32_t radius);

/*
 * Clips `region` against [0, fb_width) x [0, fb_height) using 64-bit bounds
 * arithmetic to prevent signed integer overflow.
 * Returns true if the clipped rectangle is non-empty, false otherwise.
 */
bool kira_blur_clip_rect(kira_blur_rect_t  region,
                         int32_t           fb_width,
                         int32_t           fb_height,
                         kira_blur_rect_t *out_clipped);

void               kira_blur_scratch_init(kira_blur_scratch_t *scratch);
void               kira_blur_scratch_free(kira_blur_scratch_t *scratch);
kira_blur_status_t kira_blur_scratch_reserve(kira_blur_scratch_t *scratch,
                                             int32_t              width,
                                             int32_t              height);

/*
 * Pure-integer Kovesi decomposition of a Gaussian sigma (fixed-point Q12.4,
 * i.e. sigma_x16 = round(sigma * 16)) into `passes` box-blur radii.
 */
kira_blur_status_t kira_blur_gaussian_radii(int32_t  sigma_x16,
                                            int32_t  passes,
                                            int32_t *out_radii);

/* =========================================================================
 * Core Blur & Glassmorphic Rendering API
 * ========================================================================= */

/*
 * Blurs an arbitrary clipped sub-rectangle of `fb` in-place using `passes`
 * iterations of separable O(1)-per-pixel box blur with radius `radius`
 * (clamp-to-region edge mode, blurring all 4 ARGB channels).
 * Out-of-bounds or empty regions are clean no-ops returning KIRA_BLUR_OK.
 */
kira_blur_status_t kira_blur_region(kira_blur_fb_t  *fb,
                                    kira_blur_rect_t region,
                                    int32_t          radius,
                                    int32_t          passes);

/*
 * Extended region blur supporting edge sampling mode, alpha preservation,
 * and an optional reusable scratch workspace (pass NULL for auto-allocation).
 */
kira_blur_status_t kira_blur_region_ex(kira_blur_fb_t           *fb,
                                       kira_blur_rect_t          region,
                                       const kira_blur_params_t *params,
                                       kira_blur_scratch_t      *scratch);

/*
 * Multi-pass region blur with distinct per-pass radii (e.g., from
 * kira_blur_gaussian_radii).
 */
kira_blur_status_t kira_blur_region_radii(kira_blur_fb_t      *fb,
                                          kira_blur_rect_t     region,
                                          const int32_t       *radii,
                                          int32_t              passes,
                                          kira_blur_edge_t     edge_mode,
                                          bool                 preserve_alpha,
                                          kira_blur_scratch_t *scratch);

/*
 * Frosted glass panel effect: blurs `region` and composites `params->tint_argb`
 * plus an optional 1px inner highlight `params->border_argb` using exact
 * integer blending.
 */
kira_blur_status_t kira_blur_glass_region(kira_blur_fb_t                 *fb,
                                          kira_blur_rect_t                region,
                                          const kira_blur_glass_params_t *params,
                                          kira_blur_scratch_t            *scratch);

/* =========================================================================
 * Surface Blur Skip Policy & Integer 4x4 Mip WCAG Contrast Solver
 * (RFC-W20-T2-A + RFC-W21-T2-B)
 * ========================================================================= */

typedef struct {
    bool     is_occluded;
    bool     is_secure_surface;
    bool     is_idle;
    uint32_t solid_fallback_argb;
} kira_blur_surface_policy_t;

typedef struct {
    uint8_t  bg_luma_u8;
    uint32_t adjusted_tint_argb;
    uint16_t contrast_x10;
    bool     met_wcag_aa;
} kira_blur_luma_result_t;

/*
 * Returns true (skipping blur pass and writing solid_fallback_argb to
 * *out_solid_argb when non-NULL) if the surface is occluded or marked secure.
 */
bool kira_blur_should_skip_pass(const kira_blur_surface_policy_t *pol,
                                uint32_t                         *out_solid_argb);

/*
 * Performs a fast 4x4 grid downsample of the clipped region [x, y, w, h) to
 * compute linear-approx relative luminance (bg_luma_u8), then steps the tint
 * alpha upward from base_tint_argb until the integer WCAG contrast ratio
 * against fg_argb reaches contrast_x10 >= 45 (>= 4.5:1) or alpha hits 255.
 * Returns KIRA_BLUR_OK (0) on success, or negative kira_blur_status_t on error.
 */
int kira_blur_solve_wcag_tint(const uint32_t          *fb_argb,
                              uint32_t                 fb_w,
                              uint32_t                 fb_h,
                              uint32_t                 x,
                              uint32_t                 y,
                              uint32_t                 w,
                              uint32_t                 h,
                              uint32_t                 base_tint_argb,
                              uint32_t                 fg_argb,
                              kira_blur_luma_result_t *out);

/* =========================================================================
 * Z6 KiraSpatialGlass — Opaque Mode & Dual-Kawase Planner (RFC-W25-T2)
 * ========================================================================= */

typedef struct kira_blur_kawase_plan_t {
    uint32_t passes;
    uint32_t downsample_factor;
    uint32_t radius_px;
    bool     opaque_bypass;
    uint16_t contrast_x10;
} kira_blur_kawase_plan_t;

/*
 * Returns true if opaque glass mode is active (either explicitly enabled via
 * kira_blur_set_opaque_mode() or via the KIRA_GLASS_OPAQUE environment
 * variable). When active, Gaussian/Kawase blur is bypassed in favor of a
 * WCAG-verified opaque tint.
 */
bool kira_blur_is_opaque_mode(void);

/*
 * Explicitly overrides opaque glass mode for the current process.
 */
void kira_blur_set_opaque_mode(bool enabled);

/*
 * K6 Thermal Blur-Shedding (RFC-W27-T2):
 * Returns true if manual opaque mode is enabled OR if `shm` is non-NULL and
 * its thermal sustain_state requires shedding blur (SERIOUS or CRITICAL).
 * Returns false otherwise (NOMINAL or FAIR when not manually opaque).
 */
bool kira_blur_effective_opaque(const kira_thermal_shm_t *shm);

/*
 * Plans a Dual-Kawase blur pyramid for `radius_px` and verifies WCAG AA
 * contrast (contrast_x10 >= 45) via kira_blur_solve_wcag_tint using only
 * caller-supplied bg_rgb/fg_rgb (zero CPU glReadPixels). When `opaque_mode`
 * or global opaque mode is enabled, sets opaque_bypass = true with passes = 0
 * and downsample_factor = 1.
 * Returns KIRA_BLUR_OK (0) on success, or negative kira_blur_status_t on error.
 */
int kira_blur_plan_kawase(uint32_t                 radius_px,
                          bool                     opaque_mode,
                          uint32_t                 bg_rgb,
                          uint32_t                 fg_rgb,
                          kira_blur_kawase_plan_t *out);

/*
 * Self-test for Z6 KiraSpatialGlass (opaque mode toggle, Dual-Kawase planning,
 * WCAG AA >= 4.5:1 guarantee, and opaque glass region bypass).
 * Returns KIRA_BLUR_OK (0) on success, or negative kira_blur_status_t on failure.
 */
int kira_blur_spatial_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BLUR_H */
