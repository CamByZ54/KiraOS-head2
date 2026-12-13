#ifndef KIRA_CLIP_DAMAGE_H
#define KIRA_CLIP_DAMAGE_H

/*
 * Kira-ClipDamage & Kira-SurfaceScaler:
 * Compositor Damage Coalescing, Opaque Occlusion Culling, Rational 1/120
 * Fractional Scaling Policy, Overflow-Safe Blit Validation, and GPU Frame
 * Budget Governor.
 *
 * Pure ISO C11, zero static mutable globals (0 B .bss), zero heap allocations,
 * stack-safe (<= 4 KiB) structs.
 *
 * Provides:
 *   - Overflow-safe 64-bit viewport clamping of signed 32-bit damage rectangles
 *   - Disjoint damage region coalescing bounded to KIRA_CD_MAX_RECTS (16)
 *   - Exact higher-Z opaque surface occlusion subtraction (0-overdraw culling)
 *   - Exact bounding-box and dirty-pixel area queries
 *   - Built-in deterministic self-test (kira_clip_damage_selftest)
 *   - Kira-SurfaceScaler: 1/120 rational scale policy classification,
 *     overflow-proof blit bounds validation, and rolling GPU frame-time
 *     blur governor with hysteresis
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CD_MAX_RECTS 16U

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_cd_rect_t;

typedef struct {
    int32_t        viewport_w;
    int32_t        viewport_h;
    kira_cd_rect_t rects[KIRA_CD_MAX_RECTS];
    size_t         count;
    uint32_t       coalesce_merges;
    uint32_t       cull_splits;
} kira_cd_region_t;

typedef struct {
    kira_cd_rect_t rect;
    int32_t        z_order;
    uint32_t       surface_id;
    bool           opaque;
    bool           visible;
} kira_cd_surface_t;

/*
 * Initializes a clip-damage region for a viewport of (viewport_w, viewport_h).
 * Returns false if region is NULL or viewport dimensions are negative.
 */
bool kira_cd_init(kira_cd_region_t *region,
                  int32_t viewport_w,
                  int32_t viewport_h);

/*
 * Clamps rect to the region viewport using overflow-safe 64-bit arithmetic,
 * inserts it into the disjoint damage set, and coalesces overlapping/adjacent
 * rectangles (with minimum-waste reduction if count exceeds KIRA_CD_MAX_RECTS).
 * Returns false if region is NULL or the clamped rectangle is empty.
 */
bool kira_cd_add_damage(kira_cd_region_t *region, kira_cd_rect_t rect);

/*
 * Subtracts all visible opaque surfaces with z_order > target_z_order from
 * the damage rectangles in region so zero overdraw occurs on occluded pixels.
 * Transparent (opaque == false), hidden (visible == false), and lower/equal-Z
 * surfaces do not occlude.
 * Returns the remaining damage rectangle count in region (0 if fully occluded).
 */
size_t kira_cd_cull_occluded(kira_cd_region_t *region,
                             int32_t target_z_order,
                             const kira_cd_surface_t *surfaces,
                             size_t surface_count);

/*
 * Returns the tight axis-aligned bounding box enclosing all active damage
 * rectangles in region, or {0, 0, 0, 0} if region is NULL or empty.
 */
kira_cd_rect_t kira_cd_bounding_box(const kira_cd_region_t *region);

/*
 * Returns the total dirty pixel area across all disjoint damage rectangles
 * in region, or 0 if region is NULL or empty.
 */
uint64_t kira_cd_dirty_area_px(const kira_cd_region_t *region);

/*
 * Runs deterministic built-in verification of clamping, coalescing,
 * opaque occlusion culling, non-occluding surfaces, and area/bounds queries.
 * Returns 0 on success, negative error code on failure.
 */
int kira_clip_damage_selftest(void);

/* =========================================================================
 * Kira-SurfaceScaler API
 * ========================================================================= */

#define KIRA_SCALE_DENOM_120            120U
#define KIRA_GPU_BUDGET_WINDOW          8U
#define KIRA_GPU_BLUR_DISABLE_US        8000U
#define KIRA_GPU_BLUR_REENABLE_US       6000U
#define KIRA_GPU_BLUR_HYSTERESIS_FRAMES 4U

typedef enum {
    KIRA_SCALE_NATIVE_FRAC_120 = 0,
    KIRA_SCALE_LEGACY_SHARP_UP = 1,
    KIRA_SCALE_INTEGER_2X_FAST = 2
} kira_scale_policy_t;

typedef struct {
    uint32_t samples_us[KIRA_GPU_BUDGET_WINDOW];
    uint32_t sample_count;
    uint32_t cursor;
    uint32_t rolling_avg_us;
    uint32_t below_threshold_streak;
    bool     blur_enabled;
    bool     initialized;
} kira_gpu_budget_t;

/*
 * Classifies the compositor surface scaling policy using exact 1/120 rational
 * output scales without floating-point drift:
 *   - Exact integer multiples of 120 (e.g., 120 = 1x, 240 = 2x, 360 = 3x)
 *     select KIRA_SCALE_INTEGER_2X_FAST.
 *   - Non-integer fractional scales (e.g., 150 = 1.25x, 180 = 1.5x) select
 *     KIRA_SCALE_NATIVE_FRAC_120 when the client is fractional-scale aware
 *     and the GPU is not a legacy backend, or KIRA_SCALE_LEGACY_SHARP_UP
 *     otherwise.
 */
kira_scale_policy_t kira_surface_classify_scale(uint32_t output_scale_120,
                                                bool client_frac_aware,
                                                bool legacy_gpu);

/*
 * Converts a logical pixel dimension to physical pixels using exact integer
 * 1/120 rational arithmetic with half-up rounding and uint32_t saturation.
 * Returns 0 if logical_px is 0. Treats output_scale_120 == 0 as 120 (1.0x).
 */
uint32_t kira_surface_scale_dim_120(uint32_t logical_px,
                                    uint32_t output_scale_120);

/*
 * Validates surface buffer geometry and dirty-rectangle blit bounds using
 * overflow-proof size_t arithmetic. Rejects zero/negative/wrapping strides
 * (> PTRDIFF_MAX), stride < width * bpp, stride * height > buf_size, and
 * negative or out-of-bounds dirty rectangles.
 */
bool kira_surface_validate_blit_bounds(uint32_t width,
                                       uint32_t height,
                                       uint32_t bpp,
                                       size_t stride,
                                       size_t buf_size,
                                       int32_t rx,
                                       int32_t ry,
                                       int32_t rw,
                                       int32_t rh);

/*
 * Initializes a rolling GPU frame-time budget governor with blur enabled.
 */
void kira_surface_gpu_budget_init(kira_gpu_budget_t *b);

/*
 * Steps the rolling GPU frame-time governor with the latest frame time in
 * microseconds. Automatically disables multi-pass blur (blur_enabled = false)
 * on Intel Haswell crocus GPUs, when Fast Graphics mode is forced, or when
 * the rolling average GPU frame time exceeds 8000 us. Requires sustained
 * rolling frame times <= 6000 us for KIRA_GPU_BLUR_HYSTERESIS_FRAMES
 * consecutive frames before re-enabling blur.
 * Returns the updated blur_enabled state (false if b is NULL).
 */
bool kira_surface_gpu_budget_step(kira_gpu_budget_t *b,
                                  uint32_t frame_us,
                                  bool is_legacy_haswell,
                                  bool fast_graphics_forced);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CLIP_DAMAGE_H */
