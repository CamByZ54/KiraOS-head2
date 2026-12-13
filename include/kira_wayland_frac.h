#ifndef KIRA_WAYLAND_FRAC_H
#define KIRA_WAYLAND_FRAC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.9.0 Wayland wp_fractional_scale_v1 & wp_viewporter
 * Sub-Pixel HiDPI Scaling Engine
 *
 * Pure C11, 100% self-contained, zero external dependencies (no -lm required).
 * All public symbols are prefixed with kira_frac_ / KIRA_FRAC_.
 *
 * Implements:
 *   - wp_fractional_scale_v1 exact 1/120th scale arithmetic (120 = 1.0x,
 *     150 = 1.25x, 180 = 1.5x, 210 = 1.75x, 240 = 2.0x, etc.)
 *   - Seam-free round-half-up size conversion: (val * scale_120 + 60) / 120
 *   - Edge-snapped rectangle transform: x1 = round(x*s), x2 = round((x+w)*s),
 *     w = x2 - x1, guaranteeing ZERO 1-pixel gaps or overlaps between
 *     adjacent tiled windows at every fractional scale
 *   - wp_viewporter 24.8 wl_fixed_t source crop & logical destination
 *     validation and normalized UV texture coordinate generation
 *   - Double-buffered surface protocol state machine (preferred_scale,
 *     set_source, set_destination, commit) and multi-output scale selection
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Wayland wp_fractional_scale_v1 fixed denominator */
#define KIRA_FRAC_SCALE_DENOM   120U
#define KIRA_FRAC_SCALE_HALF    60U

/* Common fractional scale presets (scale_120 = scale * 120) */
#define KIRA_FRAC_SCALE_100     120U  /* 1.00x */
#define KIRA_FRAC_SCALE_125     150U  /* 1.25x */
#define KIRA_FRAC_SCALE_150     180U  /* 1.50x */
#define KIRA_FRAC_SCALE_175     210U  /* 1.75x */
#define KIRA_FRAC_SCALE_200     240U  /* 2.00x */
#define KIRA_FRAC_SCALE_225     270U  /* 2.25x */
#define KIRA_FRAC_SCALE_250     300U  /* 2.50x */
#define KIRA_FRAC_SCALE_300     360U  /* 3.00x */
#define KIRA_FRAC_SCALE_400     480U  /* 4.00x */

/* Valid range for scale_120 (must be > 0 per wp_fractional_scale_v1) */
#define KIRA_FRAC_SCALE_MIN     1U
#define KIRA_FRAC_SCALE_MAX     12000U /* 100.0x upper safety bound */

/* Wayland 24.8 signed fixed-point (wl_fixed_t) constants */
#define KIRA_FRAC_FIXED_SHIFT   8
#define KIRA_FRAC_FIXED_ONE     (1 << KIRA_FRAC_FIXED_SHIFT)
#define KIRA_FRAC_FIXED_MASK    (KIRA_FRAC_FIXED_ONE - 1)
#define KIRA_FRAC_FIXED_UNSET   (-KIRA_FRAC_FIXED_ONE) /* -1.0 in 24.8 fixed */
#define KIRA_FRAC_DST_UNSET     (-1)

typedef int32_t kira_frac_fixed_t;

/* Return status codes (aligned with wp_viewporter & wp_fractional_scale_v1 errors) */
typedef enum {
    KIRA_FRAC_OK                 =  0,
    KIRA_FRAC_ERR_INVALID_ARG    = -1,
    KIRA_FRAC_ERR_INVALID_SCALE  = -2,
    KIRA_FRAC_ERR_BAD_VALUE      = -3, /* wp_viewport::error::bad_value       */
    KIRA_FRAC_ERR_BAD_SIZE       = -4, /* wp_viewport::error::bad_size        */
    KIRA_FRAC_ERR_OUT_OF_BUFFER  = -5, /* wp_viewport::error::out_of_buffer   */
    KIRA_FRAC_ERR_OVERFLOW       = -6,
    KIRA_FRAC_ERR_NO_SURFACE     = -7, /* wp_viewport::error::no_surface      */
    KIRA_FRAC_ERR_ALREADY_EXISTS = -8  /* fractional_scale / viewport exists  */
} kira_frac_status_t;

/* 2D integer rectangle (logical or physical pixel space) */
typedef struct kira_frac_rect {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_frac_rect_t;

/* 2D sub-pixel point (logical or physical coordinate space) */
typedef struct kira_frac_point {
    double x;
    double y;
} kira_frac_point_t;

/* Output descriptor for multi-monitor preferred_scale resolution */
typedef struct kira_frac_output {
    uint32_t         output_id;
    kira_frac_rect_t logical_bounds;
    uint32_t         scale_120;
} kira_frac_output_t;

/* Normalized UV crop & destination scale transform produced by wp_viewporter */
typedef struct kira_frac_uv {
    double  u0;         /* Normalized left texture coord   [0.0, 1.0] */
    double  v0;         /* Normalized top texture coord    [0.0, 1.0] */
    double  u1;         /* Normalized right texture coord  [0.0, 1.0] */
    double  v1;         /* Normalized bottom texture coord [0.0, 1.0] */
    int32_t dst_w;      /* Resolved logical surface width  (pixels)   */
    int32_t dst_h;      /* Resolved logical surface height (pixels)   */
    double  scale_x;    /* Horizontal ratio: dst_w / src_w            */
    double  scale_y;    /* Vertical ratio:   dst_h / src_h            */
    bool    is_cropped; /* True if source rect is a proper sub-region */
    bool    is_scaled;  /* True if dst size differs from source size  */
} kira_frac_uv_t;

/* wp_viewport pending / committed parameter block */
typedef struct kira_frac_viewport_state {
    kira_frac_fixed_t src_x_f24;
    kira_frac_fixed_t src_y_f24;
    kira_frac_fixed_t src_w_f24;
    kira_frac_fixed_t src_h_f24;
    int32_t           dst_w;
    int32_t           dst_h;
    bool              has_source;
    bool              has_destination;
} kira_frac_viewport_state_t;

/* Combined wp_fractional_scale_v1 + wp_viewport surface state */
typedef struct kira_frac_surface {
    uint32_t                   surface_id;
    bool                       fractional_scale_bound;
    bool                       viewport_bound;
    uint32_t                   preferred_scale_120;
    uint32_t                   last_sent_scale_120;
    int32_t                    buffer_scale;
    int32_t                    buffer_w;
    int32_t                    buffer_h;
    kira_frac_viewport_state_t pending_vp;
    kira_frac_viewport_state_t current_vp;
    kira_frac_uv_t             current_uv;
    uint64_t                   commit_count;
} kira_frac_surface_t;

/* -------------------------------------------------------------------------
 * 24.8 wl_fixed_t conversion helpers
 * ------------------------------------------------------------------------- */
kira_frac_fixed_t kira_frac_fixed_from_int(int32_t value);
kira_frac_fixed_t kira_frac_fixed_from_double(double value);
double            kira_frac_fixed_to_double(kira_frac_fixed_t fixed_val);
int32_t           kira_frac_fixed_to_int(kira_frac_fixed_t fixed_val);

/* -------------------------------------------------------------------------
 * wp_fractional_scale_v1 1/120th scale arithmetic
 * ------------------------------------------------------------------------- */
bool     kira_frac_scale_is_valid(uint32_t scale_120);
uint32_t kira_frac_scale_from_double(double scale);
double   kira_frac_scale_to_double(uint32_t scale_120);
int32_t  kira_frac_scale_ceil_int(uint32_t scale_120);

/*
 * Seam-free round-half-up size transform:
 *   phys = (logical * scale_120 + 60) / 120
 */
kira_frac_status_t kira_frac_logical_to_phys_size(int32_t logical_w,
                                                  int32_t logical_h,
                                                  uint32_t scale_120,
                                                  int32_t *phys_w,
                                                  int32_t *phys_h);

/*
 * Inverse physical-to-logical size transform (round-half-up):
 *   logical = (phys * 120 + scale_120 / 2) / scale_120
 */
kira_frac_status_t kira_frac_phys_to_logical_size(int32_t phys_w,
                                                  int32_t phys_h,
                                                  uint32_t scale_120,
                                                  int32_t *logical_w,
                                                  int32_t *logical_h);

/*
 * Edge-snapped rectangle transform:
 *   x1 = round(rect.x * s), x2 = round((rect.x + rect.w) * s), phys.w = x2 - x1
 *   y1 = round(rect.y * s), y2 = round((rect.y + rect.h) * s), phys.h = y2 - y1
 *
 * Guarantees ZERO 1-pixel gaps or overlaps between adjacent tiled windows
 * across all positive, zero, and negative coordinates.
 */
kira_frac_status_t kira_frac_logical_rect_to_phys(kira_frac_rect_t rect,
                                                  uint32_t scale_120,
                                                  kira_frac_rect_t *phys_rect);

/* Sub-pixel pointer/cursor coordinate transforms */
kira_frac_status_t kira_frac_logical_point_to_phys(kira_frac_point_t logical_pt,
                                                   uint32_t scale_120,
                                                   kira_frac_point_t *phys_pt);

kira_frac_status_t kira_frac_phys_point_to_logical(kira_frac_point_t phys_pt,
                                                   uint32_t scale_120,
                                                   kira_frac_point_t *logical_pt);

/* -------------------------------------------------------------------------
 * wp_viewporter validation & UV crop/scale computation
 * ------------------------------------------------------------------------- */
/*
 * Validates wp_viewport source (24.8 fixed-point) and destination (integer)
 * against buffer dimensions (buf_w x buf_h) per Wayland viewporter.xml and
 * computes normalized [0.0, 1.0] UV coordinates and effective surface size.
 *
 * Unset sentinels:
 *   - source unset:      all four src_*_f24 == KIRA_FRAC_FIXED_UNSET (-256)
 *   - destination unset: dst_w == -1 && dst_h == -1
 */
kira_frac_status_t kira_frac_apply_viewport(int32_t buf_w,
                                            int32_t buf_h,
                                            kira_frac_fixed_t src_x_f24,
                                            kira_frac_fixed_t src_y_f24,
                                            kira_frac_fixed_t src_w_f24,
                                            kira_frac_fixed_t src_h_f24,
                                            int32_t dst_w,
                                            int32_t dst_h,
                                            kira_frac_uv_t *out_uv);

/* -------------------------------------------------------------------------
 * Double-buffered surface protocol state machine & multi-output resolution
 * ------------------------------------------------------------------------- */
kira_frac_status_t kira_frac_surface_init(kira_frac_surface_t *surface,
                                          uint32_t surface_id);

kira_frac_status_t kira_frac_surface_bind_fractional_scale(kira_frac_surface_t *surface);
kira_frac_status_t kira_frac_surface_bind_viewport(kira_frac_surface_t *surface);

kira_frac_status_t kira_frac_surface_set_preferred_scale(kira_frac_surface_t *surface,
                                                         uint32_t scale_120,
                                                         bool *out_should_emit);

kira_frac_status_t kira_frac_surface_set_buffer(kira_frac_surface_t *surface,
                                                int32_t buf_w,
                                                int32_t buf_h,
                                                int32_t buffer_scale);

kira_frac_status_t kira_frac_surface_set_source(kira_frac_surface_t *surface,
                                                kira_frac_fixed_t src_x_f24,
                                                kira_frac_fixed_t src_y_f24,
                                                kira_frac_fixed_t src_w_f24,
                                                kira_frac_fixed_t src_h_f24);

kira_frac_status_t kira_frac_surface_set_destination(kira_frac_surface_t *surface,
                                                     int32_t dst_w,
                                                     int32_t dst_h);

kira_frac_status_t kira_frac_surface_commit(kira_frac_surface_t *surface,
                                            kira_frac_uv_t *out_uv);

/*
 * Selects the highest scale_120 among all outputs overlapping `surface_bounds`.
 * If no output overlaps, falls back to KIRA_FRAC_SCALE_100 (120).
 */
uint32_t kira_frac_select_output_scale(kira_frac_rect_t surface_bounds,
                                       const kira_frac_output_t *outputs,
                                       size_t output_count);

/* -------------------------------------------------------------------------
 * RFC-W26-T2 Q6a: 60%-Area Multi-Monitor DPI Hysteresis
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t output_id;
    uint32_t scale_120;
    uint32_t overlap_pct;
    bool     pointer_inside;
} kira_frac_output_cand_t;

/*
 * Selects output scale with 60%-area hysteresis to prevent 50/50 boundary
 * oscillation across multi-monitor transitions:
 *   - Finds the best non-current candidate with the highest overlap_pct.
 *   - Switches to that candidate ONLY if overlap_pct >= 60u OR
 *     (pointer_inside && overlap_pct > 50u).
 *   - Otherwise stays on cur_output_id / cur_scale_120.
 *   - Handles NULL/0 candidates gracefully by returning cur_scale_120.
 */
uint32_t kira_frac_select_output_scale_hysteresis(
    uint32_t cur_output_id,
    uint32_t cur_scale_120,
    const kira_frac_output_cand_t *cands,
    size_t cand_count,
    uint32_t *out_output_id);

/* -------------------------------------------------------------------------
 * RFC-W13 wp_viewporter (24.8) -> DRM plane (16.16) source rect bridge
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t src_x_16_16;
    uint32_t src_y_16_16;
    uint32_t src_w_16_16;
    uint32_t src_h_16_16;
} kira_frac_drm_src_t;

int kira_frac_uv_to_drm_src_rect(const kira_frac_uv_t *uv,
                                 uint32_t buf_w, uint32_t buf_h,
                                 kira_frac_drm_src_t *out);

/* -------------------------------------------------------------------------
 * RFC-W25-T2 Z6 zero-blur integer scaling blit filter selection
 * ------------------------------------------------------------------------- */
typedef enum kira_frac_filter_t {
    KIRA_FRAC_FILTER_NEAREST = 0,
    KIRA_FRAC_FILTER_LINEAR  = 1
} kira_frac_filter_t;

/*
 * Selects the blit sampling filter for a surface:
 *   - KIRA_FRAC_FILTER_NEAREST when scale_120 > 0, scale_120 is an exact
 *     integer multiple of 120 (1.0x, 2.0x, 3.0x, ...), and !is_scaled
 *   - KIRA_FRAC_FILTER_LINEAR otherwise (fractional scales, viewport-scaled
 *     buffers, or invalid zero scale)
 */
kira_frac_filter_t kira_frac_select_blit_filter(uint32_t scale_120,
                                                bool is_scaled);

const char *kira_frac_filter_name(kira_frac_filter_t f);

int kira_frac_filter_selftest(void);

/* Diagnostic helper */
const char *kira_frac_status_str(kira_frac_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_FRAC_H */
