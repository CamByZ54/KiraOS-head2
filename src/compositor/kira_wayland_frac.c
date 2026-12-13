#include "kira_wayland_frac.h"

#include <limits.h>
#include <math.h>
#include <string.h>

/*
 * Exact floor((val * scale_120 + 60) / 120) in 64-bit integer arithmetic.
 *
 * For non-negative coordinates (val >= 0), this equals:
 *   (val * scale_120 + 60) / 120
 * For negative coordinates, Euclidean floor division keeps rounding
 * translation-consistent and monotonically non-decreasing so adjacent edges
 * always snap to the exact same physical pixel boundary.
 */
static bool kira_frac_round_coord_i64(int64_t val,
                                      uint32_t scale_120,
                                      int32_t *out_phys) {
    int64_t s = (int64_t)scale_120;
    int64_t scaled = val * s;
    int64_t num = scaled + (int64_t)KIRA_FRAC_SCALE_HALF;
    int64_t res;

    if (num >= 0) {
        res = num / (int64_t)KIRA_FRAC_SCALE_DENOM;
    } else {
        /* Euclidean floor division for negative numerator */
        int64_t abs_num = -num;
        res = -((abs_num + (int64_t)(KIRA_FRAC_SCALE_DENOM - 1U)) /
                (int64_t)KIRA_FRAC_SCALE_DENOM);
    }

    if (res < (int64_t)INT32_MIN || res > (int64_t)INT32_MAX) {
        return false;
    }
    *out_phys = (int32_t)res;
    return true;
}

/* Check if two rectangles have a positive-area intersection */
static bool kira_frac_rects_overlap(kira_frac_rect_t a, kira_frac_rect_t b) {
    if (a.w <= 0 || a.h <= 0 || b.w <= 0 || b.h <= 0) {
        return false;
    }
    int64_t ax1 = (int64_t)a.x;
    int64_t ay1 = (int64_t)a.y;
    int64_t ax2 = ax1 + (int64_t)a.w;
    int64_t ay2 = ay1 + (int64_t)a.h;

    int64_t bx1 = (int64_t)b.x;
    int64_t by1 = (int64_t)b.y;
    int64_t bx2 = bx1 + (int64_t)b.w;
    int64_t by2 = by1 + (int64_t)b.h;

    return (ax1 < bx2) && (ax2 > bx1) && (ay1 < by2) && (ay2 > by1);
}

/* -------------------------------------------------------------------------
 * 24.8 wl_fixed_t conversion helpers
 * ------------------------------------------------------------------------- */

kira_frac_fixed_t kira_frac_fixed_from_int(int32_t value) {
    int64_t scaled = (int64_t)value * (int64_t)KIRA_FRAC_FIXED_ONE;
    if (scaled > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    if (scaled < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    return (kira_frac_fixed_t)scaled;
}

kira_frac_fixed_t kira_frac_fixed_from_double(double value) {
    if (!isfinite(value)) {
        return 0;
    }
    double scaled = value * (double)KIRA_FRAC_FIXED_ONE;
    double rounded = (scaled >= 0.0) ? (scaled + 0.5) : (scaled - 0.5);
    if (rounded >= (double)INT32_MAX) {
        return INT32_MAX;
    }
    if (rounded <= (double)INT32_MIN) {
        return INT32_MIN;
    }
    return (kira_frac_fixed_t)(int64_t)rounded;
}

double kira_frac_fixed_to_double(kira_frac_fixed_t fixed_val) {
    return (double)fixed_val / (double)KIRA_FRAC_FIXED_ONE;
}

int32_t kira_frac_fixed_to_int(kira_frac_fixed_t fixed_val) {
    return fixed_val / KIRA_FRAC_FIXED_ONE;
}

/* -------------------------------------------------------------------------
 * wp_fractional_scale_v1 1/120th scale arithmetic
 * ------------------------------------------------------------------------- */

bool kira_frac_scale_is_valid(uint32_t scale_120) {
    return (scale_120 >= KIRA_FRAC_SCALE_MIN) &&
           (scale_120 <= KIRA_FRAC_SCALE_MAX);
}

uint32_t kira_frac_scale_from_double(double scale) {
    if (!isfinite(scale) || scale <= 0.0) {
        return 0U;
    }
    double scaled = scale * (double)KIRA_FRAC_SCALE_DENOM + 0.5;
    if (scaled < (double)KIRA_FRAC_SCALE_MIN) {
        return KIRA_FRAC_SCALE_MIN;
    }
    if (scaled > (double)KIRA_FRAC_SCALE_MAX) {
        return KIRA_FRAC_SCALE_MAX;
    }
    return (uint32_t)scaled;
}

double kira_frac_scale_to_double(uint32_t scale_120) {
    return (double)scale_120 / (double)KIRA_FRAC_SCALE_DENOM;
}

int32_t kira_frac_scale_ceil_int(uint32_t scale_120) {
    if (!kira_frac_scale_is_valid(scale_120)) {
        return 1;
    }
    uint32_t ceil_val = (scale_120 + (KIRA_FRAC_SCALE_DENOM - 1U)) /
                        KIRA_FRAC_SCALE_DENOM;
    return (ceil_val == 0U) ? 1 : (int32_t)ceil_val;
}

kira_frac_status_t kira_frac_logical_to_phys_size(int32_t logical_w,
                                                  int32_t logical_h,
                                                  uint32_t scale_120,
                                                  int32_t *phys_w,
                                                  int32_t *phys_h) {
    if (phys_w == NULL || phys_h == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!kira_frac_scale_is_valid(scale_120)) {
        return KIRA_FRAC_ERR_INVALID_SCALE;
    }
    if (logical_w < 0 || logical_h < 0) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    int64_t pw = ((int64_t)logical_w * (int64_t)scale_120 +
                  (int64_t)KIRA_FRAC_SCALE_HALF) /
                 (int64_t)KIRA_FRAC_SCALE_DENOM;
    int64_t ph = ((int64_t)logical_h * (int64_t)scale_120 +
                  (int64_t)KIRA_FRAC_SCALE_HALF) /
                 (int64_t)KIRA_FRAC_SCALE_DENOM;

    if (pw > (int64_t)INT32_MAX || ph > (int64_t)INT32_MAX) {
        return KIRA_FRAC_ERR_OVERFLOW;
    }

    *phys_w = (int32_t)pw;
    *phys_h = (int32_t)ph;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_phys_to_logical_size(int32_t phys_w,
                                                  int32_t phys_h,
                                                  uint32_t scale_120,
                                                  int32_t *logical_w,
                                                  int32_t *logical_h) {
    if (logical_w == NULL || logical_h == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!kira_frac_scale_is_valid(scale_120)) {
        return KIRA_FRAC_ERR_INVALID_SCALE;
    }
    if (phys_w < 0 || phys_h < 0) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    int64_t half_s = (int64_t)(scale_120 / 2U);
    int64_t lw = ((int64_t)phys_w * (int64_t)KIRA_FRAC_SCALE_DENOM + half_s) /
                 (int64_t)scale_120;
    int64_t lh = ((int64_t)phys_h * (int64_t)KIRA_FRAC_SCALE_DENOM + half_s) /
                 (int64_t)scale_120;

    if (lw > (int64_t)INT32_MAX || lh > (int64_t)INT32_MAX) {
        return KIRA_FRAC_ERR_OVERFLOW;
    }

    *logical_w = (int32_t)lw;
    *logical_h = (int32_t)lh;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_logical_rect_to_phys(kira_frac_rect_t rect,
                                                  uint32_t scale_120,
                                                  kira_frac_rect_t *phys_rect) {
    if (phys_rect == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!kira_frac_scale_is_valid(scale_120)) {
        return KIRA_FRAC_ERR_INVALID_SCALE;
    }
    if (rect.w < 0 || rect.h < 0) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    int64_t lx1 = (int64_t)rect.x;
    int64_t ly1 = (int64_t)rect.y;
    int64_t lx2 = lx1 + (int64_t)rect.w;
    int64_t ly2 = ly1 + (int64_t)rect.h;

    int32_t px1 = 0, py1 = 0, px2 = 0, py2 = 0;
    if (!kira_frac_round_coord_i64(lx1, scale_120, &px1) ||
        !kira_frac_round_coord_i64(ly1, scale_120, &py1) ||
        !kira_frac_round_coord_i64(lx2, scale_120, &px2) ||
        !kira_frac_round_coord_i64(ly2, scale_120, &py2)) {
        return KIRA_FRAC_ERR_OVERFLOW;
    }

    int64_t pw = (int64_t)px2 - (int64_t)px1;
    int64_t ph = (int64_t)py2 - (int64_t)py1;
    if (pw < 0 || ph < 0 || pw > (int64_t)INT32_MAX || ph > (int64_t)INT32_MAX) {
        return KIRA_FRAC_ERR_OVERFLOW;
    }

    phys_rect->x = px1;
    phys_rect->y = py1;
    phys_rect->w = (int32_t)pw;
    phys_rect->h = (int32_t)ph;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_logical_point_to_phys(kira_frac_point_t logical_pt,
                                                   uint32_t scale_120,
                                                   kira_frac_point_t *phys_pt) {
    if (phys_pt == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!kira_frac_scale_is_valid(scale_120)) {
        return KIRA_FRAC_ERR_INVALID_SCALE;
    }
    if (!isfinite(logical_pt.x) || !isfinite(logical_pt.y)) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    double factor = (double)scale_120 / (double)KIRA_FRAC_SCALE_DENOM;
    phys_pt->x = logical_pt.x * factor;
    phys_pt->y = logical_pt.y * factor;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_phys_point_to_logical(kira_frac_point_t phys_pt,
                                                   uint32_t scale_120,
                                                   kira_frac_point_t *logical_pt) {
    if (logical_pt == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!kira_frac_scale_is_valid(scale_120)) {
        return KIRA_FRAC_ERR_INVALID_SCALE;
    }
    if (!isfinite(phys_pt.x) || !isfinite(phys_pt.y)) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    double inv_factor = (double)KIRA_FRAC_SCALE_DENOM / (double)scale_120;
    logical_pt->x = phys_pt.x * inv_factor;
    logical_pt->y = phys_pt.y * inv_factor;
    return KIRA_FRAC_OK;
}

/* -------------------------------------------------------------------------
 * wp_viewporter validation & normalized UV crop/scale computation
 * ------------------------------------------------------------------------- */

kira_frac_status_t kira_frac_apply_viewport(int32_t buf_w,
                                            int32_t buf_h,
                                            kira_frac_fixed_t src_x_f24,
                                            kira_frac_fixed_t src_y_f24,
                                            kira_frac_fixed_t src_w_f24,
                                            kira_frac_fixed_t src_h_f24,
                                            int32_t dst_w,
                                            int32_t dst_h,
                                            kira_frac_uv_t *out_uv) {
    if (out_uv == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (buf_w <= 0 || buf_h <= 0) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    /* Check wp_viewport.set_source unset sentinel (-1.0 for all four args) */
    bool src_unset = (src_x_f24 == KIRA_FRAC_FIXED_UNSET) &&
                     (src_y_f24 == KIRA_FRAC_FIXED_UNSET) &&
                     (src_w_f24 == KIRA_FRAC_FIXED_UNSET) &&
                     (src_h_f24 == KIRA_FRAC_FIXED_UNSET);

    /* Check wp_viewport.set_destination unset sentinel (-1, -1) */
    bool dst_unset = (dst_w == KIRA_FRAC_DST_UNSET) &&
                     (dst_h == KIRA_FRAC_DST_UNSET);

    int64_t buf_w_f24 = (int64_t)buf_w << KIRA_FRAC_FIXED_SHIFT;
    int64_t buf_h_f24 = (int64_t)buf_h << KIRA_FRAC_FIXED_SHIFT;

    int64_t eff_src_x_f24;
    int64_t eff_src_y_f24;
    int64_t eff_src_w_f24;
    int64_t eff_src_h_f24;

    if (src_unset) {
        eff_src_x_f24 = 0;
        eff_src_y_f24 = 0;
        eff_src_w_f24 = buf_w_f24;
        eff_src_h_f24 = buf_h_f24;
    } else {
        /* Per wp_viewport.set_source: x >= 0, y >= 0, w > 0, h > 0 */
        if (src_x_f24 < 0 || src_y_f24 < 0 || src_w_f24 <= 0 || src_h_f24 <= 0) {
            return KIRA_FRAC_ERR_BAD_VALUE;
        }
        eff_src_x_f24 = (int64_t)src_x_f24;
        eff_src_y_f24 = (int64_t)src_y_f24;
        eff_src_w_f24 = (int64_t)src_w_f24;
        eff_src_h_f24 = (int64_t)src_h_f24;

        /* Per wp_viewport: source rectangle must lie completely inside buffer */
        if (eff_src_x_f24 + eff_src_w_f24 > buf_w_f24 ||
            eff_src_y_f24 + eff_src_h_f24 > buf_h_f24) {
            return KIRA_FRAC_ERR_OUT_OF_BUFFER;
        }
    }

    int32_t eff_dst_w;
    int32_t eff_dst_h;

    if (dst_unset) {
        if (!src_unset) {
            /*
             * Per wp_viewport protocol: when destination is unset, source
             * width and height MUST be exact integers (fractional bits == 0).
             */
            if ((eff_src_w_f24 & (int64_t)KIRA_FRAC_FIXED_MASK) != 0 ||
                (eff_src_h_f24 & (int64_t)KIRA_FRAC_FIXED_MASK) != 0) {
                return KIRA_FRAC_ERR_BAD_SIZE;
            }
            eff_dst_w = (int32_t)(eff_src_w_f24 >> KIRA_FRAC_FIXED_SHIFT);
            eff_dst_h = (int32_t)(eff_src_h_f24 >> KIRA_FRAC_FIXED_SHIFT);
        } else {
            eff_dst_w = buf_w;
            eff_dst_h = buf_h;
        }
    } else {
        /* Per wp_viewport.set_destination: width > 0 and height > 0 */
        if (dst_w <= 0 || dst_h <= 0) {
            return KIRA_FRAC_ERR_BAD_VALUE;
        }
        eff_dst_w = dst_w;
        eff_dst_h = dst_h;
    }

    double src_x = (double)eff_src_x_f24 / (double)KIRA_FRAC_FIXED_ONE;
    double src_y = (double)eff_src_y_f24 / (double)KIRA_FRAC_FIXED_ONE;
    double src_w = (double)eff_src_w_f24 / (double)KIRA_FRAC_FIXED_ONE;
    double src_h = (double)eff_src_h_f24 / (double)KIRA_FRAC_FIXED_ONE;
    double bw = (double)buf_w;
    double bh = (double)buf_h;

    out_uv->u0 = src_x / bw;
    out_uv->v0 = src_y / bh;
    out_uv->u1 = (src_x + src_w) / bw;
    out_uv->v1 = (src_y + src_h) / bh;
    out_uv->dst_w = eff_dst_w;
    out_uv->dst_h = eff_dst_h;
    out_uv->scale_x = (double)eff_dst_w / src_w;
    out_uv->scale_y = (double)eff_dst_h / src_h;
    out_uv->is_cropped = (eff_src_x_f24 != 0) || (eff_src_y_f24 != 0) ||
                         (eff_src_w_f24 != buf_w_f24) ||
                         (eff_src_h_f24 != buf_h_f24);
    out_uv->is_scaled = (((int64_t)eff_dst_w << KIRA_FRAC_FIXED_SHIFT) != eff_src_w_f24) ||
                        (((int64_t)eff_dst_h << KIRA_FRAC_FIXED_SHIFT) != eff_src_h_f24);

    return KIRA_FRAC_OK;
}

/* -------------------------------------------------------------------------
 * Double-buffered surface protocol state machine & multi-output resolution
 * ------------------------------------------------------------------------- */

static void kira_frac_vp_state_reset(kira_frac_viewport_state_t *vp) {
    vp->src_x_f24 = KIRA_FRAC_FIXED_UNSET;
    vp->src_y_f24 = KIRA_FRAC_FIXED_UNSET;
    vp->src_w_f24 = KIRA_FRAC_FIXED_UNSET;
    vp->src_h_f24 = KIRA_FRAC_FIXED_UNSET;
    vp->dst_w = KIRA_FRAC_DST_UNSET;
    vp->dst_h = KIRA_FRAC_DST_UNSET;
    vp->has_source = false;
    vp->has_destination = false;
}

kira_frac_status_t kira_frac_surface_init(kira_frac_surface_t *surface,
                                          uint32_t surface_id) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    memset(surface, 0, sizeof(*surface));
    surface->surface_id = surface_id;
    surface->preferred_scale_120 = KIRA_FRAC_SCALE_100;
    surface->last_sent_scale_120 = 0U;
    surface->buffer_scale = 1;
    kira_frac_vp_state_reset(&surface->pending_vp);
    kira_frac_vp_state_reset(&surface->current_vp);
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_bind_fractional_scale(kira_frac_surface_t *surface) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (surface->fractional_scale_bound) {
        return KIRA_FRAC_ERR_ALREADY_EXISTS;
    }
    surface->fractional_scale_bound = true;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_bind_viewport(kira_frac_surface_t *surface) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (surface->viewport_bound) {
        return KIRA_FRAC_ERR_ALREADY_EXISTS;
    }
    surface->viewport_bound = true;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_set_preferred_scale(kira_frac_surface_t *surface,
                                                         uint32_t scale_120,
                                                         bool *out_should_emit) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!kira_frac_scale_is_valid(scale_120)) {
        return KIRA_FRAC_ERR_INVALID_SCALE;
    }
    surface->preferred_scale_120 = scale_120;
    bool emit = surface->fractional_scale_bound &&
                (surface->last_sent_scale_120 != scale_120);
    if (emit) {
        surface->last_sent_scale_120 = scale_120;
    }
    if (out_should_emit != NULL) {
        *out_should_emit = emit;
    }
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_set_buffer(kira_frac_surface_t *surface,
                                                int32_t buf_w,
                                                int32_t buf_h,
                                                int32_t buffer_scale) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (buf_w <= 0 || buf_h <= 0 || buffer_scale <= 0) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }
    if ((buf_w % buffer_scale) != 0 || (buf_h % buffer_scale) != 0) {
        return KIRA_FRAC_ERR_BAD_SIZE;
    }
    surface->buffer_w = buf_w;
    surface->buffer_h = buf_h;
    surface->buffer_scale = buffer_scale;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_set_source(kira_frac_surface_t *surface,
                                                kira_frac_fixed_t src_x_f24,
                                                kira_frac_fixed_t src_y_f24,
                                                kira_frac_fixed_t src_w_f24,
                                                kira_frac_fixed_t src_h_f24) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!surface->viewport_bound) {
        return KIRA_FRAC_ERR_NO_SURFACE;
    }

    bool unset = (src_x_f24 == KIRA_FRAC_FIXED_UNSET) &&
                 (src_y_f24 == KIRA_FRAC_FIXED_UNSET) &&
                 (src_w_f24 == KIRA_FRAC_FIXED_UNSET) &&
                 (src_h_f24 == KIRA_FRAC_FIXED_UNSET);
    if (!unset && (src_x_f24 < 0 || src_y_f24 < 0 || src_w_f24 <= 0 || src_h_f24 <= 0)) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    surface->pending_vp.src_x_f24 = src_x_f24;
    surface->pending_vp.src_y_f24 = src_y_f24;
    surface->pending_vp.src_w_f24 = src_w_f24;
    surface->pending_vp.src_h_f24 = src_h_f24;
    surface->pending_vp.has_source = !unset;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_set_destination(kira_frac_surface_t *surface,
                                                     int32_t dst_w,
                                                     int32_t dst_h) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (!surface->viewport_bound) {
        return KIRA_FRAC_ERR_NO_SURFACE;
    }

    bool unset = (dst_w == KIRA_FRAC_DST_UNSET) && (dst_h == KIRA_FRAC_DST_UNSET);
    if (!unset && (dst_w <= 0 || dst_h <= 0)) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    surface->pending_vp.dst_w = dst_w;
    surface->pending_vp.dst_h = dst_h;
    surface->pending_vp.has_destination = !unset;
    return KIRA_FRAC_OK;
}

kira_frac_status_t kira_frac_surface_commit(kira_frac_surface_t *surface,
                                            kira_frac_uv_t *out_uv) {
    if (surface == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (surface->buffer_w <= 0 || surface->buffer_h <= 0 || surface->buffer_scale <= 0) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }

    /*
     * wp_viewport source coordinates are expressed in surface-local buffer
     * coordinates (buffer_w / buffer_scale, buffer_h / buffer_scale).
     */
    int32_t eff_buf_w = surface->buffer_w / surface->buffer_scale;
    int32_t eff_buf_h = surface->buffer_h / surface->buffer_scale;

    kira_frac_uv_t uv;
    kira_frac_status_t st = kira_frac_apply_viewport(
        eff_buf_w,
        eff_buf_h,
        surface->pending_vp.src_x_f24,
        surface->pending_vp.src_y_f24,
        surface->pending_vp.src_w_f24,
        surface->pending_vp.src_h_f24,
        surface->pending_vp.dst_w,
        surface->pending_vp.dst_h,
        &uv);
    if (st != KIRA_FRAC_OK) {
        return st;
    }

    surface->current_vp = surface->pending_vp;
    surface->current_uv = uv;
    surface->commit_count++;

    if (out_uv != NULL) {
        *out_uv = uv;
    }
    return KIRA_FRAC_OK;
}

uint32_t kira_frac_select_output_scale(kira_frac_rect_t surface_bounds,
                                       const kira_frac_output_t *outputs,
                                       size_t output_count) {
    if (outputs == NULL || output_count == 0U) {
        return KIRA_FRAC_SCALE_100;
    }

    uint32_t best_scale = 0U;
    for (size_t i = 0; i < output_count; ++i) {
        if (!kira_frac_scale_is_valid(outputs[i].scale_120)) {
            continue;
        }
        if (kira_frac_rects_overlap(surface_bounds, outputs[i].logical_bounds)) {
            if (outputs[i].scale_120 > best_scale) {
                best_scale = outputs[i].scale_120;
            }
        }
    }

    return (best_scale == 0U) ? KIRA_FRAC_SCALE_100 : best_scale;
}

uint32_t kira_frac_select_output_scale_hysteresis(
    uint32_t cur_output_id,
    uint32_t cur_scale_120,
    const kira_frac_output_cand_t *cands,
    size_t cand_count,
    uint32_t *out_output_id) {
    if (cands == NULL || cand_count == 0U) {
        if (out_output_id != NULL) {
            *out_output_id = cur_output_id;
        }
        return cur_scale_120;
    }

    const kira_frac_output_cand_t *best = NULL;
    for (size_t i = 0; i < cand_count; ++i) {
        if (cands[i].output_id == cur_output_id) {
            continue;
        }
        if (!kira_frac_scale_is_valid(cands[i].scale_120)) {
            continue;
        }
        if (best == NULL ||
            cands[i].overlap_pct > best->overlap_pct ||
            (cands[i].overlap_pct == best->overlap_pct &&
             cands[i].pointer_inside && !best->pointer_inside)) {
            best = &cands[i];
        }
    }

    if (best != NULL &&
        (best->overlap_pct >= 60U ||
         (best->pointer_inside && best->overlap_pct > 50U))) {
        if (out_output_id != NULL) {
            *out_output_id = best->output_id;
        }
        return best->scale_120;
    }

    if (out_output_id != NULL) {
        *out_output_id = cur_output_id;
    }
    return cur_scale_120;
}

/* -------------------------------------------------------------------------
 * RFC-W13 wp_viewporter (24.8) -> DRM plane (16.16) source rect bridge
 * ------------------------------------------------------------------------- */

static void kira_frac_uv_axis_to_16_16(double c0,
                                       double c1,
                                       uint32_t buf_dim,
                                       uint32_t *out_pos,
                                       uint32_t *out_len) {
    uint64_t max_16_16 = (uint64_t)buf_dim << 16;
    uint64_t limit = (max_16_16 > (uint64_t)UINT32_MAX)
                         ? (uint64_t)UINT32_MAX
                         : max_16_16;

    double f0 = c0 * (double)max_16_16 + 0.5;
    double f1 = c1 * (double)max_16_16 + 0.5;

    uint64_t p0 = (f0 <= 0.0) ? 0ULL : (uint64_t)f0;
    uint64_t p1 = (f1 <= 0.0) ? 0ULL : (uint64_t)f1;

    if (p0 > limit) {
        p0 = limit;
    }
    if (p1 > limit) {
        p1 = limit;
    }
    if (p0 >= limit) {
        p0 = limit - 1ULL;
    }
    if (p1 <= p0) {
        p1 = p0 + 1ULL;
    }

    *out_pos = (uint32_t)p0;
    *out_len = (uint32_t)(p1 - p0);
}

int kira_frac_uv_to_drm_src_rect(const kira_frac_uv_t *uv,
                                 uint32_t buf_w, uint32_t buf_h,
                                 kira_frac_drm_src_t *out) {
    if (uv == NULL || out == NULL) {
        return KIRA_FRAC_ERR_INVALID_ARG;
    }
    if (buf_w == 0U || buf_h == 0U) {
        return KIRA_FRAC_ERR_BAD_VALUE;
    }
    if (!(uv->u0 >= 0.0 && uv->u0 < uv->u1 && uv->u1 <= 1.0) ||
        !(uv->v0 >= 0.0 && uv->v0 < uv->v1 && uv->v1 <= 1.0)) {
        return KIRA_FRAC_ERR_OUT_OF_BUFFER;
    }

    kira_frac_uv_axis_to_16_16(uv->u0, uv->u1, buf_w,
                               &out->src_x_16_16, &out->src_w_16_16);
    kira_frac_uv_axis_to_16_16(uv->v0, uv->v1, buf_h,
                               &out->src_y_16_16, &out->src_h_16_16);
    return KIRA_FRAC_OK;
}

/* -------------------------------------------------------------------------
 * RFC-W25-T2 Z6 zero-blur integer scaling blit filter selection
 * ------------------------------------------------------------------------- */

kira_frac_filter_t kira_frac_select_blit_filter(uint32_t scale_120,
                                                bool is_scaled) {
    if (scale_120 > 0U && (scale_120 % KIRA_FRAC_SCALE_DENOM) == 0U && !is_scaled) {
        return KIRA_FRAC_FILTER_NEAREST;
    }
    return KIRA_FRAC_FILTER_LINEAR;
}

const char *kira_frac_filter_name(kira_frac_filter_t f) {
    switch (f) {
        case KIRA_FRAC_FILTER_NEAREST: return "NEAREST";
        case KIRA_FRAC_FILTER_LINEAR:  return "LINEAR";
        default:                       return "UNKNOWN";
    }
}

int kira_frac_filter_selftest(void) {
    /* Integer scales (1.0x = 120, 2.0x = 240) without viewport scaling -> NEAREST */
    if (kira_frac_select_blit_filter(120U, false) != KIRA_FRAC_FILTER_NEAREST) {
        return -1;
    }
    if (kira_frac_select_blit_filter(240U, false) != KIRA_FRAC_FILTER_NEAREST) {
        return -2;
    }

    /* Fractional scales (1.25x = 150, 1.5x = 180) -> LINEAR */
    if (kira_frac_select_blit_filter(150U, false) != KIRA_FRAC_FILTER_LINEAR) {
        return -3;
    }
    if (kira_frac_select_blit_filter(180U, false) != KIRA_FRAC_FILTER_LINEAR) {
        return -4;
    }

    /* Scaled buffers (is_scaled == true) -> LINEAR even at integer scales */
    if (kira_frac_select_blit_filter(120U, true) != KIRA_FRAC_FILTER_LINEAR) {
        return -5;
    }
    if (kira_frac_select_blit_filter(240U, true) != KIRA_FRAC_FILTER_LINEAR) {
        return -6;
    }
    if (kira_frac_select_blit_filter(150U, true) != KIRA_FRAC_FILTER_LINEAR) {
        return -7;
    }
    if (kira_frac_select_blit_filter(180U, true) != KIRA_FRAC_FILTER_LINEAR) {
        return -8;
    }

    /* Zero scale -> LINEAR */
    if (kira_frac_select_blit_filter(0U, false) != KIRA_FRAC_FILTER_LINEAR) {
        return -9;
    }

    /* Filter name helper */
    if (strcmp(kira_frac_filter_name(KIRA_FRAC_FILTER_NEAREST), "NEAREST") != 0) {
        return -10;
    }
    if (strcmp(kira_frac_filter_name(KIRA_FRAC_FILTER_LINEAR), "LINEAR") != 0) {
        return -11;
    }
    if (strcmp(kira_frac_filter_name((kira_frac_filter_t)99), "UNKNOWN") != 0) {
        return -12;
    }

    return 0;
}

const char *kira_frac_status_str(kira_frac_status_t status) {
    switch (status) {
        case KIRA_FRAC_OK:                 return "OK";
        case KIRA_FRAC_ERR_INVALID_ARG:    return "INVALID_ARG";
        case KIRA_FRAC_ERR_INVALID_SCALE:  return "INVALID_SCALE";
        case KIRA_FRAC_ERR_BAD_VALUE:      return "BAD_VALUE";
        case KIRA_FRAC_ERR_BAD_SIZE:       return "BAD_SIZE";
        case KIRA_FRAC_ERR_OUT_OF_BUFFER:  return "OUT_OF_BUFFER";
        case KIRA_FRAC_ERR_OVERFLOW:       return "OVERFLOW";
        case KIRA_FRAC_ERR_NO_SURFACE:     return "NO_SURFACE";
        case KIRA_FRAC_ERR_ALREADY_EXISTS: return "ALREADY_EXISTS";
        default:                           return "UNKNOWN";
    }
}
