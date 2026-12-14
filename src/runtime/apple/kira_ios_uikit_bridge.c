#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_ios_uikit_bridge.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <string.h>

/*
 * Contract: kira_ios_uikit_bridge_module
 *   requires:   non-NULL UIKit surface, view, display, or arena descriptor.
 *   ensures:    validates scale factor, DPI, safe-area insets, lifecycle transitions,
 *               touch bounds, and 2 MiB MADV_HUGEPAGE arena invariants.
 *   terminates: bounded O(1) or O(layer_count) per operation.
 *   effects:    updates caller-provided outputs or arena state only; 0 B BSS.
 */

#define KIRA_CAMETAL_BPP              4U
#define KIRA_CAMETAL_MAX_SDR_NITS     10000U

#define KIRA_UIKIT_NS_PER_SEC         1000000000ULL
#define KIRA_UIKIT_Q16_SCALE          65536.0
#define KIRA_CG_MAX_BPP               16U
#define KIRA_UIKIT_ARENA_ALIGN        64U

/*
 * Contract: is_valid_fourcc
 *   requires:   none.
 *   ensures:    returns true iff fourcc is ARGB8888, XRGB8888, or ABGR8888.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_fourcc(uint32_t fourcc) {
    return fourcc == KIRA_CAMETAL_FOURCC_ARGB8888 ||
           fourcc == KIRA_CAMETAL_FOURCC_XRGB8888 ||
           fourcc == KIRA_CAMETAL_FOURCC_ABGR8888;
}

/*
 * Contract: is_valid_dim
 *   requires:   none.
 *   ensures:    returns true iff dim is in [KIRA_CAMETAL_MIN_DIM, KIRA_CAMETAL_MAX_DIM].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_dim(uint32_t dim) {
    return dim >= KIRA_CAMETAL_MIN_DIM && dim <= KIRA_CAMETAL_MAX_DIM;
}

/*
 * Contract: is_valid_refresh_hz
 *   requires:   none.
 *   ensures:    returns true iff hz is in [KIRA_UIKIT_MIN_REFRESH_HZ, KIRA_UIKIT_MAX_REFRESH_HZ].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_refresh_hz(uint32_t hz) {
    return hz >= KIRA_UIKIT_MIN_REFRESH_HZ && hz <= KIRA_UIKIT_MAX_REFRESH_HZ;
}

/*
 * Contract: is_valid_scale_factor
 *   requires:   none.
 *   ensures:    returns true iff scale is 1, 2, or 3.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_scale_factor(uint32_t scale) {
    return scale == KIRA_UIKIT_SCALE_1X ||
           scale == KIRA_UIKIT_SCALE_2X ||
           scale == KIRA_UIKIT_SCALE_3X;
}

/*
 * Contract: is_valid_dpi
 *   requires:   none.
 *   ensures:    returns true iff dpi is in [KIRA_UIKIT_MIN_DPI, KIRA_UIKIT_MAX_DPI].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_dpi(uint32_t dpi) {
    return dpi >= KIRA_UIKIT_MIN_DPI && dpi <= KIRA_UIKIT_MAX_DPI;
}

/*
 * Contract: is_valid_lifecycle_state
 *   requires:   none.
 *   ensures:    returns true iff state is a defined kira_uikit_lifecycle_state_t value.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_lifecycle_state(kira_uikit_lifecycle_state_t state) {
    return state >= KIRA_UIKIT_STATE_UNINITIALIZED &&
           state <= KIRA_UIKIT_STATE_TERMINATED;
}

/*
 * Contract: map_touch_phase
 *   requires:   out_opcode != NULL.
 *   ensures:    on 0, *out_opcode holds the matching KIRA_WL_TOUCH_* opcode;
 *               otherwise returns -EINVAL.
 *   terminates: O(1)
 *   effects:    writes *out_opcode on success.
 */
static int map_touch_phase(kira_uitouch_phase_t phase, uint32_t *out_opcode) {
    if (out_opcode == NULL) {
        return -EINVAL;
    }
    switch (phase) {
    case KIRA_UITOUCH_PHASE_BEGAN:
        *out_opcode = KIRA_WL_TOUCH_DOWN;
        return 0;
    case KIRA_UITOUCH_PHASE_MOVED:
    case KIRA_UITOUCH_PHASE_STATIONARY:
        *out_opcode = KIRA_WL_TOUCH_MOTION;
        return 0;
    case KIRA_UITOUCH_PHASE_ENDED:
        *out_opcode = KIRA_WL_TOUCH_UP;
        return 0;
    case KIRA_UITOUCH_PHASE_CANCELLED:
        *out_opcode = KIRA_WL_TOUCH_CANCEL;
        return 0;
    default:
        return -EINVAL;
    }
}

/*
 * Contract: clamp_q16_i64_range_to_fixed24_8
 *   requires:   min_px <= max_px <= KIRA_CAMETAL_MAX_DIM.
 *   ensures:    clamps Q16.16 coordinate val to [min_px, max_px] and converts
 *               to rounded wl_fixed_t (24.8) without signed overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int32_t clamp_q16_i64_range_to_fixed24_8(int64_t val,
                                                uint32_t min_px,
                                                uint32_t max_px) {
    if (max_px > KIRA_CAMETAL_MAX_DIM) {
        max_px = KIRA_CAMETAL_MAX_DIM;
    }
    if (min_px > max_px) {
        min_px = max_px;
    }

    int64_t min_q16 = (int64_t)((uint64_t)min_px << 16);
    int64_t max_q16 = (int64_t)((uint64_t)max_px << 16);

    if (val <= min_q16) {
        val = min_q16;
    } else if (val > max_q16) {
        val = max_q16;
    }

    uint64_t fixed = ((uint64_t)val + 128ULL) >> 8;
    uint64_t min_fixed = (uint64_t)min_px << 8;
    uint64_t max_fixed = (uint64_t)max_px << 8;
    if (fixed < min_fixed) {
        fixed = min_fixed;
    } else if (fixed > max_fixed) {
        fixed = max_fixed;
    }

    return (int32_t)fixed;
}

/*
 * Contract: clamp_q16_i64_to_fixed24_8
 *   requires:   none.
 *   ensures:    clamps Q16.16 coordinate val to [0, min(max_dim, KIRA_CAMETAL_MAX_DIM)]
 *               and returns wl_fixed_t (24.8).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int32_t clamp_q16_i64_to_fixed24_8(int64_t val, uint32_t max_dim) {
    return clamp_q16_i64_range_to_fixed24_8(val, 0U, max_dim);
}

/*
 * Contract: clamp_q16_to_fixed24_8
 *   requires:   none.
 *   ensures:    clamps 32-bit Q16.16 coordinate to [0, max_dim] in wl_fixed_t (24.8).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int32_t clamp_q16_to_fixed24_8(int32_t coord_q16, uint32_t max_dim) {
    return clamp_q16_i64_to_fixed24_8((int64_t)coord_q16, max_dim);
}

/*
 * Contract: clamp_cgfloat_to_q16
 *   requires:   out_q16 != NULL, max_dim in [1..8192], coord is finite.
 *   ensures:    zeroes *out_q16 on error; on 0, *out_q16 is in [0, max_dim << 16].
 *   terminates: O(1)
 *   effects:    writes *out_q16.
 */
static int clamp_cgfloat_to_q16(double coord, uint32_t max_dim, int32_t *out_q16) {
    if (out_q16 == NULL) {
        return -EINVAL;
    }
    *out_q16 = 0;

    if (!is_valid_dim(max_dim) || !isfinite(coord)) {
        return -EINVAL;
    }
    if (coord <= 0.0) {
        *out_q16 = 0;
        return 0;
    }

    uint64_t max_q16 = (uint64_t)max_dim << 16;
    if (coord >= (double)max_dim) {
        *out_q16 = (int32_t)max_q16;
        return 0;
    }

    double scaled = (coord * KIRA_UIKIT_Q16_SCALE) + 0.5;
    if (!isfinite(scaled) || scaled <= 0.0) {
        *out_q16 = 0;
        return 0;
    }
    if (scaled >= (double)max_q16) {
        *out_q16 = (int32_t)max_q16;
        return 0;
    }

    uint64_t q16 = (uint64_t)scaled;
    if (q16 > max_q16) {
        q16 = max_q16;
    }
    *out_q16 = (int32_t)q16;
    return 0;
}

/*
 * Contract: validate_frame_pacing_fp
 *   requires:   out_hz != NULL, out_period_ns != NULL, preferred_hz finite in [10..120].
 *   ensures:    zeroes outputs on error; on 0, *out_hz in [10..120] and
 *               *out_period_ns == 1000000000ULL / *out_hz.
 *   terminates: O(1)
 *   effects:    writes *out_hz and *out_period_ns.
 */
static int validate_frame_pacing_fp(double preferred_hz,
                                    uint32_t *out_hz,
                                    uint64_t *out_period_ns) {
    if (out_hz != NULL) {
        *out_hz = 0U;
    }
    if (out_period_ns != NULL) {
        *out_period_ns = 0ULL;
    }
    if (out_hz == NULL || out_period_ns == NULL) {
        return -EINVAL;
    }
    if (!isfinite(preferred_hz) ||
        preferred_hz < (double)KIRA_UIKIT_MIN_REFRESH_HZ ||
        preferred_hz > (double)KIRA_UIKIT_MAX_REFRESH_HZ) {
        return -EINVAL;
    }

    uint32_t hz = (uint32_t)(preferred_hz + 0.5);
    if (hz < KIRA_UIKIT_MIN_REFRESH_HZ) {
        hz = KIRA_UIKIT_MIN_REFRESH_HZ;
    } else if (hz > KIRA_UIKIT_MAX_REFRESH_HZ) {
        hz = KIRA_UIKIT_MAX_REFRESH_HZ;
    }

    uint64_t period_ns = 0ULL;
    int rc = kira_uikit_validate_frame_pacing(KIRA_UIKIT_MIN_REFRESH_HZ,
                                              KIRA_UIKIT_MAX_REFRESH_HZ,
                                              hz,
                                              &period_ns);
    if (rc != 0) {
        return rc;
    }

    *out_hz = hz;
    *out_period_ns = period_ns;
    return 0;
}

/*
 * Contract: validate_cg_surface
 *   requires:   s != NULL.
 *   ensures:    returns 0 iff s has valid dimensions, bpp in [1..16], aligned
 *               stride >= width * bpp, and stride * height <= UINT32_MAX.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
static int validate_cg_surface(const kira_cg_surface_t *s) {
    if (s == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(s->width) || !is_valid_dim(s->height)) {
        return -EINVAL;
    }
    if (s->bpp == 0U || s->bpp > KIRA_CG_MAX_BPP) {
        return -EINVAL;
    }
    if (s->width > UINT32_MAX / s->bpp) {
        return -EOVERFLOW;
    }
    uint32_t min_stride = s->width * s->bpp;
    if (s->stride_bytes < min_stride) {
        return -EINVAL;
    }
    if ((uint64_t)s->stride_bytes > (uint64_t)UINT32_MAX / (uint64_t)s->height) {
        return -EOVERFLOW;
    }
    if ((s->stride_bytes % s->bpp) != 0U) {
        return -EINVAL;
    }
    return 0;
}

/*
 * Contract: validate_display_metrics_struct
 *   requires:   m != NULL.
 *   ensures:    returns 0 iff m has valid dims, scale_factor in {1,2,3}, dpi in
 *               [72..960], and safe_rect_px is non-empty and inside width_px x height_px.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
static int validate_display_metrics_struct(const kira_uikit_display_metrics_t *m) {
    if (m == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(m->width_px) || !is_valid_dim(m->height_px)) {
        return -EINVAL;
    }
    if (!is_valid_scale_factor(m->scale_factor) || !is_valid_dpi(m->dpi)) {
        return -EINVAL;
    }
    if (m->safe_rect_px.width == 0U || m->safe_rect_px.height == 0U) {
        return -EINVAL;
    }
    if (m->safe_rect_px.x >= m->width_px || m->safe_rect_px.y >= m->height_px) {
        return -ERANGE;
    }
    if (m->safe_rect_px.width > (m->width_px - m->safe_rect_px.x) ||
        m->safe_rect_px.height > (m->height_px - m->safe_rect_px.y)) {
        return -ERANGE;
    }
    return 0;
}

/*
 * Contract: kira_uikit_validate_frame_pacing
 *   requires:   out_period_ns != NULL; min_hz, max_hz, preferred_hz in [10..120].
 *   ensures:    zeroes *out_period_ns on error; on 0, min_hz <= preferred_hz <= max_hz
 *               and *out_period_ns == 1000000000ULL / preferred_hz.
 *   terminates: O(1)
 *   effects:    writes *out_period_ns only.
 */
int kira_uikit_validate_frame_pacing(uint32_t min_hz,
                                     uint32_t max_hz,
                                     uint32_t preferred_hz,
                                     uint64_t *out_period_ns) {
    if (out_period_ns == NULL) {
        return -EINVAL;
    }
    *out_period_ns = 0ULL;

    if (!is_valid_refresh_hz(min_hz) ||
        !is_valid_refresh_hz(max_hz) ||
        !is_valid_refresh_hz(preferred_hz)) {
        return -EINVAL;
    }
    if (min_hz > preferred_hz || preferred_hz > max_hz) {
        return -EINVAL;
    }

    *out_period_ns = KIRA_UIKIT_NS_PER_SEC / (uint64_t)preferred_hz;
    return 0;
}

/*
 * Contract: kira_uikit_validate_view_desc
 *   requires:   desc != NULL, out != NULL, surface_w/h in [1..8192].
 *   ensures:    zeroes *out on error; on 0, populates clamped Q16.16 origin,
 *               pixel extents within surface bounds, and validated frame pacing.
 *   terminates: O(1)
 *   effects:    writes *out only.
 */
int kira_uikit_validate_view_desc(const kira_uikit_view_desc_t *desc,
                                  uint32_t surface_w,
                                  uint32_t surface_h,
                                  kira_uikit_resolved_view_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (desc == NULL || out == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(surface_w) || !is_valid_dim(surface_h)) {
        return -EINVAL;
    }
    if (!isfinite(desc->origin_x) || !isfinite(desc->origin_y) ||
        !isfinite(desc->width) || !isfinite(desc->height)) {
        return -EINVAL;
    }
    if (desc->width <= 0.0 || desc->height <= 0.0) {
        return -EINVAL;
    }

    uint64_t period_ns = 0ULL;
    int rc = kira_uikit_validate_frame_pacing(desc->min_refresh_hz,
                                              desc->max_refresh_hz,
                                              desc->preferred_refresh_hz,
                                              &period_ns);
    if (rc != 0) {
        return rc;
    }

    int32_t ox_q16 = 0;
    int32_t oy_q16 = 0;
    if (clamp_cgfloat_to_q16(desc->origin_x, surface_w, &ox_q16) != 0 ||
        clamp_cgfloat_to_q16(desc->origin_y, surface_h, &oy_q16) != 0) {
        return -EINVAL;
    }

    double clamped_w = desc->width;
    if (clamped_w < (double)KIRA_CAMETAL_MIN_DIM) {
        clamped_w = (double)KIRA_CAMETAL_MIN_DIM;
    } else if (clamped_w > (double)surface_w) {
        clamped_w = (double)surface_w;
    }

    double clamped_h = desc->height;
    if (clamped_h < (double)KIRA_CAMETAL_MIN_DIM) {
        clamped_h = (double)KIRA_CAMETAL_MIN_DIM;
    } else if (clamped_h > (double)surface_h) {
        clamped_h = (double)surface_h;
    }

    uint32_t w_px = (uint32_t)(clamped_w + 0.5);
    uint32_t h_px = (uint32_t)(clamped_h + 0.5);
    if (w_px < KIRA_CAMETAL_MIN_DIM) {
        w_px = KIRA_CAMETAL_MIN_DIM;
    } else if (w_px > surface_w) {
        w_px = surface_w;
    }
    if (h_px < KIRA_CAMETAL_MIN_DIM) {
        h_px = KIRA_CAMETAL_MIN_DIM;
    } else if (h_px > surface_h) {
        h_px = surface_h;
    }

    uint32_t origin_x_ceil = (uint32_t)(((uint64_t)ox_q16 + 0xFFFFULL) >> 16);
    uint32_t origin_y_ceil = (uint32_t)(((uint64_t)oy_q16 + 0xFFFFULL) >> 16);
    if (origin_x_ceil >= surface_w || origin_y_ceil >= surface_h) {
        return -EINVAL;
    }
    if (w_px > (surface_w - origin_x_ceil)) {
        w_px = surface_w - origin_x_ceil;
    }
    if (h_px > (surface_h - origin_y_ceil)) {
        h_px = surface_h - origin_y_ceil;
    }

    out->origin_x_q16    = ox_q16;
    out->origin_y_q16    = oy_q16;
    out->width_px        = w_px;
    out->height_px       = h_px;
    out->refresh_hz      = desc->preferred_refresh_hz;
    out->frame_period_ns = period_ns;
    return 0;
}

/*
 * Contract: kira_cametal_validate_surface
 *   requires:   s != NULL pointing to a valid kira_cametal_surface_t.
 *   ensures:    returns 0 iff dimensions in [1..8192], FourCC supported,
 *               dmabuf_fd >= 0, sdr_nits <= 10000, and stride/size overflow-safe;
 *               otherwise returns -EINVAL, -EOVERFLOW, or -EBADF.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
int kira_cametal_validate_surface(const kira_cametal_surface_t *s) {
    if (s == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(s->width) || !is_valid_dim(s->height)) {
        return -EINVAL;
    }
    if (!is_valid_fourcc(s->drm_fourcc)) {
        return -EINVAL;
    }
    if (s->dmabuf_fd < 0) {
        return -EBADF;
    }
    if (s->sdr_nits > KIRA_CAMETAL_MAX_SDR_NITS) {
        return -EINVAL;
    }
    if (s->width > UINT32_MAX / KIRA_CAMETAL_BPP) {
        return -EOVERFLOW;
    }

    uint32_t min_stride = s->width * KIRA_CAMETAL_BPP;
    if (s->stride < min_stride) {
        return -EINVAL;
    }
    if ((uint64_t)s->stride > (uint64_t)UINT32_MAX / (uint64_t)s->height) {
        return -EOVERFLOW;
    }
    if ((s->stride % KIRA_CAMETAL_BPP) != 0U) {
        return -EINVAL;
    }

    return 0;
}

/*
 * Contract: kira_uikit_translate_touch
 *   requires:   in != NULL, out != NULL, surface_w/h in [1..8192].
 *   ensures:    zeroes *out on error; on 0, clamps coordinates to [0, surface_w] x
 *               [0, surface_h], converts Q16.16 to wl_fixed_t (24.8), and maps phase.
 *   terminates: O(1)
 *   effects:    writes *out only.
 */
int kira_uikit_translate_touch(const kira_uitouch_event_t *in,
                               uint32_t surface_w,
                               uint32_t surface_h,
                               kira_wl_touch_msg_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (in == NULL || out == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(surface_w) || !is_valid_dim(surface_h)) {
        return -EINVAL;
    }
    if (in->touch_id > KIRA_UITOUCH_MAX_ID) {
        return -EINVAL;
    }

    uint32_t opcode = 0U;
    if (map_touch_phase(in->phase, &opcode) != 0) {
        return -EINVAL;
    }

    out->wl_opcode   = opcode;
    out->id          = (int32_t)in->touch_id;
    out->x_fixed24_8 = clamp_q16_to_fixed24_8(in->x_q16, surface_w);
    out->y_fixed24_8 = clamp_q16_to_fixed24_8(in->y_q16, surface_h);
    out->time_ms     = in->timestamp_ms;

    return 0;
}

/*
 * Contract: kira_uikit_batch_touch_frame
 *   requires:   events != NULL, out_batch != NULL, event_count in [1..10],
 *               scale_factor in {1, 2, 3}, surface_w/h in [1..8192].
 *   ensures:    zeroes *out_batch on error; on 0, scales all touches by scale_factor,
 *               clamps to surface bounds, and appends KIRA_WL_TOUCH_FRAME.
 *   terminates: O(event_count), bounded by KIRA_UITOUCH_BATCH_MAX
 *   effects:    writes *out_batch only.
 */
int kira_uikit_batch_touch_frame(const kira_uitouch_event_t *events,
                                 uint32_t event_count,
                                 uint32_t scale_factor,
                                 uint32_t surface_w,
                                 uint32_t surface_h,
                                 uint32_t frame_time_ms,
                                 kira_wl_touch_batch_t *out_batch) {
    if (out_batch != NULL) {
        memset(out_batch, 0, sizeof(*out_batch));
    }
    if (events == NULL || out_batch == NULL) {
        return -EINVAL;
    }
    if (event_count == 0U || event_count > KIRA_UITOUCH_BATCH_MAX) {
        return -EINVAL;
    }
    if (!is_valid_scale_factor(scale_factor)) {
        return -EINVAL;
    }
    if (!is_valid_dim(surface_w) || !is_valid_dim(surface_h)) {
        return -EINVAL;
    }

    for (uint32_t i = 0U; i < event_count; ++i) {
        const kira_uitouch_event_t *ev = &events[i];
        if (ev->touch_id > KIRA_UITOUCH_MAX_ID) {
            memset(out_batch, 0, sizeof(*out_batch));
            return -EINVAL;
        }
        uint32_t opcode = 0U;
        if (map_touch_phase(ev->phase, &opcode) != 0) {
            memset(out_batch, 0, sizeof(*out_batch));
            return -EINVAL;
        }

        int64_t scaled_x_q16 = (int64_t)ev->x_q16 * (int64_t)scale_factor;
        int64_t scaled_y_q16 = (int64_t)ev->y_q16 * (int64_t)scale_factor;

        out_batch->msgs[i].wl_opcode   = opcode;
        out_batch->msgs[i].id          = (int32_t)ev->touch_id;
        out_batch->msgs[i].x_fixed24_8 = clamp_q16_i64_to_fixed24_8(scaled_x_q16, surface_w);
        out_batch->msgs[i].y_fixed24_8 = clamp_q16_i64_to_fixed24_8(scaled_y_q16, surface_h);
        out_batch->msgs[i].time_ms     = ev->timestamp_ms;
    }

    out_batch->msgs[event_count].wl_opcode   = KIRA_WL_TOUCH_FRAME;
    out_batch->msgs[event_count].id          = 0;
    out_batch->msgs[event_count].x_fixed24_8 = 0;
    out_batch->msgs[event_count].y_fixed24_8 = 0;
    out_batch->msgs[event_count].time_ms     = frame_time_ms;
    out_batch->count        = event_count + 1U;
    out_batch->scale_factor = scale_factor;

    return 0;
}

/*
 * Contract: kira_cg_validate_dirty_rect
 *   requires:   surf != NULL, rect != NULL.
 *   ensures:    zeroes *out_clamped (if non-NULL) on error; on 0, verifies non-zero
 *               rect with origin inside surf and writes clamped rect to *out_clamped.
 *   terminates: O(1)
 *   effects:    writes *out_clamped (if non-NULL) only.
 */
int kira_cg_validate_dirty_rect(const kira_cg_surface_t *surf,
                                const kira_cg_rect_t *rect,
                                kira_cg_rect_t *out_clamped) {
    if (out_clamped != NULL) {
        memset(out_clamped, 0, sizeof(*out_clamped));
    }

    int rc = validate_cg_surface(surf);
    if (rc != 0) {
        return rc;
    }
    if (rect == NULL || rect->width == 0U || rect->height == 0U) {
        return -EINVAL;
    }
    if (rect->x >= surf->width || rect->y >= surf->height) {
        return -ERANGE;
    }

    uint32_t avail_w = surf->width - rect->x;
    uint32_t avail_h = surf->height - rect->y;
    uint32_t clamped_w = (rect->width > avail_w) ? avail_w : rect->width;
    uint32_t clamped_h = (rect->height > avail_h) ? avail_h : rect->height;

    if (out_clamped != NULL) {
        out_clamped->x      = rect->x;
        out_clamped->y      = rect->y;
        out_clamped->width  = clamped_w;
        out_clamped->height = clamped_h;
    }
    return 0;
}

/*
 * Contract: kira_cg_compute_blit_bounds
 *   requires:   src != NULL, dst != NULL, dirty != NULL.
 *   ensures:    zeroes non-NULL outputs on error; on 0, computes overflow-safe
 *               clipped source/destination rects and row_bytes for same-bpp blit.
 *   terminates: O(1)
 *   effects:    writes non-NULL out_src_rect, out_dst_rect, out_row_bytes only.
 */
int kira_cg_compute_blit_bounds(const kira_cg_surface_t *src,
                                const kira_cg_surface_t *dst,
                                const kira_cg_rect_t *dirty,
                                uint32_t dst_x,
                                uint32_t dst_y,
                                kira_cg_rect_t *out_src_rect,
                                kira_cg_rect_t *out_dst_rect,
                                size_t *out_row_bytes) {
    if (out_src_rect != NULL) {
        memset(out_src_rect, 0, sizeof(*out_src_rect));
    }
    if (out_dst_rect != NULL) {
        memset(out_dst_rect, 0, sizeof(*out_dst_rect));
    }
    if (out_row_bytes != NULL) {
        *out_row_bytes = 0U;
    }

    int rc = validate_cg_surface(src);
    if (rc != 0) {
        return rc;
    }
    rc = validate_cg_surface(dst);
    if (rc != 0) {
        return rc;
    }
    if (src->bpp != dst->bpp) {
        return -EINVAL;
    }

    kira_cg_rect_t src_clamped;
    rc = kira_cg_validate_dirty_rect(src, dirty, &src_clamped);
    if (rc != 0) {
        return rc;
    }

    if (dst_x >= dst->width || dst_y >= dst->height) {
        return -ERANGE;
    }

    uint32_t dst_avail_w = dst->width - dst_x;
    uint32_t dst_avail_h = dst->height - dst_y;
    uint32_t blit_w = (src_clamped.width > dst_avail_w) ? dst_avail_w : src_clamped.width;
    uint32_t blit_h = (src_clamped.height > dst_avail_h) ? dst_avail_h : src_clamped.height;

    if (blit_w == 0U || blit_h == 0U) {
        return -ERANGE;
    }

    if ((size_t)blit_w > SIZE_MAX / (size_t)src->bpp) {
        return -EOVERFLOW;
    }
    size_t row_bytes = (size_t)blit_w * (size_t)src->bpp;

    if (out_src_rect != NULL) {
        out_src_rect->x      = src_clamped.x;
        out_src_rect->y      = src_clamped.y;
        out_src_rect->width  = blit_w;
        out_src_rect->height = blit_h;
    }
    if (out_dst_rect != NULL) {
        out_dst_rect->x      = dst_x;
        out_dst_rect->y      = dst_y;
        out_dst_rect->width  = blit_w;
        out_dst_rect->height = blit_h;
    }
    if (out_row_bytes != NULL) {
        *out_row_bytes = row_bytes;
    }

    return 0;
}

/*
 * Contract: kira_uikit_resolve_display_metrics
 *   requires:   out != NULL, width_px/height_px in [1..8192], scale_factor in {1,2,3},
 *               dpi in [72..960].
 *   ensures:    zeroes *out on error; on 0, converts point safe-area insets to pixels
 *               without overflow and guarantees safe_rect_px has >= 1x1 extent.
 *   terminates: O(1)
 *   effects:    writes *out only.
 */
int kira_uikit_resolve_display_metrics(uint32_t width_px,
                                       uint32_t height_px,
                                       uint32_t scale_factor,
                                       uint32_t dpi,
                                       const kira_uikit_safe_area_t *safe_insets_pt,
                                       kira_uikit_display_metrics_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (out == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(width_px) || !is_valid_dim(height_px)) {
        return -EINVAL;
    }
    if (!is_valid_scale_factor(scale_factor) || !is_valid_dpi(dpi)) {
        return -EINVAL;
    }

    kira_uikit_safe_area_t insets = { 0U, 0U, 0U, 0U };
    if (safe_insets_pt != NULL) {
        insets = *safe_insets_pt;
    }

    uint64_t top_px64    = (uint64_t)insets.top_pt * (uint64_t)scale_factor;
    uint64_t bottom_px64 = (uint64_t)insets.bottom_pt * (uint64_t)scale_factor;
    uint64_t left_px64   = (uint64_t)insets.left_pt * (uint64_t)scale_factor;
    uint64_t right_px64  = (uint64_t)insets.right_pt * (uint64_t)scale_factor;

    if (top_px64 >= (uint64_t)height_px || bottom_px64 >= (uint64_t)height_px ||
        left_px64 >= (uint64_t)width_px || right_px64 >= (uint64_t)width_px) {
        return -ERANGE;
    }
    if ((top_px64 + bottom_px64) >= (uint64_t)height_px ||
        (left_px64 + right_px64) >= (uint64_t)width_px) {
        return -ERANGE;
    }

    out->width_px            = width_px;
    out->height_px           = height_px;
    out->scale_factor        = scale_factor;
    out->dpi                 = dpi;
    out->safe_area_pt        = insets;
    out->safe_rect_px.x      = (uint32_t)left_px64;
    out->safe_rect_px.y      = (uint32_t)top_px64;
    out->safe_rect_px.width  = width_px - (uint32_t)(left_px64 + right_px64);
    out->safe_rect_px.height = height_px - (uint32_t)(top_px64 + bottom_px64);

    return 0;
}

/*
 * Contract: kira_uikit_transform_touch_safe
 *   requires:   in != NULL, metrics != NULL, out != NULL.
 *   ensures:    zeroes *out on error; on 0, scales touch by metrics->scale_factor
 *               and clamps to safe_rect_px (if clamp_to_safe_area) or full surface.
 *   terminates: O(1)
 *   effects:    writes *out only.
 */
int kira_uikit_transform_touch_safe(const kira_uitouch_event_t *in,
                                    const kira_uikit_display_metrics_t *metrics,
                                    bool clamp_to_safe_area,
                                    kira_wl_touch_msg_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (in == NULL || metrics == NULL || out == NULL) {
        return -EINVAL;
    }
    int rc = validate_display_metrics_struct(metrics);
    if (rc != 0) {
        return rc;
    }
    if (in->touch_id > KIRA_UITOUCH_MAX_ID) {
        return -EINVAL;
    }

    uint32_t opcode = 0U;
    if (map_touch_phase(in->phase, &opcode) != 0) {
        return -EINVAL;
    }

    uint32_t min_x = 0U;
    uint32_t max_x = metrics->width_px;
    uint32_t min_y = 0U;
    uint32_t max_y = metrics->height_px;
    if (clamp_to_safe_area) {
        min_x = metrics->safe_rect_px.x;
        max_x = metrics->safe_rect_px.x + metrics->safe_rect_px.width;
        min_y = metrics->safe_rect_px.y;
        max_y = metrics->safe_rect_px.y + metrics->safe_rect_px.height;
    }

    int64_t scaled_x_q16 = (int64_t)in->x_q16 * (int64_t)metrics->scale_factor;
    int64_t scaled_y_q16 = (int64_t)in->y_q16 * (int64_t)metrics->scale_factor;

    out->wl_opcode   = opcode;
    out->id          = (int32_t)in->touch_id;
    out->x_fixed24_8 = clamp_q16_i64_range_to_fixed24_8(scaled_x_q16, min_x, max_x);
    out->y_fixed24_8 = clamp_q16_i64_range_to_fixed24_8(scaled_y_q16, min_y, max_y);
    out->time_ms     = in->timestamp_ms;

    return 0;
}

/*
 * Contract: kira_uikit_lifecycle_transition
 *   requires:   out_next != NULL; current and event are valid enum values.
 *   ensures:    on 0, *out_next holds the valid successor lifecycle state;
 *               returns -EINVAL on invalid args/enums, -EPERM on disallowed transition.
 *   terminates: O(1)
 *   effects:    writes *out_next only.
 */
int kira_uikit_lifecycle_transition(kira_uikit_lifecycle_state_t current,
                                    kira_uikit_lifecycle_event_t event,
                                    kira_uikit_lifecycle_state_t *out_next) {
    if (out_next == NULL) {
        return -EINVAL;
    }
    if (!is_valid_lifecycle_state(current)) {
        return -EINVAL;
    }
    if (event < KIRA_UIKIT_EV_DID_FINISH_LAUNCHING ||
        event > KIRA_UIKIT_EV_WILL_TERMINATE) {
        return -EINVAL;
    }

    switch (current) {
    case KIRA_UIKIT_STATE_UNINITIALIZED:
    case KIRA_UIKIT_STATE_LAUNCHING:
        if (event == KIRA_UIKIT_EV_DID_FINISH_LAUNCHING) {
            *out_next = KIRA_UIKIT_STATE_INACTIVE;
            return 0;
        }
        if (current == KIRA_UIKIT_STATE_LAUNCHING &&
            event == KIRA_UIKIT_EV_WILL_TERMINATE) {
            *out_next = KIRA_UIKIT_STATE_TERMINATED;
            return 0;
        }
        return -EPERM;

    case KIRA_UIKIT_STATE_INACTIVE:
        if (event == KIRA_UIKIT_EV_DID_BECOME_ACTIVE) {
            *out_next = KIRA_UIKIT_STATE_ACTIVE;
            return 0;
        }
        if (event == KIRA_UIKIT_EV_DID_ENTER_BACKGROUND) {
            *out_next = KIRA_UIKIT_STATE_BACKGROUND;
            return 0;
        }
        if (event == KIRA_UIKIT_EV_WILL_TERMINATE) {
            *out_next = KIRA_UIKIT_STATE_TERMINATED;
            return 0;
        }
        return -EPERM;

    case KIRA_UIKIT_STATE_ACTIVE:
        if (event == KIRA_UIKIT_EV_WILL_RESIGN_ACTIVE) {
            *out_next = KIRA_UIKIT_STATE_INACTIVE;
            return 0;
        }
        if (event == KIRA_UIKIT_EV_WILL_TERMINATE) {
            *out_next = KIRA_UIKIT_STATE_TERMINATED;
            return 0;
        }
        return -EPERM;

    case KIRA_UIKIT_STATE_BACKGROUND:
        if (event == KIRA_UIKIT_EV_WILL_ENTER_FOREGROUND) {
            *out_next = KIRA_UIKIT_STATE_INACTIVE;
            return 0;
        }
        if (event == KIRA_UIKIT_EV_DID_SUSPEND) {
            *out_next = KIRA_UIKIT_STATE_SUSPENDED;
            return 0;
        }
        if (event == KIRA_UIKIT_EV_WILL_TERMINATE) {
            *out_next = KIRA_UIKIT_STATE_TERMINATED;
            return 0;
        }
        return -EPERM;

    case KIRA_UIKIT_STATE_SUSPENDED:
        if (event == KIRA_UIKIT_EV_WILL_ENTER_FOREGROUND) {
            *out_next = KIRA_UIKIT_STATE_INACTIVE;
            return 0;
        }
        if (event == KIRA_UIKIT_EV_WILL_TERMINATE) {
            *out_next = KIRA_UIKIT_STATE_TERMINATED;
            return 0;
        }
        return -EPERM;

    case KIRA_UIKIT_STATE_TERMINATED:
    default:
        return -EPERM;
    }
}

/*
 * Contract: kira_uikit_arena_init
 *   requires:   arena != NULL; layer_cap > 0 || touch_cap > 0.
 *   ensures:    zeroes *arena on error; on 0, backs layer and touch arrays via
 *               kira_huge_alloc (2 MiB MADV_HUGEPAGE when >= 2 MiB or prefer_hugepage),
 *               with no 4 MiB cap.
 *   terminates: O(1)
 *   effects:    allocates virtual/heap memory into arena->backing and initializes *arena.
 */
int kira_uikit_arena_init(kira_uikit_bridge_arena_t *arena,
                          uint32_t layer_cap,
                          uint32_t touch_cap,
                          bool prefer_hugepage) {
    if (arena == NULL) {
        return -EINVAL;
    }
    memset(arena, 0, sizeof(*arena));

    if (layer_cap == 0U && touch_cap == 0U) {
        return -EINVAL;
    }

    uint64_t raw_layer_bytes64 = (uint64_t)layer_cap * (uint64_t)sizeof(kira_uikit_layer_desc_t);
#if SIZE_MAX < UINT64_MAX
    if (raw_layer_bytes64 > (uint64_t)SIZE_MAX) {
        return -EOVERFLOW;
    }
#endif
    size_t raw_layer_bytes = (size_t)raw_layer_bytes64;
    size_t layer_bytes = kira_huge_align_up(raw_layer_bytes, KIRA_UIKIT_ARENA_ALIGN);
    if (raw_layer_bytes > 0U && layer_bytes == 0U) {
        return -EOVERFLOW;
    }

    uint64_t raw_touch_bytes64 = (uint64_t)touch_cap * (uint64_t)sizeof(kira_wl_touch_msg_t);
#if SIZE_MAX < UINT64_MAX
    if (raw_touch_bytes64 > (uint64_t)SIZE_MAX) {
        return -EOVERFLOW;
    }
#endif
    size_t raw_touch_bytes = (size_t)raw_touch_bytes64;
    size_t touch_bytes = kira_huge_align_up(raw_touch_bytes, KIRA_UIKIT_ARENA_ALIGN);
    if (raw_touch_bytes > 0U && touch_bytes == 0U) {
        return -EOVERFLOW;
    }

    if (layer_bytes > SIZE_MAX - touch_bytes) {
        return -EOVERFLOW;
    }
    size_t total_bytes = layer_bytes + touch_bytes;
    if (total_bytes == 0U) {
        return -EINVAL;
    }

    size_t alloc_bytes = total_bytes;
    if (prefer_hugepage && alloc_bytes < KIRA_HUGEPAGE_SIZE) {
        alloc_bytes = KIRA_HUGEPAGE_SIZE;
    }

    if (!kira_huge_alloc(alloc_bytes, true, &arena->backing)) {
        memset(arena, 0, sizeof(*arena));
        return -ENOMEM;
    }
    if (!kira_huge_truss_buf_valid(&arena->backing, alloc_bytes)) {
        kira_huge_free(&arena->backing);
        memset(arena, 0, sizeof(*arena));
        return -ENOMEM;
    }

    uint8_t *base = (uint8_t *)arena->backing.ptr;
    arena->layers          = (layer_cap > 0U) ? (kira_uikit_layer_desc_t *)(void *)base : NULL;
    arena->touch_ring      = (touch_cap > 0U) ? (kira_wl_touch_msg_t *)(void *)(base + layer_bytes) : NULL;
    arena->layer_cap       = layer_cap;
    arena->touch_cap       = touch_cap;
    arena->total_bytes     = total_bytes;
    arena->lifecycle_state = KIRA_UIKIT_STATE_LAUNCHING;

    return 0;
}

/*
 * Contract: kira_uikit_arena_destroy
 *   requires:   none (safe on NULL or already-destroyed arena).
 *   ensures:    releases backing via kira_huge_free and zeroes *arena.
 *   terminates: O(1)
 *   effects:    frees arena->backing and zeroes *arena.
 */
void kira_uikit_arena_destroy(kira_uikit_bridge_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->backing);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_uikit_arena_set_display
 *   requires:   arena != NULL, metrics != NULL.
 *   ensures:    validates metrics and stores display configuration in arena.
 *   terminates: O(1)
 *   effects:    updates arena->display and arena->display_configured on 0.
 */
int kira_uikit_arena_set_display(kira_uikit_bridge_arena_t *arena,
                                 const kira_uikit_display_metrics_t *metrics) {
    if (arena == NULL || metrics == NULL) {
        return -EINVAL;
    }
    int rc = validate_display_metrics_struct(metrics);
    if (rc != 0) {
        return rc;
    }
    arena->display            = *metrics;
    arena->display_configured = true;
    return 0;
}

/*
 * Contract: kira_uikit_arena_step_lifecycle
 *   requires:   arena != NULL.
 *   ensures:    advances arena->lifecycle_state via kira_uikit_lifecycle_transition;
 *               flushes pending touch ring on transition out of ACTIVE/INACTIVE.
 *   terminates: O(1)
 *   effects:    updates arena->lifecycle_state and touch queue cursors on 0.
 */
int kira_uikit_arena_step_lifecycle(kira_uikit_bridge_arena_t *arena,
                                    kira_uikit_lifecycle_event_t event) {
    if (arena == NULL) {
        return -EINVAL;
    }
    kira_uikit_lifecycle_state_t next = arena->lifecycle_state;
    int rc = kira_uikit_lifecycle_transition(arena->lifecycle_state, event, &next);
    if (rc != 0) {
        return rc;
    }

    arena->lifecycle_state = next;
    if (next == KIRA_UIKIT_STATE_BACKGROUND ||
        next == KIRA_UIKIT_STATE_SUSPENDED ||
        next == KIRA_UIKIT_STATE_TERMINATED) {
        arena->touch_head  = 0U;
        arena->touch_tail  = 0U;
        arena->touch_count = 0U;
    }
    if (next == KIRA_UIKIT_STATE_TERMINATED) {
        arena->layer_count = 0U;
    }
    return 0;
}

/*
 * Contract: kira_uikit_arena_upsert_layer
 *   requires:   arena != NULL, layer != NULL, layer->layer_id != 0.
 *   ensures:    validates layer surface and view bounds; updates matching layer_id
 *               or appends up to layer_cap (returns -ENOSPC if full).
 *   terminates: O(layer_count)
 *   effects:    writes into arena->layers and updates arena->layer_count.
 */
int kira_uikit_arena_upsert_layer(kira_uikit_bridge_arena_t *arena,
                                  const kira_uikit_layer_desc_t *layer) {
    if (arena == NULL || layer == NULL || arena->layers == NULL) {
        return -EINVAL;
    }
    if (layer->layer_id == 0ULL) {
        return -EINVAL;
    }

    int rc = kira_cametal_validate_surface(&layer->surface);
    if (rc != 0) {
        return rc;
    }
    if (!is_valid_dim(layer->view.width_px) || !is_valid_dim(layer->view.height_px) ||
        !is_valid_refresh_hz(layer->view.refresh_hz)) {
        return -EINVAL;
    }
    if (layer->view.frame_period_ns != (KIRA_UIKIT_NS_PER_SEC / (uint64_t)layer->view.refresh_hz)) {
        return -EINVAL;
    }
    if (arena->display_configured) {
        if (layer->view.width_px > arena->display.width_px ||
            layer->view.height_px > arena->display.height_px) {
            return -ERANGE;
        }
    }

    for (uint32_t i = 0U; i < arena->layer_count; ++i) {
        if (arena->layers[i].layer_id == layer->layer_id) {
            arena->layers[i] = *layer;
            return 0;
        }
    }

    if (arena->layer_count >= arena->layer_cap) {
        return -ENOSPC;
    }
    arena->layers[arena->layer_count] = *layer;
    arena->layer_count++;
    return 0;
}

/*
 * Contract: kira_uikit_arena_enqueue_touch
 *   requires:   arena != NULL, ev != NULL.
 *   ensures:    requires ACTIVE lifecycle state and configured display; transforms
 *               and enqueues touch into arena->touch_ring (-ENOSPC if full).
 *   terminates: O(1)
 *   effects:    writes into arena->touch_ring or increments dropped_touches.
 */
int kira_uikit_arena_enqueue_touch(kira_uikit_bridge_arena_t *arena,
                                   const kira_uitouch_event_t *ev,
                                   bool clamp_to_safe_area) {
    if (arena == NULL || ev == NULL || arena->touch_ring == NULL || arena->touch_cap == 0U) {
        return -EINVAL;
    }
    if (arena->lifecycle_state != KIRA_UIKIT_STATE_ACTIVE) {
        return -EPERM;
    }
    if (!arena->display_configured) {
        return -EINVAL;
    }

    kira_wl_touch_msg_t msg;
    int rc = kira_uikit_transform_touch_safe(ev, &arena->display, clamp_to_safe_area, &msg);
    if (rc != 0) {
        return rc;
    }

    if (arena->touch_count >= arena->touch_cap) {
        arena->dropped_touches++;
        return -ENOSPC;
    }

    arena->touch_ring[arena->touch_tail] = msg;
    arena->touch_tail = (arena->touch_tail + 1U) % arena->touch_cap;
    arena->touch_count++;
    return 0;
}

/*
 * Contract: kira_uikit_arena_dequeue_touch
 *   requires:   arena != NULL, out_msg != NULL.
 *   ensures:    zeroes *out_msg and returns -EAGAIN if empty; otherwise pops FIFO
 *               message into *out_msg and returns 0.
 *   terminates: O(1)
 *   effects:    writes *out_msg and advances arena->touch_head / touch_count.
 */
int kira_uikit_arena_dequeue_touch(kira_uikit_bridge_arena_t *arena,
                                   kira_wl_touch_msg_t *out_msg) {
    if (out_msg != NULL) {
        memset(out_msg, 0, sizeof(*out_msg));
    }
    if (arena == NULL || out_msg == NULL || arena->touch_ring == NULL || arena->touch_cap == 0U) {
        return -EINVAL;
    }
    if (arena->touch_count == 0U) {
        return -EAGAIN;
    }

    *out_msg = arena->touch_ring[arena->touch_head];
    arena->touch_head = (arena->touch_head + 1U) % arena->touch_cap;
    arena->touch_count--;
    return 0;
}

/*
 * Contract: kira_ios_uikit_bridge_selftest
 *   requires:   none.
 *   ensures:    exercises surface, touch, pacing, view, batch, blit, safe-area/DPI,
 *               lifecycle FSM, and 2 MiB+ MADV_HUGEPAGE arena paths; returns 0 on pass.
 *   terminates: bounded by fixed test vectors.
 *   effects:    allocates and frees temporary test arenas; 0 B persistent side effects.
 */
int kira_ios_uikit_bridge_selftest(void) {
    kira_cametal_surface_t surf = {
        .width         = 1920U,
        .height        = 1080U,
        .stride        = 1920U * 4U,
        .drm_fourcc    = KIRA_CAMETAL_FOURCC_ARGB8888,
        .dmabuf_fd     = 3,
        .present_count = 1ULL,
        .opaque        = true,
        .sdr_nits      = 250U
    };

    if (kira_cametal_validate_surface(&surf) != 0) {
        return -1;
    }

    surf.drm_fourcc = KIRA_CAMETAL_FOURCC_XRGB8888;
    if (kira_cametal_validate_surface(&surf) != 0) {
        return -2;
    }

    surf.drm_fourcc = KIRA_CAMETAL_FOURCC_ABGR8888;
    surf.width      = KIRA_CAMETAL_MAX_DIM;
    surf.height     = KIRA_CAMETAL_MAX_DIM;
    surf.stride     = KIRA_CAMETAL_MAX_DIM * 4U;
    if (kira_cametal_validate_surface(&surf) != 0) {
        return -3;
    }

    /* Negative surface validation cases */
    if (kira_cametal_validate_surface(NULL) != -EINVAL) {
        return -4;
    }

    kira_cametal_surface_t bad = surf;
    bad.width = 0U;
    if (kira_cametal_validate_surface(&bad) != -EINVAL) {
        return -5;
    }

    bad = surf;
    bad.height = KIRA_CAMETAL_MAX_DIM + 1U;
    if (kira_cametal_validate_surface(&bad) != -EINVAL) {
        return -6;
    }

    bad = surf;
    bad.stride = bad.width * 4U - 1U;
    if (kira_cametal_validate_surface(&bad) != -EINVAL) {
        return -7;
    }

    bad = surf;
    bad.stride = UINT32_MAX;
    if (kira_cametal_validate_surface(&bad) != -EOVERFLOW) {
        return -8;
    }

    bad = surf;
    bad.drm_fourcc = KIRA_CAMETAL_FOURCC('N', 'V', '1', '2');
    if (kira_cametal_validate_surface(&bad) != -EINVAL) {
        return -9;
    }

    bad = surf;
    bad.dmabuf_fd = -1;
    if (kira_cametal_validate_surface(&bad) != -EBADF) {
        return -10;
    }

    bad = surf;
    bad.stride = bad.width * 4U + 1U;
    if (kira_cametal_validate_surface(&bad) != -EINVAL) {
        return -21;
    }

    bad = surf;
    bad.sdr_nits = KIRA_CAMETAL_MAX_SDR_NITS + 1U;
    if (kira_cametal_validate_surface(&bad) != -EINVAL) {
        return -22;
    }

    /* UITouch -> Wayland translation cases */
    kira_uitouch_event_t ev = {
        .touch_id     = 0U,
        .x_q16        = (100 << 16) + 0x8000, /* 100.5 */
        .y_q16        = (200 << 16) + 0x4000, /* 200.25 */
        .pressure_q16 = 65536U,
        .phase        = KIRA_UITOUCH_PHASE_BEGAN,
        .timestamp_ms = 12345U
    };
    kira_wl_touch_msg_t msg;

    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != 0) {
        return -11;
    }
    if (msg.wl_opcode != KIRA_WL_TOUCH_DOWN || msg.id != 0 ||
        msg.x_fixed24_8 != ((100 << 8) + 128) ||
        msg.y_fixed24_8 != ((200 << 8) + 64) ||
        msg.time_ms != 12345U) {
        return -12;
    }

    /* Clamping negative, upper-bound, and INT32 extremes + MOVED */
    ev.touch_id = KIRA_UITOUCH_MAX_ID;
    ev.x_q16    = -(50 << 16);
    ev.y_q16    = (2000 << 16);
    ev.phase    = KIRA_UITOUCH_PHASE_MOVED;
    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != 0) {
        return -13;
    }
    if (msg.wl_opcode != KIRA_WL_TOUCH_MOTION || msg.id != 9 ||
        msg.x_fixed24_8 != 0 || msg.y_fixed24_8 != (1080 << 8)) {
        return -14;
    }

    ev.x_q16 = INT32_MIN;
    ev.y_q16 = INT32_MAX;
    if (kira_uikit_translate_touch(&ev, KIRA_CAMETAL_MAX_DIM, KIRA_CAMETAL_MAX_DIM, &msg) != 0 ||
        msg.x_fixed24_8 != 0 ||
        msg.y_fixed24_8 != (int32_t)(KIRA_CAMETAL_MAX_DIM << 8)) {
        return -23;
    }

    /* STATIONARY -> MOTION, ENDED -> UP, CANCELLED -> CANCEL */
    ev.phase = KIRA_UITOUCH_PHASE_STATIONARY;
    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != 0 ||
        msg.wl_opcode != KIRA_WL_TOUCH_MOTION) {
        return -15;
    }

    ev.phase = KIRA_UITOUCH_PHASE_ENDED;
    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != 0 ||
        msg.wl_opcode != KIRA_WL_TOUCH_UP) {
        return -16;
    }

    ev.phase = KIRA_UITOUCH_PHASE_CANCELLED;
    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != 0 ||
        msg.wl_opcode != KIRA_WL_TOUCH_CANCEL) {
        return -17;
    }

    /* Invalid touch inputs must fail closed and zero output */
    ev.touch_id = KIRA_UITOUCH_MAX_ID + 1U;
    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != -EINVAL ||
        msg.wl_opcode != 0U || msg.id != 0 || msg.time_ms != 0U) {
        return -18;
    }

    ev.touch_id = 0U;
    ev.phase    = (kira_uitouch_phase_t)99;
    if (kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) != -EINVAL) {
        return -19;
    }

    if (kira_uikit_translate_touch(NULL, 1920U, 1080U, &msg) != -EINVAL ||
        kira_uikit_translate_touch(&ev, 1920U, 1080U, NULL) != -EINVAL ||
        kira_uikit_translate_touch(&ev, 0U, 1080U, &msg) != -EINVAL) {
        return -20;
    }

    /* Floating-point coordinate clamping against NaN, Inf, and overflow */
    int32_t q16 = 0;
    if (clamp_cgfloat_to_q16((double)NAN, 1920U, &q16) != -EINVAL ||
        clamp_cgfloat_to_q16((double)INFINITY, 1920U, &q16) != -EINVAL ||
        clamp_cgfloat_to_q16(-(double)INFINITY, 1920U, &q16) != -EINVAL ||
        clamp_cgfloat_to_q16(100.0, 1920U, NULL) != -EINVAL) {
        return -24;
    }
    if (clamp_cgfloat_to_q16(-25.0, 1920U, &q16) != 0 || q16 != 0 ||
        clamp_cgfloat_to_q16(1e18, 1920U, &q16) != 0 || q16 != (1920 << 16) ||
        clamp_cgfloat_to_q16(12.5, 1920U, &q16) != 0 || q16 != ((12 << 16) + 0x8000)) {
        return -25;
    }

    /* Adaptive refresh-rate and frame-pacing bounds (10-120Hz) */
    uint64_t period_ns = 0ULL;
    uint32_t paced_hz = 0U;
    if (kira_uikit_validate_frame_pacing(10U, 120U, 10U, &period_ns) != 0 ||
        period_ns != 100000000ULL ||
        kira_uikit_validate_frame_pacing(10U, 120U, 60U, &period_ns) != 0 ||
        period_ns != 16666666ULL ||
        kira_uikit_validate_frame_pacing(10U, 120U, 120U, &period_ns) != 0 ||
        period_ns != 8333333ULL) {
        return -26;
    }
    if (kira_uikit_validate_frame_pacing(9U, 120U, 60U, &period_ns) != -EINVAL ||
        kira_uikit_validate_frame_pacing(10U, 121U, 60U, &period_ns) != -EINVAL ||
        kira_uikit_validate_frame_pacing(60U, 120U, 30U, &period_ns) != -EINVAL ||
        kira_uikit_validate_frame_pacing(10U, 60U, 90U, &period_ns) != -EINVAL ||
        kira_uikit_validate_frame_pacing(10U, 120U, 60U, NULL) != -EINVAL) {
        return -27;
    }
    if (validate_frame_pacing_fp((double)NAN, &paced_hz, &period_ns) != -EINVAL ||
        validate_frame_pacing_fp((double)INFINITY, &paced_hz, &period_ns) != -EINVAL ||
        validate_frame_pacing_fp(9.5, &paced_hz, &period_ns) != -EINVAL ||
        validate_frame_pacing_fp(120.5, &paced_hz, &period_ns) != -EINVAL ||
        validate_frame_pacing_fp(60.0, &paced_hz, &period_ns) != 0 ||
        paced_hz != 60U || period_ns != 16666666ULL) {
        return -28;
    }

    /* View descriptor fail-closed validation and geometry clamping */
    kira_uikit_view_desc_t vdesc = {
        .origin_x             = 100.0,
        .origin_y             = 200.0,
        .width                = 3000.0,
        .height               = 2000.0,
        .min_refresh_hz       = 10U,
        .max_refresh_hz       = 120U,
        .preferred_refresh_hz = 120U
    };
    kira_uikit_resolved_view_t resolved;
    if (kira_uikit_validate_view_desc(&vdesc, 1920U, 1080U, &resolved) != 0 ||
        resolved.origin_x_q16 != (100 << 16) ||
        resolved.origin_y_q16 != (200 << 16) ||
        resolved.width_px != 1820U ||
        resolved.height_px != 880U ||
        resolved.refresh_hz != 120U ||
        resolved.frame_period_ns != 8333333ULL) {
        return -29;
    }

    kira_uikit_view_desc_t bad_vdesc = vdesc;
    bad_vdesc.origin_x = (double)NAN;
    if (kira_uikit_validate_view_desc(&bad_vdesc, 1920U, 1080U, &resolved) != -EINVAL ||
        resolved.width_px != 0U || resolved.refresh_hz != 0U) {
        return -30;
    }

    bad_vdesc = vdesc;
    bad_vdesc.width = 0.0;
    if (kira_uikit_validate_view_desc(&bad_vdesc, 1920U, 1080U, &resolved) != -EINVAL) {
        return -31;
    }

    bad_vdesc = vdesc;
    bad_vdesc.preferred_refresh_hz = 240U;
    if (kira_uikit_validate_view_desc(&bad_vdesc, 1920U, 1080U, &resolved) != -EINVAL ||
        kira_uikit_validate_view_desc(NULL, 1920U, 1080U, &resolved) != -EINVAL ||
        kira_uikit_validate_view_desc(&vdesc, 1920U, 1080U, NULL) != -EINVAL) {
        return -32;
    }

    /* @1x/@2x/@3x touch-frame batching with WL_TOUCH_FRAME termination */
    kira_uitouch_event_t batch_in[2] = {
        {
            .touch_id     = 0U,
            .x_q16        = (100 << 16),
            .y_q16        = (200 << 16),
            .pressure_q16 = 65536U,
            .phase        = KIRA_UITOUCH_PHASE_BEGAN,
            .timestamp_ms = 500U
        },
        {
            .touch_id     = 1U,
            .x_q16        = (800 << 16),
            .y_q16        = (500 << 16),
            .pressure_q16 = 65536U,
            .phase        = KIRA_UITOUCH_PHASE_MOVED,
            .timestamp_ms = 501U
        }
    };
    kira_wl_touch_batch_t batch_out;
    if (kira_uikit_batch_touch_frame(batch_in, 2U, KIRA_UIKIT_SCALE_3X,
                                     1920U, 1080U, 502U, &batch_out) != 0 ||
        batch_out.count != 3U ||
        batch_out.scale_factor != KIRA_UIKIT_SCALE_3X ||
        batch_out.msgs[0].x_fixed24_8 != (300 << 8) ||
        batch_out.msgs[0].y_fixed24_8 != (600 << 8) ||
        batch_out.msgs[1].x_fixed24_8 != (1920 << 8) ||
        batch_out.msgs[1].y_fixed24_8 != (1080 << 8) ||
        batch_out.msgs[2].wl_opcode != KIRA_WL_TOUCH_FRAME ||
        batch_out.msgs[2].time_ms != 502U) {
        return -33;
    }

    if (kira_uikit_batch_touch_frame(batch_in, 0U, KIRA_UIKIT_SCALE_1X,
                                     1920U, 1080U, 502U, &batch_out) != -EINVAL ||
        kira_uikit_batch_touch_frame(batch_in, 2U, 4U,
                                     1920U, 1080U, 502U, &batch_out) != -EINVAL ||
        kira_uikit_batch_touch_frame(batch_in, KIRA_UITOUCH_BATCH_MAX + 1U, KIRA_UIKIT_SCALE_2X,
                                     1920U, 1080U, 502U, &batch_out) != -EINVAL) {
        return -34;
    }

    /* Dirty-rect validation and blitting bounds helpers */
    kira_cg_surface_t cg_src = { .width = 800U, .height = 600U, .stride_bytes = 800U * 4U, .bpp = 4U };
    kira_cg_surface_t cg_dst = { .width = 1024U, .height = 768U, .stride_bytes = 1024U * 4U, .bpp = 4U };
    kira_cg_rect_t dirty = { .x = 700U, .y = 500U, .width = 200U, .height = 200U };
    kira_cg_rect_t clamped_src;
    kira_cg_rect_t clamped_dst;
    size_t row_bytes = 0U;

    if (kira_cg_validate_dirty_rect(&cg_src, &dirty, &clamped_src) != 0 ||
        clamped_src.width != 100U || clamped_src.height != 100U) {
        return -35;
    }

    if (kira_cg_compute_blit_bounds(&cg_src, &cg_dst, &dirty, 950U, 700U,
                                    &clamped_src, &clamped_dst, &row_bytes) != 0 ||
        clamped_src.width != 74U || clamped_src.height != 68U ||
        clamped_dst.x != 950U || clamped_dst.y != 700U ||
        clamped_dst.width != 74U || clamped_dst.height != 68U ||
        row_bytes != (size_t)74U * 4U) {
        return -36;
    }

    kira_cg_rect_t oob_dirty = { .x = 800U, .y = 0U, .width = 10U, .height = 10U };
    if (kira_cg_validate_dirty_rect(&cg_src, &oob_dirty, &clamped_src) != -ERANGE ||
        kira_cg_compute_blit_bounds(&cg_src, &cg_dst, &dirty, 1024U, 0U,
                                    &clamped_src, &clamped_dst, &row_bytes) != -ERANGE) {
        return -37;
    }

    /* Safe-area, scale, and DPI resolution */
    kira_uikit_safe_area_t insets = {
        .top_pt    = 59U,
        .bottom_pt = 34U,
        .left_pt   = 0U,
        .right_pt  = 0U
    };
    kira_uikit_display_metrics_t metrics;
    if (kira_uikit_resolve_display_metrics(1179U, 2556U, KIRA_UIKIT_SCALE_3X,
                                           460U, &insets, &metrics) != 0 ||
        metrics.safe_rect_px.x != 0U ||
        metrics.safe_rect_px.y != 177U ||
        metrics.safe_rect_px.width != 1179U ||
        metrics.safe_rect_px.height != (2556U - 177U - 102U)) {
        return -38;
    }

    /* Safe-area overflow / excessive inset and invalid DPI/scale rejection */
    kira_uikit_safe_area_t bad_insets = { .top_pt = 500U, .bottom_pt = 500U, .left_pt = 0U, .right_pt = 0U };
    if (kira_uikit_resolve_display_metrics(1179U, 2556U, KIRA_UIKIT_SCALE_3X,
                                           460U, &bad_insets, &metrics) != -ERANGE ||
        kira_uikit_resolve_display_metrics(1179U, 2556U, 4U,
                                           460U, &insets, &metrics) != -EINVAL ||
        kira_uikit_resolve_display_metrics(1179U, 2556U, KIRA_UIKIT_SCALE_3X,
                                           KIRA_UIKIT_MIN_DPI - 1U, &insets, &metrics) != -EINVAL ||
        kira_uikit_resolve_display_metrics(1179U, 2556U, KIRA_UIKIT_SCALE_3X,
                                           KIRA_UIKIT_MAX_DPI + 1U, &insets, &metrics) != -EINVAL) {
        return -39;
    }

    /* Re-resolve valid metrics and test safe-area touch clamping */
    if (kira_uikit_resolve_display_metrics(1179U, 2556U, KIRA_UIKIT_SCALE_3X,
                                           460U, &insets, &metrics) != 0) {
        return -40;
    }
    kira_uitouch_event_t safe_ev = {
        .touch_id     = 2U,
        .x_q16        = (100 << 16),
        .y_q16        = (10 << 16), /* 30 px scaled < 177 px top safe inset */
        .pressure_q16 = 65536U,
        .phase        = KIRA_UITOUCH_PHASE_BEGAN,
        .timestamp_ms = 900U
    };
    if (kira_uikit_transform_touch_safe(&safe_ev, &metrics, true, &msg) != 0 ||
        msg.x_fixed24_8 != (300 << 8) ||
        msg.y_fixed24_8 != (177 << 8)) {
        return -41;
    }
    if (kira_uikit_transform_touch_safe(&safe_ev, &metrics, false, &msg) != 0 ||
        msg.y_fixed24_8 != (30 << 8)) {
        return -42;
    }

    /* Lifecycle FSM transition validation */
    kira_uikit_lifecycle_state_t st = KIRA_UIKIT_STATE_UNINITIALIZED;
    if (kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_DID_BECOME_ACTIVE, &st) != -EPERM ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_DID_FINISH_LAUNCHING, &st) != 0 ||
        st != KIRA_UIKIT_STATE_INACTIVE ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_DID_BECOME_ACTIVE, &st) != 0 ||
        st != KIRA_UIKIT_STATE_ACTIVE ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_WILL_RESIGN_ACTIVE, &st) != 0 ||
        st != KIRA_UIKIT_STATE_INACTIVE ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_DID_ENTER_BACKGROUND, &st) != 0 ||
        st != KIRA_UIKIT_STATE_BACKGROUND ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_DID_SUSPEND, &st) != 0 ||
        st != KIRA_UIKIT_STATE_SUSPENDED ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_WILL_ENTER_FOREGROUND, &st) != 0 ||
        st != KIRA_UIKIT_STATE_INACTIVE ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_WILL_TERMINATE, &st) != 0 ||
        st != KIRA_UIKIT_STATE_TERMINATED ||
        kira_uikit_lifecycle_transition(st, KIRA_UIKIT_EV_DID_FINISH_LAUNCHING, &st) != -EPERM) {
        return -43;
    }

    /* 2 MiB+ MADV_HUGEPAGE arena (> 4 MiB, proving no 4 MiB cap) */
    kira_uikit_bridge_arena_t arena;
    if (kira_uikit_arena_init(&arena, 256U, 262144U, true) != 0) {
        return -44;
    }
    if (arena.total_bytes <= (4U * 1024U * 1024U) ||
        !kira_huge_truss_buf_valid(&arena.backing, arena.total_bytes)) {
        kira_uikit_arena_destroy(&arena);
        return -45;
    }
    if (kira_uikit_arena_set_display(&arena, &metrics) != 0) {
        kira_uikit_arena_destroy(&arena);
        return -46;
    }

    /* Reject touch enqueue before ACTIVE */
    if (kira_uikit_arena_enqueue_touch(&arena, &safe_ev, true) != -EPERM) {
        kira_uikit_arena_destroy(&arena);
        return -47;
    }
    if (kira_uikit_arena_step_lifecycle(&arena, KIRA_UIKIT_EV_DID_FINISH_LAUNCHING) != 0 ||
        kira_uikit_arena_step_lifecycle(&arena, KIRA_UIKIT_EV_DID_BECOME_ACTIVE) != 0) {
        kira_uikit_arena_destroy(&arena);
        return -48;
    }

    /* Layer upsert + touch enqueue/dequeue + background flush */
    kira_uikit_layer_desc_t layer = {
        .layer_id      = 101ULL,
        .surface       = {
            .width         = 1179U,
            .height        = 2556U,
            .stride        = 1179U * 4U,
            .drm_fourcc    = KIRA_CAMETAL_FOURCC_ARGB8888,
            .dmabuf_fd     = 4,
            .present_count = 1ULL,
            .opaque        = true,
            .sdr_nits      = 600U
        },
        .view          = {
            .origin_x_q16    = 0,
            .origin_y_q16    = 0,
            .width_px        = 1179U,
            .height_px       = 2556U,
            .refresh_hz      = 120U,
            .frame_period_ns = 8333333ULL
        },
        .z_order       = 1U,
        .visible       = true,
        .needs_display = true
    };
    if (kira_uikit_arena_upsert_layer(&arena, &layer) != 0 ||
        arena.layer_count != 1U) {
        kira_uikit_arena_destroy(&arena);
        return -49;
    }
    layer.z_order = 2U;
    if (kira_uikit_arena_upsert_layer(&arena, &layer) != 0 ||
        arena.layer_count != 1U ||
        arena.layers[0].z_order != 2U) {
        kira_uikit_arena_destroy(&arena);
        return -50;
    }

    if (kira_uikit_arena_enqueue_touch(&arena, &safe_ev, true) != 0 ||
        arena.touch_count != 1U ||
        kira_uikit_arena_dequeue_touch(&arena, &msg) != 0 ||
        msg.y_fixed24_8 != (177 << 8) ||
        arena.touch_count != 0U ||
        kira_uikit_arena_dequeue_touch(&arena, &msg) != -EAGAIN) {
        kira_uikit_arena_destroy(&arena);
        return -51;
    }

    if (kira_uikit_arena_enqueue_touch(&arena, &safe_ev, true) != 0 ||
        kira_uikit_arena_step_lifecycle(&arena, KIRA_UIKIT_EV_WILL_RESIGN_ACTIVE) != 0 ||
        kira_uikit_arena_step_lifecycle(&arena, KIRA_UIKIT_EV_DID_ENTER_BACKGROUND) != 0 ||
        arena.touch_count != 0U) {
        kira_uikit_arena_destroy(&arena);
        return -52;
    }

    kira_uikit_arena_destroy(&arena);
    if (arena.backing.ptr != NULL || arena.layers != NULL) {
        return -53;
    }

    return 0;
}
