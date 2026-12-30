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
 * Contract: uikit_sanitize_touch_event
 *   requires:   ev != NULL, out_opcode != NULL.
 *   ensures:    zeroes *out_opcode on error; returns 0 iff ev->touch_id <=
 *               KIRA_UITOUCH_MAX_ID and ev->phase maps to a valid Wayland opcode.
 *   terminates: O(1)
 *   effects:    writes *out_opcode only.
 */
static int uikit_sanitize_touch_event(const kira_uitouch_event_t *ev,
                                      uint32_t *out_opcode) {
    if (out_opcode != NULL) {
        *out_opcode = 0U;
    }
    if (ev == NULL || out_opcode == NULL) {
        return -EINVAL;
    }
    if (ev->touch_id > KIRA_UITOUCH_MAX_ID) {
        return -EINVAL;
    }
    return map_touch_phase(ev->phase, out_opcode);
}

/*
 * Contract: uikit_alloc_staging_ring_tier
 *   requires:   out_buf != NULL, out_bytes != NULL, entry_count > 0,
 *               entry_size > 0, align is a power of two.
 *   ensures:    zeroes *out_buf and *out_bytes on error; rejects multiply/align
 *               overflow (-EOVERFLOW) with no 4 MiB cap. On 0, backs at least
 *               entry_count * entry_size aligned bytes via kira_huge_alloc_tier
 *               (2 MiB MADV_HUGEPAGE when prefer_hugepage or >= 2 MiB) passing
 *               kira_huge_truss_buf_valid. Caller must release via kira_huge_free.
 *   terminates: O(1)
 *   effects:    allocates virtual/heap backing into *out_buf; writes *out_bytes.
 */
static int uikit_alloc_staging_ring_tier(size_t entry_count,
                                         size_t entry_size,
                                         size_t align,
                                         bool prefer_hugepage,
                                         kira_huge_buf_t *out_buf,
                                         size_t *out_bytes) {
    if (out_buf != NULL) {
        memset(out_buf, 0, sizeof(*out_buf));
    }
    if (out_bytes != NULL) {
        *out_bytes = 0U;
    }
    if (out_buf == NULL || out_bytes == NULL) {
        return -EINVAL;
    }
    if (entry_count == 0U || entry_size == 0U || !kira_huge_truss_is_pow2(align)) {
        return -EINVAL;
    }
    if (entry_count > SIZE_MAX / entry_size) {
        return -EOVERFLOW;
    }

    size_t raw_bytes = entry_count * entry_size;
    size_t aligned_bytes = kira_huge_align_up(raw_bytes, align);
    if (aligned_bytes == 0U) {
        return -EOVERFLOW;
    }

    size_t alloc_bytes = aligned_bytes;
    if (prefer_hugepage && alloc_bytes < KIRA_HUGEPAGE_SIZE) {
        alloc_bytes = KIRA_HUGEPAGE_SIZE;
    }

    kira_huge_tier_t tier = (prefer_hugepage || alloc_bytes >= KIRA_HUGEPAGE_SIZE)
                            ? KIRA_HUGE_TIER_2M
                            : kira_huge_select_tier(alloc_bytes);
    if (!kira_huge_alloc_tier(alloc_bytes, tier, true, out_buf)) {
        memset(out_buf, 0, sizeof(*out_buf));
        return -ENOMEM;
    }
    if (!kira_huge_truss_buf_valid(out_buf, alloc_bytes)) {
        kira_huge_free(out_buf);
        memset(out_buf, 0, sizeof(*out_buf));
        return -ENOMEM;
    }

    *out_bytes = aligned_bytes;
    return 0;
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

    if (ox_q16 < 0 || oy_q16 < 0) {
        return -EINVAL;
    }
    uint32_t origin_x_ceil = (uint32_t)(((uint64_t)(uint32_t)ox_q16 + 0xFFFFULL) >> 16);
    uint32_t origin_y_ceil = (uint32_t)(((uint64_t)(uint32_t)oy_q16 + 0xFFFFULL) >> 16);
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
    uint32_t opcode = 0U;
    if (uikit_sanitize_touch_event(in, &opcode) != 0) {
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
        uint32_t opcode = 0U;
        if (uikit_sanitize_touch_event(ev, &opcode) != 0) {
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
    uint32_t opcode = 0U;
    if (uikit_sanitize_touch_event(in, &opcode) != 0) {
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

    size_t backed_bytes = 0U;
    int alloc_rc = uikit_alloc_staging_ring_tier(total_bytes,
                                                 1U,
                                                 KIRA_UIKIT_ARENA_ALIGN,
                                                 prefer_hugepage,
                                                 &arena->backing,
                                                 &backed_bytes);
    if (alloc_rc != 0) {
        memset(arena, 0, sizeof(*arena));
        return alloc_rc;
    }

    uint8_t *base = (uint8_t *)arena->backing.ptr;
    arena->layers          = (layer_cap > 0U) ? (kira_uikit_layer_desc_t *)(void *)base : NULL;
    arena->touch_ring      = (touch_cap > 0U) ? (kira_wl_touch_msg_t *)(void *)(base + layer_bytes) : NULL;
    arena->layer_cap       = layer_cap;
    arena->touch_cap       = touch_cap;
    arena->total_bytes     = backed_bytes;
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
 *   ensures:    rejects invalid lifecycle state (-EINVAL) and TERMINATED (-EPERM);
 *               validates metrics and stores display configuration in arena.
 *   terminates: O(1)
 *   effects:    updates arena->display and arena->display_configured on 0.
 */
int kira_uikit_arena_set_display(kira_uikit_bridge_arena_t *arena,
                                 const kira_uikit_display_metrics_t *metrics) {
    if (arena == NULL || metrics == NULL) {
        return -EINVAL;
    }
    if (!is_valid_lifecycle_state(arena->lifecycle_state)) {
        return -EINVAL;
    }
    if (arena->lifecycle_state == KIRA_UIKIT_STATE_TERMINATED) {
        return -EPERM;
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
 *   ensures:    rejects invalid lifecycle state (-EINVAL) and TERMINATED (-EPERM);
 *               validates layer surface and view bounds; updates matching layer_id
 *               or appends up to layer_cap (returns -ENOSPC if full).
 *   terminates: O(layer_count)
 *   effects:    writes into arena->layers and updates arena->layer_count.
 */
int kira_uikit_arena_upsert_layer(kira_uikit_bridge_arena_t *arena,
                                  const kira_uikit_layer_desc_t *layer) {
    if (arena == NULL || layer == NULL || arena->layers == NULL) {
        return -EINVAL;
    }
    if (!is_valid_lifecycle_state(arena->lifecycle_state)) {
        return -EINVAL;
    }
    if (arena->lifecycle_state == KIRA_UIKIT_STATE_TERMINATED) {
        return -EPERM;
    }
    if (arena->layer_count > arena->layer_cap) {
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
    if (layer->view.origin_x_q16 < 0 || layer->view.origin_y_q16 < 0) {
        return -ERANGE;
    }
    if (arena->display_configured) {
        rc = validate_display_metrics_struct(&arena->display);
        if (rc != 0) {
            return rc;
        }
        uint32_t ox_ceil = (uint32_t)(((uint64_t)(uint32_t)layer->view.origin_x_q16 + 0xFFFFULL) >> 16);
        uint32_t oy_ceil = (uint32_t)(((uint64_t)(uint32_t)layer->view.origin_y_q16 + 0xFFFFULL) >> 16);
        if (ox_ceil >= arena->display.width_px || oy_ceil >= arena->display.height_px) {
            return -ERANGE;
        }
        if (layer->view.width_px > (arena->display.width_px - ox_ceil) ||
            layer->view.height_px > (arena->display.height_px - oy_ceil)) {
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
 * Contract: uikit_touch_ring_invariant_ok
 *   requires:   none (NULL-safe).
 *   ensures:    returns true iff arena has a non-NULL touch_ring, touch_cap > 0,
 *               cursors within [0..touch_cap), touch_count <= touch_cap, and
 *               (touch_head + touch_count) % touch_cap == touch_tail.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
static bool uikit_touch_ring_invariant_ok(const kira_uikit_bridge_arena_t *arena) {
    if (arena == NULL || arena->touch_ring == NULL || arena->touch_cap == 0U) {
        return false;
    }
    if (arena->touch_head >= arena->touch_cap ||
        arena->touch_tail >= arena->touch_cap ||
        arena->touch_count > arena->touch_cap) {
        return false;
    }
    uint64_t expected_tail = ((uint64_t)arena->touch_head + (uint64_t)arena->touch_count) %
                             (uint64_t)arena->touch_cap;
    return expected_tail == (uint64_t)arena->touch_tail;
}

/*
 * Contract: kira_uikit_arena_enqueue_touch
 *   requires:   arena != NULL, ev != NULL.
 *   ensures:    requires ACTIVE lifecycle state, valid touch ring invariant, and
 *               configured display; transforms and enqueues touch into
 *               arena->touch_ring (-ENOSPC if full).
 *   terminates: O(1)
 *   effects:    writes into arena->touch_ring or increments dropped_touches.
 */
int kira_uikit_arena_enqueue_touch(kira_uikit_bridge_arena_t *arena,
                                   const kira_uitouch_event_t *ev,
                                   bool clamp_to_safe_area) {
    if (ev == NULL || !uikit_touch_ring_invariant_ok(arena)) {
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
    arena->touch_tail = (uint32_t)(((uint64_t)arena->touch_tail + 1ULL) %
                                   (uint64_t)arena->touch_cap);
    arena->touch_count++;
    return 0;
}

/*
 * Contract: kira_uikit_arena_dequeue_touch
 *   requires:   arena != NULL, out_msg != NULL.
 *   ensures:    zeroes *out_msg and returns -EINVAL on invalid ring invariant or
 *               -EAGAIN if empty; otherwise pops FIFO message into *out_msg and returns 0.
 *   terminates: O(1)
 *   effects:    writes *out_msg and advances arena->touch_head / touch_count.
 */
int kira_uikit_arena_dequeue_touch(kira_uikit_bridge_arena_t *arena,
                                   kira_wl_touch_msg_t *out_msg) {
    if (out_msg != NULL) {
        memset(out_msg, 0, sizeof(*out_msg));
    }
    if (out_msg == NULL || !uikit_touch_ring_invariant_ok(arena)) {
        return -EINVAL;
    }
    if (arena->touch_count == 0U) {
        return -EAGAIN;
    }

    *out_msg = arena->touch_ring[arena->touch_head];
    memset(&arena->touch_ring[arena->touch_head], 0, sizeof(arena->touch_ring[arena->touch_head]));
    arena->touch_head = (uint32_t)(((uint64_t)arena->touch_head + 1ULL) %
                                   (uint64_t)arena->touch_cap);
    arena->touch_count--;
    return 0;
}

/*
 * Contract: is_valid_node_kind
 *   requires:   none.
 *   ensures:    returns true iff kind is a defined kira_uikit_node_kind_t value.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_node_kind(kira_uikit_node_kind_t kind) {
    return kind >= KIRA_UIKIT_NODE_WINDOW &&
           kind <= KIRA_UIKIT_NODE_SWIFTUI_HOST;
}

/*
 * Contract: is_valid_resolved_view
 *   requires:   v != NULL.
 *   ensures:    returns true iff v has non-negative origin, valid dimensions,
 *               valid refresh_hz in [10..120], and matching frame_period_ns.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
static bool is_valid_resolved_view(const kira_uikit_resolved_view_t *v) {
    if (v == NULL) {
        return false;
    }
    if (v->origin_x_q16 < 0 || v->origin_y_q16 < 0) {
        return false;
    }
    if (!is_valid_dim(v->width_px) || !is_valid_dim(v->height_px)) {
        return false;
    }
    if (!is_valid_refresh_hz(v->refresh_hz)) {
        return false;
    }
    if (v->frame_period_ns != (KIRA_UIKIT_NS_PER_SEC / (uint64_t)v->refresh_hz)) {
        return false;
    }
    return true;
}

/*
 * Contract: node_effectively_visible
 *   requires:   table != NULL, idx < table->count.
 *   ensures:    walks ancestor chain up to KIRA_UIKIT_MAX_HIERARCHY_DEPTH;
 *               returns true iff node and all ancestors are visible with opacity > 0.
 *   terminates: O(table->count * KIRA_UIKIT_MAX_HIERARCHY_DEPTH)
 *   effects:    none (pure read)
 */
static bool node_effectively_visible(const kira_uikit_layer_table_t *table, uint32_t idx) {
    if (table == NULL || table->nodes == NULL || idx >= table->count) {
        return false;
    }
    uint32_t cur = idx;
    for (uint32_t depth = 0U; depth < KIRA_UIKIT_MAX_HIERARCHY_DEPTH; ++depth) {
        const kira_uikit_layer_node_t *n = &table->nodes[cur];
        if (!n->visible || n->opacity_q16 == 0U) {
            return false;
        }
        if (n->parent_id == 0ULL) {
            return true;
        }
        uint32_t pidx = 0U;
        if (kira_uikit_layer_table_find(table, n->parent_id, &pidx) != 0) {
            return false;
        }
        cur = pidx;
    }
    return false;
}

/*
 * Contract: node_contains_point
 *   requires:   node != NULL.
 *   ensures:    returns true iff pixel coordinate (x_px, y_px) falls within
 *               [origin_px, origin_px + extent_px) for node->frame.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
static bool node_contains_point(const kira_uikit_layer_node_t *node,
                                uint32_t x_px,
                                uint32_t y_px) {
    if (node == NULL || node->frame.origin_x_q16 < 0 || node->frame.origin_y_q16 < 0) {
        return false;
    }
    uint32_t nx = (uint32_t)((uint64_t)node->frame.origin_x_q16 >> 16);
    uint32_t ny = (uint32_t)((uint64_t)node->frame.origin_y_q16 >> 16);
    if (x_px < nx || y_px < ny) {
        return false;
    }
    return ((x_px - nx) < node->frame.width_px) &&
           ((y_px - ny) < node->frame.height_px);
}

/*
 * Contract: is_descendant_of
 *   requires:   table != NULL, candidate_id != 0, ancestor_id != 0.
 *   ensures:    returns true iff candidate_id == ancestor_id or ancestor_id lies
 *               on candidate_id's parent chain within KIRA_UIKIT_MAX_HIERARCHY_DEPTH.
 *   terminates: O(table->count * KIRA_UIKIT_MAX_HIERARCHY_DEPTH)
 *   effects:    none (pure read)
 */
static bool is_descendant_of(const kira_uikit_layer_table_t *table,
                             uint64_t candidate_id,
                             uint64_t ancestor_id) {
    if (table == NULL || candidate_id == 0ULL || ancestor_id == 0ULL) {
        return false;
    }
    uint64_t cur_id = candidate_id;
    for (uint32_t depth = 0U; depth < KIRA_UIKIT_MAX_HIERARCHY_DEPTH; ++depth) {
        if (cur_id == ancestor_id) {
            return true;
        }
        uint32_t idx = 0U;
        if (kira_uikit_layer_table_find(table, cur_id, &idx) != 0) {
            return false;
        }
        cur_id = table->nodes[idx].parent_id;
        if (cur_id == 0ULL) {
            return false;
        }
    }
    return false;
}

/*
 * Contract: isqrt_u64
 *   requires:   none.
 *   ensures:    returns floor(sqrt(val)) without floating-point or overflow.
 *   terminates: <= 32 iterations
 *   effects:    none (pure)
 */
static uint32_t isqrt_u64(uint64_t val) {
    uint64_t res = 0ULL;
    uint64_t bit = (uint64_t)1ULL << 62;
    while (bit > val) {
        bit >>= 2;
    }
    while (bit != 0ULL) {
        if (val >= res + bit) {
            val -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return (uint32_t)res;
}

/*
 * Contract: kira_uikit_arena_find_layer
 *   requires:   arena != NULL, out_index != NULL, layer_id != 0.
 *   ensures:    zeroes *out_index on error; on 0, *out_index < arena->layer_count
 *               and arena->layers[*out_index].layer_id == layer_id; returns -ENOENT if absent.
 *   terminates: O(layer_count)
 *   effects:    writes *out_index only.
 */
int kira_uikit_arena_find_layer(const kira_uikit_bridge_arena_t *arena,
                                uint64_t layer_id,
                                uint32_t *out_index) {
    if (out_index != NULL) {
        *out_index = 0U;
    }
    if (arena == NULL || out_index == NULL || arena->layers == NULL || layer_id == 0ULL) {
        return -EINVAL;
    }
    if (arena->layer_count > arena->layer_cap) {
        return -EINVAL;
    }
    for (uint32_t i = 0U; i < arena->layer_count; ++i) {
        if (arena->layers[i].layer_id == layer_id) {
            *out_index = i;
            return 0;
        }
    }
    return -ENOENT;
}

/*
 * Contract: kira_uikit_arena_remove_layer
 *   requires:   arena != NULL, layer_id != 0.
 *   ensures:    removes matching layer_id preserving table bounds and decrements
 *               arena->layer_count; returns -ENOENT if not found.
 *   terminates: O(layer_count)
 *   effects:    updates arena->layers and arena->layer_count.
 */
int kira_uikit_arena_remove_layer(kira_uikit_bridge_arena_t *arena,
                                  uint64_t layer_id) {
    if (arena == NULL || arena->layers == NULL || layer_id == 0ULL) {
        return -EINVAL;
    }
    uint32_t idx = 0U;
    int rc = kira_uikit_arena_find_layer(arena, layer_id, &idx);
    if (rc != 0) {
        return rc;
    }
    uint32_t last = arena->layer_count - 1U;
    if (idx < last) {
        arena->layers[idx] = arena->layers[last];
    }
    memset(&arena->layers[last], 0, sizeof(arena->layers[last]));
    arena->layer_count = last;
    return 0;
}

/*
 * Contract: kira_uikit_layer_table_init
 *   requires:   table != NULL, capacity > 0.
 *   ensures:    zeroes *table on error; on 0, backs table->nodes with 2 MiB
 *               MADV_HUGEPAGE memory via kira_huge_alloc (no 4 MiB cap).
 *   terminates: O(1)
 *   effects:    allocates virtual/heap memory into table->backing and initializes *table.
 */
int kira_uikit_layer_table_init(kira_uikit_layer_table_t *table,
                                uint32_t capacity,
                                bool prefer_hugepage) {
    if (table == NULL) {
        return -EINVAL;
    }
    memset(table, 0, sizeof(*table));
    if (capacity == 0U) {
        return -EINVAL;
    }

    size_t total_bytes = 0U;
    int alloc_rc = uikit_alloc_staging_ring_tier((size_t)capacity,
                                                 sizeof(kira_uikit_layer_node_t),
                                                 KIRA_UIKIT_ARENA_ALIGN,
                                                 prefer_hugepage,
                                                 &table->backing,
                                                 &total_bytes);
    if (alloc_rc != 0) {
        memset(table, 0, sizeof(*table));
        return alloc_rc;
    }

    table->nodes       = (kira_uikit_layer_node_t *)table->backing.ptr;
    table->capacity    = capacity;
    table->count       = 0U;
    table->total_bytes = total_bytes;
    return 0;
}

/*
 * Contract: kira_uikit_layer_table_destroy
 *   requires:   none (safe on NULL or already-destroyed table).
 *   ensures:    releases table->backing via kira_huge_free and zeroes *table.
 *   terminates: O(1)
 *   effects:    frees table->backing and zeroes *table.
 */
void kira_uikit_layer_table_destroy(kira_uikit_layer_table_t *table) {
    if (table == NULL) {
        return;
    }
    kira_huge_free(&table->backing);
    memset(table, 0, sizeof(*table));
}

/*
 * Contract: kira_uikit_layer_table_find
 *   requires:   table != NULL, out_index != NULL, layer_id != 0.
 *   ensures:    zeroes *out_index on error; on 0, *out_index < table->count and
 *               table->nodes[*out_index].layer_id == layer_id; -ENOENT if absent.
 *   terminates: O(table->count)
 *   effects:    writes *out_index only.
 */
int kira_uikit_layer_table_find(const kira_uikit_layer_table_t *table,
                                uint64_t layer_id,
                                uint32_t *out_index) {
    if (out_index != NULL) {
        *out_index = 0U;
    }
    if (table == NULL || out_index == NULL || table->nodes == NULL ||
        table->capacity == 0U || table->count > table->capacity || layer_id == 0ULL) {
        return -EINVAL;
    }
    for (uint32_t i = 0U; i < table->count; ++i) {
        if (table->nodes[i].layer_id == layer_id) {
            *out_index = i;
            return 0;
        }
    }
    return -ENOENT;
}

/*
 * Contract: kira_uikit_layer_table_upsert
 *   requires:   table != NULL, node != NULL, node->layer_id != 0.
 *   ensures:    validates node kind, opacity <= 65536, surface (if has_surface),
 *               parent existence, and acyclic hierarchy <= KIRA_UIKIT_MAX_HIERARCHY_DEPTH;
 *               updates existing node or appends up to table->capacity (-ENOSPC if full).
 *   terminates: O(table->count * KIRA_UIKIT_MAX_HIERARCHY_DEPTH)
 *   effects:    writes into table->nodes and updates table->count.
 */
int kira_uikit_layer_table_upsert(kira_uikit_layer_table_t *table,
                                  const kira_uikit_layer_node_t *node) {
    if (table == NULL || node == NULL || table->nodes == NULL ||
        table->capacity == 0U || table->count > table->capacity) {
        return -EINVAL;
    }
    if (node->layer_id == 0ULL || node->window_id == 0ULL) {
        return -EINVAL;
    }
    if (!is_valid_node_kind(node->kind)) {
        return -EINVAL;
    }
    if (node->kind == KIRA_UIKIT_NODE_WINDOW &&
        (node->parent_id != 0ULL || node->window_id != node->layer_id)) {
        return -EINVAL;
    }
    if (node->opacity_q16 > KIRA_UIKIT_OPACITY_ONE_Q16) {
        return -EINVAL;
    }
    if (!is_valid_resolved_view(&node->frame)) {
        return -EINVAL;
    }
    if (node->dirty_rect.width > 0U || node->dirty_rect.height > 0U) {
        if (node->dirty_rect.width == 0U || node->dirty_rect.height == 0U) {
            return -EINVAL;
        }
        if (node->dirty_rect.x >= node->frame.width_px ||
            node->dirty_rect.y >= node->frame.height_px ||
            node->dirty_rect.width > (node->frame.width_px - node->dirty_rect.x) ||
            node->dirty_rect.height > (node->frame.height_px - node->dirty_rect.y)) {
            return -ERANGE;
        }
    }
    if (node->has_surface) {
        int rc = kira_cametal_validate_surface(&node->surface);
        if (rc != 0) {
            return rc;
        }
    }
    if (node->parent_id == node->layer_id) {
        return -EINVAL;
    }

    if (node->parent_id != 0ULL) {
        uint32_t pidx = 0U;
        if (kira_uikit_layer_table_find(table, node->parent_id, &pidx) != 0) {
            return -ENOENT;
        }
        if (table->nodes[pidx].window_id != node->window_id) {
            return -EINVAL;
        }
        if (is_descendant_of(table, node->parent_id, node->layer_id)) {
            return -EINVAL;
        }
        uint32_t depth = 1U;
        uint64_t cur = node->parent_id;
        while (cur != 0ULL) {
            uint32_t cidx = 0U;
            if (kira_uikit_layer_table_find(table, cur, &cidx) != 0) {
                return -ENOENT;
            }
            cur = table->nodes[cidx].parent_id;
            depth++;
            if (depth > KIRA_UIKIT_MAX_HIERARCHY_DEPTH) {
                return -ELOOP;
            }
        }
    }

    uint32_t existing = 0U;
    if (kira_uikit_layer_table_find(table, node->layer_id, &existing) == 0) {
        if (table->nodes[existing].window_id != node->window_id) {
            for (uint32_t i = 0U; i < table->count; ++i) {
                if (table->nodes[i].parent_id == node->layer_id) {
                    return -EINVAL;
                }
            }
        }
        table->nodes[existing] = *node;
        return 0;
    }

    if (table->count >= table->capacity) {
        return -ENOSPC;
    }
    table->nodes[table->count] = *node;
    table->count++;
    return 0;
}

/*
 * Contract: kira_uikit_layer_table_remove
 *   requires:   table != NULL, layer_id != 0.
 *   ensures:    removes layer_id (and descendants if cascade_children is true);
 *               returns -EBUSY if non-cascading removal has children, -ENOENT if absent.
 *   terminates: O(table->count * KIRA_UIKIT_MAX_HIERARCHY_DEPTH)
 *   effects:    compacts table->nodes and updates table->count.
 */
int kira_uikit_layer_table_remove(kira_uikit_layer_table_t *table,
                                  uint64_t layer_id,
                                  bool cascade_children) {
    if (table == NULL || table->nodes == NULL ||
        table->capacity == 0U || table->count > table->capacity || layer_id == 0ULL) {
        return -EINVAL;
    }
    uint32_t target_idx = 0U;
    if (kira_uikit_layer_table_find(table, layer_id, &target_idx) != 0) {
        return -ENOENT;
    }

    if (!cascade_children) {
        for (uint32_t i = 0U; i < table->count; ++i) {
            if (table->nodes[i].parent_id == layer_id) {
                return -EBUSY;
            }
        }
        uint32_t last = table->count - 1U;
        if (target_idx < last) {
            table->nodes[target_idx] = table->nodes[last];
        }
        memset(&table->nodes[last], 0, sizeof(table->nodes[last]));
        table->count = last;
        return 0;
    }

    uint32_t write_idx = 0U;
    for (uint32_t i = 0U; i < table->count; ++i) {
        if (!is_descendant_of(table, table->nodes[i].layer_id, layer_id)) {
            if (write_idx != i) {
                table->nodes[write_idx] = table->nodes[i];
            }
            write_idx++;
        }
    }
    for (uint32_t i = write_idx; i < table->count; ++i) {
        memset(&table->nodes[i], 0, sizeof(table->nodes[i]));
    }
    table->count = write_idx;
    return 0;
}

/*
 * Contract: kira_uikit_layer_table_hit_test
 *   requires:   table != NULL, out_layer_id != NULL.
 *   ensures:    zeroes *out_layer_id on error or miss (-ENOENT); on 0, *out_layer_id
 *               is the highest-z visible, interactive node containing (x_px, y_px).
 *   terminates: O(table->count * KIRA_UIKIT_MAX_HIERARCHY_DEPTH)
 *   effects:    writes *out_layer_id only.
 */
int kira_uikit_layer_table_hit_test(const kira_uikit_layer_table_t *table,
                                    uint32_t x_px,
                                    uint32_t y_px,
                                    uint64_t *out_layer_id) {
    if (out_layer_id != NULL) {
        *out_layer_id = 0ULL;
    }
    if (table == NULL || out_layer_id == NULL || table->nodes == NULL ||
        table->capacity == 0U || table->count > table->capacity) {
        return -EINVAL;
    }

    bool found = false;
    uint32_t best_z = 0U;
    uint64_t best_id = 0ULL;
    uint32_t best_idx = 0U;

    for (uint32_t i = 0U; i < table->count; ++i) {
        const kira_uikit_layer_node_t *n = &table->nodes[i];
        if (!n->user_interaction_enabled) {
            continue;
        }
        if (found && n->z_order < best_z) {
            continue;
        }
        if (!node_contains_point(n, x_px, y_px)) {
            continue;
        }
        if (!node_effectively_visible(table, i)) {
            continue;
        }
        /* Check clipping ancestors */
        bool clipped_out = false;
        uint64_t pid = n->parent_id;
        for (uint32_t d = 0U; d < KIRA_UIKIT_MAX_HIERARCHY_DEPTH && pid != 0ULL; ++d) {
            uint32_t pidx = 0U;
            if (kira_uikit_layer_table_find(table, pid, &pidx) != 0) {
                clipped_out = true;
                break;
            }
            const kira_uikit_layer_node_t *anc = &table->nodes[pidx];
            if (anc->clips_to_bounds && !node_contains_point(anc, x_px, y_px)) {
                clipped_out = true;
                break;
            }
            pid = anc->parent_id;
        }
        if (pid != 0ULL) {
            clipped_out = true;
        }
        if (clipped_out) {
            continue;
        }

        if (!found || n->z_order > best_z ||
            (n->z_order == best_z && i > best_idx)) {
            found    = true;
            best_z   = n->z_order;
            best_id  = n->layer_id;
            best_idx = i;
        }
    }

    if (!found) {
        return -ENOENT;
    }
    *out_layer_id = best_id;
    return 0;
}

/*
 * Contract: kira_uikit_layer_table_build_commit_list
 *   requires:   table != NULL, out_indices != NULL, out_count != NULL, max_indices > 0.
 *   ensures:    zeroes *out_count on error; on 0, populates out_indices with visible
 *               surface/dirty node indices sorted by (window_id, z_order, layer_id).
 *   terminates: O(table->count^2)
 *   effects:    writes out_indices and *out_count only.
 */
int kira_uikit_layer_table_build_commit_list(const kira_uikit_layer_table_t *table,
                                             uint32_t *out_indices,
                                             uint32_t max_indices,
                                             uint32_t *out_count) {
    if (out_count != NULL) {
        *out_count = 0U;
    }
    if (table == NULL || out_indices == NULL || out_count == NULL ||
        table->nodes == NULL || table->capacity == 0U ||
        table->count > table->capacity || max_indices == 0U) {
        return -EINVAL;
    }

    uint32_t n = 0U;
    for (uint32_t i = 0U; i < table->count; ++i) {
        const kira_uikit_layer_node_t *node = &table->nodes[i];
        if (!node->has_surface && !node->needs_display) {
            continue;
        }
        if (!node_effectively_visible(table, i)) {
            continue;
        }
        if (n >= max_indices) {
            *out_count = 0U;
            return -ENOSPC;
        }
        out_indices[n++] = i;
    }

    /* Insertion sort by (window_id, z_order, layer_id) */
    for (uint32_t i = 1U; i < n; ++i) {
        uint32_t key_idx = out_indices[i];
        const kira_uikit_layer_node_t *key = &table->nodes[key_idx];
        uint32_t j = i;
        while (j > 0U) {
            const kira_uikit_layer_node_t *prev = &table->nodes[out_indices[j - 1U]];
            bool greater = false;
            if (prev->window_id > key->window_id) {
                greater = true;
            } else if (prev->window_id == key->window_id) {
                if (prev->z_order > key->z_order) {
                    greater = true;
                } else if (prev->z_order == key->z_order &&
                           prev->layer_id > key->layer_id) {
                    greater = true;
                }
            }
            if (!greater) {
                break;
            }
            out_indices[j] = out_indices[j - 1U];
            j--;
        }
        out_indices[j] = key_idx;
    }

    *out_count = n;
    return 0;
}

/*
 * Contract: kira_cadisplaylink_init
 *   requires:   link != NULL; min_hz, max_hz, preferred_hz in [10..120].
 *   ensures:    zeroes *link on error; on 0, configures ProMotion bounds and period.
 *   terminates: O(1)
 *   effects:    initializes *link.
 */
int kira_cadisplaylink_init(kira_cadisplaylink_t *link,
                            uint32_t min_hz,
                            uint32_t max_hz,
                            uint32_t preferred_hz) {
    if (link == NULL) {
        return -EINVAL;
    }
    memset(link, 0, sizeof(*link));

    uint64_t period_ns = 0ULL;
    int rc = kira_uikit_validate_frame_pacing(min_hz, max_hz, preferred_hz, &period_ns);
    if (rc != 0) {
        return rc;
    }

    link->min_hz          = min_hz;
    link->max_hz          = max_hz;
    link->preferred_hz    = preferred_hz;
    link->frame_period_ns = period_ns;
    link->paused          = false;
    return 0;
}

/*
 * Contract: kira_cadisplaylink_set_preferred_hz
 *   requires:   link != NULL, preferred_hz in [link->min_hz..link->max_hz].
 *   ensures:    updates link->preferred_hz and link->frame_period_ns atomically on 0.
 *   terminates: O(1)
 *   effects:    updates *link on 0.
 */
int kira_cadisplaylink_set_preferred_hz(kira_cadisplaylink_t *link,
                                        uint32_t preferred_hz) {
    if (link == NULL) {
        return -EINVAL;
    }
    uint64_t period_ns = 0ULL;
    int rc = kira_uikit_validate_frame_pacing(link->min_hz,
                                              link->max_hz,
                                              preferred_hz,
                                              &period_ns);
    if (rc != 0) {
        return rc;
    }
    link->preferred_hz    = preferred_hz;
    link->frame_period_ns = period_ns;
    return 0;
}

/*
 * Contract: kira_cadisplaylink_step
 *   requires:   link != NULL, out_frame_due != NULL, out_deadline_ns != NULL.
 *   ensures:    zeroes outputs on error; on 0, advances RunLoop CADisplayLink state,
 *               records dropped frames if now_ns skipped intervals, and computes next deadline.
 *   terminates: O(1)
 *   effects:    updates *link, *out_frame_due, and *out_deadline_ns.
 */
int kira_cadisplaylink_step(kira_cadisplaylink_t *link,
                            uint64_t now_ns,
                            bool *out_frame_due,
                            uint64_t *out_deadline_ns) {
    if (out_frame_due != NULL) {
        *out_frame_due = false;
    }
    if (out_deadline_ns != NULL) {
        *out_deadline_ns = 0ULL;
    }
    if (link == NULL || out_frame_due == NULL || out_deadline_ns == NULL) {
        return -EINVAL;
    }
    if (!is_valid_refresh_hz(link->min_hz) ||
        !is_valid_refresh_hz(link->max_hz) ||
        !is_valid_refresh_hz(link->preferred_hz) ||
        link->min_hz > link->preferred_hz ||
        link->preferred_hz > link->max_hz ||
        link->frame_period_ns != (KIRA_UIKIT_NS_PER_SEC / (uint64_t)link->preferred_hz)) {
        return -EINVAL;
    }
    if (link->paused) {
        *out_frame_due   = false;
        *out_deadline_ns = link->target_timestamp_ns;
        return 0;
    }

    if (link->frame_index == 0ULL && link->last_vsync_ns == 0ULL) {
        link->last_vsync_ns       = now_ns;
        link->target_timestamp_ns = (now_ns <= UINT64_MAX - link->frame_period_ns)
                                    ? (now_ns + link->frame_period_ns)
                                    : UINT64_MAX;
        link->frame_index         = 1ULL;
        *out_frame_due            = true;
        *out_deadline_ns          = link->target_timestamp_ns;
        return 0;
    }

    if (now_ns < link->last_vsync_ns) {
        return -EINVAL;
    }

    if (now_ns < link->target_timestamp_ns) {
        *out_frame_due   = false;
        *out_deadline_ns = link->target_timestamp_ns;
        return 0;
    }

    uint64_t elapsed = now_ns - link->last_vsync_ns;
    uint64_t intervals = elapsed / link->frame_period_ns;
    if (intervals > 1ULL) {
        uint64_t missed = intervals - 1ULL;
        link->dropped_frames = (missed > UINT64_MAX - link->dropped_frames)
                               ? UINT64_MAX
                               : (link->dropped_frames + missed);
    }

    link->last_vsync_ns       = now_ns;
    link->target_timestamp_ns = (now_ns <= UINT64_MAX - link->frame_period_ns)
                                ? (now_ns + link->frame_period_ns)
                                : UINT64_MAX;
    if (link->frame_index < UINT64_MAX) {
        link->frame_index++;
    }
    *out_frame_due   = true;
    *out_deadline_ns = link->target_timestamp_ns;
    return 0;
}

/*
 * Contract: kira_uikit_resolve_safe_view_layout
 *   requires:   metrics != NULL, view_pt != NULL, out != NULL.
 *   ensures:    zeroes *out on error; on 0, scales logical point view_pt by
 *               metrics->scale_factor and clamps to safe_rect_px (if respect_safe_area)
 *               or full display bounds.
 *   terminates: O(1)
 *   effects:    writes *out only.
 */
int kira_uikit_resolve_safe_view_layout(const kira_uikit_display_metrics_t *metrics,
                                        const kira_uikit_view_desc_t *view_pt,
                                        bool respect_safe_area,
                                        kira_uikit_resolved_view_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (metrics == NULL || view_pt == NULL || out == NULL) {
        return -EINVAL;
    }
    int rc = validate_display_metrics_struct(metrics);
    if (rc != 0) {
        return rc;
    }
    if (!isfinite(view_pt->origin_x) || !isfinite(view_pt->origin_y) ||
        !isfinite(view_pt->width) || !isfinite(view_pt->height)) {
        return -EINVAL;
    }
    if (view_pt->width <= 0.0 || view_pt->height <= 0.0) {
        return -EINVAL;
    }

    double scale = (double)metrics->scale_factor;
    uint32_t min_x = respect_safe_area ? metrics->safe_rect_px.x : 0U;
    uint32_t min_y = respect_safe_area ? metrics->safe_rect_px.y : 0U;
    uint32_t bound_w = respect_safe_area ? metrics->safe_rect_px.width : metrics->width_px;
    uint32_t bound_h = respect_safe_area ? metrics->safe_rect_px.height : metrics->height_px;

    kira_uikit_view_desc_t local_pt = *view_pt;
    local_pt.origin_x = view_pt->origin_x * scale;
    local_pt.origin_y = view_pt->origin_y * scale;
    local_pt.width    = view_pt->width * scale;
    local_pt.height   = view_pt->height * scale;

    if (!isfinite(local_pt.origin_x) || !isfinite(local_pt.origin_y) ||
        !isfinite(local_pt.width) || !isfinite(local_pt.height)) {
        return -EOVERFLOW;
    }

    if (local_pt.origin_x < 0.0) {
        local_pt.origin_x = 0.0;
    }
    if (local_pt.origin_y < 0.0) {
        local_pt.origin_y = 0.0;
    }

    kira_uikit_resolved_view_t rel;
    rc = kira_uikit_validate_view_desc(&local_pt, bound_w, bound_h, &rel);
    if (rc != 0) {
        return rc;
    }

    out->origin_x_q16    = rel.origin_x_q16 + (int32_t)((uint64_t)min_x << 16);
    out->origin_y_q16    = rel.origin_y_q16 + (int32_t)((uint64_t)min_y << 16);
    out->width_px        = rel.width_px;
    out->height_px       = rel.height_px;
    out->refresh_hz      = rel.refresh_hz;
    out->frame_period_ns = rel.frame_period_ns;
    return 0;
}

/*
 * Contract: kira_uikit_gesture_init
 *   requires:   tracker != NULL.
 *   ensures:    zeroes *tracker and sets scale_q16 to KIRA_UIKIT_OPACITY_ONE_Q16 (1.0).
 *   terminates: O(1)
 *   effects:    initializes *tracker.
 */
int kira_uikit_gesture_init(kira_uikit_gesture_tracker_t *tracker) {
    if (tracker == NULL) {
        return -EINVAL;
    }
    memset(tracker, 0, sizeof(*tracker));
    tracker->scale_q16 = KIRA_UIKIT_OPACITY_ONE_Q16;
    return 0;
}

/*
 * Contract: kira_uikit_gesture_process_touch
 *   requires:   tracker != NULL, table != NULL, metrics != NULL, ev != NULL.
 *   ensures:    validates inputs and dispatches touch through hit-testing and
 *               tap/pan/pinch gesture recognizer state machine; writes non-NULL outputs.
 *   terminates: O(table->count * KIRA_UIKIT_MAX_HIERARCHY_DEPTH)
 *   effects:    updates *tracker and non-NULL out_state, out_kind, out_target_layer.
 */
int kira_uikit_gesture_process_touch(kira_uikit_gesture_tracker_t *tracker,
                                     const kira_uikit_layer_table_t *table,
                                     const kira_uikit_display_metrics_t *metrics,
                                     const kira_uitouch_event_t *ev,
                                     kira_uikit_gesture_state_t *out_state,
                                     kira_uikit_gesture_kind_t *out_kind,
                                     uint64_t *out_target_layer) {
    if (out_state != NULL) {
        *out_state = KIRA_UIKIT_GESTURE_POSSIBLE;
    }
    if (out_kind != NULL) {
        *out_kind = KIRA_UIKIT_GESTURE_NONE;
    }
    if (out_target_layer != NULL) {
        *out_target_layer = 0ULL;
    }
    if (tracker == NULL || table == NULL || metrics == NULL || ev == NULL) {
        return -EINVAL;
    }
    if (tracker->active_count > KIRA_UITOUCH_BATCH_MAX ||
        table->nodes == NULL || table->capacity == 0U ||
        table->count > table->capacity) {
        return -EINVAL;
    }
    int rc = validate_display_metrics_struct(metrics);
    if (rc != 0) {
        return rc;
    }
    uint32_t opcode = 0U;
    if (uikit_sanitize_touch_event(ev, &opcode) != 0) {
        return -EINVAL;
    }
    (void)opcode;

    int64_t sx_q16 = (int64_t)ev->x_q16 * (int64_t)metrics->scale_factor;
    int64_t sy_q16 = (int64_t)ev->y_q16 * (int64_t)metrics->scale_factor;
    if (sx_q16 < 0) {
        sx_q16 = 0;
    }
    if (sy_q16 < 0) {
        sy_q16 = 0;
    }
    int64_t max_x_q16 = (int64_t)((uint64_t)metrics->width_px << 16);
    int64_t max_y_q16 = (int64_t)((uint64_t)metrics->height_px << 16);
    if (sx_q16 > max_x_q16) {
        sx_q16 = max_x_q16;
    }
    if (sy_q16 > max_y_q16) {
        sy_q16 = max_y_q16;
    }

    uint32_t px = (uint32_t)((uint64_t)sx_q16 >> 16);
    uint32_t py = (uint32_t)((uint64_t)sy_q16 >> 16);
    kira_uikit_touch_slot_t *slot = &tracker->slots[ev->touch_id];

    if (ev->phase == KIRA_UITOUCH_PHASE_BEGAN) {
        uint64_t hit_id = 0ULL;
        int hit_rc = kira_uikit_layer_table_hit_test(table, px, py, &hit_id);
        if (hit_rc != 0 && hit_rc != -ENOENT) {
            return hit_rc;
        }

        if (!slot->active) {
            if (tracker->active_count >= KIRA_UITOUCH_BATCH_MAX) {
                return -ENOSPC;
            }
            tracker->active_count++;
        }
        slot->active          = true;
        slot->touch_id        = ev->touch_id;
        slot->target_layer_id = hit_id;
        slot->start_x_q16     = (int32_t)sx_q16;
        slot->start_y_q16     = (int32_t)sy_q16;
        slot->cur_x_q16       = (int32_t)sx_q16;
        slot->cur_y_q16       = (int32_t)sy_q16;
        slot->start_time_ms   = ev->timestamp_ms;
        slot->cur_time_ms     = ev->timestamp_ms;

        if (tracker->active_count == 1U) {
            tracker->primary_layer_id  = hit_id;
            tracker->kind              = KIRA_UIKIT_GESTURE_TAP;
            tracker->state             = KIRA_UIKIT_GESTURE_POSSIBLE;
            tracker->translation_x_q16 = 0;
            tracker->translation_y_q16 = 0;
            tracker->initial_span_px   = 0U;
            tracker->scale_q16         = KIRA_UIKIT_OPACITY_ONE_Q16;
        } else if (tracker->active_count == 2U) {
            /* Compute initial 2-finger pinch span */
            int32_t x0 = 0, y0 = 0, x1 = 0, y1 = 0;
            uint32_t found = 0U;
            for (uint32_t i = 0U; i < KIRA_UITOUCH_BATCH_MAX && found < 2U; ++i) {
                if (tracker->slots[i].active) {
                    int32_t px_i = (tracker->slots[i].cur_x_q16 >= 0)
                                   ? (int32_t)((uint64_t)(uint32_t)tracker->slots[i].cur_x_q16 >> 16)
                                   : 0;
                    int32_t py_i = (tracker->slots[i].cur_y_q16 >= 0)
                                   ? (int32_t)((uint64_t)(uint32_t)tracker->slots[i].cur_y_q16 >> 16)
                                   : 0;
                    if (found == 0U) {
                        x0 = px_i;
                        y0 = py_i;
                    } else {
                        x1 = px_i;
                        y1 = py_i;
                    }
                    found++;
                }
            }
            if (found == 2U) {
                int64_t dx = (int64_t)x1 - (int64_t)x0;
                int64_t dy = (int64_t)y1 - (int64_t)y0;
                uint64_t dist2 = (uint64_t)(dx * dx + dy * dy);
                uint32_t span = isqrt_u64(dist2);
                tracker->initial_span_px = (span > 0U) ? span : 1U;
                tracker->kind            = KIRA_UIKIT_GESTURE_PINCH;
                tracker->state           = KIRA_UIKIT_GESTURE_BEGAN;
                tracker->scale_q16       = KIRA_UIKIT_OPACITY_ONE_Q16;
            }
        }
    } else if (ev->phase == KIRA_UITOUCH_PHASE_MOVED ||
               ev->phase == KIRA_UITOUCH_PHASE_STATIONARY) {
        if (!slot->active) {
            return -ENOENT;
        }
        slot->cur_x_q16   = (int32_t)sx_q16;
        slot->cur_y_q16   = (int32_t)sy_q16;
        slot->cur_time_ms = ev->timestamp_ms;

        if (tracker->active_count >= 2U && tracker->kind == KIRA_UIKIT_GESTURE_PINCH) {
            int32_t x0 = 0, y0 = 0, x1 = 0, y1 = 0;
            uint32_t found = 0U;
            for (uint32_t i = 0U; i < KIRA_UITOUCH_BATCH_MAX && found < 2U; ++i) {
                if (tracker->slots[i].active) {
                    int32_t px_i = (tracker->slots[i].cur_x_q16 >= 0)
                                   ? (int32_t)((uint64_t)(uint32_t)tracker->slots[i].cur_x_q16 >> 16)
                                   : 0;
                    int32_t py_i = (tracker->slots[i].cur_y_q16 >= 0)
                                   ? (int32_t)((uint64_t)(uint32_t)tracker->slots[i].cur_y_q16 >> 16)
                                   : 0;
                    if (found == 0U) {
                        x0 = px_i;
                        y0 = py_i;
                    } else {
                        x1 = px_i;
                        y1 = py_i;
                    }
                    found++;
                }
            }
            if (found == 2U && tracker->initial_span_px > 0U) {
                int64_t dx = (int64_t)x1 - (int64_t)x0;
                int64_t dy = (int64_t)y1 - (int64_t)y0;
                uint32_t cur_span = isqrt_u64((uint64_t)(dx * dx + dy * dy));
                uint64_t scale64 = ((uint64_t)cur_span << 16) / (uint64_t)tracker->initial_span_px;
                tracker->scale_q16 = (scale64 > UINT32_MAX) ? UINT32_MAX : (uint32_t)scale64;
                tracker->state     = KIRA_UIKIT_GESTURE_CHANGED;
            }
        } else {
            int64_t dx_q16 = (int64_t)slot->cur_x_q16 - (int64_t)slot->start_x_q16;
            int64_t dy_q16 = (int64_t)slot->cur_y_q16 - (int64_t)slot->start_y_q16;
            tracker->translation_x_q16 = (int32_t)dx_q16;
            tracker->translation_y_q16 = (int32_t)dy_q16;

            int64_t adx = (dx_q16 < 0) ? -dx_q16 : dx_q16;
            int64_t ady = (dy_q16 < 0) ? -dy_q16 : dy_q16;
            int64_t thresh = (int64_t)KIRA_UIKIT_PAN_THRESHOLD_Q16 * (int64_t)metrics->scale_factor;
            if (adx >= thresh || ady >= thresh) {
                if (tracker->kind != KIRA_UIKIT_GESTURE_PAN) {
                    tracker->kind  = KIRA_UIKIT_GESTURE_PAN;
                    tracker->state = KIRA_UIKIT_GESTURE_BEGAN;
                } else {
                    tracker->state = KIRA_UIKIT_GESTURE_CHANGED;
                }
            }
        }
    } else if (ev->phase == KIRA_UITOUCH_PHASE_ENDED) {
        if (!slot->active) {
            return -ENOENT;
        }
        slot->cur_x_q16   = (int32_t)sx_q16;
        slot->cur_y_q16   = (int32_t)sy_q16;
        slot->cur_time_ms = ev->timestamp_ms;
        slot->active      = false;
        if (tracker->active_count > 0U) {
            tracker->active_count--;
        }
        if (tracker->active_count == 0U) {
            tracker->state = KIRA_UIKIT_GESTURE_ENDED;
        }
    } else {
        /* KIRA_UITOUCH_PHASE_CANCELLED */
        if (slot->active) {
            slot->active = false;
            if (tracker->active_count > 0U) {
                tracker->active_count--;
            }
        }
        tracker->state = KIRA_UIKIT_GESTURE_CANCELLED;
    }

    if (out_state != NULL) {
        *out_state = tracker->state;
    }
    if (out_kind != NULL) {
        *out_kind = tracker->kind;
    }
    if (out_target_layer != NULL) {
        *out_target_layer = tracker->primary_layer_id;
    }
    return 0;
}

/*
 * Contract: kira_calayer_validate_bounds_q16
 *   requires:   bounds != NULL, out_px_rect != NULL, max_w_px/max_h_px in [1..8192].
 *   ensures:    zeroes *out_px_rect on error; on 0, validates contents_scale in {1,2,3},
 *               opacity_q16 <= 65536, anchor in [0..65536], positive integer-scaled
 *               bounds within [max_w_px, max_h_px], and writes pixel rect to *out_px_rect.
 *   terminates: O(1)
 *   effects:    writes *out_px_rect only.
 */
int kira_calayer_validate_bounds_q16(const kira_calayer_bounds_q16_t *bounds,
                                     uint32_t max_w_px,
                                     uint32_t max_h_px,
                                     kira_cg_rect_t *out_px_rect) {
    if (out_px_rect != NULL) {
        memset(out_px_rect, 0, sizeof(*out_px_rect));
    }
    if (bounds == NULL || out_px_rect == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(max_w_px) || !is_valid_dim(max_h_px)) {
        return -EINVAL;
    }
    if (!is_valid_scale_factor(bounds->contents_scale)) {
        return -EINVAL;
    }
    if (bounds->opacity_q16 > KIRA_UIKIT_OPACITY_ONE_Q16 ||
        bounds->anchor_x_q16 > KIRA_UIKIT_OPACITY_ONE_Q16 ||
        bounds->anchor_y_q16 > KIRA_UIKIT_OPACITY_ONE_Q16) {
        return -EINVAL;
    }
    if (bounds->x_q16 < 0 || bounds->y_q16 < 0 ||
        bounds->width_q16 <= 0 || bounds->height_q16 <= 0) {
        return -EINVAL;
    }

    uint64_t scale = (uint64_t)bounds->contents_scale;
    uint64_t sx_q16 = (uint64_t)(uint32_t)bounds->x_q16 * scale;
    uint64_t sy_q16 = (uint64_t)(uint32_t)bounds->y_q16 * scale;
    uint64_t sw_q16 = (uint64_t)(uint32_t)bounds->width_q16 * scale;
    uint64_t sh_q16 = (uint64_t)(uint32_t)bounds->height_q16 * scale;

    uint64_t px_x = (sx_q16 + 0x8000ULL) >> 16;
    uint64_t px_y = (sy_q16 + 0x8000ULL) >> 16;
    uint64_t px_w = (sw_q16 + 0x8000ULL) >> 16;
    uint64_t px_h = (sh_q16 + 0x8000ULL) >> 16;

    if (px_w == 0ULL) {
        px_w = 1ULL;
    }
    if (px_h == 0ULL) {
        px_h = 1ULL;
    }
    if (px_x >= (uint64_t)max_w_px || px_y >= (uint64_t)max_h_px) {
        return -ERANGE;
    }
    if (px_w > ((uint64_t)max_w_px - px_x) || px_h > ((uint64_t)max_h_px - px_y)) {
        return -ERANGE;
    }

    out_px_rect->x      = (uint32_t)px_x;
    out_px_rect->y      = (uint32_t)px_y;
    out_px_rect->width  = (uint32_t)px_w;
    out_px_rect->height = (uint32_t)px_h;
    return 0;
}

/*
 * Contract: kira_uiwindow_validate
 *   requires:   win != NULL.
 *   ensures:    returns 0 iff window_id != 0, root_layer_id != 0, window_level in
 *               [KIRA_UIWINDOW_LEVEL_MIN..KIRA_UIWINDOW_LEVEL_MAX], and screen_metrics valid.
 *   terminates: O(1)
 *   effects:    none (pure read).
 */
int kira_uiwindow_validate(const kira_uiwindow_desc_t *win) {
    if (win == NULL) {
        return -EINVAL;
    }
    if (win->window_id == 0ULL || win->root_layer_id == 0ULL) {
        return -EINVAL;
    }
    if (win->window_level < KIRA_UIWINDOW_LEVEL_MIN ||
        win->window_level > KIRA_UIWINDOW_LEVEL_MAX) {
        return -ERANGE;
    }
    return validate_display_metrics_struct(&win->screen_metrics);
}

/*
 * Contract: kira_uiapplication_init
 *   requires:   app != NULL, max_windows in [1..KIRA_UIKIT_MAX_WINDOWS],
 *               max_queued_events > 0.
 *   ensures:    zeroes *app on error; on 0, sets lifecycle_state = LAUNCHING and
 *               records bounded window/event capacities.
 *   terminates: O(1)
 *   effects:    initializes *app.
 */
int kira_uiapplication_init(kira_uiapplication_t *app,
                            uint32_t max_windows,
                            uint32_t max_queued_events) {
    if (app == NULL) {
        return -EINVAL;
    }
    memset(app, 0, sizeof(*app));
    if (max_windows == 0U || max_windows > KIRA_UIKIT_MAX_WINDOWS || max_queued_events == 0U) {
        return -EINVAL;
    }
    app->lifecycle_state   = KIRA_UIKIT_STATE_LAUNCHING;
    app->max_windows       = max_windows;
    app->max_queued_events = max_queued_events;
    return 0;
}

/*
 * Contract: kira_uiapplication_set_key_window
 *   requires:   app != NULL, window_id != 0.
 *   ensures:    returns -EPERM if TERMINATED; otherwise sets app->active_window_id.
 *   terminates: O(1)
 *   effects:    updates app->active_window_id.
 */
int kira_uiapplication_set_key_window(kira_uiapplication_t *app,
                                      uint64_t window_id) {
    if (app == NULL || window_id == 0ULL) {
        return -EINVAL;
    }
    if (app->lifecycle_state == KIRA_UIKIT_STATE_TERMINATED) {
        return -EPERM;
    }
    app->active_window_id = window_id;
    return 0;
}

/*
 * Contract: kira_uiapplication_step_lifecycle
 *   requires:   app != NULL.
 *   ensures:    advances app->lifecycle_state via kira_uikit_lifecycle_transition;
 *               clears active_window_id on TERMINATED.
 *   terminates: O(1)
 *   effects:    updates app->lifecycle_state (and active_window_id on TERMINATED).
 */
int kira_uiapplication_step_lifecycle(kira_uiapplication_t *app,
                                      kira_uikit_lifecycle_event_t event) {
    if (app == NULL) {
        return -EINVAL;
    }
    kira_uikit_lifecycle_state_t next = app->lifecycle_state;
    int rc = kira_uikit_lifecycle_transition(app->lifecycle_state, event, &next);
    if (rc != 0) {
        return rc;
    }
    app->lifecycle_state = next;
    if (next == KIRA_UIKIT_STATE_TERMINATED) {
        app->active_window_id = 0ULL;
        app->background_task_active = false;
    }
    return 0;
}

/*
 * Contract: kira_uiapplication_can_dispatch_input
 *   requires:   none (NULL-safe).
 *   ensures:    returns true iff app != NULL, lifecycle_state == ACTIVE,
 *               and active_window_id != 0.
 *   terminates: O(1)
 *   effects:    none (pure read).
 */
bool kira_uiapplication_can_dispatch_input(const kira_uiapplication_t *app) {
    if (app == NULL) {
        return false;
    }
    return app->lifecycle_state == KIRA_UIKIT_STATE_ACTIVE &&
           app->active_window_id != 0ULL;
}

/*
 * Contract: kira_uikit_arena_touch_pending
 *   requires:   arena != NULL.
 *   ensures:    validates touch ring invariants and writes non-NULL occupancy outputs.
 *   terminates: O(1)
 *   effects:    writes non-NULL out_pending, out_capacity, out_dropped only.
 */
int kira_uikit_arena_touch_pending(const kira_uikit_bridge_arena_t *arena,
                                   uint32_t *out_pending,
                                   uint32_t *out_capacity,
                                   uint64_t *out_dropped) {
    if (out_pending != NULL) {
        *out_pending = 0U;
    }
    if (out_capacity != NULL) {
        *out_capacity = 0U;
    }
    if (out_dropped != NULL) {
        *out_dropped = 0ULL;
    }
    if (!uikit_touch_ring_invariant_ok(arena)) {
        return -EINVAL;
    }
    if (out_pending != NULL) {
        *out_pending = arena->touch_count;
    }
    if (out_capacity != NULL) {
        *out_capacity = arena->touch_cap;
    }
    if (out_dropped != NULL) {
        *out_dropped = arena->dropped_touches;
    }
    return 0;
}

/*
 * Contract: uikit_validate_viewport_surface
 *   requires:   out_surface_bytes != NULL; width/height in [KIRA_CAMETAL_MIN_DIM,
 *               KIRA_CAMETAL_MAX_DIM]; bpp in [1..KIRA_CG_MAX_BPP].
 *   ensures:    zeroes *out_surface_bytes on error; rejects zero/out-of-range
 *               dimensions, misaligned or undersized stride, and stride*height
 *               overflow beyond UINT64_MAX/SIZE_MAX. On 0, *out_surface_bytes ==
 *               (uint64_t)stride_bytes * (uint64_t)height (no artificial 4 MiB cap).
 *   terminates: O(1)
 *   effects:    writes *out_surface_bytes only.
 */
static int uikit_validate_viewport_surface(uint32_t width,
                                           uint32_t height,
                                           uint32_t stride_bytes,
                                           uint32_t bpp,
                                           uint64_t *out_surface_bytes) {
    if (out_surface_bytes != NULL) {
        *out_surface_bytes = 0ULL;
    }
    if (out_surface_bytes == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(width) || !is_valid_dim(height)) {
        return -EINVAL;
    }
    if (bpp == 0U || bpp > KIRA_CG_MAX_BPP) {
        return -EINVAL;
    }
    if (width > UINT32_MAX / bpp) {
        return -EOVERFLOW;
    }
    uint32_t min_stride = width * bpp;
    if (stride_bytes < min_stride || (stride_bytes % bpp) != 0U) {
        return -EINVAL;
    }
    if ((uint64_t)stride_bytes > UINT64_MAX / (uint64_t)height) {
        return -EOVERFLOW;
    }
    uint64_t total_bytes = (uint64_t)stride_bytes * (uint64_t)height;
    if (total_bytes > (uint64_t)SIZE_MAX) {
        return -EOVERFLOW;
    }
    *out_surface_bytes = total_bytes;
    return 0;
}

/*
 * Contract: uikit_advance_monotonic_seq
 *   requires:   out_seq != NULL.
 *   ensures:    zeroes *out_seq on error; rejects UINT64_MAX on either current_seq
 *               or next_seq to prevent wraparound (-EOVERFLOW), and rejects
 *               non-increasing next_seq <= current_seq (-EINVAL). On 0,
 *               *out_seq == next_seq with current_seq < next_seq < UINT64_MAX.
 *   terminates: O(1)
 *   effects:    writes *out_seq only.
 */
static int uikit_advance_monotonic_seq(uint64_t current_seq,
                                       uint64_t next_seq,
                                       uint64_t *out_seq) {
    if (out_seq != NULL) {
        *out_seq = 0ULL;
    }
    if (out_seq == NULL) {
        return -EINVAL;
    }
    if (current_seq == UINT64_MAX || next_seq == UINT64_MAX) {
        return -EOVERFLOW;
    }
    if (next_seq <= current_seq) {
        return -EINVAL;
    }
    *out_seq = next_seq;
    return 0;
}

/*
 * Contract: uikit_validate_scene_transition_matrix
 *   requires:   none (range-checked internally).
 *   ensures:    returns -EINVAL if current or target is outside defined
 *               kira_uikit_lifecycle_state_t values; returns 0 iff the directed
 *               pair (current -> target) is permitted by the strict transition
 *               matrix; otherwise returns -EPERM.
 *   terminates: O(1)
 *   effects:    none (pure read of static const table).
 */
static int uikit_validate_scene_transition_matrix(kira_uikit_lifecycle_state_t current,
                                                  kira_uikit_lifecycle_state_t target) {
    enum { KIRA_UIKIT_STATE_COUNT = KIRA_UIKIT_STATE_TERMINATED + 1 };
    static const uint8_t k_allowed[KIRA_UIKIT_STATE_COUNT][KIRA_UIKIT_STATE_COUNT] = {
        /* UNINITIALIZED */ { 0U, 0U, 1U, 0U, 0U, 0U, 0U },
        /* LAUNCHING     */ { 0U, 0U, 1U, 0U, 0U, 0U, 1U },
        /* INACTIVE      */ { 0U, 0U, 0U, 1U, 1U, 0U, 1U },
        /* ACTIVE        */ { 0U, 0U, 1U, 0U, 0U, 0U, 1U },
        /* BACKGROUND    */ { 0U, 0U, 1U, 0U, 0U, 1U, 1U },
        /* SUSPENDED     */ { 0U, 0U, 1U, 0U, 0U, 0U, 1U },
        /* TERMINATED    */ { 0U, 0U, 0U, 0U, 0U, 0U, 0U }
    };

    if (!is_valid_lifecycle_state(current) || !is_valid_lifecycle_state(target)) {
        return -EINVAL;
    }
    if (k_allowed[(size_t)current][(size_t)target] == 0U) {
        return -EPERM;
    }
    return 0;
}

/*
 * Contract: uikit_validate_dispatch_envelope
 *   requires:   out_surface_bytes != NULL, out_seq != NULL.
 *   ensures:    zeroes outputs on error; returns 0 iff viewport/surface bounds
 *               are valid and overflow-safe, frame/event sequence advances strictly
 *               without UINT64_MAX wrap, and (current_state -> next_state) is
 *               allowed by the strict state-transition matrix.
 *   terminates: O(1)
 *   effects:    writes *out_surface_bytes and *out_seq only.
 */
static int uikit_validate_dispatch_envelope(uint32_t width,
                                            uint32_t height,
                                            uint32_t stride_bytes,
                                            uint32_t bpp,
                                            uint64_t prev_seq,
                                            uint64_t next_seq,
                                            kira_uikit_lifecycle_state_t current_state,
                                            kira_uikit_lifecycle_state_t next_state,
                                            uint64_t *out_surface_bytes,
                                            uint64_t *out_seq) {
    if (out_surface_bytes != NULL) {
        *out_surface_bytes = 0ULL;
    }
    if (out_seq != NULL) {
        *out_seq = 0ULL;
    }
    if (out_surface_bytes == NULL || out_seq == NULL) {
        return -EINVAL;
    }

    uint64_t surface_bytes = 0ULL;
    uint64_t accepted_seq = 0ULL;
    int rc = uikit_validate_viewport_surface(width, height, stride_bytes, bpp, &surface_bytes);
    if (rc != 0) {
        return rc;
    }
    rc = uikit_advance_monotonic_seq(prev_seq, next_seq, &accepted_seq);
    if (rc != 0) {
        return rc;
    }
    rc = uikit_validate_scene_transition_matrix(current_state, next_state);
    if (rc != 0) {
        return rc;
    }

    *out_surface_bytes = surface_bytes;
    *out_seq = accepted_seq;
    return 0;
}

/*
 * Contract: uikit_validate_rect_union_int
 *   requires:   a != NULL, b != NULL, out_union != NULL; bounds_w/bounds_h in
 *               [KIRA_CAMETAL_MIN_DIM, KIRA_CAMETAL_MAX_DIM].
 *   ensures:    zeroes *out_union on error; performs deterministic 0-float integer
 *               bounds checking and union computation. Rejects empty rects (-EINVAL),
 *               uint32 edge overflow (-EOVERFLOW), and out-of-bounds extents (-ERANGE).
 *               On 0, *out_union is the minimal axis-aligned bounding box covering
 *               both a and b inside [0..bounds_w] x [0..bounds_h].
 *   terminates: O(1)
 *   effects:    writes *out_union only.
 */
static int uikit_validate_rect_union_int(const kira_cg_rect_t *a,
                                         const kira_cg_rect_t *b,
                                         uint32_t bounds_w,
                                         uint32_t bounds_h,
                                         kira_cg_rect_t *out_union) {
    if (out_union != NULL) {
        memset(out_union, 0, sizeof(*out_union));
    }
    if (a == NULL || b == NULL || out_union == NULL) {
        return -EINVAL;
    }
    if (!is_valid_dim(bounds_w) || !is_valid_dim(bounds_h)) {
        return -EINVAL;
    }
    if (a->width == 0U || a->height == 0U || b->width == 0U || b->height == 0U) {
        return -EINVAL;
    }

    uint64_t a_x2 = (uint64_t)a->x + (uint64_t)a->width;
    uint64_t a_y2 = (uint64_t)a->y + (uint64_t)a->height;
    uint64_t b_x2 = (uint64_t)b->x + (uint64_t)b->width;
    uint64_t b_y2 = (uint64_t)b->y + (uint64_t)b->height;

    if (a_x2 > (uint64_t)UINT32_MAX || a_y2 > (uint64_t)UINT32_MAX ||
        b_x2 > (uint64_t)UINT32_MAX || b_y2 > (uint64_t)UINT32_MAX) {
        return -EOVERFLOW;
    }
    if (a_x2 > (uint64_t)bounds_w || a_y2 > (uint64_t)bounds_h ||
        b_x2 > (uint64_t)bounds_w || b_y2 > (uint64_t)bounds_h) {
        return -ERANGE;
    }

    uint64_t min_x = (a->x < b->x) ? (uint64_t)a->x : (uint64_t)b->x;
    uint64_t min_y = (a->y < b->y) ? (uint64_t)a->y : (uint64_t)b->y;
    uint64_t max_x = (a_x2 > b_x2) ? a_x2 : b_x2;
    uint64_t max_y = (a_y2 > b_y2) ? a_y2 : b_y2;

    if (max_x <= min_x || max_y <= min_y ||
        (max_x - min_x) > (uint64_t)bounds_w ||
        (max_y - min_y) > (uint64_t)bounds_h) {
        return -ERANGE;
    }

    out_union->x      = (uint32_t)min_x;
    out_union->y      = (uint32_t)min_y;
    out_union->width  = (uint32_t)(max_x - min_x);
    out_union->height = (uint32_t)(max_y - min_y);
    return 0;
}

/* Bounded keyboard event constants */
#define KIRA_UIKIT_KEY_MAX_CODE          767U
#define KIRA_UIKIT_KEY_MAX_REPEAT        64U
#define KIRA_UIKIT_KEY_STATE_RELEASED    0U
#define KIRA_UIKIT_KEY_STATE_PRESSED     1U
#define KIRA_UIKIT_KEY_STATE_REPEAT      2U
#define KIRA_UIKIT_KEY_MOD_SHIFT         (1U << 0)
#define KIRA_UIKIT_KEY_MOD_CTRL          (1U << 1)
#define KIRA_UIKIT_KEY_MOD_ALT           (1U << 2)
#define KIRA_UIKIT_KEY_MOD_SUPER         (1U << 3)
#define KIRA_UIKIT_KEY_MOD_CAPS          (1U << 4)
#define KIRA_UIKIT_KEY_MOD_NUM           (1U << 5)
#define KIRA_UIKIT_KEY_MOD_MASK          0x3FU

/* 0-float INT8 pressure/anomaly guard constants */
#define KIRA_UIKIT_PRESSURE_MAX_Q16      655360U
#define KIRA_UIKIT_ANOMALY_FLAG_PRESSURE (1U << 0)
#define KIRA_UIKIT_ANOMALY_FLAG_BURST    (1U << 1)
#define KIRA_UIKIT_ANOMALY_FLAG_JUMP     (1U << 2)
#define KIRA_UIKIT_ANOMALY_FLAG_OCCUP    (1U << 3)
#define KIRA_UIKIT_ANOMALY_REJECT_SCORE  ((int8_t)64)

/* FNV-1a 64-bit replayable event digest constants */
#define KIRA_UIKIT_FNV1A64_OFFSET        0xcbf29ce484222325ULL
#define KIRA_UIKIT_FNV1A64_PRIME         0x100000001b3ULL

typedef struct {
    uint32_t keycode;
    uint32_t state;
    uint32_t modifiers;
    uint32_t repeat_count;
    uint32_t timestamp_ms;
    uint32_t flags;
} uikit_key_event_t;

typedef struct {
    uint32_t keycode;
    uint32_t state;
    uint32_t modifiers;
    uint32_t repeat_count;
    uint32_t time_ms;
} uikit_wl_key_msg_t;

typedef struct {
    uint32_t pressure_q16;
    uint32_t delta_px;
    uint32_t events_in_window;
    uint32_t max_events_in_window;
    uint32_t ring_count;
    uint32_t ring_cap;
} uikit_pressure_sample_t;

typedef struct {
    int8_t  score_i8;
    uint8_t flags;
    bool    anomalous;
} uikit_anomaly_verdict_t;

typedef struct {
    uint64_t seq;
    uint64_t prev_digest;
    uint64_t digest;
    uint64_t payload_hash;
    uint32_t event_kind;
    uint32_t timestamp_ms;
    int8_t   anomaly_score_i8;
    uint8_t  anomaly_flags;
    uint16_t reserved;
} uikit_event_digest_entry_t;

typedef struct {
    kira_huge_buf_t             backing;
    uikit_event_digest_entry_t *entries;
    uint32_t                    capacity;
    uint32_t                    head;
    uint32_t                    count;
    uint64_t                    last_seq;
    uint64_t                    last_digest;
    size_t                      total_bytes;
} uikit_event_digest_ring_t;

/*
 * Contract: uikit_validate_keyboard_event
 *   requires:   ev != NULL, out_msg != NULL.
 *   ensures:    zeroes *out_msg on error; rejects invalid lifecycle state (-EINVAL),
 *               non-ACTIVE lifecycle state (-EPERM), reserved flags, unknown modifier
 *               bits, keycode outside [1..KIRA_UIKIT_KEY_MAX_CODE], invalid state or
 *               repeat_count mismatch, and regressive timestamps (-EINVAL). On 0,
 *               writes normalized keyboard message to *out_msg.
 *   terminates: O(1)
 *   effects:    writes *out_msg only.
 */
static int uikit_validate_keyboard_event(const uikit_key_event_t *ev,
                                         kira_uikit_lifecycle_state_t lifecycle_state,
                                         uint32_t prev_timestamp_ms,
                                         bool has_prev_timestamp,
                                         uikit_wl_key_msg_t *out_msg) {
    if (out_msg != NULL) {
        memset(out_msg, 0, sizeof(*out_msg));
    }
    if (ev == NULL || out_msg == NULL) {
        return -EINVAL;
    }
    if (!is_valid_lifecycle_state(lifecycle_state)) {
        return -EINVAL;
    }
    if (lifecycle_state != KIRA_UIKIT_STATE_ACTIVE) {
        return -EPERM;
    }
    if (ev->flags != 0U) {
        return -EINVAL;
    }
    if ((ev->modifiers & ~KIRA_UIKIT_KEY_MOD_MASK) != 0U) {
        return -EINVAL;
    }
    if (ev->keycode == 0U || ev->keycode > KIRA_UIKIT_KEY_MAX_CODE) {
        return -EINVAL;
    }
    if (ev->state != KIRA_UIKIT_KEY_STATE_RELEASED &&
        ev->state != KIRA_UIKIT_KEY_STATE_PRESSED &&
        ev->state != KIRA_UIKIT_KEY_STATE_REPEAT) {
        return -EINVAL;
    }
    if (ev->repeat_count > KIRA_UIKIT_KEY_MAX_REPEAT) {
        return -EINVAL;
    }
    if (ev->state == KIRA_UIKIT_KEY_STATE_REPEAT && ev->repeat_count == 0U) {
        return -EINVAL;
    }
    if (ev->state != KIRA_UIKIT_KEY_STATE_REPEAT && ev->repeat_count != 0U) {
        return -EINVAL;
    }
    if (has_prev_timestamp && ev->timestamp_ms < prev_timestamp_ms) {
        return -EINVAL;
    }

    out_msg->keycode      = ev->keycode;
    out_msg->state        = ev->state;
    out_msg->modifiers    = ev->modifiers;
    out_msg->repeat_count = ev->repeat_count;
    out_msg->time_ms      = ev->timestamp_ms;
    return 0;
}

/*
 * Contract: uikit_eval_pressure_anomaly_int8
 *   requires:   sample != NULL, out_verdict != NULL; sample->ring_cap > 0,
 *               sample->ring_count <= sample->ring_cap,
 *               sample->max_events_in_window > 0.
 *   ensures:    zeroes *out_verdict on error; performs strictly 0-float integer
 *               INT8 anomaly scoring over pressure, burst rate, coordinate jump,
 *               and ring occupancy. Clamps score_i8 to [-127..127] and sets
 *               anomalous iff flags != 0 or score_i8 >= KIRA_UIKIT_ANOMALY_REJECT_SCORE.
 *   terminates: O(1)
 *   effects:    writes *out_verdict only.
 */
static int uikit_eval_pressure_anomaly_int8(const uikit_pressure_sample_t *sample,
                                            uikit_anomaly_verdict_t *out_verdict) {
    if (out_verdict != NULL) {
        memset(out_verdict, 0, sizeof(*out_verdict));
    }
    if (sample == NULL || out_verdict == NULL) {
        return -EINVAL;
    }
    if (sample->ring_cap == 0U ||
        sample->ring_count > sample->ring_cap ||
        sample->max_events_in_window == 0U) {
        return -EINVAL;
    }

    int32_t total = -16;
    uint8_t flags = 0U;

    if (sample->pressure_q16 > KIRA_UIKIT_PRESSURE_MAX_Q16) {
        total += 80;
        flags |= (uint8_t)KIRA_UIKIT_ANOMALY_FLAG_PRESSURE;
    } else {
        uint64_t p_score = ((uint64_t)sample->pressure_q16 * 40ULL) /
                           (uint64_t)KIRA_UIKIT_PRESSURE_MAX_Q16;
        total += (int32_t)p_score;
    }

    if (sample->events_in_window > sample->max_events_in_window) {
        total += 48;
        flags |= (uint8_t)KIRA_UIKIT_ANOMALY_FLAG_BURST;
    } else {
        uint64_t b_score = ((uint64_t)sample->events_in_window * 16ULL) /
                           (uint64_t)sample->max_events_in_window;
        total += (int32_t)b_score;
    }

    if (sample->delta_px > KIRA_CAMETAL_MAX_DIM) {
        total += 48;
        flags |= (uint8_t)KIRA_UIKIT_ANOMALY_FLAG_JUMP;
    } else if (sample->delta_px > 2048U) {
        total += 24;
    }

    uint64_t occ_pct = ((uint64_t)sample->ring_count * 100ULL) /
                       (uint64_t)sample->ring_cap;
    if (occ_pct >= 90ULL) {
        total += 20;
        flags |= (uint8_t)KIRA_UIKIT_ANOMALY_FLAG_OCCUP;
    } else if (occ_pct >= 75ULL) {
        total += 10;
    }

    if (total < -127) {
        total = -127;
    } else if (total > 127) {
        total = 127;
    }

    out_verdict->score_i8  = (int8_t)total;
    out_verdict->flags     = flags;
    out_verdict->anomalous = (flags != 0U) ||
                             (out_verdict->score_i8 >= KIRA_UIKIT_ANOMALY_REJECT_SCORE);
    return 0;
}

/*
 * Contract: uikit_fnv1a64_bytes
 *   requires:   none (returns seed if data == NULL or len == 0).
 *   ensures:    returns FNV-1a 64-bit hash folded into seed over len bytes.
 *   terminates: O(len)
 *   effects:    none (pure read)
 */
static uint64_t uikit_fnv1a64_bytes(uint64_t seed, const void *data, size_t len) {
    uint64_t h = seed;
    if (data == NULL || len == 0U) {
        return h;
    }
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0U; i < len; ++i) {
        h ^= (uint64_t)p[i];
        h *= KIRA_UIKIT_FNV1A64_PRIME;
    }
    return h;
}

/*
 * Contract: uikit_compute_event_digest
 *   requires:   none.
 *   ensures:    returns deterministic FNV-1a 64-bit digest chaining prev_digest
 *               over sequence, event_kind, timestamp_ms, INT8 anomaly fields,
 *               and payload_hash using fixed little-endian byte order.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t uikit_compute_event_digest(uint64_t prev_digest,
                                           uint64_t seq,
                                           uint32_t event_kind,
                                           uint32_t timestamp_ms,
                                           int8_t anomaly_score_i8,
                                           uint8_t anomaly_flags,
                                           uint64_t payload_hash) {
    uint8_t buf[34];
    size_t off = 0U;
    uint64_t u64s[3] = { prev_digest, seq, payload_hash };
    for (size_t i = 0U; i < 3U; ++i) {
        uint64_t v = u64s[i];
        for (size_t b = 0U; b < 8U; ++b) {
            buf[off++] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
        }
    }
    uint32_t u32s[2] = { event_kind, timestamp_ms };
    for (size_t i = 0U; i < 2U; ++i) {
        uint32_t v = u32s[i];
        for (size_t b = 0U; b < 4U; ++b) {
            buf[off++] = (uint8_t)((v >> (b * 8U)) & 0xFFU);
        }
    }
    buf[off++] = (uint8_t)anomaly_score_i8;
    buf[off++] = anomaly_flags;
    return uikit_fnv1a64_bytes(KIRA_UIKIT_FNV1A64_OFFSET, buf, off);
}

/*
 * Contract: uikit_digest_ring_init
 *   requires:   ring != NULL, capacity > 0.
 *   ensures:    zeroes *ring on error; on 0, backs ring->entries via
 *               uikit_alloc_staging_ring_tier (2 MiB MADV_HUGEPAGE when
 *               prefer_hugepage or >= 2 MiB, no 4 MiB cap) and initializes
 *               last_digest to KIRA_UIKIT_FNV1A64_OFFSET.
 *   terminates: O(1)
 *   effects:    allocates virtual/heap memory into ring->backing and initializes *ring.
 */
static int uikit_digest_ring_init(uikit_event_digest_ring_t *ring,
                                  uint32_t capacity,
                                  bool prefer_hugepage) {
    if (ring == NULL) {
        return -EINVAL;
    }
    memset(ring, 0, sizeof(*ring));
    if (capacity == 0U) {
        return -EINVAL;
    }

    size_t backed_bytes = 0U;
    int rc = uikit_alloc_staging_ring_tier((size_t)capacity,
                                           sizeof(uikit_event_digest_entry_t),
                                           KIRA_UIKIT_ARENA_ALIGN,
                                           prefer_hugepage,
                                           &ring->backing,
                                           &backed_bytes);
    if (rc != 0) {
        memset(ring, 0, sizeof(*ring));
        return rc;
    }

    ring->entries     = (uikit_event_digest_entry_t *)ring->backing.ptr;
    ring->capacity    = capacity;
    ring->head        = 0U;
    ring->count       = 0U;
    ring->last_seq    = 0ULL;
    ring->last_digest = KIRA_UIKIT_FNV1A64_OFFSET;
    ring->total_bytes = backed_bytes;
    return 0;
}

/*
 * Contract: uikit_digest_ring_destroy
 *   requires:   none (safe on NULL or already-destroyed ring).
 *   ensures:    releases ring->backing via kira_huge_free and zeroes *ring.
 *   terminates: O(1)
 *   effects:    frees ring->backing and zeroes *ring.
 */
static void uikit_digest_ring_destroy(uikit_event_digest_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->backing);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: uikit_digest_ring_record
 *   requires:   ring != NULL, ring->entries != NULL, ring->capacity > 0.
 *   ensures:    validates ring cursor invariants and strict monotonic seq via
 *               uikit_advance_monotonic_seq (rejecting UINT64_MAX wrap or
 *               regressive seq). Appends digest entry (overwriting oldest when
 *               full), updates last_seq/last_digest, and writes non-NULL out_digest.
 *   terminates: O(1)
 *   effects:    writes entry in ring->entries and updates ring cursors/chain state.
 */
static int uikit_digest_ring_record(uikit_event_digest_ring_t *ring,
                                    uint64_t seq,
                                    uint32_t event_kind,
                                    uint32_t timestamp_ms,
                                    int8_t anomaly_score_i8,
                                    uint8_t anomaly_flags,
                                    uint64_t payload_hash,
                                    uint64_t *out_digest) {
    if (out_digest != NULL) {
        *out_digest = 0ULL;
    }
    if (ring == NULL || ring->entries == NULL || ring->capacity == 0U) {
        return -EINVAL;
    }
    if (ring->head >= ring->capacity || ring->count > ring->capacity) {
        return -EINVAL;
    }

    uint64_t accepted_seq = 0ULL;
    int rc = uikit_advance_monotonic_seq(ring->last_seq, seq, &accepted_seq);
    if (rc != 0) {
        return rc;
    }

    uint64_t prev_digest = ring->last_digest;
    uint64_t digest = uikit_compute_event_digest(prev_digest,
                                                 accepted_seq,
                                                 event_kind,
                                                 timestamp_ms,
                                                 anomaly_score_i8,
                                                 anomaly_flags,
                                                 payload_hash);

    uint32_t slot = 0U;
    if (ring->count < ring->capacity) {
        slot = (uint32_t)(((uint64_t)ring->head + (uint64_t)ring->count) %
                          (uint64_t)ring->capacity);
        ring->count++;
    } else {
        slot = ring->head;
        ring->head = (uint32_t)(((uint64_t)ring->head + 1ULL) %
                                (uint64_t)ring->capacity);
    }

    uikit_event_digest_entry_t *e = &ring->entries[slot];
    e->seq              = accepted_seq;
    e->prev_digest      = prev_digest;
    e->digest           = digest;
    e->payload_hash     = payload_hash;
    e->event_kind       = event_kind;
    e->timestamp_ms     = timestamp_ms;
    e->anomaly_score_i8 = anomaly_score_i8;
    e->anomaly_flags    = anomaly_flags;
    e->reserved         = 0U;

    ring->last_seq    = accepted_seq;
    ring->last_digest = digest;
    if (out_digest != NULL) {
        *out_digest = digest;
    }
    return 0;
}

/*
 * Contract: uikit_digest_ring_verify_replay
 *   requires:   ring != NULL, ring->entries != NULL, ring->capacity > 0.
 *   ensures:    zeroes non-NULL outputs on error; verifies oldest-to-newest
 *               sequence monotonicity, prev_digest chaining, and recomputed
 *               FNV-1a 64-bit digest integrity across all retained entries,
 *               plus equality with ring->last_digest/last_seq when non-empty.
 *               Returns -EBADMSG on any tamper or chain break.
 *   terminates: O(ring->count)
 *   effects:    writes non-NULL out_verified_count and out_head_digest only.
 */
static int uikit_digest_ring_verify_replay(const uikit_event_digest_ring_t *ring,
                                           uint64_t *out_verified_count,
                                           uint64_t *out_head_digest) {
    if (out_verified_count != NULL) {
        *out_verified_count = 0ULL;
    }
    if (out_head_digest != NULL) {
        *out_head_digest = 0ULL;
    }
    if (ring == NULL || ring->entries == NULL || ring->capacity == 0U) {
        return -EINVAL;
    }
    if (ring->head >= ring->capacity || ring->count > ring->capacity) {
        return -EINVAL;
    }
    if (ring->count == 0U) {
        if (ring->last_digest != KIRA_UIKIT_FNV1A64_OFFSET || ring->last_seq != 0ULL) {
            return -EBADMSG;
        }
        if (out_head_digest != NULL) {
            *out_head_digest = ring->last_digest;
        }
        return 0;
    }

    uint64_t prev_seq = 0ULL;
    uint64_t prev_digest = 0ULL;
    for (uint32_t i = 0U; i < ring->count; ++i) {
        uint32_t slot = (uint32_t)(((uint64_t)ring->head + (uint64_t)i) %
                                   (uint64_t)ring->capacity);
        const uikit_event_digest_entry_t *e = &ring->entries[slot];
        if (e->reserved != 0U) {
            return -EBADMSG;
        }
        if (i == 0U) {
            if (e->seq == 0ULL || e->seq == UINT64_MAX) {
                return -EBADMSG;
            }
            prev_digest = e->prev_digest;
        } else {
            if (e->seq <= prev_seq || e->seq == UINT64_MAX) {
                return -EBADMSG;
            }
            if (e->prev_digest != prev_digest) {
                return -EBADMSG;
            }
        }
        uint64_t expected = uikit_compute_event_digest(e->prev_digest,
                                                       e->seq,
                                                       e->event_kind,
                                                       e->timestamp_ms,
                                                       e->anomaly_score_i8,
                                                       e->anomaly_flags,
                                                       e->payload_hash);
        if (e->digest != expected) {
            return -EBADMSG;
        }
        prev_seq = e->seq;
        prev_digest = e->digest;
    }

    if (prev_seq != ring->last_seq || prev_digest != ring->last_digest) {
        return -EBADMSG;
    }
    if (out_verified_count != NULL) {
        *out_verified_count = (uint64_t)ring->count;
    }
    if (out_head_digest != NULL) {
        *out_head_digest = prev_digest;
    }
    return 0;
}

/* Maximum valid handle sentinel bound for scene/window/view descriptors */
#define KIRA_UIKIT_MAX_HANDLE_ID         ((uint64_t)0x0000FFFFFFFFFFFFULL)

typedef struct {
    uint64_t                     scene_handle;
    uint64_t                     window_handle;
    uint64_t                     view_handle;
    uint32_t                     view_width;
    uint32_t                     view_height;
    uint32_t                     stride_bytes;
    uint32_t                     bpp;
    size_t                       event_count;
    size_t                       event_stride;
    size_t                       max_events;
    kira_uikit_lifecycle_state_t current_state;
    kira_uikit_lifecycle_event_t lifecycle_event;
    uint32_t                     reserved_flags;
} uikit_scene_event_batch_desc_t;

/*
 * Contract: uikit_validate_handle_bound
 *   requires:   max_handle > 0 and max_handle < UINT64_MAX.
 *   ensures:    returns -EINVAL if handle is 0 or UINT64_MAX, or if max_handle
 *               is 0 or UINT64_MAX; returns -ERANGE if handle > max_handle;
 *               returns 0 iff 1 <= handle <= max_handle.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int uikit_validate_handle_bound(uint64_t handle, uint64_t max_handle) {
    if (max_handle == 0ULL || max_handle == UINT64_MAX) {
        return -EINVAL;
    }
    if (handle == 0ULL || handle == UINT64_MAX) {
        return -EINVAL;
    }
    if (handle > max_handle) {
        return -ERANGE;
    }
    return 0;
}

/*
 * Contract: uikit_validate_scene_event_batch
 *   requires:   desc != NULL, out_frame_bytes != NULL, out_event_bytes != NULL,
 *               out_next_state != NULL.
 *   ensures:    zeroes all non-NULL outputs (setting *out_next_state to
 *               KIRA_UIKIT_STATE_UNINITIALIZED) on error; rejects non-zero
 *               reserved_flags, out-of-range scene/window/view handles, invalid
 *               or overflowing surface dimensions/stride (with no 4 MiB cap),
 *               zero event_stride when event_count > 0, event_count exceeding
 *               max_events (when max_events > 0), event_count * event_stride
 *               overflow beyond SIZE_MAX, and invalid or disallowed lifecycle
 *               transitions (cross-checked against the strict state matrix).
 *               On 0, populates frame bytes, event batch bytes, and next state.
 *   terminates: O(1)
 *   effects:    writes *out_frame_bytes, *out_event_bytes, *out_next_state only.
 */
static int uikit_validate_scene_event_batch(const uikit_scene_event_batch_desc_t *desc,
                                            uint64_t *out_frame_bytes,
                                            uint64_t *out_event_bytes,
                                            kira_uikit_lifecycle_state_t *out_next_state) {
    if (out_frame_bytes != NULL) {
        *out_frame_bytes = 0ULL;
    }
    if (out_event_bytes != NULL) {
        *out_event_bytes = 0ULL;
    }
    if (out_next_state != NULL) {
        *out_next_state = KIRA_UIKIT_STATE_UNINITIALIZED;
    }
    if (desc == NULL || out_frame_bytes == NULL ||
        out_event_bytes == NULL || out_next_state == NULL) {
        return -EINVAL;
    }
    if (desc->reserved_flags != 0U) {
        return -EINVAL;
    }

    int rc = uikit_validate_handle_bound(desc->scene_handle, KIRA_UIKIT_MAX_HANDLE_ID);
    if (rc != 0) {
        return rc;
    }
    rc = uikit_validate_handle_bound(desc->window_handle, KIRA_UIKIT_MAX_HANDLE_ID);
    if (rc != 0) {
        return rc;
    }
    rc = uikit_validate_handle_bound(desc->view_handle, KIRA_UIKIT_MAX_HANDLE_ID);
    if (rc != 0) {
        return rc;
    }

    uint64_t frame_bytes = 0ULL;
    rc = uikit_validate_viewport_surface(desc->view_width,
                                         desc->view_height,
                                         desc->stride_bytes,
                                         desc->bpp,
                                         &frame_bytes);
    if (rc != 0) {
        return rc;
    }

    uint64_t event_bytes = 0ULL;
    if (desc->event_count > 0U) {
        if (desc->event_stride == 0U) {
            return -EINVAL;
        }
        if (desc->max_events > 0U && desc->event_count > desc->max_events) {
            return -ERANGE;
        }
        if (desc->event_count > SIZE_MAX / desc->event_stride) {
            return -EOVERFLOW;
        }
        event_bytes = (uint64_t)(desc->event_count * desc->event_stride);
    }

    kira_uikit_lifecycle_state_t next_state = KIRA_UIKIT_STATE_UNINITIALIZED;
    rc = kira_uikit_lifecycle_transition(desc->current_state,
                                         desc->lifecycle_event,
                                         &next_state);
    if (rc != 0) {
        return rc;
    }
    rc = uikit_validate_scene_transition_matrix(desc->current_state, next_state);
    if (rc != 0) {
        return rc;
    }

    *out_frame_bytes = frame_bytes;
    *out_event_bytes = event_bytes;
    *out_next_state  = next_state;
    return 0;
}

/* Generational handle table constants & surface attach/detach state */
#define UIKIT_HANDLE_FREE_NONE           UINT32_MAX
#define UIKIT_SLOT_FREE                  0U
#define UIKIT_SLOT_SCENE                 1U
#define UIKIT_SLOT_WINDOW                2U
#define UIKIT_SLOT_VIEW                  3U

typedef struct {
    uint32_t generation;
    uint32_t kind;
    bool     alive;
    bool     surface_attached;
    uint64_t surface_bytes;
    uint32_t surface_width;
    uint32_t surface_height;
    uint32_t surface_stride;
    uint32_t surface_fourcc;
    uint32_t attach_epoch;
    uint32_t next_free;
} uikit_gen_slot_t;

typedef struct {
    kira_huge_buf_t   backing;
    uikit_gen_slot_t *slots;
    uint32_t          capacity;
    uint32_t          live_count;
    uint32_t          free_head;
    uint32_t          next_unused;
    uint64_t          retired_slots;
    size_t            total_bytes;
} uikit_handle_table_t;

/*
 * Contract: uikit_gen_handle_pack
 *   requires:   generation >= 1 and generation < UINT32_MAX.
 *   ensures:    returns 64-bit generational handle encoding (generation << 32) | slot,
 *               or 0 if generation is 0 or UINT32_MAX.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t uikit_gen_handle_pack(uint32_t slot, uint32_t generation) {
    if (generation == 0U || generation == UINT32_MAX) {
        return 0ULL;
    }
    return ((uint64_t)generation << 32) | (uint64_t)slot;
}

/*
 * Contract: uikit_gen_handle_unpack
 *   requires:   out_slot != NULL, out_gen != NULL.
 *   ensures:    zeroes outputs on error; returns 0 iff handle != 0, handle != UINT64_MAX,
 *               and extracted generation is in [1..UINT32_MAX - 1].
 *   terminates: O(1)
 *   effects:    writes *out_slot and *out_gen only.
 */
static int uikit_gen_handle_unpack(uint64_t handle,
                                   uint32_t *out_slot,
                                   uint32_t *out_gen) {
    if (out_slot != NULL) {
        *out_slot = 0U;
    }
    if (out_gen != NULL) {
        *out_gen = 0U;
    }
    if (out_slot == NULL || out_gen == NULL) {
        return -EINVAL;
    }
    if (handle == 0ULL || handle == UINT64_MAX) {
        return -EINVAL;
    }
    uint32_t slot = (uint32_t)(handle & 0xFFFFFFFFULL);
    uint32_t gen  = (uint32_t)(handle >> 32);
    if (gen == 0U || gen == UINT32_MAX) {
        return -EINVAL;
    }
    *out_slot = slot;
    *out_gen  = gen;
    return 0;
}

/*
 * Contract: uikit_handle_table_init
 *   requires:   table != NULL, capacity > 0.
 *   ensures:    zeroes *table on error; on 0, backs table->slots via
 *               uikit_alloc_staging_ring_tier (2 MiB MADV_HUGEPAGE when
 *               prefer_hugepage or >= 2 MiB, no 4 MiB cap) and initializes free list.
 *   terminates: O(1)
 *   effects:    allocates virtual/heap memory into table->backing and initializes *table.
 */
static int uikit_handle_table_init(uikit_handle_table_t *table,
                                   uint32_t capacity,
                                   bool prefer_hugepage) {
    if (table == NULL) {
        return -EINVAL;
    }
    memset(table, 0, sizeof(*table));
    if (capacity == 0U) {
        return -EINVAL;
    }

    size_t backed_bytes = 0U;
    int rc = uikit_alloc_staging_ring_tier((size_t)capacity,
                                           sizeof(uikit_gen_slot_t),
                                           KIRA_UIKIT_ARENA_ALIGN,
                                           prefer_hugepage,
                                           &table->backing,
                                           &backed_bytes);
    if (rc != 0) {
        memset(table, 0, sizeof(*table));
        return rc;
    }

    table->slots       = (uikit_gen_slot_t *)table->backing.ptr;
    table->capacity    = capacity;
    table->live_count  = 0U;
    table->free_head   = UIKIT_HANDLE_FREE_NONE;
    table->next_unused = 0U;
    table->total_bytes = backed_bytes;
    return 0;
}

/*
 * Contract: uikit_handle_table_destroy
 *   requires:   none (safe on NULL or already-destroyed table).
 *   ensures:    releases table->backing via kira_huge_free and zeroes *table.
 *   terminates: O(1)
 *   effects:    frees table->backing and zeroes *table.
 */
static void uikit_handle_table_destroy(uikit_handle_table_t *table) {
    if (table == NULL) {
        return;
    }
    kira_huge_free(&table->backing);
    memset(table, 0, sizeof(*table));
}

/*
 * Contract: uikit_handle_table_alloc
 *   requires:   table != NULL, out_handle != NULL, kind in {SCENE, WINDOW, VIEW}.
 *   ensures:    zeroes *out_handle on error; returns -ENOSPC when capacity is
 *               exhausted (all slots live or generation-retired); on 0, marks slot
 *               alive with generation in [1..UINT32_MAX - 1] and writes packed handle.
 *   terminates: O(1)
 *   effects:    updates slot state, free list / bump cursor, live_count, and *out_handle.
 */
static int uikit_handle_table_alloc(uikit_handle_table_t *table,
                                    uint32_t kind,
                                    uint64_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = 0ULL;
    }
    if (table == NULL || out_handle == NULL || table->slots == NULL ||
        table->capacity == 0U || table->live_count > table->capacity ||
        table->next_unused > table->capacity) {
        return -EINVAL;
    }
    if (kind != UIKIT_SLOT_SCENE && kind != UIKIT_SLOT_WINDOW && kind != UIKIT_SLOT_VIEW) {
        return -EINVAL;
    }

    uint32_t idx = UIKIT_HANDLE_FREE_NONE;
    if (table->free_head != UIKIT_HANDLE_FREE_NONE) {
        if (table->free_head >= table->capacity) {
            return -EINVAL;
        }
        idx = table->free_head;
        table->free_head = table->slots[idx].next_free;
    } else if (table->next_unused < table->capacity) {
        idx = table->next_unused++;
    } else {
        return -ENOSPC;
    }

    uikit_gen_slot_t *s = &table->slots[idx];
    if (s->alive || s->generation == UINT32_MAX) {
        return -ESTALE;
    }
    uint32_t gen = (s->generation == 0U) ? 1U : s->generation;
    memset(s, 0, sizeof(*s));
    s->generation = gen;
    s->kind       = kind;
    s->alive      = true;
    s->next_free  = UIKIT_HANDLE_FREE_NONE;
    table->live_count++;

    *out_handle = uikit_gen_handle_pack(idx, gen);
    return (*out_handle != 0ULL) ? 0 : -EINVAL;
}

/*
 * Contract: uikit_handle_table_lookup
 *   requires:   table != NULL, out_slot_idx != NULL.
 *   ensures:    zeroes *out_slot_idx on error; validates table bounds, packed
 *               handle generation, liveness, and optional expected_kind (0 skips
 *               kind filter). Returns -ESTALE on freed or generation-mismatched
 *               handles to prevent use-after-free.
 *   terminates: O(1)
 *   effects:    writes *out_slot_idx only.
 */
static int uikit_handle_table_lookup(const uikit_handle_table_t *table,
                                     uint64_t handle,
                                     uint32_t expected_kind,
                                     uint32_t *out_slot_idx) {
    if (out_slot_idx != NULL) {
        *out_slot_idx = 0U;
    }
    if (table == NULL || out_slot_idx == NULL || table->slots == NULL ||
        table->capacity == 0U || table->live_count > table->capacity) {
        return -EINVAL;
    }
    uint32_t idx = 0U;
    uint32_t gen = 0U;
    int rc = uikit_gen_handle_unpack(handle, &idx, &gen);
    if (rc != 0) {
        return rc;
    }
    if (idx >= table->capacity) {
        return -ERANGE;
    }
    const uikit_gen_slot_t *s = &table->slots[idx];
    if (!s->alive || s->generation != gen) {
        return -ESTALE;
    }
    if (expected_kind != 0U && s->kind != expected_kind) {
        return -EINVAL;
    }
    *out_slot_idx = idx;
    return 0;
}

/*
 * Contract: uikit_handle_table_free
 *   requires:   table != NULL.
 *   ensures:    fails closed with -ESTALE on stale/double-free handles and -EBUSY
 *               if a surface is still attached. On 0, clears slot fields, advances
 *               generation (retiring slot if generation reaches UINT32_MAX-1), and
 *               decrements live_count.
 *   terminates: O(1)
 *   effects:    mutates slot state, free list, retired_slots, and live_count.
 */
static int uikit_handle_table_free(uikit_handle_table_t *table, uint64_t handle) {
    uint32_t idx = 0U;
    int rc = uikit_handle_table_lookup(table, handle, 0U, &idx);
    if (rc != 0) {
        return rc;
    }
    uikit_gen_slot_t *s = &table->slots[idx];
    if (s->surface_attached) {
        return -EBUSY;
    }
    uint32_t old_gen = s->generation;
    memset(s, 0, sizeof(*s));
    if (old_gen >= (UINT32_MAX - 1U)) {
        s->generation = UINT32_MAX;
        s->next_free  = UIKIT_HANDLE_FREE_NONE;
        table->retired_slots++;
    } else {
        s->generation = old_gen + 1U;
        s->next_free  = table->free_head;
        table->free_head = idx;
    }
    if (table->live_count > 0U) {
        table->live_count--;
    }
    return 0;
}

/*
 * Contract: uikit_handle_table_attach_surface
 *   requires:   table != NULL, surf != NULL.
 *   ensures:    zeroes *out_surface_bytes (if non-NULL) on error; rejects stale
 *               handles (-ESTALE), double-attach (-EALREADY), invalid surface or
 *               overflowing stride*height geometry. On 0, stores validated surface
 *               metadata on the slot and increments attach_epoch.
 *   terminates: O(1)
 *   effects:    updates slot surface metadata and writes *out_surface_bytes if non-NULL.
 */
static int uikit_handle_table_attach_surface(uikit_handle_table_t *table,
                                             uint64_t handle,
                                             const kira_cametal_surface_t *surf,
                                             uint64_t *out_surface_bytes) {
    if (out_surface_bytes != NULL) {
        *out_surface_bytes = 0ULL;
    }
    if (table == NULL || surf == NULL) {
        return -EINVAL;
    }
    uint32_t idx = 0U;
    int rc = uikit_handle_table_lookup(table, handle, 0U, &idx);
    if (rc != 0) {
        return rc;
    }
    uikit_gen_slot_t *s = &table->slots[idx];
    if (s->surface_attached) {
        return -EALREADY;
    }
    rc = kira_cametal_validate_surface(surf);
    if (rc != 0) {
        return rc;
    }
    uint64_t surface_bytes = 0ULL;
    rc = uikit_validate_viewport_surface(surf->width,
                                         surf->height,
                                         surf->stride,
                                         KIRA_CAMETAL_BPP,
                                         &surface_bytes);
    if (rc != 0) {
        return rc;
    }

    s->surface_attached = true;
    s->surface_bytes    = surface_bytes;
    s->surface_width    = surf->width;
    s->surface_height   = surf->height;
    s->surface_stride   = surf->stride;
    s->surface_fourcc   = surf->drm_fourcc;
    if (s->attach_epoch < UINT32_MAX) {
        s->attach_epoch++;
    }
    if (out_surface_bytes != NULL) {
        *out_surface_bytes = surface_bytes;
    }
    return 0;
}

/*
 * Contract: uikit_handle_table_detach_surface
 *   requires:   table != NULL.
 *   ensures:    zeroes *out_detached_bytes (if non-NULL) on error; rejects stale
 *               handles (-ESTALE) and unattached slots (-ENOENT). On 0, clears
 *               attached surface metadata and returns detached byte count.
 *   terminates: O(1)
 *   effects:    clears slot surface metadata and writes *out_detached_bytes if non-NULL.
 */
static int uikit_handle_table_detach_surface(uikit_handle_table_t *table,
                                             uint64_t handle,
                                             uint64_t *out_detached_bytes) {
    if (out_detached_bytes != NULL) {
        *out_detached_bytes = 0ULL;
    }
    uint32_t idx = 0U;
    int rc = uikit_handle_table_lookup(table, handle, 0U, &idx);
    if (rc != 0) {
        return rc;
    }
    uikit_gen_slot_t *s = &table->slots[idx];
    if (!s->surface_attached) {
        return -ENOENT;
    }
    uint64_t detached = s->surface_bytes;
    s->surface_attached = false;
    s->surface_bytes    = 0ULL;
    s->surface_width    = 0U;
    s->surface_height   = 0U;
    s->surface_stride   = 0U;
    s->surface_fourcc   = 0U;
    if (out_detached_bytes != NULL) {
        *out_detached_bytes = detached;
    }
    return 0;
}

#define KIRA_UIKIT_MAX_VIEW_DEPTH    64U
#define KIRA_UIKIT_MAX_GESTURE_DEPTH 16U
#define KIRA_UIKIT_MAX_TOUCH_SLOTS   32U

typedef struct uikit_frame_event_entry {
    uint64_t timestamp_ns;
    uint64_t frame_id;
    uint64_t target_view_id;
    uint32_t event_kind;
    uint32_t view_depth;
    uint32_t gesture_depth;
    uint32_t touch_count;
    uint32_t payload_bytes;
    uint32_t flags;
} uikit_frame_event_entry_t;

typedef struct uikit_frame_event_ring {
    kira_huge_buf_t            backing;
    uikit_frame_event_entry_t *entries;
    size_t                     capacity;
    size_t                     head;
    size_t                     tail;
    size_t                     count;
    uint64_t                   last_timestamp_ns;
    bool                       has_timestamp;
    uint64_t                   dropped_count;
} uikit_frame_event_ring_t;

/*
 * Contract: uikit_validate_monotonic_timestamp_ns
 *   requires:   out_next_ns != NULL.
 *   ensures:    zeroes *out_next_ns on error; rejects UINT64_MAX sentinel with
 *               -EOVERFLOW, and when has_prev is true rejects curr_ns <= prev_ns
 *               with -EINVAL; on 0, writes curr_ns to *out_next_ns.
 *   terminates: O(1)
 *   effects:    writes *out_next_ns only.
 */
static int uikit_validate_monotonic_timestamp_ns(uint64_t prev_ns,
                                                 uint64_t curr_ns,
                                                 bool has_prev,
                                                 uint64_t *out_next_ns) {
    if (out_next_ns == NULL) {
        return -EINVAL;
    }
    *out_next_ns = 0ULL;

    if (curr_ns == UINT64_MAX || (has_prev && prev_ns == UINT64_MAX)) {
        return -EOVERFLOW;
    }
    if (has_prev && curr_ns <= prev_ns) {
        return -EINVAL;
    }

    *out_next_ns = curr_ns;
    return 0;
}

/*
 * Contract: uikit_validate_hierarchy_depth
 *   requires:   max_view_depth in [1..KIRA_UIKIT_MAX_VIEW_DEPTH],
 *               max_gesture_depth in [1..KIRA_UIKIT_MAX_GESTURE_DEPTH],
 *               max_touches in [1..KIRA_UIKIT_MAX_TOUCH_SLOTS].
 *   ensures:    returns -EINVAL on invalid caps; returns -ERANGE if any current
 *               depth or touch count exceeds its configured ceiling; returns 0
 *               iff all bounds hold.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int uikit_validate_hierarchy_depth(uint32_t view_depth,
                                          uint32_t gesture_depth,
                                          uint32_t active_touches,
                                          uint32_t max_view_depth,
                                          uint32_t max_gesture_depth,
                                          uint32_t max_touches) {
    if (max_view_depth == 0U || max_view_depth > KIRA_UIKIT_MAX_VIEW_DEPTH ||
        max_gesture_depth == 0U || max_gesture_depth > KIRA_UIKIT_MAX_GESTURE_DEPTH ||
        max_touches == 0U || max_touches > KIRA_UIKIT_MAX_TOUCH_SLOTS) {
        return -EINVAL;
    }
    if (view_depth > max_view_depth ||
        gesture_depth > max_gesture_depth ||
        active_touches > max_touches) {
        return -ERANGE;
    }
    return 0;
}

/*
 * Contract: uikit_frame_event_ring_destroy
 *   requires:   ring may be NULL or initialized.
 *   ensures:    releases any backing allocation via kira_huge_free and zeroes *ring.
 *   terminates: O(1)
 *   effects:    unmaps/frees ring backing and clears *ring.
 */
static void uikit_frame_event_ring_destroy(uikit_frame_event_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->backing);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: uikit_frame_event_ring_init
 *   requires:   ring != NULL, min_capacity > 0.
 *   ensures:    zeroes *ring on error; rejects multiply overflow with -EOVERFLOW
 *               (no 4 MiB cap). On 0, backs at least min_capacity entries via
 *               kira_huge_alloc_tier (2 MiB MADV_HUGEPAGE when prefer_hugepage or
 *               required bytes >= 2 MiB) passing kira_huge_truss_buf_valid.
 *   terminates: O(1)
 *   effects:    allocates ring backing via kira_huge_alloc_tier and initializes *ring.
 */
static int uikit_frame_event_ring_init(uikit_frame_event_ring_t *ring,
                                       size_t min_capacity,
                                       bool prefer_hugepage) {
    if (ring == NULL) {
        return -EINVAL;
    }
    memset(ring, 0, sizeof(*ring));
    if (min_capacity == 0U) {
        return -EINVAL;
    }
    if (min_capacity > SIZE_MAX / sizeof(uikit_frame_event_entry_t)) {
        return -EOVERFLOW;
    }

    size_t required_bytes = min_capacity * sizeof(uikit_frame_event_entry_t);
    size_t alloc_bytes = required_bytes;
    if (prefer_hugepage && alloc_bytes < KIRA_HUGEPAGE_SIZE) {
        alloc_bytes = KIRA_HUGEPAGE_SIZE;
    }

    kira_huge_tier_t tier = (prefer_hugepage || alloc_bytes >= KIRA_HUGEPAGE_SIZE)
                            ? KIRA_HUGE_TIER_2M
                            : kira_huge_select_tier(alloc_bytes);
    if (!kira_huge_alloc_tier(alloc_bytes, tier, true, &ring->backing)) {
        memset(ring, 0, sizeof(*ring));
        return -ENOMEM;
    }
    if (!kira_huge_truss_buf_valid(&ring->backing, alloc_bytes)) {
        uikit_frame_event_ring_destroy(ring);
        return -ENOMEM;
    }

    size_t usable_bytes = (ring->backing.mapped_len > 0U)
                          ? ring->backing.mapped_len
                          : alloc_bytes;
    size_t actual_cap = usable_bytes / sizeof(uikit_frame_event_entry_t);
    if (actual_cap < min_capacity) {
        uikit_frame_event_ring_destroy(ring);
        return -ENOMEM;
    }

    ring->entries  = (uikit_frame_event_entry_t *)ring->backing.ptr;
    ring->capacity = actual_cap;
    return 0;
}

/*
 * Contract: uikit_frame_event_ring_push
 *   requires:   ring initialized with entries != NULL, entry != NULL.
 *   ensures:    rejects invalid state/flags/target_view_id (-EINVAL), depth
 *               overflow (-ERANGE), non-monotonic timestamp (-EINVAL/-EOVERFLOW),
 *               or full ring (-ENOSPC, incrementing dropped_count). On 0, appends
 *               *entry at tail and advances last_timestamp_ns.
 *   terminates: O(1)
 *   effects:    mutates *ring metadata and one slot on success; increments
 *               dropped_count when full.
 */
static int uikit_frame_event_ring_push(uikit_frame_event_ring_t *ring,
                                       const uikit_frame_event_entry_t *entry) {
    if (ring == NULL || entry == NULL || ring->entries == NULL || ring->capacity == 0U) {
        return -EINVAL;
    }
    if (ring->count > ring->capacity ||
        ring->head >= ring->capacity ||
        ring->tail >= ring->capacity) {
        return -EINVAL;
    }
    if (entry->target_view_id == 0U || entry->flags != 0U) {
        return -EINVAL;
    }

    int rc = uikit_validate_hierarchy_depth(entry->view_depth,
                                            entry->gesture_depth,
                                            entry->touch_count,
                                            KIRA_UIKIT_MAX_VIEW_DEPTH,
                                            KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                            KIRA_UIKIT_MAX_TOUCH_SLOTS);
    if (rc != 0) {
        return rc;
    }

    uint64_t next_ts = 0ULL;
    rc = uikit_validate_monotonic_timestamp_ns(ring->last_timestamp_ns,
                                               entry->timestamp_ns,
                                               ring->has_timestamp,
                                               &next_ts);
    if (rc != 0) {
        return rc;
    }

    if (ring->count == ring->capacity) {
        if (ring->dropped_count < UINT64_MAX) {
            ring->dropped_count++;
        }
        return -ENOSPC;
    }

    ring->entries[ring->tail] = *entry;
    ring->tail = (ring->tail + 1U) % ring->capacity;
    ring->count++;
    ring->last_timestamp_ns = next_ts;
    ring->has_timestamp     = true;
    return 0;
}

/*
 * Contract: uikit_frame_event_ring_pop
 *   requires:   ring initialized with entries != NULL, out_entry != NULL.
 *   ensures:    zeroes *out_entry on error; returns -EAGAIN if empty; on 0,
 *               copies the oldest queued entry into *out_entry and advances head.
 *   terminates: O(1)
 *   effects:    updates *ring head/count and writes *out_entry on success.
 */
static int uikit_frame_event_ring_pop(uikit_frame_event_ring_t *ring,
                                      uikit_frame_event_entry_t *out_entry) {
    if (out_entry != NULL) {
        memset(out_entry, 0, sizeof(*out_entry));
    }
    if (ring == NULL || out_entry == NULL || ring->entries == NULL || ring->capacity == 0U) {
        return -EINVAL;
    }
    if (ring->count > ring->capacity ||
        ring->head >= ring->capacity ||
        ring->tail >= ring->capacity) {
        return -EINVAL;
    }
    if (ring->count == 0U) {
        return -EAGAIN;
    }

    *out_entry = ring->entries[ring->head];
    ring->head = (ring->head + 1U) % ring->capacity;
    ring->count--;
    return 0;
}

#define KIRA_UIKIT_SCENE_CMD_MAGIC 0x55494B53U
#define KIRA_UIKIT_CMD_FREE_NONE   UINT32_MAX

typedef enum {
    UIKIT_SCENE_CMD_NONE           = 0U,
    UIKIT_SCENE_CMD_LAYER_UPSERT   = 1U,
    UIKIT_SCENE_CMD_LAYER_REMOVE   = 2U,
    UIKIT_SCENE_CMD_TOUCH_EVENT    = 3U,
    UIKIT_SCENE_CMD_DISPLAY_COMMIT = 4U
} uikit_scene_cmd_kind_t;

typedef struct uikit_scene_layer_slot {
    uint32_t       generation;
    uint32_t       z_order;
    uint32_t       opacity_q16;
    uint32_t       next_free;
    kira_cg_rect_t bounds;
    bool           alive;
} uikit_scene_layer_slot_t;

typedef struct uikit_scene_cmd_record {
    uint64_t       seq;
    uint64_t       layer_handle;
    uint32_t       kind;
    uint32_t       flags;
    kira_cg_rect_t rect;
    int32_t        touch_x_q16;
    int32_t        touch_y_q16;
    uint32_t       touch_id;
    uint32_t       touch_opcode;
} uikit_scene_cmd_record_t;

typedef struct uikit_scene_layer_cmd_arena {
    kira_huge_buf_t           backing;
    uikit_scene_layer_slot_t *layers;
    uikit_scene_cmd_record_t *cmds;
    uint32_t                  magic;
    uint32_t                  viewport_w;
    uint32_t                  viewport_h;
    uint32_t                  stride_bytes;
    uint32_t                  bpp;
    uint32_t                  layer_cap;
    uint32_t                  layer_live;
    uint32_t                  layer_free_head;
    uint32_t                  layer_next_unused;
    size_t                    cmd_cap;
    size_t                    cmd_count;
    uint64_t                  last_event_seq;
    bool                      has_event_seq;
    uint64_t                  commit_epoch;
    size_t                    total_bytes;
} uikit_scene_layer_cmd_arena_t;

/*
 * Contract: uikit_validate_layer_rect_overflow_safe
 *   requires:   rect != NULL; viewport_w, viewport_h in [1..KIRA_CAMETAL_MAX_DIM].
 *   ensures:    returns -EINVAL on NULL, zero/oversized viewport, or zero rect extent;
 *               returns -EOVERFLOW if rect->x + rect->width or rect->y + rect->height
 *               overflows uint32_t; returns -ERANGE if rect lies outside viewport;
 *               returns 0 iff rect is non-empty and strictly contained in viewport.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int uikit_validate_layer_rect_overflow_safe(const kira_cg_rect_t *rect,
                                                   uint32_t viewport_w,
                                                   uint32_t viewport_h) {
    if (rect == NULL || !is_valid_dim(viewport_w) || !is_valid_dim(viewport_h)) {
        return -EINVAL;
    }
    if (rect->width == 0U || rect->height == 0U) {
        return -EINVAL;
    }
    if (rect->x > UINT32_MAX - rect->width ||
        rect->y > UINT32_MAX - rect->height) {
        return -EOVERFLOW;
    }
    if (rect->x >= viewport_w || rect->y >= viewport_h) {
        return -ERANGE;
    }
    if (rect->width > (viewport_w - rect->x) ||
        rect->height > (viewport_h - rect->y)) {
        return -ERANGE;
    }
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_destroy
 *   requires:   none (safe on NULL or already-destroyed arena).
 *   ensures:    releases arena->backing via kira_huge_free and zeroes *arena.
 *   terminates: O(1)
 *   effects:    unmaps/frees arena backing and zeroes *arena.
 */
static void uikit_scene_cmd_arena_destroy(uikit_scene_layer_cmd_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->backing);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: uikit_scene_cmd_arena_init
 *   requires:   arena != NULL; viewport_w/h, stride_bytes, bpp form a valid surface;
 *               layer_cap > 0; cmd_cap > 0.
 *   ensures:    zeroes *arena on error; rejects multiply/add overflow (-EOVERFLOW) with
 *               no 4 MiB cap; on 0, allocates backing >= KIRA_HUGEPAGE_SIZE via
 *               kira_huge_alloc_tier(..., KIRA_HUGE_TIER_2M, ...) passing
 *               kira_huge_truss_buf_valid and partitions aligned layer and command arrays.
 *   terminates: O(1)
 *   effects:    allocates virtual/heap backing into arena->backing and initializes *arena.
 */
static int uikit_scene_cmd_arena_init(uikit_scene_layer_cmd_arena_t *arena,
                                      uint32_t viewport_w,
                                      uint32_t viewport_h,
                                      uint32_t stride_bytes,
                                      uint32_t bpp,
                                      size_t layer_cap,
                                      size_t cmd_cap) {
    if (arena == NULL) {
        return -EINVAL;
    }
    memset(arena, 0, sizeof(*arena));

    if (layer_cap == 0U || cmd_cap == 0U) {
        return -EINVAL;
    }
    if (layer_cap > (size_t)UINT32_MAX) {
        return -ERANGE;
    }

    uint64_t surf_bytes = 0ULL;
    int rc = uikit_validate_viewport_surface(viewport_w, viewport_h, stride_bytes, bpp, &surf_bytes);
    if (rc != 0) {
        return rc;
    }

    if (layer_cap > SIZE_MAX / sizeof(uikit_scene_layer_slot_t)) {
        return -EOVERFLOW;
    }
    size_t layers_raw = layer_cap * sizeof(uikit_scene_layer_slot_t);
    size_t layers_bytes = kira_huge_align_up(layers_raw, KIRA_UIKIT_ARENA_ALIGN);
    if (layers_bytes == 0U) {
        return -EOVERFLOW;
    }

    if (cmd_cap > SIZE_MAX / sizeof(uikit_scene_cmd_record_t)) {
        return -EOVERFLOW;
    }
    size_t cmds_raw = cmd_cap * sizeof(uikit_scene_cmd_record_t);
    size_t cmds_bytes = kira_huge_align_up(cmds_raw, KIRA_UIKIT_ARENA_ALIGN);
    if (cmds_bytes == 0U || layers_bytes > SIZE_MAX - cmds_bytes) {
        return -EOVERFLOW;
    }

    size_t total_needed = layers_bytes + cmds_bytes;
    size_t alloc_bytes = (total_needed < KIRA_HUGEPAGE_SIZE)
                         ? KIRA_HUGEPAGE_SIZE
                         : total_needed;

    if (!kira_huge_alloc_tier(alloc_bytes, KIRA_HUGE_TIER_2M, true, &arena->backing)) {
        memset(arena, 0, sizeof(*arena));
        return -ENOMEM;
    }
    if (!kira_huge_truss_buf_valid(&arena->backing, alloc_bytes)) {
        uikit_scene_cmd_arena_destroy(arena);
        return -ENOMEM;
    }

    uint8_t *base = (uint8_t *)arena->backing.ptr;
    arena->layers            = (uikit_scene_layer_slot_t *)base;
    arena->cmds              = (uikit_scene_cmd_record_t *)(base + layers_bytes);
    arena->magic             = KIRA_UIKIT_SCENE_CMD_MAGIC;
    arena->viewport_w        = viewport_w;
    arena->viewport_h        = viewport_h;
    arena->stride_bytes      = stride_bytes;
    arena->bpp               = bpp;
    arena->layer_cap         = layer_cap;
    arena->layer_live        = 0U;
    arena->layer_free_head   = KIRA_UIKIT_CMD_FREE_NONE;
    arena->layer_next_unused = 0U;
    arena->cmd_cap           = cmd_cap;
    arena->cmd_count         = 0U;
    arena->last_event_seq    = 0ULL;
    arena->has_event_seq     = false;
    arena->commit_epoch      = 0ULL;
    arena->total_bytes       = (arena->backing.mapped_len > 0U)
                               ? arena->backing.mapped_len
                               : alloc_bytes;
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_lookup_layer
 *   requires:   arena initialized, out_slot != NULL.
 *   ensures:    zeroes *out_slot on error; rejects uninitialized arena (-EINVAL),
 *               malformed handle (-EINVAL), out-of-range slot (-ERANGE), and freed
 *               or generation-mismatched handles (-ESTALE). On 0, writes live slot index.
 *   terminates: O(1)
 *   effects:    writes *out_slot only.
 */
static int uikit_scene_cmd_arena_lookup_layer(const uikit_scene_layer_cmd_arena_t *arena,
                                              uint64_t layer_handle,
                                              uint32_t *out_slot) {
    if (out_slot != NULL) {
        *out_slot = 0U;
    }
    if (arena == NULL || out_slot == NULL || arena->magic != KIRA_UIKIT_SCENE_CMD_MAGIC ||
        arena->layers == NULL || arena->layer_cap == 0U ||
        arena->layer_live > arena->layer_cap) {
        return -EINVAL;
    }

    uint32_t idx = 0U;
    uint32_t gen = 0U;
    int rc = uikit_gen_handle_unpack(layer_handle, &idx, &gen);
    if (rc != 0) {
        return rc;
    }
    if (idx >= arena->layer_cap) {
        return -ERANGE;
    }
    const uikit_scene_layer_slot_t *slot = &arena->layers[idx];
    if (!slot->alive || slot->generation != gen) {
        return -ESTALE;
    }
    *out_slot = idx;
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_create_layer
 *   requires:   arena initialized, bounds != NULL, out_handle != NULL, opacity_q16 <= 65536.
 *   ensures:    zeroes *out_handle on error; validates bounds with overflow-safe math
 *               against arena viewport; returns -ENOSPC when capacity is exhausted; on 0,
 *               activates a slot with generation in [1..UINT32_MAX-1] and writes handle.
 *   terminates: O(1)
 *   effects:    updates layer slot table, free list / cursor, layer_live, and *out_handle.
 */
static int uikit_scene_cmd_arena_create_layer(uikit_scene_layer_cmd_arena_t *arena,
                                              const kira_cg_rect_t *bounds,
                                              uint32_t z_order,
                                              uint32_t opacity_q16,
                                              uint64_t *out_handle) {
    if (out_handle != NULL) {
        *out_handle = 0ULL;
    }
    if (arena == NULL || bounds == NULL || out_handle == NULL ||
        arena->magic != KIRA_UIKIT_SCENE_CMD_MAGIC || arena->layers == NULL ||
        arena->layer_cap == 0U || arena->layer_live > arena->layer_cap ||
        arena->layer_next_unused > arena->layer_cap) {
        return -EINVAL;
    }
    if (opacity_q16 > 65536U) {
        return -EINVAL;
    }

    int rc = uikit_validate_layer_rect_overflow_safe(bounds, arena->viewport_w, arena->viewport_h);
    if (rc != 0) {
        return rc;
    }

    uint32_t idx = KIRA_UIKIT_CMD_FREE_NONE;
    if (arena->layer_free_head != KIRA_UIKIT_CMD_FREE_NONE) {
        if (arena->layer_free_head >= arena->layer_cap) {
            return -EINVAL;
        }
        idx = arena->layer_free_head;
        arena->layer_free_head = arena->layers[idx].next_free;
    } else if (arena->layer_next_unused < arena->layer_cap) {
        idx = arena->layer_next_unused++;
    } else {
        return -ENOSPC;
    }

    uikit_scene_layer_slot_t *slot = &arena->layers[idx];
    if (slot->alive || slot->generation == UINT32_MAX) {
        return -ESTALE;
    }
    uint32_t gen = (slot->generation == 0U) ? 1U : slot->generation;
    uint64_t handle = uikit_gen_handle_pack(idx, gen);
    if (handle == 0ULL) {
        return -EINVAL;
    }
    slot->generation  = gen;
    slot->z_order     = z_order;
    slot->opacity_q16 = opacity_q16;
    slot->next_free   = KIRA_UIKIT_CMD_FREE_NONE;
    slot->bounds      = *bounds;
    slot->alive       = true;
    arena->layer_live++;

    *out_handle = handle;
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_destroy_layer
 *   requires:   arena initialized.
 *   ensures:    fails closed with -ESTALE on stale/double-free handles; on 0, clears
 *               slot fields, increments generation (retiring at UINT32_MAX), links
 *               slot onto free list if reusable, and decrements layer_live.
 *   terminates: O(1)
 *   effects:    mutates layer slot, free list, and layer_live.
 */
static int uikit_scene_cmd_arena_destroy_layer(uikit_scene_layer_cmd_arena_t *arena,
                                               uint64_t layer_handle) {
    uint32_t idx = 0U;
    int rc = uikit_scene_cmd_arena_lookup_layer(arena, layer_handle, &idx);
    if (rc != 0) {
        return rc;
    }

    uikit_scene_layer_slot_t *slot = &arena->layers[idx];
    uint32_t old_gen = slot->generation;
    memset(slot, 0, sizeof(*slot));
    if (old_gen >= (UINT32_MAX - 1U)) {
        slot->generation = UINT32_MAX;
        slot->next_free  = KIRA_UIKIT_CMD_FREE_NONE;
    } else {
        slot->generation = old_gen + 1U;
        slot->next_free  = arena->layer_free_head;
        arena->layer_free_head = idx;
    }
    if (arena->layer_live > 0U) {
        arena->layer_live--;
    }
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_validate_touch_coords
 *   requires:   viewport_w, viewport_h in [1..KIRA_CAMETAL_MAX_DIM].
 *   ensures:    returns -EINVAL on invalid viewport; returns -ERANGE if x_q16 or y_q16
 *               is negative or exceeds (viewport_w/h << 16); returns 0 otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int uikit_scene_cmd_arena_validate_touch_coords(int32_t x_q16,
                                                       int32_t y_q16,
                                                       uint32_t viewport_w,
                                                       uint32_t viewport_h) {
    if (!is_valid_dim(viewport_w) || !is_valid_dim(viewport_h)) {
        return -EINVAL;
    }
    if (x_q16 < 0 || y_q16 < 0) {
        return -ERANGE;
    }
    uint64_t max_x_q16 = (uint64_t)viewport_w << 16;
    uint64_t max_y_q16 = (uint64_t)viewport_h << 16;
    if ((uint64_t)(uint32_t)x_q16 > max_x_q16 ||
        (uint64_t)(uint32_t)y_q16 > max_y_q16) {
        return -ERANGE;
    }
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_record_touch
 *   requires:   arena initialized, ev != NULL.
 *   ensures:    rejects stale layer handles (-ESTALE), invalid touch phase/id (-EINVAL),
 *               out-of-bounds touch coordinates (-ERANGE), pressure > max (-EINVAL),
 *               non-monotonic/UINT64_MAX event_seq (-EINVAL/-EOVERFLOW), and full command
 *               buffer (-ENOSPC) without mutating arena state. On 0, appends one command
 *               record and advances last_event_seq.
 *   terminates: O(1)
 *   effects:    appends to arena->cmds and updates cmd_count, last_event_seq, has_event_seq.
 */
static int uikit_scene_cmd_arena_record_touch(uikit_scene_layer_cmd_arena_t *arena,
                                              uint64_t layer_handle,
                                              const kira_uitouch_event_t *ev,
                                              uint64_t event_seq) {
    if (arena == NULL || ev == NULL || arena->magic != KIRA_UIKIT_SCENE_CMD_MAGIC ||
        arena->cmds == NULL || arena->cmd_cap == 0U || arena->cmd_count > arena->cmd_cap) {
        return -EINVAL;
    }

    uint32_t slot_idx = 0U;
    int rc = uikit_scene_cmd_arena_lookup_layer(arena, layer_handle, &slot_idx);
    if (rc != 0) {
        return rc;
    }

    uint32_t opcode = 0U;
    rc = uikit_sanitize_touch_event(ev, &opcode);
    if (rc != 0) {
        return rc;
    }
    if (ev->pressure_q16 > KIRA_UIKIT_PRESSURE_MAX_Q16) {
        return -EINVAL;
    }
    rc = uikit_scene_cmd_arena_validate_touch_coords(ev->x_q16,
                                                     ev->y_q16,
                                                     arena->viewport_w,
                                                     arena->viewport_h);
    if (rc != 0) {
        return rc;
    }

    uint64_t next_seq = 0ULL;
    if (arena->has_event_seq) {
        rc = uikit_advance_monotonic_seq(arena->last_event_seq, event_seq, &next_seq);
        if (rc != 0) {
            return rc;
        }
    } else {
        if (event_seq == UINT64_MAX) {
            return -EOVERFLOW;
        }
        next_seq = event_seq;
    }

    if (arena->cmd_count == arena->cmd_cap) {
        return -ENOSPC;
    }

    uikit_scene_cmd_record_t *rec = &arena->cmds[arena->cmd_count];
    memset(rec, 0, sizeof(*rec));
    rec->seq          = next_seq;
    rec->layer_handle = layer_handle;
    rec->kind         = UIKIT_SCENE_CMD_TOUCH_EVENT;
    rec->flags        = 0U;
    rec->touch_x_q16  = ev->x_q16;
    rec->touch_y_q16  = ev->y_q16;
    rec->touch_id     = ev->touch_id;
    rec->touch_opcode = opcode;
    arena->cmd_count++;
    arena->last_event_seq = next_seq;
    arena->has_event_seq  = true;
    return 0;
}

/*
 * Contract: uikit_scene_cmd_arena_commit_batch
 *   requires:   arena initialized, batch != NULL, batch_count > 0.
 *   ensures:    zeroes *out_commit_epoch (if non-NULL) on error; performs fail-closed
 *               two-phase validation of every command (flags, kind, strict sequence
 *               monotonicity, live generation-tagged layer handles, overflow-safe rect
 *               bounds, touch coords/id) before mutating arena state. Returns -ENOSPC if
 *               batch_count exceeds remaining capacity. On 0, commits batch atomically,
 *               advances cmd_count, last_event_seq, and commit_epoch.
 *   terminates: O(batch_count)
 *   effects:    appends validated batch to arena->cmds and updates arena counters on 0 only.
 */
static int uikit_scene_cmd_arena_commit_batch(uikit_scene_layer_cmd_arena_t *arena,
                                              const uikit_scene_cmd_record_t *batch,
                                              size_t batch_count,
                                              uint64_t *out_commit_epoch) {
    if (out_commit_epoch != NULL) {
        *out_commit_epoch = 0ULL;
    }
    if (arena == NULL || batch == NULL || batch_count == 0U ||
        arena->magic != KIRA_UIKIT_SCENE_CMD_MAGIC ||
        arena->cmds == NULL || arena->cmd_cap == 0U ||
        arena->cmd_count > arena->cmd_cap) {
        return -EINVAL;
    }
    if (batch_count > (arena->cmd_cap - arena->cmd_count)) {
        return -ENOSPC;
    }

    uint64_t cur_seq = arena->last_event_seq;
    bool has_seq = arena->has_event_seq;

    for (size_t i = 0U; i < batch_count; ++i) {
        const uikit_scene_cmd_record_t *cmd = &batch[i];
        if (cmd->flags != 0U) {
            return -EINVAL;
        }

        uint64_t next_seq = 0ULL;
        if (has_seq) {
            int seq_rc = uikit_advance_monotonic_seq(cur_seq, cmd->seq, &next_seq);
            if (seq_rc != 0) {
                return seq_rc;
            }
        } else {
            if (cmd->seq == UINT64_MAX) {
                return -EOVERFLOW;
            }
            next_seq = cmd->seq;
        }

        uint32_t slot_idx = 0U;
        int rc = 0;
        switch (cmd->kind) {
        case UIKIT_SCENE_CMD_LAYER_UPSERT:
            rc = uikit_scene_cmd_arena_lookup_layer(arena, cmd->layer_handle, &slot_idx);
            if (rc != 0) {
                return rc;
            }
            rc = uikit_validate_layer_rect_overflow_safe(&cmd->rect,
                                                         arena->viewport_w,
                                                         arena->viewport_h);
            if (rc != 0) {
                return rc;
            }
            break;

        case UIKIT_SCENE_CMD_LAYER_REMOVE:
            rc = uikit_scene_cmd_arena_lookup_layer(arena, cmd->layer_handle, &slot_idx);
            if (rc != 0) {
                return rc;
            }
            break;

        case UIKIT_SCENE_CMD_TOUCH_EVENT:
            rc = uikit_scene_cmd_arena_lookup_layer(arena, cmd->layer_handle, &slot_idx);
            if (rc != 0) {
                return rc;
            }
            if (cmd->touch_id > KIRA_UITOUCH_MAX_ID) {
                return -EINVAL;
            }
            rc = uikit_scene_cmd_arena_validate_touch_coords(cmd->touch_x_q16,
                                                             cmd->touch_y_q16,
                                                             arena->viewport_w,
                                                             arena->viewport_h);
            if (rc != 0) {
                return rc;
            }
            break;

        case UIKIT_SCENE_CMD_DISPLAY_COMMIT:
            rc = uikit_validate_layer_rect_overflow_safe(&cmd->rect,
                                                         arena->viewport_w,
                                                         arena->viewport_h);
            if (rc != 0) {
                return rc;
            }
            break;

        default:
            return -EINVAL;
        }

        cur_seq = next_seq;
        has_seq = true;
    }

    for (size_t i = 0U; i < batch_count; ++i) {
        arena->cmds[arena->cmd_count + i] = batch[i];
    }
    arena->cmd_count      += batch_count;
    arena->last_event_seq  = cur_seq;
    arena->has_event_seq   = has_seq;
    if (arena->commit_epoch < UINT64_MAX) {
        arena->commit_epoch++;
    }
    if (out_commit_epoch != NULL) {
        *out_commit_epoch = arena->commit_epoch;
    }
    return 0;
}

/*
 * Contract: kira_ios_uikit_bridge_selftest
 *   requires:   none.
 *   ensures:    exercises surface, touch, pacing, view, batch, blit, safe-area/DPI,
 *               lifecycle FSM, CALayer/UIWindow/UIApplication, generational handle
 *               table / fail-closed surface attach-detach, and 2 MiB+ MADV_HUGEPAGE
 *               arena paths; returns 0 on pass.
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

    uint32_t found_idx = 999U;
    if (kira_uikit_arena_find_layer(&arena, 101ULL, &found_idx) != 0 || found_idx != 0U ||
        kira_uikit_arena_remove_layer(&arena, 101ULL) != 0 || arena.layer_count != 0U ||
        kira_uikit_arena_find_layer(&arena, 101ULL, &found_idx) != -ENOENT) {
        kira_uikit_arena_destroy(&arena);
        return -53;
    }

    kira_uikit_arena_destroy(&arena);
    if (arena.backing.ptr != NULL || arena.layers != NULL) {
        return -54;
    }

    /* Hierarchical UIWindow/UIView/CALayer/SwiftUI table (> 4 MiB, 2 MiB MADV_HUGEPAGE) */
    kira_uikit_layer_table_t ltable;
    if (kira_uikit_layer_table_init(&ltable, 40000U, true) != 0) {
        return -55;
    }
    if (ltable.total_bytes <= (4U * 1024U * 1024U) ||
        !kira_huge_truss_buf_valid(&ltable.backing, ltable.total_bytes)) {
        kira_uikit_layer_table_destroy(&ltable);
        return -56;
    }

    kira_uikit_layer_node_t win_node = {
        .layer_id                 = 1ULL,
        .parent_id                = 0ULL,
        .window_id                = 1ULL,
        .kind                     = KIRA_UIKIT_NODE_WINDOW,
        .frame                    = { 0, 0, 1179U, 2556U, 120U, 8333333ULL },
        .surface                  = { 1179U, 2556U, 1179U * 4U, KIRA_CAMETAL_FOURCC_ARGB8888, 5, 1ULL, true, 400U },
        .has_surface              = true,
        .z_order                  = 0U,
        .opacity_q16              = KIRA_UIKIT_OPACITY_ONE_Q16,
        .corner_radius_q16        = 0U,
        .visible                  = true,
        .clips_to_bounds          = true,
        .user_interaction_enabled = true,
        .needs_layout             = false,
        .needs_display            = true,
        .dirty_rect               = { 0U, 0U, 1179U, 2556U }
    };
    kira_uikit_layer_node_t swiftui_node = {
        .layer_id                 = 2ULL,
        .parent_id                = 1ULL,
        .window_id                = 1ULL,
        .kind                     = KIRA_UIKIT_NODE_SWIFTUI_HOST,
        .frame                    = { (100 << 16), (200 << 16), 400U, 400U, 120U, 8333333ULL },
        .has_surface              = false,
        .z_order                  = 5U,
        .opacity_q16              = KIRA_UIKIT_OPACITY_ONE_Q16,
        .corner_radius_q16        = (12U << 16),
        .visible                  = true,
        .clips_to_bounds          = true,
        .user_interaction_enabled = true,
        .needs_layout             = false,
        .needs_display            = true,
        .dirty_rect               = { 0U, 0U, 400U, 400U }
    };
    if (kira_uikit_layer_table_upsert(&ltable, &win_node) != 0 ||
        kira_uikit_layer_table_upsert(&ltable, &swiftui_node) != 0 ||
        ltable.count != 2U) {
        kira_uikit_layer_table_destroy(&ltable);
        return -57;
    }

    /* Cycle and invalid opacity guards */
    win_node.parent_id = 2ULL;
    if (kira_uikit_layer_table_upsert(&ltable, &win_node) != -EINVAL) {
        kira_uikit_layer_table_destroy(&ltable);
        return -58;
    }
    win_node.parent_id = 0ULL;
    swiftui_node.opacity_q16 = KIRA_UIKIT_OPACITY_ONE_Q16 + 1U;
    if (kira_uikit_layer_table_upsert(&ltable, &swiftui_node) != -EINVAL) {
        kira_uikit_layer_table_destroy(&ltable);
        return -59;
    }

    /* Hit-testing & commit list */
    uint64_t hit_id = 0ULL;
    if (kira_uikit_layer_table_hit_test(&ltable, 250U, 350U, &hit_id) != 0 ||
        hit_id != 2ULL ||
        kira_uikit_layer_table_hit_test(&ltable, 50U, 50U, &hit_id) != 0 ||
        hit_id != 1ULL ||
        kira_uikit_layer_table_hit_test(&ltable, 2000U, 50U, &hit_id) != -ENOENT) {
        kira_uikit_layer_table_destroy(&ltable);
        return -60;
    }

    uint32_t commit_indices[4];
    uint32_t commit_count = 0U;
    if (kira_uikit_layer_table_build_commit_list(&ltable, commit_indices, 4U, &commit_count) != 0 ||
        commit_count != 2U || commit_indices[0] != 0U || commit_indices[1] != 1U) {
        kira_uikit_layer_table_destroy(&ltable);
        return -61;
    }

    /* CADisplayLink RunLoop frame pacing */
    kira_cadisplaylink_t dlink;
    bool frame_due = false;
    uint64_t deadline_ns = 0ULL;
    if (kira_cadisplaylink_init(&dlink, 10U, 120U, 120U) != 0 ||
        kira_cadisplaylink_step(&dlink, 1000000ULL, &frame_due, &deadline_ns) != 0 ||
        !frame_due || dlink.frame_index != 1ULL ||
        kira_cadisplaylink_step(&dlink, 2000000ULL, &frame_due, &deadline_ns) != 0 ||
        frame_due ||
        kira_cadisplaylink_step(&dlink, 30000000ULL, &frame_due, &deadline_ns) != 0 ||
        !frame_due || dlink.dropped_frames == 0ULL) {
        kira_uikit_layer_table_destroy(&ltable);
        return -62;
    }

    /* Safe-area view layout propagation at @3x */
    kira_uikit_view_desc_t pt_view = {
        .origin_x             = 10.0,
        .origin_y             = 10.0,
        .width                = 100.0,
        .height               = 50.0,
        .min_refresh_hz       = 10U,
        .max_refresh_hz       = 120U,
        .preferred_refresh_hz = 60U
    };
    kira_uikit_resolved_view_t safe_view;
    if (kira_uikit_resolve_safe_view_layout(&metrics, &pt_view, true, &safe_view) != 0 ||
        safe_view.origin_x_q16 != (30 << 16) ||
        safe_view.origin_y_q16 != ((177 + 30) << 16) ||
        safe_view.width_px != 300U || safe_view.height_px != 150U) {
        kira_uikit_layer_table_destroy(&ltable);
        return -63;
    }

    /* Gesture recognizer dispatch (Tap -> Pan -> Pinch) */
    kira_uikit_gesture_tracker_t gtracker;
    kira_uikit_gesture_state_t gstate = KIRA_UIKIT_GESTURE_POSSIBLE;
    kira_uikit_gesture_kind_t gkind = KIRA_UIKIT_GESTURE_NONE;
    uint64_t gtarget = 0ULL;
    if (kira_uikit_gesture_init(&gtracker) != 0) {
        kira_uikit_layer_table_destroy(&ltable);
        return -64;
    }
    kira_uitouch_event_t g_began = {
        .touch_id = 0U, .x_q16 = (80 << 16), .y_q16 = (100 << 16),
        .pressure_q16 = 65536U, .phase = KIRA_UITOUCH_PHASE_BEGAN, .timestamp_ms = 100U
    };
    kira_uitouch_event_t g_move = {
        .touch_id = 0U, .x_q16 = (110 << 16), .y_q16 = (100 << 16),
        .pressure_q16 = 65536U, .phase = KIRA_UITOUCH_PHASE_MOVED, .timestamp_ms = 116U
    };
    kira_uitouch_event_t g_end = {
        .touch_id = 0U, .x_q16 = (110 << 16), .y_q16 = (100 << 16),
        .pressure_q16 = 0U, .phase = KIRA_UITOUCH_PHASE_ENDED, .timestamp_ms = 132U
    };
    if (kira_uikit_gesture_process_touch(&gtracker, &ltable, &metrics, &g_began, &gstate, &gkind, &gtarget) != 0 ||
        gtarget != 2ULL ||
        kira_uikit_gesture_process_touch(&gtracker, &ltable, &metrics, &g_move, &gstate, &gkind, &gtarget) != 0 ||
        gkind != KIRA_UIKIT_GESTURE_PAN || gstate != KIRA_UIKIT_GESTURE_BEGAN ||
        kira_uikit_gesture_process_touch(&gtracker, &ltable, &metrics, &g_end, &gstate, &gkind, &gtarget) != 0 ||
        gstate != KIRA_UIKIT_GESTURE_ENDED) {
        kira_uikit_layer_table_destroy(&ltable);
        return -65;
    }

    /* Non-cascading remove must return -EBUSY when children exist; cascade removes subtree */
    if (kira_uikit_layer_table_remove(&ltable, 1ULL, false) != -EBUSY ||
        kira_uikit_layer_table_remove(&ltable, 1ULL, true) != 0 ||
        ltable.count != 0U) {
        kira_uikit_layer_table_destroy(&ltable);
        return -66;
    }

    /* Reject out-of-bounds dirty_rect and window_id mismatch in layer table */
    if (kira_uikit_layer_table_upsert(&ltable, &win_node) != 0) {
        kira_uikit_layer_table_destroy(&ltable);
        return -67;
    }
    kira_uikit_layer_node_t bad_child = swiftui_node;
    bad_child.opacity_q16 = KIRA_UIKIT_OPACITY_ONE_Q16;
    bad_child.window_id = 99ULL;
    if (kira_uikit_layer_table_upsert(&ltable, &bad_child) != -EINVAL) {
        kira_uikit_layer_table_destroy(&ltable);
        return -68;
    }
    bad_child = swiftui_node;
    bad_child.opacity_q16 = KIRA_UIKIT_OPACITY_ONE_Q16;
    bad_child.dirty_rect.x = 300U;
    bad_child.dirty_rect.width = 200U; /* 300 + 200 > 400 */
    if (kira_uikit_layer_table_upsert(&ltable, &bad_child) != -ERANGE) {
        kira_uikit_layer_table_destroy(&ltable);
        return -69;
    }

    kira_uikit_layer_table_destroy(&ltable);

    kira_uikit_layer_table_t zero_ltable = { 0 };
    if (kira_uikit_layer_table_upsert(&zero_ltable, &win_node) != -EINVAL) {
        return -79;
    }

    /* Pure-integer CALayer bounds/scale validation */
    kira_calayer_bounds_q16_t cal = {
        .x_q16             = (10 << 16) + 0x8000, /* 10.5 pt */
        .y_q16             = (20 << 16),
        .width_q16         = (100 << 16),
        .height_q16        = (50 << 16),
        .contents_scale    = KIRA_UIKIT_SCALE_3X,
        .anchor_x_q16      = 32768U,
        .anchor_y_q16      = 32768U,
        .corner_radius_q16 = (8U << 16),
        .opacity_q16       = KIRA_UIKIT_OPACITY_ONE_Q16
    };
    kira_cg_rect_t cal_px;
    if (kira_calayer_validate_bounds_q16(&cal, 1179U, 2556U, &cal_px) != 0 ||
        cal_px.x != 32U || cal_px.y != 60U ||
        cal_px.width != 300U || cal_px.height != 150U) {
        return -70;
    }
    kira_calayer_bounds_q16_t bad_cal = cal;
    bad_cal.contents_scale = 4U;
    if (kira_calayer_validate_bounds_q16(&bad_cal, 1179U, 2556U, &cal_px) != -EINVAL) {
        return -71;
    }
    bad_cal = cal;
    bad_cal.opacity_q16 = KIRA_UIKIT_OPACITY_ONE_Q16 + 1U;
    if (kira_calayer_validate_bounds_q16(&bad_cal, 1179U, 2556U, &cal_px) != -EINVAL) {
        return -72;
    }
    bad_cal = cal;
    bad_cal.width_q16 = (500 << 16); /* 1500 px + 32 px > 1179 */
    if (kira_calayer_validate_bounds_q16(&bad_cal, 1179U, 2556U, &cal_px) != -ERANGE) {
        return -73;
    }

    /* UIWindow validation & UIApplication lifecycle/input coordinator */
    kira_uiwindow_desc_t uwin = {
        .window_id      = 1ULL,
        .root_layer_id  = 1ULL,
        .screen_metrics = metrics,
        .window_level   = 0,
        .is_key_window  = true,
        .is_hidden      = false
    };
    if (kira_uiwindow_validate(&uwin) != 0) {
        return -74;
    }
    uwin.window_level = KIRA_UIWINDOW_LEVEL_MAX + 1;
    if (kira_uiwindow_validate(&uwin) != -ERANGE) {
        return -75;
    }

    kira_uiapplication_t app;
    if (kira_uiapplication_init(&app, 8U, 4096U) != 0 ||
        kira_uiapplication_can_dispatch_input(&app) ||
        kira_uiapplication_set_key_window(&app, 1ULL) != 0 ||
        kira_uiapplication_step_lifecycle(&app, KIRA_UIKIT_EV_DID_FINISH_LAUNCHING) != 0 ||
        kira_uiapplication_step_lifecycle(&app, KIRA_UIKIT_EV_DID_BECOME_ACTIVE) != 0 ||
        !kira_uiapplication_can_dispatch_input(&app) ||
        kira_uiapplication_step_lifecycle(&app, KIRA_UIKIT_EV_WILL_TERMINATE) != 0 ||
        kira_uiapplication_can_dispatch_input(&app) ||
        kira_uiapplication_set_key_window(&app, 2ULL) != -EPERM) {
        return -76;
    }

    /* Touch ring queue bounds & occupancy inspection */
    kira_uikit_bridge_arena_t qarena;
    if (kira_uikit_arena_init(&qarena, 4U, 2U, false) != 0 ||
        kira_uikit_arena_set_display(&qarena, &metrics) != 0 ||
        kira_uikit_arena_step_lifecycle(&qarena, KIRA_UIKIT_EV_DID_FINISH_LAUNCHING) != 0 ||
        kira_uikit_arena_step_lifecycle(&qarena, KIRA_UIKIT_EV_DID_BECOME_ACTIVE) != 0) {
        kira_uikit_arena_destroy(&qarena);
        return -77;
    }
    uint32_t q_pending = 0U, q_cap = 0U;
    uint64_t q_dropped = 0ULL;
    if (kira_uikit_arena_enqueue_touch(&qarena, &safe_ev, true) != 0 ||
        kira_uikit_arena_enqueue_touch(&qarena, &safe_ev, true) != 0 ||
        kira_uikit_arena_enqueue_touch(&qarena, &safe_ev, true) != -ENOSPC ||
        kira_uikit_arena_touch_pending(&qarena, &q_pending, &q_cap, &q_dropped) != 0 ||
        q_pending != 2U || q_cap != 2U || q_dropped != 1ULL) {
        kira_uikit_arena_destroy(&qarena);
        return -78;
    }
    kira_uikit_arena_destroy(&qarena);

    /* Viewport/surface validation: valid > 4 MiB surface, zero/overflow/alignment rejection */
    uint64_t surf_bytes = 0ULL;
    if (uikit_validate_viewport_surface(3840U, 2160U, 3840U * 4U, 4U, &surf_bytes) != 0 ||
        surf_bytes != (3840ULL * 4ULL * 2160ULL) ||
        surf_bytes <= (4ULL * 1024ULL * 1024ULL)) {
        return -80;
    }
    if (uikit_validate_viewport_surface(0U, 1080U, 4U, 4U, &surf_bytes) != -EINVAL ||
        uikit_validate_viewport_surface(1920U, 0U, 1920U * 4U, 4U, &surf_bytes) != -EINVAL ||
        uikit_validate_viewport_surface(1920U, 1080U, 1920U * 4U - 4U, 4U, &surf_bytes) != -EINVAL ||
        uikit_validate_viewport_surface(1920U, 1080U, 1920U * 4U + 1U, 4U, &surf_bytes) != -EINVAL ||
        uikit_validate_viewport_surface(1920U, 1080U, 1920U * 4U, 0U, &surf_bytes) != -EINVAL ||
        uikit_validate_viewport_surface(1920U, 1080U, 1920U * 4U, KIRA_CG_MAX_BPP + 1U, &surf_bytes) != -EINVAL ||
        uikit_validate_viewport_surface(1920U, 1080U, 1920U * 4U, 4U, NULL) != -EINVAL ||
        surf_bytes != 0ULL) {
        return -81;
    }

    /* Monotonic frame/event sequence checks rejecting UINT64_MAX wrap and regression */
    uint64_t next_seq = 0ULL;
    if (uikit_advance_monotonic_seq(10ULL, 11ULL, &next_seq) != 0 || next_seq != 11ULL ||
        uikit_advance_monotonic_seq(0ULL, UINT64_MAX - 1ULL, &next_seq) != 0 ||
        next_seq != (UINT64_MAX - 1ULL)) {
        return -82;
    }
    if (uikit_advance_monotonic_seq(10ULL, 10ULL, &next_seq) != -EINVAL ||
        uikit_advance_monotonic_seq(10ULL, 9ULL, &next_seq) != -EINVAL ||
        uikit_advance_monotonic_seq(UINT64_MAX - 1ULL, UINT64_MAX, &next_seq) != -EOVERFLOW ||
        uikit_advance_monotonic_seq(UINT64_MAX, 0ULL, &next_seq) != -EOVERFLOW ||
        uikit_advance_monotonic_seq(0ULL, 1ULL, NULL) != -EINVAL ||
        next_seq != 0ULL) {
        return -83;
    }

    /* Strict scene state-transition matrix */
    if (uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_UNINITIALIZED, KIRA_UIKIT_STATE_INACTIVE) != 0 ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_INACTIVE, KIRA_UIKIT_STATE_ACTIVE) != 0 ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_ACTIVE, KIRA_UIKIT_STATE_INACTIVE) != 0 ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_INACTIVE, KIRA_UIKIT_STATE_BACKGROUND) != 0 ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_BACKGROUND, KIRA_UIKIT_STATE_SUSPENDED) != 0 ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_SUSPENDED, KIRA_UIKIT_STATE_INACTIVE) != 0 ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_INACTIVE, KIRA_UIKIT_STATE_TERMINATED) != 0) {
        return -84;
    }
    if (uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_UNINITIALIZED, KIRA_UIKIT_STATE_ACTIVE) != -EPERM ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_ACTIVE, KIRA_UIKIT_STATE_SUSPENDED) != -EPERM ||
        uikit_validate_scene_transition_matrix(KIRA_UIKIT_STATE_TERMINATED, KIRA_UIKIT_STATE_INACTIVE) != -EPERM ||
        uikit_validate_scene_transition_matrix((kira_uikit_lifecycle_state_t)99, KIRA_UIKIT_STATE_INACTIVE) != -EINVAL) {
        return -85;
    }

    /* Combined dispatch envelope validator */
    if (uikit_validate_dispatch_envelope(1920U, 1080U, 1920U * 4U, 4U,
                                         100ULL, 101ULL,
                                         KIRA_UIKIT_STATE_INACTIVE, KIRA_UIKIT_STATE_ACTIVE,
                                         &surf_bytes, &next_seq) != 0 ||
        surf_bytes != (1920ULL * 4ULL * 1080ULL) || next_seq != 101ULL) {
        return -86;
    }
    if (uikit_validate_dispatch_envelope(1920U, 1080U, 1920U * 4U, 4U,
                                         101ULL, 101ULL,
                                         KIRA_UIKIT_STATE_INACTIVE, KIRA_UIKIT_STATE_ACTIVE,
                                         &surf_bytes, &next_seq) != -EINVAL ||
        surf_bytes != 0ULL || next_seq != 0ULL) {
        return -87;
    }

    /* Deterministic 0-float dirty-rect union validator with overflow-safe bounds */
    kira_cg_rect_t rect_a = { .x = 10U, .y = 20U, .width = 100U, .height = 80U };
    kira_cg_rect_t rect_b = { .x = 90U, .y = 50U, .width = 120U, .height = 150U };
    kira_cg_rect_t rect_u;
    if (uikit_validate_rect_union_int(&rect_a, &rect_b, 1920U, 1080U, &rect_u) != 0 ||
        rect_u.x != 10U || rect_u.y != 20U ||
        rect_u.width != 200U || rect_u.height != 180U) {
        return -88;
    }
    kira_cg_rect_t rect_empty = { .x = 0U, .y = 0U, .width = 0U, .height = 10U };
    kira_cg_rect_t rect_ovf   = { .x = UINT32_MAX - 5U, .y = 0U, .width = 10U, .height = 10U };
    kira_cg_rect_t rect_oob   = { .x = 1900U, .y = 0U, .width = 50U, .height = 10U };
    if (uikit_validate_rect_union_int(&rect_empty, &rect_b, 1920U, 1080U, &rect_u) != -EINVAL ||
        uikit_validate_rect_union_int(&rect_ovf, &rect_b, 1920U, 1080U, &rect_u) != -EOVERFLOW ||
        uikit_validate_rect_union_int(&rect_oob, &rect_b, 1920U, 1080U, &rect_u) != -ERANGE ||
        uikit_validate_rect_union_int(NULL, &rect_b, 1920U, 1080U, &rect_u) != -EINVAL ||
        uikit_validate_rect_union_int(&rect_a, &rect_b, 0U, 1080U, &rect_u) != -EINVAL ||
        rect_u.width != 0U || rect_u.height != 0U) {
        return -89;
    }

    /* 2 MiB MADV_HUGEPAGE staging tier helper: overflow rejection and clean free */
    kira_huge_buf_t sbuf = { 0 };
    size_t sbytes = 0U;
    if (uikit_alloc_staging_ring_tier(0U, 16U, KIRA_UIKIT_ARENA_ALIGN, true, &sbuf, &sbytes) != -EINVAL ||
        uikit_alloc_staging_ring_tier(16U, 0U, KIRA_UIKIT_ARENA_ALIGN, true, &sbuf, &sbytes) != -EINVAL ||
        uikit_alloc_staging_ring_tier(16U, 16U, 3U, true, &sbuf, &sbytes) != -EINVAL ||
        uikit_alloc_staging_ring_tier(SIZE_MAX, 2U, KIRA_UIKIT_ARENA_ALIGN, true, &sbuf, &sbytes) != -EOVERFLOW ||
        uikit_alloc_staging_ring_tier(16U, 16U, KIRA_UIKIT_ARENA_ALIGN, true, NULL, &sbytes) != -EINVAL ||
        uikit_alloc_staging_ring_tier(16U, 16U, KIRA_UIKIT_ARENA_ALIGN, true, &sbuf, NULL) != -EINVAL ||
        sbuf.ptr != NULL || sbytes != 0U) {
        return -90;
    }
    if (uikit_alloc_staging_ring_tier(1024U, sizeof(kira_wl_touch_msg_t),
                                      KIRA_UIKIT_ARENA_ALIGN, true, &sbuf, &sbytes) != 0 ||
        sbytes != (1024U * sizeof(kira_wl_touch_msg_t)) ||
        !kira_huge_truss_buf_valid(&sbuf, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&sbuf);
        return -91;
    }
    kira_huge_free(&sbuf);
    if (sbuf.ptr != NULL || sbuf.mapped_len != 0U) {
        return -91;
    }

    /* Centralized touch sanitizer */
    uint32_t sop = 99U;
    kira_uitouch_event_t sev = {
        .touch_id = 0U, .x_q16 = 0, .y_q16 = 0,
        .pressure_q16 = 65536U, .phase = KIRA_UITOUCH_PHASE_BEGAN, .timestamp_ms = 1U
    };
    if (uikit_sanitize_touch_event(NULL, &sop) != -EINVAL || sop != 0U ||
        uikit_sanitize_touch_event(&sev, NULL) != -EINVAL ||
        uikit_sanitize_touch_event(&sev, &sop) != 0 || sop != KIRA_WL_TOUCH_DOWN) {
        return -92;
    }
    sev.touch_id = KIRA_UITOUCH_MAX_ID + 1U;
    if (uikit_sanitize_touch_event(&sev, &sop) != -EINVAL || sop != 0U) {
        return -92;
    }
    sev.touch_id = 0U;
    sev.phase = (kira_uitouch_phase_t)99;
    if (uikit_sanitize_touch_event(&sev, &sop) != -EINVAL || sop != 0U) {
        return -92;
    }

    /* Reject arena display/layer mutations in TERMINATED or invalid lifecycle state */
    kira_uikit_bridge_arena_t sarena;
    if (kira_uikit_arena_init(&sarena, 2U, 2U, false) != 0) {
        return -93;
    }
    if (kira_uikit_arena_step_lifecycle(&sarena, KIRA_UIKIT_EV_WILL_TERMINATE) != 0 ||
        kira_uikit_arena_set_display(&sarena, &metrics) != -EPERM ||
        kira_uikit_arena_upsert_layer(&sarena, &layer) != -EPERM) {
        kira_uikit_arena_destroy(&sarena);
        return -93;
    }
    sarena.lifecycle_state = (kira_uikit_lifecycle_state_t)99;
    if (kira_uikit_arena_set_display(&sarena, &metrics) != -EINVAL ||
        kira_uikit_arena_upsert_layer(&sarena, &layer) != -EINVAL) {
        kira_uikit_arena_destroy(&sarena);
        return -93;
    }
    kira_uikit_arena_destroy(&sarena);

    /* Bounded keyboard event validation */
    uikit_key_event_t kev = {
        .keycode = 30U,
        .state = KIRA_UIKIT_KEY_STATE_PRESSED,
        .modifiers = KIRA_UIKIT_KEY_MOD_SHIFT | KIRA_UIKIT_KEY_MOD_CTRL,
        .repeat_count = 0U,
        .timestamp_ms = 100U,
        .flags = 0U
    };
    uikit_wl_key_msg_t kmsg;
    if (uikit_validate_keyboard_event(&kev, KIRA_UIKIT_STATE_ACTIVE, 0U, false, &kmsg) != 0 ||
        kmsg.keycode != 30U || kmsg.state != KIRA_UIKIT_KEY_STATE_PRESSED ||
        kmsg.modifiers != (KIRA_UIKIT_KEY_MOD_SHIFT | KIRA_UIKIT_KEY_MOD_CTRL) ||
        kmsg.time_ms != 100U) {
        return -94;
    }
    if (uikit_validate_keyboard_event(&kev, KIRA_UIKIT_STATE_BACKGROUND, 100U, true, &kmsg) != -EPERM ||
        uikit_validate_keyboard_event(&kev, (kira_uikit_lifecycle_state_t)99, 100U, true, &kmsg) != -EINVAL ||
        uikit_validate_keyboard_event(&kev, KIRA_UIKIT_STATE_ACTIVE, 101U, true, &kmsg) != -EINVAL ||
        kmsg.keycode != 0U) {
        return -95;
    }
    uikit_key_event_t bad_kev = kev;
    bad_kev.flags = 1U;
    if (uikit_validate_keyboard_event(&bad_kev, KIRA_UIKIT_STATE_ACTIVE, 100U, true, &kmsg) != -EINVAL) {
        return -96;
    }
    bad_kev = kev;
    bad_kev.modifiers = 0x80U;
    if (uikit_validate_keyboard_event(&bad_kev, KIRA_UIKIT_STATE_ACTIVE, 100U, true, &kmsg) != -EINVAL) {
        return -96;
    }
    bad_kev = kev;
    bad_kev.keycode = KIRA_UIKIT_KEY_MAX_CODE + 1U;
    if (uikit_validate_keyboard_event(&bad_kev, KIRA_UIKIT_STATE_ACTIVE, 100U, true, &kmsg) != -EINVAL) {
        return -96;
    }
    bad_kev = kev;
    bad_kev.state = KIRA_UIKIT_KEY_STATE_REPEAT;
    bad_kev.repeat_count = 0U;
    if (uikit_validate_keyboard_event(&bad_kev, KIRA_UIKIT_STATE_ACTIVE, 100U, true, &kmsg) != -EINVAL) {
        return -96;
    }
    bad_kev.repeat_count = 3U;
    if (uikit_validate_keyboard_event(&bad_kev, KIRA_UIKIT_STATE_ACTIVE, 100U, true, &kmsg) != 0 ||
        kmsg.repeat_count != 3U) {
        return -96;
    }

    /* 0-float INT8 pressure/anomaly guard */
    uikit_pressure_sample_t ps_ok = {
        .pressure_q16 = 65536U,
        .delta_px = 16U,
        .events_in_window = 4U,
        .max_events_in_window = 60U,
        .ring_count = 10U,
        .ring_cap = 128U
    };
    uikit_anomaly_verdict_t verdict;
    if (uikit_eval_pressure_anomaly_int8(&ps_ok, &verdict) != 0 ||
        verdict.anomalous || verdict.flags != 0U || verdict.score_i8 >= KIRA_UIKIT_ANOMALY_REJECT_SCORE) {
        return -97;
    }
    uikit_pressure_sample_t ps_bad = {
        .pressure_q16 = KIRA_UIKIT_PRESSURE_MAX_Q16 + 1U,
        .delta_px = KIRA_CAMETAL_MAX_DIM + 10U,
        .events_in_window = 120U,
        .max_events_in_window = 60U,
        .ring_count = 120U,
        .ring_cap = 128U
    };
    if (uikit_eval_pressure_anomaly_int8(&ps_bad, &verdict) != 0 ||
        !verdict.anomalous ||
        (verdict.flags & (KIRA_UIKIT_ANOMALY_FLAG_PRESSURE |
                          KIRA_UIKIT_ANOMALY_FLAG_BURST |
                          KIRA_UIKIT_ANOMALY_FLAG_JUMP |
                          KIRA_UIKIT_ANOMALY_FLAG_OCCUP)) != 0x0FU ||
        verdict.score_i8 != 127) {
        return -98;
    }
    if (uikit_eval_pressure_anomaly_int8(NULL, &verdict) != -EINVAL ||
        uikit_eval_pressure_anomaly_int8(&ps_ok, NULL) != -EINVAL) {
        return -99;
    }

    /* Replayable 2 MiB MADV_HUGEPAGE event digest ring (including wrap & tamper check) */
    uikit_event_digest_ring_t dring;
    if (uikit_digest_ring_init(&dring, 4U, true) != 0 ||
        !kira_huge_truss_buf_valid(&dring.backing, KIRA_HUGEPAGE_SIZE)) {
        uikit_digest_ring_destroy(&dring);
        return -100;
    }
    uint64_t last_d = 0ULL;
    for (uint64_t seq = 1ULL; seq <= 6ULL; ++seq) {
        uint64_t d = 0ULL;
        if (uikit_digest_ring_record(&dring, seq, 1U, (uint32_t)(seq * 10ULL),
                                     verdict.score_i8, verdict.flags,
                                     seq * 0x9E3779B97F4A7C15ULL, &d) != 0 ||
            d == 0ULL) {
            uikit_digest_ring_destroy(&dring);
            return -101;
        }
        last_d = d;
    }
    if (uikit_digest_ring_record(&dring, 6ULL, 1U, 70U, 0, 0U, 1ULL, NULL) != -EINVAL ||
        uikit_digest_ring_record(&dring, UINT64_MAX, 1U, 70U, 0, 0U, 1ULL, NULL) != -EOVERFLOW) {
        uikit_digest_ring_destroy(&dring);
        return -102;
    }
    uint64_t vcount = 0ULL;
    uint64_t vhead = 0ULL;
    if (uikit_digest_ring_verify_replay(&dring, &vcount, &vhead) != 0 ||
        vcount != 4ULL || vhead != last_d) {
        uikit_digest_ring_destroy(&dring);
        return -103;
    }
    /* Tamper check must fail closed with -EBADMSG */
    dring.entries[dring.head].payload_hash ^= 1ULL;
    if (uikit_digest_ring_verify_replay(&dring, &vcount, &vhead) != -EBADMSG ||
        vcount != 0ULL || vhead != 0ULL) {
        uikit_digest_ring_destroy(&dring);
        return -104;
    }
    uikit_digest_ring_destroy(&dring);
    if (dring.entries != NULL || dring.capacity != 0U) {
        return -105;
    }

    /* Scene/view/event batch parameter validation and fail-closed lifecycle checks */
    uikit_scene_event_batch_desc_t sbatch = {
        .scene_handle    = 1ULL,
        .window_handle   = 2ULL,
        .view_handle     = 3ULL,
        .view_width      = 3840U,
        .view_height     = 2160U,
        .stride_bytes    = 3840U * 4U,
        .bpp             = 4U,
        .event_count     = 16U,
        .event_stride    = sizeof(kira_uitouch_event_t),
        .max_events      = 64U,
        .current_state   = KIRA_UIKIT_STATE_INACTIVE,
        .lifecycle_event = KIRA_UIKIT_EV_DID_BECOME_ACTIVE,
        .reserved_flags  = 0U
    };
    uint64_t sb_frame_bytes = 0ULL;
    uint64_t sb_event_bytes = 0ULL;
    kira_uikit_lifecycle_state_t sb_next = KIRA_UIKIT_STATE_UNINITIALIZED;
    if (uikit_validate_scene_event_batch(&sbatch, &sb_frame_bytes, &sb_event_bytes, &sb_next) != 0 ||
        sb_frame_bytes != (3840ULL * 4ULL * 2160ULL) ||
        sb_frame_bytes <= (4ULL * 1024ULL * 1024ULL) ||
        sb_event_bytes != (uint64_t)(16U * sizeof(kira_uitouch_event_t)) ||
        sb_next != KIRA_UIKIT_STATE_ACTIVE) {
        return -106;
    }

    /* Handle bounds rejection */
    uikit_scene_event_batch_desc_t bad_sb = sbatch;
    bad_sb.scene_handle = 0ULL;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EINVAL ||
        sb_frame_bytes != 0ULL || sb_event_bytes != 0ULL ||
        sb_next != KIRA_UIKIT_STATE_UNINITIALIZED) {
        return -107;
    }
    bad_sb = sbatch;
    bad_sb.window_handle = UINT64_MAX;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EINVAL) {
        return -107;
    }
    bad_sb = sbatch;
    bad_sb.view_handle = KIRA_UIKIT_MAX_HANDLE_ID + 1ULL;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -ERANGE) {
        return -107;
    }

    /* Event count/stride overflow and bound rejection */
    bad_sb = sbatch;
    bad_sb.event_stride = 0U;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EINVAL) {
        return -108;
    }
    bad_sb = sbatch;
    bad_sb.event_count = 65U;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -ERANGE) {
        return -108;
    }
    bad_sb = sbatch;
    bad_sb.max_events = 0U;
    bad_sb.event_count = SIZE_MAX;
    bad_sb.event_stride = 2U;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EOVERFLOW) {
        return -108;
    }

    /* Disallowed lifecycle transition, invalid enum state, and reserved flags rejection */
    bad_sb = sbatch;
    bad_sb.current_state = KIRA_UIKIT_STATE_UNINITIALIZED;
    bad_sb.lifecycle_event = KIRA_UIKIT_EV_DID_BECOME_ACTIVE;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EPERM ||
        sb_frame_bytes != 0ULL || sb_event_bytes != 0ULL ||
        sb_next != KIRA_UIKIT_STATE_UNINITIALIZED) {
        return -109;
    }
    bad_sb = sbatch;
    bad_sb.current_state = (kira_uikit_lifecycle_state_t)99;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EINVAL) {
        return -109;
    }
    bad_sb = sbatch;
    bad_sb.reserved_flags = 1U;
    if (uikit_validate_scene_event_batch(&bad_sb, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EINVAL ||
        uikit_validate_scene_event_batch(NULL, &sb_frame_bytes, &sb_event_bytes, &sb_next) != -EINVAL ||
        uikit_validate_scene_event_batch(&sbatch, NULL, &sb_event_bytes, &sb_next) != -EINVAL ||
        uikit_validate_handle_bound(1ULL, 0ULL) != -EINVAL ||
        uikit_validate_handle_bound(1ULL, UINT64_MAX) != -EINVAL) {
        return -110;
    }
    /* Generational handle table (2 MiB MADV_HUGEPAGE) & fail-closed surface attach/detach */
    uikit_handle_table_t htable;
    if (uikit_handle_table_init(&htable, 4U, true) != 0 ||
        !kira_huge_truss_buf_valid(&htable.backing, KIRA_HUGEPAGE_SIZE)) {
        uikit_handle_table_destroy(&htable);
        return -111;
    }
    uint64_t h_view = 0ULL;
    uint64_t h_view_next = 0ULL;
    uint32_t h_slot = 0U;
    uint64_t attached_bytes = 0ULL;
    uint64_t detached_bytes = 0ULL;
    if (uikit_handle_table_alloc(&htable, UIKIT_SLOT_VIEW, &h_view) != 0 ||
        uikit_handle_table_lookup(&htable, h_view, UIKIT_SLOT_VIEW, &h_slot) != 0 ||
        uikit_handle_table_lookup(&htable, h_view, UIKIT_SLOT_SCENE, &h_slot) != -EINVAL) {
        uikit_handle_table_destroy(&htable);
        return -112;
    }
    kira_cametal_surface_t attach_surf = {
        .width         = 3840U,
        .height        = 2160U,
        .stride        = 3840U * 4U,
        .drm_fourcc    = KIRA_CAMETAL_FOURCC_ARGB8888,
        .dmabuf_fd     = 7,
        .present_count = 1ULL,
        .opaque        = true,
        .sdr_nits      = 500U
    };
    if (uikit_handle_table_attach_surface(&htable, h_view, &attach_surf, &attached_bytes) != 0 ||
        attached_bytes != (3840ULL * 4ULL * 2160ULL) ||
        uikit_handle_table_attach_surface(&htable, h_view, &attach_surf, &attached_bytes) != -EALREADY ||
        uikit_handle_table_free(&htable, h_view) != -EBUSY) {
        uikit_handle_table_destroy(&htable);
        return -113;
    }
    if (uikit_handle_table_detach_surface(&htable, h_view, &detached_bytes) != 0 ||
        detached_bytes != (3840ULL * 4ULL * 2160ULL) ||
        uikit_handle_table_detach_surface(&htable, h_view, &detached_bytes) != -ENOENT ||
        uikit_handle_table_free(&htable, h_view) != 0 ||
        uikit_handle_table_lookup(&htable, h_view, UIKIT_SLOT_VIEW, &h_slot) != -ESTALE ||
        uikit_handle_table_free(&htable, h_view) != -ESTALE) {
        uikit_handle_table_destroy(&htable);
        return -114;
    }
    /* Reallocated slot gets a bumped generation; old handle remains stale */
    if (uikit_handle_table_alloc(&htable, UIKIT_SLOT_VIEW, &h_view_next) != 0 ||
        h_view_next == h_view ||
        uikit_handle_table_lookup(&htable, h_view, UIKIT_SLOT_VIEW, &h_slot) != -ESTALE ||
        uikit_handle_table_lookup(&htable, h_view_next, UIKIT_SLOT_VIEW, &h_slot) != 0 ||
        uikit_handle_table_free(&htable, h_view_next) != 0) {
        uikit_handle_table_destroy(&htable);
        return -115;
    }
    /* Reject invalid/overflowing surface geometry on attach */
    uikit_handle_table_destroy(&htable);
    if (htable.slots != NULL || htable.capacity != 0U) {
        return -116;
    }

    /* Strict monotonic nanosecond timestamp check */
    uint64_t ts_next = 0ULL;
    if (uikit_validate_monotonic_timestamp_ns(0ULL, 1000ULL, false, &ts_next) != 0 ||
        ts_next != 1000ULL ||
        uikit_validate_monotonic_timestamp_ns(1000ULL, 1001ULL, true, &ts_next) != 0 ||
        ts_next != 1001ULL ||
        uikit_validate_monotonic_timestamp_ns(1001ULL, 1001ULL, true, &ts_next) != -EINVAL ||
        uikit_validate_monotonic_timestamp_ns(1001ULL, 999ULL, true, &ts_next) != -EINVAL ||
        uikit_validate_monotonic_timestamp_ns(1001ULL, UINT64_MAX, true, &ts_next) != -EOVERFLOW ||
        uikit_validate_monotonic_timestamp_ns(UINT64_MAX, 1ULL, true, &ts_next) != -EOVERFLOW ||
        uikit_validate_monotonic_timestamp_ns(0ULL, 1ULL, false, NULL) != -EINVAL ||
        ts_next != 0ULL) {
        return -117;
    }

    /* Bounded view-hierarchy, gesture, and touch depth validation */
    if (uikit_validate_hierarchy_depth(16U, 4U, 5U,
                                       KIRA_UIKIT_MAX_VIEW_DEPTH,
                                       KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                       KIRA_UIKIT_MAX_TOUCH_SLOTS) != 0 ||
        uikit_validate_hierarchy_depth(KIRA_UIKIT_MAX_VIEW_DEPTH + 1U, 1U, 1U,
                                       KIRA_UIKIT_MAX_VIEW_DEPTH,
                                       KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                       KIRA_UIKIT_MAX_TOUCH_SLOTS) != -ERANGE ||
        uikit_validate_hierarchy_depth(1U, KIRA_UIKIT_MAX_GESTURE_DEPTH + 1U, 1U,
                                       KIRA_UIKIT_MAX_VIEW_DEPTH,
                                       KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                       KIRA_UIKIT_MAX_TOUCH_SLOTS) != -ERANGE ||
        uikit_validate_hierarchy_depth(1U, 1U, KIRA_UIKIT_MAX_TOUCH_SLOTS + 1U,
                                       KIRA_UIKIT_MAX_VIEW_DEPTH,
                                       KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                       KIRA_UIKIT_MAX_TOUCH_SLOTS) != -ERANGE ||
        uikit_validate_hierarchy_depth(1U, 1U, 1U,
                                       0U,
                                       KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                       KIRA_UIKIT_MAX_TOUCH_SLOTS) != -EINVAL ||
        uikit_validate_hierarchy_depth(1U, 1U, 1U,
                                       KIRA_UIKIT_MAX_VIEW_DEPTH + 1U,
                                       KIRA_UIKIT_MAX_GESTURE_DEPTH,
                                       KIRA_UIKIT_MAX_TOUCH_SLOTS) != -EINVAL) {
        return -118;
    }

    /* 2 MiB MADV_HUGEPAGE frame/event batch ring (init, push/pop, bounds, destroy) */
    uikit_frame_event_ring_t fering;
    if (uikit_frame_event_ring_init(&fering, 0U, true) != -EINVAL ||
        uikit_frame_event_ring_init(&fering, SIZE_MAX, true) != -EOVERFLOW ||
        uikit_frame_event_ring_init(NULL, 8U, true) != -EINVAL) {
        return -119;
    }
    if (uikit_frame_event_ring_init(&fering, 16U, true) != 0 ||
        !kira_huge_truss_buf_valid(&fering.backing, KIRA_HUGEPAGE_SIZE) ||
        fering.capacity < 16U) {
        uikit_frame_event_ring_destroy(&fering);
        return -120;
    }

    uikit_frame_event_entry_t fe_in = {
        .timestamp_ns   = 10000ULL,
        .frame_id       = 1ULL,
        .target_view_id = 42ULL,
        .event_kind     = 1U,
        .view_depth     = 8U,
        .gesture_depth  = 2U,
        .touch_count    = 2U,
        .payload_bytes  = 64U,
        .flags          = 0U
    };
    uikit_frame_event_entry_t fe_out;
    if (uikit_frame_event_ring_pop(&fering, &fe_out) != -EAGAIN ||
        uikit_frame_event_ring_push(&fering, &fe_in) != 0 ||
        fering.count != 1U) {
        uikit_frame_event_ring_destroy(&fering);
        return -121;
    }

    /* Reject non-monotonic timestamp, depth overflow, and non-zero flags */
    uikit_frame_event_entry_t fe_bad = fe_in;
    if (uikit_frame_event_ring_push(&fering, &fe_bad) != -EINVAL) {
        uikit_frame_event_ring_destroy(&fering);
        return -122;
    }
    fe_bad.timestamp_ns = 10001ULL;
    fe_bad.view_depth = KIRA_UIKIT_MAX_VIEW_DEPTH + 1U;
    if (uikit_frame_event_ring_push(&fering, &fe_bad) != -ERANGE) {
        uikit_frame_event_ring_destroy(&fering);
        return -122;
    }
    fe_bad = fe_in;
    fe_bad.timestamp_ns = 10002ULL;
    fe_bad.flags = 1U;
    if (uikit_frame_event_ring_push(&fering, &fe_bad) != -EINVAL) {
        uikit_frame_event_ring_destroy(&fering);
        return -122;
    }

    if (uikit_frame_event_ring_pop(&fering, &fe_out) != 0 ||
        fe_out.timestamp_ns != 10000ULL ||
        fe_out.target_view_id != 42ULL ||
        fering.count != 0U) {
        uikit_frame_event_ring_destroy(&fering);
        return -123;
    }

    uikit_frame_event_ring_destroy(&fering);
    if (fering.entries != NULL || fering.capacity != 0U) {
        return -123;
    }

    /* Hardened 2 MiB hugepage-backed scene-layer command arena (no 4 MiB cap) */
    uikit_scene_layer_cmd_arena_t cmd_arena;
    if (uikit_scene_cmd_arena_init(&cmd_arena, 3840U, 2160U, 3840U * 4U, 4U, 16U, 64U) != 0 ||
        !kira_huge_truss_buf_valid(&cmd_arena.backing, KIRA_HUGEPAGE_SIZE) ||
        cmd_arena.magic != KIRA_UIKIT_SCENE_CMD_MAGIC) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -124;
    }

    /* Integer-overflow and out-of-range layer rect rejection */
    kira_cg_rect_t valid_rect = { .x = 32U, .y = 64U, .width = 800U, .height = 600U };
    kira_cg_rect_t ovf_rect   = { .x = UINT32_MAX - 8U, .y = 0U, .width = 32U, .height = 32U };
    kira_cg_rect_t oob_rect   = { .x = 3800U, .y = 0U, .width = 100U, .height = 100U };
    uint64_t l_handle = 0ULL;
    uint64_t l_handle_next = 0ULL;
    if (uikit_scene_cmd_arena_create_layer(&cmd_arena, &ovf_rect, 1U, 65536U, &l_handle) != -EOVERFLOW ||
        uikit_scene_cmd_arena_create_layer(&cmd_arena, &oob_rect, 1U, 65536U, &l_handle) != -ERANGE ||
        l_handle != 0ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -125;
    }

    /* Valid scene + layer + touch + display commit batch */
    if (uikit_scene_cmd_arena_create_layer(&cmd_arena, &valid_rect, 2U, 65536U, &l_handle) != 0 ||
        l_handle == 0ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -126;
    }
    kira_uitouch_event_t sc_touch = {
        .touch_id     = 1U,
        .x_q16        = (int32_t)(120U << 16),
        .y_q16        = (int32_t)(240U << 16),
        .pressure_q16 = 32768U,
        .phase        = KIRA_UITOUCH_PHASE_BEGAN,
        .timestamp_ms = 500U
    };
    if (uikit_scene_cmd_arena_record_touch(&cmd_arena, l_handle, &sc_touch, 10ULL) != 0 ||
        cmd_arena.cmd_count != 1U || cmd_arena.last_event_seq != 10ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -127;
    }

    /* Non-monotonic event sequence and out-of-range touch coord rejection */
    if (uikit_scene_cmd_arena_record_touch(&cmd_arena, l_handle, &sc_touch, 10ULL) != -EINVAL ||
        uikit_scene_cmd_arena_record_touch(&cmd_arena, l_handle, &sc_touch, 9ULL) != -EINVAL ||
        uikit_scene_cmd_arena_record_touch(&cmd_arena, l_handle, &sc_touch, UINT64_MAX) != -EOVERFLOW) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -128;
    }
    kira_uitouch_event_t bad_touch = sc_touch;
    bad_touch.x_q16 = -1;
    if (uikit_scene_cmd_arena_record_touch(&cmd_arena, l_handle, &bad_touch, 11ULL) != -ERANGE) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -128;
    }

    uikit_scene_cmd_record_t ok_batch[3] = {
        {
            .seq = 11ULL, .layer_handle = l_handle,
            .kind = UIKIT_SCENE_CMD_LAYER_UPSERT, .flags = 0U,
            .rect = valid_rect
        },
        {
            .seq = 12ULL, .layer_handle = l_handle,
            .kind = UIKIT_SCENE_CMD_TOUCH_EVENT, .flags = 0U,
            .touch_x_q16 = (int32_t)(160U << 16),
            .touch_y_q16 = (int32_t)(280U << 16),
            .touch_id = 1U, .touch_opcode = KIRA_WL_TOUCH_MOTION
        },
        {
            .seq = 13ULL, .layer_handle = 0ULL,
            .kind = UIKIT_SCENE_CMD_DISPLAY_COMMIT, .flags = 0U,
            .rect = { .x = 0U, .y = 0U, .width = 3840U, .height = 2160U }
        }
    };
    uint64_t commit_epoch = 0ULL;
    if (uikit_scene_cmd_arena_commit_batch(&cmd_arena, ok_batch, 3U, &commit_epoch) != 0 ||
        commit_epoch != 1ULL || cmd_arena.cmd_count != 4U || cmd_arena.last_event_seq != 13ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -129;
    }

    /* Fail-closed batch rejection on non-monotonic seq and integer-overflow rect */
    uikit_scene_cmd_record_t bad_batch_seq[2] = { ok_batch[0], ok_batch[1] };
    bad_batch_seq[0].seq = 14ULL;
    bad_batch_seq[1].seq = 14ULL;
    if (uikit_scene_cmd_arena_commit_batch(&cmd_arena, bad_batch_seq, 2U, &commit_epoch) != -EINVAL ||
        commit_epoch != 0ULL || cmd_arena.cmd_count != 4U || cmd_arena.last_event_seq != 13ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -130;
    }
    uikit_scene_cmd_record_t bad_batch_ovf = ok_batch[2];
    bad_batch_ovf.seq = 14ULL;
    bad_batch_ovf.rect = ovf_rect;
    if (uikit_scene_cmd_arena_commit_batch(&cmd_arena, &bad_batch_ovf, 1U, &commit_epoch) != -EOVERFLOW ||
        cmd_arena.cmd_count != 4U || cmd_arena.commit_epoch != 1ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -130;
    }

    /* Stale / use-after-free generation-tagged layer handle rejection */
    uint32_t tmp_slot = 0U;
    if (uikit_scene_cmd_arena_destroy_layer(&cmd_arena, l_handle) != 0 ||
        uikit_scene_cmd_arena_lookup_layer(&cmd_arena, l_handle, &tmp_slot) != -ESTALE ||
        uikit_scene_cmd_arena_destroy_layer(&cmd_arena, l_handle) != -ESTALE ||
        uikit_scene_cmd_arena_record_touch(&cmd_arena, l_handle, &sc_touch, 14ULL) != -ESTALE) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -131;
    }
    uikit_scene_cmd_record_t stale_cmd = ok_batch[0];
    stale_cmd.seq = 14ULL;
    if (uikit_scene_cmd_arena_commit_batch(&cmd_arena, &stale_cmd, 1U, &commit_epoch) != -ESTALE ||
        cmd_arena.cmd_count != 4U || cmd_arena.commit_epoch != 1ULL) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -131;
    }
    /* Slot reuse bumps generation; old handle remains stale */
    if (uikit_scene_cmd_arena_create_layer(&cmd_arena, &valid_rect, 3U, 65536U, &l_handle_next) != 0 ||
        l_handle_next == l_handle ||
        uikit_scene_cmd_arena_lookup_layer(&cmd_arena, l_handle, &tmp_slot) != -ESTALE ||
        uikit_scene_cmd_arena_lookup_layer(&cmd_arena, l_handle_next, &tmp_slot) != 0) {
        uikit_scene_cmd_arena_destroy(&cmd_arena);
        return -132;
    }

    uikit_scene_cmd_arena_destroy(&cmd_arena);
    if (cmd_arena.layers != NULL || cmd_arena.cmds != NULL || cmd_arena.magic != 0U) {
        return -133;
    }

    return 0;
}
