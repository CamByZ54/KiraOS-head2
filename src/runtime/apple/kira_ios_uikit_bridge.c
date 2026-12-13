#include "kira_ios_uikit_bridge.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <string.h>

/*
 * Contract: kira_ios_uikit_bridge_module
 *   requires:   non-NULL UIKit surface/event descriptor.
 *   ensures:    validates scale factor, safe-area insets, and event bounds.
 *   terminates: constant time.
 *   effects:    updates UIKit bridge state only.
 */

#define KIRA_CAMETAL_BPP              4U
#define KIRA_CAMETAL_MAX_SDR_NITS     10000U

#define KIRA_UIKIT_NS_PER_SEC         1000000000ULL
#define KIRA_UIKIT_Q16_SCALE          65536.0
#define KIRA_CG_MAX_BPP               16U

static bool is_valid_fourcc(uint32_t fourcc) {
    return fourcc == KIRA_CAMETAL_FOURCC_ARGB8888 ||
           fourcc == KIRA_CAMETAL_FOURCC_XRGB8888 ||
           fourcc == KIRA_CAMETAL_FOURCC_ABGR8888;
}

static bool is_valid_dim(uint32_t dim) {
    return dim >= KIRA_CAMETAL_MIN_DIM && dim <= KIRA_CAMETAL_MAX_DIM;
}

static bool is_valid_refresh_hz(uint32_t hz) {
    return hz >= KIRA_UIKIT_MIN_REFRESH_HZ && hz <= KIRA_UIKIT_MAX_REFRESH_HZ;
}

static bool is_valid_scale_factor(uint32_t scale) {
    return scale == KIRA_UIKIT_SCALE_1X ||
           scale == KIRA_UIKIT_SCALE_2X ||
           scale == KIRA_UIKIT_SCALE_3X;
}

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

static int32_t clamp_q16_i64_to_fixed24_8(int64_t val, uint32_t max_dim) {
    if (max_dim > KIRA_CAMETAL_MAX_DIM) {
        max_dim = KIRA_CAMETAL_MAX_DIM;
    }

    int64_t max_q16 = (int64_t)((uint64_t)max_dim << 16);

    if (val <= 0) {
        return 0;
    }
    if (val > max_q16) {
        val = max_q16;
    }

    uint64_t fixed = ((uint64_t)val + 128ULL) >> 8;
    uint64_t max_fixed = (uint64_t)max_dim << 8;
    if (fixed > max_fixed) {
        fixed = max_fixed;
    }

    return (int32_t)fixed;
}

static int32_t clamp_q16_to_fixed24_8(int32_t coord_q16, uint32_t max_dim) {
    return clamp_q16_i64_to_fixed24_8((int64_t)coord_q16, max_dim);
}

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

    return 0;
}
