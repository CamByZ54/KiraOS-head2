#include "kira_wayland_screencopy.h"

#include <errno.h>
#include <limits.h>
#include <string.h>

static bool kira_scrcpy_format_supported(kira_scrcpy_format_t format) {
    return format == KIRA_SCRCPY_FORMAT_ARGB8888 ||
           format == KIRA_SCRCPY_FORMAT_XRGB8888;
}

static bool kira_scrcpy_mul_size_overflow(size_t a, size_t b, size_t *out) {
    if (a != 0U && b > SIZE_MAX / a) {
        return true;
    }
    *out = a * b;
    return false;
}

static kira_scrcpy_status_t kira_scrcpy_validate_output(
    const kira_scrcpy_output_t *output) {
    if (output == NULL || output->pixels == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    if (!kira_scrcpy_format_supported(output->format)) {
        return KIRA_SCRCPY_ERR_FORMAT;
    }
    if (output->width == 0U || output->height == 0U ||
        output->width > (uint32_t)INT32_MAX ||
        output->height > (uint32_t)INT32_MAX) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }

    size_t row_bytes = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)output->width,
                                      (size_t)KIRA_SCRCPY_BPP_ARGB32,
                                      &row_bytes)) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }
    if ((size_t)output->stride < row_bytes) {
        return KIRA_SCRCPY_ERR_STRIDE_TOO_SMALL;
    }

    size_t required_bytes = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)output->height,
                                      (size_t)output->stride,
                                      &required_bytes)) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }
    if (output->buffer_size < required_bytes) {
        return KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL;
    }

    return KIRA_SCRCPY_OK;
}

static const kira_scrcpy_output_t *kira_scrcpy_find_output(
    const kira_scrcpy_manager_t *mgr,
    uint32_t output_id) {
    for (size_t i = 0U; i < mgr->output_count; ++i) {
        if (mgr->outputs[i].active && mgr->outputs[i].output_id == output_id) {
            return &mgr->outputs[i];
        }
    }
    return NULL;
}

const char *kira_scrcpy_status_str(kira_scrcpy_status_t status) {
    switch (status) {
        case KIRA_SCRCPY_OK:                   return "OK";
        case KIRA_SCRCPY_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_SCRCPY_ERR_EMPTY_REGION:     return "EMPTY_REGION";
        case KIRA_SCRCPY_ERR_STRIDE_TOO_SMALL: return "STRIDE_TOO_SMALL";
        case KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL: return "BUFFER_TOO_SMALL";
        case KIRA_SCRCPY_ERR_OVERFLOW:         return "OVERFLOW";
        case KIRA_SCRCPY_ERR_STATE:            return "INVALID_STATE";
        case KIRA_SCRCPY_ERR_NOT_FOUND:        return "NOT_FOUND";
        case KIRA_SCRCPY_ERR_FULL:             return "CAPACITY_FULL";
        case KIRA_SCRCPY_ERR_FORMAT:           return "UNSUPPORTED_FORMAT";
        default:                               return "UNKNOWN";
    }
}

bool kira_scrcpy_clip_rect(const kira_scrcpy_rect_t *requested,
                           uint32_t output_width,
                           uint32_t output_height,
                           kira_scrcpy_rect_t *out_clipped) {
    if (requested == NULL || out_clipped == NULL ||
        output_width == 0U || output_height == 0U ||
        output_width > (uint32_t)INT32_MAX ||
        output_height > (uint32_t)INT32_MAX) {
        return false;
    }

    if (requested->width <= 0 || requested->height <= 0) {
        return false;
    }

    int64_t x0 = (int64_t)requested->x;
    int64_t y0 = (int64_t)requested->y;
    int64_t x1 = x0 + (int64_t)requested->width;
    int64_t y1 = y0 + (int64_t)requested->height;

    int64_t max_w = (int64_t)output_width;
    int64_t max_h = (int64_t)output_height;

    if (x0 < 0) {
        x0 = 0;
    }
    if (y0 < 0) {
        y0 = 0;
    }
    if (x1 > max_w) {
        x1 = max_w;
    }
    if (y1 > max_h) {
        y1 = max_h;
    }

    if (x0 >= x1 || y0 >= y1) {
        return false;
    }

    out_clipped->x = (int32_t)x0;
    out_clipped->y = (int32_t)y0;
    out_clipped->width = (int32_t)(x1 - x0);
    out_clipped->height = (int32_t)(y1 - y0);
    return true;
}

kira_scrcpy_status_t kira_scrcpy_capture_region(
    const kira_scrcpy_output_t *output,
    const kira_scrcpy_rect_t *region,
    uint8_t *dst_pixels,
    size_t dst_size,
    uint32_t dst_stride,
    uint32_t flags,
    kira_scrcpy_capture_buffer_t *out_buf) {
    kira_scrcpy_status_t st = kira_scrcpy_validate_output(output);
    if (st != KIRA_SCRCPY_OK) {
        return st;
    }

    if (dst_pixels == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }

    /* Reject unknown flag bits */
    if ((flags & ~KIRA_SCRCPY_FLAG_Y_INVERT) != 0U) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }

    kira_scrcpy_rect_t full_rect;
    full_rect.x = 0;
    full_rect.y = 0;
    full_rect.width = (int32_t)output->width;
    full_rect.height = (int32_t)output->height;

    kira_scrcpy_rect_t clipped;
    const kira_scrcpy_rect_t *req = (region != NULL) ? region : &full_rect;
    if (!kira_scrcpy_clip_rect(req, output->width, output->height, &clipped)) {
        return KIRA_SCRCPY_ERR_EMPTY_REGION;
    }

    uint32_t cap_w = (uint32_t)clipped.width;
    uint32_t cap_h = (uint32_t)clipped.height;

    size_t row_bytes = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)cap_w,
                                      (size_t)KIRA_SCRCPY_BPP_ARGB32,
                                      &row_bytes)) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }

    if ((size_t)dst_stride < row_bytes) {
        return KIRA_SCRCPY_ERR_STRIDE_TOO_SMALL;
    }

    size_t dst_required = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)cap_h,
                                      (size_t)dst_stride,
                                      &dst_required)) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }

    if (dst_size < dst_required) {
        return KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL;
    }

    const bool y_invert = (flags & KIRA_SCRCPY_FLAG_Y_INVERT) != 0U;
    const size_t src_x_offset = (size_t)clipped.x * (size_t)KIRA_SCRCPY_BPP_ARGB32;

    for (uint32_t dy = 0U; dy < cap_h; ++dy) {
        uint32_t src_row = y_invert
            ? ((uint32_t)clipped.y + (cap_h - 1U - dy))
            : ((uint32_t)clipped.y + dy);

        const uint8_t *src_ptr = output->pixels +
                                 ((size_t)src_row * (size_t)output->stride) +
                                 src_x_offset;
        uint8_t *dst_ptr = dst_pixels + ((size_t)dy * (size_t)dst_stride);

        memcpy(dst_ptr, src_ptr, row_bytes);
    }

    if (out_buf != NULL) {
        out_buf->pixels = dst_pixels;
        out_buf->buffer_size = dst_size;
        out_buf->width = cap_w;
        out_buf->height = cap_h;
        out_buf->stride = dst_stride;
        out_buf->format = output->format;
        out_buf->flags = flags;
        out_buf->captured_rect = clipped;
    }

    return KIRA_SCRCPY_OK;
}

kira_scrcpy_status_t kira_scrcpy_apply_privacy_masks(
    kira_scrcpy_capture_buffer_t *capture,
    const kira_scrcpy_privacy_rect_t *masks,
    size_t mask_count,
    kira_scrcpy_mask_stats_t *out_stats) {
    if (capture == NULL || capture->pixels == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    if (mask_count > 0U && masks == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    if (!kira_scrcpy_format_supported(capture->format)) {
        return KIRA_SCRCPY_ERR_FORMAT;
    }
    if (capture->width == 0U || capture->height == 0U ||
        capture->captured_rect.width <= 0 ||
        capture->captured_rect.height <= 0 ||
        (uint32_t)capture->captured_rect.width != capture->width ||
        (uint32_t)capture->captured_rect.height != capture->height) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    if ((capture->flags & ~KIRA_SCRCPY_FLAG_Y_INVERT) != 0U) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }

    size_t row_bytes = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)capture->width,
                                      (size_t)KIRA_SCRCPY_BPP_ARGB32,
                                      &row_bytes)) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }
    if ((size_t)capture->stride < row_bytes) {
        return KIRA_SCRCPY_ERR_STRIDE_TOO_SMALL;
    }

    size_t required_bytes = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)capture->height,
                                      (size_t)capture->stride,
                                      &required_bytes)) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }
    if (capture->buffer_size < required_bytes) {
        return KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL;
    }

    kira_scrcpy_mask_stats_t stats;
    memset(&stats, 0, sizeof(stats));

    const int64_t cap_x0 = (int64_t)capture->captured_rect.x;
    const int64_t cap_y0 = (int64_t)capture->captured_rect.y;
    const int64_t cap_x1 = cap_x0 + (int64_t)capture->width;
    const int64_t cap_y1 = cap_y0 + (int64_t)capture->height;
    const bool y_invert = (capture->flags & KIRA_SCRCPY_FLAG_Y_INVERT) != 0U;
    const uint32_t mask_color = KIRA_SCRCPY_PRIVACY_MASK_COLOR;

    for (size_t i = 0U; i < mask_count; ++i) {
        const kira_scrcpy_rect_t *r = &masks[i].bounds;
        stats.masks_evaluated++;

        if (r->width <= 0 || r->height <= 0) {
            continue;
        }

        int64_t ix0 = (int64_t)r->x;
        int64_t iy0 = (int64_t)r->y;
        int64_t ix1 = ix0 + (int64_t)r->width;
        int64_t iy1 = iy0 + (int64_t)r->height;

        if (ix0 < cap_x0) {
            ix0 = cap_x0;
        }
        if (iy0 < cap_y0) {
            iy0 = cap_y0;
        }
        if (ix1 > cap_x1) {
            ix1 = cap_x1;
        }
        if (iy1 > cap_y1) {
            iy1 = cap_y1;
        }

        if (ix0 >= ix1 || iy0 >= iy1) {
            continue;
        }

        stats.masks_applied++;

        uint32_t lx0 = (uint32_t)(ix0 - cap_x0);
        uint32_t lx1 = (uint32_t)(ix1 - cap_x0);
        uint32_t ly0 = (uint32_t)(iy0 - cap_y0);
        uint32_t ly1 = (uint32_t)(iy1 - cap_y0);

        for (uint32_t ly = ly0; ly < ly1; ++ly) {
            uint32_t dst_row = y_invert ? (capture->height - 1U - ly) : ly;
            uint8_t *row_ptr = capture->pixels +
                               ((size_t)dst_row * (size_t)capture->stride);

            for (uint32_t lx = lx0; lx < lx1; ++lx) {
                memcpy(row_ptr + ((size_t)lx * (size_t)KIRA_SCRCPY_BPP_ARGB32),
                       &mask_color,
                       sizeof(mask_color));
            }
        }

        stats.pixels_redacted += (uint64_t)(lx1 - lx0) * (uint64_t)(ly1 - ly0);
    }

    if (out_stats != NULL) {
        *out_stats = stats;
    }

    return KIRA_SCRCPY_OK;
}

kira_scrcpy_status_t kira_scrcpy_manager_init(kira_scrcpy_manager_t *mgr) {
    if (mgr == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->next_frame_id = 1U;
    return KIRA_SCRCPY_OK;
}

kira_scrcpy_status_t kira_scrcpy_manager_register_output(
    kira_scrcpy_manager_t *mgr,
    const kira_scrcpy_output_t *output) {
    if (mgr == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }

    kira_scrcpy_status_t st = kira_scrcpy_validate_output(output);
    if (st != KIRA_SCRCPY_OK) {
        return st;
    }

    /* Update existing output_id in place if already registered */
    for (size_t i = 0U; i < mgr->output_count; ++i) {
        if (mgr->outputs[i].output_id == output->output_id) {
            mgr->outputs[i] = *output;
            mgr->outputs[i].active = true;
            return KIRA_SCRCPY_OK;
        }
    }

    if (mgr->output_count >= KIRA_SCRCPY_MAX_OUTPUTS) {
        return KIRA_SCRCPY_ERR_FULL;
    }

    mgr->outputs[mgr->output_count] = *output;
    mgr->outputs[mgr->output_count].active = true;
    mgr->output_count++;
    return KIRA_SCRCPY_OK;
}

kira_scrcpy_status_t kira_scrcpy_manager_add_privacy_rect(
    kira_scrcpy_manager_t *mgr,
    const kira_scrcpy_privacy_rect_t *rect) {
    if (mgr == NULL || rect == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    if (rect->bounds.width <= 0 || rect->bounds.height <= 0) {
        return KIRA_SCRCPY_ERR_EMPTY_REGION;
    }
    if (mgr->privacy_count >= KIRA_SCRCPY_MAX_PRIVACY_RECTS) {
        return KIRA_SCRCPY_ERR_FULL;
    }

    mgr->privacy_rects[mgr->privacy_count++] = *rect;
    return KIRA_SCRCPY_OK;
}

kira_scrcpy_status_t kira_scrcpy_manager_clear_privacy_rects(
    kira_scrcpy_manager_t *mgr) {
    if (mgr == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    mgr->privacy_count = 0U;
    return KIRA_SCRCPY_OK;
}

static kira_scrcpy_status_t kira_scrcpy_prepare_frame(
    kira_scrcpy_manager_t *mgr,
    uint32_t output_id,
    bool overlay_cursor,
    const kira_scrcpy_rect_t *region,
    kira_scrcpy_frame_t *out_frame) {
    if (mgr == NULL || out_frame == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }

    const kira_scrcpy_output_t *out = kira_scrcpy_find_output(mgr, output_id);
    if (out == NULL) {
        return KIRA_SCRCPY_ERR_NOT_FOUND;
    }

    kira_scrcpy_rect_t full_rect;
    full_rect.x = 0;
    full_rect.y = 0;
    full_rect.width = (int32_t)out->width;
    full_rect.height = (int32_t)out->height;

    kira_scrcpy_rect_t clipped;
    const kira_scrcpy_rect_t *req = (region != NULL) ? region : &full_rect;
    if (!kira_scrcpy_clip_rect(req, out->width, out->height, &clipped)) {
        return KIRA_SCRCPY_ERR_EMPTY_REGION;
    }

    size_t min_stride = 0U;
    if (kira_scrcpy_mul_size_overflow((size_t)clipped.width,
                                      (size_t)KIRA_SCRCPY_BPP_ARGB32,
                                      &min_stride) ||
        min_stride > (size_t)UINT32_MAX) {
        return KIRA_SCRCPY_ERR_OVERFLOW;
    }

    memset(out_frame, 0, sizeof(*out_frame));
    out_frame->frame_id = mgr->next_frame_id++;
    out_frame->output_id = output_id;
    out_frame->overlay_cursor = overlay_cursor;
    out_frame->state = KIRA_SCRCPY_STATE_BUFFER_ANNOUNCED;
    out_frame->format = out->format;
    out_frame->region = clipped;
    out_frame->min_stride = (uint32_t)min_stride;
    return KIRA_SCRCPY_OK;
}

kira_scrcpy_status_t kira_scrcpy_manager_capture_output(
    kira_scrcpy_manager_t *mgr,
    uint32_t output_id,
    bool overlay_cursor,
    kira_scrcpy_frame_t *out_frame) {
    return kira_scrcpy_prepare_frame(mgr, output_id, overlay_cursor, NULL, out_frame);
}

kira_scrcpy_status_t kira_scrcpy_manager_capture_output_region(
    kira_scrcpy_manager_t *mgr,
    uint32_t output_id,
    bool overlay_cursor,
    const kira_scrcpy_rect_t *region,
    kira_scrcpy_frame_t *out_frame) {
    if (region == NULL) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    return kira_scrcpy_prepare_frame(mgr, output_id, overlay_cursor, region, out_frame);
}

kira_scrcpy_status_t kira_scrcpy_frame_copy(
    kira_scrcpy_manager_t *mgr,
    kira_scrcpy_frame_t *frame,
    uint8_t *dst_pixels,
    size_t dst_size,
    uint32_t dst_stride,
    uint32_t flags,
    bool with_damage,
    uint64_t tv_sec,
    uint32_t tv_nsec,
    kira_scrcpy_capture_buffer_t *out_buf) {
    if (mgr == NULL || frame == NULL || tv_nsec >= 1000000000U) {
        return KIRA_SCRCPY_ERR_INVALID_ARG;
    }
    if (frame->state != KIRA_SCRCPY_STATE_BUFFER_ANNOUNCED) {
        return KIRA_SCRCPY_ERR_STATE;
    }

    frame->state = KIRA_SCRCPY_STATE_COPY_PENDING;
    frame->with_damage = with_damage;

    const kira_scrcpy_output_t *out = kira_scrcpy_find_output(mgr, frame->output_id);
    if (out == NULL) {
        frame->state = KIRA_SCRCPY_STATE_FAILED;
        return KIRA_SCRCPY_ERR_NOT_FOUND;
    }

    kira_scrcpy_capture_buffer_t cap;
    kira_scrcpy_status_t st = kira_scrcpy_capture_region(
        out,
        &frame->region,
        dst_pixels,
        dst_size,
        dst_stride,
        flags,
        &cap);
    if (st != KIRA_SCRCPY_OK) {
        frame->state = KIRA_SCRCPY_STATE_FAILED;
        return st;
    }

    kira_scrcpy_mask_stats_t mask_stats;
    st = kira_scrcpy_apply_privacy_masks(
        &cap,
        mgr->privacy_rects,
        mgr->privacy_count,
        &mask_stats);
    if (st != KIRA_SCRCPY_OK) {
        frame->state = KIRA_SCRCPY_STATE_FAILED;
        return st;
    }

    frame->region = cap.captured_rect;
    frame->min_stride = (uint32_t)cap.captured_rect.width * KIRA_SCRCPY_BPP_ARGB32;
    frame->format = cap.format;
    frame->flags = flags;
    frame->mask_stats = mask_stats;
    frame->damage.x = 0;
    frame->damage.y = 0;
    frame->damage.width = cap.captured_rect.width;
    frame->damage.height = cap.captured_rect.height;
    frame->tv_sec_hi = (uint32_t)(tv_sec >> 32);
    frame->tv_sec_lo = (uint32_t)(tv_sec & 0xFFFFFFFFULL);
    frame->tv_nsec = tv_nsec;
    frame->state = KIRA_SCRCPY_STATE_READY;

    mgr->total_captures++;
    mgr->total_redacted_pixels += mask_stats.pixels_redacted;

    if (out_buf != NULL) {
        *out_buf = cap;
    }

    return KIRA_SCRCPY_OK;
}

/* =========================================================================
 * Wave 29 M2: ext-image-copy-capture-v1
 * SO_PEERPIDFD 256-bit HMAC-SHA256 Consent & Lock-Screen Auto-Revoke
 * ========================================================================= */

#define KIRA_EXT_CAPTURE_CANONICAL_LEN 32U /* 4 + 4 + 8 + 8 + 8 */

static void kira_ext_capture_put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static void kira_ext_capture_put_be64(uint8_t *dst, uint64_t v) {
    dst[0] = (uint8_t)((v >> 56) & 0xFFU);
    dst[1] = (uint8_t)((v >> 48) & 0xFFU);
    dst[2] = (uint8_t)((v >> 40) & 0xFFU);
    dst[3] = (uint8_t)((v >> 32) & 0xFFU);
    dst[4] = (uint8_t)((v >> 24) & 0xFFU);
    dst[5] = (uint8_t)((v >> 16) & 0xFFU);
    dst[6] = (uint8_t)((v >> 8) & 0xFFU);
    dst[7] = (uint8_t)(v & 0xFFU);
}

static void kira_ext_capture_encode_canonical(
    const kira_ext_capture_session_t *sess,
    uint8_t out[KIRA_EXT_CAPTURE_CANONICAL_LEN]) {
    kira_ext_capture_put_be32(out + 0U, sess->source_id);
    kira_ext_capture_put_be32(out + 4U, sess->toplevel_id);
    kira_ext_capture_put_be64(out + 8U, sess->peer_pidfd_ino);
    kira_ext_capture_put_be64(out + 16U, sess->session_epoch);
    kira_ext_capture_put_be64(out + 24U, sess->exp_mono_ms);
}

int kira_ext_capture_sign(const uint8_t k_comp[32],
                          kira_ext_capture_session_t *sess) {
    if (k_comp == NULL || sess == NULL) {
        return -EINVAL;
    }

    uint8_t canonical[KIRA_EXT_CAPTURE_CANONICAL_LEN];
    kira_ext_capture_encode_canonical(sess, canonical);

    kira_hmac_sha256(k_comp,
                     KIRA_EXT_CAPTURE_KEY_LEN,
                     canonical,
                     sizeof(canonical),
                     sess->consent_hmac);
    kira_secure_zero(canonical, sizeof(canonical));

    sess->active = true;
    return 0;
}

int kira_ext_capture_authorize(const uint8_t k_comp[32],
                               kira_ext_capture_session_t *sess,
                               const kira_slock_ctx_t *slock,
                               uint64_t now_ms) {
    if (sess == NULL) {
        return -EINVAL;
    }
    if (k_comp == NULL) {
        sess->active = false;
        return -EINVAL;
    }

    /* Fail-closed on missing or non-unlocked ext-session-lock-v1 context */
    if (slock == NULL || slock->state != KIRA_SLOCK_UNLOCKED) {
        sess->active = false;
        return -EACCES;
    }

    /* Reject already-revoked sessions */
    if (!sess->active) {
        return -EACCES;
    }

    /* Reject expired monotonic consent window */
    if (now_ms >= sess->exp_mono_ms) {
        sess->active = false;
        return -EACCES;
    }

    /* Constant-time 256-bit HMAC-SHA256 verification */
    uint8_t canonical[KIRA_EXT_CAPTURE_CANONICAL_LEN];
    kira_ext_capture_encode_canonical(sess, canonical);

    int rc = kira_hmac_sha256_verify(k_comp,
                                     KIRA_EXT_CAPTURE_KEY_LEN,
                                     canonical,
                                     sizeof(canonical),
                                     sess->consent_hmac);
    kira_secure_zero(canonical, sizeof(canonical));

    if (rc != 0) {
        sess->active = false;
        return -EACCES;
    }

    return 0;
}

int kira_ext_capture_w29_selftest(void) {
    static const uint8_t k_comp[32] = {
        0x4B, 0x69, 0x72, 0x61, 0x4F, 0x53, 0x57, 0x32,
        0x39, 0x4D, 0x32, 0x43, 0x6F, 0x6D, 0x70, 0x4B,
        0x65, 0x79, 0x53, 0x65, 0x63, 0x72, 0x65, 0x74,
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18
    };

    kira_slock_ctx_t slock;
    kira_slock_init(&slock);
    if (slock.state != KIRA_SLOCK_UNLOCKED) {
        return -1;
    }

    /* 1. Sign and authorize a valid session */
    kira_ext_capture_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.source_id = 7U;
    sess.toplevel_id = 42U;
    sess.peer_pidfd = 11;
    sess.peer_pidfd_ino = 0x0000123456789ABCuLL;
    sess.session_epoch = 1ULL;
    sess.exp_mono_ms = 50000ULL;

    if (kira_ext_capture_sign(k_comp, &sess) != 0 || !sess.active) {
        return -2;
    }
    if (kira_ext_capture_authorize(k_comp, &sess, &slock, 49999ULL) != 0) {
        return -3;
    }
    if (!sess.active) {
        return -4;
    }

    /* 2. Forged HMAC tag must fail with -EACCES and revoke active */
    kira_ext_capture_session_t forged = sess;
    forged.consent_hmac[31] ^= 0x01U;
    if (kira_ext_capture_authorize(k_comp, &forged, &slock, 10000ULL) != -EACCES) {
        return -5;
    }
    if (forged.active) {
        return -6;
    }

    /* 3. Tampered SO_PEERPIDFD inode must fail with -EACCES and revoke */
    kira_ext_capture_session_t tampered = sess;
    tampered.peer_pidfd_ino ^= 1ULL;
    if (kira_ext_capture_authorize(k_comp, &tampered, &slock, 10000ULL) != -EACCES) {
        return -7;
    }
    if (tampered.active) {
        return -8;
    }

    /* 4. Expired token (now_ms >= exp_mono_ms) must fail with -EACCES and revoke */
    kira_ext_capture_session_t expired = sess;
    if (kira_ext_capture_authorize(k_comp, &expired, &slock, 50000ULL) != -EACCES) {
        return -9;
    }
    if (expired.active) {
        return -10;
    }

    /* 5. Lock-screen (KIRA_SLOCK_LOCKED) must immediately auto-revoke */
    if (kira_slock_authorize_client(&slock, 1001) != 0 ||
        kira_slock_request_lock(&slock, 1001) != 0 ||
        slock.state != KIRA_SLOCK_LOCKED) {
        return -11;
    }
    if (kira_ext_capture_authorize(k_comp, &sess, &slock, 10000ULL) != -EACCES) {
        return -12;
    }
    if (sess.active) {
        return -13;
    }

    /* 6. Revoked session stays denied even after unlock until re-signed */
    if (kira_slock_unlock(&slock, 1001) != 0 ||
        slock.state != KIRA_SLOCK_UNLOCKED) {
        return -14;
    }
    if (kira_ext_capture_authorize(k_comp, &sess, &slock, 10000ULL) != -EACCES) {
        return -15;
    }

    /* 7. NULL slock fails closed */
    kira_ext_capture_session_t null_slock_sess = sess;
    if (kira_ext_capture_sign(k_comp, &null_slock_sess) != 0) {
        return -16;
    }
    if (kira_ext_capture_authorize(k_comp, &null_slock_sess, NULL, 10000ULL) != -EACCES ||
        null_slock_sess.active) {
        return -17;
    }

    return 0;
}
