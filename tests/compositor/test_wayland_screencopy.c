#include "kira_wayland_screencopy.h"

#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Encode deterministic ARGB32 pixel from (x, y) output coordinates */
static uint32_t make_pixel(uint32_t x, uint32_t y) {
    return 0xFF000000U | ((y & 0xFFU) << 16) | ((x & 0xFFU) << 8) |
           (((x ^ y) & 0xFFU));
}

static uint32_t read_pixel(const uint8_t *buf, uint32_t stride,
                           uint32_t x, uint32_t y) {
    uint32_t px = 0U;
    memcpy(&px, buf + ((size_t)y * (size_t)stride) + ((size_t)x * 4U), sizeof(px));
    return px;
}

static void write_pixel(uint8_t *buf, uint32_t stride,
                        uint32_t x, uint32_t y, uint32_t px) {
    memcpy(buf + ((size_t)y * (size_t)stride) + ((size_t)x * 4U), &px, sizeof(px));
}

static void fill_pattern(uint8_t *buf, uint32_t w, uint32_t h, uint32_t stride) {
    memset(buf, 0xCC, (size_t)h * (size_t)stride);
    for (uint32_t y = 0U; y < h; ++y) {
        for (uint32_t x = 0U; x < w; ++x) {
            write_pixel(buf, stride, x, y, make_pixel(x, y));
        }
    }
}

static void test_clip_rect_bounds_and_overflow(void) {
    kira_scrcpy_rect_t clipped;

    /* Partial negative origin */
    kira_scrcpy_rect_t r1 = { -10, -5, 25, 20 };
    assert(kira_scrcpy_clip_rect(&r1, 64U, 48U, &clipped));
    assert(clipped.x == 0 && clipped.y == 0 &&
           clipped.width == 15 && clipped.height == 15);

    /* Partial right/bottom overflow */
    kira_scrcpy_rect_t r2 = { 50, 40, 30, 20 };
    assert(kira_scrcpy_clip_rect(&r2, 64U, 48U, &clipped));
    assert(clipped.x == 50 && clipped.y == 40 &&
           clipped.width == 14 && clipped.height == 8);

    /* INT32_MAX overflow-safe clamping */
    kira_scrcpy_rect_t r3 = { 10, 12, INT32_MAX, INT32_MAX };
    assert(kira_scrcpy_clip_rect(&r3, 64U, 48U, &clipped));
    assert(clipped.x == 10 && clipped.y == 12 &&
           clipped.width == 54 && clipped.height == 36);

    /* Completely outside or degenerate */
    kira_scrcpy_rect_t r4 = { 64, 0, 10, 10 };
    assert(!kira_scrcpy_clip_rect(&r4, 64U, 48U, &clipped));

    kira_scrcpy_rect_t r5 = { -20, -20, 15, 15 };
    assert(!kira_scrcpy_clip_rect(&r5, 64U, 48U, &clipped));

    kira_scrcpy_rect_t r6 = { 5, 5, 0, 10 };
    assert(!kira_scrcpy_clip_rect(&r6, 64U, 48U, &clipped));

    kira_scrcpy_rect_t r7 = { 5, 5, -4, 10 };
    assert(!kira_scrcpy_clip_rect(&r7, 64U, 48U, &clipped));
}

static void test_full_and_subregion_capture_with_custom_stride(void) {
    const uint32_t out_w = 32U;
    const uint32_t out_h = 24U;
    const uint32_t out_stride = out_w * 4U + 16U; /* padded source stride */
    uint8_t src_buf[24U * (32U * 4U + 16U)];
    fill_pattern(src_buf, out_w, out_h, out_stride);

    kira_scrcpy_output_t output;
    memset(&output, 0, sizeof(output));
    output.output_id = 1U;
    output.width = out_w;
    output.height = out_h;
    output.stride = out_stride;
    output.format = KIRA_SCRCPY_FORMAT_ARGB8888;
    output.pixels = src_buf;
    output.buffer_size = sizeof(src_buf);
    output.active = true;

    /* Full-output capture with custom padded destination stride */
    const uint32_t dst_stride = out_w * 4U + 28U;
    uint8_t dst_buf[24U * (32U * 4U + 28U)];
    memset(dst_buf, 0xA5, sizeof(dst_buf));

    kira_scrcpy_capture_buffer_t cap;
    assert(kira_scrcpy_capture_region(&output, NULL, dst_buf, sizeof(dst_buf),
                                      dst_stride, KIRA_SCRCPY_FLAG_NONE,
                                      &cap) == KIRA_SCRCPY_OK);
    assert(cap.width == out_w && cap.height == out_h);
    assert(cap.stride == dst_stride);
    assert(cap.captured_rect.x == 0 && cap.captured_rect.y == 0);
    assert(cap.captured_rect.width == (int32_t)out_w &&
           cap.captured_rect.height == (int32_t)out_h);

    for (uint32_t y = 0U; y < out_h; ++y) {
        for (uint32_t x = 0U; x < out_w; ++x) {
            assert(read_pixel(dst_buf, dst_stride, x, y) == make_pixel(x, y));
        }
        /* Trailing stride padding bytes must remain untouched */
        for (uint32_t p = out_w * 4U; p < dst_stride; ++p) {
            assert(dst_buf[(size_t)y * (size_t)dst_stride + p] == 0xA5U);
        }
    }

    /* Clipped sub-region capture: request (-4, 6, 14, 25) -> clips to (0, 6, 10, 18) */
    kira_scrcpy_rect_t req = { -4, 6, 14, 25 };
    const uint32_t sub_stride = 10U * 4U + 12U;
    uint8_t sub_buf[18U * (10U * 4U + 12U)];
    memset(sub_buf, 0x5A, sizeof(sub_buf));

    assert(kira_scrcpy_capture_region(&output, &req, sub_buf, sizeof(sub_buf),
                                      sub_stride, KIRA_SCRCPY_FLAG_NONE,
                                      &cap) == KIRA_SCRCPY_OK);
    assert(cap.captured_rect.x == 0 && cap.captured_rect.y == 6);
    assert(cap.width == 10U && cap.height == 18U);

    for (uint32_t y = 0U; y < 18U; ++y) {
        for (uint32_t x = 0U; x < 10U; ++x) {
            assert(read_pixel(sub_buf, sub_stride, x, y) ==
                   make_pixel(x, y + 6U));
        }
    }

    /* Error cases */
    assert(kira_scrcpy_capture_region(&output, &req, sub_buf, sizeof(sub_buf),
                                      10U * 4U - 4U, KIRA_SCRCPY_FLAG_NONE,
                                      &cap) == KIRA_SCRCPY_ERR_STRIDE_TOO_SMALL);
    assert(kira_scrcpy_capture_region(&output, &req, sub_buf, sizeof(sub_buf) - 1U,
                                      sub_stride, KIRA_SCRCPY_FLAG_NONE,
                                      &cap) == KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL);
    assert(kira_scrcpy_capture_region(&output, &req, sub_buf, sizeof(sub_buf),
                                      sub_stride, 0x8000U,
                                      &cap) == KIRA_SCRCPY_ERR_INVALID_ARG);
    kira_scrcpy_rect_t outside = { 100, 100, 10, 10 };
    assert(kira_scrcpy_capture_region(&output, &outside, sub_buf, sizeof(sub_buf),
                                      sub_stride, KIRA_SCRCPY_FLAG_NONE,
                                      &cap) == KIRA_SCRCPY_ERR_EMPTY_REGION);
}

static void test_y_invert_and_privacy_mask_redaction(void) {
    const uint32_t out_w = 40U;
    const uint32_t out_h = 30U;
    const uint32_t out_stride = out_w * 4U;
    uint8_t src_buf[30U * 40U * 4U];
    fill_pattern(src_buf, out_w, out_h, out_stride);

    /* Stamp secret sentinel pixels into 3 protected surfaces */
    const uint32_t secret_pw  = 0xFFDEAD01U; /* Password manager: [8..18) x [6..14) */
    const uint32_t secret_drm = 0xFFDEAD02U; /* DRM video:        [16..28) x [12..22) */
    const uint32_t secret_inc = 0xFFDEAD03U; /* Incognito window: [30..38) x [2..10) */

    for (uint32_t y = 6U; y < 14U; ++y) {
        for (uint32_t x = 8U; x < 18U; ++x) {
            write_pixel(src_buf, out_stride, x, y, secret_pw);
        }
    }
    for (uint32_t y = 12U; y < 22U; ++y) {
        for (uint32_t x = 16U; x < 28U; ++x) {
            write_pixel(src_buf, out_stride, x, y, secret_drm);
        }
    }
    for (uint32_t y = 2U; y < 10U; ++y) {
        for (uint32_t x = 30U; x < 38U; ++x) {
            write_pixel(src_buf, out_stride, x, y, secret_inc);
        }
    }

    kira_scrcpy_output_t output;
    memset(&output, 0, sizeof(output));
    output.output_id = 2U;
    output.width = out_w;
    output.height = out_h;
    output.stride = out_stride;
    output.format = KIRA_SCRCPY_FORMAT_ARGB8888;
    output.pixels = src_buf;
    output.buffer_size = sizeof(src_buf);
    output.active = true;

    kira_scrcpy_privacy_rect_t masks[3] = {
        { {  8,  6, 10,  8 }, KIRA_SCRCPY_PRIVACY_PASSWORD_MANAGER, 101U },
        { { 16, 12, 12, 10 }, KIRA_SCRCPY_PRIVACY_DRM_VIDEO,        102U },
        { { 30,  2,  8,  8 }, KIRA_SCRCPY_PRIVACY_INCOGNITO,        103U }
    };

    /* Capture sub-region [5..25) x [4..20) (20x16):
     * - Password manager fully inside [8..18) x [6..14)
     * - DRM video partially inside    [16..25) x [12..20)
     * - Incognito completely outside  [30..38) x [2..10)
     */
    kira_scrcpy_rect_t sub_req = { 5, 4, 20, 16 };
    const uint32_t dst_stride = 20U * 4U + 8U;
    uint8_t dst_normal[16U * (20U * 4U + 8U)];
    uint8_t dst_invert[16U * (20U * 4U + 8U)];
    memset(dst_normal, 0xEE, sizeof(dst_normal));
    memset(dst_invert, 0xEE, sizeof(dst_invert));

    /* 1) Normal orientation capture + privacy redaction */
    kira_scrcpy_capture_buffer_t cap_norm;
    kira_scrcpy_mask_stats_t stats_norm;
    assert(kira_scrcpy_capture_region(&output, &sub_req, dst_normal,
                                      sizeof(dst_normal), dst_stride,
                                      KIRA_SCRCPY_FLAG_NONE,
                                      &cap_norm) == KIRA_SCRCPY_OK);
    assert(kira_scrcpy_apply_privacy_masks(&cap_norm, masks, 3U,
                                           &stats_norm) == KIRA_SCRCPY_OK);
    assert(stats_norm.masks_evaluated == 3U);
    assert(stats_norm.masks_applied == 2U); /* Incognito did not intersect */

    /* 2) Y_INVERT capture + privacy redaction */
    kira_scrcpy_capture_buffer_t cap_inv;
    kira_scrcpy_mask_stats_t stats_inv;
    assert(kira_scrcpy_capture_region(&output, &sub_req, dst_invert,
                                      sizeof(dst_invert), dst_stride,
                                      KIRA_SCRCPY_FLAG_Y_INVERT,
                                      &cap_inv) == KIRA_SCRCPY_OK);
    assert(kira_scrcpy_apply_privacy_masks(&cap_inv, masks, 3U,
                                           &stats_inv) == KIRA_SCRCPY_OK);
    assert(stats_inv.masks_applied == 2U);
    assert(stats_inv.pixels_redacted == stats_norm.pixels_redacted);

    /* Verify zero secret leakage and exact pixel fidelity in BOTH buffers */
    for (uint32_t ly = 0U; ly < 16U; ++ly) {
        uint32_t oy = ly + 4U;
        uint32_t inv_row = 16U - 1U - ly;
        for (uint32_t lx = 0U; lx < 20U; ++lx) {
            uint32_t ox = lx + 5U;
            bool in_pw  = (ox >= 8U  && ox < 18U && oy >= 6U  && oy < 14U);
            bool in_drm = (ox >= 16U && ox < 28U && oy >= 12U && oy < 22U);
            uint32_t expected = (in_pw || in_drm)
                ? KIRA_SCRCPY_PRIVACY_MASK_COLOR
                : make_pixel(ox, oy);

            uint32_t px_n = read_pixel(dst_normal, dst_stride, lx, ly);
            uint32_t px_i = read_pixel(dst_invert, dst_stride, lx, inv_row);

            assert(px_n != secret_pw && px_n != secret_drm && px_n != secret_inc);
            assert(px_i != secret_pw && px_i != secret_drm && px_i != secret_inc);
            assert(px_n == expected);
            assert(px_i == expected);
        }
    }
}

static void test_zwlr_screencopy_manager_protocol_flow(void) {
    const uint32_t out_w = 16U;
    const uint32_t out_h = 12U;
    const uint32_t out_stride = out_w * 4U;
    uint8_t src_buf[12U * 16U * 4U];
    fill_pattern(src_buf, out_w, out_h, out_stride);

    /* Mark protected region [4..10) x [3..8) with secret pixel */
    const uint32_t secret = 0xFFCAFE99U;
    for (uint32_t y = 3U; y < 8U; ++y) {
        for (uint32_t x = 4U; x < 10U; ++x) {
            write_pixel(src_buf, out_stride, x, y, secret);
        }
    }

    kira_scrcpy_manager_t mgr;
    assert(kira_scrcpy_manager_init(&mgr) == KIRA_SCRCPY_OK);

    kira_scrcpy_output_t out;
    memset(&out, 0, sizeof(out));
    out.output_id = 7U;
    out.width = out_w;
    out.height = out_h;
    out.stride = out_stride;
    out.format = KIRA_SCRCPY_FORMAT_XRGB8888;
    out.pixels = src_buf;
    out.buffer_size = sizeof(src_buf);

    assert(kira_scrcpy_manager_register_output(&mgr, &out) == KIRA_SCRCPY_OK);

    kira_scrcpy_privacy_rect_t priv = {
        { 4, 3, 6, 5 }, KIRA_SCRCPY_PRIVACY_PASSWORD_MANAGER, 55U
    };
    assert(kira_scrcpy_manager_add_privacy_rect(&mgr, &priv) == KIRA_SCRCPY_OK);

    /* Request full-output frame */
    kira_scrcpy_frame_t frame;
    assert(kira_scrcpy_manager_capture_output(&mgr, 7U, true, &frame) == KIRA_SCRCPY_OK);
    assert(frame.frame_id == 1U);
    assert(frame.overlay_cursor == true);
    assert(frame.state == KIRA_SCRCPY_STATE_BUFFER_ANNOUNCED);
    assert(frame.min_stride == out_w * 4U);

    uint8_t dst[12U * 16U * 4U];
    const uint64_t ts_sec = 0x0000000179876543ULL;
    const uint32_t ts_nsec = 123456789U;
    kira_scrcpy_capture_buffer_t cap;

    assert(kira_scrcpy_frame_copy(&mgr, &frame, dst, sizeof(dst), out_stride,
                                  KIRA_SCRCPY_FLAG_NONE, true,
                                  ts_sec, ts_nsec, &cap) == KIRA_SCRCPY_OK);
    assert(frame.state == KIRA_SCRCPY_STATE_READY);
    assert(frame.with_damage == true);
    assert(frame.tv_sec_hi == 0x00000001U);
    assert(frame.tv_sec_lo == 0x79876543U);
    assert(frame.tv_nsec == ts_nsec);
    assert(frame.mask_stats.masks_applied == 1U);
    assert(frame.mask_stats.pixels_redacted == 30U);
    assert(mgr.total_captures == 1U);
    assert(mgr.total_redacted_pixels == 30U);

    /* Double copy on a READY frame must fail with ERR_STATE */
    assert(kira_scrcpy_frame_copy(&mgr, &frame, dst, sizeof(dst), out_stride,
                                  KIRA_SCRCPY_FLAG_NONE, false,
                                  ts_sec, ts_nsec, NULL) == KIRA_SCRCPY_ERR_STATE);

    /* Confirm secret redacted in frame copy */
    for (uint32_t y = 0U; y < out_h; ++y) {
        for (uint32_t x = 0U; x < out_w; ++x) {
            uint32_t px = read_pixel(dst, out_stride, x, y);
            bool masked = (x >= 4U && x < 10U && y >= 3U && y < 8U);
            assert(px != secret);
            assert(px == (masked ? KIRA_SCRCPY_PRIVACY_MASK_COLOR : make_pixel(x, y)));
        }
    }

    /* Failed copy transitions frame to FAILED */
    kira_scrcpy_frame_t bad_frame;
    kira_scrcpy_rect_t reg = { 0, 0, 8, 8 };
    assert(kira_scrcpy_manager_capture_output_region(&mgr, 7U, false, &reg,
                                                     &bad_frame) == KIRA_SCRCPY_OK);
    assert(kira_scrcpy_frame_copy(&mgr, &bad_frame, dst, 16U, 8U * 4U,
                                  KIRA_SCRCPY_FLAG_NONE, false,
                                  ts_sec, ts_nsec, NULL) == KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL);
    assert(bad_frame.state == KIRA_SCRCPY_STATE_FAILED);

    /* Clear privacy rects & status string check */
    assert(kira_scrcpy_manager_clear_privacy_rects(&mgr) == KIRA_SCRCPY_OK);
    assert(mgr.privacy_count == 0U);
    assert(strcmp(kira_scrcpy_status_str(KIRA_SCRCPY_OK), "OK") == 0);
}

static void test_post_resize_damage_sync(void) {
    const uint32_t init_w = 24U;
    const uint32_t init_h = 16U;
    const uint32_t init_stride = init_w * 4U;
    uint8_t init_src[16U * 24U * 4U];
    fill_pattern(init_src, init_w, init_h, init_stride);

    kira_scrcpy_manager_t mgr;
    assert(kira_scrcpy_manager_init(&mgr) == KIRA_SCRCPY_OK);

    kira_scrcpy_output_t out;
    memset(&out, 0, sizeof(out));
    out.output_id = 9U;
    out.width = init_w;
    out.height = init_h;
    out.stride = init_stride;
    out.format = KIRA_SCRCPY_FORMAT_ARGB8888;
    out.pixels = init_src;
    out.buffer_size = sizeof(init_src);
    assert(kira_scrcpy_manager_register_output(&mgr, &out) == KIRA_SCRCPY_OK);

    /* Announce frames BEFORE output shrinks */
    kira_scrcpy_frame_t frame_full;
    assert(kira_scrcpy_manager_capture_output(&mgr, 9U, false, &frame_full) == KIRA_SCRCPY_OK);
    assert(frame_full.region.width == 24 && frame_full.region.height == 16);

    kira_scrcpy_frame_t frame_sub;
    kira_scrcpy_rect_t sub_req = { 6, 4, 18, 12 };
    assert(kira_scrcpy_manager_capture_output_region(&mgr, 9U, false, &sub_req,
                                                     &frame_sub) == KIRA_SCRCPY_OK);
    assert(frame_sub.region.x == 6 && frame_sub.region.y == 4 &&
           frame_sub.region.width == 18 && frame_sub.region.height == 12);

    kira_scrcpy_frame_t frame_oob;
    kira_scrcpy_rect_t oob_req = { 18, 12, 6, 4 };
    assert(kira_scrcpy_manager_capture_output_region(&mgr, 9U, false, &oob_req,
                                                     &frame_oob) == KIRA_SCRCPY_OK);

    /* Shrink output 9 to 12x10 before frame_copy */
    const uint32_t new_w = 12U;
    const uint32_t new_h = 10U;
    const uint32_t new_stride = new_w * 4U;
    uint8_t new_src[10U * 12U * 4U];
    fill_pattern(new_src, new_w, new_h, new_stride);

    out.width = new_w;
    out.height = new_h;
    out.stride = new_stride;
    out.pixels = new_src;
    out.buffer_size = sizeof(new_src);
    assert(kira_scrcpy_manager_register_output(&mgr, &out) == KIRA_SCRCPY_OK);

    /* 1) Full-output frame must sync region & damage to 12x10 */
    uint8_t dst_full[16U * 24U * 4U];
    kira_scrcpy_capture_buffer_t cap_full;
    assert(kira_scrcpy_frame_copy(&mgr, &frame_full, dst_full, sizeof(dst_full),
                                  new_stride, KIRA_SCRCPY_FLAG_NONE, true,
                                  100ULL, 500U, &cap_full) == KIRA_SCRCPY_OK);
    assert(frame_full.state == KIRA_SCRCPY_STATE_READY);
    assert(cap_full.captured_rect.x == 0 && cap_full.captured_rect.y == 0 &&
           cap_full.captured_rect.width == 12 && cap_full.captured_rect.height == 10);
    assert(frame_full.region.x == cap_full.captured_rect.x &&
           frame_full.region.y == cap_full.captured_rect.y &&
           frame_full.region.width == cap_full.captured_rect.width &&
           frame_full.region.height == cap_full.captured_rect.height);
    assert(frame_full.min_stride == 12U * 4U);
    assert(frame_full.damage.x == 0 && frame_full.damage.y == 0 &&
           frame_full.damage.width == cap_full.captured_rect.width &&
           frame_full.damage.height == cap_full.captured_rect.height);
    for (uint32_t y = 0U; y < new_h; ++y) {
        for (uint32_t x = 0U; x < new_w; ++x) {
            assert(read_pixel(dst_full, new_stride, x, y) == make_pixel(x, y));
        }
    }

    /* 2) Sub-region frame {6,4,18,12} clips to {6,4,6,6}; damage must stay within {0,0,6,6} */
    uint8_t dst_sub[12U * 18U * 4U];
    const uint32_t sub_stride = 6U * 4U;
    kira_scrcpy_capture_buffer_t cap_sub;
    assert(kira_scrcpy_frame_copy(&mgr, &frame_sub, dst_sub, sizeof(dst_sub),
                                  sub_stride, KIRA_SCRCPY_FLAG_NONE, true,
                                  101ULL, 600U, &cap_sub) == KIRA_SCRCPY_OK);
    assert(frame_sub.state == KIRA_SCRCPY_STATE_READY);
    assert(cap_sub.captured_rect.x == 6 && cap_sub.captured_rect.y == 4 &&
           cap_sub.captured_rect.width == 6 && cap_sub.captured_rect.height == 6);
    assert(frame_sub.region.x == cap_sub.captured_rect.x &&
           frame_sub.region.y == cap_sub.captured_rect.y &&
           frame_sub.region.width == cap_sub.captured_rect.width &&
           frame_sub.region.height == cap_sub.captured_rect.height);
    assert(frame_sub.min_stride == 6U * 4U);
    assert(frame_sub.damage.x >= 0 && frame_sub.damage.y >= 0 &&
           frame_sub.damage.x + frame_sub.damage.width <= cap_sub.captured_rect.width &&
           frame_sub.damage.y + frame_sub.damage.height <= cap_sub.captured_rect.height &&
           frame_sub.damage.width == 6 && frame_sub.damage.height == 6);
    for (uint32_t y = 0U; y < 6U; ++y) {
        for (uint32_t x = 0U; x < 6U; ++x) {
            assert(read_pixel(dst_sub, sub_stride, x, y) == make_pixel(x + 6U, y + 4U));
        }
    }

    /* 3) Region completely outside resized output fails cleanly */
    assert(kira_scrcpy_frame_copy(&mgr, &frame_oob, dst_sub, sizeof(dst_sub),
                                  sub_stride, KIRA_SCRCPY_FLAG_NONE, true,
                                  102ULL, 700U, NULL) == KIRA_SCRCPY_ERR_EMPTY_REGION);
    assert(frame_oob.state == KIRA_SCRCPY_STATE_FAILED);
}

static void test_ext_image_copy_capture_w29_m2(void) {
    static const uint8_t k_comp[32] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    static const uint8_t k_wrong[32] = {
        0x99, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
        0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };

    kira_slock_ctx_t slock;
    kira_slock_init(&slock);
    assert(slock.state == KIRA_SLOCK_UNLOCKED);

    /* 1) Valid 256-bit HMAC-SHA256 auth with SO_PEERPIDFD inode */
    kira_ext_capture_session_t sess;
    memset(&sess, 0, sizeof(sess));
    sess.source_id = 3U;
    sess.toplevel_id = 9001U;
    sess.peer_pidfd = 17;
    sess.peer_pidfd_ino = 0x0000CAFEBABE1234ULL;
    sess.session_epoch = 4ULL;
    sess.exp_mono_ms = 120000ULL;

    assert(kira_ext_capture_sign(k_comp, &sess) == 0);
    assert(sess.active == true);
    assert(kira_ext_capture_authorize(k_comp, &sess, &slock, 100000ULL) == 0);
    assert(sess.active == true);
    assert(kira_ext_capture_authorize(k_comp, &sess, &slock, 119999ULL) == 0);
    assert(sess.active == true);

    /* 2) Forged HMAC (flipped bit & wrong key) -> -EACCES + auto-revoke */
    kira_ext_capture_session_t forged = sess;
    forged.consent_hmac[0] ^= 0x80U;
    assert(kira_ext_capture_authorize(k_comp, &forged, &slock, 100000ULL) == -EACCES);
    assert(forged.active == false);

    kira_ext_capture_session_t wrong_key = sess;
    assert(kira_ext_capture_authorize(k_wrong, &wrong_key, &slock, 100000ULL) == -EACCES);
    assert(wrong_key.active == false);

    /* Tampering with any canonical field invalidates HMAC */
    kira_ext_capture_session_t bad_ino = sess;
    bad_ino.peer_pidfd_ino += 1ULL;
    assert(kira_ext_capture_authorize(k_comp, &bad_ino, &slock, 100000ULL) == -EACCES);
    assert(bad_ino.active == false);

    /* 3) Expired token (now_ms >= exp_mono_ms) -> -EACCES + auto-revoke */
    kira_ext_capture_session_t exp_exact = sess;
    assert(kira_ext_capture_authorize(k_comp, &exp_exact, &slock, 120000ULL) == -EACCES);
    assert(exp_exact.active == false);

    kira_ext_capture_session_t exp_past = sess;
    assert(kira_ext_capture_authorize(k_comp, &exp_past, &slock, 999999ULL) == -EACCES);
    assert(exp_past.active == false);

    /* 4) Immediate lock-screen (KIRA_SLOCK_LOCKED) auto-revoke */
    assert(kira_slock_authorize_client(&slock, 4242) == 0);
    assert(kira_slock_request_lock(&slock, 4242) == 0);
    assert(slock.state == KIRA_SLOCK_LOCKED);

    kira_ext_capture_session_t lock_sess = sess;
    assert(lock_sess.active == true);
    assert(kira_ext_capture_authorize(k_comp, &lock_sess, &slock, 100000ULL) == -EACCES);
    assert(lock_sess.active == false);

    /* Even after unlock, revoked session remains denied until re-signed */
    assert(kira_slock_unlock(&slock, 4242) == 0);
    assert(slock.state == KIRA_SLOCK_UNLOCKED);
    assert(kira_ext_capture_authorize(k_comp, &lock_sess, &slock, 100000ULL) == -EACCES);
    assert(lock_sess.active == false);

    /* Re-signing restores authorization under unlocked screen */
    assert(kira_ext_capture_sign(k_comp, &lock_sess) == 0);
    assert(kira_ext_capture_authorize(k_comp, &lock_sess, &slock, 100000ULL) == 0);
    assert(lock_sess.active == true);

    /* Fail-closed on NULL slock or DEAD_FAILCLOSED */
    kira_ext_capture_session_t null_slock = sess;
    assert(kira_ext_capture_authorize(k_comp, &null_slock, NULL, 100000ULL) == -EACCES);
    assert(null_slock.active == false);

    /* Built-in W29 selftest */
    assert(kira_ext_capture_w29_selftest() == 0);
}

int main(void) {
    test_clip_rect_bounds_and_overflow();
    test_full_and_subregion_capture_with_custom_stride();
    test_y_invert_and_privacy_mask_redaction();
    test_zwlr_screencopy_manager_protocol_flow();
    test_post_resize_damage_sync();
    test_ext_image_copy_capture_w29_m2();

    printf("PASS: test_wayland_screencopy (6 suites: bounds clipping, custom-stride ARGB32 blitter, Y_INVERT + 0xFF0B0E14 privacy redaction, zwlr_screencopy_manager_v1 protocol, post-resize damage sync, W29 M2 ext-image-copy-capture-v1 HMAC-SHA256 consent & lock-screen auto-revoke)\n");
    return 0;
}
