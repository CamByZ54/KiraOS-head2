#include "kira_drm_atomic.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define FOURCC_XRGB8888 0x34325258u
#define FOURCC_ARGB8888 0x34325241u

static void setup_pipeline(kira_drma_ctx_t *ctx) {
    kira_drma_ctx_init(ctx);

    assert(kira_drma_add_crtc(ctx, 10u) == KIRA_DRMA_OK);
    assert(kira_drma_add_crtc(ctx, 11u) == KIRA_DRMA_OK);

    assert(kira_drma_add_connector(ctx, 20u, KIRA_DRMA_CONN_DP, 0x3u, true) == KIRA_DRMA_OK);
    assert(kira_drma_add_connector(ctx, 21u, KIRA_DRMA_CONN_HDMI, 0x2u, false) == KIRA_DRMA_OK);

    kira_drma_mode_t mode_1080p = {
        .mode_id = 100u,
        .name = "1920x1080@60",
        .hdisplay = 1920u,
        .vdisplay = 1080u,
        .vrefresh_mhz = 60000u,
        .clock_khz = 148500u
    };
    assert(kira_drma_connector_add_mode(ctx, 20u, &mode_1080p) == KIRA_DRMA_OK);
    assert(kira_drma_set_crtc_mode(ctx, 10u, 20u, &mode_1080p, true) == KIRA_DRMA_OK);

    /* Plane 30: PRIMARY, Plane 31: OVERLAY, Plane 32: CURSOR */
    assert(kira_drma_add_plane(ctx, 30u, KIRA_DRMA_PLANE_PRIMARY, 0x1u,
                               KIRA_DRMA_ROTATE_0 | KIRA_DRMA_ROTATE_180,
                               0u, 0u) == KIRA_DRMA_OK);
    assert(kira_drma_add_plane(ctx, 31u, KIRA_DRMA_PLANE_OVERLAY, 0x3u,
                               KIRA_DRMA_ROTATION_ALL,
                               1u, 4u) == KIRA_DRMA_OK);
    assert(kira_drma_add_plane(ctx, 32u, KIRA_DRMA_PLANE_CURSOR, 0x3u,
                               KIRA_DRMA_ROTATE_0,
                               1u, 8u) == KIRA_DRMA_OK);

    /* Register framebuffers */
    assert(kira_drma_register_fb(ctx, 1001u, 1920u, 1080u, FOURCC_XRGB8888, 1920u * 4u) == KIRA_DRMA_OK);
    assert(kira_drma_register_fb(ctx, 1002u, 1280u, 720u,  FOURCC_ARGB8888, 1280u * 4u) == KIRA_DRMA_OK);
    assert(kira_drma_register_fb(ctx, 1003u, 64u,   64u,   FOURCC_ARGB8888, 64u * 4u)   == KIRA_DRMA_OK);
    assert(kira_drma_register_fb(ctx, 1004u, 3840u, 2160u, FOURCC_XRGB8888, 3840u * 4u) == KIRA_DRMA_OK);
}

static void test_test_only_and_atomic_commit(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);

    kira_drma_plane_cfg_t primary = {
        .plane_id = 30u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 1920u, .crtc_h = 1080u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1920u), .src_h = KIRA_DRMA_FP16(1080u),
        .zpos = 0u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    kira_drma_plane_cfg_t overlay = {
        .plane_id = 31u, .crtc_id = 10u, .fb_id = 1002u,
        .crtc_x = 100, .crtc_y = 80, .crtc_w = 640u, .crtc_h = 360u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1280u), .src_h = KIRA_DRMA_FP16(720u),
        .zpos = 2u, .alpha = 0xC000u, .rotation = KIRA_DRMA_ROTATE_0
    };
    kira_drma_plane_cfg_t cursor = {
        .plane_id = 32u, .crtc_id = 10u, .fb_id = 1003u,
        .crtc_x = 960, .crtc_y = 540, .crtc_w = 64u, .crtc_h = 64u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(64u), .src_h = KIRA_DRMA_FP16(64u),
        .zpos = 7u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };

    assert(kira_drma_req_add_plane(&req, &primary) == KIRA_DRMA_OK);
    assert(kira_drma_req_add_plane(&req, &overlay) == KIRA_DRMA_OK);
    assert(kira_drma_req_add_plane(&req, &cursor) == KIRA_DRMA_OK);
    assert(req.prop_count == 39u);

    /* TEST_ONLY must validate cleanly without mutating live plane state */
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_TEST_ONLY) == KIRA_DRMA_OK);
    assert(ctx.test_only_count == 1u);
    assert(ctx.commit_count == 0u);
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 0u);
    assert(kira_drma_get_plane(&ctx, 31u)->state.fb_id == 0u);
    assert(kira_drma_get_plane(&ctx, 32u)->state.fb_id == 0u);

    /* Real commit swaps atomic state and advances vblank */
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_OK);
    assert(ctx.commit_count == 1u);
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 1001u);
    assert(kira_drma_get_plane(&ctx, 31u)->state.alpha == 0xC000u);
    assert(kira_drma_get_plane(&ctx, 32u)->state.crtc_x == 960);
    assert(kira_drma_get_crtc(&ctx, 10u)->vblank_seq == 1u);

    /* Verify zpos ordering query */
    uint32_t ordered[4];
    size_t n = kira_drma_get_z_ordered_planes(&ctx, 10u, ordered, 4u);
    assert(n == 3u);
    assert(ordered[0] == 30u);
    assert(ordered[1] == 31u);
    assert(ordered[2] == 32u);
}

static void test_out_of_bounds_primary_rejected(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);

    /* Primary plane extends past 1920x1080 */
    kira_drma_plane_cfg_t oob = {
        .plane_id = 30u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 10, .crtc_y = 0, .crtc_w = 1920u, .crtc_h = 1080u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1920u), .src_h = KIRA_DRMA_FP16(1080u),
        .zpos = 0u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &oob) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_ERR_OUT_OF_BOUNDS);
    assert(ctx.commit_count == 0u);
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 0u);

    /* Negative origin on primary plane also rejected */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    oob.crtc_x = -1;
    oob.crtc_w = 1920u;
    assert(kira_drma_req_add_plane(&req, &oob) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_TEST_ONLY) == KIRA_DRMA_ERR_OUT_OF_BOUNDS);
}

static void test_scaling_ratios_and_rotation(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_req_t req;

    /* Valid 4x upscale (200x200 -> 800x800) on overlay */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t ov = {
        .plane_id = 31u, .crtc_id = 10u, .fb_id = 1002u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 800u, .crtc_h = 800u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(200u), .src_h = KIRA_DRMA_FP16(200u),
        .zpos = 1u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &ov) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_TEST_ONLY) == KIRA_DRMA_OK);

    /* Invalid >4x upscale (200x200 -> 801x800) */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    ov.crtc_w = 801u;
    assert(kira_drma_req_add_plane(&req, &ov) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_ERR_INVALID_SCALE);

    /* Invalid >4x downscale (1280x720 -> 300x180, width ratio 4.26x) */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    ov.src_w = KIRA_DRMA_FP16(1280u);
    ov.src_h = KIRA_DRMA_FP16(720u);
    ov.crtc_w = 300u;
    ov.crtc_h = 180u;
    assert(kira_drma_req_add_plane(&req, &ov) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_ERR_INVALID_SCALE);

    /* 90-degree rotation swaps effective src_w / src_h: 400x100 rotated 90 -> 100x400 fits 1:1 */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    ov.src_w = KIRA_DRMA_FP16(400u);
    ov.src_h = KIRA_DRMA_FP16(100u);
    ov.crtc_w = 100u;
    ov.crtc_h = 400u;
    ov.rotation = KIRA_DRMA_ROTATE_90;
    assert(kira_drma_req_add_plane(&req, &ov) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_OK);
    assert(kira_drma_get_plane(&ctx, 31u)->state.rotation == KIRA_DRMA_ROTATE_90);

    /* Cursor scaling != 1:1 must be rejected */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t cur = {
        .plane_id = 32u, .crtc_id = 10u, .fb_id = 1003u,
        .crtc_x = 10, .crtc_y = 10, .crtc_w = 128u, .crtc_h = 128u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(64u), .src_h = KIRA_DRMA_FP16(64u),
        .zpos = 5u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &cur) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_TEST_ONLY) == KIRA_DRMA_ERR_INVALID_SCALE);
}

static void test_duplicate_zpos_and_rollback(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    /* Commit a valid primary plane first */
    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t primary = {
        .plane_id = 30u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 1920u, .crtc_h = 1080u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1920u), .src_h = KIRA_DRMA_FP16(1080u),
        .zpos = 0u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &primary) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_OK);

    /* Now try to commit overlay and cursor with identical zpos=3 plus primary update */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    primary.fb_id = 1004u;
    primary.src_w = KIRA_DRMA_FP16(3840u);
    primary.src_h = KIRA_DRMA_FP16(2160u);
    kira_drma_plane_cfg_t ov = {
        .plane_id = 31u, .crtc_id = 10u, .fb_id = 1002u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 640u, .crtc_h = 360u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1280u), .src_h = KIRA_DRMA_FP16(720u),
        .zpos = 3u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    kira_drma_plane_cfg_t cur = {
        .plane_id = 32u, .crtc_id = 10u, .fb_id = 1003u,
        .crtc_x = 100, .crtc_y = 100, .crtc_w = 64u, .crtc_h = 64u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(64u), .src_h = KIRA_DRMA_FP16(64u),
        .zpos = 3u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &primary) == KIRA_DRMA_OK);
    assert(kira_drma_req_add_plane(&req, &ov) == KIRA_DRMA_OK);
    assert(kira_drma_req_add_plane(&req, &cur) == KIRA_DRMA_OK);

    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_ERR_DUPLICATE_ZPOS);
    /* Atomic rollback guarantee: primary must still point to fb 1001 */
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 1001u);
    assert(kira_drma_get_plane(&ctx, 31u)->state.fb_id == 0u);
}

static void test_nonblock_and_modeset(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t primary = {
        .plane_id = 30u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 1920u, .crtc_h = 1080u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1920u), .src_h = KIRA_DRMA_FP16(1080u),
        .zpos = 0u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &primary) == KIRA_DRMA_OK);

    /* Non-blocking commit sets flip_pending and blocks subsequent commit until VBLANK */
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_NONBLOCK | KIRA_DRMA_PAGE_FLIP_EVENT) == KIRA_DRMA_OK);
    assert(ctx.nonblock_count == 1u);
    assert(kira_drma_get_crtc(&ctx, 10u)->flip_pending == true);
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_NONBLOCK) == KIRA_DRMA_ERR_BUSY);

    /* TEST_ONLY is still allowed while a flip is pending */
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_TEST_ONLY) == KIRA_DRMA_OK);

    /* Finish VBLANK -> next commit succeeds */
    assert(kira_drma_finish_nonblock(&ctx, 10u) == KIRA_DRMA_OK);
    assert(kira_drma_get_crtc(&ctx, 10u)->flip_pending == false);
    assert(kira_drma_get_crtc(&ctx, 10u)->vblank_seq == 1u);

    /* Modeset without ALLOW_MODESET fails; with ALLOW_MODESET succeeds */
    kira_drma_mode_t mode_4k = {
        .mode_id = 101u,
        .name = "3840x2160@60",
        .hdisplay = 3840u,
        .vdisplay = 2160u,
        .vrefresh_mhz = 60000u,
        .clock_khz = 594000u
    };
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    assert(kira_drma_req_set_crtc(&req, 10u, true, &mode_4k) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_ERR_MODESET_REQ);
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_ALLOW_MODESET) == KIRA_DRMA_OK);
    assert(kira_drma_get_crtc(&ctx, 10u)->mode.hdisplay == 3840u);
    assert(strcmp(kira_drma_err_str(KIRA_DRMA_OK), "OK") == 0);
}

static void test_commit_ex_sync_vrr_async(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t primary = {
        .plane_id = 30u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 1920u, .crtc_h = 1080u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1920u), .src_h = KIRA_DRMA_FP16(1080u),
        .zpos = 0u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &primary) == KIRA_DRMA_OK);

    const uint64_t mod_linear_test = 0x0100000000000001ULL;
    int out_fence = 42;
    kira_drma_sync_ext_t sync = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = &out_fence,
        .vrr_enabled = true,
        .fb_modifier = mod_linear_test
    };

    /* ASYNC | ALLOW_MODESET must be rejected with INVALID_ARG without mutating state */
    assert(kira_drma_req_commit_ex(&ctx, &req, &sync,
                                   KIRA_DRMA_PAGE_FLIP_ASYNC | KIRA_DRMA_ALLOW_MODESET)
           == KIRA_DRMA_ERR_INVALID_ARG);
    assert(ctx.commit_count == 0u);
    assert(ctx.vrr_enabled == false);
    assert(ctx.fb_modifier == 0u);
    assert(out_fence == 42);

    /* Invalid in_fence_fd (< -1) must be rejected without mutating state */
    kira_drma_sync_ext_t bad_sync = sync;
    bad_sync.in_fence_fd = -2;
    assert(kira_drma_req_commit_ex(&ctx, &req, &bad_sync, 0u) == KIRA_DRMA_ERR_INVALID_ARG);
    assert(ctx.commit_count == 0u);
    assert(ctx.vrr_enabled == false);
    assert(ctx.fb_modifier == 0u);

    /* TEST_ONLY must validate cleanly and roll back without mutating VRR/modifier/fence */
    assert(kira_drma_req_commit_ex(&ctx, &req, &sync,
                                   KIRA_DRMA_TEST_ONLY | KIRA_DRMA_PAGE_FLIP_ASYNC)
           == KIRA_DRMA_OK);
    assert(ctx.test_only_count == 1u);
    assert(ctx.commit_count == 0u);
    assert(ctx.async_flip_count == 0u);
    assert(ctx.vrr_enabled == false);
    assert(ctx.fb_modifier == 0u);
    assert(out_fence == 42);
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 0u);

    /* Failed commit must not mutate VRR/modifier */
    kira_drma_req_t bad_req;
    assert(kira_drma_req_begin(&bad_req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t oob = primary;
    oob.crtc_x = 100;
    assert(kira_drma_req_add_plane(&bad_req, &oob) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit_ex(&ctx, &bad_req, &sync, 0u) == KIRA_DRMA_ERR_OUT_OF_BOUNDS);
    assert(ctx.vrr_enabled == false);
    assert(ctx.fb_modifier == 0u);
    assert(out_fence == 42);

    /* Real commit with VRR + fb_modifier + PAGE_FLIP_ASYNC persists state cleanly */
    assert(kira_drma_req_commit_ex(&ctx, &req, &sync, KIRA_DRMA_PAGE_FLIP_ASYNC) == KIRA_DRMA_OK);
    assert(ctx.commit_count == 1u);
    assert(ctx.async_flip_count == 1u);
    assert(ctx.vrr_enabled == true);
    assert(ctx.fb_modifier == mod_linear_test);
    assert(out_fence == -1);
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 1001u);

    /* NULL sync pointer is accepted and delegates cleanly */
    assert(kira_drma_req_commit_ex(&ctx, &req, NULL, 0u) == KIRA_DRMA_OK);
    assert(ctx.commit_count == 2u);
    assert(ctx.vrr_enabled == true);
    assert(ctx.fb_modifier == mod_linear_test);
}

static void test_req_prop_overflow_atomicity(void) {
    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);

    /* Add 9 planes -> 9 * 13 = 117 properties (11 slots left < 13) */
    for (uint32_t i = 0u; i < 9u; ++i) {
        kira_drma_plane_cfg_t cfg = {
            .plane_id = 100u + i, .crtc_id = 10u, .fb_id = 1001u,
            .crtc_x = 0, .crtc_y = 0, .crtc_w = 640u, .crtc_h = 360u,
            .src_x = 0u, .src_y = 0u,
            .src_w = KIRA_DRMA_FP16(640u), .src_h = KIRA_DRMA_FP16(360u),
            .zpos = i, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
        };
        assert(kira_drma_req_add_plane(&req, &cfg) == KIRA_DRMA_OK);
    }
    assert(req.plane_count == 9u);
    assert(req.prop_count == 117u);

    /* 10th plane needs 13 props -> must fail with NO_SPACE leaving req unmodified */
    kira_drma_req_t before = req;
    kira_drma_plane_cfg_t tenth = {
        .plane_id = 200u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 640u, .crtc_h = 360u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(640u), .src_h = KIRA_DRMA_FP16(360u),
        .zpos = 9u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &tenth) == KIRA_DRMA_ERR_NO_SPACE);
    assert(memcmp(&req, &before, sizeof(req)) == 0);

    /* Fill to 127 props (8 connectors = 8 props -> 125; 2 CRTCs w/o mode = 2 props -> 127) */
    for (uint32_t i = 0u; i < 8u; ++i) {
        assert(kira_drma_req_set_connector(&req, 300u + i, 10u) == KIRA_DRMA_OK);
    }
    assert(kira_drma_req_set_crtc(&req, 10u, true, NULL) == KIRA_DRMA_OK);
    assert(kira_drma_req_set_crtc(&req, 11u, true, NULL) == KIRA_DRMA_OK);
    assert(req.prop_count == 127u);

    /* CRTC with mode needs 2 props (only 1 left) -> must fail leaving req unmodified */
    kira_drma_mode_t mode_1080p = {
        .mode_id = 100u, .name = "1920x1080@60",
        .hdisplay = 1920u, .vdisplay = 1080u,
        .vrefresh_mhz = 60000u, .clock_khz = 148500u
    };
    before = req;
    assert(kira_drma_req_set_crtc(&req, 12u, true, &mode_1080p) == KIRA_DRMA_ERR_NO_SPACE);
    assert(memcmp(&req, &before, sizeof(req)) == 0);

    /* Exact fit (1 prop) succeeds to reach 128, then next CRTC fails cleanly */
    assert(kira_drma_req_set_crtc(&req, 12u, true, NULL) == KIRA_DRMA_OK);
    assert(req.prop_count == KIRA_DRMA_MAX_REQ_PROPS);
    before = req;
    assert(kira_drma_req_set_crtc(&req, 13u, true, NULL) == KIRA_DRMA_ERR_NO_SPACE);
    assert(memcmp(&req, &before, sizeof(req)) == 0);

    /* Connector overflow at prop_count == 128 leaves req completely unmodified */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    for (uint32_t i = 0u; i < 9u; ++i) {
        kira_drma_plane_cfg_t cfg = {
            .plane_id = 100u + i, .crtc_id = 10u, .fb_id = 1001u,
            .crtc_x = 0, .crtc_y = 0, .crtc_w = 640u, .crtc_h = 360u,
            .src_x = 0u, .src_y = 0u,
            .src_w = KIRA_DRMA_FP16(640u), .src_h = KIRA_DRMA_FP16(360u),
            .zpos = i, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
        };
        assert(kira_drma_req_add_plane(&req, &cfg) == KIRA_DRMA_OK);
    }
    for (uint32_t i = 0u; i < 3u; ++i) {
        assert(kira_drma_req_set_crtc(&req, 10u + i, true, &mode_1080p) == KIRA_DRMA_OK);
    }
    for (uint32_t i = 0u; i < 5u; ++i) {
        assert(kira_drma_req_set_connector(&req, 300u + i, 10u) == KIRA_DRMA_OK);
    }
    assert(req.prop_count == KIRA_DRMA_MAX_REQ_PROPS);
    before = req;
    assert(kira_drma_req_set_connector(&req, 399u, 10u) == KIRA_DRMA_ERR_NO_SPACE);
    assert(memcmp(&req, &before, sizeof(req)) == 0);
}

static void test_req_commit_rejects_async_with_modeset(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t primary = {
        .plane_id = 30u, .crtc_id = 10u, .fb_id = 1001u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 1920u, .crtc_h = 1080u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1920u), .src_h = KIRA_DRMA_FP16(1080u),
        .zpos = 0u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &primary) == KIRA_DRMA_OK);

    assert(kira_drma_req_commit(&ctx, &req,
                                KIRA_DRMA_PAGE_FLIP_ASYNC | KIRA_DRMA_ALLOW_MODESET)
           == KIRA_DRMA_ERR_INVALID_ARG);
    assert(ctx.commit_count == 0u);
    assert(ctx.last_error == KIRA_DRMA_ERR_INVALID_ARG);
    assert(kira_drma_get_plane(&ctx, 30u)->state.fb_id == 0u);
}


static void test_privacy_color_precedence(void) {
    assert(kira_drma_privacy_resolve_color(KIRA_DRMA_PRIV_NONE) == 0U);
    assert(kira_drma_privacy_resolve_color(KIRA_DRMA_PRIV_SYS_AUDIO) == 0xFFA855F7U);
    assert(kira_drma_privacy_resolve_color(KIRA_DRMA_PRIV_MIC) == 0xFFF97316U);
    assert(kira_drma_privacy_resolve_color(KIRA_DRMA_PRIV_CAMERA) == 0xFF22C55EU);

    /* Precedence: Camera > Mic > SysAudio > None */
    assert(kira_drma_privacy_resolve_color(
               KIRA_DRMA_PRIV_SYS_AUDIO | KIRA_DRMA_PRIV_MIC) == 0xFFF97316U);
    assert(kira_drma_privacy_resolve_color(
               KIRA_DRMA_PRIV_SYS_AUDIO | KIRA_DRMA_PRIV_CAMERA) == 0xFF22C55EU);
    assert(kira_drma_privacy_resolve_color(
               KIRA_DRMA_PRIV_MIC | KIRA_DRMA_PRIV_CAMERA) == 0xFF22C55EU);
    assert(kira_drma_privacy_resolve_color(
               KIRA_DRMA_PRIV_SYS_AUDIO | KIRA_DRMA_PRIV_MIC | KIRA_DRMA_PRIV_CAMERA)
           == 0xFF22C55EU);
}

static void test_privacy_plane_reserve_and_zpos_hijack_rejected(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    /* Add a second overlay plane with higher max_zpos=6 on CRTC 10 */
    assert(kira_drma_add_plane(&ctx, 33u, KIRA_DRMA_PLANE_OVERLAY, 0x1u,
                               KIRA_DRMA_ROTATE_0, 1u, 6u) == KIRA_DRMA_OK);

    kira_drma_privacy_dot_t dot;
    assert(kira_drma_reserve_privacy_plane(&ctx, 10u, &dot) == KIRA_DRMA_OK);
    assert(dot.crtc_id == 10u);
    assert(dot.plane_id == 33u);
    assert(dot.max_zpos == 6u);
    assert(dot.timeout_ms == 50u);
    assert(dot.reserved == true);
    assert(dot.fallback_top_layer == false);
    assert(dot.commit_seq == 0u);

    /* Non-privacy cursor plane 32 trying to hijack reserved max_zpos=6 must fail */
    kira_drma_req_t req;
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t hijack = {
        .plane_id = 32u, .crtc_id = 10u, .fb_id = 1003u,
        .crtc_x = 100, .crtc_y = 100, .crtc_w = 64u, .crtc_h = 64u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(64u), .src_h = KIRA_DRMA_FP16(64u),
        .zpos = dot.max_zpos, .alpha = KIRA_DRMA_ALPHA_OPAQUE,
        .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &hijack) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, KIRA_DRMA_TEST_ONLY) == KIRA_DRMA_ERR_DUPLICATE_ZPOS);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_ERR_DUPLICATE_ZPOS);
    assert(ctx.commit_count == 0u);
    assert(kira_drma_get_plane(&ctx, 32u)->state.fb_id == 0u);

    /* Non-privacy overlay plane 31 at zpos=2 and reserved privacy plane 33 at zpos=6 succeed */
    assert(kira_drma_req_begin(&req) == KIRA_DRMA_OK);
    kira_drma_plane_cfg_t ov = {
        .plane_id = 31u, .crtc_id = 10u, .fb_id = 1002u,
        .crtc_x = 0, .crtc_y = 0, .crtc_w = 640u, .crtc_h = 360u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(1280u), .src_h = KIRA_DRMA_FP16(720u),
        .zpos = 2u, .alpha = KIRA_DRMA_ALPHA_OPAQUE, .rotation = KIRA_DRMA_ROTATE_0
    };
    kira_drma_plane_cfg_t priv = {
        .plane_id = 33u, .crtc_id = 10u, .fb_id = 1003u,
        .crtc_x = 1840, .crtc_y = 16, .crtc_w = 64u, .crtc_h = 64u,
        .src_x = 0u, .src_y = 0u,
        .src_w = KIRA_DRMA_FP16(64u), .src_h = KIRA_DRMA_FP16(64u),
        .zpos = dot.max_zpos, .alpha = KIRA_DRMA_ALPHA_OPAQUE,
        .rotation = KIRA_DRMA_ROTATE_0
    };
    assert(kira_drma_req_add_plane(&req, &ov) == KIRA_DRMA_OK);
    assert(kira_drma_req_add_plane(&req, &priv) == KIRA_DRMA_OK);
    assert(kira_drma_req_commit(&ctx, &req, 0u) == KIRA_DRMA_OK);
    assert(ctx.commit_count == 1u);
    assert(kira_drma_get_plane(&ctx, 33u)->state.zpos == 6u);
}

static void test_privacy_zero_overlay_fallback(void) {
    kira_drma_ctx_t ctx;
    kira_drma_ctx_init(&ctx);
    assert(kira_drma_add_crtc(&ctx, 10u) == KIRA_DRMA_OK);
    assert(kira_drma_add_plane(&ctx, 30u, KIRA_DRMA_PLANE_PRIMARY, 0x1u,
                               KIRA_DRMA_ROTATE_0, 0u, 0u) == KIRA_DRMA_OK);
    assert(kira_drma_add_plane(&ctx, 32u, KIRA_DRMA_PLANE_CURSOR, 0x1u,
                               KIRA_DRMA_ROTATE_0, 1u, 8u) == KIRA_DRMA_OK);

    kira_drma_privacy_dot_t dot;
    assert(kira_drma_reserve_privacy_plane(&ctx, 10u, &dot) == KIRA_DRMA_OK);
    assert(dot.crtc_id == 10u);
    assert(dot.plane_id == 0u);
    assert(dot.reserved == false);
    assert(dot.fallback_top_layer == true);
    assert(dot.timeout_ms == 50u);
    assert(dot.commit_seq == 0u);

    assert(kira_drma_privacy_commit(&ctx, &dot, KIRA_DRMA_PRIV_SYS_AUDIO, 12u) == KIRA_DRMA_OK);
    assert(dot.fallback_top_layer == true);
    assert(dot.active_mask == KIRA_DRMA_PRIV_SYS_AUDIO);
    assert(dot.commit_seq == 1u);
}

static void test_privacy_timeout_fallback(void) {
    kira_drma_ctx_t ctx;
    setup_pipeline(&ctx);

    kira_drma_privacy_dot_t dot;
    assert(kira_drma_reserve_privacy_plane(&ctx, 10u, &dot) == KIRA_DRMA_OK);
    assert(dot.reserved == true);
    assert(dot.fallback_top_layer == false);
    assert(dot.timeout_ms == 50u);

    /* Within 50ms budget: stays on hardware privacy plane */
    assert(kira_drma_privacy_commit(&ctx, &dot, KIRA_DRMA_PRIV_CAMERA, 50u) == KIRA_DRMA_OK);
    assert(dot.fallback_top_layer == false);
    assert(dot.active_mask == KIRA_DRMA_PRIV_CAMERA);
    assert(dot.commit_seq == 1u);

    /* >50ms timeout switches to fallback_top_layer = true and increments commit_seq */
    assert(kira_drma_privacy_commit(&ctx, &dot, KIRA_DRMA_PRIV_MIC, 51u) == KIRA_DRMA_OK);
    assert(dot.fallback_top_layer == true);
    assert(dot.active_mask == KIRA_DRMA_PRIV_MIC);
    assert(dot.commit_seq == 2u);

    /* Invalid arguments & unknown CRTC rejected cleanly */
    assert(kira_drma_reserve_privacy_plane(NULL, 10u, &dot) == KIRA_DRMA_ERR_INVALID_ARG);
    assert(kira_drma_reserve_privacy_plane(&ctx, 999u, &dot) == KIRA_DRMA_ERR_NOT_FOUND);
    assert(kira_drma_privacy_commit(&ctx, &dot, 0x80u, 10u) == KIRA_DRMA_ERR_INVALID_ARG);
}

int main(void) {
    test_test_only_and_atomic_commit();
    test_out_of_bounds_primary_rejected();
    test_scaling_ratios_and_rotation();
    test_duplicate_zpos_and_rollback();
    test_nonblock_and_modeset();
    test_commit_ex_sync_vrr_async();
    test_req_prop_overflow_atomicity();
    test_req_commit_rejects_async_with_modeset();
    test_privacy_color_precedence();
    test_privacy_plane_reserve_and_zpos_hijack_rejected();
    test_privacy_zero_overlay_fallback();
    test_privacy_timeout_fallback();

    printf("PASS: test_drm_atomic (12/12 suites: TEST_ONLY, atomic swap, bounds, 4x scaling/rotation, zpos, NONBLOCK/modeset, commit_ex VRR/async, prop overflow atomicity, async+modeset rejection, privacy precedence, zpos hijack rejection, 0-overlay fallback, >50ms timeout fallback)\n");
    return 0;
}
