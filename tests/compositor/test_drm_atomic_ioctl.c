#define _POSIX_C_SOURCE 200809L

#include "kira_drm_atomic_ioctl.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TEST_FOURCC_XRGB8888      0x34325258u
#define TEST_FOURCC_ARGB8888      0x34325241u
#define TEST_FOURCC_XRGB2101010   0x30335258u
#define TEST_FOURCC_ARGB2101010   0x30335241u
#define TEST_FOURCC_XRGB16161616F 0x48345258u
#define TEST_FOURCC_ARGB16161616F 0x48345241u
#define TEST_MOD_LINEAR           0x0000000000000000ULL
#define TEST_MOD_TILED            0x0100000000000001ULL

static volatile sig_atomic_t g_eintr_sig_count = 0;

static void test_sigusr1_handler(int signo) {
    (void)signo;
    g_eintr_sig_count++;
}

static void test_headless_open_fallback(void) {
    kira_drma_ioctl_ctx_t ctx;
    int rc = kira_drma_ioctl_open(&ctx, "/dev/dri/nonexistent_kira");
    assert(rc < 0);
    assert(rc == -ENOENT || rc == -ENOTDIR || rc == -EACCES);
    assert(ctx.drm_fd == -1);
    assert(!ctx.atomic_capable);
    assert(!ctx.vrr_capable);
    assert(!ctx.async_flip_capable);
    assert(ctx.commit_count == 0u);
    assert(ctx.test_only_count == 0u);
    assert(ctx.rollback_count == 0u);

    /* Committing on unopened context must fail cleanly with -EBADF */
    kira_frac_drm_src_t rect;
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 1080u, 0u, &rect) == -EBADF);
    assert(ctx.rollback_count == 1u);

    /* NULL ctx rejected cleanly */
    assert(kira_drma_ioctl_open(NULL, "/dev/dri/nonexistent_kira") == -EINVAL);
    kira_drma_ioctl_close(&ctx);
    printf("[PASS] headless_open_fallback\n");
}

static void test_dmabuf_import_validation(void) {
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);

    uint32_t fb_id = 0u;
    /* Valid DMA-BUF import */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_TILED,
                                         &fb_id) == 0);
    assert(fb_id >= 100u);
    assert(ctx.last_fb_id == fb_id);

    /* Invalid fd */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, -1, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == -EBADF);

    /* Zero / oversized dimensions */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 0u, 1080u, 7680u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 0u, 7680u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, KIRA_DRMA_IOCTL_MAX_DIM + 1u, 1080u,
                                         (KIRA_DRMA_IOCTL_MAX_DIM + 1u) * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);

    /* Stride too small for 32bpp XRGB8888 */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 2u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);

    /* Stride * height overflow */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 0x10000000u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == -EOVERFLOW);

    /* Zero fourcc / NULL out_fb_id */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 7680u,
                                         0u, TEST_MOD_LINEAR, &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 7680u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         NULL) == -EINVAL);

    kira_drma_ioctl_close(&ctx);
    printf("[PASS] dmabuf_import_validation\n");
}

static void test_test_only_rollback(void) {
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);

    int out_fence = 42;
    kira_drma_sync_ext_t sync_ext = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = &out_fence,
        .vrr_enabled = true,
        .fb_modifier = TEST_MOD_TILED
    };

    kira_frac_uv_t uv;
    memset(&uv, 0, sizeof(uv));
    uv.u0 = 0.25;
    uv.v0 = 0.5;
    uv.u1 = 0.75;
    uv.v1 = 1.0;

    kira_frac_drm_src_t rect;
    memset(&rect, 0, sizeof(rect));

    /* TEST_ONLY must validate and output src rect WITHOUT mutating committed state */
    assert(kira_drma_ioctl_commit(&ctx, &sync_ext, &uv, 1920u, 1080u,
                                  KIRA_DRMA_TEST_ONLY | KIRA_DRMA_PAGE_FLIP_ASYNC,
                                  &rect) == 0);
    assert(ctx.test_only_count == 1u);
    assert(ctx.commit_count == 0u);
    assert(ctx.async_flip_count == 0u);
    assert(ctx.vrr_enabled == false);
    assert(ctx.committed_fb_modifier == 0ULL);
    assert(ctx.committed_src_rect.src_w_16_16 == 0u);
    assert(out_fence == 42); /* untouched by TEST_ONLY */

    /* Verify computed 16.16 DRM source rect from UV */
    assert(rect.src_x_16_16 == KIRA_DRMA_FP16(480u));
    assert(rect.src_y_16_16 == KIRA_DRMA_FP16(540u));
    assert(rect.src_w_16_16 == KIRA_DRMA_FP16(960u));
    assert(rect.src_h_16_16 == KIRA_DRMA_FP16(540u));

    kira_drma_ioctl_close(&ctx);
    printf("[PASS] test_only_rollback\n");
}

static void test_async_vrr_fence_and_uv_mapping(void) {
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);

    int out_fence = 99;
    kira_drma_sync_ext_t sync_ext = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = &out_fence,
        .vrr_enabled = true,
        .fb_modifier = TEST_MOD_TILED
    };

    /* Compute wp_viewporter UV from sub-pixel 24.8 source rect on 2560x1440 */
    kira_frac_uv_t uv;
    assert(kira_frac_apply_viewport(
               2560, 1440,
               kira_frac_fixed_from_double(128.5),
               kira_frac_fixed_from_double(72.25),
               kira_frac_fixed_from_double(1280.0),
               kira_frac_fixed_from_double(720.0),
               1920, 1080,
               &uv) == KIRA_FRAC_OK);

    kira_frac_drm_src_t rect;
    assert(kira_drma_ioctl_commit(&ctx, &sync_ext, &uv, 2560u, 1440u,
                                  KIRA_DRMA_NONBLOCK | KIRA_DRMA_PAGE_FLIP_ASYNC,
                                  &rect) == 0);
    assert(ctx.commit_count == 1u);
    assert(ctx.async_flip_count == 1u);
    assert(ctx.vrr_enabled == true);
    assert(ctx.committed_fb_modifier == TEST_MOD_TILED);
    assert(out_fence == -1);

    /* Exact 16.16 fixed-point verification: 128.5 -> 0x00808000, 72.25 -> 0x00484000 */
    assert(rect.src_x_16_16 == (128u << 16) + 32768u);
    assert(rect.src_y_16_16 == (72u << 16) + 16384u);
    assert(rect.src_w_16_16 == KIRA_DRMA_FP16(1280u));
    assert(rect.src_h_16_16 == KIRA_DRMA_FP16(720u));
    assert(ctx.committed_src_rect.src_x_16_16 == rect.src_x_16_16);

    /* Wait on unset fence (-1) returns 0 immediately */
    assert(kira_drma_ioctl_wait_flip(&ctx, out_fence, 10u) == 0);

    /* Wait on real readable pipe fd simulates signaled explicit sync fence */
    int pipefd[2];
    assert(pipe(pipefd) == 0);
    char sig = 1;
    assert(write(pipefd[1], &sig, 1u) == 1);
    assert(kira_drma_ioctl_wait_flip(&ctx, pipefd[0], 50u) == 0);

    /* Drain pipe and confirm timeout returns -ETIMEDOUT */
    char drain = 0;
    assert(read(pipefd[0], &drain, 1u) == 1);
    assert(kira_drma_ioctl_wait_flip(&ctx, pipefd[0], 5u) == -ETIMEDOUT);
    close(pipefd[0]);
    close(pipefd[1]);

    /* Invalid negative fence fd rejected */
    assert(kira_drma_ioctl_wait_flip(&ctx, -5, 10u) == -EBADF);

    kira_drma_ioctl_close(&ctx);
    printf("[PASS] async_vrr_fence_and_uv_mapping\n");
}

static void test_invalid_dims_uv_and_unsupported_caps_rejected(void) {
    kira_drma_ioctl_ctx_t ctx;
    /* Mock device WITHOUT VRR and WITHOUT async flip */
    assert(kira_drma_ioctl_init_mock(&ctx, true, false, false) == 0);

    kira_frac_drm_src_t rect;
    memset(&rect, 0, sizeof(rect));

    /* Unsupported ASYNC flip rejected with -EOPNOTSUPP */
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 1080u,
                                  KIRA_DRMA_PAGE_FLIP_ASYNC, &rect) == -EOPNOTSUPP);
    assert(ctx.commit_count == 0u);
    assert(ctx.rollback_count == 1u);

    /* ASYNC + ALLOW_MODESET rejected with -EINVAL */
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 1080u,
                                  KIRA_DRMA_PAGE_FLIP_ASYNC | KIRA_DRMA_ALLOW_MODESET,
                                  &rect) == -EINVAL);
    assert(ctx.rollback_count == 2u);

    /* Unsupported VRR rejected with -EOPNOTSUPP */
    kira_drma_sync_ext_t vrr_sync = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = NULL,
        .vrr_enabled = true,
        .fb_modifier = TEST_MOD_LINEAR
    };
    assert(kira_drma_ioctl_commit(&ctx, &vrr_sync, NULL, 1920u, 1080u,
                                  0u, &rect) == -EOPNOTSUPP);
    assert(ctx.rollback_count == 3u);

    /* Invalid in_fence_fd (< -1) rejected with -EINVAL */
    kira_drma_sync_ext_t bad_fence = {
        .in_fence_fd = -2,
        .out_fence_fd_ptr = NULL,
        .vrr_enabled = false,
        .fb_modifier = TEST_MOD_LINEAR
    };
    assert(kira_drma_ioctl_commit(&ctx, &bad_fence, NULL, 1920u, 1080u,
                                  0u, &rect) == -EINVAL);
    assert(ctx.rollback_count == 4u);

    /* Zero / oversized buffer dimensions rejected with -EINVAL */
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 0u, 1080u, 0u, &rect) == -EINVAL);
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 0u, 0u, &rect) == -EINVAL);
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, KIRA_DRMA_IOCTL_MAX_DIM + 1u,
                                  1080u, 0u, &rect) == -EINVAL);
    assert(ctx.rollback_count == 7u);

    /* Out-of-range UV coordinates rejected with -ERANGE */
    kira_frac_uv_t bad_uv_hi = { .u0 = 0.0, .v0 = 0.0, .u1 = 1.25, .v1 = 1.0 };
    assert(kira_drma_ioctl_commit(&ctx, NULL, &bad_uv_hi, 1920u, 1080u,
                                  0u, &rect) == -ERANGE);

    kira_frac_uv_t bad_uv_neg = { .u0 = -0.1, .v0 = 0.0, .u1 = 0.5, .v1 = 1.0 };
    assert(kira_drma_ioctl_commit(&ctx, NULL, &bad_uv_neg, 1920u, 1080u,
                                  0u, &rect) == -ERANGE);

    kira_frac_uv_t bad_uv_inv = { .u0 = 0.8, .v0 = 0.0, .u1 = 0.2, .v1 = 1.0 };
    assert(kira_drma_ioctl_commit(&ctx, NULL, &bad_uv_inv, 1920u, 1080u,
                                  0u, &rect) == -ERANGE);

    kira_frac_uv_t bad_uv_nan = { .u0 = NAN, .v0 = 0.0, .u1 = 1.0, .v1 = 1.0 };
    assert(kira_drma_ioctl_commit(&ctx, NULL, &bad_uv_nan, 1920u, 1080u,
                                  0u, &rect) == -ERANGE);

    /* Unknown flags rejected with -EINVAL */
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 1080u,
                                  (1u << 20), &rect) == -EINVAL);

    assert(ctx.commit_count == 0u);
    assert(ctx.rollback_count == 12u);

    kira_drma_ioctl_close(&ctx);
    printf("[PASS] invalid_dims_uv_and_unsupported_caps_rejected\n");
}

static void test_prop_discovery_and_marshaling(void) {
    /* NULL and unopened non-mock contexts rejected cleanly */
    assert(kira_drma_ioctl_discover_props(NULL) == -EINVAL);

    kira_drma_ioctl_ctx_t unopened;
    memset(&unopened, 0, sizeof(unopened));
    unopened.drm_fd = -1;
    unopened.is_mock = false;
    assert(kira_drma_ioctl_discover_props(&unopened) == -EBADF);

    /* Mock property discovery populates all CRTC + plane property IDs */
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);
    assert(kira_drma_ioctl_discover_props(&ctx) == 0);
    assert(ctx.prop_fb_id != 0u);
    assert(ctx.prop_crtc_id != 0u);
    assert(ctx.prop_src_x != 0u && ctx.prop_src_y != 0u &&
           ctx.prop_src_w != 0u && ctx.prop_src_h != 0u);
    assert(ctx.prop_crtc_x != 0u && ctx.prop_crtc_y != 0u &&
           ctx.prop_crtc_w != 0u && ctx.prop_crtc_h != 0u);
    assert(ctx.prop_in_fence_fd != 0u);
    assert(ctx.prop_out_fence_ptr != 0u);
    assert(ctx.prop_vrr_enabled != 0u);

    /* Import FB and commit with full sync_ext (VRR + IN_FENCE_FD + OUT_FENCE_PTR) */
    uint32_t fb_id = 0u;
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_TILED,
                                         &fb_id) == 0);

    int out_fence = 123;
    kira_drma_sync_ext_t sync_ext = {
        .in_fence_fd = 7,
        .out_fence_fd_ptr = &out_fence,
        .vrr_enabled = true,
        .fb_modifier = TEST_MOD_TILED
    };
    kira_frac_drm_src_t rect;
    assert(kira_drma_ioctl_commit(&ctx, &sync_ext, NULL, 1920u, 1080u,
                                  KIRA_DRMA_NONBLOCK, &rect) == 0);

    /* CRTC (VRR_ENABLED + OUT_FENCE_PTR) + plane (FB_ID + CRTC_ID + SRC_* + CRTC_* + IN_FENCE_FD) */
    assert(ctx.last_marshaled_objs >= 1u);
    assert(ctx.last_marshaled_objs == 2u);
    assert(ctx.last_marshaled_props >= 4u);
    assert(ctx.last_marshaled_props == 13u);
    assert(out_fence == -1);

    /* Commit without sync_ext still marshals primary plane properties */
    assert(kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 1080u, 0u, &rect) == 0);
    assert(ctx.last_marshaled_objs == 1u);
    assert(ctx.last_marshaled_props >= 4u);

    kira_drma_ioctl_close(&ctx);
    printf("[PASS] prop_discovery_and_marshaling\n");
}

static void test_test_only_rollback_invariance(void) {
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);

    uint32_t fb_id = 0u;
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == 0);

    /* Establish committed baseline state */
    int base_fence = 55;
    kira_drma_sync_ext_t base_sync = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = &base_fence,
        .vrr_enabled = false,
        .fb_modifier = TEST_MOD_LINEAR
    };
    kira_frac_drm_src_t base_rect;
    assert(kira_drma_ioctl_commit(&ctx, &base_sync, NULL, 1920u, 1080u,
                                  0u, &base_rect) == 0);
    assert(ctx.commit_count == 1u);
    assert(ctx.vrr_enabled == false);
    assert(ctx.committed_fb_modifier == TEST_MOD_LINEAR);
    assert(base_fence == -1);

    /* Run TEST_ONLY with mutated VRR, modifier, cropped UV, and sentinel out_fence */
    int test_fence = 77;
    kira_drma_sync_ext_t probe_sync = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = &test_fence,
        .vrr_enabled = true,
        .fb_modifier = TEST_MOD_TILED
    };
    kira_frac_uv_t crop = { .u0 = 0.0, .v0 = 0.0, .u1 = 0.5, .v1 = 0.5 };
    kira_frac_drm_src_t probe_rect;
    assert(kira_drma_ioctl_commit(&ctx, &probe_sync, &crop, 1920u, 1080u,
                                  KIRA_DRMA_TEST_ONLY, &probe_rect) == 0);

    /* Marshaled payload must still be non-empty */
    assert(ctx.last_marshaled_objs >= 1u);
    assert(ctx.last_marshaled_props >= 4u);

    /* Committed state must be strictly invariant after TEST_ONLY */
    assert(ctx.test_only_count == 1u);
    assert(ctx.commit_count == 1u);
    assert(ctx.vrr_enabled == false);
    assert(ctx.committed_fb_modifier == TEST_MOD_LINEAR);
    assert(ctx.committed_src_rect.src_w_16_16 == KIRA_DRMA_FP16(1920u));
    assert(ctx.committed_src_rect.src_h_16_16 == KIRA_DRMA_FP16(1080u));
    assert(test_fence == 77);

    kira_drma_ioctl_close(&ctx);
    printf("[PASS] test_only_rollback_invariance\n");
}

static void test_vrr_enabled_gating(void) {
    /* 1. Non-VRR device: prop_vrr_enabled == 0, VRR commit rejected, non-VRR omits CRTC VRR prop */
    kira_drma_ioctl_ctx_t no_vrr;
    assert(kira_drma_ioctl_init_mock(&no_vrr, true, false, false) == 0);
    assert(no_vrr.prop_vrr_enabled == 0u);

    kira_drma_sync_ext_t want_vrr = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = NULL,
        .vrr_enabled = true,
        .fb_modifier = TEST_MOD_LINEAR
    };
    assert(kira_drma_ioctl_commit(&no_vrr, &want_vrr, NULL, 1920u, 1080u,
                                  0u, NULL) == -EOPNOTSUPP);
    assert(no_vrr.commit_count == 0u);
    assert(no_vrr.rollback_count == 1u);
    assert(no_vrr.vrr_enabled == false);

    kira_drma_sync_ext_t no_vrr_sync = {
        .in_fence_fd = -1,
        .out_fence_fd_ptr = NULL,
        .vrr_enabled = false,
        .fb_modifier = TEST_MOD_LINEAR
    };
    assert(kira_drma_ioctl_commit(&no_vrr, &no_vrr_sync, NULL, 1920u, 1080u,
                                  0u, NULL) == 0);
    /* Only plane object marshaled (no CRTC VRR_ENABLED or OUT_FENCE_PTR) */
    assert(no_vrr.last_marshaled_objs == 1u);
    assert(no_vrr.last_marshaled_props >= 4u);
    kira_drma_ioctl_close(&no_vrr);

    /* 2. VRR-capable device: prop_vrr_enabled != 0, CRTC VRR_ENABLED marshaled & toggled */
    kira_drma_ioctl_ctx_t with_vrr;
    assert(kira_drma_ioctl_init_mock(&with_vrr, true, true, false) == 0);
    assert(with_vrr.prop_vrr_enabled != 0u);

    assert(kira_drma_ioctl_commit(&with_vrr, &want_vrr, NULL, 1920u, 1080u,
                                  0u, NULL) == 0);
    assert(with_vrr.last_marshaled_objs == 2u);
    assert(with_vrr.last_marshaled_props >= 4u);
    assert(with_vrr.vrr_enabled == true);

    assert(kira_drma_ioctl_commit(&with_vrr, &no_vrr_sync, NULL, 1920u, 1080u,
                                  0u, NULL) == 0);
    assert(with_vrr.last_marshaled_objs == 2u);
    assert(with_vrr.vrr_enabled == false);
    kira_drma_ioctl_close(&with_vrr);

    printf("[PASS] vrr_enabled_gating\n");
}

static void test_open_rejects_regular_file_s_ischr(void) {
    const char *tmp_path = "./build/test_drm_regular_file.tmp";
    int fd = open(tmp_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    close(fd);

    kira_drma_ioctl_ctx_t ctx;
    int rc = kira_drma_ioctl_open(&ctx, tmp_path);
    assert(rc == -ENOTTY);
    assert(ctx.drm_fd == -1);
    assert(!ctx.atomic_capable);
    assert(!ctx.modifiers_capable);
    assert(ctx.last_error == -ENOTTY);

    assert(unlink(tmp_path) == 0);
    printf("[PASS] open_rejects_regular_file_s_ischr\n");
}

static void test_non_mock_non_atomic_returns_eopnotsupp(void) {
    int pipefd[2];
    assert(pipe(pipefd) == 0);

    kira_drma_ioctl_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.drm_fd = pipefd[0];
    ctx.last_out_fence_fd = -1;
    ctx.is_mock = false;
    ctx.atomic_capable = false;

    kira_frac_drm_src_t rect;
    memset(&rect, 0, sizeof(rect));
    int rc = kira_drma_ioctl_commit(&ctx, NULL, NULL, 1920u, 1080u, 0u, &rect);
    assert(rc == -EOPNOTSUPP);
    assert(ctx.commit_count == 0u);
    assert(ctx.rollback_count == 1u);
    assert(ctx.last_error == -EOPNOTSUPP);

    kira_drma_ioctl_close(&ctx);
    close(pipefd[1]);
    printf("[PASS] non_mock_non_atomic_returns_eopnotsupp\n");
}

static void test_hdr10_fp16_bpp_and_modifiers_cap(void) {
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);
    assert(ctx.modifiers_capable == true);

    uint32_t fb_id = 0u;
    /* HDR10 10-bit formats require 4 bytes/pixel */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u - 1u,
                                         TEST_FOURCC_XRGB2101010, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB2101010, TEST_MOD_LINEAR,
                                         &fb_id) == 0);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 3u,
                                         TEST_FOURCC_ARGB2101010, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_ARGB2101010, TEST_MOD_TILED,
                                         &fb_id) == 0);

    /* FP16 64-bit formats require 8 bytes/pixel */
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB16161616F, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 8u - 1u,
                                         TEST_FOURCC_ARGB16161616F, TEST_MOD_LINEAR,
                                         &fb_id) == -EINVAL);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 8u,
                                         TEST_FOURCC_XRGB16161616F, TEST_MOD_LINEAR,
                                         &fb_id) == 0);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 8u,
                                         TEST_FOURCC_ARGB16161616F, TEST_MOD_TILED,
                                         &fb_id) == 0);

    /* Modifiers capability gating */
    ctx.modifiers_capable = false;
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_TILED,
                                         &fb_id) == -EOPNOTSUPP);
    assert(kira_drma_ioctl_import_dmabuf(&ctx, 5, 1920u, 1080u, 1920u * 4u,
                                         TEST_FOURCC_XRGB8888, TEST_MOD_LINEAR,
                                         &fb_id) == 0);

    kira_drma_ioctl_close(&ctx);
    assert(ctx.modifiers_capable == false);
    printf("[PASS] hdr10_fp16_bpp_and_modifiers_cap\n");
}

static void test_wait_flip_eintr_monotonic_deadline(void) {
    kira_drma_ioctl_ctx_t ctx;
    assert(kira_drma_ioctl_init_mock(&ctx, true, true, true) == 0);

    int pipefd[2];
    assert(pipe(pipefd) == 0);

    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = test_sigusr1_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so poll() returns EINTR */
    g_eintr_sig_count = 0;
    assert(sigaction(SIGUSR1, &sa, &old_sa) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct timespec slp = { .tv_sec = 0, .tv_nsec = 12000000L }; /* 12ms */
        nanosleep(&slp, NULL);
        kill(getppid(), SIGUSR1);
        nanosleep(&slp, NULL);
        kill(getppid(), SIGUSR1);
        _exit(0);
    }

    struct timespec t0, t1;
    assert(clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
    int rc = kira_drma_ioctl_wait_flip(&ctx, pipefd[0], 45u);
    assert(clock_gettime(CLOCK_MONOTONIC, &t1) == 0);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    assert(sigaction(SIGUSR1, &old_sa, NULL) == 0);

    int64_t elapsed_ms = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000LL +
                         (int64_t)(t1.tv_nsec - t0.tv_nsec) / 1000000LL;
    assert(rc == -ETIMEDOUT);
    assert(g_eintr_sig_count >= 1);
    assert(elapsed_ms >= 35LL && elapsed_ms < 400LL);

    close(pipefd[0]);
    close(pipefd[1]);
    kira_drma_ioctl_close(&ctx);
    printf("[PASS] wait_flip_eintr_monotonic_deadline\n");
}

static void test_async_policy_three_condition_gating(void) {
    /* NULL safety */
    kira_drma_async_policy_init(NULL);
    assert(!kira_drma_can_async_flip(NULL));
    kira_drma_record_flip_result(NULL, -EINVAL);
    kira_drma_reset_async_backoff(NULL);

    kira_drma_async_policy_t pol;
    kira_drma_async_policy_init(&pol);
    assert(pol.hint == KIRA_DRMA_TEARING_VSYNC);
    assert(!pol.in_formats_async_ok);
    assert(!pol.fullscreen_direct_scanout);
    assert(!pol.async_einval_backoff);
    assert(pol.einval_count == 0u);
    assert(!kira_drma_can_async_flip(&pol));

    /* Exhaustively test all 8 combinations of the 3 required conditions */
    for (unsigned mask = 0u; mask < 8u; mask++) {
        kira_drma_async_policy_init(&pol);
        pol.hint = ((mask & 1u) != 0u) ? KIRA_DRMA_TEARING_ASYNC
                                       : KIRA_DRMA_TEARING_VSYNC;
        pol.in_formats_async_ok = ((mask & 2u) != 0u);
        pol.fullscreen_direct_scanout = ((mask & 4u) != 0u);

        bool expected = (mask == 7u);
        assert(kira_drma_can_async_flip(&pol) == expected);
    }

    printf("[PASS] async_policy_three_condition_gating\n");
}

static void test_async_policy_einval_backoff_and_reset(void) {
    kira_drma_async_policy_t pol;
    kira_drma_async_policy_init(&pol);
    pol.hint = KIRA_DRMA_TEARING_ASYNC;
    pol.in_formats_async_ok = true;
    pol.fullscreen_direct_scanout = true;
    assert(kira_drma_can_async_flip(&pol));

    /* Non-EINVAL outcomes must not latch VSync backoff */
    kira_drma_record_flip_result(&pol, 0);
    kira_drma_record_flip_result(&pol, -EBUSY);
    kira_drma_record_flip_result(&pol, -EAGAIN);
    kira_drma_record_flip_result(&pol, -EOPNOTSUPP);
    assert(!pol.async_einval_backoff);
    assert(pol.einval_count == 0u);
    assert(kira_drma_can_async_flip(&pol));

    /* -EINVAL immediately latches VSync backoff and increments einval_count */
    kira_drma_record_flip_result(&pol, -EINVAL);
    assert(pol.async_einval_backoff);
    assert(pol.einval_count == 1u);
    assert(!kira_drma_can_async_flip(&pol));

    /* Repeated -EINVAL keeps backoff latched and increments counter */
    kira_drma_record_flip_result(&pol, -EINVAL);
    assert(pol.async_einval_backoff);
    assert(pol.einval_count == 2u);
    assert(!kira_drma_can_async_flip(&pol));

    /* Reset (e.g., mode-set / output reconfigure) clears backoff */
    kira_drma_reset_async_backoff(&pol);
    assert(!pol.async_einval_backoff);
    assert(pol.einval_count == 2u);
    assert(kira_drma_can_async_flip(&pol));

    /* Dropping any required condition after reset still blocks async flip */
    pol.fullscreen_direct_scanout = false;
    assert(!kira_drma_can_async_flip(&pol));

    printf("[PASS] async_policy_einval_backoff_and_reset\n");
}

int main(void) {
    test_headless_open_fallback();
    test_dmabuf_import_validation();
    test_test_only_rollback();
    test_async_vrr_fence_and_uv_mapping();
    test_invalid_dims_uv_and_unsupported_caps_rejected();
    test_prop_discovery_and_marshaling();
    test_test_only_rollback_invariance();
    test_vrr_enabled_gating();
    test_open_rejects_regular_file_s_ischr();
    test_non_mock_non_atomic_returns_eopnotsupp();
    test_hdr10_fp16_bpp_and_modifiers_cap();
    test_wait_flip_eintr_monotonic_deadline();
    test_async_policy_three_condition_gating();
    test_async_policy_einval_backoff_and_reset();
    printf("ALL test_drm_atomic_ioctl TESTS PASSED (14/14)\n");
    return 0;
}
