#ifndef KIRA_DRM_ATOMIC_IOCTL_H
#define KIRA_DRM_ATOMIC_IOCTL_H

#include "kira_drm_atomic.h"
#include "kira_wayland_frac.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha — RFC-W13/W14/W18 Linux-Native DRM Atomic KMS Ioctl Backend
 *
 * Pure C11, self-contained Linux UAPI DRM/KMS ioctl backend with property
 * discovery, non-empty atomic property marshaling, graceful software/non-atomic
 * fallback, and deterministic mock mode for headless CI.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DRMA_IOCTL_DEFAULT_DEV   "/dev/dri/card0"
#define KIRA_DRMA_IOCTL_MAX_DIM       16384u
#define KIRA_DRMA_IOCTL_MAX_FB_BYTES  (512ULL * 1024ULL * 1024ULL)

/* Linux-native DRM Atomic KMS ioctl backend context */
typedef struct {
    int                 drm_fd;
    bool                atomic_capable;
    bool                vrr_capable;
    bool                async_flip_capable;
    bool                modifiers_capable;
    uint32_t            active_crtc_id;
    uint32_t            active_plane_id;
    int                 last_out_fence_fd;
    uint64_t            commit_count;
    uint64_t            test_only_count;
    uint64_t            rollback_count;

    /* Committed pipeline state (unmodified on TEST_ONLY or failed validation) */
    bool                is_mock;
    bool                vrr_enabled;
    uint64_t            committed_fb_modifier;
    uint32_t            last_fb_id;
    uint32_t            next_mock_fb_id;
    uint64_t            async_flip_count;
    kira_frac_drm_src_t committed_src_rect;
    int                 last_error;

    /* Discovered atomic KMS property IDs (0 if unavailable/undiscovered) */
    uint32_t            prop_fb_id;
    uint32_t            prop_crtc_id;
    uint32_t            prop_src_x;
    uint32_t            prop_src_y;
    uint32_t            prop_src_w;
    uint32_t            prop_src_h;
    uint32_t            prop_crtc_x;
    uint32_t            prop_crtc_y;
    uint32_t            prop_crtc_w;
    uint32_t            prop_crtc_h;
    uint32_t            prop_in_fence_fd;
    uint32_t            prop_out_fence_ptr;
    uint32_t            prop_vrr_enabled;

    /* Last marshaled atomic ioctl payload counts (for inspection/testing) */
    uint32_t            last_marshaled_objs;
    uint32_t            last_marshaled_props;
} kira_drma_ioctl_ctx_t;

/*
 * Opens a Linux DRM device node (default "/dev/dri/card0" if dev_path is NULL
 * or empty) with O_RDWR | O_CLOEXEC | O_NOFOLLOW, verifies S_ISCHR via fstat(),
 * negotiates atomic/VRR/async-flip/ADDFB2-modifiers capabilities, and discovers
 * KMS property IDs. Returns 0 on success or negative errno cleanly on
 * headless/container hosts or non-character device paths.
 */
int kira_drma_ioctl_open(kira_drma_ioctl_ctx_t *ctx, const char *dev_path);

/*
 * Discovers the primary plane ID, VRR capability, and atomic KMS property IDs
 * (FB_ID, CRTC_ID, SRC_X/Y/W/H, CRTC_X/Y/W/H, IN_FENCE_FD, OUT_FENCE_PTR,
 * VRR_ENABLED) via DRM/KMS ioctls, or deterministic mock IDs in mock mode.
 * Called automatically by kira_drma_ioctl_open() and kira_drma_ioctl_init_mock().
 */
int kira_drma_ioctl_discover_props(kira_drma_ioctl_ctx_t *ctx);

/*
 * Initializes a deterministic mock DRM atomic context without requiring
 * hardware device nodes, for unit testing and headless verification.
 */
int kira_drma_ioctl_init_mock(kira_drma_ioctl_ctx_t *ctx,
                              bool atomic_capable,
                              bool vrr_capable,
                              bool async_flip_capable);

/*
 * Imports a DMA-BUF file descriptor as a DRM framebuffer via PRIME + ADDFB2
 * (or deterministic mock ID assignment in mock mode), validating fd,
 * dimensions, stride, fourcc, and multiplication overflow.
 */
int kira_drma_ioctl_import_dmabuf(kira_drma_ioctl_ctx_t *ctx,
                                  int dmabuf_fd,
                                  uint32_t width,
                                  uint32_t height,
                                  uint32_t stride,
                                  uint32_t fourcc,
                                  uint64_t fb_modifier,
                                  uint32_t *out_fb_id);

/*
 * Validates and commits an atomic KMS update with optional explicit sync / VRR
 * / modifier extension and wp_viewporter normalized UV -> 16.16 DRM source rect
 * conversion. Marshals discovered CRTC and primary plane properties into
 * DRM_IOCTL_MODE_ATOMIC and guarantees committed state is not mutated on
 * KIRA_DRMA_TEST_ONLY or on any validation/ioctl failure.
 */
int kira_drma_ioctl_commit(kira_drma_ioctl_ctx_t *ctx,
                           const kira_drma_sync_ext_t *sync_ext,
                           const kira_frac_uv_t *uv,
                           uint32_t buf_w,
                           uint32_t buf_h,
                           uint32_t flags,
                           kira_frac_drm_src_t *out_src_rect);

/*
 * Waits for an explicit out-fence fd to signal using poll(2) with a
 * CLOCK_MONOTONIC deadline loop on EINTR up to timeout_ms.
 * Passing out_fence_fd == -1 returns 0 immediately (no fence to wait on).
 * Returns 0 on signal, -ETIMEDOUT on timeout, or negative errno on error.
 */
int kira_drma_ioctl_wait_flip(kira_drma_ioctl_ctx_t *ctx,
                              int out_fence_fd,
                              uint32_t timeout_ms);

/*
 * Closes any open DRM and out-fence file descriptors and resets context state.
 */
void kira_drma_ioctl_close(kira_drma_ioctl_ctx_t *ctx);

/*
 * RFC-W26-T2 (Q6b): wp_tearing_control_v1 presentation hint & -EINVAL VSync backoff
 */
typedef enum {
    KIRA_DRMA_TEARING_VSYNC = 0,
    KIRA_DRMA_TEARING_ASYNC = 1
} kira_drma_tearing_hint_t;

typedef struct {
    kira_drma_tearing_hint_t hint;
    bool                     in_formats_async_ok;
    bool                     fullscreen_direct_scanout;
    bool                     async_einval_backoff;
    uint32_t                 einval_count;
} kira_drma_async_policy_t;

/* Initializes an async page-flip policy to safe VSync defaults. */
void kira_drma_async_policy_init(kira_drma_async_policy_t *p);

/*
 * Returns true ONLY iff wp_tearing_control_v1 requests async presentation,
 * IN_FORMATS_ASYNC permits the format/modifier, fullscreen direct scanout is
 * active, and -EINVAL VSync backoff has not been latched.
 */
bool kira_drma_can_async_flip(const kira_drma_async_policy_t *p);

/*
 * Records a page-flip commit result; on -EINVAL, latches async_einval_backoff
 * and increments einval_count to force safe VSync fallback.
 */
void kira_drma_record_flip_result(kira_drma_async_policy_t *p, int rc);

/* Clears the latched -EINVAL backoff (e.g., on mode-set / output reconfigure). */
void kira_drma_reset_async_backoff(kira_drma_async_policy_t *p);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DRM_ATOMIC_IOCTL_H */
