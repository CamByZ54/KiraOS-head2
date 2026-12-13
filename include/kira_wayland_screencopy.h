#ifndef KIRA_WAYLAND_SCREENCOPY_H
#define KIRA_WAYLAND_SCREENCOPY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_crypto.h"
#include "kira_wl_fifo_lock.h"

/*
 * KiraOS v3.2.0 Wayland zwlr_screencopy_manager_v1 &
 * Wave 29 M2 ext-image-copy-capture-v1
 * Screen Capture, Privacy-Masked Region Blitter, and
 * SO_PEERPIDFD 256-bit HMAC-SHA256 Consent & Lock-Screen Auto-Revoke
 *
 * Pure ISO C11, 100% self-contained, zero external dependencies.
 * All public symbols are prefixed with kira_scrcpy_ / KIRA_SCRCPY_ or
 * kira_ext_capture_ / KIRA_EXT_CAPTURE_.
 *
 * Implements:
 *   - zwlr_screencopy_manager_v1 (v3) & zwlr_screencopy_frame_v1 protocol state
 *     machine: capture_output, capture_output_region, buffer announcement,
 *     copy / copy_with_damage, Y_INVERT flags, and ready timestamp delivery.
 *   - Full-output and sub-region ARGB32 framebuffer blitter
 *     (kira_scrcpy_capture_region) with strict 64-bit overflow-safe bounds
 *     clipping, optional Y_INVERT vertical flip, and custom destination stride.
 *   - Privacy-mask redaction (kira_scrcpy_apply_privacy_masks) that redacts
 *     any intersection with protected surfaces (password managers, DRM video,
 *     incognito windows) using solid mask color 0xFF0B0E14, respecting both
 *     sub-region offsets and Y_INVERT scanline ordering.
 *   - ext-image-copy-capture-v1 session consent bound to SO_PEERPIDFD inode
 *     with 256-bit HMAC-SHA256 verification and fail-closed lock-screen
 *     auto-revocation.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol metadata */
#define KIRA_SCRCPY_MANAGER_INTERFACE     "zwlr_screencopy_manager_v1"
#define KIRA_SCRCPY_FRAME_INTERFACE       "zwlr_screencopy_frame_v1"
#define KIRA_SCRCPY_PROTOCOL_VERSION      3U

#define KIRA_EXT_CAPTURE_MANAGER_INTERFACE "ext_image_copy_capture_manager_v1"
#define KIRA_EXT_CAPTURE_SESSION_INTERFACE "ext_image_copy_capture_session_v1"
#define KIRA_EXT_CAPTURE_PROTOCOL_VERSION  1U
#define KIRA_EXT_CAPTURE_KEY_LEN           KIRA_SHA256_DIGEST_SIZE
#define KIRA_EXT_CAPTURE_HMAC_LEN          KIRA_SHA256_DIGEST_SIZE

/* Pixel & redaction constants */
#define KIRA_SCRCPY_BPP_ARGB32            4U
#define KIRA_SCRCPY_PRIVACY_MASK_COLOR    0xFF0B0E14U

/* Manager capacity limits */
#define KIRA_SCRCPY_MAX_OUTPUTS           8U
#define KIRA_SCRCPY_MAX_PRIVACY_RECTS     64U

/* zwlr_screencopy_frame_v1::flags bitmask */
#define KIRA_SCRCPY_FLAG_NONE             0U
#define KIRA_SCRCPY_FLAG_Y_INVERT         (1U << 0)

/* Supported Wayland wl_shm pixel formats */
typedef enum {
    KIRA_SCRCPY_FORMAT_ARGB8888 = 0x00000000U,
    KIRA_SCRCPY_FORMAT_XRGB8888 = 0x00000001U
} kira_scrcpy_format_t;

/* Status codes */
typedef enum {
    KIRA_SCRCPY_OK                 =  0,
    KIRA_SCRCPY_ERR_INVALID_ARG    = -1,
    KIRA_SCRCPY_ERR_EMPTY_REGION   = -2,
    KIRA_SCRCPY_ERR_STRIDE_TOO_SMALL = -3,
    KIRA_SCRCPY_ERR_BUFFER_TOO_SMALL = -4,
    KIRA_SCRCPY_ERR_OVERFLOW       = -5,
    KIRA_SCRCPY_ERR_STATE          = -6,
    KIRA_SCRCPY_ERR_NOT_FOUND      = -7,
    KIRA_SCRCPY_ERR_FULL           = -8,
    KIRA_SCRCPY_ERR_FORMAT         = -9
} kira_scrcpy_status_t;

/* zwlr_screencopy_frame_v1 lifecycle states */
typedef enum {
    KIRA_SCRCPY_STATE_IDLE             = 0,
    KIRA_SCRCPY_STATE_BUFFER_ANNOUNCED = 1,
    KIRA_SCRCPY_STATE_COPY_PENDING     = 2,
    KIRA_SCRCPY_STATE_READY            = 3,
    KIRA_SCRCPY_STATE_FAILED           = 4
} kira_scrcpy_frame_state_t;

/* Protected surface categories for privacy redaction */
typedef enum {
    KIRA_SCRCPY_PRIVACY_GENERIC          = 0,
    KIRA_SCRCPY_PRIVACY_PASSWORD_MANAGER = 1,
    KIRA_SCRCPY_PRIVACY_DRM_VIDEO        = 2,
    KIRA_SCRCPY_PRIVACY_INCOGNITO        = 3
} kira_scrcpy_privacy_kind_t;

/* 2D signed rectangle in output coordinate space */
typedef struct kira_scrcpy_rect {
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
} kira_scrcpy_rect_t;

/* Protected surface rectangle with metadata */
typedef struct kira_scrcpy_privacy_rect {
    kira_scrcpy_rect_t         bounds;
    kira_scrcpy_privacy_kind_t kind;
    uint32_t                   surface_id;
} kira_scrcpy_privacy_rect_t;

/* Source output ARGB32 framebuffer descriptor */
typedef struct kira_scrcpy_output {
    uint32_t             output_id;
    uint32_t             width;
    uint32_t             height;
    uint32_t             stride;   /* bytes per row (>= width * 4) */
    kira_scrcpy_format_t format;
    const uint8_t       *pixels;   /* read-only ARGB32/XRGB32 backing store */
    size_t               buffer_size;
    bool                 active;
} kira_scrcpy_output_t;

/* Destination capture buffer view */
typedef struct kira_scrcpy_capture_buffer {
    uint8_t             *pixels;
    size_t               buffer_size;
    uint32_t             width;
    uint32_t             height;
    uint32_t             stride;   /* bytes per row (>= width * 4) */
    kira_scrcpy_format_t format;
    uint32_t             flags;    /* KIRA_SCRCPY_FLAG_* */
    kira_scrcpy_rect_t   captured_rect; /* clipped output-space rect */
} kira_scrcpy_capture_buffer_t;

/* Redaction telemetry */
typedef struct kira_scrcpy_mask_stats {
    uint32_t masks_evaluated;
    uint32_t masks_applied;
    uint64_t pixels_redacted;
} kira_scrcpy_mask_stats_t;

/* zwlr_screencopy_frame_v1 instance */
typedef struct kira_scrcpy_frame {
    uint32_t                  frame_id;
    uint32_t                  output_id;
    bool                      overlay_cursor;
    bool                      with_damage;
    kira_scrcpy_frame_state_t state;
    kira_scrcpy_format_t      format;
    kira_scrcpy_rect_t        region;      /* clipped output-space region */
    uint32_t                  min_stride;  /* width * 4 */
    uint32_t                  flags;       /* KIRA_SCRCPY_FLAG_* */
    kira_scrcpy_rect_t        damage;      /* frame-local damage rect */
    uint32_t                  tv_sec_hi;   /* Wayland ready event timestamp */
    uint32_t                  tv_sec_lo;
    uint32_t                  tv_nsec;
    kira_scrcpy_mask_stats_t  mask_stats;
} kira_scrcpy_frame_t;

/* zwlr_screencopy_manager_v1 compositor instance */
typedef struct kira_scrcpy_manager {
    kira_scrcpy_output_t       outputs[KIRA_SCRCPY_MAX_OUTPUTS];
    size_t                     output_count;
    kira_scrcpy_privacy_rect_t privacy_rects[KIRA_SCRCPY_MAX_PRIVACY_RECTS];
    size_t                     privacy_count;
    uint32_t                   next_frame_id;
    uint64_t                   total_captures;
    uint64_t                   total_redacted_pixels;
} kira_scrcpy_manager_t;

/* Status & geometry helpers */
const char *kira_scrcpy_status_str(kira_scrcpy_status_t status);

/*
 * Clips `requested` strictly against [0, output_width) x [0, output_height).
 * Returns true and writes the positive-area clipped rect to `out_clipped` if
 * the intersection is non-empty; returns false otherwise.
 */
bool kira_scrcpy_clip_rect(const kira_scrcpy_rect_t *requested,
                           uint32_t output_width,
                           uint32_t output_height,
                           kira_scrcpy_rect_t *out_clipped);

/*
 * Captures a full-output (when `region == NULL`) or sub-region ARGB32
 * framebuffer slice from `output` into `dst_pixels`.
 *
 * - Strictly clips `region` against the output dimensions.
 * - Supports custom destination stride `dst_stride` (>= clipped_w * 4).
 * - When `flags & KIRA_SCRCPY_FLAG_Y_INVERT` is set, vertically flips rows.
 * - If `out_buf` is non-NULL, populates it with the captured dimensions,
 *   clipped output-space rect, stride, format, and flags for subsequent
 *   privacy-mask redaction.
 */
kira_scrcpy_status_t kira_scrcpy_capture_region(
    const kira_scrcpy_output_t *output,
    const kira_scrcpy_rect_t *region,
    uint8_t *dst_pixels,
    size_t dst_size,
    uint32_t dst_stride,
    uint32_t flags,
    kira_scrcpy_capture_buffer_t *out_buf);

/*
 * Redacts every protected surface rectangle in `masks[0..mask_count-1]`
 * (specified in output coordinates) that intersects `capture->captured_rect`,
 * filling the intersecting pixels inside `capture->pixels` with solid
 * KIRA_SCRCPY_PRIVACY_MASK_COLOR (0xFF0B0E14).
 *
 * Correctly accounts for sub-region origin offset, custom destination stride,
 * and KIRA_SCRCPY_FLAG_Y_INVERT vertical flip so sensitive content never leaks.
 */
kira_scrcpy_status_t kira_scrcpy_apply_privacy_masks(
    kira_scrcpy_capture_buffer_t *capture,
    const kira_scrcpy_privacy_rect_t *masks,
    size_t mask_count,
    kira_scrcpy_mask_stats_t *out_stats);

/* zwlr_screencopy_manager_v1 lifecycle & registry */
kira_scrcpy_status_t kira_scrcpy_manager_init(kira_scrcpy_manager_t *mgr);

kira_scrcpy_status_t kira_scrcpy_manager_register_output(
    kira_scrcpy_manager_t *mgr,
    const kira_scrcpy_output_t *output);

kira_scrcpy_status_t kira_scrcpy_manager_add_privacy_rect(
    kira_scrcpy_manager_t *mgr,
    const kira_scrcpy_privacy_rect_t *rect);

kira_scrcpy_status_t kira_scrcpy_manager_clear_privacy_rects(
    kira_scrcpy_manager_t *mgr);

/* zwlr_screencopy_manager_v1 requests */
kira_scrcpy_status_t kira_scrcpy_manager_capture_output(
    kira_scrcpy_manager_t *mgr,
    uint32_t output_id,
    bool overlay_cursor,
    kira_scrcpy_frame_t *out_frame);

kira_scrcpy_status_t kira_scrcpy_manager_capture_output_region(
    kira_scrcpy_manager_t *mgr,
    uint32_t output_id,
    bool overlay_cursor,
    const kira_scrcpy_rect_t *region,
    kira_scrcpy_frame_t *out_frame);

/*
 * zwlr_screencopy_frame_v1::copy / copy_with_damage
 *
 * Executes the pixel blit into `dst_pixels` (with custom `dst_stride` and
 * optional `KIRA_SCRCPY_FLAG_Y_INVERT`), automatically enforces all privacy
 * masks registered on `mgr`, records the Wayland ready timestamp, and
 * transitions `frame->state` to KIRA_SCRCPY_STATE_READY (or FAILED on error).
 */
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
    kira_scrcpy_capture_buffer_t *out_buf);

/* =========================================================================
 * Wave 29 M2: ext-image-copy-capture-v1
 * SO_PEERPIDFD 256-bit HMAC-SHA256 Consent & Lock-Screen Auto-Revoke
 * ========================================================================= */

typedef struct kira_ext_capture_session {
    uint32_t source_id;
    uint32_t toplevel_id;
    int      peer_pidfd;
    uint64_t peer_pidfd_ino;
    uint64_t session_epoch;
    uint64_t exp_mono_ms;
    uint8_t  consent_hmac[32];
    bool     active;
} kira_ext_capture_session_t;

/*
 * Signs an ext-image-copy-capture-v1 session using RFC 2104 HMAC-SHA256 over
 * canonical big-endian:
 *   source_id || toplevel_id || peer_pidfd_ino || session_epoch || exp_mono_ms
 * Stores the 256-bit tag in `sess->consent_hmac` and marks `sess->active = true`.
 * Returns 0 on success, -EINVAL on invalid arguments.
 */
int kira_ext_capture_sign(const uint8_t k_comp[32],
                          kira_ext_capture_session_t *sess);

/*
 * Authorizes an ext-image-copy-capture-v1 session prior to frame capture.
 * Rejects with -EACCES and immediately revokes `sess->active = false` if:
 *   - `slock == NULL || slock->state != KIRA_SLOCK_UNLOCKED` (lock-screen auto-revoke)
 *   - `!sess->active` (already revoked)
 *   - `now_ms >= sess->exp_mono_ms` (expired monotonic consent token)
 *   - constant-time `kira_hmac_sha256_verify` fails (forged or tampered token)
 * Returns 0 if authorized, -EINVAL on NULL key/session, or -EACCES on denial.
 */
int kira_ext_capture_authorize(const uint8_t k_comp[32],
                               kira_ext_capture_session_t *sess,
                               const kira_slock_ctx_t *slock,
                               uint64_t now_ms);

/*
 * Built-in Wave 29 M2 self-test covering valid HMAC auth, forged HMAC,
 * tampered metadata, token expiry, and lock-screen auto-revocation.
 * Returns 0 on pass, negative error code on failure.
 */
int kira_ext_capture_w29_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_SCREENCOPY_H */
