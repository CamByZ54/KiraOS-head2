#ifndef KIRA_IOS_UIKIT_BRIDGE_H
#define KIRA_IOS_UIKIT_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Clean-Room iOS UIKit CAMetalLayer DMA-BUF & UITouch -> Wayland Bridge
 *
 * Pure C11, zero heap allocations, 0 B BSS, no external dependencies beyond libc.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum supported CAMetalLayer / Wayland surface dimension (pixels) */
#define KIRA_CAMETAL_MIN_DIM           1U
#define KIRA_CAMETAL_MAX_DIM           8192U

/* Supported adaptive frame-pacing refresh bounds (10-120 Hz) */
#define KIRA_UIKIT_MIN_REFRESH_HZ      10U
#define KIRA_UIKIT_MAX_REFRESH_HZ      120U

/* Supported UIKit @1x/@2x/@3x backing scale factors */
#define KIRA_UIKIT_SCALE_1X            1U
#define KIRA_UIKIT_SCALE_2X            2U
#define KIRA_UIKIT_SCALE_3X            3U

/* Maximum simultaneous UITouch slot index (0..9) */
#define KIRA_UITOUCH_MAX_ID            9U
#define KIRA_UITOUCH_BATCH_MAX         (KIRA_UITOUCH_MAX_ID + 1U)
#define KIRA_WL_TOUCH_BATCH_CAP        (KIRA_UITOUCH_BATCH_MAX + 1U)

/* Little-endian 32-bit DRM FourCC constructor */
#define KIRA_CAMETAL_FOURCC(a, b, c, d)                                       \
    ((uint32_t)(uint8_t)(a) |                                                 \
     ((uint32_t)(uint8_t)(b) << 8) |                                          \
     ((uint32_t)(uint8_t)(c) << 16) |                                         \
     ((uint32_t)(uint8_t)(d) << 24))

/* Supported DRM FourCC pixel formats for CAMetalLayer DMA-BUF scanout */
#define KIRA_CAMETAL_FOURCC_ARGB8888   KIRA_CAMETAL_FOURCC('A', 'R', '2', '4')
#define KIRA_CAMETAL_FOURCC_XRGB8888   KIRA_CAMETAL_FOURCC('X', 'R', '2', '4')
#define KIRA_CAMETAL_FOURCC_ABGR8888   KIRA_CAMETAL_FOURCC('A', 'B', '2', '4')

/* Wayland wl_touch event opcodes (matching wayland.xml wl_touch interface) */
#define KIRA_WL_TOUCH_DOWN             0U
#define KIRA_WL_TOUCH_UP               1U
#define KIRA_WL_TOUCH_MOTION           2U
#define KIRA_WL_TOUCH_FRAME            3U
#define KIRA_WL_TOUCH_CANCEL           4U

#ifndef WL_TOUCH_DOWN
#define WL_TOUCH_DOWN                  KIRA_WL_TOUCH_DOWN
#endif
#ifndef WL_TOUCH_UP
#define WL_TOUCH_UP                    KIRA_WL_TOUCH_UP
#endif
#ifndef WL_TOUCH_MOTION
#define WL_TOUCH_MOTION                KIRA_WL_TOUCH_MOTION
#endif
#ifndef WL_TOUCH_FRAME
#define WL_TOUCH_FRAME                 KIRA_WL_TOUCH_FRAME
#endif
#ifndef WL_TOUCH_CANCEL
#define WL_TOUCH_CANCEL                KIRA_WL_TOUCH_CANCEL
#endif

/* CAMetalLayer DMA-BUF backing surface descriptor */
typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t drm_fourcc;
    int      dmabuf_fd;
    uint64_t present_count;
    bool     opaque;
    uint32_t sdr_nits;
} kira_cametal_surface_t;

/* Clean-room UIKit UITouchPhase enumeration */
typedef enum {
    KIRA_UITOUCH_PHASE_BEGAN      = 0,
    KIRA_UITOUCH_PHASE_MOVED      = 1,
    KIRA_UITOUCH_PHASE_STATIONARY = 2,
    KIRA_UITOUCH_PHASE_ENDED      = 3,
    KIRA_UITOUCH_PHASE_CANCELLED  = 4
} kira_uitouch_phase_t;

/* Clean-room UIKit UITouch event (Q16.16 fixed-point coordinates & pressure) */
typedef struct {
    uint32_t             touch_id;
    int32_t              x_q16;
    int32_t              y_q16;
    uint32_t             pressure_q16;
    kira_uitouch_phase_t phase;
    uint32_t             timestamp_ms;
} kira_uitouch_event_t;

/* Translated Wayland wl_touch message (wl_fixed_t 24.8 coordinates) */
typedef struct {
    uint32_t wl_opcode;
    int32_t  id;
    int32_t  x_fixed24_8;
    int32_t  y_fixed24_8;
    uint32_t time_ms;
} kira_wl_touch_msg_t;

/* UIKit view geometry and adaptive frame-pacing descriptor */
typedef struct {
    double   origin_x;
    double   origin_y;
    double   width;
    double   height;
    uint32_t min_refresh_hz;
    uint32_t max_refresh_hz;
    uint32_t preferred_refresh_hz;
} kira_uikit_view_desc_t;

/* Clamped integer-pixel / Q16.16 view geometry and frame period */
typedef struct {
    int32_t  origin_x_q16;
    int32_t  origin_y_q16;
    uint32_t width_px;
    uint32_t height_px;
    uint32_t refresh_hz;
    uint64_t frame_period_ns;
} kira_uikit_resolved_view_t;

/* Batched wl_touch messages terminated with a single KIRA_WL_TOUCH_FRAME */
typedef struct {
    kira_wl_touch_msg_t msgs[KIRA_WL_TOUCH_BATCH_CAP];
    uint32_t            count;
    uint32_t            scale_factor;
} kira_wl_touch_batch_t;

/* CoreGraphics / Wayland surface dirty rectangle (pixel coordinates) */
typedef struct {
    uint32_t x;
    uint32_t y;
    uint32_t width;
    uint32_t height;
} kira_cg_rect_t;

/* CoreGraphics / software-blit backing surface descriptor */
typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t stride_bytes;
    uint32_t bpp;
} kira_cg_surface_t;

/*
 * Validate a CAMetalLayer DMA-BUF surface descriptor.
 * Checks dimensions (1..8192), overflow-safe stride >= width * 4 and buffer
 * size bounds, supported DRM FourCC (ARGB8888/XRGB8888/ABGR8888), and valid
 * dma-buf file descriptor (>= 0).
 * Returns 0 on success or a negative errno value (-EINVAL, -EOVERFLOW, -EBADF).
 */
int kira_cametal_validate_surface(const kira_cametal_surface_t *s);

/*
 * Translate a UIKit UITouch event into a Wayland wl_touch wire message.
 * Validates inputs, clamps coordinates to [0, surface_w] x [0, surface_h],
 * converts Q16.16 coordinates to Wayland wl_fixed_t (24.8), and maps phase
 * to WL_TOUCH_DOWN / WL_TOUCH_MOTION / WL_TOUCH_UP / WL_TOUCH_CANCEL.
 * Returns 0 on success or a negative errno value (-EINVAL).
 */
int kira_uikit_translate_touch(const kira_uitouch_event_t *in,
                               uint32_t surface_w,
                               uint32_t surface_h,
                               kira_wl_touch_msg_t *out);

/*
 * Validate adaptive frame-pacing bounds within 10-120 Hz and compute the
 * corresponding frame period in nanoseconds.
 * Returns 0 on success or -EINVAL on invalid arguments/bounds.
 */
int kira_uikit_validate_frame_pacing(uint32_t min_hz,
                                     uint32_t max_hz,
                                     uint32_t preferred_hz,
                                     uint64_t *out_period_ns);

/*
 * Validate and clamp a UIKit view descriptor against surface_w x surface_h,
 * resolving Q16.16 origins, clamped pixel extents, and 10-120 Hz frame pacing.
 * Zeroes *out on any error.
 * Returns 0 on success or -EINVAL on invalid arguments/geometry/refresh.
 */
int kira_uikit_validate_view_desc(const kira_uikit_view_desc_t *desc,
                                  uint32_t surface_w,
                                  uint32_t surface_h,
                                  kira_uikit_resolved_view_t *out);

/*
 * Batch 1..KIRA_UITOUCH_BATCH_MAX UIKit UITouch events into Wayland wl_touch
 * messages scaled by @1x/@2x/@3x (scale_factor in {1, 2, 3}), clamped to
 * [0, surface_w] x [0, surface_h], and terminated with KIRA_WL_TOUCH_FRAME.
 * Zeroes *out_batch on any error.
 * Returns 0 on success or -EINVAL on invalid arguments/scale/count.
 */
int kira_uikit_batch_touch_frame(const kira_uitouch_event_t *events,
                                 uint32_t event_count,
                                 uint32_t scale_factor,
                                 uint32_t surface_w,
                                 uint32_t surface_h,
                                 uint32_t frame_time_ms,
                                 kira_wl_touch_batch_t *out_batch);

/*
 * Validate a dirty rectangle against a CoreGraphics backing surface and clamp
 * its extent to surface bounds. Rejects zero-area or out-of-range origins.
 * Returns 0 on success or a negative errno value (-EINVAL, -EOVERFLOW, -ERANGE).
 */
int kira_cg_validate_dirty_rect(const kira_cg_surface_t *surf,
                                const kira_cg_rect_t *rect,
                                kira_cg_rect_t *out_clamped);

/*
 * Compute overflow-safe clipped source and destination rectangles plus row
 * byte count for blitting dirty_rect from src to (dst_x, dst_y) on dst.
 * Returns 0 on success or a negative errno value (-EINVAL, -EOVERFLOW, -ERANGE).
 */
int kira_cg_compute_blit_bounds(const kira_cg_surface_t *src,
                                const kira_cg_surface_t *dst,
                                const kira_cg_rect_t *dirty,
                                uint32_t dst_x,
                                uint32_t dst_y,
                                kira_cg_rect_t *out_src_rect,
                                kira_cg_rect_t *out_dst_rect,
                                size_t *out_row_bytes);

/*
 * Execute built-in self-test covering surface validation, touch translation,
 * view descriptor & frame pacing validation, @1x/@2x/@3x touch-frame batching,
 * and dirty-rect blitting bounds.
 * Returns 0 on pass, negative error code on failure.
 */
int kira_ios_uikit_bridge_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IOS_UIKIT_BRIDGE_H */
