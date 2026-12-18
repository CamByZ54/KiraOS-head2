#ifndef KIRA_IOS_UIKIT_BRIDGE_H
#define KIRA_IOS_UIKIT_BRIDGE_H

#include "kira_hugepage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Clean-Room iOS UIKit CAMetalLayer DMA-BUF & UITouch -> Wayland Bridge
 *
 * Pure ISO C11, 0 B BSS, 2 MiB MADV_HUGEPAGE arena backing for large layer and
 * touch queues, formal contracts on all functions.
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

/* Supported display DPI bounds */
#define KIRA_UIKIT_MIN_DPI             72U
#define KIRA_UIKIT_MAX_DPI             960U

/* Maximum simultaneous UITouch slot index (0..9) */
#define KIRA_UITOUCH_MAX_ID            9U
#define KIRA_UITOUCH_BATCH_MAX         (KIRA_UITOUCH_MAX_ID + 1U)
#define KIRA_WL_TOUCH_BATCH_CAP        (KIRA_UITOUCH_BATCH_MAX + 1U)

/* Default arena capacities (unbounded above 4 MiB up to SIZE_MAX) */
#define KIRA_UIKIT_ARENA_DEFAULT_LAYERS  256U
#define KIRA_UIKIT_ARENA_DEFAULT_TOUCHES 65536U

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

/* UIKit safe-area insets in logical points */
typedef struct {
    uint32_t top_pt;
    uint32_t bottom_pt;
    uint32_t left_pt;
    uint32_t right_pt;
} kira_uikit_safe_area_t;

/* Resolved display metrics, scale factor, DPI, and pixel safe-area bounds */
typedef struct {
    uint32_t               width_px;
    uint32_t               height_px;
    uint32_t               scale_factor;
    uint32_t               dpi;
    kira_uikit_safe_area_t safe_area_pt;
    kira_cg_rect_t         safe_rect_px;
} kira_uikit_display_metrics_t;

/* UIKit / Aluminium-OS scene lifecycle states */
typedef enum {
    KIRA_UIKIT_STATE_UNINITIALIZED = 0,
    KIRA_UIKIT_STATE_LAUNCHING     = 1,
    KIRA_UIKIT_STATE_INACTIVE      = 2,
    KIRA_UIKIT_STATE_ACTIVE        = 3,
    KIRA_UIKIT_STATE_BACKGROUND    = 4,
    KIRA_UIKIT_STATE_SUSPENDED     = 5,
    KIRA_UIKIT_STATE_TERMINATED    = 6
} kira_uikit_lifecycle_state_t;

/* UIKit / Aluminium-OS scene lifecycle transition events */
typedef enum {
    KIRA_UIKIT_EV_DID_FINISH_LAUNCHING  = 0,
    KIRA_UIKIT_EV_DID_BECOME_ACTIVE     = 1,
    KIRA_UIKIT_EV_WILL_RESIGN_ACTIVE    = 2,
    KIRA_UIKIT_EV_DID_ENTER_BACKGROUND  = 3,
    KIRA_UIKIT_EV_WILL_ENTER_FOREGROUND = 4,
    KIRA_UIKIT_EV_DID_SUSPEND           = 5,
    KIRA_UIKIT_EV_WILL_TERMINATE        = 6
} kira_uikit_lifecycle_event_t;

/* UIWindow / CALayer entry stored inside the HugePage-backed bridge arena */
typedef struct {
    uint64_t                   layer_id;
    kira_cametal_surface_t     surface;
    kira_uikit_resolved_view_t view;
    uint32_t                   z_order;
    bool                       visible;
    bool                       needs_display;
} kira_uikit_layer_desc_t;

/* 2 MiB MADV_HUGEPAGE-backed arena for UIWindow/CALayer descriptors and wl_touch ring */
typedef struct {
    kira_huge_buf_t              backing;
    kira_uikit_layer_desc_t     *layers;
    kira_wl_touch_msg_t         *touch_ring;
    uint32_t                     layer_cap;
    uint32_t                     layer_count;
    uint32_t                     touch_cap;
    uint32_t                     touch_head;
    uint32_t                     touch_tail;
    uint32_t                     touch_count;
    size_t                       total_bytes;
    uint64_t                     dropped_touches;
    kira_uikit_lifecycle_state_t lifecycle_state;
    kira_uikit_display_metrics_t display;
    bool                         display_configured;
} kira_uikit_bridge_arena_t;

/*
 * Contract: kira_cametal_validate_surface
 *   requires:   s != NULL pointing to a valid kira_cametal_surface_t.
 *   ensures:    returns 0 iff dimensions in [1..8192], FourCC supported,
 *               dmabuf_fd >= 0, sdr_nits <= 10000, and stride/size overflow-safe;
 *               otherwise returns -EINVAL, -EOVERFLOW, or -EBADF.
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
int kira_cametal_validate_surface(const kira_cametal_surface_t *s);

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
                               kira_wl_touch_msg_t *out);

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
                                     uint64_t *out_period_ns);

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
                                  kira_uikit_resolved_view_t *out);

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
                                 kira_wl_touch_batch_t *out_batch);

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
                                kira_cg_rect_t *out_clamped);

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
                                size_t *out_row_bytes);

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
                                       kira_uikit_display_metrics_t *out);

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
                                    kira_wl_touch_msg_t *out);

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
                                    kira_uikit_lifecycle_state_t *out_next);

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
                          bool prefer_hugepage);

/*
 * Contract: kira_uikit_arena_destroy
 *   requires:   none (safe on NULL or already-destroyed arena).
 *   ensures:    releases backing via kira_huge_free and zeroes *arena.
 *   terminates: O(1)
 *   effects:    frees arena->backing and zeroes *arena.
 */
void kira_uikit_arena_destroy(kira_uikit_bridge_arena_t *arena);

/*
 * Contract: kira_uikit_arena_set_display
 *   requires:   arena != NULL, metrics != NULL.
 *   ensures:    validates metrics and stores display configuration in arena.
 *   terminates: O(1)
 *   effects:    updates arena->display and arena->display_configured on 0.
 */
int kira_uikit_arena_set_display(kira_uikit_bridge_arena_t *arena,
                                 const kira_uikit_display_metrics_t *metrics);

/*
 * Contract: kira_uikit_arena_step_lifecycle
 *   requires:   arena != NULL.
 *   ensures:    advances arena->lifecycle_state via kira_uikit_lifecycle_transition;
 *               flushes pending touch ring on transition out of ACTIVE/INACTIVE.
 *   terminates: O(1)
 *   effects:    updates arena->lifecycle_state and touch queue cursors on 0.
 */
int kira_uikit_arena_step_lifecycle(kira_uikit_bridge_arena_t *arena,
                                    kira_uikit_lifecycle_event_t event);

/*
 * Contract: kira_uikit_arena_upsert_layer
 *   requires:   arena != NULL, layer != NULL, layer->layer_id != 0.
 *   ensures:    validates layer surface and view bounds; updates matching layer_id
 *               or appends up to layer_cap (returns -ENOSPC if full).
 *   terminates: O(layer_count)
 *   effects:    writes into arena->layers and updates arena->layer_count.
 */
int kira_uikit_arena_upsert_layer(kira_uikit_bridge_arena_t *arena,
                                  const kira_uikit_layer_desc_t *layer);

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
                                   bool clamp_to_safe_area);

/*
 * Contract: kira_uikit_arena_dequeue_touch
 *   requires:   arena != NULL, out_msg != NULL.
 *   ensures:    zeroes *out_msg and returns -EAGAIN if empty; otherwise pops FIFO
 *               message into *out_msg and returns 0.
 *   terminates: O(1)
 *   effects:    writes *out_msg and advances arena->touch_head / touch_count.
 */
int kira_uikit_arena_dequeue_touch(kira_uikit_bridge_arena_t *arena,
                                   kira_wl_touch_msg_t *out_msg);

/* Maximum UIWindow/UIView/CALayer hierarchy depth & opacity/gesture constants */
#define KIRA_UIKIT_MAX_HIERARCHY_DEPTH 64U
#define KIRA_UIKIT_OPACITY_ONE_Q16     65536U
#define KIRA_UIKIT_PAN_THRESHOLD_Q16   (8U << 16)

/* UIKit / CoreAnimation / SwiftUI node kind */
typedef enum {
    KIRA_UIKIT_NODE_WINDOW       = 0,
    KIRA_UIKIT_NODE_VIEW         = 1,
    KIRA_UIKIT_NODE_CALAYER      = 2,
    KIRA_UIKIT_NODE_SWIFTUI_HOST = 3
} kira_uikit_node_kind_t;

/* Hierarchical UIWindow / UIView / CALayer / SwiftUI host node */
typedef struct {
    uint64_t                   layer_id;
    uint64_t                   parent_id;
    uint64_t                   window_id;
    kira_uikit_node_kind_t     kind;
    kira_uikit_resolved_view_t frame;
    kira_cametal_surface_t     surface;
    bool                       has_surface;
    uint32_t                   z_order;
    uint32_t                   opacity_q16;
    uint32_t                   corner_radius_q16;
    bool                       visible;
    bool                       clips_to_bounds;
    bool                       user_interaction_enabled;
    bool                       needs_layout;
    bool                       needs_display;
    kira_cg_rect_t             dirty_rect;
} kira_uikit_layer_node_t;

/* 2 MiB MADV_HUGEPAGE-backed hierarchical layer/surface table (no 4 MiB cap) */
typedef struct {
    kira_huge_buf_t          backing;
    kira_uikit_layer_node_t *nodes;
    uint32_t                 capacity;
    uint32_t                 count;
    size_t                   total_bytes;
} kira_uikit_layer_table_t;

/* CoreAnimation CADisplayLink / RunLoop frame-pacing state */
typedef struct {
    uint32_t min_hz;
    uint32_t max_hz;
    uint32_t preferred_hz;
    uint64_t frame_period_ns;
    uint64_t target_timestamp_ns;
    uint64_t last_vsync_ns;
    uint64_t frame_index;
    uint64_t dropped_frames;
    bool     paused;
} kira_cadisplaylink_t;

/* UIKit UIGestureRecognizer kinds */
typedef enum {
    KIRA_UIKIT_GESTURE_NONE  = 0,
    KIRA_UIKIT_GESTURE_TAP   = 1,
    KIRA_UIKIT_GESTURE_PAN   = 2,
    KIRA_UIKIT_GESTURE_PINCH = 3,
    KIRA_UIKIT_GESTURE_SWIPE = 4
} kira_uikit_gesture_kind_t;

/* UIKit UIGestureRecognizer state machine */
typedef enum {
    KIRA_UIKIT_GESTURE_POSSIBLE  = 0,
    KIRA_UIKIT_GESTURE_BEGAN     = 1,
    KIRA_UIKIT_GESTURE_CHANGED   = 2,
    KIRA_UIKIT_GESTURE_ENDED     = 3,
    KIRA_UIKIT_GESTURE_CANCELLED = 4,
    KIRA_UIKIT_GESTURE_FAILED    = 5
} kira_uikit_gesture_state_t;

/* Active touch slot for multi-touch gesture dispatch */
typedef struct {
    bool     active;
    uint32_t touch_id;
    uint64_t target_layer_id;
    int32_t  start_x_q16;
    int32_t  start_y_q16;
    int32_t  cur_x_q16;
    int32_t  cur_y_q16;
    uint32_t start_time_ms;
    uint32_t cur_time_ms;
} kira_uikit_touch_slot_t;

/* Multi-touch gesture recognizer tracker */
typedef struct {
    kira_uikit_touch_slot_t    slots[KIRA_UITOUCH_BATCH_MAX];
    uint32_t                   active_count;
    uint64_t                   primary_layer_id;
    kira_uikit_gesture_kind_t  kind;
    kira_uikit_gesture_state_t state;
    int32_t                    translation_x_q16;
    int32_t                    translation_y_q16;
    uint32_t                   initial_span_px;
    uint32_t                   scale_q16;
} kira_uikit_gesture_tracker_t;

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
                                uint32_t *out_index);

/*
 * Contract: kira_uikit_arena_remove_layer
 *   requires:   arena != NULL, layer_id != 0.
 *   ensures:    removes matching layer_id preserving table bounds and decrements
 *               arena->layer_count; returns -ENOENT if not found.
 *   terminates: O(layer_count)
 *   effects:    updates arena->layers and arena->layer_count.
 */
int kira_uikit_arena_remove_layer(kira_uikit_bridge_arena_t *arena,
                                  uint64_t layer_id);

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
                                bool prefer_hugepage);

/*
 * Contract: kira_uikit_layer_table_destroy
 *   requires:   none (safe on NULL or already-destroyed table).
 *   ensures:    releases table->backing via kira_huge_free and zeroes *table.
 *   terminates: O(1)
 *   effects:    frees table->backing and zeroes *table.
 */
void kira_uikit_layer_table_destroy(kira_uikit_layer_table_t *table);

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
                                uint32_t *out_index);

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
                                  const kira_uikit_layer_node_t *node);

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
                                  bool cascade_children);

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
                                    uint64_t *out_layer_id);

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
                                             uint32_t *out_count);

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
                            uint32_t preferred_hz);

/*
 * Contract: kira_cadisplaylink_set_preferred_hz
 *   requires:   link != NULL, preferred_hz in [link->min_hz..link->max_hz].
 *   ensures:    updates link->preferred_hz and link->frame_period_ns atomically on 0.
 *   terminates: O(1)
 *   effects:    updates *link on 0.
 */
int kira_cadisplaylink_set_preferred_hz(kira_cadisplaylink_t *link,
                                        uint32_t preferred_hz);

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
                            uint64_t *out_deadline_ns);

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
                                        kira_uikit_resolved_view_t *out);

/*
 * Contract: kira_uikit_gesture_init
 *   requires:   tracker != NULL.
 *   ensures:    zeroes *tracker and sets scale_q16 to KIRA_UIKIT_OPACITY_ONE_Q16 (1.0).
 *   terminates: O(1)
 *   effects:    initializes *tracker.
 */
int kira_uikit_gesture_init(kira_uikit_gesture_tracker_t *tracker);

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
                                     uint64_t *out_target_layer);

/*
 * Contract: kira_ios_uikit_bridge_selftest
 *   requires:   none.
 *   ensures:    exercises surface, touch, pacing, view, batch, blit, safe-area/DPI,
 *               lifecycle FSM, CALayer/UIWindow/UIApplication, and 2 MiB+ MADV_HUGEPAGE
 *               arena paths; returns 0 on pass.
 *   terminates: bounded by fixed test vectors.
 *   effects:    allocates and frees temporary test arenas; 0 B persistent side effects.
 */
int kira_ios_uikit_bridge_selftest(void);

/* Maximum UIWindow count and window-level bounds */
#define KIRA_UIKIT_MAX_WINDOWS        64U
#define KIRA_UIWINDOW_LEVEL_MIN       (-1000)
#define KIRA_UIWINDOW_LEVEL_MAX       10000

/* Pure-integer Q16.16 CALayer geometry, scale, and opacity descriptor */
typedef struct {
    int32_t  x_q16;
    int32_t  y_q16;
    int32_t  width_q16;
    int32_t  height_q16;
    uint32_t contents_scale;
    uint32_t anchor_x_q16;
    uint32_t anchor_y_q16;
    uint32_t corner_radius_q16;
    uint32_t opacity_q16;
} kira_calayer_bounds_q16_t;

/* UIWindow descriptor bound to display metrics and root CALayer */
typedef struct {
    uint64_t                     window_id;
    uint64_t                     root_layer_id;
    kira_uikit_display_metrics_t screen_metrics;
    int32_t                      window_level;
    bool                         is_key_window;
    bool                         is_hidden;
} kira_uiwindow_desc_t;

/* UIApplication lifecycle & bounded input-dispatch coordinator */
typedef struct {
    kira_uikit_lifecycle_state_t lifecycle_state;
    uint64_t                     active_window_id;
    uint32_t                     window_count;
    uint32_t                     max_windows;
    uint32_t                     max_queued_events;
    uint64_t                     dispatched_events;
    uint64_t                     rejected_events;
    bool                         background_task_active;
} kira_uiapplication_t;

/* Stack-frame guards: guarantee zero >= 64 KiB public structs */
_Static_assert(sizeof(kira_cametal_surface_t) < 65536U,
               "kira_cametal_surface_t must be < 64 KiB");
_Static_assert(sizeof(kira_wl_touch_batch_t) < 65536U,
               "kira_wl_touch_batch_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_display_metrics_t) < 65536U,
               "kira_uikit_display_metrics_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_layer_desc_t) < 65536U,
               "kira_uikit_layer_desc_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_bridge_arena_t) < 65536U,
               "kira_uikit_bridge_arena_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_layer_node_t) < 65536U,
               "kira_uikit_layer_node_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_layer_table_t) < 65536U,
               "kira_uikit_layer_table_t must be < 64 KiB");
_Static_assert(sizeof(kira_cadisplaylink_t) < 65536U,
               "kira_cadisplaylink_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_gesture_tracker_t) < 65536U,
               "kira_uikit_gesture_tracker_t must be < 64 KiB");
_Static_assert(sizeof(kira_calayer_bounds_q16_t) < 65536U,
               "kira_calayer_bounds_q16_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_view_desc_t) < 65536U,
               "kira_uikit_view_desc_t must be < 64 KiB");
_Static_assert(sizeof(kira_uikit_resolved_view_t) < 65536U,
               "kira_uikit_resolved_view_t must be < 64 KiB");
_Static_assert(sizeof(kira_uiwindow_desc_t) < 65536U,
               "kira_uiwindow_desc_t must be < 64 KiB");
_Static_assert(sizeof(kira_uiapplication_t) < 65536U,
               "kira_uiapplication_t must be < 64 KiB");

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
                                     kira_cg_rect_t *out_px_rect);

/*
 * Contract: kira_uiwindow_validate
 *   requires:   win != NULL.
 *   ensures:    returns 0 iff window_id != 0, root_layer_id != 0, window_level in
 *               [KIRA_UIWINDOW_LEVEL_MIN..KIRA_UIWINDOW_LEVEL_MAX], and screen_metrics valid.
 *   terminates: O(1)
 *   effects:    none (pure read).
 */
int kira_uiwindow_validate(const kira_uiwindow_desc_t *win);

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
                            uint32_t max_queued_events);

/*
 * Contract: kira_uiapplication_set_key_window
 *   requires:   app != NULL, window_id != 0.
 *   ensures:    returns -EPERM if TERMINATED; otherwise sets app->active_window_id.
 *   terminates: O(1)
 *   effects:    updates app->active_window_id.
 */
int kira_uiapplication_set_key_window(kira_uiapplication_t *app,
                                      uint64_t window_id);

/*
 * Contract: kira_uiapplication_step_lifecycle
 *   requires:   app != NULL.
 *   ensures:    advances app->lifecycle_state via kira_uikit_lifecycle_transition;
 *               clears active_window_id on TERMINATED.
 *   terminates: O(1)
 *   effects:    updates app->lifecycle_state (and active_window_id on TERMINATED).
 */
int kira_uiapplication_step_lifecycle(kira_uiapplication_t *app,
                                      kira_uikit_lifecycle_event_t event);

/*
 * Contract: kira_uiapplication_can_dispatch_input
 *   requires:   none (NULL-safe).
 *   ensures:    returns true iff app != NULL, lifecycle_state == ACTIVE,
 *               and active_window_id != 0.
 *   terminates: O(1)
 *   effects:    none (pure read).
 */
bool kira_uiapplication_can_dispatch_input(const kira_uiapplication_t *app);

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
                                   uint64_t *out_dropped);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_IOS_UIKIT_BRIDGE_H */
