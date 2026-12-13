/*
 * KiraOS v2.6.0 - Wayland xdg_shell (xdg_toplevel & xdg_popup)
 * Window Lifecycle, Configure-Ack & Popup Repositioning State Machine
 *
 * Implements the Wayland xdg-shell stable protocol semantics:
 *   - xdg_toplevel lifecycle (UNINITIALIZED -> INITIAL_CONFIGURE_SENT ->
 *     CONFIGURED -> MAPPED -> CLOSING -> DESTROYED)
 *   - State flags: MAXIMIZED, FULLSCREEN, RESIZING, ACTIVATED,
 *     TILED_LEFT/RIGHT/TOP/BOTTOM, SUSPENDED
 *   - Min/max size constraint clamping
 *   - Pending configure serial FIFO queue -> ack_configure(serial) -> commit()
 *   - xdg_wm_base ping/pong responsiveness & timeout tracking
 *   - xdg_positioner / xdg_popup constraint solver (FLIP_X/Y, SLIDE_X/Y,
 *     RESIZE_X/Y) keeping popups inside the output workarea without clipping
 *
 * All public symbols are prefixed with kira_xdg_ / KIRA_XDG_ to avoid
 * collisions with kira_wm, kira_wl, or kira_wayland_proto.
 */

#ifndef KIRA_WAYLAND_XDG_H
#define KIRA_WAYLAND_XDG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity & default limits */
#define KIRA_XDG_MAX_PENDING_CONFIGURES  32u
#define KIRA_XDG_MAX_TITLE_LEN          128u
#define KIRA_XDG_MAX_APP_ID_LEN         128u
#define KIRA_XDG_DEFAULT_PING_TIMEOUT_MS 5000u

/* Error / status codes */
typedef enum {
    KIRA_XDG_OK                 =  0,
    KIRA_XDG_ERR_INVALID        = -1,
    KIRA_XDG_ERR_STATE          = -2,
    KIRA_XDG_ERR_QUEUE_FULL     = -3,
    KIRA_XDG_ERR_SERIAL_UNKNOWN = -4,
    KIRA_XDG_ERR_NOT_FOUND      = -5,
    KIRA_XDG_ERR_FULL           = -6,
    KIRA_XDG_ERR_PROTOCOL       = -7
} kira_xdg_err_t;

/* 2D rectangle in logical surface / output coordinates */
typedef struct {
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
} kira_xdg_rect_t;

/* 2D size in logical pixels */
typedef struct {
    int32_t width;
    int32_t height;
} kira_xdg_size_t;

/* xdg_toplevel::state bitmask flags */
#define KIRA_XDG_STATE_NONE          0u
#define KIRA_XDG_STATE_MAXIMIZED     (1u << 0)
#define KIRA_XDG_STATE_FULLSCREEN    (1u << 1)
#define KIRA_XDG_STATE_RESIZING      (1u << 2)
#define KIRA_XDG_STATE_ACTIVATED     (1u << 3)
#define KIRA_XDG_STATE_TILED_LEFT    (1u << 4)
#define KIRA_XDG_STATE_TILED_RIGHT   (1u << 5)
#define KIRA_XDG_STATE_TILED_TOP     (1u << 6)
#define KIRA_XDG_STATE_TILED_BOTTOM  (1u << 7)
#define KIRA_XDG_STATE_SUSPENDED     (1u << 8)

#define KIRA_XDG_STATE_TILED_MASK \
    (KIRA_XDG_STATE_TILED_LEFT  | \
     KIRA_XDG_STATE_TILED_RIGHT | \
     KIRA_XDG_STATE_TILED_TOP   | \
     KIRA_XDG_STATE_TILED_BOTTOM)

#define KIRA_XDG_STATE_ALL_MASK \
    (KIRA_XDG_STATE_MAXIMIZED  | \
     KIRA_XDG_STATE_FULLSCREEN | \
     KIRA_XDG_STATE_RESIZING   | \
     KIRA_XDG_STATE_ACTIVATED  | \
     KIRA_XDG_STATE_TILED_MASK | \
     KIRA_XDG_STATE_SUSPENDED)

/* Surface / toplevel / popup lifecycle states */
typedef enum {
    KIRA_XDG_LIFECYCLE_UNINITIALIZED = 0,
    KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT,
    KIRA_XDG_LIFECYCLE_CONFIGURED,
    KIRA_XDG_LIFECYCLE_MAPPED,
    KIRA_XDG_LIFECYCLE_CLOSING,
    KIRA_XDG_LIFECYCLE_DESTROYED
} kira_xdg_lifecycle_t;

/* Queued xdg_toplevel + xdg_surface configure event */
typedef struct {
    uint32_t serial;
    int32_t  width;
    int32_t  height;
    uint32_t states;
    uint64_t sent_ms;
} kira_xdg_configure_t;

/* xdg_wm_base ping/pong responsiveness tracker */
typedef struct {
    bool     pending;
    uint32_t pending_serial;
    uint64_t ping_sent_ms;
    uint64_t last_pong_ms;
    uint64_t last_rtt_ms;
    uint64_t timeout_ms;
    uint32_t pings_sent;
    uint32_t pongs_received;
    uint32_t missed_pings;
    bool     unresponsive;
} kira_xdg_ping_state_t;

/* xdg_toplevel window state machine */
typedef struct {
    uint32_t id;
    uint32_t surface_id;
    uint32_t parent_id;

    char title[KIRA_XDG_MAX_TITLE_LEN];
    char app_id[KIRA_XDG_MAX_APP_ID_LEN];

    kira_xdg_lifecycle_t lifecycle;

    /* Min/max size hints (0 = unconstrained per xdg_shell spec) */
    int32_t min_width;
    int32_t min_height;
    int32_t max_width;
    int32_t max_height;

    /* Logical window geometry and restore geometry for max/fullscreen */
    kira_xdg_rect_t window_geometry;
    bool            has_window_geometry;
    kira_xdg_rect_t saved_geometry;
    bool            has_saved_geometry;

    /* Committed active state */
    int32_t  width;
    int32_t  height;
    uint32_t states;
    uint32_t last_acked_serial;

    /* Acked configure waiting for wl_surface.commit */
    bool                 has_acked_pending;
    kira_xdg_configure_t acked_pending;

    /* Pending unacked configure FIFO queue */
    kira_xdg_configure_t pending_configures[KIRA_XDG_MAX_PENDING_CONFIGURES];
    size_t               pending_count;

    /* Monotonic serial generator & lifecycle counters */
    uint32_t next_serial;
    uint32_t configure_count;
    uint32_t ack_count;
    uint32_t commit_count;
    uint32_t close_requests;

    /* Ping/pong responsiveness state */
    kira_xdg_ping_state_t ping;

    /* xdg-dialog-v1 modal state (RFC-W29-T2 M2) */
    bool modal;
    bool system_trusted;
} kira_xdg_toplevel_t;

/* xdg_positioner::anchor */
typedef enum {
    KIRA_XDG_ANCHOR_NONE = 0,
    KIRA_XDG_ANCHOR_TOP,
    KIRA_XDG_ANCHOR_BOTTOM,
    KIRA_XDG_ANCHOR_LEFT,
    KIRA_XDG_ANCHOR_RIGHT,
    KIRA_XDG_ANCHOR_TOP_LEFT,
    KIRA_XDG_ANCHOR_BOTTOM_LEFT,
    KIRA_XDG_ANCHOR_TOP_RIGHT,
    KIRA_XDG_ANCHOR_BOTTOM_RIGHT
} kira_xdg_anchor_t;

/* xdg_positioner::gravity */
typedef enum {
    KIRA_XDG_GRAVITY_NONE = 0,
    KIRA_XDG_GRAVITY_TOP,
    KIRA_XDG_GRAVITY_BOTTOM,
    KIRA_XDG_GRAVITY_LEFT,
    KIRA_XDG_GRAVITY_RIGHT,
    KIRA_XDG_GRAVITY_TOP_LEFT,
    KIRA_XDG_GRAVITY_BOTTOM_LEFT,
    KIRA_XDG_GRAVITY_TOP_RIGHT,
    KIRA_XDG_GRAVITY_BOTTOM_RIGHT
} kira_xdg_gravity_t;

/* xdg_positioner::constraint_adjustment bitmask */
#define KIRA_XDG_CONSTRAINT_NONE      0u
#define KIRA_XDG_CONSTRAINT_SLIDE_X   (1u << 0)
#define KIRA_XDG_CONSTRAINT_SLIDE_Y   (1u << 1)
#define KIRA_XDG_CONSTRAINT_FLIP_X    (1u << 2)
#define KIRA_XDG_CONSTRAINT_FLIP_Y    (1u << 3)
#define KIRA_XDG_CONSTRAINT_RESIZE_X  (1u << 4)
#define KIRA_XDG_CONSTRAINT_RESIZE_Y  (1u << 5)
#define KIRA_XDG_CONSTRAINT_ALL_MASK  (0x3Fu)

/* xdg_positioner specification */
typedef struct {
    kira_xdg_rect_t    anchor_rect; /* relative to parent origin */
    kira_xdg_size_t    size;        /* requested popup width & height */
    kira_xdg_anchor_t  anchor;
    kira_xdg_gravity_t gravity;
    uint32_t           constraint_adjustment;
    int32_t            offset_x;
    int32_t            offset_y;
    bool               reactive;
} kira_xdg_positioner_t;

/* Computed popup placement output */
typedef struct {
    kira_xdg_rect_t global_rect;    /* final rect in output/workarea coords */
    kira_xdg_rect_t relative_rect;  /* final rect relative to parent origin */
    bool            flipped_x;
    bool            flipped_y;
    bool            slid_x;
    bool            slid_y;
    bool            resized_x;
    bool            resized_y;
    bool            clipped;        /* true if still extends outside workarea */
} kira_xdg_popup_placement_t;

/* xdg_popup state machine */
typedef struct {
    uint32_t                   id;
    uint32_t                   surface_id;
    uint32_t                   parent_id;
    bool                       parent_is_popup;
    kira_xdg_lifecycle_t       lifecycle;
    kira_xdg_positioner_t      positioner;
    kira_xdg_popup_placement_t placement;
    bool                       grabbed;
    uint32_t                   grab_serial;
    uint32_t                   next_serial;
    uint32_t                   last_configure_serial;
    uint32_t                   last_acked_serial;
    uint32_t                   reposition_token;
    bool                       has_acked_pending;
    bool                       dismissed;
} kira_xdg_popup_t;

/* =========================================================================
 * xdg_toplevel Lifecycle, State & Configure-Ack API
 * ========================================================================= */

kira_xdg_err_t kira_xdg_toplevel_init(kira_xdg_toplevel_t *tl,
                                      uint32_t id,
                                      uint32_t surface_id,
                                      uint64_t ping_timeout_ms);

kira_xdg_err_t kira_xdg_toplevel_set_title(kira_xdg_toplevel_t *tl,
                                           const char *title);

kira_xdg_err_t kira_xdg_toplevel_set_app_id(kira_xdg_toplevel_t *tl,
                                            const char *app_id);

kira_xdg_err_t kira_xdg_toplevel_set_parent(kira_xdg_toplevel_t *tl,
                                            uint32_t parent_id);

kira_xdg_err_t kira_xdg_toplevel_set_min_size(kira_xdg_toplevel_t *tl,
                                              int32_t min_width,
                                              int32_t min_height);

kira_xdg_err_t kira_xdg_toplevel_set_max_size(kira_xdg_toplevel_t *tl,
                                              int32_t max_width,
                                              int32_t max_height);

kira_xdg_err_t kira_xdg_toplevel_set_window_geometry(kira_xdg_toplevel_t *tl,
                                                     kira_xdg_rect_t geom);

/* Clamp requested size against the toplevel's min/max constraints (0 = unconstrained) */
kira_xdg_err_t kira_xdg_toplevel_clamp_size(const kira_xdg_toplevel_t *tl,
                                            int32_t req_width,
                                            int32_t req_height,
                                            int32_t *out_width,
                                            int32_t *out_height);

/* Enqueue a configure event with a fresh serial */
kira_xdg_err_t kira_xdg_toplevel_send_configure(kira_xdg_toplevel_t *tl,
                                                int32_t width,
                                                int32_t height,
                                                uint32_t states,
                                                uint64_t now_ms,
                                                uint32_t *out_serial);

/* High-level state transition helpers (emit configure events) */
kira_xdg_err_t kira_xdg_toplevel_set_maximized(kira_xdg_toplevel_t *tl,
                                               bool maximized,
                                               int32_t workarea_width,
                                               int32_t workarea_height,
                                               uint64_t now_ms,
                                               uint32_t *out_serial);

kira_xdg_err_t kira_xdg_toplevel_set_fullscreen(kira_xdg_toplevel_t *tl,
                                                bool fullscreen,
                                                int32_t output_width,
                                                int32_t output_height,
                                                uint64_t now_ms,
                                                uint32_t *out_serial);

kira_xdg_err_t kira_xdg_toplevel_set_activated(kira_xdg_toplevel_t *tl,
                                               bool activated,
                                               uint64_t now_ms,
                                               uint32_t *out_serial);

kira_xdg_err_t kira_xdg_toplevel_set_resizing(kira_xdg_toplevel_t *tl,
                                              bool resizing,
                                              int32_t width,
                                              int32_t height,
                                              uint64_t now_ms,
                                              uint32_t *out_serial);

kira_xdg_err_t kira_xdg_toplevel_set_tiled(kira_xdg_toplevel_t *tl,
                                           uint32_t tiled_edges,
                                           int32_t tile_width,
                                           int32_t tile_height,
                                           uint64_t now_ms,
                                           uint32_t *out_serial);

/* Acknowledge a queued configure serial (discards older unacked configures) */
kira_xdg_err_t kira_xdg_toplevel_ack_configure(kira_xdg_toplevel_t *tl,
                                               uint32_t serial);

/* Commit pending acked configure + buffer state (wl_surface.commit) */
kira_xdg_err_t kira_xdg_toplevel_commit(kira_xdg_toplevel_t *tl,
                                        bool has_buffer,
                                        int32_t buffer_width,
                                        int32_t buffer_height);

kira_xdg_err_t kira_xdg_toplevel_request_close(kira_xdg_toplevel_t *tl);
kira_xdg_err_t kira_xdg_toplevel_destroy(kira_xdg_toplevel_t *tl);
size_t         kira_xdg_toplevel_pending_count(const kira_xdg_toplevel_t *tl);

/* =========================================================================
 * xdg_wm_base Ping / Pong Responsiveness API
 * ========================================================================= */

kira_xdg_err_t kira_xdg_toplevel_send_ping(kira_xdg_toplevel_t *tl,
                                           uint64_t now_ms,
                                           uint32_t *out_serial);

kira_xdg_err_t kira_xdg_toplevel_handle_pong(kira_xdg_toplevel_t *tl,
                                             uint32_t serial,
                                             uint64_t now_ms);

/* Returns true if a pending ping has exceeded timeout_ms (or already marked unresponsive) */
bool kira_xdg_toplevel_check_ping_timeout(kira_xdg_toplevel_t *tl,
                                          uint64_t now_ms);

/* =========================================================================
 * xdg_popup Constraint Solver & Lifecycle API
 * ========================================================================= */

kira_xdg_err_t kira_xdg_position_popup(kira_xdg_rect_t parent_rect,
                                       const kira_xdg_positioner_t *positioner,
                                       kira_xdg_rect_t workarea,
                                       kira_xdg_popup_placement_t *out_placement);

kira_xdg_err_t kira_xdg_popup_init(kira_xdg_popup_t *popup,
                                   uint32_t id,
                                   uint32_t surface_id,
                                   uint32_t parent_id,
                                   bool parent_is_popup,
                                   const kira_xdg_positioner_t *positioner);

kira_xdg_err_t kira_xdg_popup_configure(kira_xdg_popup_t *popup,
                                        kira_xdg_rect_t parent_rect,
                                        kira_xdg_rect_t workarea,
                                        uint32_t *out_serial);

kira_xdg_err_t kira_xdg_popup_reposition(kira_xdg_popup_t *popup,
                                         const kira_xdg_positioner_t *new_positioner,
                                         kira_xdg_rect_t parent_rect,
                                         kira_xdg_rect_t workarea,
                                         uint32_t token,
                                         uint32_t *out_serial);

kira_xdg_err_t kira_xdg_popup_ack_configure(kira_xdg_popup_t *popup,
                                            uint32_t serial);

kira_xdg_err_t kira_xdg_popup_commit(kira_xdg_popup_t *popup,
                                     bool has_buffer);

kira_xdg_err_t kira_xdg_popup_grab(kira_xdg_popup_t *popup,
                                   uint32_t grab_serial);

kira_xdg_err_t kira_xdg_popup_dismiss(kira_xdg_popup_t *popup);

/* =========================================================================
 * xdg-dialog-v1 Modal Subtree & system_trusted API (RFC-W29-T2 M2)
 * ========================================================================= */

int kira_xdg_dialog_set_modal(kira_xdg_toplevel_t *tl,
                              bool modal,
                              bool system_trusted);

bool kira_xdg_subtree_blocked_by_modal(const kira_xdg_toplevel_t *tls,
                                       size_t count,
                                       uint32_t target_id,
                                       bool *out_system_modal_active);

int kira_xdg_dialog_w29_selftest(void);

/* =========================================================================
 * Diagnostics Helpers
 * ========================================================================= */

const char *kira_xdg_err_str(kira_xdg_err_t err);
const char *kira_xdg_lifecycle_str(kira_xdg_lifecycle_t state);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_XDG_H */
