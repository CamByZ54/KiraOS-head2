#ifndef KIRA_WAYLAND_LAYER_H
#define KIRA_WAYLAND_LAYER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Wayland zwlr_layer_shell_v1
 * Desktop Panel / Dock / Wallpaper / Overlay Exclusive-Zone Layout Solver
 * + RFC-W19-T2 Session-Lock Exclusivity
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 * All public symbols are prefixed with kira_wlayer_ / KIRA_WLAYER_ / kira_wl_layer_.
 *
 * Implements:
 *   - zwlr_layer_shell_v1 layer stacking (BACKGROUND, BOTTOM, TOP, OVERLAY)
 *   - Edge anchor bitmask (TOP, BOTTOM, LEFT, RIGHT) with automatic stretch
 *     when opposite edges are anchored and desired width/height is 0
 *   - Per-edge margins (top, right, bottom, left)
 *   - Exclusive-zone solver:
 *       > 0 : reserves edge space (plus anchored-edge margin) from usable workarea
 *         0 : positioned inside remaining usable workarea
 *        -1 : ignores all exclusive zones (full output area: wallpapers, lockscreens)
 *   - Keyboard interactivity arbitration (NONE, EXCLUSIVE, ON_DEMAND)
 *   - Z-order compositor stacking export & pointer hit-testing
 *   - Session-lock exclusivity (suppresses all non-lock surfaces for input & paint)
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_WLAYER_NAMESPACE_MAX 64U

/* zwlr_layer_shell_v1.layer */
typedef enum {
    KIRA_WLAYER_LAYER_BACKGROUND = 0,
    KIRA_WLAYER_LAYER_BOTTOM     = 1,
    KIRA_WLAYER_LAYER_TOP        = 2,
    KIRA_WLAYER_LAYER_OVERLAY    = 3,
    KIRA_WLAYER_LAYER_COUNT      = 4
} kira_wlayer_layer_t;

/* zwlr_layer_surface_v1.anchor bitmask */
typedef enum {
    KIRA_WLAYER_ANCHOR_NONE       = 0U,
    KIRA_WLAYER_ANCHOR_TOP        = 1U << 0,
    KIRA_WLAYER_ANCHOR_BOTTOM     = 1U << 1,
    KIRA_WLAYER_ANCHOR_LEFT       = 1U << 2,
    KIRA_WLAYER_ANCHOR_RIGHT      = 1U << 3,
    KIRA_WLAYER_ANCHOR_HORIZONTAL = (1U << 2) | (1U << 3),
    KIRA_WLAYER_ANCHOR_VERTICAL   = (1U << 0) | (1U << 1),
    KIRA_WLAYER_ANCHOR_ALL        = (1U << 0) | (1U << 1) | (1U << 2) | (1U << 3)
} kira_wlayer_anchor_t;

/* zwlr_layer_surface_v1.keyboard_interactivity */
typedef enum {
    KIRA_WLAYER_KBD_NONE      = 0,
    KIRA_WLAYER_KBD_EXCLUSIVE = 1,
    KIRA_WLAYER_KBD_ON_DEMAND = 2
} kira_wlayer_kbd_t;

/* Resolved exclusive edge for an anchor bitmask */
typedef enum {
    KIRA_WLAYER_EDGE_NONE   = 0,
    KIRA_WLAYER_EDGE_TOP    = 1,
    KIRA_WLAYER_EDGE_BOTTOM = 2,
    KIRA_WLAYER_EDGE_LEFT   = 3,
    KIRA_WLAYER_EDGE_RIGHT  = 4
} kira_wlayer_edge_t;

/* Return status codes */
typedef enum {
    KIRA_WLAYER_OK                 =  0,
    KIRA_WLAYER_ERR_INVALID_ARG    = -1,
    KIRA_WLAYER_ERR_INVALID_SIZE   = -2,
    KIRA_WLAYER_ERR_INVALID_LAYER  = -3,
    KIRA_WLAYER_ERR_INVALID_ANCHOR = -4,
    KIRA_WLAYER_ERR_INVALID_KBD    = -5
} kira_wlayer_status_t;

/* Edge margins (zwlr_layer_surface_v1.set_margin order: top, right, bottom, left) */
typedef struct kira_wlayer_margin {
    int32_t top;
    int32_t right;
    int32_t bottom;
    int32_t left;
} kira_wlayer_margin_t;

/* Output-local 2D integer rectangle */
typedef struct kira_wlayer_rect {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_wlayer_rect_t;

/* zwlr_layer_surface_v1 state & computed compositor geometry */
typedef struct kira_wlayer_surface {
    uint32_t             id;
    char                 namespace_name[KIRA_WLAYER_NAMESPACE_MAX];
    kira_wlayer_layer_t  layer;
    uint32_t             anchor;
    uint32_t             desired_w;
    uint32_t             desired_h;
    kira_wlayer_margin_t margin;
    int32_t              exclusive_zone;
    kira_wlayer_kbd_t    keyboard_interactivity;
    bool                 mapped;
    uint32_t             configure_serial;
    kira_wlayer_rect_t   geometry;
} kira_wlayer_surface_t;

/*
 * RFC-W19-T2: Session-lock exclusivity state.
 * While session_locked == true, ONLY lock_surface_id may receive keyboard or
 * pointer input or render at top overlay z-order; all other layer surfaces are
 * suppressed until unlock.
 */
typedef struct kira_wl_layer_session_lock {
    bool     session_locked;
    uint32_t lock_surface_id;
} kira_wl_layer_session_lock_t;

/* Surface initialization and protocol request setters */
kira_wlayer_status_t kira_wlayer_surface_init(kira_wlayer_surface_t *surface,
                                              uint32_t id,
                                              const char *namespace_name,
                                              kira_wlayer_layer_t layer);

kira_wlayer_status_t kira_wlayer_set_size(kira_wlayer_surface_t *surface,
                                          uint32_t width,
                                          uint32_t height);

kira_wlayer_status_t kira_wlayer_set_anchor(kira_wlayer_surface_t *surface,
                                            uint32_t anchor);

kira_wlayer_status_t kira_wlayer_set_exclusive_zone(kira_wlayer_surface_t *surface,
                                                    int32_t zone);

kira_wlayer_status_t kira_wlayer_set_margin(kira_wlayer_surface_t *surface,
                                            int32_t top,
                                            int32_t right,
                                            int32_t bottom,
                                            int32_t left);

kira_wlayer_status_t kira_wlayer_set_keyboard_interactivity(kira_wlayer_surface_t *surface,
                                                            kira_wlayer_kbd_t mode);

kira_wlayer_status_t kira_wlayer_set_layer(kira_wlayer_surface_t *surface,
                                           kira_wlayer_layer_t layer);

kira_wlayer_status_t kira_wlayer_set_mapped(kira_wlayer_surface_t *surface,
                                            bool mapped);

/* Session-lock exclusivity controls (RFC-W19-T2) */
kira_wlayer_status_t kira_wl_layer_set_session_lock(bool locked,
                                                    uint32_t lock_surface_id);

kira_wlayer_status_t kira_wl_layer_get_session_lock(kira_wl_layer_session_lock_t *out_state);

bool kira_wl_layer_can_receive_input(const kira_wlayer_surface_t *surface);

/* Protocol validation & edge deduction */
kira_wlayer_edge_t   kira_wlayer_exclusive_edge(uint32_t anchor);
kira_wlayer_status_t kira_wlayer_validate_surface(const kira_wlayer_surface_t *surface);

/*
 * Core zwlr_layer_shell_v1 Exclusive-Zone Layout Solver.
 *
 * Computes exact output-local (x, y, w, h) geometry for every mapped surface
 * in `surfaces[0..count-1]` and writes the resulting usable desktop workarea
 * into `*out_workarea`. Unmapped surfaces receive zeroed geometry.
 * While session_locked == true, only lock_surface_id is arranged (against the
 * full output area); all other surfaces and workarea are suppressed to zero.
 */
kira_wlayer_status_t kira_wlayer_arrange(int32_t output_w,
                                         int32_t output_h,
                                         kira_wlayer_surface_t *surfaces,
                                         size_t count,
                                         kira_wlayer_rect_t *out_workarea);

/*
 * Keyboard focus arbitration:
 * Returns the highest-priority mapped surface requesting EXCLUSIVE keyboard
 * interactivity in OVERLAY or TOP layers (per zwlr_layer_shell_v1), or NULL.
 * While session_locked == true, returns ONLY the mapped lock_surface_id surface
 * (or NULL if absent/unmapped).
 */
const kira_wlayer_surface_t *kira_wlayer_select_exclusive_kbd(const kira_wlayer_surface_t *surfaces,
                                                              size_t count);

/*
 * Pointer hit-testing:
 * Returns the topmost mapped layer surface containing (px, py) across layers
 * OVERLAY -> TOP -> BOTTOM -> BACKGROUND, or NULL if no layer surface hits.
 * While session_locked == true, only lock_surface_id can match.
 */
const kira_wlayer_surface_t *kira_wlayer_hit_test(const kira_wlayer_surface_t *surfaces,
                                                  size_t count,
                                                  int32_t px,
                                                  int32_t py);

/*
 * Compositor Z-order export:
 * Writes indices of mapped surfaces in bottom-to-top paint order
 * (BACKGROUND -> BOTTOM -> TOP -> OVERLAY) into `out_indices[0..max_indices-1]`.
 * Returns the number of indices written.
 * While session_locked == true, emits ONLY lock_surface_id (top overlay z-order)
 * and suppresses all other surfaces.
 */
size_t kira_wlayer_stack_order(const kira_wlayer_surface_t *surfaces,
                               size_t count,
                               size_t *out_indices,
                               size_t max_indices);

/* Diagnostic string helpers */
const char *kira_wlayer_layer_name(kira_wlayer_layer_t layer);
const char *kira_wlayer_kbd_name(kira_wlayer_kbd_t mode);
const char *kira_wlayer_edge_name(kira_wlayer_edge_t edge);
const char *kira_wlayer_status_str(kira_wlayer_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_LAYER_H */
