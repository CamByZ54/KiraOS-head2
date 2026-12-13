#ifndef KIRA_PIP_H
#define KIRA_PIP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.9.0 Picture-in-Picture (PiP) Floating Window Manager
 * Pure C11, 100% self-contained, zero external libraries, zero -lm dependency.
 *
 * Capabilities:
 *   - Aspect-ratio-locked PiP windows (presets 16:9, 4:3, 21:9, 1:1, 9:16,
 *     and arbitrary custom integer ratios reduced by GCD)
 *   - Exact integer-ratio min/max resize clamping respecting safe work area
 *     bounds and interactive corner-anchored dragging
 *   - Magnetic snap-to-nearest-corner respecting topbar, dock, and screen
 *     margin insets, with optional fling velocity projection and smooth
 *     Q16.16 fixed-point cubic ease-out snap animation
 *   - Hover-opacity fade state machine (IDLE -> FADING_OUT -> FADED ->
 *     FADING_IN) with smooth mid-fade reversal, configurable fade durations,
 *     hover debounce delay, and drag-opacity restoration
 *   - Multi-window z-order management, top-down pointer hit-testing, and
 *     automatic re-clamping/re-snapping on viewport or inset changes
 */

#define KIRA_PIP_MAX_WINDOWS        16U
#define KIRA_PIP_TITLE_MAX          64U

/* Fixed-point Q16.16 constants */
#define KIRA_PIP_Q16_SHIFT          16
#define KIRA_PIP_Q16_ONE            (1U << KIRA_PIP_Q16_SHIFT) /* 65536 = 1.0 */
#define KIRA_PIP_Q16_HALF           (1U << (KIRA_PIP_Q16_SHIFT - 1))

/* Default configuration values */
#define KIRA_PIP_DEFAULT_MIN_W      160
#define KIRA_PIP_DEFAULT_MIN_H      90
#define KIRA_PIP_DEFAULT_MAX_W      640
#define KIRA_PIP_DEFAULT_MAX_H      480
#define KIRA_PIP_DEFAULT_SNAP_MS    180U
#define KIRA_PIP_DEFAULT_MAGNET_PX  48
#define KIRA_PIP_DEFAULT_IDLE_OP    KIRA_PIP_Q16_ONE       /* 100% opaque */
#define KIRA_PIP_DEFAULT_HOVER_OP   22938U                 /* ~35% opaque */
#define KIRA_PIP_DEFAULT_FADE_OUT   180U                   /* ms */
#define KIRA_PIP_DEFAULT_FADE_IN    220U                   /* ms */

/* Status / error codes */
#define KIRA_PIP_OK                  0
#define KIRA_PIP_ERR_ARGS           -1
#define KIRA_PIP_ERR_FULL           -2
#define KIRA_PIP_ERR_NOT_FOUND      -3
#define KIRA_PIP_ERR_STATE          -4
#define KIRA_PIP_ERR_BOUNDS         -5

typedef enum {
    KIRA_PIP_CORNER_TOP_LEFT     = 0,
    KIRA_PIP_CORNER_TOP_RIGHT    = 1,
    KIRA_PIP_CORNER_BOTTOM_LEFT  = 2,
    KIRA_PIP_CORNER_BOTTOM_RIGHT = 3
} kira_pip_corner_t;

typedef enum {
    KIRA_PIP_ASPECT_16_9   = 0,
    KIRA_PIP_ASPECT_4_3    = 1,
    KIRA_PIP_ASPECT_21_9   = 2,
    KIRA_PIP_ASPECT_1_1    = 3,
    KIRA_PIP_ASPECT_9_16   = 4,
    KIRA_PIP_ASPECT_CUSTOM = 5
} kira_pip_aspect_preset_t;

typedef enum {
    KIRA_PIP_HOVER_IDLE       = 0,
    KIRA_PIP_HOVER_FADING_OUT = 1,
    KIRA_PIP_HOVER_FADED      = 2,
    KIRA_PIP_HOVER_FADING_IN  = 3
} kira_pip_hover_state_t;

typedef struct {
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
} kira_pip_rect_t;

typedef struct {
    int32_t topbar;    /* Top system bar inset in px */
    int32_t dock;      /* Bottom dock inset in px */
    int32_t margin_x;  /* Left/right safe margin inset in px */
    int32_t margin_y;  /* Extra top/bottom safe margin inset in px */
} kira_pip_insets_t;

typedef struct {
    uint32_t num;      /* Width component (normalized by GCD) */
    uint32_t den;      /* Height component (normalized by GCD) */
} kira_pip_aspect_t;

typedef struct {
    int32_t min_width;
    int32_t min_height;
    int32_t max_width;
    int32_t max_height;
} kira_pip_size_limits_t;

typedef struct {
    uint32_t idle_opacity_q16;   /* Target opacity when not hovered (0..65536) */
    uint32_t hover_opacity_q16;  /* Target opacity when hovered (0..65536) */
    uint32_t fade_out_ms;        /* Duration to fade from idle -> hover */
    uint32_t fade_in_ms;         /* Duration to fade from hover -> idle */
    uint32_t hover_delay_ms;     /* Debounce delay before starting fade-out */
} kira_pip_fade_config_t;

typedef struct {
    const char *title;                 /* Optional window title (truncated to 63 chars) */
    kira_pip_aspect_t aspect;          /* Aspect ratio (if 0/0, defaults to 16:9) */
    int32_t initial_width;             /* Desired width (0 -> default 320px) */
    kira_pip_corner_t initial_corner;  /* Initial snapped corner */
    kira_pip_size_limits_t limits;     /* If all 0, manager defaults are used */
} kira_pip_create_params_t;

typedef struct {
    uint32_t id;
    bool active;
    bool visible;
    bool snapped;
    bool dragging;
    bool hovered;
    char title[KIRA_PIP_TITLE_MAX];

    kira_pip_rect_t rect;
    kira_pip_aspect_t aspect;
    kira_pip_size_limits_t limits;
    kira_pip_corner_t corner;

    /* Drag state */
    int32_t drag_offset_x;
    int32_t drag_offset_y;
    bool magnet_active;
    kira_pip_corner_t magnet_corner;

    /* Snap animation state (Q16.16 fixed-point ease-out) */
    bool animating_snap;
    int32_t anim_start_x;
    int32_t anim_start_y;
    int32_t anim_target_x;
    int32_t anim_target_y;
    uint32_t anim_elapsed_ms;
    uint32_t anim_duration_ms;

    /* Hover-opacity fade state */
    kira_pip_hover_state_t hover_state;
    uint32_t opacity_q16;
    uint32_t fade_start_opacity_q16;
    uint32_t fade_elapsed_ms;
    uint32_t hover_delay_elapsed_ms;
    bool hover_fade_enabled;

    /* Z-order (higher value = drawn on top) */
    uint32_t z_order;
} kira_pip_window_t;

typedef struct {
    kira_pip_rect_t viewport;
    kira_pip_insets_t insets;
    kira_pip_rect_t work_area;
    kira_pip_size_limits_t default_limits;
    kira_pip_fade_config_t fade_config;
    uint32_t snap_duration_ms;
    int32_t magnetic_threshold_px;
    uint32_t next_id;
    uint32_t next_z;
    size_t active_count;
    kira_pip_window_t windows[KIRA_PIP_MAX_WINDOWS];
} kira_pip_manager_t;

/* --------------------------------------------------------------------------
 * Initialization & Environment Configuration
 * -------------------------------------------------------------------------- */

/* Initialize manager with viewport dimensions and safe insets. */
int kira_pip_init(kira_pip_manager_t *mgr,
                  kira_pip_rect_t viewport,
                  kira_pip_insets_t insets);

/* Update viewport dimensions; re-clamps and re-snaps all active windows. */
int kira_pip_set_viewport(kira_pip_manager_t *mgr, kira_pip_rect_t viewport);

/* Update topbar/dock/margin insets; re-clamps and re-snaps all active windows. */
int kira_pip_set_insets(kira_pip_manager_t *mgr, kira_pip_insets_t insets);

/* Compute the effective safe work area inside viewport after applying insets. */
int kira_pip_get_work_area(const kira_pip_manager_t *mgr,
                           kira_pip_rect_t *out_work_area);

/* Configure default min/max resize limits for newly created windows. */
int kira_pip_set_default_limits(kira_pip_manager_t *mgr,
                                kira_pip_size_limits_t limits);

/* Configure hover-opacity fade parameters for the manager. */
int kira_pip_set_fade_config(kira_pip_manager_t *mgr,
                             kira_pip_fade_config_t config);

/* Configure magnetic snap animation duration and magnetic proximity radius. */
int kira_pip_set_snap_params(kira_pip_manager_t *mgr,
                             uint32_t snap_duration_ms,
                             int32_t magnetic_threshold_px);

/* --------------------------------------------------------------------------
 * Aspect Ratio & Geometry Helpers
 * -------------------------------------------------------------------------- */

/* Return canonical reduced aspect ratio for a preset. */
kira_pip_aspect_t kira_pip_aspect_from_preset(kira_pip_aspect_preset_t preset);

/* Reduce an arbitrary aspect ratio by GCD. Returns {0, 0} if invalid. */
kira_pip_aspect_t kira_pip_aspect_normalize(uint32_t num, uint32_t den);

/* Check whether (width, height) exactly satisfies aspect (width*den == height*num). */
bool kira_pip_aspect_is_exact(int32_t width,
                              int32_t height,
                              kira_pip_aspect_t aspect);

/*
 * Clamp requested width/height to [limits, work_area] while preserving exact
 * integer aspect ratio (multiples of reduced num:den whenever feasible).
 * If drive_by_height is true, target_height drives the scale; otherwise target_width.
 */
int kira_pip_clamp_size(kira_pip_aspect_t aspect,
                        kira_pip_size_limits_t limits,
                        kira_pip_rect_t work_area,
                        int32_t target_width,
                        int32_t target_height,
                        bool drive_by_height,
                        int32_t *out_width,
                        int32_t *out_height);

/* Compute exact snapped (x, y) coordinates for a given corner and window size. */
int kira_pip_corner_position(const kira_pip_manager_t *mgr,
                             kira_pip_corner_t corner,
                             int32_t width,
                             int32_t height,
                             int32_t *out_x,
                             int32_t *out_y);

/* Determine nearest corner to rect (with optional velocity projection in px/s). */
kira_pip_corner_t kira_pip_nearest_corner(const kira_pip_manager_t *mgr,
                                          kira_pip_rect_t rect,
                                          int32_t vel_x,
                                          int32_t vel_y);

/* --------------------------------------------------------------------------
 * Window Lifecycle & Query
 * -------------------------------------------------------------------------- */

int kira_pip_create(kira_pip_manager_t *mgr,
                    const kira_pip_create_params_t *params,
                    uint32_t *out_id);

int kira_pip_destroy(kira_pip_manager_t *mgr, uint32_t id);

const kira_pip_window_t *kira_pip_get(const kira_pip_manager_t *mgr, uint32_t id);

size_t kira_pip_count(const kira_pip_manager_t *mgr);

int kira_pip_set_visible(kira_pip_manager_t *mgr, uint32_t id, bool visible);

int kira_pip_raise(kira_pip_manager_t *mgr, uint32_t id);

/* Returns top-most visible window ID containing (px, py), or 0 if none. */
uint32_t kira_pip_hit_test(const kira_pip_manager_t *mgr, int32_t px, int32_t py);

/* --------------------------------------------------------------------------
 * Aspect-Locked Resizing
 * -------------------------------------------------------------------------- */

int kira_pip_set_limits(kira_pip_manager_t *mgr,
                        uint32_t id,
                        kira_pip_size_limits_t limits);

int kira_pip_set_aspect(kira_pip_manager_t *mgr,
                        uint32_t id,
                        kira_pip_aspect_t aspect);

int kira_pip_set_aspect_preset(kira_pip_manager_t *mgr,
                               uint32_t id,
                               kira_pip_aspect_preset_t preset);

/* Resize by target width, preserving exact aspect ratio and corner anchor. */
int kira_pip_resize_width(kira_pip_manager_t *mgr, uint32_t id, int32_t target_width);

/* Resize by target height, preserving exact aspect ratio and corner anchor. */
int kira_pip_resize_height(kira_pip_manager_t *mgr, uint32_t id, int32_t target_height);

/*
 * Interactive corner-handle resize: dragging `drag_corner` keeps the opposite
 * corner anchored while clamping to min/max limits and safe work area.
 */
int kira_pip_resize_from_corner(kira_pip_manager_t *mgr,
                                uint32_t id,
                                kira_pip_corner_t drag_corner,
                                int32_t target_width,
                                int32_t target_height);

/* --------------------------------------------------------------------------
 * Dragging & Magnetic Corner Snapping
 * -------------------------------------------------------------------------- */

int kira_pip_move(kira_pip_manager_t *mgr, uint32_t id, int32_t x, int32_t y);

int kira_pip_begin_drag(kira_pip_manager_t *mgr,
                        uint32_t id,
                        int32_t pointer_x,
                        int32_t pointer_y);

int kira_pip_update_drag(kira_pip_manager_t *mgr,
                         uint32_t id,
                         int32_t pointer_x,
                         int32_t pointer_y);

int kira_pip_end_drag(kira_pip_manager_t *mgr,
                      uint32_t id,
                      int32_t vel_x,
                      int32_t vel_y);

int kira_pip_snap_to_corner(kira_pip_manager_t *mgr,
                            uint32_t id,
                            kira_pip_corner_t corner,
                            bool animate);

int kira_pip_snap_nearest(kira_pip_manager_t *mgr,
                          uint32_t id,
                          bool animate);

/* --------------------------------------------------------------------------
 * Hover-Opacity Fade & Simulation Tick
 * -------------------------------------------------------------------------- */

int kira_pip_set_hover_fade_enabled(kira_pip_manager_t *mgr,
                                    uint32_t id,
                                    bool enabled);

int kira_pip_set_hover(kira_pip_manager_t *mgr, uint32_t id, bool hovered);

/* Update hover state across all windows based on pointer coordinates. */
uint32_t kira_pip_pointer_move(kira_pip_manager_t *mgr,
                               int32_t pointer_x,
                               int32_t pointer_y);

/* Advance all active snap animations and hover-opacity fades by dt_ms. */
int kira_pip_tick(kira_pip_manager_t *mgr, uint32_t dt_ms);

/* Convert Q16.16 opacity [0..65536] to 8-bit alpha [0..255]. */
uint8_t kira_pip_opacity_to_u8(uint32_t opacity_q16);

/* Convert Q16.16 opacity [0..65536] to permille [0..1000]. */
uint16_t kira_pip_opacity_to_permille(uint32_t opacity_q16);

#endif /* KIRA_PIP_H */
