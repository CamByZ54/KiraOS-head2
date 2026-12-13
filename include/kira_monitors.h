#ifndef KIRA_MONITORS_H
#define KIRA_MONITORS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_MONITORS_OK               0
#define KIRA_MONITORS_ERR_INVALID     -1
#define KIRA_MONITORS_ERR_FULL        -2
#define KIRA_MONITORS_ERR_DUPLICATE   -3
#define KIRA_MONITORS_ERR_NOT_FOUND   -4
#define KIRA_MONITORS_ERR_EMPTY       -5
#define KIRA_MONITORS_ERR_INACTIVE    -6
#define KIRA_MONITORS_ERR_BUFFER_SMALL -7

/* Engine limits and DPI constants */
#define KIRA_MONITORS_MAX              8U
#define KIRA_MONITOR_NAME_MAX          32U
#define KIRA_MONITOR_MIN_SCALE_PCT     50U
#define KIRA_MONITOR_MAX_SCALE_PCT     400U
#define KIRA_MONITOR_DEFAULT_SCALE_PCT 100U
#define KIRA_MONITOR_BASE_DPI          96U

/* Wayland wp_fractional_scale_v1 constants (120 == 1.0x) */
#define KIRA_MONITOR_FRAC_SCALE_BASE_120 120U
#define KIRA_MONITOR_FRAC_SCALE_MIN_120  120U
#define KIRA_MONITOR_FRAC_SCALE_MAX_120  480U

/* Virtual desktop arrangement modes */
typedef enum {
    EXTEND_RIGHT = 0,
    EXTEND_LEFT  = 1,
    EXTEND_ABOVE = 2,
    MIRROR       = 3
} kira_monitor_layout_mode_t;

/* Axis-aligned rectangle in virtual desktop logical coordinates */
typedef struct {
    int32_t  x;
    int32_t  y;
    uint32_t width;
    uint32_t height;
} kira_monitor_rect_t;

/* Input specification for registering a monitor */
typedef struct {
    uint32_t id;
    char     name[KIRA_MONITOR_NAME_MAX];
    uint32_t width;      /* Physical width in pixels (> 0) */
    uint32_t height;     /* Physical height in pixels (> 0) */
    uint32_t refresh_hz; /* Refresh rate in Hz (> 0) */
    uint32_t scale_pct;  /* DPI scale percentage [50..400] */
    bool     primary;    /* Primary display flag (must be active if true) */
    bool     active;     /* Enabled/active state */
} kira_monitor_spec_t;

/* Managed monitor record with computed virtual desktop geometry */
typedef struct {
    uint32_t id;
    char     name[KIRA_MONITOR_NAME_MAX];
    uint32_t width;          /* Physical pixel width */
    uint32_t height;         /* Physical pixel height */
    uint32_t refresh_hz;     /* Refresh rate in Hz */
    uint32_t scale_pct;      /* DPI scale percentage [50..400] */
    bool     primary;        /* True if designated primary display */
    bool     active;         /* True if currently enabled in layout */
    int32_t  x;              /* Virtual desktop logical X origin */
    int32_t  y;              /* Virtual desktop logical Y origin */
    uint32_t logical_width;  /* DPI-scaled logical width (>= 1) */
    uint32_t logical_height; /* DPI-scaled logical height (>= 1) */
} kira_monitor_t;

/* Multi-monitor layout & DPI arrangement engine state */
typedef struct {
    kira_monitor_t             monitors[KIRA_MONITORS_MAX];
    size_t                     count;
    kira_monitor_layout_mode_t layout_mode;
    bool                       initialized;
} kira_monitors_t;

/* Initializes the multi-monitor manager to an empty state (default EXTEND_RIGHT). */
int kira_monitors_init(kira_monitors_t *mgr);

/* Clears all registered monitors while keeping the manager initialized. */
void kira_monitors_reset(kira_monitors_t *mgr);

/* Registers a new monitor (up to KIRA_MONITORS_MAX = 8).
 * Computes logical_width/logical_height from physical dimensions and scale_pct. */
int kira_monitors_add(kira_monitors_t *mgr, const kira_monitor_spec_t *spec);

/* Removes a monitor by ID. If it was primary, promotes the first remaining active monitor. */
int kira_monitors_remove(kira_monitors_t *mgr, uint32_t id);

/* Finds a monitor by ID, returning NULL if not found or invalid. */
const kira_monitor_t *kira_monitors_find(const kira_monitors_t *mgr, uint32_t id);

/* Returns the current active primary monitor, or NULL if none is set. */
const kira_monitor_t *kira_monitors_get_primary(const kira_monitors_t *mgr);

/* Returns total registered monitors / currently active monitors. */
size_t kira_monitors_count(const kira_monitors_t *mgr);
size_t kira_monitors_active_count(const kira_monitors_t *mgr);

/* Enables or disables a monitor. Disabling the primary monitor clears its primary flag
 * and promotes another active monitor if one exists. */
int kira_monitors_set_active(kira_monitors_t *mgr, uint32_t id, bool active);

/* Designates an active monitor as the primary display. */
int kira_monitors_set_primary(kira_monitors_t *mgr, uint32_t id);

/* Updates a monitor's DPI scale percentage [50..400] and recomputes logical dimensions. */
int kira_monitors_set_scale(kira_monitors_t *mgr, uint32_t id, uint32_t scale_pct);

/* Updates a monitor's physical resolution and refresh rate, recomputing logical dimensions. */
int kira_monitors_set_mode(kira_monitors_t *mgr,
                           uint32_t id,
                           uint32_t width,
                           uint32_t height,
                           uint32_t refresh_hz);

/* Manually sets a monitor's virtual desktop logical origin (for custom topologies). */
int kira_monitors_set_position(kira_monitors_t *mgr, uint32_t id, int32_t x, int32_t y);

/* Computes virtual desktop coordinates for all active monitors using the given mode:
 * - EXTEND_RIGHT: anchor at (0, 0), subsequent active monitors extend to +X.
 * - EXTEND_LEFT:  anchor at (0, 0), subsequent active monitors extend to -X.
 * - EXTEND_ABOVE: anchor at (0, 0), subsequent active monitors extend to -Y.
 * - MIRROR:       all active monitors placed at (0, 0).
 * The primary monitor (or first active monitor if no primary) serves as the anchor. */
int kira_monitors_arrange(kira_monitors_t *mgr, kira_monitor_layout_mode_t mode);

/* Shifts all active monitors uniformly so the bounding box origin becomes (0, 0). */
int kira_monitors_normalize_origin(kira_monitors_t *mgr);

/* Computes the axis-aligned bounding box enclosing all active monitors. */
int kira_monitors_bounding_box(const kira_monitors_t *mgr,
                               kira_monitor_rect_t *out_bbox);

/* Hit-tests logical virtual desktop coordinates (x, y) against all active monitors
 * using half-open bounds [mon.x, mon.x + logical_width) x [mon.y, mon.y + logical_height).
 * When monitors overlap (e.g. MIRROR), prefers the primary monitor. */
int kira_monitors_hit_test(const kira_monitors_t *mgr,
                           int32_t x,
                           int32_t y,
                           uint32_t *out_id);

/* Clamps cursor coordinates (x, y) to the nearest valid pixel inside an active monitor.
 * If (x, y) already lies inside an active monitor, returns (x, y) unchanged.
 * Otherwise projects (x, y) to the closest point across all active monitors (minimum
 * squared Euclidean distance, preferring the primary monitor on ties). */
int kira_monitors_clamp_cursor(const kira_monitors_t *mgr,
                               int32_t x,
                               int32_t y,
                               int32_t *out_x,
                               int32_t *out_y,
                               uint32_t *out_id);

/* Computes the active monitor with maximum 64-bit overlap area against the logical
 * window rectangle [win_x, win_x + win_w) x [win_y, win_y + win_h) for zero-restart
 * cross-DPI output migration. Writes its Wayland wp_fractional_scale_v1 scale
 * (120 == 1.0x, clamped to [120, 480]) to out_scale_120 and its index in m->monitors[]
 * to out_monitor_idx (if non-NULL). Ties prefer the primary monitor; if the window does
 * not overlap any active monitor, falls back to the active primary (or first active)
 * monitor. */
int kira_monitors_window_target_scale_120(const kira_monitors_t *m,
                                          int32_t win_x,
                                          int32_t win_y,
                                          int32_t win_w,
                                          int32_t win_h,
                                          uint32_t *out_scale_120,
                                          uint32_t *out_monitor_idx);

/* DPI & coordinate conversion utilities */
uint32_t kira_monitor_logical_dim(uint32_t physical_px, uint32_t scale_pct);
uint32_t kira_monitor_effective_dpi(uint32_t scale_pct);

/* Converts virtual desktop logical (lx, ly) to monitor-local physical pixels (px, py). */
int kira_monitor_logical_to_physical(const kira_monitor_t *mon,
                                     int32_t lx,
                                     int32_t ly,
                                     int32_t *out_px,
                                     int32_t *out_py);

/* Converts monitor-local physical pixels (px, py) to virtual desktop logical (lx, ly). */
int kira_monitor_physical_to_logical(const kira_monitor_t *mon,
                                     int32_t px,
                                     int32_t py,
                                     int32_t *out_lx,
                                     int32_t *out_ly);

/* Returns a human-readable string for a layout mode. */
const char *kira_monitors_layout_mode_str(kira_monitor_layout_mode_t mode);

/* Formats a compact diagnostic summary of active monitors and bounding box. */
int kira_monitors_format_summary(const kira_monitors_t *mgr, char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MONITORS_H */
