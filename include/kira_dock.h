#ifndef KIRA_DOCK_H
#define KIRA_DOCK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.1.0 Desktop Dock & Alt-Tab MRU Switcher Engine
 * Pure C11, 100% self-contained, zero external libraries, zero -lm dependency.
 *
 * Capabilities:
 *   - Pinned and transient running app slot management with deterministic
 *     ordering (pinned apps first, unpinned running apps after separator)
 *   - Unread notification badge counters with overflow-safe arithmetic and
 *     compact display formatting ("1".."99", "99+")
 *   - Smooth C1-continuous Q16.16 fixed-point hover magnification curve
 *     (pure integer arithmetic, zero floating-point/libm dependency)
 *   - Screen-edge dock layout (bottom, left, right) with pointer hit-testing
 *     returning hovered/clicked app slots
 *   - Interactive Alt+Tab / Alt+Shift+Tab MRU app switcher with snapshot
 *     cycling, wrap-around, commit (MRU promotion), and cancel semantics
 */

#define KIRA_DOCK_MAX_SLOTS      64U
#define KIRA_DOCK_ID_MAX         64U
#define KIRA_DOCK_TITLE_MAX      64U
#define KIRA_DOCK_ICON_MAX       64U

/* Fixed-point Q16.16 constants */
#define KIRA_DOCK_Q16_SHIFT      16
#define KIRA_DOCK_Q16_ONE        (1 << KIRA_DOCK_Q16_SHIFT) /* 65536 = 1.0x */
#define KIRA_DOCK_Q16_HALF       (1 << (KIRA_DOCK_Q16_SHIFT - 1))

/* Status / error codes */
#define KIRA_DOCK_OK              0
#define KIRA_DOCK_ERR_ARGS       -1
#define KIRA_DOCK_ERR_FULL       -2
#define KIRA_DOCK_ERR_NOT_FOUND  -3
#define KIRA_DOCK_ERR_EMPTY      -4
#define KIRA_DOCK_ERR_STATE      -5

typedef enum {
    KIRA_DOCK_EDGE_BOTTOM = 0,
    KIRA_DOCK_EDGE_LEFT   = 1,
    KIRA_DOCK_EDGE_RIGHT  = 2
} kira_dock_edge_t;

typedef enum {
    KIRA_DOCK_CLICK_NONE     = 0,
    KIRA_DOCK_CLICK_LAUNCHED = 1,
    KIRA_DOCK_CLICK_FOCUSED  = 2
} kira_dock_click_action_t;

typedef struct {
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
} kira_dock_rect_t;

typedef struct {
    int32_t          screen_width;
    int32_t          screen_height;
    kira_dock_edge_t edge;
    int32_t          base_icon_size;    /* Base unmagnified icon size in px */
    int32_t          max_scale_q16;     /* Peak hover scale in Q16.16 (>= Q16_ONE) */
    int32_t          influence_radius;  /* Magnification falloff radius in px */
    int32_t          icon_spacing;      /* Gap between adjacent icons in px */
    int32_t          separator_gap;     /* Extra gap between pinned & running */
    int32_t          padding_x;         /* Horizontal dock container padding */
    int32_t          padding_y;         /* Vertical dock container padding */
    int32_t          edge_margin;       /* Distance from screen edge in px */
} kira_dock_config_t;

typedef struct {
    char             app_id[KIRA_DOCK_ID_MAX];
    char             title[KIRA_DOCK_TITLE_MAX];
    char             icon_name[KIRA_DOCK_ICON_MAX];
    bool             pinned;
    bool             running;
    bool             focused;
    uint32_t         window_count;
    uint32_t         unread_count;
    uint64_t         mru_seq;           /* Monotonic activation sequence */
    int32_t          scale_q16;         /* Computed Q16.16 magnification scale */
    int32_t          rest_center;       /* Rest center along primary axis */
    int32_t          center_x;          /* Final layout center X */
    int32_t          center_y;          /* Final layout center Y */
    kira_dock_rect_t rect;              /* Final hit-testable bounding box */
} kira_dock_slot_t;

typedef struct {
    bool   active;
    size_t count;
    size_t selected_index;
    char   app_ids[KIRA_DOCK_MAX_SLOTS][KIRA_DOCK_ID_MAX];
} kira_dock_switcher_t;

typedef struct {
    kira_dock_config_t   config;
    kira_dock_slot_t     slots[KIRA_DOCK_MAX_SLOTS];
    size_t               slot_count;
    size_t               pinned_count;
    uint64_t             mru_clock;
    bool                 pointer_active;
    int32_t              pointer_x;
    int32_t              pointer_y;
    int32_t              hovered_slot;  /* -1 when no slot is hovered */
    kira_dock_rect_t     bar_rect;      /* Computed outer dock container rect */
    kira_dock_switcher_t switcher;
} kira_dock_t;

/* Configuration & lifecycle */
void kira_dock_config_default(kira_dock_config_t *cfg,
                              int32_t screen_width,
                              int32_t screen_height);
int  kira_dock_init(kira_dock_t *dock, const kira_dock_config_t *cfg);
void kira_dock_reset(kira_dock_t *dock);

/* Pinned & running app slot management */
int  kira_dock_pin(kira_dock_t *dock,
                   const char *app_id,
                   const char *title,
                   const char *icon_name);
int  kira_dock_unpin(kira_dock_t *dock, const char *app_id);
int  kira_dock_move_pinned(kira_dock_t *dock,
                           const char *app_id,
                           size_t new_index);

int  kira_dock_app_launch(kira_dock_t *dock,
                          const char *app_id,
                          const char *title,
                          const char *icon_name);
int  kira_dock_app_focus(kira_dock_t *dock, const char *app_id);
int  kira_dock_app_close_window(kira_dock_t *dock, const char *app_id);
int  kira_dock_app_terminate(kira_dock_t *dock, const char *app_id);

/* Slot lookup & inspection */
int32_t kira_dock_find_slot(const kira_dock_t *dock, const char *app_id);
const kira_dock_slot_t *kira_dock_get_slot(const kira_dock_t *dock,
                                           size_t index);
size_t kira_dock_running_count(const kira_dock_t *dock);

/* Unread badge counters */
int      kira_dock_set_unread(kira_dock_t *dock,
                              const char *app_id,
                              uint32_t count);
int      kira_dock_add_unread(kira_dock_t *dock,
                              const char *app_id,
                              int32_t delta);
int      kira_dock_clear_unread(kira_dock_t *dock, const char *app_id);
uint64_t kira_dock_total_unread(const kira_dock_t *dock);
int      kira_dock_format_badge(uint32_t count, char *buf, size_t buf_size);

/* Pure integer Q16.16 hover magnification curve & layout */
int32_t kira_dock_magnify_curve_q16(int32_t dist_px,
                                    int32_t radius_px,
                                    int32_t max_scale_q16);
int     kira_dock_layout(kira_dock_t *dock);

/* Pointer tracking & hit-testing */
int32_t kira_dock_hit_test(const kira_dock_t *dock, int32_t px, int32_t py);
int32_t kira_dock_pointer_move(kira_dock_t *dock, int32_t px, int32_t py);
void    kira_dock_pointer_leave(kira_dock_t *dock);
kira_dock_click_action_t kira_dock_pointer_click(kira_dock_t *dock,
                                                 int32_t px,
                                                 int32_t py,
                                                 int32_t *out_slot_index);

/* MRU (Alt+Tab) app switcher */
size_t kira_dock_get_mru(const kira_dock_t *dock,
                         int32_t *out_slot_indices,
                         size_t max_count);
int    kira_dock_switcher_begin(kira_dock_t *dock, bool reverse);
int    kira_dock_switcher_step(kira_dock_t *dock, int32_t delta);
int    kira_dock_switcher_commit(kira_dock_t *dock,
                                 char *out_app_id,
                                 size_t out_app_id_size);
void   kira_dock_switcher_cancel(kira_dock_t *dock);
const char *kira_dock_switcher_selected_id(const kira_dock_t *dock);

/* Human-readable status string */
const char *kira_dock_strerror(int err);

#endif /* KIRA_DOCK_H */
