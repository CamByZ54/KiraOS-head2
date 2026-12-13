#ifndef KIRA_WM_H
#define KIRA_WM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_WM_INVALID_ID            0U
#define KIRA_WM_MAX_WINDOWS           32U
#define KIRA_WM_TITLE_MAX             64U
#define KIRA_WM_TITLEBAR_H            32
#define KIRA_WM_MIN_WIDTH             120
#define KIRA_WM_MIN_HEIGHT            64
#define KIRA_WM_HANG_STALLED_MS       1500ULL
#define KIRA_WM_HANG_UNRESPONSIVE_MS  5000ULL

typedef enum kira_wm_hang_state_t {
    KIRA_WM_HANG_ALIVE = 0,
    KIRA_WM_HANG_STALLED_1500MS = 1,
    KIRA_WM_HANG_UNRESPONSIVE_5000MS = 2
} kira_wm_hang_state_t;

typedef struct {
    uint32_t id;
    char     title[KIRA_WM_TITLE_MAX];
    int32_t  x;
    int32_t  y;
    int32_t  w;
    int32_t  h;
    uint32_t z_order;
    bool     focused;
    bool     minimized;
    bool     maximized;
    bool     dragging;

    /* Internal/restore state managed by the WM */
    bool     active;
    int32_t  restore_x;
    int32_t  restore_y;
    int32_t  restore_w;
    int32_t  restore_h;

    /* Z3 KiraWatchdogUX & peer pidfd focus-gating state (RFC-W25-T2) */
    int                  peer_pidfd;
    uint32_t             ping_serial;
    uint64_t             last_pong_ms;
    kira_wm_hang_state_t hang_state;
} kira_window_t;

typedef struct {
    kira_window_t windows[KIRA_WM_MAX_WINDOWS];
    size_t        window_count;
    uint32_t      next_id;

    int32_t       screen_w;
    int32_t       screen_h;
    int32_t       work_x;
    int32_t       work_y;
    int32_t       work_w;
    int32_t       work_h;
    int32_t       titlebar_h;

    uint32_t      focused_id;
    uint32_t      dragging_id;
    int32_t       drag_offset_x;
    int32_t       drag_offset_y;

    /* Session-lock focus barrier state (RFC-W19-T2) */
    bool          session_locked;
    uint32_t      pre_lock_focused_id;
} kira_wm_t;

typedef void (*kira_wm_iter_fn)(const kira_window_t *win, void *userdata);

/* Lifecycle & display geometry */
void kira_wm_init(kira_wm_t *wm, int32_t screen_w, int32_t screen_h);
void kira_wm_set_work_area(kira_wm_t *wm, int32_t x, int32_t y, int32_t w, int32_t h);
void kira_wm_set_titlebar_height(kira_wm_t *wm, int32_t height);

/* Session-lock focus barrier (denies client focus-stealing/activation while locked) */
void kira_wm_set_locked(kira_wm_t *wm, bool locked);
bool kira_wm_is_locked(const kira_wm_t *wm);

/* Unified floating / PiP rule matcher across Wayland & XWayland */
bool kira_wm_should_float_unified(const char *app_id,
                                  const char *title,
                                  bool is_transient,
                                  bool is_xwayland);

/* Window creation & lookup */
uint32_t kira_wm_create_window(kira_wm_t *wm, const char *title,
                               int32_t x, int32_t y, int32_t w, int32_t h);
kira_window_t *kira_wm_get_window(kira_wm_t *wm, uint32_t id);
const kira_window_t *kira_wm_get_window_const(const kira_wm_t *wm, uint32_t id);
const kira_window_t *kira_wm_get_focused(const kira_wm_t *wm);
size_t kira_wm_window_count(const kira_wm_t *wm);

/* Z-order & focus management */
bool kira_wm_raise(kira_wm_t *wm, uint32_t id);
bool kira_wm_focus(kira_wm_t *wm, uint32_t id);

/* Geometry & state toggles */
bool kira_wm_move_window(kira_wm_t *wm, uint32_t id, int32_t x, int32_t y);
bool kira_wm_resize_window(kira_wm_t *wm, uint32_t id, int32_t w, int32_t h);
bool kira_wm_toggle_minimize(kira_wm_t *wm, uint32_t id);
bool kira_wm_toggle_maximize(kira_wm_t *wm, uint32_t id);
bool kira_wm_close_window(kira_wm_t *wm, uint32_t id);

/* Hit-testing (respects z-order occlusion and skips minimized windows) */
uint32_t kira_wm_hit_test(const kira_wm_t *wm, int32_t px, int32_t py);
uint32_t kira_wm_hit_test_titlebar(const kira_wm_t *wm, int32_t px, int32_t py);

/* Pointer drag lifecycle with screen-bounds clamping */
uint32_t kira_wm_drag_start(kira_wm_t *wm, int32_t px, int32_t py);
bool     kira_wm_drag_move(kira_wm_t *wm, int32_t px, int32_t py);
void     kira_wm_drag_end(kira_wm_t *wm);

/* Compositor rendering order (bottom-to-top by z_order) */
size_t kira_wm_for_each_bottom_to_top(const kira_wm_t *wm,
                                      bool include_minimized,
                                      kira_wm_iter_fn cb,
                                      void *userdata);
size_t kira_wm_get_render_order(const kira_wm_t *wm,
                                uint32_t *out_ids,
                                size_t max_ids,
                                bool include_minimized);

/* Z3 KiraWatchdogUX: non-destructive hang tracking & focused peer pidfd sensor gating */
bool   kira_wm_set_peer_pidfd(kira_wm_t *wm, uint32_t id, int peer_pidfd);
bool   kira_wm_record_pong(kira_wm_t *wm, uint32_t id, uint32_t serial, uint64_t now_ms);
size_t kira_wm_watchdog_tick(kira_wm_t *wm, uint64_t now_ms);
bool   kira_wm_sensor_allowed(const kira_wm_t *wm, int peer_pidfd);
int    kira_wm_watchdog_selftest(void);

#endif
