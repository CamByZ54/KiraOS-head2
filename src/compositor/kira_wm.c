/*
 * kira_wm.c — KiraOS v0.5.0 Multi-Window Manager
 * Pure C11, zero external dependencies.
 * Manages window lifecycle, z-order stacking, focus tracking, titlebar hit-testing,
 * bounds-clamped dragging, minimize/maximize/close transitions, session-lock focus
 * barrier, unified Wayland/XWayland floating/PiP matching, Z3 KiraWatchdogUX hang
 * state tracking with focused peer pidfd sensor gating, and compositor bottom-to-top
 * rendering iteration.
 */

#include "kira_wm.h"

#include <string.h>

static int32_t clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (hi < lo) {
        return lo;
    }
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool str_contains_icase(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
        return false;
    }
    for (size_t i = 0; haystack[i] != '\0'; i++) {
        size_t j = 0;
        while (needle[j] != '\0' && haystack[i + j] != '\0' &&
               ascii_lower(haystack[i + j]) == ascii_lower(needle[j])) {
            j++;
        }
        if (needle[j] == '\0') {
            return true;
        }
    }
    return false;
}

static void clamp_window_geometry(const kira_wm_t *wm, kira_window_t *win) {
    int32_t min_w = KIRA_WM_MIN_WIDTH;
    int32_t min_h = KIRA_WM_MIN_HEIGHT;

    if (wm->work_w < min_w) {
        min_w = wm->work_w;
    }
    if (wm->work_h < min_h) {
        min_h = wm->work_h;
    }

    win->w = clamp_i32(win->w, min_w, wm->work_w);
    win->h = clamp_i32(win->h, min_h, wm->work_h);

    int32_t max_x = wm->work_x + wm->work_w - win->w;
    int32_t max_y = wm->work_y + wm->work_h - win->h;
    win->x = clamp_i32(win->x, wm->work_x, max_x);
    win->y = clamp_i32(win->y, wm->work_y, max_y);
}

static void copy_title(char dst[KIRA_WM_TITLE_MAX], const char *src) {
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1U < KIRA_WM_TITLE_MAX && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static kira_window_t *find_window_mut(kira_wm_t *wm, uint32_t id) {
    if (!wm || id == KIRA_WM_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        if (wm->windows[i].active && wm->windows[i].id == id) {
            return &wm->windows[i];
        }
    }
    return NULL;
}

static const kira_window_t *find_window_const(const kira_wm_t *wm, uint32_t id) {
    if (!wm || id == KIRA_WM_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        if (wm->windows[i].active && wm->windows[i].id == id) {
            return &wm->windows[i];
        }
    }
    return NULL;
}

static void clear_all_focus(kira_wm_t *wm) {
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        if (wm->windows[i].active) {
            wm->windows[i].focused = false;
        }
    }
    wm->focused_id = KIRA_WM_INVALID_ID;
}

static void focus_topmost_visible(kira_wm_t *wm) {
    clear_all_focus(wm);

    if (wm->session_locked) {
        return;
    }

    kira_window_t *best = NULL;
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        kira_window_t *w = &wm->windows[i];
        if (!w->active || w->minimized) {
            continue;
        }
        if (!best || w->z_order > best->z_order) {
            best = w;
        }
    }

    if (best) {
        best->focused = true;
        wm->focused_id = best->id;
    }
}

static bool point_in_rect(int32_t px, int32_t py,
                          int32_t rx, int32_t ry, int32_t rw, int32_t rh) {
    return (px >= rx) && (px < rx + rw) && (py >= ry) && (py < ry + rh);
}

void kira_wm_init(kira_wm_t *wm, int32_t screen_w, int32_t screen_h) {
    if (!wm) {
        return;
    }
    memset(wm, 0, sizeof(*wm));

    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        wm->windows[i].peer_pidfd = -1;
        wm->windows[i].hang_state = KIRA_WM_HANG_ALIVE;
    }

    if (screen_w < KIRA_WM_MIN_WIDTH) {
        screen_w = KIRA_WM_MIN_WIDTH;
    }
    if (screen_h < KIRA_WM_MIN_HEIGHT) {
        screen_h = KIRA_WM_MIN_HEIGHT;
    }

    wm->screen_w            = screen_w;
    wm->screen_h            = screen_h;
    wm->work_x              = 0;
    wm->work_y              = 0;
    wm->work_w              = screen_w;
    wm->work_h              = screen_h;
    wm->titlebar_h          = KIRA_WM_TITLEBAR_H;
    wm->next_id             = 1U;
    wm->focused_id          = KIRA_WM_INVALID_ID;
    wm->dragging_id         = KIRA_WM_INVALID_ID;
    wm->session_locked      = false;
    wm->pre_lock_focused_id = KIRA_WM_INVALID_ID;
}

void kira_wm_set_work_area(kira_wm_t *wm, int32_t x, int32_t y, int32_t w, int32_t h) {
    if (!wm) {
        return;
    }
    int32_t clamped_x = clamp_i32(x, 0, wm->screen_w - 1);
    int32_t clamped_y = clamp_i32(y, 0, wm->screen_h - 1);
    int32_t max_w = wm->screen_w - clamped_x;
    int32_t max_h = wm->screen_h - clamped_y;

    if (w < 1) {
        w = max_w;
    }
    if (h < 1) {
        h = max_h;
    }

    wm->work_x = clamped_x;
    wm->work_y = clamped_y;
    wm->work_w = clamp_i32(w, 1, max_w);
    wm->work_h = clamp_i32(h, 1, max_h);

    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        kira_window_t *win = &wm->windows[i];
        if (!win->active) {
            continue;
        }
        if (win->maximized) {
            win->x = wm->work_x;
            win->y = wm->work_y;
            win->w = wm->work_w;
            win->h = wm->work_h;
        } else {
            clamp_window_geometry(wm, win);
        }
    }
}

void kira_wm_set_titlebar_height(kira_wm_t *wm, int32_t height) {
    if (!wm || height <= 0) {
        return;
    }
    wm->titlebar_h = height;
}

void kira_wm_set_locked(kira_wm_t *wm, bool locked) {
    if (!wm || wm->session_locked == locked) {
        return;
    }

    if (locked) {
        wm->pre_lock_focused_id = wm->focused_id;
        kira_wm_drag_end(wm);
        clear_all_focus(wm);
        wm->session_locked = true;
    } else {
        wm->session_locked = false;
        uint32_t restore_id = wm->pre_lock_focused_id;
        wm->pre_lock_focused_id = KIRA_WM_INVALID_ID;

        kira_window_t *prev = find_window_mut(wm, restore_id);
        if (prev && !prev->minimized) {
            clear_all_focus(wm);
            prev->focused  = true;
            wm->focused_id = prev->id;
        } else {
            focus_topmost_visible(wm);
        }
    }
}

bool kira_wm_is_locked(const kira_wm_t *wm) {
    return wm ? wm->session_locked : false;
}

bool kira_wm_should_float_unified(const char *app_id,
                                  const char *title,
                                  bool is_transient,
                                  bool is_xwayland) {
    /*
     * Unified floating/PiP rule matcher across both native Wayland and XWayland
     * surfaces (avoiding COSMIC #1911 / #3647 divergence where PiP or XWayland
     * windows with NULL/empty app_id fail to float).
     */
    (void)is_xwayland;

    if (is_transient) {
        return true;
    }

    if (title && title[0] != '\0') {
        static const char *const k_float_titles[] = {
            "picture-in-picture",
            "picture in picture",
            "picture_in_picture",
            "video popout",
            "mini player",
            "miniplayer",
            "pop-out",
            "file operation progress",
            "confirm to replace files",
            "authentication required",
            "polkit"
        };
        for (size_t i = 0; i < sizeof(k_float_titles) / sizeof(k_float_titles[0]); i++) {
            if (str_contains_icase(title, k_float_titles[i])) {
                return true;
            }
        }
    }

    if (app_id && app_id[0] != '\0') {
        static const char *const k_float_app_ids[] = {
            "xdg-desktop-portal",
            "polkit-kde-authentication-agent",
            "polkit-gnome",
            "pavucontrol",
            "blueman-manager",
            "nm-connection-editor",
            "kira-pip",
            "kira-dialog",
            "kira-auth",
            "kira-polkit"
        };
        for (size_t i = 0; i < sizeof(k_float_app_ids) / sizeof(k_float_app_ids[0]); i++) {
            if (str_contains_icase(app_id, k_float_app_ids[i])) {
                return true;
            }
        }
    }

    return false;
}

uint32_t kira_wm_create_window(kira_wm_t *wm, const char *title,
                               int32_t x, int32_t y, int32_t w, int32_t h) {
    if (!wm || wm->window_count >= KIRA_WM_MAX_WINDOWS) {
        return KIRA_WM_INVALID_ID;
    }

    kira_window_t *slot = NULL;
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        if (!wm->windows[i].active) {
            slot = &wm->windows[i];
            break;
        }
    }
    if (!slot) {
        return KIRA_WM_INVALID_ID;
    }

    memset(slot, 0, sizeof(*slot));
    slot->id           = wm->next_id++;
    if (wm->next_id == KIRA_WM_INVALID_ID) {
        wm->next_id = 1U;
    }
    copy_title(slot->title, title);
    slot->x            = x;
    slot->y            = y;
    slot->w            = w;
    slot->h            = h;
    slot->z_order      = (uint32_t)wm->window_count;
    slot->active       = true;
    slot->peer_pidfd   = -1;
    slot->ping_serial  = 0U;
    slot->last_pong_ms = 0ULL;
    slot->hang_state   = KIRA_WM_HANG_ALIVE;

    clamp_window_geometry(wm, slot);
    slot->restore_x = slot->x;
    slot->restore_y = slot->y;
    slot->restore_w = slot->w;
    slot->restore_h = slot->h;

    wm->window_count++;

    if (!wm->session_locked) {
        clear_all_focus(wm);
        slot->focused  = true;
        wm->focused_id = slot->id;
    }

    return slot->id;
}

kira_window_t *kira_wm_get_window(kira_wm_t *wm, uint32_t id) {
    return find_window_mut(wm, id);
}

const kira_window_t *kira_wm_get_window_const(const kira_wm_t *wm, uint32_t id) {
    return find_window_const(wm, id);
}

const kira_window_t *kira_wm_get_focused(const kira_wm_t *wm) {
    if (!wm || wm->session_locked || wm->focused_id == KIRA_WM_INVALID_ID) {
        return NULL;
    }
    return find_window_const(wm, wm->focused_id);
}

size_t kira_wm_window_count(const kira_wm_t *wm) {
    return wm ? wm->window_count : 0U;
}

bool kira_wm_raise(kira_wm_t *wm, uint32_t id) {
    if (!wm || wm->session_locked) {
        return false;
    }
    kira_window_t *target = find_window_mut(wm, id);
    if (!target) {
        return false;
    }

    uint32_t old_z = target->z_order;
    uint32_t top_z = (uint32_t)(wm->window_count - 1U);
    if (old_z != top_z) {
        for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
            kira_window_t *w = &wm->windows[i];
            if (w->active && w->z_order > old_z) {
                w->z_order--;
            }
        }
        target->z_order = top_z;
    }
    return true;
}

bool kira_wm_focus(kira_wm_t *wm, uint32_t id) {
    if (!wm || wm->session_locked) {
        return false;
    }
    kira_window_t *target = find_window_mut(wm, id);
    if (!target) {
        return false;
    }
    if (target->minimized) {
        target->minimized = false;
    }
    kira_wm_raise(wm, id);
    clear_all_focus(wm);
    target->focused = true;
    wm->focused_id  = target->id;
    return true;
}

bool kira_wm_move_window(kira_wm_t *wm, uint32_t id, int32_t x, int32_t y) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win || win->maximized) {
        return false;
    }
    win->x = x;
    win->y = y;
    clamp_window_geometry(wm, win);
    return true;
}

bool kira_wm_resize_window(kira_wm_t *wm, uint32_t id, int32_t w, int32_t h) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win || win->maximized) {
        return false;
    }
    win->w = w;
    win->h = h;
    clamp_window_geometry(wm, win);
    return true;
}

bool kira_wm_toggle_minimize(kira_wm_t *wm, uint32_t id) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win) {
        return false;
    }

    if (!win->minimized) {
        win->minimized = true;
        if (wm->dragging_id == win->id) {
            win->dragging   = false;
            wm->dragging_id = KIRA_WM_INVALID_ID;
        }
        if (win->focused) {
            focus_topmost_visible(wm);
        }
    } else {
        win->minimized = false;
        kira_wm_focus(wm, id);
    }
    return true;
}

bool kira_wm_toggle_maximize(kira_wm_t *wm, uint32_t id) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win) {
        return false;
    }

    if (wm->dragging_id == win->id) {
        win->dragging   = false;
        wm->dragging_id = KIRA_WM_INVALID_ID;
    }

    if (!win->maximized) {
        win->restore_x = win->x;
        win->restore_y = win->y;
        win->restore_w = win->w;
        win->restore_h = win->h;

        win->x         = wm->work_x;
        win->y         = wm->work_y;
        win->w         = wm->work_w;
        win->h         = wm->work_h;
        win->maximized = true;
        win->minimized = false;
        kira_wm_focus(wm, id);
    } else {
        win->maximized = false;
        win->x         = win->restore_x;
        win->y         = win->restore_y;
        win->w         = win->restore_w;
        win->h         = win->restore_h;
        clamp_window_geometry(wm, win);
        kira_wm_focus(wm, id);
    }
    return true;
}

bool kira_wm_close_window(kira_wm_t *wm, uint32_t id) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win) {
        return false;
    }

    uint32_t closed_z = win->z_order;
    bool was_focused  = win->focused;

    if (wm->dragging_id == win->id) {
        wm->dragging_id = KIRA_WM_INVALID_ID;
    }
    if (wm->pre_lock_focused_id == win->id) {
        wm->pre_lock_focused_id = KIRA_WM_INVALID_ID;
    }

    memset(win, 0, sizeof(*win));
    win->peer_pidfd = -1;
    win->hang_state = KIRA_WM_HANG_ALIVE;
    wm->window_count--;

    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        kira_window_t *other = &wm->windows[i];
        if (other->active && other->z_order > closed_z) {
            other->z_order--;
        }
    }

    if (was_focused) {
        focus_topmost_visible(wm);
    }
    return true;
}

uint32_t kira_wm_hit_test(const kira_wm_t *wm, int32_t px, int32_t py) {
    if (!wm) {
        return KIRA_WM_INVALID_ID;
    }

    const kira_window_t *hit = NULL;
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        const kira_window_t *w = &wm->windows[i];
        if (!w->active || w->minimized) {
            continue;
        }
        if (point_in_rect(px, py, w->x, w->y, w->w, w->h)) {
            if (!hit || w->z_order > hit->z_order) {
                hit = w;
            }
        }
    }
    return hit ? hit->id : KIRA_WM_INVALID_ID;
}

uint32_t kira_wm_hit_test_titlebar(const kira_wm_t *wm, int32_t px, int32_t py) {
    if (!wm) {
        return KIRA_WM_INVALID_ID;
    }

    uint32_t top_id = kira_wm_hit_test(wm, px, py);
    if (top_id == KIRA_WM_INVALID_ID) {
        return KIRA_WM_INVALID_ID;
    }

    const kira_window_t *top = find_window_const(wm, top_id);
    if (!top) {
        return KIRA_WM_INVALID_ID;
    }

    int32_t tb_h = wm->titlebar_h;
    if (tb_h > top->h) {
        tb_h = top->h;
    }

    if (point_in_rect(px, py, top->x, top->y, top->w, tb_h)) {
        return top->id;
    }
    return KIRA_WM_INVALID_ID;
}

uint32_t kira_wm_drag_start(kira_wm_t *wm, int32_t px, int32_t py) {
    if (!wm || wm->session_locked) {
        return KIRA_WM_INVALID_ID;
    }

    if (wm->dragging_id != KIRA_WM_INVALID_ID) {
        kira_wm_drag_end(wm);
    }

    uint32_t id = kira_wm_hit_test_titlebar(wm, px, py);
    if (id == KIRA_WM_INVALID_ID) {
        return KIRA_WM_INVALID_ID;
    }

    kira_window_t *win = find_window_mut(wm, id);
    if (!win) {
        return KIRA_WM_INVALID_ID;
    }

    kira_wm_focus(wm, id);

    /* Unmaximize smoothly on titlebar drag, preserving proportional horizontal grip */
    if (win->maximized) {
        int32_t rel_x = px - win->x;
        int32_t old_w = win->w > 0 ? win->w : 1;
        int32_t new_w = win->restore_w;
        int32_t new_h = win->restore_h;
        int32_t grip_x = (int32_t)(((int64_t)rel_x * (int64_t)new_w) / (int64_t)old_w);

        win->maximized = false;
        win->w         = new_w;
        win->h         = new_h;
        win->x         = px - grip_x;
        win->y         = py - (py - win->y);
        clamp_window_geometry(wm, win);
    }

    win->dragging     = true;
    wm->dragging_id   = win->id;
    wm->drag_offset_x = px - win->x;
    wm->drag_offset_y = py - win->y;

    return win->id;
}

bool kira_wm_drag_move(kira_wm_t *wm, int32_t px, int32_t py) {
    if (!wm || wm->session_locked || wm->dragging_id == KIRA_WM_INVALID_ID) {
        return false;
    }

    kira_window_t *win = find_window_mut(wm, wm->dragging_id);
    if (!win || !win->dragging || win->minimized) {
        wm->dragging_id = KIRA_WM_INVALID_ID;
        return false;
    }

    win->x = px - wm->drag_offset_x;
    win->y = py - wm->drag_offset_y;
    clamp_window_geometry(wm, win);
    return true;
}

void kira_wm_drag_end(kira_wm_t *wm) {
    if (!wm || wm->dragging_id == KIRA_WM_INVALID_ID) {
        return;
    }
    kira_window_t *win = find_window_mut(wm, wm->dragging_id);
    if (win) {
        win->dragging = false;
    }
    wm->dragging_id   = KIRA_WM_INVALID_ID;
    wm->drag_offset_x = 0;
    wm->drag_offset_y = 0;
}

size_t kira_wm_for_each_bottom_to_top(const kira_wm_t *wm,
                                      bool include_minimized,
                                      kira_wm_iter_fn cb,
                                      void *userdata) {
    if (!wm) {
        return 0U;
    }

    size_t visited = 0U;
    for (uint32_t z = 0U; z < (uint32_t)wm->window_count; z++) {
        for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
            const kira_window_t *w = &wm->windows[i];
            if (!w->active || w->z_order != z) {
                continue;
            }
            if (!include_minimized && w->minimized) {
                break;
            }
            if (cb) {
                cb(w, userdata);
            }
            visited++;
            break;
        }
    }
    return visited;
}

size_t kira_wm_get_render_order(const kira_wm_t *wm,
                                uint32_t *out_ids,
                                size_t max_ids,
                                bool include_minimized) {
    if (!wm) {
        return 0U;
    }

    size_t count = 0U;
    for (uint32_t z = 0U; z < (uint32_t)wm->window_count; z++) {
        for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
            const kira_window_t *w = &wm->windows[i];
            if (!w->active || w->z_order != z) {
                continue;
            }
            if (!include_minimized && w->minimized) {
                break;
            }
            if (out_ids && count < max_ids) {
                out_ids[count] = w->id;
            }
            count++;
            break;
        }
    }
    return count;
}

bool kira_wm_set_peer_pidfd(kira_wm_t *wm, uint32_t id, int peer_pidfd) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win) {
        return false;
    }
    win->peer_pidfd = (peer_pidfd >= 0) ? peer_pidfd : -1;
    return true;
}

bool kira_wm_record_pong(kira_wm_t *wm, uint32_t id, uint32_t serial, uint64_t now_ms) {
    kira_window_t *win = find_window_mut(wm, id);
    if (!win) {
        return false;
    }
    win->ping_serial  = serial;
    win->last_pong_ms = now_ms;
    win->hang_state   = KIRA_WM_HANG_ALIVE;
    return true;
}

size_t kira_wm_watchdog_tick(kira_wm_t *wm, uint64_t now_ms) {
    if (!wm) {
        return 0U;
    }

    size_t hung_count = 0U;
    for (size_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        kira_window_t *w = &wm->windows[i];
        if (!w->active) {
            continue;
        }

        uint64_t elapsed_ms = (now_ms >= w->last_pong_ms)
                              ? (now_ms - w->last_pong_ms)
                              : 0ULL;

        /* Non-destructive UX state transitions only (never silent SIGKILL). */
        if (elapsed_ms >= KIRA_WM_HANG_UNRESPONSIVE_MS) {
            w->hang_state = KIRA_WM_HANG_UNRESPONSIVE_5000MS;
            hung_count++;
        } else if (elapsed_ms >= KIRA_WM_HANG_STALLED_MS) {
            w->hang_state = KIRA_WM_HANG_STALLED_1500MS;
            hung_count++;
        } else {
            w->hang_state = KIRA_WM_HANG_ALIVE;
        }
    }

    return hung_count;
}

bool kira_wm_sensor_allowed(const kira_wm_t *wm, int peer_pidfd) {
    if (!wm || peer_pidfd < 0) {
        return false;
    }

    const kira_window_t *focused = kira_wm_get_focused(wm);
    if (!focused || !focused->active || !focused->focused || focused->minimized) {
        return false;
    }
    if (focused->peer_pidfd < 0) {
        return false;
    }

    return focused->peer_pidfd == peer_pidfd;
}

int kira_wm_watchdog_selftest(void) {
    kira_wm_t wm;
    kira_wm_init(&wm, 1920, 1080);

    uint32_t w1_id = kira_wm_create_window(&wm, "AppOne", 40, 40, 640, 480);
    uint32_t w2_id = kira_wm_create_window(&wm, "AppTwo", 120, 120, 640, 480);
    if (w1_id == KIRA_WM_INVALID_ID || w2_id == KIRA_WM_INVALID_ID) {
        return -1;
    }

    const kira_window_t *w1 = kira_wm_get_window_const(&wm, w1_id);
    const kira_window_t *w2 = kira_wm_get_window_const(&wm, w2_id);
    if (!w1 || !w2) {
        return -2;
    }
    if (w1->peer_pidfd != -1 || w2->peer_pidfd != -1 ||
        w1->ping_serial != 0U || w2->ping_serial != 0U ||
        w1->last_pong_ms != 0ULL || w2->last_pong_ms != 0ULL ||
        w1->hang_state != KIRA_WM_HANG_ALIVE || w2->hang_state != KIRA_WM_HANG_ALIVE) {
        return -3;
    }

    /* Negative or unbound pidfds must never be allowed sensor access. */
    if (kira_wm_sensor_allowed(&wm, -1) || kira_wm_sensor_allowed(&wm, 101)) {
        return -4;
    }

    if (!kira_wm_set_peer_pidfd(&wm, w1_id, 101) ||
        !kira_wm_set_peer_pidfd(&wm, w2_id, 202)) {
        return -5;
    }

    /* w2 is currently focused; only pidfd 202 should be allowed. */
    if (!kira_wm_sensor_allowed(&wm, 202) ||
        kira_wm_sensor_allowed(&wm, 101) ||
        kira_wm_sensor_allowed(&wm, -1)) {
        return -6;
    }

    /* Session lock must deny sensor access; unlock restores focus gating. */
    kira_wm_set_locked(&wm, true);
    if (kira_wm_sensor_allowed(&wm, 202)) {
        return -7;
    }
    kira_wm_set_locked(&wm, false);
    if (!kira_wm_sensor_allowed(&wm, 202)) {
        return -8;
    }

    /* Switching focus to w1 transfers sensor gating to pidfd 101. */
    if (!kira_wm_focus(&wm, w1_id) ||
        !kira_wm_sensor_allowed(&wm, 101) ||
        kira_wm_sensor_allowed(&wm, 202)) {
        return -9;
    }

    /* Watchdog threshold checks: <1500ms ALIVE, >=1500ms STALLED, >=5000ms UNRESPONSIVE. */
    if (!kira_wm_record_pong(&wm, w1_id, 1U, 1000ULL) ||
        !kira_wm_record_pong(&wm, w2_id, 1U, 1000ULL)) {
        return -10;
    }

    if (kira_wm_watchdog_tick(&wm, 2499ULL) != 0U ||
        w1->hang_state != KIRA_WM_HANG_ALIVE ||
        w2->hang_state != KIRA_WM_HANG_ALIVE) {
        return -11;
    }

    if (kira_wm_watchdog_tick(&wm, 2500ULL) != 2U ||
        w1->hang_state != KIRA_WM_HANG_STALLED_1500MS ||
        w2->hang_state != KIRA_WM_HANG_STALLED_1500MS ||
        kira_wm_window_count(&wm) != 2U) {
        return -12;
    }

    /* Pong on w1 recovers w1 to ALIVE while w2 continues toward UNRESPONSIVE. */
    if (!kira_wm_record_pong(&wm, w1_id, 2U, 3000ULL) ||
        w1->hang_state != KIRA_WM_HANG_ALIVE ||
        w1->ping_serial != 2U ||
        w1->last_pong_ms != 3000ULL) {
        return -13;
    }

    if (kira_wm_watchdog_tick(&wm, 5999ULL) != 2U ||
        w1->hang_state != KIRA_WM_HANG_STALLED_1500MS ||
        w2->hang_state != KIRA_WM_HANG_STALLED_1500MS) {
        return -14;
    }

    /* At t=6000ms, w2 is 5000ms past last pong -> UNRESPONSIVE without closing/SIGKILL. */
    if (kira_wm_watchdog_tick(&wm, 6000ULL) != 2U ||
        w1->hang_state != KIRA_WM_HANG_STALLED_1500MS ||
        w2->hang_state != KIRA_WM_HANG_UNRESPONSIVE_5000MS ||
        kira_wm_window_count(&wm) != 2U ||
        !w2->active) {
        return -15;
    }

    /* Late pong recovers w2 from UNRESPONSIVE back to ALIVE. */
    if (!kira_wm_record_pong(&wm, w2_id, 3U, 6100ULL) ||
        w2->hang_state != KIRA_WM_HANG_ALIVE) {
        return -16;
    }

    /* Closing w1 revokes its sensor eligibility and transfers focus to w2. */
    if (!kira_wm_close_window(&wm, w1_id) ||
        kira_wm_sensor_allowed(&wm, 101) ||
        !kira_wm_sensor_allowed(&wm, 202)) {
        return -17;
    }

    return 0;
}
