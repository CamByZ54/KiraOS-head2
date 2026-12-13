/*
 * KiraOS Freestanding Zero-Heap Bare-Metal Multi-Window Compositor
 * Manages up to 16 windows in static slots with z-order stacking,
 * focus switching, bounds-clamped move/resize, and hit-testing.
 */

#include "kira_gfx_wm.h"
#include "kira_gfx_font.h"

static void copy_title(char *dst, size_t cap, const char *src) {
    if (cap == 0U) return;
    size_t i = 0;
    if (src != NULL) {
        while (src[i] != '\0' && i + 1U < cap) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

static int32_t find_slot_by_id(const kira_wm_t *wm, uint32_t win_id) {
    if (wm == NULL || win_id == 0U) {
        return -1;
    }
    for (uint32_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        if (wm->windows[i].active && wm->windows[i].id == win_id) {
            return (int32_t)i;
        }
    }
    return -1;
}

void kira_wm_init(kira_wm_t *wm) {
    if (wm == NULL) {
        return;
    }
    for (uint32_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        wm->windows[i].id = 0U;
        wm->windows[i].active = false;
        wm->windows[i].visible = false;
        wm->windows[i].x = 0;
        wm->windows[i].y = 0;
        wm->windows[i].w = 0;
        wm->windows[i].h = 0;
        wm->windows[i].title[0] = '\0';
        wm->z_order[i] = 0U;
    }
    wm->z_count = 0U;
    wm->focused_slot = -1;
    wm->next_id = 1U;
}

int kira_wm_create(kira_wm_t *wm, const char *title,
                   int32_t x, int32_t y, int32_t w, int32_t h,
                   uint32_t *out_win_id) {
    if (wm == NULL || out_win_id == NULL) {
        return KIRA_GFX_ERR_INVAL;
    }
    if (wm->z_count >= KIRA_WM_MAX_WINDOWS) {
        return KIRA_GFX_ERR_BOUNDS;
    }
    int32_t slot = -1;
    for (uint32_t i = 0; i < KIRA_WM_MAX_WINDOWS; i++) {
        if (!wm->windows[i].active) {
            slot = (int32_t)i;
            break;
        }
    }
    if (slot < 0) {
        return KIRA_GFX_ERR_BOUNDS;
    }
    if (w < KIRA_WM_MIN_W) w = KIRA_WM_MIN_W;
    if (h < KIRA_WM_MIN_H) h = KIRA_WM_MIN_H;

    kira_window_t *win = &wm->windows[slot];
    win->id = wm->next_id++;
    win->active = true;
    win->visible = true;
    win->x = x;
    win->y = y;
    win->w = w;
    win->h = h;
    copy_title(win->title, sizeof(win->title), title);

    wm->z_order[wm->z_count++] = (uint32_t)slot;
    wm->focused_slot = slot;
    *out_win_id = win->id;
    return KIRA_GFX_OK;
}

int kira_wm_destroy(kira_wm_t *wm, uint32_t win_id) {
    int32_t slot = find_slot_by_id(wm, win_id);
    if (slot < 0) {
        return KIRA_GFX_ERR_INVAL;
    }
    wm->windows[slot].active = false;
    wm->windows[slot].visible = false;
    wm->windows[slot].id = 0U;

    uint32_t new_count = 0U;
    for (uint32_t i = 0; i < wm->z_count; i++) {
        if (wm->z_order[i] != (uint32_t)slot) {
            wm->z_order[new_count++] = wm->z_order[i];
        }
    }
    wm->z_count = new_count;

    if (wm->focused_slot == slot) {
        wm->focused_slot = (wm->z_count > 0U) ? (int32_t)wm->z_order[wm->z_count - 1U] : -1;
    }
    return KIRA_GFX_OK;
}

int kira_wm_focus(kira_wm_t *wm, uint32_t win_id) {
    int32_t slot = find_slot_by_id(wm, win_id);
    if (slot < 0) {
        return KIRA_GFX_ERR_INVAL;
    }
    uint32_t pos = wm->z_count;
    for (uint32_t i = 0; i < wm->z_count; i++) {
        if (wm->z_order[i] == (uint32_t)slot) {
            pos = i;
            break;
        }
    }
    if (pos < wm->z_count) {
        for (uint32_t i = pos; i + 1U < wm->z_count; i++) {
            wm->z_order[i] = wm->z_order[i + 1U];
        }
        wm->z_order[wm->z_count - 1U] = (uint32_t)slot;
    }
    wm->focused_slot = slot;
    return KIRA_GFX_OK;
}

int kira_wm_move_resize(kira_wm_t *wm, uint32_t win_id,
                        int32_t x, int32_t y, int32_t w, int32_t h,
                        uint32_t screen_w, uint32_t screen_h) {
    int32_t slot = find_slot_by_id(wm, win_id);
    if (slot < 0 || screen_w == 0U || screen_h == 0U) {
        return KIRA_GFX_ERR_INVAL;
    }
    int64_t nw = (w < KIRA_WM_MIN_W) ? KIRA_WM_MIN_W : (int64_t)w;
    int64_t nh = (h < KIRA_WM_MIN_H) ? KIRA_WM_MIN_H : (int64_t)h;
    if (nw > (int64_t)screen_w) nw = (int64_t)screen_w;
    if (nh > (int64_t)screen_h) nh = (int64_t)screen_h;

    int64_t nx = (int64_t)x;
    int64_t ny = (int64_t)y;
    if (nx < 0) nx = 0;
    if (ny < 0) ny = 0;
    if (nx + nw > (int64_t)screen_w) nx = (int64_t)screen_w - nw;
    if (ny + nh > (int64_t)screen_h) ny = (int64_t)screen_h - nh;

    wm->windows[slot].x = (int32_t)nx;
    wm->windows[slot].y = (int32_t)ny;
    wm->windows[slot].w = (int32_t)nw;
    wm->windows[slot].h = (int32_t)nh;
    return KIRA_GFX_OK;
}

int32_t kira_wm_hit_test(const kira_wm_t *wm, int32_t px, int32_t py) {
    if (wm == NULL) {
        return -1;
    }
    /* Walk top-to-bottom in z-order */
    for (uint32_t rev = wm->z_count; rev > 0U; rev--) {
        uint32_t slot = wm->z_order[rev - 1U];
        if (slot >= KIRA_WM_MAX_WINDOWS) {
            continue;
        }
        const kira_window_t *w = &wm->windows[slot];
        if (!w->active || !w->visible) {
            continue;
        }
        int64_t x0 = (int64_t)w->x;
        int64_t y0 = (int64_t)w->y;
        int64_t x1 = x0 + (int64_t)w->w;
        int64_t y1 = y0 + (int64_t)w->h;
        if ((int64_t)px >= x0 && (int64_t)px < x1 &&
            (int64_t)py >= y0 && (int64_t)py < y1) {
            return (int32_t)w->id;
        }
    }
    return -1;
}

void kira_wm_render(const kira_wm_t *wm, kira_fb_t *fb,
                    const kira_gfx_theme_t *theme) {
    if (wm == NULL || fb == NULL || theme == NULL) {
        return;
    }
    for (uint32_t i = 0; i < wm->z_count; i++) {
        uint32_t slot = wm->z_order[i];
        if (slot >= KIRA_WM_MAX_WINDOWS) {
            continue;
        }
        const kira_window_t *w = &wm->windows[slot];
        if (!w->active || !w->visible) {
            continue;
        }
        bool focused = ((int32_t)slot == wm->focused_slot);

        /* Soft drop shadow */
        kira_fb_fill_rect(fb, (int32_t)((int64_t)w->x + 4),
                          (int32_t)((int64_t)w->y + 4),
                          w->w, w->h, 0x38000000U);

        /* Window body */
        uint32_t body = focused ? theme->surface_elevated : theme->surface_base;
        kira_fb_fill_rect(fb, w->x, w->y, w->w, w->h, body);

        /* Titlebar */
        uint32_t tbar = focused ? theme->accent_primary : theme->surface_base;
        uint32_t ttxt = focused ? theme->text_on_accent : theme->text_secondary;
        kira_fb_fill_rect(fb, w->x, w->y, w->w, KIRA_WM_TITLEBAR_H, tbar);

        /* Title text */
        kira_gfx_draw_text(fb, (int32_t)((int64_t)w->x + 12),
                           (int32_t)((int64_t)w->y + 6),
                           w->title, ttxt, 0U);

        /* Crisp 1px/2px border */
        uint32_t border = focused ? theme->border_focused : theme->border_subtle;
        kira_fb_draw_rect_outline(fb, w->x, w->y, w->w, w->h, focused ? 2 : 1, border);
    }
}
