/*
 * KiraOS v0.1.0-alpha — Module N190: Kira-AndroidDesktopInput
 * Unified Android Desktop / macOS / iOS / Linux input & focus multiplexer.
 *
 * Pure ISO C11, zero heap allocations, 0 B static .bss.
 */

#include "kira_w45_android_input.h"

#include <string.h>

static int kira_inmux_find_slot(const kira_w45_inmux_t *mux, uint32_t win_id)
{
    for (size_t i = 0U; i < KIRA_INMUX_MAX_WINDOWS; ++i) {
        if (mux->windows[i].active && mux->windows[i].win_id == win_id) {
            return (int)i;
        }
    }
    return -1;
}

static int kira_inmux_scale_coord(int64_t delta, uint32_t scale_q8, int32_t *out)
{
    if (delta < 0 || scale_q8 == 0U || out == NULL) {
        return KIRA_INMUX_ERR_INVALID;
    }

    int64_t scale64 = (int64_t)scale_q8;
    if (delta > (INT64_MAX / scale64)) {
        return KIRA_INMUX_ERR_OVERFLOW;
    }

    int64_t scaled = (delta * scale64) / (int64_t)KIRA_INMUX_SCALE_1X;
    if (scaled > (int64_t)INT32_MAX || scaled < (int64_t)INT32_MIN) {
        return KIRA_INMUX_ERR_OVERFLOW;
    }

    *out = (int32_t)scaled;
    return KIRA_INMUX_OK;
}

int kira_w45_inmux_init(kira_w45_inmux_t *mux)
{
    if (mux == NULL) {
        return KIRA_INMUX_ERR_INVALID;
    }
    (void)memset(mux, 0, sizeof(*mux));
    return KIRA_INMUX_OK;
}

int kira_w45_inmux_register_window(kira_w45_inmux_t *mux,
                                   uint32_t win_id,
                                   int32_t x,
                                   int32_t y,
                                   uint32_t w,
                                   uint32_t h,
                                   uint32_t scale_q8,
                                   uint32_t z_order,
                                   uint8_t kind)
{
    if (mux == NULL || win_id == 0U || w == 0U || h == 0U) {
        return KIRA_INMUX_ERR_INVALID;
    }
    if (scale_q8 == 0U || scale_q8 > KIRA_INMUX_SCALE_MAX_Q8) {
        return KIRA_INMUX_ERR_INVALID;
    }
    if (kind > (uint8_t)KIRA_SURFACE_KIND_ANDROID) {
        return KIRA_INMUX_ERR_INVALID;
    }

    int existing = kira_inmux_find_slot(mux, win_id);
    if (existing >= 0) {
        kira_w45_inmux_window_t *win = &mux->windows[(size_t)existing];
        win->x        = x;
        win->y        = y;
        win->w        = w;
        win->h        = h;
        win->scale_q8 = scale_q8;
        win->z_order  = z_order;
        win->kind     = kind;
        return KIRA_INMUX_OK;
    }

    if (mux->window_count >= KIRA_INMUX_MAX_WINDOWS) {
        return KIRA_INMUX_ERR_FULL;
    }

    for (size_t i = 0U; i < KIRA_INMUX_MAX_WINDOWS; ++i) {
        if (!mux->windows[i].active) {
            kira_w45_inmux_window_t *win = &mux->windows[i];
            win->win_id   = win_id;
            win->x        = x;
            win->y        = y;
            win->w        = w;
            win->h        = h;
            win->scale_q8 = scale_q8;
            win->z_order  = z_order;
            win->kind     = kind;
            win->active   = true;
            mux->window_count++;
            return KIRA_INMUX_OK;
        }
    }

    return KIRA_INMUX_ERR_FULL;
}

int kira_w45_inmux_route_pointer(kira_w45_inmux_t *mux,
                                 int32_t sx,
                                 int32_t sy,
                                 uint64_t ts_ms,
                                 uint32_t *out_win_id,
                                 int32_t *out_lx,
                                 int32_t *out_ly)
{
    if (mux == NULL || out_win_id == NULL || out_lx == NULL || out_ly == NULL) {
        return KIRA_INMUX_ERR_INVALID;
    }

    if (ts_ms > mux->last_pointer_ts_ms) {
        mux->last_pointer_ts_ms = ts_ms;
    }

    int64_t sx64 = (int64_t)sx;
    int64_t sy64 = (int64_t)sy;
    const kira_w45_inmux_window_t *best = NULL;

    for (size_t i = 0U; i < KIRA_INMUX_MAX_WINDOWS; ++i) {
        const kira_w45_inmux_window_t *win = &mux->windows[i];
        if (!win->active) {
            continue;
        }

        int64_t x0 = (int64_t)win->x;
        int64_t y0 = (int64_t)win->y;
        int64_t x1 = x0 + (int64_t)win->w;
        int64_t y1 = y0 + (int64_t)win->h;

        if (sx64 >= x0 && sx64 < x1 && sy64 >= y0 && sy64 < y1) {
            if (best == NULL || win->z_order >= best->z_order) {
                best = win;
            }
        }
    }

    if (best == NULL) {
        *out_win_id = 0U;
        *out_lx     = 0;
        *out_ly     = 0;
        mux->pointer_misses++;
        return KIRA_INMUX_ERR_NOT_FOUND;
    }

    int64_t dx = sx64 - (int64_t)best->x;
    int64_t dy = sy64 - (int64_t)best->y;
    int32_t lx = 0;
    int32_t ly = 0;

    int rc = kira_inmux_scale_coord(dx, best->scale_q8, &lx);
    if (rc != KIRA_INMUX_OK) {
        return rc;
    }

    rc = kira_inmux_scale_coord(dy, best->scale_q8, &ly);
    if (rc != KIRA_INMUX_OK) {
        return rc;
    }

    *out_win_id = best->win_id;
    *out_lx     = lx;
    *out_ly     = ly;
    mux->pointer_hits++;
    return KIRA_INMUX_OK;
}

int kira_w45_inmux_request_focus(kira_w45_inmux_t *mux,
                                 uint32_t win_id,
                                 uint64_t user_ts_ms,
                                 bool compositor_override)
{
    if (mux == NULL || win_id == 0U) {
        return KIRA_INMUX_ERR_INVALID;
    }

    if (kira_inmux_find_slot(mux, win_id) < 0) {
        return KIRA_INMUX_ERR_NOT_FOUND;
    }

    if (!mux->has_focus) {
        mux->focused_win_id = win_id;
        mux->has_focus      = true;
        mux->active_ts_ms   = user_ts_ms;
        mux->focus_grants++;
        return KIRA_INMUX_OK;
    }

    if (mux->focused_win_id == win_id) {
        if (user_ts_ms > mux->active_ts_ms) {
            mux->active_ts_ms = user_ts_ms;
        }
        mux->focus_grants++;
        return KIRA_INMUX_OK;
    }

    if (compositor_override) {
        mux->focused_win_id = win_id;
        if (user_ts_ms > mux->active_ts_ms) {
            mux->active_ts_ms = user_ts_ms;
        }
        mux->focus_grants++;
        return KIRA_INMUX_OK;
    }

    if (user_ts_ms >= mux->active_ts_ms) {
        mux->focused_win_id = win_id;
        mux->active_ts_ms   = user_ts_ms;
        mux->focus_grants++;
        return KIRA_INMUX_OK;
    }

    mux->focus_denials++;
    return KIRA_INMUX_ERR_DENIED;
}

int kira_w45_inmux_selftest(void)
{
    kira_w45_inmux_t mux;
    uint32_t hit_win = 0U;
    int32_t  lx      = 0;
    int32_t  ly      = 0;

    if (kira_w45_inmux_init(NULL) != KIRA_INMUX_ERR_INVALID) {
        return 1;
    }
    if (kira_w45_inmux_init(&mux) != KIRA_INMUX_OK) {
        return 2;
    }

    /* Validate invalid registration parameters */
    if (kira_w45_inmux_register_window(&mux, 0U, 0, 0, 100U, 100U, KIRA_INMUX_SCALE_1X, 1U,
                                       (uint8_t)KIRA_SURFACE_KIND_NATIVE) != KIRA_INMUX_ERR_INVALID) {
        return 3;
    }
    if (kira_w45_inmux_register_window(&mux, 1U, 0, 0, 0U, 100U, KIRA_INMUX_SCALE_1X, 1U,
                                       (uint8_t)KIRA_SURFACE_KIND_NATIVE) != KIRA_INMUX_ERR_INVALID) {
        return 4;
    }
    if (kira_w45_inmux_register_window(&mux, 1U, 0, 0, 100U, 100U, 0U, 1U,
                                       (uint8_t)KIRA_SURFACE_KIND_NATIVE) != KIRA_INMUX_ERR_INVALID) {
        return 5;
    }
    if (kira_w45_inmux_register_window(&mux, 1U, 0, 0, 100U, 100U, KIRA_INMUX_SCALE_1X, 1U,
                                       99U) != KIRA_INMUX_ERR_INVALID) {
        return 6;
    }

    /* Register overlapping Native (1.0x), macOS (2.0x), iOS (1.5x), Android (2.0x) windows */
    if (kira_w45_inmux_register_window(&mux, 10U, 100, 200, 800U, 600U, KIRA_INMUX_SCALE_1X,
                                       1U, (uint8_t)KIRA_SURFACE_KIND_NATIVE) != KIRA_INMUX_OK) {
        return 7;
    }
    if (kira_w45_inmux_register_window(&mux, 20U, 200, 250, 500U, 400U, KIRA_INMUX_SCALE_2X,
                                       5U, (uint8_t)KIRA_SURFACE_KIND_ANDROID) != KIRA_INMUX_OK) {
        return 8;
    }
    if (kira_w45_inmux_register_window(&mux, 30U, -1920, -100, 1920U, 1080U, 384U,
                                       2U, (uint8_t)KIRA_SURFACE_KIND_MACOS) != KIRA_INMUX_OK) {
        return 9;
    }
    if (kira_w45_inmux_register_window(&mux, 40U, 1000, 100, 400U, 800U, KIRA_INMUX_SCALE_2X,
                                       3U, (uint8_t)KIRA_SURFACE_KIND_IOS) != KIRA_INMUX_OK) {
        return 10;
    }

    /* Hit test overlap: Android window (z=5) must win over Native (z=1) with 2.0x HiDPI scaling */
    if (kira_w45_inmux_route_pointer(&mux, 250, 280, 1000ULL, &hit_win, &lx, &ly) != KIRA_INMUX_OK) {
        return 11;
    }
    if (hit_win != 20U || lx != 100 || ly != 60) {
        return 12;
    }

    /* Hit test non-overlapping Native window (1.0x) */
    if (kira_w45_inmux_route_pointer(&mux, 150, 220, 1010ULL, &hit_win, &lx, &ly) != KIRA_INMUX_OK) {
        return 13;
    }
    if (hit_win != 10U || lx != 50 || ly != 20) {
        return 14;
    }

    /* Hit test negative multi-monitor coordinates with 1.5x (384/256) scaling */
    if (kira_w45_inmux_route_pointer(&mux, -1900, -60, 1020ULL, &hit_win, &lx, &ly) != KIRA_INMUX_OK) {
        return 15;
    }
    if (hit_win != 30U || lx != 30 || ly != 60) {
        return 16;
    }

    /* Pointer miss */
    if (kira_w45_inmux_route_pointer(&mux, 5000, 5000, 1030ULL, &hit_win, &lx, &ly) != KIRA_INMUX_ERR_NOT_FOUND) {
        return 17;
    }
    if (hit_win != 0U || lx != 0 || ly != 0) {
        return 18;
    }

    /* Focus-stealing guard */
    if (kira_w45_inmux_request_focus(&mux, 10U, 1000ULL, false) != KIRA_INMUX_OK) {
        return 19;
    }
    if (!mux.has_focus || mux.focused_win_id != 10U || mux.active_ts_ms != 1000ULL) {
        return 20;
    }

    /* Background steal with stale timestamp must be denied */
    if (kira_w45_inmux_request_focus(&mux, 20U, 999ULL, false) != KIRA_INMUX_ERR_DENIED) {
        return 21;
    }
    if (mux.focused_win_id != 10U || mux.focus_denials != 1ULL) {
        return 22;
    }

    /* Background focus with valid user timestamp (>= active_ts_ms) must succeed */
    if (kira_w45_inmux_request_focus(&mux, 20U, 1000ULL, false) != KIRA_INMUX_OK) {
        return 23;
    }
    if (mux.focused_win_id != 20U || mux.active_ts_ms != 1000ULL) {
        return 24;
    }

    /* Compositor override allows focus change even with older timestamp without regressing active_ts_ms */
    if (kira_w45_inmux_request_focus(&mux, 30U, 500ULL, true) != KIRA_INMUX_OK) {
        return 25;
    }
    if (mux.focused_win_id != 30U || mux.active_ts_ms != 1000ULL) {
        return 26;
    }

    /* Integer overflow safety on extreme bounds + 2.0x HiDPI scale */
    kira_w45_inmux_t ovf_mux;
    if (kira_w45_inmux_init(&ovf_mux) != KIRA_INMUX_OK) {
        return 27;
    }
    if (kira_w45_inmux_register_window(&ovf_mux, 1U, INT32_MIN, 0, UINT32_MAX, 100U,
                                       KIRA_INMUX_SCALE_2X, 1U,
                                       (uint8_t)KIRA_SURFACE_KIND_ANDROID) != KIRA_INMUX_OK) {
        return 28;
    }
    if (kira_w45_inmux_route_pointer(&ovf_mux, INT32_MAX - 1, 10, 2000ULL,
                                     &hit_win, &lx, &ly) != KIRA_INMUX_ERR_OVERFLOW) {
        return 29;
    }

    /* Capacity limit check (16 windows max, 17th fails, update existing succeeds) */
    kira_w45_inmux_t cap_mux;
    if (kira_w45_inmux_init(&cap_mux) != KIRA_INMUX_OK) {
        return 30;
    }
    for (uint32_t id = 1U; id <= KIRA_INMUX_MAX_WINDOWS; ++id) {
        if (kira_w45_inmux_register_window(&cap_mux, id, (int32_t)(id * 10U), 0, 50U, 50U,
                                           KIRA_INMUX_SCALE_1X, id,
                                           (uint8_t)(id % 4U)) != KIRA_INMUX_OK) {
            return 31;
        }
    }
    if (kira_w45_inmux_register_window(&cap_mux, 17U, 0, 0, 50U, 50U, KIRA_INMUX_SCALE_1X,
                                       17U, (uint8_t)KIRA_SURFACE_KIND_NATIVE) != KIRA_INMUX_ERR_FULL) {
        return 32;
    }
    if (kira_w45_inmux_register_window(&cap_mux, 1U, 0, 0, 60U, 60U, KIRA_INMUX_SCALE_2X,
                                       20U, (uint8_t)KIRA_SURFACE_KIND_ANDROID) != KIRA_INMUX_OK) {
        return 33;
    }

    return 0;
}
