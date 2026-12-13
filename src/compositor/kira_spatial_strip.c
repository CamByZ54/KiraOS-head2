#include "kira_spatial_strip.h"

#include <string.h>

/*
 * RFC-W30-T2 P7 Trimmed:
 *   - Scrollable Spatial Strip (per-monitor isolated state, 0 B heap, 0 B BSS)
 *   - WCAG 2.2 C40 Dual-Ring Focus Indicator (>= 18.4:1 contrast, >= 2px @ 120, >= 3px @ 180)
 *
 * WCAG 2.2 relative luminance verification for chosen ARGB pairs:
 *   Standard:
 *     outer = 0xFF080B10 (sRGB #080B10, L = 0.00315)
 *     inner = 0xFFF8FAFC (sRGB #F8FAFC, L = 0.95354)
 *     contrast = (0.95354 + 0.05) / (0.00315 + 0.05) = 18.88:1 (>= 18.4:1)
 *   High Contrast:
 *     outer = 0xFF000000 (sRGB #000000, L = 0.00000)
 *     inner = 0xFFFFFFFF (sRGB #FFFFFF, L = 1.00000)
 *     contrast = (1.00000 + 0.05) / (0.00000 + 0.05) = 21.00:1 (>= 18.4:1)
 */

#define KIRA_STRIP_MAX_GAP_PX       256
#define KIRA_FOCUS_SCALE_1X         120U
#define KIRA_FOCUS_SCALE_MAX        480U
#define KIRA_FOCUS_OUTER_STD_ARGB   0xFF080B10U
#define KIRA_FOCUS_INNER_STD_ARGB   0xFFF8FAFCU
#define KIRA_FOCUS_OUTER_HC_ARGB    0xFF000000U
#define KIRA_FOCUS_INNER_HC_ARGB    0xFFFFFFFFU

static bool preset_is_valid(kira_col_preset_t preset)
{
    switch (preset) {
    case KIRA_COL_THIRD:
    case KIRA_COL_HALF:
    case KIRA_COL_TWOTHIRD:
    case KIRA_COL_FULL:
        return true;
    default:
        return false;
    }
}

static int32_t compute_col_pixel_w(uint16_t width_milli, int32_t work_w, int32_t gap_px)
{
    int64_t raw = ((int64_t)work_w * (int64_t)width_milli) / 1000;
    int32_t pw  = (int32_t)raw;

    if (pw > gap_px) {
        pw -= gap_px;
    }
    if (pw > work_w) {
        pw = work_w;
    }
    if (work_w >= KIRA_WM_MIN_WIDTH) {
        if (pw < KIRA_WM_MIN_WIDTH) {
            pw = KIRA_WM_MIN_WIDTH;
        }
    } else if (pw < 1) {
        pw = 1;
    }
    return pw;
}

static void recompute_strip_geometry(kira_strip_state_t *st, int32_t work_w)
{
    int32_t cursor = st->gap_px;

    for (uint8_t i = 0U; i < st->col_count; ++i) {
        if (work_w > 0) {
            st->cols[i].pixel_w = compute_col_pixel_w(st->cols[i].width_milli, work_w, st->gap_px);
        }
        st->cols[i].strip_x = cursor;
        cursor += st->cols[i].pixel_w + st->gap_px;
    }
}

static int32_t clamp_camera_x(const kira_strip_state_t *st, int32_t target, int32_t work_w)
{
    int32_t total_w = 0;
    int32_t max_cam = 0;

    if (st->col_count > 0U) {
        const kira_strip_col_t *last = &st->cols[st->col_count - 1U];
        total_w = last->strip_x + last->pixel_w + st->gap_px;
    }
    if (total_w > work_w) {
        max_cam = total_w - work_w;
    }
    if (target < 0) {
        return 0;
    }
    if (target > max_cam) {
        return max_cam;
    }
    return target;
}

static kira_window_t *find_window_by_id(kira_window_t *wins, size_t n, uint32_t win_id)
{
    for (size_t i = 0U; i < n; ++i) {
        if (wins[i].active && wins[i].id == win_id) {
            return &wins[i];
        }
    }
    return NULL;
}

void kira_strip_init(kira_strip_state_t *st, kira_strip_mode_t mode, int32_t gap_px)
{
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->mode           = (mode == KIRA_STRIP_HYBRID) ? KIRA_STRIP_HYBRID : KIRA_STRIP_FLOATING;
    st->col_count      = 0U;
    st->focused_col    = 0U;
    st->center_focused = true;
    st->cam_x          = 0;
    st->cam_target_x   = 0;
    if (gap_px < 0) {
        st->gap_px = 0;
    } else if (gap_px > KIRA_STRIP_MAX_GAP_PX) {
        st->gap_px = KIRA_STRIP_MAX_GAP_PX;
    } else {
        st->gap_px = gap_px;
    }
}

int kira_strip_attach(kira_strip_state_t *st, uint32_t win_id, kira_col_preset_t preset, int32_t work_w)
{
    if (!st || win_id == KIRA_WM_INVALID_ID || work_w <= 0 || !preset_is_valid(preset)) {
        return -1;
    }
    if (st->col_count >= KIRA_STRIP_MAX_COLS) {
        return -1;
    }
    for (uint8_t i = 0U; i < st->col_count; ++i) {
        if (st->cols[i].win_id == win_id) {
            return -1;
        }
    }

    uint8_t idx = st->col_count;
    st->cols[idx].win_id      = win_id;
    st->cols[idx].width_milli = (uint16_t)preset;
    st->cols[idx].strip_x     = 0;
    st->cols[idx].pixel_w     = 0;
    st->col_count             = (uint8_t)(idx + 1U);

    recompute_strip_geometry(st, work_w);
    if (st->col_count == 1U) {
        st->focused_col = 0U;
    }
    return 0;
}

int kira_strip_detach(kira_strip_state_t *st, uint32_t win_id)
{
    if (!st || win_id == KIRA_WM_INVALID_ID) {
        return -1;
    }

    uint8_t found = KIRA_STRIP_MAX_COLS;
    for (uint8_t i = 0U; i < st->col_count; ++i) {
        if (st->cols[i].win_id == win_id) {
            found = i;
            break;
        }
    }
    if (found == KIRA_STRIP_MAX_COLS) {
        return -1;
    }

    for (uint8_t i = found; (uint8_t)(i + 1U) < st->col_count; ++i) {
        st->cols[i] = st->cols[i + 1U];
    }
    st->col_count--;
    memset(&st->cols[st->col_count], 0, sizeof(st->cols[st->col_count]));

    recompute_strip_geometry(st, 0);

    if (st->col_count == 0U) {
        st->focused_col  = 0U;
        st->cam_x        = 0;
        st->cam_target_x = 0;
    } else if (st->focused_col >= st->col_count) {
        st->focused_col = (uint8_t)(st->col_count - 1U);
    } else if (found < st->focused_col) {
        st->focused_col--;
    }

    return 0;
}

int kira_strip_focus(kira_strip_state_t *st, uint8_t col_idx, int32_t work_w)
{
    if (!st || work_w <= 0 || col_idx >= st->col_count) {
        return -1;
    }

    recompute_strip_geometry(st, work_w);
    st->focused_col = col_idx;

    const kira_strip_col_t *col = &st->cols[col_idx];
    int32_t target = st->cam_x;

    if (st->center_focused) {
        target = col->strip_x + (col->pixel_w / 2) - (work_w / 2);
    } else {
        int32_t left_edge  = col->strip_x - st->gap_px;
        int32_t right_edge = col->strip_x + col->pixel_w + st->gap_px;
        if (left_edge < target) {
            target = left_edge;
        } else if (right_edge > target + work_w) {
            target = right_edge - work_w;
        }
    }

    target           = clamp_camera_x(st, target, work_w);
    st->cam_target_x = target;
    st->cam_x        = target;
    return 0;
}

int kira_strip_layout(kira_strip_state_t *st,
                      int32_t wx,
                      int32_t wy,
                      int32_t ww,
                      int32_t wh,
                      kira_window_t *wins,
                      size_t n)
{
    if (!st || ww <= 0 || wh <= 0 || (n > 0U && !wins)) {
        return -1;
    }
    if (st->mode == KIRA_STRIP_FLOATING) {
        return 0;
    }

    recompute_strip_geometry(st, ww);
    st->cam_x        = clamp_camera_x(st, st->cam_x, ww);
    st->cam_target_x = clamp_camera_x(st, st->cam_target_x, ww);

    int32_t col_y = (wh > 2 * st->gap_px) ? (wy + st->gap_px) : wy;
    int32_t col_h = (wh > 2 * st->gap_px) ? (wh - 2 * st->gap_px) : wh;

    for (uint8_t i = 0U; i < st->col_count; ++i) {
        const kira_strip_col_t *col = &st->cols[i];
        kira_window_t *win = find_window_by_id(wins, n, col->win_id);
        if (!win) {
            continue;
        }

        int32_t rel_x     = col->strip_x - st->cam_x;
        int32_t rel_right = rel_x + col->pixel_w;
        bool    on_screen = (rel_right > 0) && (rel_x < ww);

        win->x = wx + rel_x;
        win->y = col_y;
        win->w = col->pixel_w;
        win->h = col_h;

        if (on_screen) {
            win->minimized = false;
            win->focused   = (i == st->focused_col);
        } else {
            win->minimized = true;
            win->focused   = false;
        }
    }

    return 0;
}

int kira_focus_ring_resolve(uint32_t scale_120,
                            bool high_contrast,
                            bool kb_nav_active,
                            kira_focus_ring_t *out)
{
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->high_contrast = high_contrast;

    if (!kb_nav_active) {
        return 0;
    }

    uint32_t eff_scale = scale_120;
    if (eff_scale < KIRA_FOCUS_SCALE_1X) {
        eff_scale = KIRA_FOCUS_SCALE_1X;
    } else if (eff_scale > KIRA_FOCUS_SCALE_MAX) {
        eff_scale = KIRA_FOCUS_SCALE_MAX;
    }

    /*
     * WCAG 2.2 C40 scaling:
     *   - outer_px >= 2 at 120 (1.0x), >= 3 at 180 (1.5x), >= 4 at 240 (2.0x)
     *   - inner_px >= 1 at 120 (1.0x), >= 2 at 180 (1.5x)
     *   - radius_px scales proportionally from 8 logical px
     */
    uint32_t outer = (2U * eff_scale + (KIRA_FOCUS_SCALE_1X / 2U)) / KIRA_FOCUS_SCALE_1X;
    uint32_t inner = (1U * eff_scale + (KIRA_FOCUS_SCALE_1X / 2U)) / KIRA_FOCUS_SCALE_1X;
    uint32_t rad   = (8U * eff_scale + (KIRA_FOCUS_SCALE_1X / 2U)) / KIRA_FOCUS_SCALE_1X;

    if (high_contrast) {
        outer += 1U;
    }
    if (outer < 2U) {
        outer = 2U;
    }
    if (inner < 1U) {
        inner = 1U;
    }
    if (outer > 255U) {
        outer = 255U;
    }
    if (inner > 255U) {
        inner = 255U;
    }
    if (rad > 255U) {
        rad = 255U;
    }

    out->outer_argb = high_contrast ? KIRA_FOCUS_OUTER_HC_ARGB : KIRA_FOCUS_OUTER_STD_ARGB;
    out->inner_argb = high_contrast ? KIRA_FOCUS_INNER_HC_ARGB : KIRA_FOCUS_INNER_STD_ARGB;
    out->outer_px   = (uint8_t)outer;
    out->inner_px   = (uint8_t)inner;
    out->radius_px  = (uint8_t)rad;
    return 0;
}

int kira_spatial_strip_w30_selftest(void)
{
    kira_strip_state_t monitors[KIRA_STRIP_MAX_MONITORS];
    kira_window_t      wins[6];

    memset(wins, 0, sizeof(wins));
    for (size_t i = 0U; i < 6U; ++i) {
        wins[i].id     = (uint32_t)(101U + i);
        wins[i].active = true;
    }

    /* 1. 2-monitor isolation */
    kira_strip_init(&monitors[0], KIRA_STRIP_HYBRID, 12);
    kira_strip_init(&monitors[1], KIRA_STRIP_HYBRID, 12);

    if (kira_strip_attach(&monitors[0], 101U, KIRA_COL_HALF, 1920) != 0) return -1;
    if (kira_strip_attach(&monitors[0], 102U, KIRA_COL_HALF, 1920) != 0) return -2;
    if (kira_strip_attach(&monitors[0], 103U, KIRA_COL_HALF, 1920) != 0) return -3;
    if (kira_strip_attach(&monitors[0], 104U, KIRA_COL_HALF, 1920) != 0) return -4;

    if (kira_strip_attach(&monitors[1], 105U, KIRA_COL_TWOTHIRD, 1920) != 0) return -5;
    if (kira_strip_attach(&monitors[1], 106U, KIRA_COL_THIRD, 1920) != 0) return -6;

    /* Duplicate attach must fail */
    if (kira_strip_attach(&monitors[0], 101U, KIRA_COL_HALF, 1920) == 0) return -7;

    if (kira_strip_layout(&monitors[0], 0, 0, 1920, 1080, wins, 6U) != 0) return -8;
    if (kira_strip_layout(&monitors[1], 1920, 0, 1920, 1080, wins, 6U) != 0) return -9;

    /* Monitor 1 windows must live in [1920, 3840) and remain unaffected by Monitor 0 */
    if (wins[4].minimized || wins[4].x < 1920 || wins[4].x >= 3840) return -10;
    if (wins[5].minimized || wins[5].x < 1920 || wins[5].x >= 3840) return -11;

    /* 2. Off-screen column culling on Monitor 0 */
    if (wins[0].minimized || !wins[0].focused) return -12;
    if (wins[1].minimized) return -13;
    if (!wins[2].minimized || wins[2].focused) return -14;
    if (!wins[3].minimized || wins[3].focused) return -15;

    /* Focus column 3 (id 104) on Monitor 0 -> col 3 on-screen, col 0 culled, Monitor 1 untouched */
    int32_t mon1_x_before = wins[4].x;
    if (kira_strip_focus(&monitors[0], 3U, 1920) != 0) return -16;
    if (kira_strip_layout(&monitors[0], 0, 0, 1920, 1080, wins, 6U) != 0) return -17;

    if (!wins[0].minimized || wins[0].focused) return -18;
    if (wins[3].minimized || !wins[3].focused) return -19;
    if (wins[4].x != mon1_x_before || monitors[1].col_count != 2U) return -20;

    /* Detach id 102 from Monitor 0 -> col_count drops 4 -> 3, Monitor 1 untouched */
    if (kira_strip_detach(&monitors[0], 102U) != 0) return -21;
    if (monitors[0].col_count != 3U || monitors[1].col_count != 2U) return -22;

    /* 3. WCAG 2.2 C40 Dual-Ring Focus scaling at 120 and 180 */
    kira_focus_ring_t r120;
    kira_focus_ring_t r180;
    kira_focus_ring_t r_hc;
    kira_focus_ring_t r_off;

    if (kira_focus_ring_resolve(120U, false, true, &r120) != 0) return -23;
    if (r120.outer_px < 2U || r120.inner_px < 1U) return -24;
    if (r120.outer_argb == r120.inner_argb) return -25;
    if ((r120.outer_argb >> 24) != 0xFFU || (r120.inner_argb >> 24) != 0xFFU) return -26;

    if (kira_focus_ring_resolve(180U, false, true, &r180) != 0) return -27;
    if (r180.outer_px < 3U || r180.outer_px <= r120.outer_px) return -28;

    if (kira_focus_ring_resolve(120U, true, true, &r_hc) != 0) return -29;
    if (!r_hc.high_contrast || r_hc.outer_px < 2U) return -30;

    if (kira_focus_ring_resolve(120U, false, false, &r_off) != 0) return -31;
    if (r_off.outer_px != 0U || r_off.inner_px != 0U) return -32;

    if (kira_focus_ring_resolve(120U, false, true, NULL) == 0) return -33;

    return 0;
}
