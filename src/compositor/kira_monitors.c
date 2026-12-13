#include "kira_monitors.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static bool is_valid_scale(uint32_t scale_pct) {
    return scale_pct >= KIRA_MONITOR_MIN_SCALE_PCT &&
           scale_pct <= KIRA_MONITOR_MAX_SCALE_PCT;
}

static bool is_valid_layout_mode(kira_monitor_layout_mode_t mode) {
    return mode == EXTEND_RIGHT || mode == EXTEND_LEFT ||
           mode == EXTEND_ABOVE || mode == MIRROR;
}

static int find_index_by_id(const kira_monitors_t *mgr, uint32_t id) {
    if (mgr == NULL || !mgr->initialized || id == 0U) {
        return -1;
    }
    for (size_t i = 0; i < mgr->count; ++i) {
        if (mgr->monitors[i].id == id) {
            return (int)i;
        }
    }
    return -1;
}

static void update_logical_dims(kira_monitor_t *mon) {
    mon->logical_width = kira_monitor_logical_dim(mon->width, mon->scale_pct);
    mon->logical_height = kira_monitor_logical_dim(mon->height, mon->scale_pct);
}

static void clear_all_primary(kira_monitors_t *mgr) {
    for (size_t i = 0; i < mgr->count; ++i) {
        mgr->monitors[i].primary = false;
    }
}

static void promote_first_active_primary(kira_monitors_t *mgr) {
    for (size_t i = 0; i < mgr->count; ++i) {
        if (mgr->monitors[i].active) {
            mgr->monitors[i].primary = true;
            return;
        }
    }
}

static bool point_in_monitor(const kira_monitor_t *mon, int32_t x, int32_t y) {
    if (mon == NULL || !mon->active ||
        mon->logical_width == 0U || mon->logical_height == 0U) {
        return false;
    }
    int64_t x0 = (int64_t)mon->x;
    int64_t y0 = (int64_t)mon->y;
    int64_t x1 = x0 + (int64_t)mon->logical_width;
    int64_t y1 = y0 + (int64_t)mon->logical_height;
    int64_t px = (int64_t)x;
    int64_t py = (int64_t)y;
    return px >= x0 && px < x1 && py >= y0 && py < y1;
}

static int32_t clamp_i64_to_i32(int64_t v) {
    if (v < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    if (v > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    return (int32_t)v;
}

static int64_t scale_round_i64(int64_t val, uint32_t num, uint32_t den) {
    int64_t prod = val * (int64_t)num;
    int64_t half = (int64_t)(den / 2U);
    if (prod >= 0) {
        return (prod + half) / (int64_t)den;
    }
    return (prod - half) / (int64_t)den;
}

static uint32_t scale_pct_to_wayland_120(uint32_t scale_pct) {
    uint64_t raw = ((uint64_t)scale_pct * (uint64_t)KIRA_MONITOR_FRAC_SCALE_BASE_120 + 50ULL) /
                   100ULL;
    if (raw < (uint64_t)KIRA_MONITOR_FRAC_SCALE_MIN_120) {
        return KIRA_MONITOR_FRAC_SCALE_MIN_120;
    }
    if (raw > (uint64_t)KIRA_MONITOR_FRAC_SCALE_MAX_120) {
        return KIRA_MONITOR_FRAC_SCALE_MAX_120;
    }
    return (uint32_t)raw;
}

uint32_t kira_monitor_logical_dim(uint32_t physical_px, uint32_t scale_pct) {
    if (physical_px == 0U || scale_pct == 0U) {
        return 0U;
    }
    uint64_t num = (uint64_t)physical_px * 100ULL + (uint64_t)(scale_pct / 2U);
    uint64_t res = num / (uint64_t)scale_pct;
    if (res == 0ULL) {
        return 1U;
    }
    if (res > (uint64_t)UINT32_MAX) {
        return UINT32_MAX;
    }
    return (uint32_t)res;
}

uint32_t kira_monitor_effective_dpi(uint32_t scale_pct) {
    if (scale_pct == 0U) {
        return 0U;
    }
    return (uint32_t)(((uint64_t)KIRA_MONITOR_BASE_DPI * (uint64_t)scale_pct + 50ULL) /
                      100ULL);
}

int kira_monitors_init(kira_monitors_t *mgr) {
    if (mgr == NULL) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->layout_mode = EXTEND_RIGHT;
    mgr->initialized = true;
    return KIRA_MONITORS_OK;
}

void kira_monitors_reset(kira_monitors_t *mgr) {
    if (mgr == NULL) {
        return;
    }
    memset(mgr->monitors, 0, sizeof(mgr->monitors));
    mgr->count = 0U;
    mgr->layout_mode = EXTEND_RIGHT;
    mgr->initialized = true;
}

int kira_monitors_add(kira_monitors_t *mgr, const kira_monitor_spec_t *spec) {
    if (mgr == NULL || !mgr->initialized || spec == NULL) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    if (spec->id == 0U || spec->name[0] == '\0' ||
        spec->width == 0U || spec->height == 0U || spec->refresh_hz == 0U ||
        !is_valid_scale(spec->scale_pct)) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    if (spec->primary && !spec->active) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    if (mgr->count >= KIRA_MONITORS_MAX) {
        return KIRA_MONITORS_ERR_FULL;
    }
    if (find_index_by_id(mgr, spec->id) >= 0) {
        return KIRA_MONITORS_ERR_DUPLICATE;
    }

    if (spec->primary) {
        clear_all_primary(mgr);
    }

    kira_monitor_t *mon = &mgr->monitors[mgr->count];
    memset(mon, 0, sizeof(*mon));
    mon->id = spec->id;
    size_t name_len = 0U;
    while (name_len + 1U < KIRA_MONITOR_NAME_MAX && spec->name[name_len] != '\0') {
        mon->name[name_len] = spec->name[name_len];
        name_len++;
    }
    mon->name[name_len] = '\0';
    mon->width = spec->width;
    mon->height = spec->height;
    mon->refresh_hz = spec->refresh_hz;
    mon->scale_pct = spec->scale_pct;
    mon->primary = spec->primary;
    mon->active = spec->active;
    mon->x = 0;
    mon->y = 0;
    update_logical_dims(mon);

    mgr->count++;
    return KIRA_MONITORS_OK;
}

int kira_monitors_remove(kira_monitors_t *mgr, uint32_t id) {
    if (mgr == NULL || !mgr->initialized || id == 0U) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return KIRA_MONITORS_ERR_NOT_FOUND;
    }
    bool was_primary = mgr->monitors[idx].primary;
    for (size_t i = (size_t)idx; i + 1U < mgr->count; ++i) {
        mgr->monitors[i] = mgr->monitors[i + 1U];
    }
    mgr->count--;
    memset(&mgr->monitors[mgr->count], 0, sizeof(mgr->monitors[mgr->count]));

    if (was_primary) {
        promote_first_active_primary(mgr);
    }
    return KIRA_MONITORS_OK;
}

const kira_monitor_t *kira_monitors_find(const kira_monitors_t *mgr, uint32_t id) {
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return NULL;
    }
    return &mgr->monitors[idx];
}

const kira_monitor_t *kira_monitors_get_primary(const kira_monitors_t *mgr) {
    if (mgr == NULL || !mgr->initialized) {
        return NULL;
    }
    for (size_t i = 0; i < mgr->count; ++i) {
        if (mgr->monitors[i].active && mgr->monitors[i].primary) {
            return &mgr->monitors[i];
        }
    }
    return NULL;
}

size_t kira_monitors_count(const kira_monitors_t *mgr) {
    if (mgr == NULL || !mgr->initialized) {
        return 0U;
    }
    return mgr->count;
}

size_t kira_monitors_active_count(const kira_monitors_t *mgr) {
    if (mgr == NULL || !mgr->initialized) {
        return 0U;
    }
    size_t active = 0U;
    for (size_t i = 0; i < mgr->count; ++i) {
        if (mgr->monitors[i].active) {
            active++;
        }
    }
    return active;
}

int kira_monitors_set_active(kira_monitors_t *mgr, uint32_t id, bool active) {
    if (mgr == NULL || !mgr->initialized || id == 0U) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return KIRA_MONITORS_ERR_NOT_FOUND;
    }
    kira_monitor_t *mon = &mgr->monitors[idx];
    bool was_primary = mon->primary;
    mon->active = active;
    if (!active) {
        mon->primary = false;
        mon->x = 0;
        mon->y = 0;
        if (was_primary) {
            promote_first_active_primary(mgr);
        }
    }
    return KIRA_MONITORS_OK;
}

int kira_monitors_set_primary(kira_monitors_t *mgr, uint32_t id) {
    if (mgr == NULL || !mgr->initialized || id == 0U) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return KIRA_MONITORS_ERR_NOT_FOUND;
    }
    if (!mgr->monitors[idx].active) {
        return KIRA_MONITORS_ERR_INACTIVE;
    }
    clear_all_primary(mgr);
    mgr->monitors[idx].primary = true;
    return KIRA_MONITORS_OK;
}

int kira_monitors_set_scale(kira_monitors_t *mgr, uint32_t id, uint32_t scale_pct) {
    if (mgr == NULL || !mgr->initialized || id == 0U || !is_valid_scale(scale_pct)) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return KIRA_MONITORS_ERR_NOT_FOUND;
    }
    mgr->monitors[idx].scale_pct = scale_pct;
    update_logical_dims(&mgr->monitors[idx]);
    return KIRA_MONITORS_OK;
}

int kira_monitors_set_mode(kira_monitors_t *mgr,
                           uint32_t id,
                           uint32_t width,
                           uint32_t height,
                           uint32_t refresh_hz) {
    if (mgr == NULL || !mgr->initialized || id == 0U ||
        width == 0U || height == 0U || refresh_hz == 0U) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return KIRA_MONITORS_ERR_NOT_FOUND;
    }
    mgr->monitors[idx].width = width;
    mgr->monitors[idx].height = height;
    mgr->monitors[idx].refresh_hz = refresh_hz;
    update_logical_dims(&mgr->monitors[idx]);
    return KIRA_MONITORS_OK;
}

int kira_monitors_set_position(kira_monitors_t *mgr, uint32_t id, int32_t x, int32_t y) {
    if (mgr == NULL || !mgr->initialized || id == 0U) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int idx = find_index_by_id(mgr, id);
    if (idx < 0) {
        return KIRA_MONITORS_ERR_NOT_FOUND;
    }
    if (!mgr->monitors[idx].active) {
        return KIRA_MONITORS_ERR_INACTIVE;
    }
    mgr->monitors[idx].x = x;
    mgr->monitors[idx].y = y;
    return KIRA_MONITORS_OK;
}

int kira_monitors_arrange(kira_monitors_t *mgr, kira_monitor_layout_mode_t mode) {
    if (mgr == NULL || !mgr->initialized || !is_valid_layout_mode(mode)) {
        return KIRA_MONITORS_ERR_INVALID;
    }

    size_t order[KIRA_MONITORS_MAX];
    size_t active_count = 0U;
    int primary_idx = -1;

    for (size_t i = 0; i < mgr->count; ++i) {
        update_logical_dims(&mgr->monitors[i]);
        if (mgr->monitors[i].active) {
            if (mgr->monitors[i].primary && primary_idx < 0) {
                primary_idx = (int)i;
            }
        } else {
            mgr->monitors[i].x = 0;
            mgr->monitors[i].y = 0;
        }
    }

    if (primary_idx >= 0) {
        order[active_count++] = (size_t)primary_idx;
    }
    for (size_t i = 0; i < mgr->count; ++i) {
        if (mgr->monitors[i].active && (int)i != primary_idx) {
            order[active_count++] = i;
        }
    }

    if (active_count == 0U) {
        mgr->layout_mode = mode;
        return KIRA_MONITORS_ERR_EMPTY;
    }

    kira_monitor_t *anchor = &mgr->monitors[order[0]];
    anchor->x = 0;
    anchor->y = 0;

    int64_t cursor_x = 0;
    int64_t cursor_y = 0;

    switch (mode) {
    case EXTEND_RIGHT:
        cursor_x = (int64_t)anchor->logical_width;
        for (size_t k = 1U; k < active_count; ++k) {
            kira_monitor_t *m = &mgr->monitors[order[k]];
            m->x = clamp_i64_to_i32(cursor_x);
            m->y = 0;
            cursor_x += (int64_t)m->logical_width;
        }
        break;

    case EXTEND_LEFT:
        cursor_x = 0;
        for (size_t k = 1U; k < active_count; ++k) {
            kira_monitor_t *m = &mgr->monitors[order[k]];
            cursor_x -= (int64_t)m->logical_width;
            m->x = clamp_i64_to_i32(cursor_x);
            m->y = 0;
        }
        break;

    case EXTEND_ABOVE:
        cursor_y = 0;
        for (size_t k = 1U; k < active_count; ++k) {
            kira_monitor_t *m = &mgr->monitors[order[k]];
            cursor_y -= (int64_t)m->logical_height;
            m->x = 0;
            m->y = clamp_i64_to_i32(cursor_y);
        }
        break;

    case MIRROR:
        for (size_t k = 1U; k < active_count; ++k) {
            kira_monitor_t *m = &mgr->monitors[order[k]];
            m->x = 0;
            m->y = 0;
        }
        break;
    }

    mgr->layout_mode = mode;
    return KIRA_MONITORS_OK;
}

int kira_monitors_normalize_origin(kira_monitors_t *mgr) {
    if (mgr == NULL || !mgr->initialized) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    kira_monitor_rect_t bbox;
    int rc = kira_monitors_bounding_box(mgr, &bbox);
    if (rc != KIRA_MONITORS_OK) {
        return rc;
    }
    for (size_t i = 0; i < mgr->count; ++i) {
        if (mgr->monitors[i].active) {
            mgr->monitors[i].x =
                clamp_i64_to_i32((int64_t)mgr->monitors[i].x - (int64_t)bbox.x);
            mgr->monitors[i].y =
                clamp_i64_to_i32((int64_t)mgr->monitors[i].y - (int64_t)bbox.y);
        }
    }
    return KIRA_MONITORS_OK;
}

int kira_monitors_bounding_box(const kira_monitors_t *mgr,
                               kira_monitor_rect_t *out_bbox) {
    if (mgr == NULL || !mgr->initialized || out_bbox == NULL) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    memset(out_bbox, 0, sizeof(*out_bbox));

    bool found = false;
    int64_t min_x = 0;
    int64_t min_y = 0;
    int64_t max_x = 0;
    int64_t max_y = 0;

    for (size_t i = 0; i < mgr->count; ++i) {
        const kira_monitor_t *m = &mgr->monitors[i];
        if (!m->active) {
            continue;
        }
        int64_t x0 = (int64_t)m->x;
        int64_t y0 = (int64_t)m->y;
        int64_t x1 = x0 + (int64_t)m->logical_width;
        int64_t y1 = y0 + (int64_t)m->logical_height;
        if (!found) {
            min_x = x0;
            min_y = y0;
            max_x = x1;
            max_y = y1;
            found = true;
        } else {
            if (x0 < min_x) {
                min_x = x0;
            }
            if (y0 < min_y) {
                min_y = y0;
            }
            if (x1 > max_x) {
                max_x = x1;
            }
            if (y1 > max_y) {
                max_y = y1;
            }
        }
    }

    if (!found) {
        return KIRA_MONITORS_ERR_EMPTY;
    }

    out_bbox->x = clamp_i64_to_i32(min_x);
    out_bbox->y = clamp_i64_to_i32(min_y);
    int64_t w = max_x - min_x;
    int64_t h = max_y - min_y;
    out_bbox->width = (w > 0) ? (uint32_t)w : 0U;
    out_bbox->height = (h > 0) ? (uint32_t)h : 0U;
    return KIRA_MONITORS_OK;
}

int kira_monitors_hit_test(const kira_monitors_t *mgr,
                           int32_t x,
                           int32_t y,
                           uint32_t *out_id) {
    if (mgr == NULL || !mgr->initialized || out_id == NULL) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    *out_id = 0U;

    /* Prefer primary monitor when monitors overlap (e.g., MIRROR mode). */
    for (size_t i = 0; i < mgr->count; ++i) {
        const kira_monitor_t *m = &mgr->monitors[i];
        if (m->active && m->primary && point_in_monitor(m, x, y)) {
            *out_id = m->id;
            return KIRA_MONITORS_OK;
        }
    }

    for (size_t i = 0; i < mgr->count; ++i) {
        const kira_monitor_t *m = &mgr->monitors[i];
        if (point_in_monitor(m, x, y)) {
            *out_id = m->id;
            return KIRA_MONITORS_OK;
        }
    }

    return KIRA_MONITORS_ERR_NOT_FOUND;
}

int kira_monitors_clamp_cursor(const kira_monitors_t *mgr,
                               int32_t x,
                               int32_t y,
                               int32_t *out_x,
                               int32_t *out_y,
                               uint32_t *out_id) {
    if (mgr == NULL || !mgr->initialized || out_x == NULL || out_y == NULL) {
        return KIRA_MONITORS_ERR_INVALID;
    }

    /* Fast path: cursor is already inside an active monitor. */
    uint32_t hit_id = 0U;
    if (kira_monitors_hit_test(mgr, x, y, &hit_id) == KIRA_MONITORS_OK) {
        *out_x = x;
        *out_y = y;
        if (out_id != NULL) {
            *out_id = hit_id;
        }
        return KIRA_MONITORS_OK;
    }

    bool found = false;
    uint64_t best_dist_sq = UINT64_MAX;
    bool best_is_primary = false;
    int32_t best_x = 0;
    int32_t best_y = 0;
    uint32_t best_id = 0U;

    for (size_t i = 0; i < mgr->count; ++i) {
        const kira_monitor_t *m = &mgr->monitors[i];
        if (!m->active || m->logical_width == 0U || m->logical_height == 0U) {
            continue;
        }
        int64_t min_x = (int64_t)m->x;
        int64_t max_x = min_x + (int64_t)m->logical_width - 1;
        int64_t min_y = (int64_t)m->y;
        int64_t max_y = min_y + (int64_t)m->logical_height - 1;

        int64_t cx = (int64_t)x;
        int64_t cy = (int64_t)y;
        if (cx < min_x) {
            cx = min_x;
        } else if (cx > max_x) {
            cx = max_x;
        }
        if (cy < min_y) {
            cy = min_y;
        } else if (cy > max_y) {
            cy = max_y;
        }

        int64_t dx = (int64_t)x - cx;
        int64_t dy = (int64_t)y - cy;
        uint64_t dist_sq = (uint64_t)(dx * dx) + (uint64_t)(dy * dy);

        bool better = false;
        if (!found) {
            better = true;
        } else if (dist_sq < best_dist_sq) {
            better = true;
        } else if (dist_sq == best_dist_sq && m->primary && !best_is_primary) {
            better = true;
        }

        if (better) {
            found = true;
            best_dist_sq = dist_sq;
            best_is_primary = m->primary;
            best_x = clamp_i64_to_i32(cx);
            best_y = clamp_i64_to_i32(cy);
            best_id = m->id;
        }
    }

    if (!found) {
        return KIRA_MONITORS_ERR_EMPTY;
    }

    *out_x = best_x;
    *out_y = best_y;
    if (out_id != NULL) {
        *out_id = best_id;
    }
    return KIRA_MONITORS_OK;
}

int kira_monitors_window_target_scale_120(const kira_monitors_t *m,
                                          int32_t win_x,
                                          int32_t win_y,
                                          int32_t win_w,
                                          int32_t win_h,
                                          uint32_t *out_scale_120,
                                          uint32_t *out_monitor_idx) {
    if (m == NULL || !m->initialized || m->count > KIRA_MONITORS_MAX ||
        out_scale_120 == NULL || win_w <= 0 || win_h <= 0) {
        return KIRA_MONITORS_ERR_INVALID;
    }

    int64_t wx0 = (int64_t)win_x;
    int64_t wy0 = (int64_t)win_y;
    int64_t wx1 = wx0 + (int64_t)win_w;
    int64_t wy1 = wy0 + (int64_t)win_h;

    bool has_active = false;
    size_t fallback_idx = 0U;
    bool fallback_is_primary = false;

    bool found_overlap = false;
    uint64_t best_area = 0ULL;
    size_t best_idx = 0U;
    bool best_is_primary = false;

    for (size_t i = 0; i < m->count; ++i) {
        const kira_monitor_t *mon = &m->monitors[i];
        if (!mon->active || mon->logical_width == 0U || mon->logical_height == 0U) {
            continue;
        }

        if (!has_active || (mon->primary && !fallback_is_primary)) {
            has_active = true;
            fallback_idx = i;
            fallback_is_primary = mon->primary;
        }

        int64_t mx0 = (int64_t)mon->x;
        int64_t my0 = (int64_t)mon->y;
        int64_t mx1 = mx0 + (int64_t)mon->logical_width;
        int64_t my1 = my0 + (int64_t)mon->logical_height;

        int64_t ix0 = (wx0 > mx0) ? wx0 : mx0;
        int64_t iy0 = (wy0 > my0) ? wy0 : my0;
        int64_t ix1 = (wx1 < mx1) ? wx1 : mx1;
        int64_t iy1 = (wy1 < my1) ? wy1 : my1;

        if (ix1 > ix0 && iy1 > iy0) {
            uint64_t ow = (uint64_t)(ix1 - ix0);
            uint64_t oh = (uint64_t)(iy1 - iy0);
            uint64_t area = ow * oh;

            bool better = false;
            if (!found_overlap) {
                better = true;
            } else if (area > best_area) {
                better = true;
            } else if (area == best_area && mon->primary && !best_is_primary) {
                better = true;
            }

            if (better) {
                found_overlap = true;
                best_area = area;
                best_idx = i;
                best_is_primary = mon->primary;
            }
        }
    }

    if (!has_active) {
        return KIRA_MONITORS_ERR_EMPTY;
    }

    size_t target_idx = found_overlap ? best_idx : fallback_idx;
    *out_scale_120 = scale_pct_to_wayland_120(m->monitors[target_idx].scale_pct);
    if (out_monitor_idx != NULL) {
        *out_monitor_idx = (uint32_t)target_idx;
    }
    return KIRA_MONITORS_OK;
}

int kira_monitor_logical_to_physical(const kira_monitor_t *mon,
                                     int32_t lx,
                                     int32_t ly,
                                     int32_t *out_px,
                                     int32_t *out_py) {
    if (mon == NULL || out_px == NULL || out_py == NULL ||
        !is_valid_scale(mon->scale_pct)) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int64_t local_x = (int64_t)lx - (int64_t)mon->x;
    int64_t local_y = (int64_t)ly - (int64_t)mon->y;
    *out_px = clamp_i64_to_i32(scale_round_i64(local_x, mon->scale_pct, 100U));
    *out_py = clamp_i64_to_i32(scale_round_i64(local_y, mon->scale_pct, 100U));
    return KIRA_MONITORS_OK;
}

int kira_monitor_physical_to_logical(const kira_monitor_t *mon,
                                     int32_t px,
                                     int32_t py,
                                     int32_t *out_lx,
                                     int32_t *out_ly) {
    if (mon == NULL || out_lx == NULL || out_ly == NULL ||
        !is_valid_scale(mon->scale_pct)) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    int64_t lx = (int64_t)mon->x + scale_round_i64((int64_t)px, 100U, mon->scale_pct);
    int64_t ly = (int64_t)mon->y + scale_round_i64((int64_t)py, 100U, mon->scale_pct);
    *out_lx = clamp_i64_to_i32(lx);
    *out_ly = clamp_i64_to_i32(ly);
    return KIRA_MONITORS_OK;
}

const char *kira_monitors_layout_mode_str(kira_monitor_layout_mode_t mode) {
    switch (mode) {
    case EXTEND_RIGHT:
        return "EXTEND_RIGHT";
    case EXTEND_LEFT:
        return "EXTEND_LEFT";
    case EXTEND_ABOVE:
        return "EXTEND_ABOVE";
    case MIRROR:
        return "MIRROR";
    default:
        return "UNKNOWN";
    }
}

int kira_monitors_format_summary(const kira_monitors_t *mgr, char *buf, size_t cap) {
    if (mgr == NULL || !mgr->initialized || buf == NULL || cap == 0U) {
        return KIRA_MONITORS_ERR_INVALID;
    }
    kira_monitor_rect_t bbox;
    int rc = kira_monitors_bounding_box(mgr, &bbox);
    if (rc != KIRA_MONITORS_OK) {
        return rc;
    }
    size_t active = kira_monitors_active_count(mgr);
    int n = snprintf(buf, cap,
                     "mode=%s active=%zu/%zu bbox=(%d,%d %ux%u)",
                     kira_monitors_layout_mode_str(mgr->layout_mode),
                     active, mgr->count,
                     bbox.x, bbox.y, bbox.width, bbox.height);
    if (n < 0 || (size_t)n >= cap) {
        return KIRA_MONITORS_ERR_BUFFER_SMALL;
    }
    return KIRA_MONITORS_OK;
}
