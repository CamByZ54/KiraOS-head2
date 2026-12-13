#include "kira_dock.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

static void copy_str_trunc(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0U) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    if (len > 0U) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static bool valid_app_id(const char *app_id) {
    return (app_id != NULL && app_id[0] != '\0');
}

static int32_t abs_i32(int32_t v) {
    return (v < 0) ? -v : v;
}

static int32_t scale_px_q16(int32_t base_px, int32_t scale_q16) {
    int64_t scaled = ((int64_t)base_px * (int64_t)scale_q16 +
                      (int64_t)KIRA_DOCK_Q16_HALF) >> KIRA_DOCK_Q16_SHIFT;
    if (scaled < 1) {
        scaled = 1;
    }
    return (int32_t)scaled;
}

static void clear_focus_all(kira_dock_t *dock) {
    for (size_t i = 0U; i < dock->slot_count; ++i) {
        dock->slots[i].focused = false;
    }
}

static void focus_next_mru_running(kira_dock_t *dock) {
    int32_t best_idx = -1;
    uint64_t best_seq = 0U;

    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (dock->slots[i].running) {
            if (best_idx < 0 || dock->slots[i].mru_seq > best_seq) {
                best_idx = (int32_t)i;
                best_seq = dock->slots[i].mru_seq;
            }
        }
    }

    clear_focus_all(dock);
    if (best_idx >= 0) {
        dock->slots[best_idx].focused = true;
    }
}

static void remove_slot_at(kira_dock_t *dock, size_t idx) {
    if (idx >= dock->slot_count) {
        return;
    }
    if (dock->slots[idx].pinned && dock->pinned_count > 0U) {
        dock->pinned_count--;
    }
    for (size_t i = idx; i + 1U < dock->slot_count; ++i) {
        dock->slots[i] = dock->slots[i + 1U];
    }
    dock->slot_count--;
    memset(&dock->slots[dock->slot_count], 0, sizeof(kira_dock_slot_t));
}

static void prune_switcher_if_needed(kira_dock_t *dock, const char *closed_id) {
    if (!dock->switcher.active || !closed_id) {
        return;
    }
    size_t found = dock->switcher.count;
    for (size_t i = 0U; i < dock->switcher.count; ++i) {
        if (strcmp(dock->switcher.app_ids[i], closed_id) == 0) {
            found = i;
            break;
        }
    }
    if (found == dock->switcher.count) {
        return;
    }
    for (size_t i = found; i + 1U < dock->switcher.count; ++i) {
        memcpy(dock->switcher.app_ids[i],
               dock->switcher.app_ids[i + 1U],
               KIRA_DOCK_ID_MAX);
    }
    dock->switcher.count--;
    if (dock->switcher.count == 0U) {
        dock->switcher.active = false;
        dock->switcher.selected_index = 0U;
    } else if (dock->switcher.selected_index >= dock->switcher.count) {
        dock->switcher.selected_index = dock->switcher.count - 1U;
    }
}

static bool point_in_rect(const kira_dock_rect_t *r, int32_t px, int32_t py) {
    return (px >= r->x && px < (r->x + r->width) &&
            py >= r->y && py < (r->y + r->height));
}

static bool pointer_in_hover_zone(const kira_dock_t *dock,
                                  int32_t rest_bar_start,
                                  int32_t rest_bar_len,
                                  int32_t max_icon_px) {
    if (!dock->pointer_active || dock->slot_count == 0U) {
        return false;
    }

    const kira_dock_config_t *cfg = &dock->config;
    int32_t primary_pos = (cfg->edge == KIRA_DOCK_EDGE_BOTTOM)
                              ? dock->pointer_x
                              : dock->pointer_y;
    int32_t cross_pos = (cfg->edge == KIRA_DOCK_EDGE_BOTTOM)
                            ? dock->pointer_y
                            : dock->pointer_x;

    /* Allow hover activation across the rest bar plus half an influence radius */
    int32_t margin = cfg->influence_radius / 2;
    if (primary_pos < rest_bar_start - margin ||
        primary_pos > rest_bar_start + rest_bar_len + margin) {
        return false;
    }

    if (cfg->edge == KIRA_DOCK_EDGE_BOTTOM) {
        int32_t top = cfg->screen_height - cfg->edge_margin -
                      (cfg->padding_y * 2) - max_icon_px;
        int32_t bottom = cfg->screen_height;
        return (cross_pos >= top && cross_pos <= bottom);
    } else if (cfg->edge == KIRA_DOCK_EDGE_LEFT) {
        int32_t left = 0;
        int32_t right = cfg->edge_margin + (cfg->padding_x * 2) + max_icon_px;
        return (cross_pos >= left && cross_pos <= right);
    } else {
        int32_t left = cfg->screen_width - cfg->edge_margin -
                       (cfg->padding_x * 2) - max_icon_px;
        int32_t right = cfg->screen_width;
        return (cross_pos >= left && cross_pos <= right);
    }
}

/* ------------------------------------------------------------------------- */
/* Configuration & lifecycle                                                 */
/* ------------------------------------------------------------------------- */

void kira_dock_config_default(kira_dock_config_t *cfg,
                              int32_t screen_width,
                              int32_t screen_height) {
    if (!cfg) {
        return;
    }
    cfg->screen_width     = (screen_width > 0) ? screen_width : 1920;
    cfg->screen_height    = (screen_height > 0) ? screen_height : 1080;
    cfg->edge             = KIRA_DOCK_EDGE_BOTTOM;
    cfg->base_icon_size   = 48;
    cfg->max_scale_q16    = KIRA_DOCK_Q16_ONE + (KIRA_DOCK_Q16_ONE / 2); /* 1.5x */
    cfg->influence_radius = 144;
    cfg->icon_spacing     = 8;
    cfg->separator_gap    = 12;
    cfg->padding_x        = 12;
    cfg->padding_y        = 8;
    cfg->edge_margin      = 8;
}

int kira_dock_init(kira_dock_t *dock, const kira_dock_config_t *cfg) {
    if (!dock || !cfg) {
        return KIRA_DOCK_ERR_ARGS;
    }
    if (cfg->screen_width <= 0 || cfg->screen_height <= 0 ||
        cfg->base_icon_size <= 0 || cfg->max_scale_q16 < KIRA_DOCK_Q16_ONE ||
        cfg->influence_radius < 0 || cfg->icon_spacing < 0 ||
        cfg->separator_gap < 0 || cfg->padding_x < 0 ||
        cfg->padding_y < 0 || cfg->edge_margin < 0) {
        return KIRA_DOCK_ERR_ARGS;
    }
    if (cfg->edge != KIRA_DOCK_EDGE_BOTTOM &&
        cfg->edge != KIRA_DOCK_EDGE_LEFT &&
        cfg->edge != KIRA_DOCK_EDGE_RIGHT) {
        return KIRA_DOCK_ERR_ARGS;
    }

    memset(dock, 0, sizeof(*dock));
    dock->config = *cfg;
    dock->hovered_slot = -1;
    (void)kira_dock_layout(dock);
    return KIRA_DOCK_OK;
}

void kira_dock_reset(kira_dock_t *dock) {
    if (!dock) {
        return;
    }
    kira_dock_config_t saved_cfg = dock->config;
    memset(dock, 0, sizeof(*dock));
    dock->config = saved_cfg;
    dock->hovered_slot = -1;
    (void)kira_dock_layout(dock);
}

/* ------------------------------------------------------------------------- */
/* Slot lookup & inspection                                                  */
/* ------------------------------------------------------------------------- */

int32_t kira_dock_find_slot(const kira_dock_t *dock, const char *app_id) {
    if (!dock || !valid_app_id(app_id)) {
        return -1;
    }
    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (strcmp(dock->slots[i].app_id, app_id) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

const kira_dock_slot_t *kira_dock_get_slot(const kira_dock_t *dock,
                                           size_t index) {
    if (!dock || index >= dock->slot_count) {
        return NULL;
    }
    return &dock->slots[index];
}

size_t kira_dock_running_count(const kira_dock_t *dock) {
    if (!dock) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (dock->slots[i].running) {
            count++;
        }
    }
    return count;
}

/* ------------------------------------------------------------------------- */
/* Pinned & running app slot management                                      */
/* ------------------------------------------------------------------------- */

int kira_dock_pin(kira_dock_t *dock,
                  const char *app_id,
                  const char *title,
                  const char *icon_name) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    if (existing >= 0) {
        size_t idx = (size_t)existing;
        if (title && title[0] != '\0') {
            copy_str_trunc(dock->slots[idx].title, KIRA_DOCK_TITLE_MAX, title);
        }
        if (icon_name && icon_name[0] != '\0') {
            copy_str_trunc(dock->slots[idx].icon_name,
                           KIRA_DOCK_ICON_MAX,
                           icon_name);
        }
        if (!dock->slots[idx].pinned) {
            /* Promote transient running app to the end of the pinned section */
            kira_dock_slot_t moved = dock->slots[idx];
            moved.pinned = true;
            for (size_t i = idx; i > dock->pinned_count; --i) {
                dock->slots[i] = dock->slots[i - 1U];
            }
            dock->slots[dock->pinned_count] = moved;
            dock->pinned_count++;
            (void)kira_dock_layout(dock);
        }
        return KIRA_DOCK_OK;
    }

    if (dock->slot_count >= KIRA_DOCK_MAX_SLOTS) {
        return KIRA_DOCK_ERR_FULL;
    }

    /* Insert at dock->pinned_count, shifting unpinned running apps right */
    for (size_t i = dock->slot_count; i > dock->pinned_count; --i) {
        dock->slots[i] = dock->slots[i - 1U];
    }

    kira_dock_slot_t *slot = &dock->slots[dock->pinned_count];
    memset(slot, 0, sizeof(*slot));
    copy_str_trunc(slot->app_id, KIRA_DOCK_ID_MAX, app_id);
    copy_str_trunc(slot->title, KIRA_DOCK_TITLE_MAX,
                   (title && title[0] != '\0') ? title : app_id);
    copy_str_trunc(slot->icon_name, KIRA_DOCK_ICON_MAX,
                   (icon_name && icon_name[0] != '\0') ? icon_name : app_id);
    slot->pinned = true;
    slot->scale_q16 = KIRA_DOCK_Q16_ONE;

    dock->pinned_count++;
    dock->slot_count++;
    (void)kira_dock_layout(dock);
    return KIRA_DOCK_OK;
}

int kira_dock_unpin(kira_dock_t *dock, const char *app_id) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    if (existing < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }

    size_t idx = (size_t)existing;
    if (!dock->slots[idx].pinned) {
        return KIRA_DOCK_OK;
    }

    if (!dock->slots[idx].running) {
        remove_slot_at(dock, idx);
    } else {
        /* Move running app to the end of the unpinned running section */
        kira_dock_slot_t moved = dock->slots[idx];
        moved.pinned = false;
        for (size_t i = idx; i + 1U < dock->slot_count; ++i) {
            dock->slots[i] = dock->slots[i + 1U];
        }
        dock->pinned_count--;
        dock->slots[dock->slot_count - 1U] = moved;
    }

    (void)kira_dock_layout(dock);
    return KIRA_DOCK_OK;
}

int kira_dock_move_pinned(kira_dock_t *dock,
                          const char *app_id,
                          size_t new_index) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }
    if (dock->pinned_count == 0U || new_index >= dock->pinned_count) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    if (existing < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }

    size_t old_index = (size_t)existing;
    if (!dock->slots[old_index].pinned) {
        return KIRA_DOCK_ERR_STATE;
    }
    if (old_index == new_index) {
        return KIRA_DOCK_OK;
    }

    kira_dock_slot_t moved = dock->slots[old_index];
    if (old_index < new_index) {
        for (size_t i = old_index; i < new_index; ++i) {
            dock->slots[i] = dock->slots[i + 1U];
        }
    } else {
        for (size_t i = old_index; i > new_index; --i) {
            dock->slots[i] = dock->slots[i - 1U];
        }
    }
    dock->slots[new_index] = moved;
    (void)kira_dock_layout(dock);
    return KIRA_DOCK_OK;
}

int kira_dock_app_launch(kira_dock_t *dock,
                         const char *app_id,
                         const char *title,
                         const char *icon_name) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    size_t idx = 0U;

    if (existing >= 0) {
        idx = (size_t)existing;
        if (title && title[0] != '\0') {
            copy_str_trunc(dock->slots[idx].title, KIRA_DOCK_TITLE_MAX, title);
        }
        if (icon_name && icon_name[0] != '\0') {
            copy_str_trunc(dock->slots[idx].icon_name,
                           KIRA_DOCK_ICON_MAX,
                           icon_name);
        }
    } else {
        if (dock->slot_count >= KIRA_DOCK_MAX_SLOTS) {
            return KIRA_DOCK_ERR_FULL;
        }
        idx = dock->slot_count;
        kira_dock_slot_t *slot = &dock->slots[idx];
        memset(slot, 0, sizeof(*slot));
        copy_str_trunc(slot->app_id, KIRA_DOCK_ID_MAX, app_id);
        copy_str_trunc(slot->title, KIRA_DOCK_TITLE_MAX,
                       (title && title[0] != '\0') ? title : app_id);
        copy_str_trunc(slot->icon_name, KIRA_DOCK_ICON_MAX,
                       (icon_name && icon_name[0] != '\0') ? icon_name : app_id);
        slot->pinned = false;
        slot->scale_q16 = KIRA_DOCK_Q16_ONE;
        dock->slot_count++;
    }

    dock->slots[idx].running = true;
    if (dock->slots[idx].window_count < UINT32_MAX) {
        dock->slots[idx].window_count++;
    }

    clear_focus_all(dock);
    dock->slots[idx].focused = true;
    dock->mru_clock++;
    dock->slots[idx].mru_seq = dock->mru_clock;

    (void)kira_dock_layout(dock);
    return KIRA_DOCK_OK;
}

int kira_dock_app_focus(kira_dock_t *dock, const char *app_id) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    if (existing < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }

    size_t idx = (size_t)existing;
    if (!dock->slots[idx].running) {
        return KIRA_DOCK_ERR_STATE;
    }

    clear_focus_all(dock);
    dock->slots[idx].focused = true;
    dock->mru_clock++;
    dock->slots[idx].mru_seq = dock->mru_clock;
    return KIRA_DOCK_OK;
}

int kira_dock_app_close_window(kira_dock_t *dock, const char *app_id) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    if (existing < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }

    size_t idx = (size_t)existing;
    if (!dock->slots[idx].running) {
        return KIRA_DOCK_ERR_STATE;
    }

    if (dock->slots[idx].window_count > 1U) {
        dock->slots[idx].window_count--;
        return KIRA_DOCK_OK;
    }

    return kira_dock_app_terminate(dock, app_id);
}

int kira_dock_app_terminate(kira_dock_t *dock, const char *app_id) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t existing = kira_dock_find_slot(dock, app_id);
    if (existing < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }

    size_t idx = (size_t)existing;
    bool was_focused = dock->slots[idx].focused;

    /* Save a copy of app_id in case app_id aliases dock->slots[idx].app_id */
    char closed_id[KIRA_DOCK_ID_MAX];
    copy_str_trunc(closed_id, sizeof(closed_id), dock->slots[idx].app_id);

    dock->slots[idx].running = false;
    dock->slots[idx].focused = false;
    dock->slots[idx].window_count = 0U;
    dock->slots[idx].mru_seq = 0U;

    if (!dock->slots[idx].pinned) {
        remove_slot_at(dock, idx);
    }

    prune_switcher_if_needed(dock, closed_id);

    if (was_focused) {
        focus_next_mru_running(dock);
    }

    (void)kira_dock_layout(dock);
    return KIRA_DOCK_OK;
}

/* ------------------------------------------------------------------------- */
/* Unread badge counters                                                     */
/* ------------------------------------------------------------------------- */

int kira_dock_set_unread(kira_dock_t *dock,
                         const char *app_id,
                         uint32_t count) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }
    int32_t idx = kira_dock_find_slot(dock, app_id);
    if (idx < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }
    dock->slots[idx].unread_count = count;
    return KIRA_DOCK_OK;
}

int kira_dock_add_unread(kira_dock_t *dock,
                         const char *app_id,
                         int32_t delta) {
    if (!dock || !valid_app_id(app_id)) {
        return KIRA_DOCK_ERR_ARGS;
    }
    int32_t idx = kira_dock_find_slot(dock, app_id);
    if (idx < 0) {
        return KIRA_DOCK_ERR_NOT_FOUND;
    }

    int64_t next = (int64_t)dock->slots[idx].unread_count + (int64_t)delta;
    if (next < 0) {
        next = 0;
    } else if (next > (int64_t)UINT32_MAX) {
        next = (int64_t)UINT32_MAX;
    }
    dock->slots[idx].unread_count = (uint32_t)next;
    return KIRA_DOCK_OK;
}

int kira_dock_clear_unread(kira_dock_t *dock, const char *app_id) {
    return kira_dock_set_unread(dock, app_id, 0U);
}

uint64_t kira_dock_total_unread(const kira_dock_t *dock) {
    if (!dock) {
        return 0U;
    }
    uint64_t total = 0U;
    for (size_t i = 0U; i < dock->slot_count; ++i) {
        total += (uint64_t)dock->slots[i].unread_count;
    }
    return total;
}

int kira_dock_format_badge(uint32_t count, char *buf, size_t buf_size) {
    if (!buf || buf_size == 0U) {
        return KIRA_DOCK_ERR_ARGS;
    }
    if (count == 0U) {
        buf[0] = '\0';
        return KIRA_DOCK_OK;
    }
    if (count > 99U) {
        if (buf_size < 4U) {
            return KIRA_DOCK_ERR_ARGS;
        }
        memcpy(buf, "99+", 4U);
        return KIRA_DOCK_OK;
    }
    int n = snprintf(buf, buf_size, "%u", count);
    if (n < 0 || (size_t)n >= buf_size) {
        return KIRA_DOCK_ERR_ARGS;
    }
    return KIRA_DOCK_OK;
}

/* ------------------------------------------------------------------------- */
/* Pure integer Q16.16 hover magnification curve & layout                    */
/* ------------------------------------------------------------------------- */

int32_t kira_dock_magnify_curve_q16(int32_t dist_px,
                                    int32_t radius_px,
                                    int32_t max_scale_q16) {
    if (max_scale_q16 <= KIRA_DOCK_Q16_ONE || radius_px <= 0) {
        return KIRA_DOCK_Q16_ONE;
    }

    int32_t d = abs_i32(dist_px);
    if (d >= radius_px) {
        return KIRA_DOCK_Q16_ONE;
    }

    /*
     * Smooth C1-continuous cubic Hermite bell in Q16.16 fixed-point:
     *   u = 1 - (d / R) in [0, 65536]
     *   w = 3*u^2 - 2*u^3 in [0, 65536]
     *   scale = 1.0 + (max_scale - 1.0) * w
     */
    int64_t t = ((int64_t)d * (int64_t)KIRA_DOCK_Q16_ONE) / (int64_t)radius_px;
    int64_t u = (int64_t)KIRA_DOCK_Q16_ONE - t;
    int64_t u2 = (u * u + (int64_t)KIRA_DOCK_Q16_HALF) >> KIRA_DOCK_Q16_SHIFT;
    int64_t u3 = (u2 * u + (int64_t)KIRA_DOCK_Q16_HALF) >> KIRA_DOCK_Q16_SHIFT;
    int64_t w = (3 * u2) - (2 * u3);
    if (w < 0) {
        w = 0;
    } else if (w > (int64_t)KIRA_DOCK_Q16_ONE) {
        w = (int64_t)KIRA_DOCK_Q16_ONE;
    }

    int64_t delta_scale = (int64_t)(max_scale_q16 - KIRA_DOCK_Q16_ONE);
    int64_t extra = (delta_scale * w + (int64_t)KIRA_DOCK_Q16_HALF) >>
                    KIRA_DOCK_Q16_SHIFT;
    return KIRA_DOCK_Q16_ONE + (int32_t)extra;
}

int kira_dock_layout(kira_dock_t *dock) {
    if (!dock) {
        return KIRA_DOCK_ERR_ARGS;
    }

    const kira_dock_config_t *cfg = &dock->config;
    if (dock->slot_count == 0U) {
        memset(&dock->bar_rect, 0, sizeof(dock->bar_rect));
        dock->hovered_slot = -1;
        return KIRA_DOCK_OK;
    }

    bool horizontal = (cfg->edge == KIRA_DOCK_EDGE_BOTTOM);
    bool has_separator = (dock->pinned_count > 0U &&
                          dock->pinned_count < dock->slot_count);

    int32_t primary_pad = horizontal ? cfg->padding_x : cfg->padding_y;
    int32_t screen_primary = horizontal ? cfg->screen_width : cfg->screen_height;

    /* Pass 1: Compute unmagnified rest centers along primary axis */
    int32_t rest_icons_len = (int32_t)dock->slot_count * cfg->base_icon_size +
                             (int32_t)(dock->slot_count - 1U) * cfg->icon_spacing +
                             (has_separator ? cfg->separator_gap : 0);
    int32_t rest_bar_len = rest_icons_len + (primary_pad * 2);
    int32_t rest_bar_start = (screen_primary - rest_bar_len) / 2;

    int32_t cursor = rest_bar_start + primary_pad;
    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (has_separator && i == dock->pinned_count) {
            cursor += cfg->separator_gap;
        }
        dock->slots[i].rest_center = cursor + (cfg->base_icon_size / 2);
        cursor += cfg->base_icon_size;
        if (i + 1U < dock->slot_count) {
            cursor += cfg->icon_spacing;
        }
    }

    /* Pass 2: Evaluate Q16.16 magnification scale for each slot */
    int32_t max_icon_px = scale_px_q16(cfg->base_icon_size, cfg->max_scale_q16);
    bool hover_active = pointer_in_hover_zone(dock,
                                              rest_bar_start,
                                              rest_bar_len,
                                              max_icon_px);
    int32_t pointer_primary = horizontal ? dock->pointer_x : dock->pointer_y;

    int32_t slot_sizes[KIRA_DOCK_MAX_SLOTS];
    int32_t total_icons_len = 0;
    int32_t peak_icon_size = cfg->base_icon_size;

    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (hover_active) {
            int32_t dist = pointer_primary - dock->slots[i].rest_center;
            dock->slots[i].scale_q16 = kira_dock_magnify_curve_q16(
                dist, cfg->influence_radius, cfg->max_scale_q16);
        } else {
            dock->slots[i].scale_q16 = KIRA_DOCK_Q16_ONE;
        }

        int32_t sz = scale_px_q16(cfg->base_icon_size, dock->slots[i].scale_q16);
        slot_sizes[i] = sz;
        total_icons_len += sz;
        if (sz > peak_icon_size) {
            peak_icon_size = sz;
        }
        if (i + 1U < dock->slot_count) {
            total_icons_len += cfg->icon_spacing;
        }
    }
    if (has_separator) {
        total_icons_len += cfg->separator_gap;
    }

    /* Pass 3: Position centered dock container and edge-aligned icon rects */
    int32_t bar_primary_len = total_icons_len + (primary_pad * 2);
    int32_t bar_primary_start = (screen_primary - bar_primary_len) / 2;

    if (cfg->edge == KIRA_DOCK_EDGE_BOTTOM) {
        int32_t bar_h = cfg->base_icon_size + (cfg->padding_y * 2);
        dock->bar_rect.x      = bar_primary_start;
        dock->bar_rect.y      = cfg->screen_height - cfg->edge_margin - bar_h;
        dock->bar_rect.width  = bar_primary_len;
        dock->bar_rect.height = bar_h;

        int32_t baseline_bottom = dock->bar_rect.y + bar_h - cfg->padding_y;
        int32_t x_cursor = bar_primary_start + cfg->padding_x;

        for (size_t i = 0U; i < dock->slot_count; ++i) {
            if (has_separator && i == dock->pinned_count) {
                x_cursor += cfg->separator_gap;
            }
            int32_t sz = slot_sizes[i];
            dock->slots[i].rect.x      = x_cursor;
            dock->slots[i].rect.y      = baseline_bottom - sz;
            dock->slots[i].rect.width  = sz;
            dock->slots[i].rect.height = sz;
            dock->slots[i].center_x    = x_cursor + (sz / 2);
            dock->slots[i].center_y    = (baseline_bottom - sz) + (sz / 2);

            x_cursor += sz;
            if (i + 1U < dock->slot_count) {
                x_cursor += cfg->icon_spacing;
            }
        }
    } else if (cfg->edge == KIRA_DOCK_EDGE_LEFT) {
        int32_t bar_w = cfg->base_icon_size + (cfg->padding_x * 2);
        dock->bar_rect.x      = cfg->edge_margin;
        dock->bar_rect.y      = bar_primary_start;
        dock->bar_rect.width  = bar_w;
        dock->bar_rect.height = bar_primary_len;

        int32_t baseline_left = dock->bar_rect.x + cfg->padding_x;
        int32_t y_cursor = bar_primary_start + cfg->padding_y;

        for (size_t i = 0U; i < dock->slot_count; ++i) {
            if (has_separator && i == dock->pinned_count) {
                y_cursor += cfg->separator_gap;
            }
            int32_t sz = slot_sizes[i];
            dock->slots[i].rect.x      = baseline_left;
            dock->slots[i].rect.y      = y_cursor;
            dock->slots[i].rect.width  = sz;
            dock->slots[i].rect.height = sz;
            dock->slots[i].center_x    = baseline_left + (sz / 2);
            dock->slots[i].center_y    = y_cursor + (sz / 2);

            y_cursor += sz;
            if (i + 1U < dock->slot_count) {
                y_cursor += cfg->icon_spacing;
            }
        }
    } else {
        int32_t bar_w = cfg->base_icon_size + (cfg->padding_x * 2);
        dock->bar_rect.x      = cfg->screen_width - cfg->edge_margin - bar_w;
        dock->bar_rect.y      = bar_primary_start;
        dock->bar_rect.width  = bar_w;
        dock->bar_rect.height = bar_primary_len;

        int32_t baseline_right = dock->bar_rect.x + bar_w - cfg->padding_x;
        int32_t y_cursor = bar_primary_start + cfg->padding_y;

        for (size_t i = 0U; i < dock->slot_count; ++i) {
            if (has_separator && i == dock->pinned_count) {
                y_cursor += cfg->separator_gap;
            }
            int32_t sz = slot_sizes[i];
            dock->slots[i].rect.x      = baseline_right - sz;
            dock->slots[i].rect.y      = y_cursor;
            dock->slots[i].rect.width  = sz;
            dock->slots[i].rect.height = sz;
            dock->slots[i].center_x    = (baseline_right - sz) + (sz / 2);
            dock->slots[i].center_y    = y_cursor + (sz / 2);

            y_cursor += sz;
            if (i + 1U < dock->slot_count) {
                y_cursor += cfg->icon_spacing;
            }
        }
    }

    (void)peak_icon_size;
    dock->hovered_slot = dock->pointer_active
                             ? kira_dock_hit_test(dock,
                                                  dock->pointer_x,
                                                  dock->pointer_y)
                             : -1;
    return KIRA_DOCK_OK;
}

/* ------------------------------------------------------------------------- */
/* Pointer tracking & hit-testing                                            */
/* ------------------------------------------------------------------------- */

int32_t kira_dock_hit_test(const kira_dock_t *dock, int32_t px, int32_t py) {
    if (!dock) {
        return -1;
    }
    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (point_in_rect(&dock->slots[i].rect, px, py)) {
            return (int32_t)i;
        }
    }
    return -1;
}

int32_t kira_dock_pointer_move(kira_dock_t *dock, int32_t px, int32_t py) {
    if (!dock) {
        return -1;
    }
    dock->pointer_active = true;
    dock->pointer_x = px;
    dock->pointer_y = py;
    (void)kira_dock_layout(dock);
    return dock->hovered_slot;
}

void kira_dock_pointer_leave(kira_dock_t *dock) {
    if (!dock) {
        return;
    }
    dock->pointer_active = false;
    dock->hovered_slot = -1;
    (void)kira_dock_layout(dock);
}

kira_dock_click_action_t kira_dock_pointer_click(kira_dock_t *dock,
                                                 int32_t px,
                                                 int32_t py,
                                                 int32_t *out_slot_index) {
    if (out_slot_index) {
        *out_slot_index = -1;
    }
    if (!dock) {
        return KIRA_DOCK_CLICK_NONE;
    }

    int32_t hit = kira_dock_pointer_move(dock, px, py);
    if (hit < 0) {
        return KIRA_DOCK_CLICK_NONE;
    }

    if (out_slot_index) {
        *out_slot_index = hit;
    }

    char clicked_id[KIRA_DOCK_ID_MAX];
    copy_str_trunc(clicked_id, sizeof(clicked_id), dock->slots[hit].app_id);

    if (!dock->slots[hit].running) {
        (void)kira_dock_app_launch(dock, clicked_id, NULL, NULL);
        return KIRA_DOCK_CLICK_LAUNCHED;
    }

    (void)kira_dock_app_focus(dock, clicked_id);
    return KIRA_DOCK_CLICK_FOCUSED;
}

/* ------------------------------------------------------------------------- */
/* MRU (Alt+Tab) app switcher                                                */
/* ------------------------------------------------------------------------- */

size_t kira_dock_get_mru(const kira_dock_t *dock,
                         int32_t *out_slot_indices,
                         size_t max_count) {
    if (!dock) {
        return 0U;
    }

    int32_t indices[KIRA_DOCK_MAX_SLOTS];
    size_t count = 0U;

    for (size_t i = 0U; i < dock->slot_count; ++i) {
        if (dock->slots[i].running) {
            indices[count++] = (int32_t)i;
        }
    }

    /* Insertion sort descending by mru_seq (stable by slot index on ties) */
    for (size_t i = 1U; i < count; ++i) {
        int32_t key = indices[i];
        uint64_t key_seq = dock->slots[key].mru_seq;
        size_t j = i;
        while (j > 0U && dock->slots[indices[j - 1U]].mru_seq < key_seq) {
            indices[j] = indices[j - 1U];
            j--;
        }
        indices[j] = key;
    }

    if (out_slot_indices && max_count > 0U) {
        size_t n = (count < max_count) ? count : max_count;
        for (size_t i = 0U; i < n; ++i) {
            out_slot_indices[i] = indices[i];
        }
    }
    return count;
}

int kira_dock_switcher_begin(kira_dock_t *dock, bool reverse) {
    if (!dock) {
        return KIRA_DOCK_ERR_ARGS;
    }

    int32_t mru[KIRA_DOCK_MAX_SLOTS];
    size_t count = kira_dock_get_mru(dock, mru, KIRA_DOCK_MAX_SLOTS);
    if (count == 0U) {
        dock->switcher.active = false;
        dock->switcher.count = 0U;
        dock->switcher.selected_index = 0U;
        return KIRA_DOCK_ERR_EMPTY;
    }

    dock->switcher.active = true;
    dock->switcher.count = count;
    for (size_t i = 0U; i < count; ++i) {
        copy_str_trunc(dock->switcher.app_ids[i],
                       KIRA_DOCK_ID_MAX,
                       dock->slots[mru[i]].app_id);
    }

    if (count == 1U) {
        dock->switcher.selected_index = 0U;
    } else {
        dock->switcher.selected_index = reverse ? (count - 1U) : 1U;
    }
    return KIRA_DOCK_OK;
}

int kira_dock_switcher_step(kira_dock_t *dock, int32_t delta) {
    if (!dock) {
        return KIRA_DOCK_ERR_ARGS;
    }
    if (!dock->switcher.active || dock->switcher.count == 0U) {
        return KIRA_DOCK_ERR_STATE;
    }

    int64_t n = (int64_t)dock->switcher.count;
    int64_t next = ((int64_t)dock->switcher.selected_index + (int64_t)delta) % n;
    if (next < 0) {
        next += n;
    }
    dock->switcher.selected_index = (size_t)next;
    return KIRA_DOCK_OK;
}

int kira_dock_switcher_commit(kira_dock_t *dock,
                              char *out_app_id,
                              size_t out_app_id_size) {
    if (!dock) {
        return KIRA_DOCK_ERR_ARGS;
    }
    if (!dock->switcher.active || dock->switcher.count == 0U) {
        return KIRA_DOCK_ERR_STATE;
    }

    char chosen[KIRA_DOCK_ID_MAX];
    copy_str_trunc(chosen,
                   sizeof(chosen),
                   dock->switcher.app_ids[dock->switcher.selected_index]);

    dock->switcher.active = false;
    dock->switcher.count = 0U;
    dock->switcher.selected_index = 0U;

    int rc = kira_dock_app_focus(dock, chosen);
    if (rc != KIRA_DOCK_OK) {
        return rc;
    }

    if (out_app_id && out_app_id_size > 0U) {
        copy_str_trunc(out_app_id, out_app_id_size, chosen);
    }
    return KIRA_DOCK_OK;
}

void kira_dock_switcher_cancel(kira_dock_t *dock) {
    if (!dock) {
        return;
    }
    dock->switcher.active = false;
    dock->switcher.count = 0U;
    dock->switcher.selected_index = 0U;
}

const char *kira_dock_switcher_selected_id(const kira_dock_t *dock) {
    if (!dock || !dock->switcher.active || dock->switcher.count == 0U) {
        return NULL;
    }
    return dock->switcher.app_ids[dock->switcher.selected_index];
}

/* ------------------------------------------------------------------------- */
/* Error strings                                                             */
/* ------------------------------------------------------------------------- */

const char *kira_dock_strerror(int err) {
    switch (err) {
    case KIRA_DOCK_OK:
        return "ok";
    case KIRA_DOCK_ERR_ARGS:
        return "invalid arguments";
    case KIRA_DOCK_ERR_FULL:
        return "dock slot capacity reached";
    case KIRA_DOCK_ERR_NOT_FOUND:
        return "app not found";
    case KIRA_DOCK_ERR_EMPTY:
        return "no running apps";
    case KIRA_DOCK_ERR_STATE:
        return "invalid state";
    default:
        return "unknown error";
    }
}
