#include "kira_pip.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * Internal Helpers
 * -------------------------------------------------------------------------- */

static uint32_t pip_gcd(uint32_t a, uint32_t b) {
    while (b != 0U) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static int32_t pip_clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static int64_t pip_abs_i64(int64_t v) {
    return (v < 0) ? -v : v;
}

static int pip_compute_work_area(kira_pip_rect_t viewport,
                                 kira_pip_insets_t insets,
                                 kira_pip_rect_t *out_work) {
    if (viewport.width <= 0 || viewport.height <= 0) {
        return KIRA_PIP_ERR_ARGS;
    }
    if (insets.topbar < 0 || insets.dock < 0 ||
        insets.margin_x < 0 || insets.margin_y < 0) {
        return KIRA_PIP_ERR_ARGS;
    }

    int64_t wx = (int64_t)viewport.x + (int64_t)insets.margin_x;
    int64_t wy = (int64_t)viewport.y + (int64_t)insets.topbar + (int64_t)insets.margin_y;
    int64_t ww = (int64_t)viewport.width - 2LL * (int64_t)insets.margin_x;
    int64_t wh = (int64_t)viewport.height - (int64_t)insets.topbar -
                 (int64_t)insets.dock - 2LL * (int64_t)insets.margin_y;

    if (ww <= 0 || wh <= 0) {
        return KIRA_PIP_ERR_BOUNDS;
    }

    out_work->x = (int32_t)wx;
    out_work->y = (int32_t)wy;
    out_work->width = (int32_t)ww;
    out_work->height = (int32_t)wh;
    return KIRA_PIP_OK;
}

static bool pip_limits_valid(kira_pip_size_limits_t lim) {
    return (lim.min_width > 0 && lim.min_height > 0 &&
            lim.max_width >= lim.min_width &&
            lim.max_height >= lim.min_height);
}

static bool pip_corner_valid(kira_pip_corner_t c) {
    return (c == KIRA_PIP_CORNER_TOP_LEFT ||
            c == KIRA_PIP_CORNER_TOP_RIGHT ||
            c == KIRA_PIP_CORNER_BOTTOM_LEFT ||
            c == KIRA_PIP_CORNER_BOTTOM_RIGHT);
}

static kira_pip_window_t *pip_find_mut(kira_pip_manager_t *mgr, uint32_t id) {
    if (mgr == NULL || id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        if (mgr->windows[i].active && mgr->windows[i].id == id) {
            return &mgr->windows[i];
        }
    }
    return NULL;
}

static const kira_pip_window_t *pip_find_const(const kira_pip_manager_t *mgr, uint32_t id) {
    if (mgr == NULL || id == 0U) {
        return NULL;
    }
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        if (mgr->windows[i].active && mgr->windows[i].id == id) {
            return &mgr->windows[i];
        }
    }
    return NULL;
}

static void pip_clamp_pos_to_work(const kira_pip_rect_t *work, kira_pip_rect_t *r) {
    int32_t max_x = work->x + work->width - r->width;
    int32_t max_y = work->y + work->height - r->height;
    if (max_x < work->x) max_x = work->x;
    if (max_y < work->y) max_y = work->y;
    r->x = pip_clamp_i32(r->x, work->x, max_x);
    r->y = pip_clamp_i32(r->y, work->y, max_y);
}

/* Q16.16 cubic ease-out: 1 - (1 - t)^3, for t in [0..65536] */
static uint32_t pip_ease_out_cubic_q16(uint32_t t_q16) {
    if (t_q16 >= KIRA_PIP_Q16_ONE) {
        return KIRA_PIP_Q16_ONE;
    }
    uint64_t inv = (uint64_t)(KIRA_PIP_Q16_ONE - t_q16);
    uint64_t inv2 = (inv * inv + KIRA_PIP_Q16_HALF) >> KIRA_PIP_Q16_SHIFT;
    uint64_t inv3 = (inv2 * inv + KIRA_PIP_Q16_HALF) >> KIRA_PIP_Q16_SHIFT;
    if (inv3 >= KIRA_PIP_Q16_ONE) {
        return 0U;
    }
    return (uint32_t)(KIRA_PIP_Q16_ONE - inv3);
}

static void pip_start_fade_out(const kira_pip_manager_t *mgr, kira_pip_window_t *w) {
    uint32_t target = mgr->fade_config.hover_opacity_q16;
    if (w->opacity_q16 == target) {
        w->hover_state = KIRA_PIP_HOVER_FADED;
        w->fade_elapsed_ms = 0U;
        return;
    }
    if (mgr->fade_config.fade_out_ms == 0U) {
        w->opacity_q16 = target;
        w->hover_state = KIRA_PIP_HOVER_FADED;
        w->fade_elapsed_ms = 0U;
        return;
    }
    w->hover_state = KIRA_PIP_HOVER_FADING_OUT;
    w->fade_start_opacity_q16 = w->opacity_q16;
    w->fade_elapsed_ms = 0U;
}

static void pip_start_fade_in(const kira_pip_manager_t *mgr, kira_pip_window_t *w) {
    uint32_t target = mgr->fade_config.idle_opacity_q16;
    if (w->opacity_q16 == target) {
        w->hover_state = KIRA_PIP_HOVER_IDLE;
        w->fade_elapsed_ms = 0U;
        return;
    }
    if (mgr->fade_config.fade_in_ms == 0U) {
        w->opacity_q16 = target;
        w->hover_state = KIRA_PIP_HOVER_IDLE;
        w->fade_elapsed_ms = 0U;
        return;
    }
    w->hover_state = KIRA_PIP_HOVER_FADING_IN;
    w->fade_start_opacity_q16 = w->opacity_q16;
    w->fade_elapsed_ms = 0U;
}

static void pip_reflow_all_windows(kira_pip_manager_t *mgr) {
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        kira_pip_window_t *w = &mgr->windows[i];
        if (!w->active) {
            continue;
        }
        int32_t nw = w->rect.width;
        int32_t nh = w->rect.height;
        if (kira_pip_clamp_size(w->aspect, w->limits, mgr->work_area,
                                w->rect.width, w->rect.height, false,
                                &nw, &nh) == KIRA_PIP_OK) {
            w->rect.width = nw;
            w->rect.height = nh;
        }
        if (w->snapped && !w->dragging) {
            int32_t cx = 0, cy = 0;
            if (kira_pip_corner_position(mgr, w->corner,
                                         w->rect.width, w->rect.height,
                                         &cx, &cy) == KIRA_PIP_OK) {
                if (w->animating_snap) {
                    w->anim_target_x = cx;
                    w->anim_target_y = cy;
                    pip_clamp_pos_to_work(&mgr->work_area, &w->rect);
                } else {
                    w->rect.x = cx;
                    w->rect.y = cy;
                }
            }
        } else {
            pip_clamp_pos_to_work(&mgr->work_area, &w->rect);
        }
    }
}

/* --------------------------------------------------------------------------
 * Initialization & Environment Configuration
 * -------------------------------------------------------------------------- */

int kira_pip_init(kira_pip_manager_t *mgr,
                  kira_pip_rect_t viewport,
                  kira_pip_insets_t insets) {
    if (mgr == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }

    kira_pip_rect_t work;
    int rc = pip_compute_work_area(viewport, insets, &work);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }

    memset(mgr, 0, sizeof(*mgr));
    mgr->viewport = viewport;
    mgr->insets = insets;
    mgr->work_area = work;

    mgr->default_limits.min_width = KIRA_PIP_DEFAULT_MIN_W;
    mgr->default_limits.min_height = KIRA_PIP_DEFAULT_MIN_H;
    mgr->default_limits.max_width = KIRA_PIP_DEFAULT_MAX_W;
    mgr->default_limits.max_height = KIRA_PIP_DEFAULT_MAX_H;

    mgr->fade_config.idle_opacity_q16 = KIRA_PIP_DEFAULT_IDLE_OP;
    mgr->fade_config.hover_opacity_q16 = KIRA_PIP_DEFAULT_HOVER_OP;
    mgr->fade_config.fade_out_ms = KIRA_PIP_DEFAULT_FADE_OUT;
    mgr->fade_config.fade_in_ms = KIRA_PIP_DEFAULT_FADE_IN;
    mgr->fade_config.hover_delay_ms = 0U;

    mgr->snap_duration_ms = KIRA_PIP_DEFAULT_SNAP_MS;
    mgr->magnetic_threshold_px = KIRA_PIP_DEFAULT_MAGNET_PX;
    mgr->next_id = 1U;
    mgr->next_z = 1U;

    return KIRA_PIP_OK;
}

int kira_pip_set_viewport(kira_pip_manager_t *mgr, kira_pip_rect_t viewport) {
    if (mgr == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }
    kira_pip_rect_t work;
    int rc = pip_compute_work_area(viewport, mgr->insets, &work);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }
    mgr->viewport = viewport;
    mgr->work_area = work;
    pip_reflow_all_windows(mgr);
    return KIRA_PIP_OK;
}

int kira_pip_set_insets(kira_pip_manager_t *mgr, kira_pip_insets_t insets) {
    if (mgr == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }
    kira_pip_rect_t work;
    int rc = pip_compute_work_area(mgr->viewport, insets, &work);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }
    mgr->insets = insets;
    mgr->work_area = work;
    pip_reflow_all_windows(mgr);
    return KIRA_PIP_OK;
}

int kira_pip_get_work_area(const kira_pip_manager_t *mgr,
                           kira_pip_rect_t *out_work_area) {
    if (mgr == NULL || out_work_area == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }
    *out_work_area = mgr->work_area;
    return KIRA_PIP_OK;
}

int kira_pip_set_default_limits(kira_pip_manager_t *mgr,
                                kira_pip_size_limits_t limits) {
    if (mgr == NULL || !pip_limits_valid(limits)) {
        return KIRA_PIP_ERR_ARGS;
    }
    mgr->default_limits = limits;
    return KIRA_PIP_OK;
}

int kira_pip_set_fade_config(kira_pip_manager_t *mgr,
                             kira_pip_fade_config_t config) {
    if (mgr == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }
    if (config.idle_opacity_q16 > KIRA_PIP_Q16_ONE ||
        config.hover_opacity_q16 > KIRA_PIP_Q16_ONE) {
        return KIRA_PIP_ERR_ARGS;
    }
    mgr->fade_config = config;

    /* Sync idle/faded windows to new steady-state opacities */
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        kira_pip_window_t *w = &mgr->windows[i];
        if (!w->active) {
            continue;
        }
        if (w->hover_state == KIRA_PIP_HOVER_IDLE) {
            w->opacity_q16 = config.idle_opacity_q16;
        } else if (w->hover_state == KIRA_PIP_HOVER_FADED) {
            w->opacity_q16 = config.hover_opacity_q16;
        }
    }
    return KIRA_PIP_OK;
}

int kira_pip_set_snap_params(kira_pip_manager_t *mgr,
                             uint32_t snap_duration_ms,
                             int32_t magnetic_threshold_px) {
    if (mgr == NULL || magnetic_threshold_px < 0) {
        return KIRA_PIP_ERR_ARGS;
    }
    mgr->snap_duration_ms = snap_duration_ms;
    mgr->magnetic_threshold_px = magnetic_threshold_px;
    return KIRA_PIP_OK;
}

/* --------------------------------------------------------------------------
 * Aspect Ratio & Geometry Helpers
 * -------------------------------------------------------------------------- */

kira_pip_aspect_t kira_pip_aspect_from_preset(kira_pip_aspect_preset_t preset) {
    switch (preset) {
        case KIRA_PIP_ASPECT_16_9: return (kira_pip_aspect_t){16U, 9U};
        case KIRA_PIP_ASPECT_4_3:  return (kira_pip_aspect_t){4U, 3U};
        case KIRA_PIP_ASPECT_21_9: return (kira_pip_aspect_t){7U, 3U}; /* 21:9 reduced */
        case KIRA_PIP_ASPECT_1_1:  return (kira_pip_aspect_t){1U, 1U};
        case KIRA_PIP_ASPECT_9_16: return (kira_pip_aspect_t){9U, 16U};
        case KIRA_PIP_ASPECT_CUSTOM:
        default:
            return (kira_pip_aspect_t){16U, 9U};
    }
}

kira_pip_aspect_t kira_pip_aspect_normalize(uint32_t num, uint32_t den) {
    if (num == 0U || den == 0U) {
        return (kira_pip_aspect_t){0U, 0U};
    }
    uint32_t g = pip_gcd(num, den);
    return (kira_pip_aspect_t){num / g, den / g};
}

bool kira_pip_aspect_is_exact(int32_t width,
                              int32_t height,
                              kira_pip_aspect_t aspect) {
    if (width <= 0 || height <= 0 || aspect.num == 0U || aspect.den == 0U) {
        return false;
    }
    return ((int64_t)width * (int64_t)aspect.den) ==
           ((int64_t)height * (int64_t)aspect.num);
}

int kira_pip_clamp_size(kira_pip_aspect_t aspect,
                        kira_pip_size_limits_t limits,
                        kira_pip_rect_t work_area,
                        int32_t target_width,
                        int32_t target_height,
                        bool drive_by_height,
                        int32_t *out_width,
                        int32_t *out_height) {
    if (out_width == NULL || out_height == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }
    aspect = kira_pip_aspect_normalize(aspect.num, aspect.den);
    if (aspect.num == 0U || aspect.den == 0U) {
        return KIRA_PIP_ERR_ARGS;
    }
    if (!pip_limits_valid(limits) || work_area.width <= 0 || work_area.height <= 0) {
        return KIRA_PIP_ERR_ARGS;
    }

    int64_t eff_max_w = (limits.max_width < work_area.width)
                            ? (int64_t)limits.max_width
                            : (int64_t)work_area.width;
    int64_t eff_max_h = (limits.max_height < work_area.height)
                            ? (int64_t)limits.max_height
                            : (int64_t)work_area.height;
    if (eff_max_w <= 0 || eff_max_h <= 0) {
        return KIRA_PIP_ERR_BOUNDS;
    }

    int64_t an = (int64_t)aspect.num;
    int64_t ad = (int64_t)aspect.den;

    int64_t k_max_w = eff_max_w / an;
    int64_t k_max_h = eff_max_h / ad;
    int64_t k_max = (k_max_w < k_max_h) ? k_max_w : k_max_h;

    if (k_max >= 1) {
        /* Exact integer multiple mode: guarantees w*ad == h*an with zero drift */
        int64_t k_min_w = ((int64_t)limits.min_width + an - 1) / an;
        int64_t k_min_h = ((int64_t)limits.min_height + ad - 1) / ad;
        int64_t k_min = (k_min_w > k_min_h) ? k_min_w : k_min_h;
        if (k_min < 1) {
            k_min = 1;
        }
        if (k_min > k_max) {
            /* Work area is smaller than configured minimum; fit largest exact multiple */
            k_min = k_max;
        }

        int64_t k = k_min;
        if (drive_by_height) {
            if (target_height > 0) {
                k = ((int64_t)target_height + ad / 2) / ad;
            }
        } else {
            if (target_width > 0) {
                k = ((int64_t)target_width + an / 2) / an;
            }
        }

        if (k < k_min) k = k_min;
        if (k > k_max) k = k_max;

        *out_width = (int32_t)(k * an);
        *out_height = (int32_t)(k * ad);
        return KIRA_PIP_OK;
    }

    /* Fallback for extreme coprime ratios (e.g. 1920:1081) exceeding eff_max */
    int64_t eff_min_w = (limits.min_width < eff_max_w) ? (int64_t)limits.min_width : eff_max_w;
    int64_t eff_min_h = (limits.min_height < eff_max_h) ? (int64_t)limits.min_height : eff_max_h;
    int64_t w = 0;
    int64_t h = 0;

    if (drive_by_height) {
        h = (target_height > 0) ? (int64_t)target_height : eff_min_h;
        if (h < eff_min_h) h = eff_min_h;
        if (h > eff_max_h) h = eff_max_h;
        w = (h * an + ad / 2) / ad;
        if (w > eff_max_w) {
            w = eff_max_w;
            h = (w * ad + an / 2) / an;
        } else if (w < eff_min_w) {
            w = eff_min_w;
            h = (w * ad + an / 2) / an;
        }
    } else {
        w = (target_width > 0) ? (int64_t)target_width : eff_min_w;
        if (w < eff_min_w) w = eff_min_w;
        if (w > eff_max_w) w = eff_max_w;
        h = (w * ad + an / 2) / an;
        if (h > eff_max_h) {
            h = eff_max_h;
            w = (h * an + ad / 2) / ad;
        } else if (h < eff_min_h) {
            h = eff_min_h;
            w = (h * an + ad / 2) / ad;
        }
    }

    if (w < 1) w = 1;
    if (h < 1) h = 1;
    if (w > eff_max_w) w = eff_max_w;
    if (h > eff_max_h) h = eff_max_h;

    *out_width = (int32_t)w;
    *out_height = (int32_t)h;
    return KIRA_PIP_OK;
}

int kira_pip_corner_position(const kira_pip_manager_t *mgr,
                             kira_pip_corner_t corner,
                             int32_t width,
                             int32_t height,
                             int32_t *out_x,
                             int32_t *out_y) {
    if (mgr == NULL || out_x == NULL || out_y == NULL ||
        width <= 0 || height <= 0 || !pip_corner_valid(corner)) {
        return KIRA_PIP_ERR_ARGS;
    }

    int32_t left_x = mgr->work_area.x;
    int32_t right_x = mgr->work_area.x + mgr->work_area.width - width;
    int32_t top_y = mgr->work_area.y;
    int32_t bottom_y = mgr->work_area.y + mgr->work_area.height - height;

    if (right_x < left_x) right_x = left_x;
    if (bottom_y < top_y) bottom_y = top_y;

    switch (corner) {
        case KIRA_PIP_CORNER_TOP_LEFT:
            *out_x = left_x;
            *out_y = top_y;
            break;
        case KIRA_PIP_CORNER_TOP_RIGHT:
            *out_x = right_x;
            *out_y = top_y;
            break;
        case KIRA_PIP_CORNER_BOTTOM_LEFT:
            *out_x = left_x;
            *out_y = bottom_y;
            break;
        case KIRA_PIP_CORNER_BOTTOM_RIGHT:
            *out_x = right_x;
            *out_y = bottom_y;
            break;
        default:
            return KIRA_PIP_ERR_ARGS;
    }
    return KIRA_PIP_OK;
}

kira_pip_corner_t kira_pip_nearest_corner(const kira_pip_manager_t *mgr,
                                          kira_pip_rect_t rect,
                                          int32_t vel_x,
                                          int32_t vel_y) {
    if (mgr == NULL) {
        return KIRA_PIP_CORNER_BOTTOM_RIGHT;
    }

    /* Project position 150ms ahead for velocity-assisted fling snapping */
    int64_t proj_x = (int64_t)rect.x + ((int64_t)vel_x * 150LL) / 1000LL;
    int64_t proj_y = (int64_t)rect.y + ((int64_t)vel_y * 150LL) / 1000LL;

    kira_pip_corner_t best = KIRA_PIP_CORNER_TOP_LEFT;
    int64_t best_dist2 = -1;

    for (int i = 0; i < 4; ++i) {
        kira_pip_corner_t c = (kira_pip_corner_t)i;
        int32_t cx = 0;
        int32_t cy = 0;
        if (kira_pip_corner_position(mgr, c, rect.width, rect.height, &cx, &cy) != KIRA_PIP_OK) {
            continue;
        }
        int64_t dx = proj_x - (int64_t)cx;
        int64_t dy = proj_y - (int64_t)cy;
        int64_t dist2 = dx * dx + dy * dy;
        if (best_dist2 < 0 || dist2 < best_dist2) {
            best_dist2 = dist2;
            best = c;
        }
    }
    return best;
}

/* --------------------------------------------------------------------------
 * Window Lifecycle & Query
 * -------------------------------------------------------------------------- */

int kira_pip_create(kira_pip_manager_t *mgr,
                    const kira_pip_create_params_t *params,
                    uint32_t *out_id) {
    if (mgr == NULL || out_id == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }

    kira_pip_window_t *slot = NULL;
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        if (!mgr->windows[i].active) {
            slot = &mgr->windows[i];
            break;
        }
    }
    if (slot == NULL) {
        return KIRA_PIP_ERR_FULL;
    }

    kira_pip_aspect_t aspect = kira_pip_aspect_from_preset(KIRA_PIP_ASPECT_16_9);
    kira_pip_size_limits_t limits = mgr->default_limits;
    kira_pip_corner_t corner = KIRA_PIP_CORNER_BOTTOM_RIGHT;
    int32_t init_w = 320;
    const char *title = NULL;

    if (params != NULL) {
        if (params->aspect.num != 0U || params->aspect.den != 0U) {
            aspect = kira_pip_aspect_normalize(params->aspect.num, params->aspect.den);
            if (aspect.num == 0U || aspect.den == 0U) {
                return KIRA_PIP_ERR_ARGS;
            }
        }
        if (params->limits.min_width != 0 || params->limits.min_height != 0 ||
            params->limits.max_width != 0 || params->limits.max_height != 0) {
            if (!pip_limits_valid(params->limits)) {
                return KIRA_PIP_ERR_ARGS;
            }
            limits = params->limits;
        }
        if (!pip_corner_valid(params->initial_corner)) {
            return KIRA_PIP_ERR_ARGS;
        }
        corner = params->initial_corner;
        if (params->initial_width > 0) {
            init_w = params->initial_width;
        }
        title = params->title;
    }

    int32_t w = 0, h = 0;
    int rc = kira_pip_clamp_size(aspect, limits, mgr->work_area,
                                 init_w, 0, false, &w, &h);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }

    int32_t x = 0, y = 0;
    rc = kira_pip_corner_position(mgr, corner, w, h, &x, &y);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }

    memset(slot, 0, sizeof(*slot));
    slot->id = mgr->next_id++;
    slot->active = true;
    slot->visible = true;
    slot->snapped = true;
    slot->corner = corner;
    slot->aspect = aspect;
    slot->limits = limits;
    slot->rect.x = x;
    slot->rect.y = y;
    slot->rect.width = w;
    slot->rect.height = h;
    slot->hover_state = KIRA_PIP_HOVER_IDLE;
    slot->opacity_q16 = mgr->fade_config.idle_opacity_q16;
    slot->hover_fade_enabled = true;
    slot->z_order = mgr->next_z++;

    if (title != NULL) {
        size_t len = strlen(title);
        if (len >= KIRA_PIP_TITLE_MAX) {
            len = KIRA_PIP_TITLE_MAX - 1U;
        }
        memcpy(slot->title, title, len);
        slot->title[len] = '\0';
    }

    mgr->active_count++;
    *out_id = slot->id;
    return KIRA_PIP_OK;
}

int kira_pip_destroy(kira_pip_manager_t *mgr, uint32_t id) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    memset(w, 0, sizeof(*w));
    if (mgr->active_count > 0U) {
        mgr->active_count--;
    }
    return KIRA_PIP_OK;
}

const kira_pip_window_t *kira_pip_get(const kira_pip_manager_t *mgr, uint32_t id) {
    return pip_find_const(mgr, id);
}

size_t kira_pip_count(const kira_pip_manager_t *mgr) {
    return (mgr != NULL) ? mgr->active_count : 0U;
}

int kira_pip_set_visible(kira_pip_manager_t *mgr, uint32_t id, bool visible) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    w->visible = visible;
    if (!visible) {
        w->dragging = false;
        w->magnet_active = false;
        w->hovered = false;
        w->hover_state = KIRA_PIP_HOVER_IDLE;
        w->opacity_q16 = mgr->fade_config.idle_opacity_q16;
        w->fade_elapsed_ms = 0U;
        w->hover_delay_elapsed_ms = 0U;
    }
    return KIRA_PIP_OK;
}

int kira_pip_raise(kira_pip_manager_t *mgr, uint32_t id) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    w->z_order = mgr->next_z++;
    return KIRA_PIP_OK;
}

uint32_t kira_pip_hit_test(const kira_pip_manager_t *mgr, int32_t px, int32_t py) {
    if (mgr == NULL) {
        return 0U;
    }
    uint32_t best_id = 0U;
    uint32_t best_z = 0U;

    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        const kira_pip_window_t *w = &mgr->windows[i];
        if (!w->active || !w->visible) {
            continue;
        }
        if (px >= w->rect.x && px < w->rect.x + w->rect.width &&
            py >= w->rect.y && py < w->rect.y + w->rect.height) {
            if (best_id == 0U || w->z_order > best_z) {
                best_id = w->id;
                best_z = w->z_order;
            }
        }
    }
    return best_id;
}

/* --------------------------------------------------------------------------
 * Aspect-Locked Resizing
 * -------------------------------------------------------------------------- */

static int pip_apply_resize(kira_pip_manager_t *mgr,
                            kira_pip_window_t *w,
                            int32_t target_w,
                            int32_t target_h,
                            bool drive_by_height) {
    int32_t nw = 0, nh = 0;
    int rc = kira_pip_clamp_size(w->aspect, w->limits, mgr->work_area,
                                 target_w, target_h, drive_by_height,
                                 &nw, &nh);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }

    w->rect.width = nw;
    w->rect.height = nh;

    if (w->snapped && !w->dragging) {
        int32_t cx = 0, cy = 0;
        rc = kira_pip_corner_position(mgr, w->corner, nw, nh, &cx, &cy);
        if (rc == KIRA_PIP_OK) {
            w->rect.x = cx;
            w->rect.y = cy;
            w->animating_snap = false;
        }
    } else {
        pip_clamp_pos_to_work(&mgr->work_area, &w->rect);
    }
    return KIRA_PIP_OK;
}

int kira_pip_set_limits(kira_pip_manager_t *mgr,
                        uint32_t id,
                        kira_pip_size_limits_t limits) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!pip_limits_valid(limits)) {
        return KIRA_PIP_ERR_ARGS;
    }
    w->limits = limits;
    return pip_apply_resize(mgr, w, w->rect.width, w->rect.height, false);
}

int kira_pip_set_aspect(kira_pip_manager_t *mgr,
                        uint32_t id,
                        kira_pip_aspect_t aspect) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    aspect = kira_pip_aspect_normalize(aspect.num, aspect.den);
    if (aspect.num == 0U || aspect.den == 0U) {
        return KIRA_PIP_ERR_ARGS;
    }
    w->aspect = aspect;
    return pip_apply_resize(mgr, w, w->rect.width, w->rect.height, false);
}

int kira_pip_set_aspect_preset(kira_pip_manager_t *mgr,
                               uint32_t id,
                               kira_pip_aspect_preset_t preset) {
    return kira_pip_set_aspect(mgr, id, kira_pip_aspect_from_preset(preset));
}

int kira_pip_resize_width(kira_pip_manager_t *mgr, uint32_t id, int32_t target_width) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    return pip_apply_resize(mgr, w, target_width, 0, false);
}

int kira_pip_resize_height(kira_pip_manager_t *mgr, uint32_t id, int32_t target_height) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    return pip_apply_resize(mgr, w, 0, target_height, true);
}

int kira_pip_resize_from_corner(kira_pip_manager_t *mgr,
                                uint32_t id,
                                kira_pip_corner_t drag_corner,
                                int32_t target_width,
                                int32_t target_height) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!pip_corner_valid(drag_corner)) {
        return KIRA_PIP_ERR_ARGS;
    }

    /* Choose driving axis based on aspect-weighted delta from current size */
    bool drive_by_height = false;
    if (target_width <= 0 && target_height > 0) {
        drive_by_height = true;
    } else if (target_width > 0 && target_height > 0) {
        int64_t dw = pip_abs_i64((int64_t)target_width - (int64_t)w->rect.width);
        int64_t dh = pip_abs_i64((int64_t)target_height - (int64_t)w->rect.height);
        if (dh * (int64_t)w->aspect.num > dw * (int64_t)w->aspect.den) {
            drive_by_height = true;
        }
    }

    int32_t nw = 0, nh = 0;
    int rc = kira_pip_clamp_size(w->aspect, w->limits, mgr->work_area,
                                 target_width, target_height, drive_by_height,
                                 &nw, &nh);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }

    /* Anchor the corner opposite to drag_corner */
    int32_t old_right = w->rect.x + w->rect.width;
    int32_t old_bottom = w->rect.y + w->rect.height;

    switch (drag_corner) {
        case KIRA_PIP_CORNER_TOP_LEFT:
            /* Anchor bottom-right */
            w->rect.x = old_right - nw;
            w->rect.y = old_bottom - nh;
            break;
        case KIRA_PIP_CORNER_TOP_RIGHT:
            /* Anchor bottom-left */
            w->rect.y = old_bottom - nh;
            break;
        case KIRA_PIP_CORNER_BOTTOM_LEFT:
            /* Anchor top-right */
            w->rect.x = old_right - nw;
            break;
        case KIRA_PIP_CORNER_BOTTOM_RIGHT:
            /* Anchor top-left */
            break;
        default:
            break;
    }

    w->rect.width = nw;
    w->rect.height = nh;
    w->animating_snap = false;
    pip_clamp_pos_to_work(&mgr->work_area, &w->rect);
    return KIRA_PIP_OK;
}

/* --------------------------------------------------------------------------
 * Dragging & Magnetic Corner Snapping
 * -------------------------------------------------------------------------- */

int kira_pip_move(kira_pip_manager_t *mgr, uint32_t id, int32_t x, int32_t y) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    w->rect.x = x;
    w->rect.y = y;
    w->snapped = false;
    w->animating_snap = false;
    pip_clamp_pos_to_work(&mgr->work_area, &w->rect);
    return KIRA_PIP_OK;
}

int kira_pip_begin_drag(kira_pip_manager_t *mgr,
                        uint32_t id,
                        int32_t pointer_x,
                        int32_t pointer_y) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!w->visible) {
        return KIRA_PIP_ERR_STATE;
    }

    w->dragging = true;
    w->snapped = false;
    w->animating_snap = false;
    w->magnet_active = false;
    w->drag_offset_x = pointer_x - w->rect.x;
    w->drag_offset_y = pointer_y - w->rect.y;
    w->z_order = mgr->next_z++;

    /* Restore full idle opacity while actively dragging */
    w->hover_state = KIRA_PIP_HOVER_IDLE;
    w->opacity_q16 = mgr->fade_config.idle_opacity_q16;
    w->fade_elapsed_ms = 0U;
    w->hover_delay_elapsed_ms = 0U;
    return KIRA_PIP_OK;
}

int kira_pip_update_drag(kira_pip_manager_t *mgr,
                         uint32_t id,
                         int32_t pointer_x,
                         int32_t pointer_y) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!w->dragging) {
        return KIRA_PIP_ERR_STATE;
    }

    w->rect.x = pointer_x - w->drag_offset_x;
    w->rect.y = pointer_y - w->drag_offset_y;
    pip_clamp_pos_to_work(&mgr->work_area, &w->rect);

    /* Evaluate magnetic proximity preview to nearest corner */
    kira_pip_corner_t nearest = kira_pip_nearest_corner(mgr, w->rect, 0, 0);
    int32_t cx = 0, cy = 0;
    if (kira_pip_corner_position(mgr, nearest, w->rect.width, w->rect.height,
                                 &cx, &cy) == KIRA_PIP_OK) {
        int64_t dx = (int64_t)w->rect.x - (int64_t)cx;
        int64_t dy = (int64_t)w->rect.y - (int64_t)cy;
        int64_t thresh = (int64_t)mgr->magnetic_threshold_px;
        if (dx * dx + dy * dy <= thresh * thresh) {
            w->magnet_active = true;
            w->magnet_corner = nearest;
        } else {
            w->magnet_active = false;
        }
    }
    return KIRA_PIP_OK;
}

int kira_pip_end_drag(kira_pip_manager_t *mgr,
                      uint32_t id,
                      int32_t vel_x,
                      int32_t vel_y) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!w->dragging) {
        return KIRA_PIP_ERR_STATE;
    }

    w->dragging = false;
    w->magnet_active = false;

    kira_pip_corner_t target = kira_pip_nearest_corner(mgr, w->rect, vel_x, vel_y);
    int rc = kira_pip_snap_to_corner(mgr, id, target, mgr->snap_duration_ms > 0U);

    /* If pointer is still hovered over window after drop, resume hover fade */
    if (rc == KIRA_PIP_OK && w->hovered && w->hover_fade_enabled) {
        if (mgr->fade_config.hover_delay_ms == 0U) {
            pip_start_fade_out(mgr, w);
        } else {
            w->hover_delay_elapsed_ms = 0U;
        }
    }
    return rc;
}

int kira_pip_snap_to_corner(kira_pip_manager_t *mgr,
                            uint32_t id,
                            kira_pip_corner_t corner,
                            bool animate) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!pip_corner_valid(corner)) {
        return KIRA_PIP_ERR_ARGS;
    }

    int32_t tx = 0, ty = 0;
    int rc = kira_pip_corner_position(mgr, corner, w->rect.width, w->rect.height,
                                      &tx, &ty);
    if (rc != KIRA_PIP_OK) {
        return rc;
    }

    w->corner = corner;
    w->snapped = true;

    if (!animate || mgr->snap_duration_ms == 0U ||
        (w->rect.x == tx && w->rect.y == ty)) {
        w->rect.x = tx;
        w->rect.y = ty;
        w->animating_snap = false;
        w->anim_elapsed_ms = 0U;
        w->anim_duration_ms = 0U;
    } else {
        w->animating_snap = true;
        w->anim_start_x = w->rect.x;
        w->anim_start_y = w->rect.y;
        w->anim_target_x = tx;
        w->anim_target_y = ty;
        w->anim_elapsed_ms = 0U;
        w->anim_duration_ms = mgr->snap_duration_ms;
    }
    return KIRA_PIP_OK;
}

int kira_pip_snap_nearest(kira_pip_manager_t *mgr, uint32_t id, bool animate) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    kira_pip_corner_t nearest = kira_pip_nearest_corner(mgr, w->rect, 0, 0);
    return kira_pip_snap_to_corner(mgr, id, nearest, animate);
}

/* --------------------------------------------------------------------------
 * Hover-Opacity Fade & Simulation Tick
 * -------------------------------------------------------------------------- */

int kira_pip_set_hover_fade_enabled(kira_pip_manager_t *mgr,
                                    uint32_t id,
                                    bool enabled) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    w->hover_fade_enabled = enabled;
    if (!enabled) {
        w->hover_delay_elapsed_ms = 0U;
        pip_start_fade_in(mgr, w);
    } else if (w->hovered && !w->dragging) {
        if (mgr->fade_config.hover_delay_ms == 0U) {
            pip_start_fade_out(mgr, w);
        } else {
            w->hover_delay_elapsed_ms = 0U;
        }
    }
    return KIRA_PIP_OK;
}

int kira_pip_set_hover(kira_pip_manager_t *mgr, uint32_t id, bool hovered) {
    kira_pip_window_t *w = pip_find_mut(mgr, id);
    if (w == NULL) {
        return KIRA_PIP_ERR_NOT_FOUND;
    }
    if (!w->visible && hovered) {
        return KIRA_PIP_ERR_STATE;
    }
    if (w->hovered == hovered) {
        return KIRA_PIP_OK;
    }

    w->hovered = hovered;
    if (w->dragging || !w->hover_fade_enabled) {
        return KIRA_PIP_OK;
    }

    if (hovered) {
        if (w->hover_state == KIRA_PIP_HOVER_FADING_IN ||
            mgr->fade_config.hover_delay_ms == 0U) {
            pip_start_fade_out(mgr, w);
        } else {
            w->hover_delay_elapsed_ms = 0U;
        }
    } else {
        w->hover_delay_elapsed_ms = 0U;
        pip_start_fade_in(mgr, w);
    }
    return KIRA_PIP_OK;
}

uint32_t kira_pip_pointer_move(kira_pip_manager_t *mgr,
                               int32_t pointer_x,
                               int32_t pointer_y) {
    if (mgr == NULL) {
        return 0U;
    }
    uint32_t hit_id = kira_pip_hit_test(mgr, pointer_x, pointer_y);
    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        kira_pip_window_t *w = &mgr->windows[i];
        if (!w->active || !w->visible) {
            continue;
        }
        bool should_hover = (w->id == hit_id);
        if (w->hovered != should_hover) {
            (void)kira_pip_set_hover(mgr, w->id, should_hover);
        }
    }
    return hit_id;
}

int kira_pip_tick(kira_pip_manager_t *mgr, uint32_t dt_ms) {
    if (mgr == NULL) {
        return KIRA_PIP_ERR_ARGS;
    }
    if (dt_ms == 0U) {
        return KIRA_PIP_OK;
    }

    for (size_t i = 0; i < KIRA_PIP_MAX_WINDOWS; ++i) {
        kira_pip_window_t *w = &mgr->windows[i];
        if (!w->active) {
            continue;
        }

        /* 1. Advance magnetic snap ease-out animation */
        if (w->animating_snap) {
            uint64_t next_elapsed = (uint64_t)w->anim_elapsed_ms + (uint64_t)dt_ms;
            if (w->anim_duration_ms == 0U || next_elapsed >= (uint64_t)w->anim_duration_ms) {
                w->rect.x = w->anim_target_x;
                w->rect.y = w->anim_target_y;
                w->animating_snap = false;
                w->anim_elapsed_ms = w->anim_duration_ms;
            } else {
                w->anim_elapsed_ms = (uint32_t)next_elapsed;
                uint32_t t_q16 = (uint32_t)(((uint64_t)w->anim_elapsed_ms * KIRA_PIP_Q16_ONE) /
                                            (uint64_t)w->anim_duration_ms);
                uint32_t ease_q16 = pip_ease_out_cubic_q16(t_q16);
                int64_t dx = (int64_t)w->anim_target_x - (int64_t)w->anim_start_x;
                int64_t dy = (int64_t)w->anim_target_y - (int64_t)w->anim_start_y;
                w->rect.x = w->anim_start_x +
                            (int32_t)((dx * (int64_t)ease_q16) / (int64_t)KIRA_PIP_Q16_ONE);
                w->rect.y = w->anim_start_y +
                            (int32_t)((dy * (int64_t)ease_q16) / (int64_t)KIRA_PIP_Q16_ONE);
            }
        }

        /* 2. Advance hover-opacity fade state machine */
        if (w->dragging) {
            continue;
        }

        uint32_t fade_dt = dt_ms;

        /* Handle hover debounce delay before fade-out begins */
        if (w->hover_state == KIRA_PIP_HOVER_IDLE &&
            w->hovered && w->hover_fade_enabled &&
            mgr->fade_config.hover_delay_ms > 0U) {
            uint64_t delayed = (uint64_t)w->hover_delay_elapsed_ms + (uint64_t)fade_dt;
            if (delayed >= (uint64_t)mgr->fade_config.hover_delay_ms) {
                uint32_t overflow = (uint32_t)(delayed - (uint64_t)mgr->fade_config.hover_delay_ms);
                w->hover_delay_elapsed_ms = mgr->fade_config.hover_delay_ms;
                pip_start_fade_out(mgr, w);
                fade_dt = overflow;
            } else {
                w->hover_delay_elapsed_ms = (uint32_t)delayed;
                fade_dt = 0U;
            }
        }

        if (fade_dt == 0U) {
            continue;
        }

        if (w->hover_state == KIRA_PIP_HOVER_FADING_OUT) {
            uint32_t dur = mgr->fade_config.fade_out_ms;
            uint32_t target = mgr->fade_config.hover_opacity_q16;
            uint64_t elapsed = (uint64_t)w->fade_elapsed_ms + (uint64_t)fade_dt;
            if (dur == 0U || elapsed >= (uint64_t)dur) {
                w->opacity_q16 = target;
                w->hover_state = KIRA_PIP_HOVER_FADED;
                w->fade_elapsed_ms = dur;
            } else {
                w->fade_elapsed_ms = (uint32_t)elapsed;
                int64_t diff = (int64_t)target - (int64_t)w->fade_start_opacity_q16;
                int64_t cur = (int64_t)w->fade_start_opacity_q16 +
                              (diff * (int64_t)w->fade_elapsed_ms) / (int64_t)dur;
                w->opacity_q16 = (uint32_t)cur;
            }
        } else if (w->hover_state == KIRA_PIP_HOVER_FADING_IN) {
            uint32_t dur = mgr->fade_config.fade_in_ms;
            uint32_t target = mgr->fade_config.idle_opacity_q16;
            uint64_t elapsed = (uint64_t)w->fade_elapsed_ms + (uint64_t)fade_dt;
            if (dur == 0U || elapsed >= (uint64_t)dur) {
                w->opacity_q16 = target;
                w->hover_state = KIRA_PIP_HOVER_IDLE;
                w->fade_elapsed_ms = dur;
            } else {
                w->fade_elapsed_ms = (uint32_t)elapsed;
                int64_t diff = (int64_t)target - (int64_t)w->fade_start_opacity_q16;
                int64_t cur = (int64_t)w->fade_start_opacity_q16 +
                              (diff * (int64_t)w->fade_elapsed_ms) / (int64_t)dur;
                w->opacity_q16 = (uint32_t)cur;
            }
        }
    }

    return KIRA_PIP_OK;
}

uint8_t kira_pip_opacity_to_u8(uint32_t opacity_q16) {
    if (opacity_q16 >= KIRA_PIP_Q16_ONE) {
        return 255U;
    }
    return (uint8_t)(((uint64_t)opacity_q16 * 255ULL + KIRA_PIP_Q16_HALF) >> KIRA_PIP_Q16_SHIFT);
}

uint16_t kira_pip_opacity_to_permille(uint32_t opacity_q16) {
    if (opacity_q16 >= KIRA_PIP_Q16_ONE) {
        return 1000U;
    }
    return (uint16_t)(((uint64_t)opacity_q16 * 1000ULL + KIRA_PIP_Q16_HALF) >> KIRA_PIP_Q16_SHIFT);
}
