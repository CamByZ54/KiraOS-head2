#include "kira_snapzone.h"

#include <string.h>

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

static int32_t kira_snap_min_i32(int32_t a, int32_t b) {
    return (a < b) ? a : b;
}

static int32_t kira_snap_max_i32(int32_t a, int32_t b) {
    return (a > b) ? a : b;
}

static kira_snap_rect_t kira_snap_rect_zero(void) {
    kira_snap_rect_t r;
    memset(&r, 0, sizeof(r));
    return r;
}

/*
 * Cubic ease-out in Q16.16 fixed-point:
 *   f(t) = 1 - (1 - t)^3, for t in [0, 65536].
 * Uses 64-bit intermediates to avoid overflow.
 */
static int32_t kira_snap_ease_out_cubic_q16(int32_t t_q16) {
    if (t_q16 <= 0) {
        return 0;
    }
    if (t_q16 >= KIRA_SNAP_Q16_ONE) {
        return KIRA_SNAP_Q16_ONE;
    }
    int64_t inv = (int64_t)(KIRA_SNAP_Q16_ONE - t_q16);
    int64_t inv2 = (inv * inv) >> KIRA_SNAP_Q16_SHIFT;
    int64_t inv3 = (inv2 * inv) >> KIRA_SNAP_Q16_SHIFT;
    int64_t out = (int64_t)KIRA_SNAP_Q16_ONE - inv3;
    if (out < 0) {
        out = 0;
    } else if (out > KIRA_SNAP_Q16_ONE) {
        out = KIRA_SNAP_Q16_ONE;
    }
    return (int32_t)out;
}

static int32_t kira_snap_lerp_i32(int32_t a, int32_t b, int32_t t_q16) {
    int64_t diff = (int64_t)b - (int64_t)a;
    int64_t scaled = diff * (int64_t)t_q16;
    /* Round to nearest integer */
    if (scaled >= 0) {
        scaled += (int64_t)(KIRA_SNAP_Q16_ONE / 2);
    } else {
        scaled -= (int64_t)(KIRA_SNAP_Q16_ONE / 2);
    }
    return (int32_t)((int64_t)a + (scaled / (int64_t)KIRA_SNAP_Q16_ONE));
}

static kira_snap_rect_t kira_snap_lerp_rect(kira_snap_rect_t a,
                                            kira_snap_rect_t b,
                                            int32_t t_q16) {
    kira_snap_rect_t r;
    r.x = kira_snap_lerp_i32(a.x, b.x, t_q16);
    r.y = kira_snap_lerp_i32(a.y, b.y, t_q16);
    r.width = kira_snap_lerp_i32(a.width, b.width, t_q16);
    r.height = kira_snap_lerp_i32(a.height, b.height, t_q16);
    return r;
}

static int kira_snap_validate_config(const kira_snap_config_t *cfg,
                                     kira_snap_rect_t *out_workarea,
                                     bool *out_ultrawide) {
    if (cfg == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (cfg->screen_width <= 0 || cfg->screen_height <= 0) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }
    if (cfg->insets.top < 0 || cfg->insets.bottom < 0 ||
        cfg->insets.left < 0 || cfg->insets.right < 0) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (cfg->edge_threshold <= 0 || cfg->corner_size < 0 ||
        cfg->hysteresis < 0 || cfg->outer_gap < 0 ||
        cfg->inner_gap < 0 || cfg->preview_inset < 0) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (cfg->ultrawide_mode != KIRA_SNAP_ULTRAWIDE_AUTO &&
        cfg->ultrawide_mode != KIRA_SNAP_ULTRAWIDE_FORCE_OFF &&
        cfg->ultrawide_mode != KIRA_SNAP_ULTRAWIDE_FORCE_ON) {
        return KIRA_SNAP_ERR_ARGS;
    }

    int64_t work_w = (int64_t)cfg->screen_width -
                     (int64_t)cfg->insets.left -
                     (int64_t)cfg->insets.right;
    int64_t work_h = (int64_t)cfg->screen_height -
                     (int64_t)cfg->insets.top -
                     (int64_t)cfg->insets.bottom;

    if (work_w <= 0 || work_h <= 0) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    /* Ensure gaps leave positive dimensions even for 3-column & quadrant layouts */
    int64_t min_usable_w = work_w - 2 * (int64_t)cfg->outer_gap -
                           2 * (int64_t)cfg->inner_gap;
    int64_t min_usable_h = work_h - 2 * (int64_t)cfg->outer_gap -
                           (int64_t)cfg->inner_gap;
    if (min_usable_w < 3 || min_usable_h < 2) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    if (out_workarea != NULL) {
        out_workarea->x = cfg->screen_x + cfg->insets.left;
        out_workarea->y = cfg->screen_y + cfg->insets.top;
        out_workarea->width = (int32_t)work_w;
        out_workarea->height = (int32_t)work_h;
    }

    if (out_ultrawide != NULL) {
        if (cfg->ultrawide_mode == KIRA_SNAP_ULTRAWIDE_FORCE_ON) {
            *out_ultrawide = true;
        } else if (cfg->ultrawide_mode == KIRA_SNAP_ULTRAWIDE_FORCE_OFF) {
            *out_ultrawide = false;
        } else {
            *out_ultrawide = kira_snapzone_is_ultrawide_aspect(
                cfg->screen_width, cfg->screen_height);
        }
    }

    return KIRA_SNAP_OK;
}

static bool kira_snap_point_on_screen(const kira_snap_config_t *cfg,
                                      int32_t px,
                                      int32_t py) {
    int64_t sx0 = (int64_t)cfg->screen_x;
    int64_t sy0 = (int64_t)cfg->screen_y;
    int64_t sx1 = sx0 + (int64_t)cfg->screen_width;
    int64_t sy1 = sy0 + (int64_t)cfg->screen_height;
    return ((int64_t)px >= sx0 && (int64_t)px < sx1 &&
            (int64_t)py >= sy0 && (int64_t)py < sy1);
}

/*
 * Core edge/corner classifier with configurable edge activation threshold.
 *
 * Coordinate model:
 *   Workarea spans [wx0, wx1) x [wy0, wy1).
 *   Dragging into the topbar (y < wy0) or dock/panel insets (y >= wy1, x < wx0,
 *   x >= wx1) while remaining within screen bounds counts as being at that
 *   workarea edge.
 *
 * Corner model (L-shaped corner hotzones):
 *   A corner triggers when the pointer is within `edge_thresh` of at least one
 *   adjacent edge AND within `effective_corner` of BOTH adjacent edges.
 *   This guarantees corners cannot trigger deep inside the desktop while
 *   making corner targeting effortless along either edge.
 */
static kira_snap_zone_t kira_snap_detect_with_threshold(
    const kira_snapzone_t *engine,
    int32_t px,
    int32_t py,
    int32_t edge_thresh) {
    const kira_snap_config_t *cfg = &engine->config;
    const kira_snap_rect_t *wa = &engine->workarea;

    if (!kira_snap_point_on_screen(cfg, px, py)) {
        return KIRA_SNAP_ZONE_NONE;
    }

    int32_t wx0 = wa->x;
    int32_t wy0 = wa->y;
    int32_t wx1 = wa->x + wa->width;
    int32_t wy1 = wa->y + wa->height;

    /* Clamp effective corner span so opposing corners never overlap */
    int32_t max_corner_x = wa->width / 3;
    int32_t max_corner_y = wa->height / 3;
    int32_t corner_x = kira_snap_min_i32(cfg->corner_size, max_corner_x);
    int32_t corner_y = kira_snap_min_i32(cfg->corner_size, max_corner_y);

    /* Ensure corner span is at least as wide as edge_thresh if corners enabled */
    if (cfg->corner_size > 0) {
        corner_x = kira_snap_max_i32(corner_x,
                                     kira_snap_min_i32(edge_thresh, max_corner_x));
        corner_y = kira_snap_max_i32(corner_y,
                                     kira_snap_min_i32(edge_thresh, max_corner_y));
    }

    bool near_left   = (px <  wx0 + edge_thresh);
    bool near_right  = (px >= wx1 - edge_thresh);
    bool near_top    = (py <  wy0 + edge_thresh);
    bool near_bottom = (py >= wy1 - edge_thresh);

    if (!near_left && !near_right && !near_top && !near_bottom) {
        return KIRA_SNAP_ZONE_NONE;
    }

    /* Check 4 corners first (L-shaped corner bands) */
    if (corner_x > 0 && corner_y > 0) {
        bool in_corner_left   = (px <  wx0 + corner_x);
        bool in_corner_right  = (px >= wx1 - corner_x);
        bool in_corner_top    = (py <  wy0 + corner_y);
        bool in_corner_bottom = (py >= wy1 - corner_y);

        if ((near_top || near_left) && in_corner_top && in_corner_left) {
            return KIRA_SNAP_ZONE_TOP_LEFT;
        }
        if ((near_top || near_right) && in_corner_top && in_corner_right) {
            return KIRA_SNAP_ZONE_TOP_RIGHT;
        }
        if ((near_bottom || near_left) && in_corner_bottom && in_corner_left) {
            return KIRA_SNAP_ZONE_BOTTOM_LEFT;
        }
        if ((near_bottom || near_right) && in_corner_bottom && in_corner_right) {
            return KIRA_SNAP_ZONE_BOTTOM_RIGHT;
        }
    }

    /* Non-corner edges */
    if (near_top) {
        return KIRA_SNAP_ZONE_MAXIMIZE;
    }

    if (engine->ultrawide_active) {
        if (near_left) {
            return KIRA_SNAP_ZONE_LEFT_THIRD;
        }
        if (near_right) {
            return KIRA_SNAP_ZONE_RIGHT_THIRD;
        }
        if (near_bottom) {
            return KIRA_SNAP_ZONE_CENTER_THIRD;
        }
    } else {
        if (near_left) {
            return KIRA_SNAP_ZONE_LEFT_HALF;
        }
        if (near_right) {
            return KIRA_SNAP_ZONE_RIGHT_HALF;
        }
    }

    return KIRA_SNAP_ZONE_NONE;
}

static kira_snap_rect_t kira_snap_apply_preview_inset(kira_snap_rect_t final_r,
                                                      int32_t inset) {
    if (inset <= 0 || final_r.width <= 0 || final_r.height <= 0) {
        return final_r;
    }

    /* Clamp inset so preview rect always retains at least 1x1 dimensions */
    int32_t max_ix = (final_r.width - 1) / 2;
    int32_t max_iy = (final_r.height - 1) / 2;
    int32_t ix = kira_snap_min_i32(inset, max_ix);
    int32_t iy = kira_snap_min_i32(inset, max_iy);

    kira_snap_rect_t p;
    p.x = final_r.x + ix;
    p.y = final_r.y + iy;
    p.width = final_r.width - 2 * ix;
    p.height = final_r.height - 2 * iy;
    return p;
}

/* ------------------------------------------------------------------------- */
/* Public API: Configuration & Lifecycle                                     */
/* ------------------------------------------------------------------------- */

void kira_snapzone_config_default(kira_snap_config_t *cfg,
                                  int32_t screen_width,
                                  int32_t screen_height) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->screen_x = 0;
    cfg->screen_y = 0;
    cfg->screen_width = screen_width;
    cfg->screen_height = screen_height;
    cfg->insets.top = 0;
    cfg->insets.bottom = 0;
    cfg->insets.left = 0;
    cfg->insets.right = 0;
    cfg->edge_threshold = KIRA_SNAP_DEFAULT_EDGE_THRESHOLD;
    cfg->corner_size = KIRA_SNAP_DEFAULT_CORNER_SIZE;
    cfg->hysteresis = KIRA_SNAP_DEFAULT_HYSTERESIS;
    cfg->outer_gap = 0;
    cfg->inner_gap = 0;
    cfg->preview_inset = KIRA_SNAP_DEFAULT_PREVIEW_INSET;
    cfg->anim_duration_ms = KIRA_SNAP_DEFAULT_ANIM_DURATION_MS;
    cfg->ultrawide_mode = KIRA_SNAP_ULTRAWIDE_AUTO;
}

int kira_snapzone_init(kira_snapzone_t *engine, const kira_snap_config_t *cfg) {
    if (engine == NULL || cfg == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }

    kira_snap_rect_t workarea;
    bool ultrawide = false;
    int rc = kira_snap_validate_config(cfg, &workarea, &ultrawide);
    if (rc != KIRA_SNAP_OK) {
        return rc;
    }

    memset(engine, 0, sizeof(*engine));
    engine->config = *cfg;
    engine->workarea = workarea;
    engine->ultrawide_active = ultrawide;
    engine->active_zone = KIRA_SNAP_ZONE_NONE;
    return KIRA_SNAP_OK;
}

int kira_snapzone_reconfigure(kira_snapzone_t *engine,
                              const kira_snap_config_t *cfg) {
    if (engine == NULL || cfg == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }

    kira_snap_rect_t workarea;
    bool ultrawide = false;
    int rc = kira_snap_validate_config(cfg, &workarea, &ultrawide);
    if (rc != KIRA_SNAP_OK) {
        return rc;
    }

    engine->config = *cfg;
    engine->workarea = workarea;
    engine->ultrawide_active = ultrawide;

    /* Reset any in-flight preview state if geometry changed mid-drag */
    if (engine->dragging) {
        engine->active_zone = KIRA_SNAP_ZONE_NONE;
        engine->target_preview_rect = kira_snap_rect_zero();
        engine->target_final_rect = kira_snap_rect_zero();
        engine->anim_current_rect = kira_snap_rect_zero();
        engine->anim_elapsed_ms = 0U;
        engine->anim_progress_q16 = 0;
    }
    return KIRA_SNAP_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: Geometry & Capability Queries                                 */
/* ------------------------------------------------------------------------- */

bool kira_snapzone_is_ultrawide_aspect(int32_t screen_width,
                                       int32_t screen_height) {
    if (screen_width <= 0 || screen_height <= 0) {
        return false;
    }
    /* Exact integer comparison: screen_width / screen_height >= 21 / 9 */
    return ((int64_t)screen_width * 9) >= ((int64_t)screen_height * 21);
}

int kira_snapzone_get_workarea(const kira_snapzone_t *engine,
                               kira_snap_rect_t *out_workarea) {
    if (engine == NULL || out_workarea == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    *out_workarea = engine->workarea;
    return KIRA_SNAP_OK;
}

int kira_snapzone_compute_rects(const kira_snapzone_t *engine,
                                kira_snap_zone_t zone,
                                kira_snap_rect_t *out_preview_rect,
                                kira_snap_rect_t *out_final_rect) {
    if (engine == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }

    if (zone == KIRA_SNAP_ZONE_NONE) {
        if (out_preview_rect != NULL) {
            *out_preview_rect = kira_snap_rect_zero();
        }
        if (out_final_rect != NULL) {
            *out_final_rect = kira_snap_rect_zero();
        }
        return KIRA_SNAP_OK;
    }

    const kira_snap_rect_t *wa = &engine->workarea;
    int32_t og = engine->config.outer_gap;
    int32_t ig = engine->config.inner_gap;

    int32_t ux = wa->x + og;
    int32_t uy = wa->y + og;
    int32_t uw = wa->width - 2 * og;
    int32_t uh = wa->height - 2 * og;

    /* 2-column & 2-row exact partition */
    int32_t avail_w2 = uw - ig;
    int32_t left_w   = avail_w2 / 2;
    int32_t right_w  = avail_w2 - left_w;
    int32_t right_x  = ux + left_w + ig;

    int32_t avail_h2 = uh - ig;
    int32_t top_h    = avail_h2 / 2;
    int32_t bot_h    = avail_h2 - top_h;
    int32_t bot_y    = uy + top_h + ig;

    /* 3-column exact partition (max 1px variance, zero overlap, zero cracks) */
    int32_t avail_w3 = uw - 2 * ig;
    int32_t col0_w   = avail_w3 / 3;
    int32_t col1_w   = (avail_w3 - col0_w) / 2;
    int32_t col2_w   = avail_w3 - col0_w - col1_w;
    int32_t col1_x   = ux + col0_w + ig;
    int32_t col2_x   = col1_x + col1_w + ig;

    kira_snap_rect_t final_r = kira_snap_rect_zero();

    switch (zone) {
        case KIRA_SNAP_ZONE_MAXIMIZE:
            final_r.x = ux;
            final_r.y = uy;
            final_r.width = uw;
            final_r.height = uh;
            break;

        case KIRA_SNAP_ZONE_LEFT_HALF:
            final_r.x = ux;
            final_r.y = uy;
            final_r.width = left_w;
            final_r.height = uh;
            break;

        case KIRA_SNAP_ZONE_RIGHT_HALF:
            final_r.x = right_x;
            final_r.y = uy;
            final_r.width = right_w;
            final_r.height = uh;
            break;

        case KIRA_SNAP_ZONE_TOP_LEFT:
            final_r.x = ux;
            final_r.y = uy;
            final_r.width = left_w;
            final_r.height = top_h;
            break;

        case KIRA_SNAP_ZONE_TOP_RIGHT:
            final_r.x = right_x;
            final_r.y = uy;
            final_r.width = right_w;
            final_r.height = top_h;
            break;

        case KIRA_SNAP_ZONE_BOTTOM_LEFT:
            final_r.x = ux;
            final_r.y = bot_y;
            final_r.width = left_w;
            final_r.height = bot_h;
            break;

        case KIRA_SNAP_ZONE_BOTTOM_RIGHT:
            final_r.x = right_x;
            final_r.y = bot_y;
            final_r.width = right_w;
            final_r.height = bot_h;
            break;

        case KIRA_SNAP_ZONE_LEFT_THIRD:
            final_r.x = ux;
            final_r.y = uy;
            final_r.width = col0_w;
            final_r.height = uh;
            break;

        case KIRA_SNAP_ZONE_CENTER_THIRD:
            final_r.x = col1_x;
            final_r.y = uy;
            final_r.width = col1_w;
            final_r.height = uh;
            break;

        case KIRA_SNAP_ZONE_RIGHT_THIRD:
            final_r.x = col2_x;
            final_r.y = uy;
            final_r.width = col2_w;
            final_r.height = uh;
            break;

        case KIRA_SNAP_ZONE_NONE:
        default:
            return KIRA_SNAP_ERR_ARGS;
    }

    kira_snap_rect_t preview_r =
        kira_snap_apply_preview_inset(final_r, engine->config.preview_inset);

    if (out_preview_rect != NULL) {
        *out_preview_rect = preview_r;
    }
    if (out_final_rect != NULL) {
        *out_final_rect = final_r;
    }
    return KIRA_SNAP_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: Multi-Preset Rects with 330px Minimum Width Floor             */
/* ------------------------------------------------------------------------- */

int kira_snapzone_preset_rects(kira_snap_preset_t preset,
                               int32_t work_x,
                               int32_t work_y,
                               int32_t work_w,
                               int32_t work_h,
                               int32_t gap,
                               kira_snap_rect_t *out_rects,
                               size_t max_rects) {
    if (out_rects == NULL || work_w <= 0 || work_h <= 0 || gap < 0) {
        return -1;
    }

    int64_t wx = (int64_t)work_x;
    int64_t wy = (int64_t)work_y;
    int64_t ww = (int64_t)work_w;
    int64_t wh = (int64_t)work_h;
    int64_t g  = (int64_t)gap;

    switch (preset) {
        case KIRA_SNAP_PRESET_50_50: {
            if (max_rects < 2U) {
                return -1;
            }
            int64_t avail_w = ww - g;
            if (avail_w <= 0) {
                return -1;
            }
            int64_t w0 = avail_w / 2;
            int64_t w1 = avail_w - w0;
            if (w0 < KIRA_SNAP_MIN_WIN_WIDTH || w1 < KIRA_SNAP_MIN_WIN_WIDTH) {
                return -1;
            }
            out_rects[0].x = (int32_t)wx;
            out_rects[0].y = (int32_t)wy;
            out_rects[0].w = (int32_t)w0;
            out_rects[0].h = (int32_t)wh;

            out_rects[1].x = (int32_t)(wx + w0 + g);
            out_rects[1].y = (int32_t)wy;
            out_rects[1].w = (int32_t)w1;
            out_rects[1].h = (int32_t)wh;
            return 2;
        }

        case KIRA_SNAP_PRESET_66_33: {
            if (max_rects < 2U) {
                return -1;
            }
            int64_t avail_w = ww - g;
            if (avail_w <= 0) {
                return -1;
            }
            int64_t w0 = (avail_w * 2) / 3;
            int64_t w1 = avail_w - w0;
            if (w0 < KIRA_SNAP_MIN_WIN_WIDTH || w1 < KIRA_SNAP_MIN_WIN_WIDTH) {
                return -1;
            }
            out_rects[0].x = (int32_t)wx;
            out_rects[0].y = (int32_t)wy;
            out_rects[0].w = (int32_t)w0;
            out_rects[0].h = (int32_t)wh;

            out_rects[1].x = (int32_t)(wx + w0 + g);
            out_rects[1].y = (int32_t)wy;
            out_rects[1].w = (int32_t)w1;
            out_rects[1].h = (int32_t)wh;
            return 2;
        }

        case KIRA_SNAP_PRESET_3COL: {
            if (max_rects < 3U) {
                return -1;
            }
            int64_t avail_w = ww - 2 * g;
            if (avail_w <= 0) {
                return -1;
            }
            int64_t w0 = avail_w / 3;
            int64_t w1 = (avail_w - w0) / 2;
            int64_t w2 = avail_w - w0 - w1;
            if (w0 < KIRA_SNAP_MIN_WIN_WIDTH ||
                w1 < KIRA_SNAP_MIN_WIN_WIDTH ||
                w2 < KIRA_SNAP_MIN_WIN_WIDTH) {
                return -1;
            }
            int64_t x1 = wx + w0 + g;
            int64_t x2 = x1 + w1 + g;

            out_rects[0].x = (int32_t)wx;
            out_rects[0].y = (int32_t)wy;
            out_rects[0].w = (int32_t)w0;
            out_rects[0].h = (int32_t)wh;

            out_rects[1].x = (int32_t)x1;
            out_rects[1].y = (int32_t)wy;
            out_rects[1].w = (int32_t)w1;
            out_rects[1].h = (int32_t)wh;

            out_rects[2].x = (int32_t)x2;
            out_rects[2].y = (int32_t)wy;
            out_rects[2].w = (int32_t)w2;
            out_rects[2].h = (int32_t)wh;
            return 3;
        }

        case KIRA_SNAP_PRESET_2X2: {
            if (max_rects < 4U) {
                return -1;
            }
            int64_t avail_w = ww - g;
            int64_t avail_h = wh - g;
            if (avail_w <= 0 || avail_h < 2) {
                return -1;
            }
            int64_t w0 = avail_w / 2;
            int64_t w1 = avail_w - w0;
            int64_t h0 = avail_h / 2;
            int64_t h1 = avail_h - h0;
            if (w0 < KIRA_SNAP_MIN_WIN_WIDTH ||
                w1 < KIRA_SNAP_MIN_WIN_WIDTH ||
                h0 <= 0 || h1 <= 0) {
                return -1;
            }
            int64_t x1 = wx + w0 + g;
            int64_t y1 = wy + h0 + g;

            out_rects[0].x = (int32_t)wx;
            out_rects[0].y = (int32_t)wy;
            out_rects[0].w = (int32_t)w0;
            out_rects[0].h = (int32_t)h0;

            out_rects[1].x = (int32_t)x1;
            out_rects[1].y = (int32_t)wy;
            out_rects[1].w = (int32_t)w1;
            out_rects[1].h = (int32_t)h0;

            out_rects[2].x = (int32_t)wx;
            out_rects[2].y = (int32_t)y1;
            out_rects[2].w = (int32_t)w0;
            out_rects[2].h = (int32_t)h1;

            out_rects[3].x = (int32_t)x1;
            out_rects[3].y = (int32_t)y1;
            out_rects[3].w = (int32_t)w1;
            out_rects[3].h = (int32_t)h1;
            return 4;
        }

        default:
            return -1;
    }
}

/* ------------------------------------------------------------------------- */
/* Public API: Stateless Hit-Testing                                         */
/* ------------------------------------------------------------------------- */

kira_snap_zone_t kira_snapzone_detect(const kira_snapzone_t *engine,
                                      int32_t pointer_x,
                                      int32_t pointer_y) {
    if (engine == NULL) {
        return KIRA_SNAP_ZONE_NONE;
    }
    return kira_snap_detect_with_threshold(engine, pointer_x, pointer_y,
                                           engine->config.edge_threshold);
}

int kira_snapzone_evaluate(const kira_snapzone_t *engine,
                           int32_t pointer_x,
                           int32_t pointer_y,
                           kira_snap_result_t *out_result) {
    if (engine == NULL || out_result == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }

    memset(out_result, 0, sizeof(*out_result));
    kira_snap_zone_t zone = kira_snapzone_detect(engine, pointer_x, pointer_y);
    out_result->zone = zone;
    out_result->ultrawide_active = engine->ultrawide_active;

    if (zone != KIRA_SNAP_ZONE_NONE) {
        int rc = kira_snapzone_compute_rects(engine, zone,
                                             &out_result->preview_rect,
                                             &out_result->final_rect);
        if (rc != KIRA_SNAP_OK) {
            return rc;
        }
        out_result->preview_active = true;
        out_result->animated_rect = out_result->preview_rect;
        out_result->progress_q16 = KIRA_SNAP_Q16_ONE;
    }
    return KIRA_SNAP_OK;
}

/* ------------------------------------------------------------------------- */
/* Public API: Stateful Drag Lifecycle                                       */
/* ------------------------------------------------------------------------- */

int kira_snapzone_begin_drag(kira_snapzone_t *engine,
                             uint32_t window_id,
                             kira_snap_rect_t initial_window_rect,
                             int32_t pointer_x,
                             int32_t pointer_y) {
    if (engine == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (initial_window_rect.width <= 0 || initial_window_rect.height <= 0) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    engine->dragging = true;
    engine->window_id = window_id;
    engine->restore_rect = initial_window_rect;
    engine->pointer_x = pointer_x;
    engine->pointer_y = pointer_y;
    engine->active_zone = KIRA_SNAP_ZONE_NONE;
    engine->target_preview_rect = kira_snap_rect_zero();
    engine->target_final_rect = kira_snap_rect_zero();
    engine->anim_start_rect = initial_window_rect;
    engine->anim_current_rect = kira_snap_rect_zero();
    engine->anim_elapsed_ms = 0U;
    engine->anim_progress_q16 = 0;
    return KIRA_SNAP_OK;
}

int kira_snapzone_update_drag(kira_snapzone_t *engine,
                              int32_t pointer_x,
                              int32_t pointer_y,
                              uint32_t dt_ms,
                              kira_snap_result_t *out_result) {
    if (engine == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!engine->dragging) {
        return KIRA_SNAP_ERR_STATE;
    }

    engine->pointer_x = pointer_x;
    engine->pointer_y = pointer_y;

    /* Primary edge detection at base threshold */
    kira_snap_zone_t detected = kira_snap_detect_with_threshold(
        engine, pointer_x, pointer_y, engine->config.edge_threshold);

    /*
     * Hysteresis: if we were already in an active zone and the pointer stepped
     * slightly outside the base edge_threshold (into the hysteresis band),
     * hold the current zone to prevent visual flicker.
     */
    if (detected == KIRA_SNAP_ZONE_NONE &&
        engine->active_zone != KIRA_SNAP_ZONE_NONE &&
        engine->config.hysteresis > 0) {
        int32_t expanded = engine->config.edge_threshold + engine->config.hysteresis;
        kira_snap_zone_t held = kira_snap_detect_with_threshold(
            engine, pointer_x, pointer_y, expanded);
        if (held == engine->active_zone) {
            detected = engine->active_zone;
        }
    }

    /* Handle zone transition */
    if (detected != engine->active_zone) {
        kira_snap_zone_t prev_zone = engine->active_zone;
        engine->active_zone = detected;

        if (detected == KIRA_SNAP_ZONE_NONE) {
            engine->target_preview_rect = kira_snap_rect_zero();
            engine->target_final_rect = kira_snap_rect_zero();
            engine->anim_current_rect = kira_snap_rect_zero();
            engine->anim_elapsed_ms = 0U;
            engine->anim_progress_q16 = 0;
        } else {
            kira_snap_rect_t prev_rect;
            if (prev_zone != KIRA_SNAP_ZONE_NONE &&
                engine->anim_current_rect.width > 0 &&
                engine->anim_current_rect.height > 0) {
                prev_rect = engine->anim_current_rect;
            } else {
                /* Start expanding from a compact seed around the pointer */
                prev_rect.x = pointer_x - 24;
                prev_rect.y = pointer_y - 16;
                prev_rect.width = 48;
                prev_rect.height = 32;
            }

            int rc = kira_snapzone_compute_rects(engine, detected,
                                                 &engine->target_preview_rect,
                                                 &engine->target_final_rect);
            if (rc != KIRA_SNAP_OK) {
                return rc;
            }

            engine->anim_start_rect = prev_rect;
            engine->anim_elapsed_ms = 0U;
            if (engine->config.anim_duration_ms == 0U) {
                engine->anim_progress_q16 = KIRA_SNAP_Q16_ONE;
                engine->anim_current_rect = engine->target_preview_rect;
            } else {
                engine->anim_progress_q16 = 0;
                engine->anim_current_rect = prev_rect;
            }
        }
    }

    /* Advance animation if preview is active */
    if (engine->active_zone != KIRA_SNAP_ZONE_NONE) {
        uint32_t dur = engine->config.anim_duration_ms;
        if (dur == 0U) {
            engine->anim_progress_q16 = KIRA_SNAP_Q16_ONE;
            engine->anim_current_rect = engine->target_preview_rect;
        } else {
            if (dt_ms > 0U) {
                uint64_t next = (uint64_t)engine->anim_elapsed_ms + (uint64_t)dt_ms;
                engine->anim_elapsed_ms = (next >= (uint64_t)dur) ? dur : (uint32_t)next;
            }
            int32_t linear_q16 = (int32_t)(((uint64_t)engine->anim_elapsed_ms *
                                            (uint64_t)KIRA_SNAP_Q16_ONE) /
                                           (uint64_t)dur);
            engine->anim_progress_q16 = kira_snap_ease_out_cubic_q16(linear_q16);
            engine->anim_current_rect = kira_snap_lerp_rect(
                engine->anim_start_rect,
                engine->target_preview_rect,
                engine->anim_progress_q16);
        }
    }

    if (out_result != NULL) {
        out_result->zone = engine->active_zone;
        out_result->preview_active = (engine->active_zone != KIRA_SNAP_ZONE_NONE);
        out_result->ultrawide_active = engine->ultrawide_active;
        out_result->preview_rect = engine->target_preview_rect;
        out_result->final_rect = engine->target_final_rect;
        out_result->animated_rect = engine->anim_current_rect;
        out_result->progress_q16 = engine->anim_progress_q16;
    }

    return KIRA_SNAP_OK;
}

int kira_snapzone_commit_drag(kira_snapzone_t *engine,
                              kira_snap_zone_t *out_zone,
                              kira_snap_rect_t *out_final_rect) {
    if (engine == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!engine->dragging) {
        return KIRA_SNAP_ERR_STATE;
    }

    if (out_zone != NULL) {
        *out_zone = engine->active_zone;
    }
    if (out_final_rect != NULL) {
        if (engine->active_zone != KIRA_SNAP_ZONE_NONE) {
            *out_final_rect = engine->target_final_rect;
        } else {
            *out_final_rect = kira_snap_rect_zero();
        }
    }

    engine->dragging = false;
    engine->active_zone = KIRA_SNAP_ZONE_NONE;
    engine->target_preview_rect = kira_snap_rect_zero();
    engine->target_final_rect = kira_snap_rect_zero();
    engine->anim_current_rect = kira_snap_rect_zero();
    engine->anim_elapsed_ms = 0U;
    engine->anim_progress_q16 = 0;
    return KIRA_SNAP_OK;
}

int kira_snapzone_cancel_drag(kira_snapzone_t *engine) {
    if (engine == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!engine->dragging) {
        return KIRA_SNAP_ERR_STATE;
    }

    engine->dragging = false;
    engine->active_zone = KIRA_SNAP_ZONE_NONE;
    engine->target_preview_rect = kira_snap_rect_zero();
    engine->target_final_rect = kira_snap_rect_zero();
    engine->anim_current_rect = kira_snap_rect_zero();
    engine->anim_elapsed_ms = 0U;
    engine->anim_progress_q16 = 0;
    return KIRA_SNAP_OK;
}

int kira_snapzone_get_restore_rect(const kira_snapzone_t *engine,
                                   kira_snap_rect_t *out_restore_rect) {
    if (engine == NULL || out_restore_rect == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    *out_restore_rect = engine->restore_rect;
    return KIRA_SNAP_OK;
}

const char *kira_snapzone_zone_name(kira_snap_zone_t zone) {
    switch (zone) {
        case KIRA_SNAP_ZONE_NONE:         return "NONE";
        case KIRA_SNAP_ZONE_MAXIMIZE:     return "MAXIMIZE";
        case KIRA_SNAP_ZONE_LEFT_HALF:    return "LEFT_HALF";
        case KIRA_SNAP_ZONE_RIGHT_HALF:   return "RIGHT_HALF";
        case KIRA_SNAP_ZONE_TOP_LEFT:     return "TOP_LEFT";
        case KIRA_SNAP_ZONE_TOP_RIGHT:    return "TOP_RIGHT";
        case KIRA_SNAP_ZONE_BOTTOM_LEFT:  return "BOTTOM_LEFT";
        case KIRA_SNAP_ZONE_BOTTOM_RIGHT: return "BOTTOM_RIGHT";
        case KIRA_SNAP_ZONE_LEFT_THIRD:   return "LEFT_THIRD";
        case KIRA_SNAP_ZONE_CENTER_THIRD: return "CENTER_THIRD";
        case KIRA_SNAP_ZONE_RIGHT_THIRD:  return "RIGHT_THIRD";
        default:                          return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------------- */
/* Public API: Aluminium-OS / macOS Tiling & Safe Work-Area Guardrails       */
/* ------------------------------------------------------------------------- */

static bool kira_snap_workarea_valid(const kira_snap_workarea_t *wa) {
    if (wa == NULL) {
        return false;
    }
    if (wa->bounds.width <= 0 || wa->bounds.height <= 0) {
        return false;
    }
    return true;
}

int kira_snapzone_compute_workarea(int32_t screen_x,
                                   int32_t screen_y,
                                   int32_t screen_width,
                                   int32_t screen_height,
                                   int32_t menubar_height,
                                   int32_t spotlight_inset,
                                   int32_t dock_height,
                                   kira_snap_workarea_t *out_workarea) {
    if (out_workarea == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (menubar_height < 0 || spotlight_inset < 0 || dock_height < 0) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (screen_width <= 0 || screen_height <= 0) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    int64_t top_reserved = (int64_t)menubar_height + (int64_t)spotlight_inset;
    int64_t usable_h = (int64_t)screen_height - top_reserved - (int64_t)dock_height;
    int64_t origin_y = (int64_t)screen_y + top_reserved;

    if (usable_h <= 0 || usable_h > INT32_MAX ||
        origin_y < INT32_MIN || origin_y > INT32_MAX) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    memset(out_workarea, 0, sizeof(*out_workarea));
    out_workarea->screen_x = screen_x;
    out_workarea->screen_y = screen_y;
    out_workarea->screen_width = screen_width;
    out_workarea->screen_height = screen_height;
    out_workarea->menubar_height = menubar_height;
    out_workarea->spotlight_inset = spotlight_inset;
    out_workarea->dock_height = dock_height;
    out_workarea->left_inset = 0;
    out_workarea->right_inset = 0;
    out_workarea->tile_gap = KIRA_SNAP_TILE_DEFAULT_GAP;
    out_workarea->bounds.x = screen_x;
    out_workarea->bounds.y = (int32_t)origin_y;
    out_workarea->bounds.width = screen_width;
    out_workarea->bounds.height = (int32_t)usable_h;

    return KIRA_SNAP_OK;
}

int kira_snapzone_tile_rect(const kira_snap_workarea_t *workarea,
                            kira_snap_tile_slot_t slot,
                            int32_t gap,
                            kira_snap_rect_t *out_rect) {
    if (out_rect == NULL || gap < 0) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!kira_snap_workarea_valid(workarea)) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    int64_t g  = (int64_t)gap;
    int64_t ux = (int64_t)workarea->bounds.x + g;
    int64_t uy = (int64_t)workarea->bounds.y + g;
    int64_t uw = (int64_t)workarea->bounds.width - 2 * g;
    int64_t uh = (int64_t)workarea->bounds.height - 2 * g;

    if (uw <= 0 || uh <= 0) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    int64_t rx = 0;
    int64_t ry = 0;
    int64_t rw = 0;
    int64_t rh = 0;

    switch (slot) {
        case KIRA_SNAP_TILE_MAXIMIZE:
            rx = ux;
            ry = uy;
            rw = uw;
            rh = uh;
            break;

        case KIRA_SNAP_TILE_LEFT_50:
        case KIRA_SNAP_TILE_RIGHT_50: {
            int64_t avail_w = uw - g;
            int64_t left_w = avail_w / 2;
            int64_t right_w = avail_w - left_w;
            if (left_w <= 0 || right_w <= 0) {
                return KIRA_SNAP_ERR_GEOMETRY;
            }
            if (slot == KIRA_SNAP_TILE_LEFT_50) {
                rx = ux;
                rw = left_w;
            } else {
                rx = ux + left_w + g;
                rw = right_w;
            }
            ry = uy;
            rh = uh;
            break;
        }

        case KIRA_SNAP_TILE_LEFT_33:
        case KIRA_SNAP_TILE_RIGHT_67: {
            int64_t avail_w = uw - g;
            int64_t left_w = avail_w / 3;
            int64_t right_w = avail_w - left_w;
            if (left_w <= 0 || right_w <= 0) {
                return KIRA_SNAP_ERR_GEOMETRY;
            }
            if (slot == KIRA_SNAP_TILE_LEFT_33) {
                rx = ux;
                rw = left_w;
            } else {
                rx = ux + left_w + g;
                rw = right_w;
            }
            ry = uy;
            rh = uh;
            break;
        }

        case KIRA_SNAP_TILE_GRID_TOP_LEFT:
        case KIRA_SNAP_TILE_GRID_TOP_RIGHT:
        case KIRA_SNAP_TILE_GRID_BOT_LEFT:
        case KIRA_SNAP_TILE_GRID_BOT_RIGHT: {
            int64_t avail_w = uw - g;
            int64_t avail_h = uh - g;
            int64_t left_w = avail_w / 2;
            int64_t right_w = avail_w - left_w;
            int64_t top_h = avail_h / 2;
            int64_t bot_h = avail_h - top_h;
            if (left_w <= 0 || right_w <= 0 || top_h <= 0 || bot_h <= 0) {
                return KIRA_SNAP_ERR_GEOMETRY;
            }
            bool is_right = (slot == KIRA_SNAP_TILE_GRID_TOP_RIGHT ||
                             slot == KIRA_SNAP_TILE_GRID_BOT_RIGHT);
            bool is_bot   = (slot == KIRA_SNAP_TILE_GRID_BOT_LEFT ||
                             slot == KIRA_SNAP_TILE_GRID_BOT_RIGHT);
            rx = is_right ? (ux + left_w + g) : ux;
            rw = is_right ? right_w : left_w;
            ry = is_bot ? (uy + top_h + g) : uy;
            rh = is_bot ? bot_h : top_h;
            break;
        }

        default:
            return KIRA_SNAP_ERR_ARGS;
    }

    out_rect->x = (int32_t)rx;
    out_rect->y = (int32_t)ry;
    out_rect->width = (int32_t)rw;
    out_rect->height = (int32_t)rh;
    return KIRA_SNAP_OK;
}

int kira_snapzone_tile_grid_2x2(const kira_snap_workarea_t *workarea,
                                int32_t gap,
                                kira_snap_rect_t out_quadrants[4]) {
    if (out_quadrants == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    static const kira_snap_tile_slot_t slots[4] = {
        KIRA_SNAP_TILE_GRID_TOP_LEFT,
        KIRA_SNAP_TILE_GRID_TOP_RIGHT,
        KIRA_SNAP_TILE_GRID_BOT_LEFT,
        KIRA_SNAP_TILE_GRID_BOT_RIGHT
    };
    for (size_t i = 0; i < 4U; ++i) {
        int rc = kira_snapzone_tile_rect(workarea, slots[i], gap, &out_quadrants[i]);
        if (rc != KIRA_SNAP_OK) {
            return rc;
        }
    }
    return KIRA_SNAP_OK;
}

int kira_snapzone_clamp_to_workarea(const kira_snap_workarea_t *workarea,
                                    kira_snap_rect_t *rect) {
    if (workarea == NULL || rect == NULL) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!kira_snap_workarea_valid(workarea) ||
        rect->width <= 0 || rect->height <= 0) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    int64_t wx0 = (int64_t)workarea->bounds.x;
    int64_t wy0 = (int64_t)workarea->bounds.y;
    int64_t ww  = (int64_t)workarea->bounds.width;
    int64_t wh  = (int64_t)workarea->bounds.height;
    int64_t wx1 = wx0 + ww;
    int64_t wy1 = wy0 + wh;

    int64_t rw = (int64_t)rect->width;
    int64_t rh = (int64_t)rect->height;
    if (rw > ww) {
        rw = ww;
    }
    if (rh > wh) {
        rh = wh;
    }

    int64_t rx = (int64_t)rect->x;
    int64_t ry = (int64_t)rect->y;
    if (rx < wx0) {
        rx = wx0;
    } else if (rx + rw > wx1) {
        rx = wx1 - rw;
    }
    if (ry < wy0) {
        ry = wy0;
    } else if (ry + rh > wy1) {
        ry = wy1 - rh;
    }

    rect->x = (int32_t)rx;
    rect->y = (int32_t)ry;
    rect->width = (int32_t)rw;
    rect->height = (int32_t)rh;
    return KIRA_SNAP_OK;
}

bool kira_snapzone_rect_in_workarea(const kira_snap_workarea_t *workarea,
                                    const kira_snap_rect_t *rect) {
    if (!kira_snap_workarea_valid(workarea) || rect == NULL) {
        return false;
    }
    if (rect->width <= 0 || rect->height <= 0) {
        return false;
    }
    int64_t wx0 = (int64_t)workarea->bounds.x;
    int64_t wy0 = (int64_t)workarea->bounds.y;
    int64_t wx1 = wx0 + (int64_t)workarea->bounds.width;
    int64_t wy1 = wy0 + (int64_t)workarea->bounds.height;

    int64_t rx0 = (int64_t)rect->x;
    int64_t ry0 = (int64_t)rect->y;
    int64_t rx1 = rx0 + (int64_t)rect->width;
    int64_t ry1 = ry0 + (int64_t)rect->height;

    return (rx0 >= wx0 && ry0 >= wy0 && rx1 <= wx1 && ry1 <= wy1);
}

bool kira_snapzone_rects_overlap(const kira_snap_rect_t *a,
                                 const kira_snap_rect_t *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    if (a->width <= 0 || a->height <= 0 || b->width <= 0 || b->height <= 0) {
        return false;
    }
    int64_t ax0 = (int64_t)a->x;
    int64_t ay0 = (int64_t)a->y;
    int64_t ax1 = ax0 + (int64_t)a->width;
    int64_t ay1 = ay0 + (int64_t)a->height;

    int64_t bx0 = (int64_t)b->x;
    int64_t by0 = (int64_t)b->y;
    int64_t bx1 = bx0 + (int64_t)b->width;
    int64_t by1 = by0 + (int64_t)b->height;

    return (ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1);
}

bool kira_snapzone_slot_is_borderless_split(kira_snap_tile_slot_t slot) {
    switch (slot) {
        case KIRA_SNAP_TILE_LEFT_50:
        case KIRA_SNAP_TILE_RIGHT_50:
        case KIRA_SNAP_TILE_LEFT_33:
        case KIRA_SNAP_TILE_RIGHT_67:
        case KIRA_SNAP_TILE_GRID_TOP_LEFT:
        case KIRA_SNAP_TILE_GRID_TOP_RIGHT:
        case KIRA_SNAP_TILE_GRID_BOT_LEFT:
        case KIRA_SNAP_TILE_GRID_BOT_RIGHT:
            return true;
        case KIRA_SNAP_TILE_MAXIMIZE:
        default:
            return false;
    }
}

int kira_snapzone_verify_split_invariants(const kira_snap_workarea_t *workarea,
                                          int32_t gutter_px) {
    if (workarea == NULL || gutter_px < KIRA_SNAP_TILE_MIN_GUTTER) {
        return KIRA_SNAP_ERR_ARGS;
    }
    if (!kira_snap_workarea_valid(workarea)) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    if (!kira_snapzone_slot_is_borderless_split(KIRA_SNAP_TILE_LEFT_50) ||
        !kira_snapzone_slot_is_borderless_split(KIRA_SNAP_TILE_RIGHT_50) ||
        kira_snapzone_slot_is_borderless_split(KIRA_SNAP_TILE_MAXIMIZE)) {
        return KIRA_SNAP_ERR_STATE;
    }

    kira_snap_rect_t left_r;
    kira_snap_rect_t right_r;
    kira_snap_rect_t max_r;

    if (kira_snapzone_tile_rect(workarea, KIRA_SNAP_TILE_LEFT_50,
                                gutter_px, &left_r) != KIRA_SNAP_OK ||
        kira_snapzone_tile_rect(workarea, KIRA_SNAP_TILE_RIGHT_50,
                                gutter_px, &right_r) != KIRA_SNAP_OK ||
        kira_snapzone_tile_rect(workarea, KIRA_SNAP_TILE_MAXIMIZE,
                                gutter_px, &max_r) != KIRA_SNAP_OK) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    if (!kira_snapzone_rect_in_workarea(workarea, &left_r) ||
        !kira_snapzone_rect_in_workarea(workarea, &right_r) ||
        !kira_snapzone_rect_in_workarea(workarea, &max_r)) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    if (kira_snapzone_rects_overlap(&left_r, &right_r)) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    int64_t split_gutter = (int64_t)right_r.x - ((int64_t)left_r.x + (int64_t)left_r.width);
    if (split_gutter < (int64_t)gutter_px) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    int64_t max_left_margin = (int64_t)max_r.x - (int64_t)workarea->bounds.x;
    int64_t max_top_margin  = (int64_t)max_r.y - (int64_t)workarea->bounds.y;
    int64_t max_right_margin =
        ((int64_t)workarea->bounds.x + (int64_t)workarea->bounds.width) -
        ((int64_t)max_r.x + (int64_t)max_r.width);
    int64_t max_bot_margin =
        ((int64_t)workarea->bounds.y + (int64_t)workarea->bounds.height) -
        ((int64_t)max_r.y + (int64_t)max_r.height);
    if (max_left_margin < (int64_t)gutter_px ||
        max_top_margin < (int64_t)gutter_px ||
        max_right_margin < (int64_t)gutter_px ||
        max_bot_margin < (int64_t)gutter_px) {
        return KIRA_SNAP_ERR_GEOMETRY;
    }

    return KIRA_SNAP_OK;
}
