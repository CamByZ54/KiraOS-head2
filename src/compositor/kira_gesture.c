#include "kira_gesture.h"

#include <stdio.h>
#include <string.h>

static float kg_fabsf(float v) {
    return (v < 0.0f) ? -v : v;
}

static bool kg_is_valid_float(float v) {
    /* NaN fails self-equality; also reject infinities by checking (v - v) == 0. */
    if (v != v) {
        return false;
    }
    float diff = v - v;
    return (diff == 0.0f);
}

static void kg_event_init(kira_gesture_event_t *ev,
                          uint32_t finger_count,
                          uint64_t timestamp_ms) {
    if (!ev) {
        return;
    }
    memset(ev, 0, sizeof(*ev));
    ev->type = KIRA_GESTURE_NONE;
    ev->phase = KIRA_GESTURE_PHASE_NONE;
    ev->finger_count = finger_count;
    ev->pinch_scale = 1.0f;
    ev->pinch_delta = 1.0f;
    ev->timestamp_ms = timestamp_ms;
}

uint32_t kira_gesture_isqrt64(uint64_t n) {
    uint64_t op = n;
    uint64_t res = 0;
    uint64_t one = 1ULL << 62;

    while (one > op) {
        one >>= 2;
    }
    while (one != 0) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    return (uint32_t)res;
}

float kira_gesture_sqrtf(float x) {
    if (!kg_is_valid_float(x) || x <= 0.0f) {
        return 0.0f;
    }

    double dx = (double)x;
    uint64_t bits = 0;
    memcpy(&bits, &dx, sizeof(bits));
    /* IEEE-754 binary64 exponent halving for a tight initial Newton estimate. */
    bits = (bits >> 1) + 0x1FF8000000000000ULL;

    double g = 0.0;
    memcpy(&g, &bits, sizeof(g));
    if (!(g > 0.0)) {
        g = (dx > 1.0) ? dx : 1.0;
    }

    /* 6 Newton-Raphson iterations converge to full double precision. */
    for (int i = 0; i < 6; ++i) {
        g = 0.5 * (g + dx / g);
    }
    return (float)g;
}

static float kg_distance(float x1, float y1, float x2, float y2) {
    float dx = x2 - x1;
    float dy = y2 - y1;
    return kira_gesture_sqrtf(dx * dx + dy * dy);
}

static uint32_t kg_collect_active(const kira_gesture_ctx_t *ctx,
                                  uint32_t out_indices[KIRA_GESTURE_MAX_SLOTS]) {
    uint32_t count = 0;
    for (uint32_t i = 0; i < KIRA_GESTURE_MAX_SLOTS; ++i) {
        if (ctx->slots[i].active) {
            out_indices[count++] = i;
        }
    }
    return count;
}

static bool kg_compute_centroid(const kira_gesture_ctx_t *ctx,
                                float *out_x,
                                float *out_y) {
    double sum_x = 0.0;
    double sum_y = 0.0;
    uint32_t count = 0;

    for (uint32_t i = 0; i < KIRA_GESTURE_MAX_SLOTS; ++i) {
        if (ctx->slots[i].active) {
            sum_x += (double)ctx->slots[i].x;
            sum_y += (double)ctx->slots[i].y;
            count++;
        }
    }
    if (count == 0) {
        if (out_x) {
            *out_x = 0.0f;
        }
        if (out_y) {
            *out_y = 0.0f;
        }
        return false;
    }

    if (out_x) {
        *out_x = (float)(sum_x / (double)count);
    }
    if (out_y) {
        *out_y = (float)(sum_y / (double)count);
    }
    return true;
}

static void kg_reanchor(kira_gesture_ctx_t *ctx) {
    float cx = 0.0f;
    float cy = 0.0f;

    ctx->lock = KIRA_GESTURE_LOCK_NONE;
    ctx->gesture_active = false;
    ctx->swipe_fired = false;
    ctx->anchor_dist = 0.0f;
    ctx->prev_dist = 0.0f;
    ctx->last_scale = 1.0f;

    if (kg_compute_centroid(ctx, &cx, &cy)) {
        ctx->anchor_cx = cx;
        ctx->anchor_cy = cy;
        ctx->prev_cx = cx;
        ctx->prev_cy = cy;
    } else {
        ctx->anchor_cx = 0.0f;
        ctx->anchor_cy = 0.0f;
        ctx->prev_cx = 0.0f;
        ctx->prev_cy = 0.0f;
    }

    if (ctx->active_count == 2U) {
        uint32_t idx[KIRA_GESTURE_MAX_SLOTS];
        if (kg_collect_active(ctx, idx) == 2U) {
            float d = kg_distance(ctx->slots[idx[0]].x,
                                  ctx->slots[idx[0]].y,
                                  ctx->slots[idx[1]].x,
                                  ctx->slots[idx[1]].y);
            ctx->anchor_dist = d;
            ctx->prev_dist = d;
        }
    }
}

void kira_gesture_config_default(kira_gesture_config_t *cfg) {
    if (!cfg) {
        return;
    }
    cfg->scroll_threshold = KIRA_GESTURE_DEFAULT_SCROLL_THRESHOLD;
    cfg->pinch_threshold = KIRA_GESTURE_DEFAULT_PINCH_THRESHOLD;
    cfg->swipe_threshold = KIRA_GESTURE_DEFAULT_SWIPE_THRESHOLD;
    cfg->min_pinch_dist = KIRA_GESTURE_DEFAULT_MIN_PINCH_DIST;
    cfg->natural_scroll = false;
}

int kira_gesture_init(kira_gesture_ctx_t *ctx, const kira_gesture_config_t *cfg) {
    if (!ctx) {
        return -1;
    }

    kira_gesture_config_t resolved;
    if (cfg) {
        if (!kg_is_valid_float(cfg->scroll_threshold) ||
            !kg_is_valid_float(cfg->pinch_threshold) ||
            !kg_is_valid_float(cfg->swipe_threshold) ||
            !kg_is_valid_float(cfg->min_pinch_dist) ||
            cfg->scroll_threshold < 0.0f ||
            cfg->pinch_threshold < 0.0f ||
            cfg->swipe_threshold <= 0.0f ||
            cfg->min_pinch_dist <= 0.0f) {
            return -1;
        }
        resolved = *cfg;
    } else {
        kira_gesture_config_default(&resolved);
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->config = resolved;
    ctx->last_scale = 1.0f;
    for (uint32_t i = 0; i < KIRA_GESTURE_MAX_SLOTS; ++i) {
        ctx->slots[i].slot_id = i;
    }
    return 0;
}

void kira_gesture_reset(kira_gesture_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    kira_gesture_config_t saved = ctx->config;
    memset(ctx, 0, sizeof(*ctx));
    ctx->config = saved;
    ctx->last_scale = 1.0f;
    for (uint32_t i = 0; i < KIRA_GESTURE_MAX_SLOTS; ++i) {
        ctx->slots[i].slot_id = i;
    }
}

int kira_gesture_touch_down(kira_gesture_ctx_t *ctx,
                            uint32_t slot,
                            float x,
                            float y,
                            uint64_t timestamp_ms,
                            kira_gesture_event_t *out_event) {
    if (!ctx || slot >= KIRA_GESTURE_MAX_SLOTS ||
        !kg_is_valid_float(x) || !kg_is_valid_float(y)) {
        kg_event_init(out_event, ctx ? ctx->active_count : 0U, timestamp_ms);
        return -1;
    }

    if (ctx->slots[slot].active) {
        kg_event_init(out_event, ctx->active_count, timestamp_ms);
        return -1;
    }

    kira_gesture_event_t ev;
    kg_event_init(&ev, ctx->active_count + 1U, timestamp_ms);

    /* If an active continuous gesture (scroll/pinch) was running, end it on finger change. */
    if (ctx->gesture_active &&
        (ctx->lock == KIRA_GESTURE_LOCK_SCROLL || ctx->lock == KIRA_GESTURE_LOCK_PINCH)) {
        float sign = ctx->config.natural_scroll ? -1.0f : 1.0f;
        ev.type = (ctx->lock == KIRA_GESTURE_LOCK_SCROLL) ? KIRA_GESTURE_SCROLL
                                                          : KIRA_GESTURE_PINCH;
        ev.phase = KIRA_GESTURE_PHASE_END;
        if (ctx->lock == KIRA_GESTURE_LOCK_SCROLL) {
            ev.total_dx = (ctx->prev_cx - ctx->anchor_cx) * sign;
            ev.total_dy = (ctx->prev_cy - ctx->anchor_cy) * sign;
        } else {
            ev.pinch_scale = ctx->last_scale;
            ev.pinch_delta = 1.0f;
        }
    }

    kira_touch_slot_t *s = &ctx->slots[slot];
    s->active = true;
    s->slot_id = slot;
    s->x = x;
    s->y = y;
    s->start_x = x;
    s->start_y = y;
    s->prev_x = x;
    s->prev_y = y;
    s->down_ms = timestamp_ms;
    s->last_ms = timestamp_ms;

    ctx->active_count++;
    ctx->last_timestamp_ms = timestamp_ms;
    ctx->total_events_processed++;

    kg_reanchor(ctx);

    ev.finger_count = ctx->active_count;
    ev.centroid_x = ctx->anchor_cx;
    ev.centroid_y = ctx->anchor_cy;

    if (out_event) {
        *out_event = ev;
    }
    return 0;
}

int kira_gesture_touch_move(kira_gesture_ctx_t *ctx,
                            uint32_t slot,
                            float x,
                            float y,
                            uint64_t timestamp_ms,
                            kira_gesture_event_t *out_event) {
    if (!ctx || slot >= KIRA_GESTURE_MAX_SLOTS ||
        !ctx->slots[slot].active ||
        !kg_is_valid_float(x) || !kg_is_valid_float(y)) {
        kg_event_init(out_event, ctx ? ctx->active_count : 0U, timestamp_ms);
        return -1;
    }

    kira_touch_slot_t *s = &ctx->slots[slot];
    s->prev_x = s->x;
    s->prev_y = s->y;
    s->x = x;
    s->y = y;
    s->last_ms = timestamp_ms;

    ctx->last_timestamp_ms = timestamp_ms;
    ctx->total_events_processed++;

    float cx = 0.0f;
    float cy = 0.0f;
    (void)kg_compute_centroid(ctx, &cx, &cy);

    kira_gesture_event_t ev;
    kg_event_init(&ev, ctx->active_count, timestamp_ms);
    ev.centroid_x = cx;
    ev.centroid_y = cy;

    if (ctx->active_count == 2U) {
        uint32_t idx[KIRA_GESTURE_MAX_SLOTS];
        if (kg_collect_active(ctx, idx) == 2U) {
            float curr_dist = kg_distance(ctx->slots[idx[0]].x,
                                          ctx->slots[idx[0]].y,
                                          ctx->slots[idx[1]].x,
                                          ctx->slots[idx[1]].y);
            float dist_delta = kg_fabsf(curr_dist - ctx->anchor_dist);
            float disp_x = cx - ctx->anchor_cx;
            float disp_y = cy - ctx->anchor_cy;
            float centroid_disp = kira_gesture_sqrtf(disp_x * disp_x + disp_y * disp_y);

            if (ctx->lock == KIRA_GESTURE_LOCK_NONE) {
                bool can_pinch = (ctx->anchor_dist >= ctx->config.min_pinch_dist);
                if (can_pinch &&
                    dist_delta >= ctx->config.pinch_threshold &&
                    dist_delta > centroid_disp) {
                    ctx->lock = KIRA_GESTURE_LOCK_PINCH;
                    ctx->gesture_active = true;
                    ctx->gestures_recognized++;

                    float scale = curr_dist / ctx->anchor_dist;
                    float delta = (ctx->prev_dist > 1e-5f) ? (curr_dist / ctx->prev_dist) : 1.0f;
                    ctx->last_scale = scale;

                    ev.type = KIRA_GESTURE_PINCH;
                    ev.phase = KIRA_GESTURE_PHASE_BEGIN;
                    ev.pinch_scale = scale;
                    ev.pinch_delta = delta;
                    ev.total_dx = disp_x;
                    ev.total_dy = disp_y;
                } else if (centroid_disp >= ctx->config.scroll_threshold) {
                    float sign = ctx->config.natural_scroll ? -1.0f : 1.0f;
                    ctx->lock = KIRA_GESTURE_LOCK_SCROLL;
                    ctx->gesture_active = true;
                    ctx->gestures_recognized++;

                    ev.type = KIRA_GESTURE_SCROLL;
                    ev.phase = KIRA_GESTURE_PHASE_BEGIN;
                    ev.scroll_dx = (cx - ctx->prev_cx) * sign;
                    ev.scroll_dy = (cy - ctx->prev_cy) * sign;
                    ev.total_dx = disp_x * sign;
                    ev.total_dy = disp_y * sign;
                }
            } else if (ctx->lock == KIRA_GESTURE_LOCK_SCROLL) {
                float sign = ctx->config.natural_scroll ? -1.0f : 1.0f;
                ev.type = KIRA_GESTURE_SCROLL;
                ev.phase = KIRA_GESTURE_PHASE_UPDATE;
                ev.scroll_dx = (cx - ctx->prev_cx) * sign;
                ev.scroll_dy = (cy - ctx->prev_cy) * sign;
                ev.total_dx = disp_x * sign;
                ev.total_dy = disp_y * sign;
            } else if (ctx->lock == KIRA_GESTURE_LOCK_PINCH) {
                float scale = (ctx->anchor_dist >= ctx->config.min_pinch_dist)
                                  ? (curr_dist / ctx->anchor_dist)
                                  : 1.0f;
                float delta = (ctx->prev_dist > 1e-5f) ? (curr_dist / ctx->prev_dist) : 1.0f;
                ctx->last_scale = scale;

                ev.type = KIRA_GESTURE_PINCH;
                ev.phase = KIRA_GESTURE_PHASE_UPDATE;
                ev.pinch_scale = scale;
                ev.pinch_delta = delta;
                ev.total_dx = disp_x;
                ev.total_dy = disp_y;
            }

            ctx->prev_dist = curr_dist;
        }
    } else if (ctx->active_count == 3U) {
        float disp_x = cx - ctx->anchor_cx;
        float disp_y = cy - ctx->anchor_cy;
        float abs_dx = kg_fabsf(disp_x);
        float abs_dy = kg_fabsf(disp_y);

        if (!ctx->swipe_fired &&
            (abs_dx >= ctx->config.swipe_threshold ||
             abs_dy >= ctx->config.swipe_threshold)) {
            if (abs_dx >= abs_dy) {
                ev.type = (disp_x < 0.0f) ? KIRA_GESTURE_SWIPE_LEFT
                                          : KIRA_GESTURE_SWIPE_RIGHT;
            } else {
                ev.type = (disp_y < 0.0f) ? KIRA_GESTURE_SWIPE_UP
                                          : KIRA_GESTURE_SWIPE_DOWN;
            }
            ev.phase = KIRA_GESTURE_PHASE_TRIGGERED;
            ev.total_dx = disp_x;
            ev.total_dy = disp_y;

            ctx->swipe_fired = true;
            ctx->lock = KIRA_GESTURE_LOCK_SWIPE;
            ctx->gesture_active = true;
            ctx->gestures_recognized++;
        }
    }

    ctx->prev_cx = cx;
    ctx->prev_cy = cy;

    if (out_event) {
        *out_event = ev;
    }
    return 0;
}

int kira_gesture_touch_up(kira_gesture_ctx_t *ctx,
                          uint32_t slot,
                          uint64_t timestamp_ms,
                          kira_gesture_event_t *out_event) {
    if (!ctx || slot >= KIRA_GESTURE_MAX_SLOTS || !ctx->slots[slot].active) {
        kg_event_init(out_event, ctx ? ctx->active_count : 0U, timestamp_ms);
        return -1;
    }

    kira_gesture_event_t ev;
    kg_event_init(&ev, ctx->active_count - 1U, timestamp_ms);

    if (ctx->gesture_active &&
        (ctx->lock == KIRA_GESTURE_LOCK_SCROLL || ctx->lock == KIRA_GESTURE_LOCK_PINCH)) {
        float sign = ctx->config.natural_scroll ? -1.0f : 1.0f;
        ev.type = (ctx->lock == KIRA_GESTURE_LOCK_SCROLL) ? KIRA_GESTURE_SCROLL
                                                          : KIRA_GESTURE_PINCH;
        ev.phase = KIRA_GESTURE_PHASE_END;
        if (ctx->lock == KIRA_GESTURE_LOCK_SCROLL) {
            ev.total_dx = (ctx->prev_cx - ctx->anchor_cx) * sign;
            ev.total_dy = (ctx->prev_cy - ctx->anchor_cy) * sign;
        } else {
            ev.pinch_scale = ctx->last_scale;
            ev.pinch_delta = 1.0f;
        }
    }

    kira_touch_slot_t *s = &ctx->slots[slot];
    s->active = false;
    s->last_ms = timestamp_ms;

    ctx->active_count--;
    ctx->last_timestamp_ms = timestamp_ms;
    ctx->total_events_processed++;

    kg_reanchor(ctx);

    ev.finger_count = ctx->active_count;
    ev.centroid_x = ctx->anchor_cx;
    ev.centroid_y = ctx->anchor_cy;

    if (out_event) {
        *out_event = ev;
    }
    return 0;
}

int kira_gesture_process(kira_gesture_ctx_t *ctx,
                         kira_touch_action_t action,
                         uint32_t slot,
                         float x,
                         float y,
                         uint64_t timestamp_ms,
                         kira_gesture_event_t *out_event) {
    switch (action) {
        case KIRA_TOUCH_DOWN:
            return kira_gesture_touch_down(ctx, slot, x, y, timestamp_ms, out_event);
        case KIRA_TOUCH_MOVE:
            return kira_gesture_touch_move(ctx, slot, x, y, timestamp_ms, out_event);
        case KIRA_TOUCH_UP:
            return kira_gesture_touch_up(ctx, slot, timestamp_ms, out_event);
        default:
            kg_event_init(out_event, ctx ? ctx->active_count : 0U, timestamp_ms);
            return -1;
    }
}

uint32_t kira_gesture_active_count(const kira_gesture_ctx_t *ctx) {
    if (!ctx) {
        return 0U;
    }
    return ctx->active_count;
}

const kira_touch_slot_t *kira_gesture_get_slot(const kira_gesture_ctx_t *ctx,
                                               uint32_t slot) {
    if (!ctx || slot >= KIRA_GESTURE_MAX_SLOTS) {
        return NULL;
    }
    return &ctx->slots[slot];
}

bool kira_gesture_centroid(const kira_gesture_ctx_t *ctx,
                           float *out_x,
                           float *out_y) {
    if (!ctx) {
        if (out_x) {
            *out_x = 0.0f;
        }
        if (out_y) {
            *out_y = 0.0f;
        }
        return false;
    }
    return kg_compute_centroid(ctx, out_x, out_y);
}

const char *kira_gesture_type_name(kira_gesture_type_t type) {
    switch (type) {
        case KIRA_GESTURE_NONE:        return "NONE";
        case KIRA_GESTURE_SCROLL:      return "SCROLL";
        case KIRA_GESTURE_PINCH:       return "PINCH";
        case KIRA_GESTURE_SWIPE_LEFT:  return "SWIPE_LEFT";
        case KIRA_GESTURE_SWIPE_RIGHT: return "SWIPE_RIGHT";
        case KIRA_GESTURE_SWIPE_UP:    return "SWIPE_UP";
        case KIRA_GESTURE_SWIPE_DOWN:  return "SWIPE_DOWN";
        default:                       return "UNKNOWN";
    }
}

const char *kira_gesture_phase_name(kira_gesture_phase_t phase) {
    switch (phase) {
        case KIRA_GESTURE_PHASE_NONE:      return "NONE";
        case KIRA_GESTURE_PHASE_BEGIN:     return "BEGIN";
        case KIRA_GESTURE_PHASE_UPDATE:    return "UPDATE";
        case KIRA_GESTURE_PHASE_END:       return "END";
        case KIRA_GESTURE_PHASE_TRIGGERED: return "TRIGGERED";
        default:                           return "UNKNOWN";
    }
}

int kira_gesture_format_event(const kira_gesture_event_t *ev,
                              char *buf,
                              size_t buf_cap) {
    if (!ev || !buf || buf_cap == 0) {
        return -1;
    }

    int n = 0;
    if (ev->type == KIRA_GESTURE_SCROLL) {
        n = snprintf(buf,
                     buf_cap,
                     "%s[%s] fingers=%u dx=%.2f dy=%.2f total=(%.2f,%.2f)",
                     kira_gesture_type_name(ev->type),
                     kira_gesture_phase_name(ev->phase),
                     ev->finger_count,
                     (double)ev->scroll_dx,
                     (double)ev->scroll_dy,
                     (double)ev->total_dx,
                     (double)ev->total_dy);
    } else if (ev->type == KIRA_GESTURE_PINCH) {
        n = snprintf(buf,
                     buf_cap,
                     "%s[%s] fingers=%u scale=%.3f delta=%.3f",
                     kira_gesture_type_name(ev->type),
                     kira_gesture_phase_name(ev->phase),
                     ev->finger_count,
                     (double)ev->pinch_scale,
                     (double)ev->pinch_delta);
    } else {
        n = snprintf(buf,
                     buf_cap,
                     "%s[%s] fingers=%u total=(%.2f,%.2f)",
                     kira_gesture_type_name(ev->type),
                     kira_gesture_phase_name(ev->phase),
                     ev->finger_count,
                     (double)ev->total_dx,
                     (double)ev->total_dy);
    }

    if (n < 0 || (size_t)n >= buf_cap) {
        return -1;
    }
    return n;
}
