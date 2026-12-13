/*
 * KiraOS v2.6.0 - Wayland xdg_shell (xdg_toplevel & xdg_popup)
 * Window Lifecycle, Configure-Ack & Popup Repositioning State Machine
 */

#include "kira_wayland_xdg.h"

#include <string.h>

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

static void kira_xdg_copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1u;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static uint32_t kira_xdg_next_serial(uint32_t *counter) {
    uint32_t s = (*counter)++;
    if (s == 0u) {
        s = (*counter)++;
    }
    return s;
}

static uint32_t kira_xdg_effective_states(const kira_xdg_toplevel_t *tl) {
    if (tl->pending_count > 0u) {
        return tl->pending_configures[tl->pending_count - 1u].states;
    }
    if (tl->has_acked_pending) {
        return tl->acked_pending.states;
    }
    return tl->states;
}

static void kira_xdg_effective_size(const kira_xdg_toplevel_t *tl,
                                    int32_t *out_w,
                                    int32_t *out_h) {
    if (tl->pending_count > 0u) {
        *out_w = tl->pending_configures[tl->pending_count - 1u].width;
        *out_h = tl->pending_configures[tl->pending_count - 1u].height;
        return;
    }
    if (tl->has_acked_pending) {
        *out_w = tl->acked_pending.width;
        *out_h = tl->acked_pending.height;
        return;
    }
    *out_w = tl->width;
    *out_h = tl->height;
}

static void kira_xdg_save_restore_geometry(kira_xdg_toplevel_t *tl) {
    if (tl->has_saved_geometry) {
        return;
    }
    if (tl->has_window_geometry &&
        tl->window_geometry.width > 0 &&
        tl->window_geometry.height > 0) {
        tl->saved_geometry = tl->window_geometry;
        tl->has_saved_geometry = true;
    } else if (tl->width > 0 && tl->height > 0) {
        tl->saved_geometry.x = 0;
        tl->saved_geometry.y = 0;
        tl->saved_geometry.width = tl->width;
        tl->saved_geometry.height = tl->height;
        tl->has_saved_geometry = true;
    }
}

static bool kira_xdg_valid_anchor(kira_xdg_anchor_t a) {
    return a >= KIRA_XDG_ANCHOR_NONE && a <= KIRA_XDG_ANCHOR_BOTTOM_RIGHT;
}

static bool kira_xdg_valid_gravity(kira_xdg_gravity_t g) {
    return g >= KIRA_XDG_GRAVITY_NONE && g <= KIRA_XDG_GRAVITY_BOTTOM_RIGHT;
}

static kira_xdg_anchor_t kira_xdg_flip_anchor_x(kira_xdg_anchor_t a) {
    switch (a) {
        case KIRA_XDG_ANCHOR_LEFT:         return KIRA_XDG_ANCHOR_RIGHT;
        case KIRA_XDG_ANCHOR_RIGHT:        return KIRA_XDG_ANCHOR_LEFT;
        case KIRA_XDG_ANCHOR_TOP_LEFT:     return KIRA_XDG_ANCHOR_TOP_RIGHT;
        case KIRA_XDG_ANCHOR_TOP_RIGHT:    return KIRA_XDG_ANCHOR_TOP_LEFT;
        case KIRA_XDG_ANCHOR_BOTTOM_LEFT:  return KIRA_XDG_ANCHOR_BOTTOM_RIGHT;
        case KIRA_XDG_ANCHOR_BOTTOM_RIGHT: return KIRA_XDG_ANCHOR_BOTTOM_LEFT;
        default:                           return a;
    }
}

static kira_xdg_anchor_t kira_xdg_flip_anchor_y(kira_xdg_anchor_t a) {
    switch (a) {
        case KIRA_XDG_ANCHOR_TOP:          return KIRA_XDG_ANCHOR_BOTTOM;
        case KIRA_XDG_ANCHOR_BOTTOM:       return KIRA_XDG_ANCHOR_TOP;
        case KIRA_XDG_ANCHOR_TOP_LEFT:     return KIRA_XDG_ANCHOR_BOTTOM_LEFT;
        case KIRA_XDG_ANCHOR_BOTTOM_LEFT:  return KIRA_XDG_ANCHOR_TOP_LEFT;
        case KIRA_XDG_ANCHOR_TOP_RIGHT:    return KIRA_XDG_ANCHOR_BOTTOM_RIGHT;
        case KIRA_XDG_ANCHOR_BOTTOM_RIGHT: return KIRA_XDG_ANCHOR_TOP_RIGHT;
        default:                           return a;
    }
}

static kira_xdg_gravity_t kira_xdg_flip_gravity_x(kira_xdg_gravity_t g) {
    switch (g) {
        case KIRA_XDG_GRAVITY_LEFT:         return KIRA_XDG_GRAVITY_RIGHT;
        case KIRA_XDG_GRAVITY_RIGHT:        return KIRA_XDG_GRAVITY_LEFT;
        case KIRA_XDG_GRAVITY_TOP_LEFT:     return KIRA_XDG_GRAVITY_TOP_RIGHT;
        case KIRA_XDG_GRAVITY_TOP_RIGHT:    return KIRA_XDG_GRAVITY_TOP_LEFT;
        case KIRA_XDG_GRAVITY_BOTTOM_LEFT:  return KIRA_XDG_GRAVITY_BOTTOM_RIGHT;
        case KIRA_XDG_GRAVITY_BOTTOM_RIGHT: return KIRA_XDG_GRAVITY_BOTTOM_LEFT;
        default:                            return g;
    }
}

static kira_xdg_gravity_t kira_xdg_flip_gravity_y(kira_xdg_gravity_t g) {
    switch (g) {
        case KIRA_XDG_GRAVITY_TOP:          return KIRA_XDG_GRAVITY_BOTTOM;
        case KIRA_XDG_GRAVITY_BOTTOM:       return KIRA_XDG_GRAVITY_TOP;
        case KIRA_XDG_GRAVITY_TOP_LEFT:     return KIRA_XDG_GRAVITY_BOTTOM_LEFT;
        case KIRA_XDG_GRAVITY_BOTTOM_LEFT:  return KIRA_XDG_GRAVITY_TOP_LEFT;
        case KIRA_XDG_GRAVITY_TOP_RIGHT:    return KIRA_XDG_GRAVITY_BOTTOM_RIGHT;
        case KIRA_XDG_GRAVITY_BOTTOM_RIGHT: return KIRA_XDG_GRAVITY_TOP_RIGHT;
        default:                            return g;
    }
}

typedef struct {
    int64_t x;
    int64_t y;
    int64_t width;
    int64_t height;
} kira_xdg_rect64_t;

static int32_t kira_xdg_clamp_i32(int64_t val) {
    if (val < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    if (val > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    return (int32_t)val;
}

static int64_t kira_xdg_compute_x(kira_xdg_rect64_t abs_anchor,
                                  kira_xdg_anchor_t anchor,
                                  kira_xdg_gravity_t gravity,
                                  int64_t popup_w,
                                  int64_t offset_x) {
    int64_t ax;
    switch (anchor) {
        case KIRA_XDG_ANCHOR_LEFT:
        case KIRA_XDG_ANCHOR_TOP_LEFT:
        case KIRA_XDG_ANCHOR_BOTTOM_LEFT:
            ax = abs_anchor.x;
            break;
        case KIRA_XDG_ANCHOR_RIGHT:
        case KIRA_XDG_ANCHOR_TOP_RIGHT:
        case KIRA_XDG_ANCHOR_BOTTOM_RIGHT:
            ax = abs_anchor.x + abs_anchor.width;
            break;
        default:
            ax = abs_anchor.x + (abs_anchor.width / 2);
            break;
    }

    switch (gravity) {
        case KIRA_XDG_GRAVITY_LEFT:
        case KIRA_XDG_GRAVITY_TOP_LEFT:
        case KIRA_XDG_GRAVITY_BOTTOM_LEFT:
            return ax - popup_w + offset_x;
        case KIRA_XDG_GRAVITY_RIGHT:
        case KIRA_XDG_GRAVITY_TOP_RIGHT:
        case KIRA_XDG_GRAVITY_BOTTOM_RIGHT:
            return ax + offset_x;
        default:
            return ax - (popup_w / 2) + offset_x;
    }
}

static int64_t kira_xdg_compute_y(kira_xdg_rect64_t abs_anchor,
                                  kira_xdg_anchor_t anchor,
                                  kira_xdg_gravity_t gravity,
                                  int64_t popup_h,
                                  int64_t offset_y) {
    int64_t ay;
    switch (anchor) {
        case KIRA_XDG_ANCHOR_TOP:
        case KIRA_XDG_ANCHOR_TOP_LEFT:
        case KIRA_XDG_ANCHOR_TOP_RIGHT:
            ay = abs_anchor.y;
            break;
        case KIRA_XDG_ANCHOR_BOTTOM:
        case KIRA_XDG_ANCHOR_BOTTOM_LEFT:
        case KIRA_XDG_ANCHOR_BOTTOM_RIGHT:
            ay = abs_anchor.y + abs_anchor.height;
            break;
        default:
            ay = abs_anchor.y + (abs_anchor.height / 2);
            break;
    }

    switch (gravity) {
        case KIRA_XDG_GRAVITY_TOP:
        case KIRA_XDG_GRAVITY_TOP_LEFT:
        case KIRA_XDG_GRAVITY_TOP_RIGHT:
            return ay - popup_h + offset_y;
        case KIRA_XDG_GRAVITY_BOTTOM:
        case KIRA_XDG_GRAVITY_BOTTOM_LEFT:
        case KIRA_XDG_GRAVITY_BOTTOM_RIGHT:
            return ay + offset_y;
        default:
            return ay - (popup_h / 2) + offset_y;
    }
}

static bool kira_xdg_axis_fits(int64_t pos, int64_t size, int64_t wa_pos, int64_t wa_size) {
    return pos >= wa_pos && (pos + size) <= (wa_pos + wa_size);
}

/* =========================================================================
 * xdg_toplevel Lifecycle, State & Configure-Ack Implementation
 * ========================================================================= */

kira_xdg_err_t kira_xdg_toplevel_init(kira_xdg_toplevel_t *tl,
                                      uint32_t id,
                                      uint32_t surface_id,
                                      uint64_t ping_timeout_ms) {
    if (!tl || id == 0u || surface_id == 0u) {
        return KIRA_XDG_ERR_INVALID;
    }

    memset(tl, 0, sizeof(*tl));
    tl->id = id;
    tl->surface_id = surface_id;
    tl->lifecycle = KIRA_XDG_LIFECYCLE_UNINITIALIZED;
    tl->next_serial = 1u;
    tl->ping.timeout_ms = (ping_timeout_ms > 0u) ? ping_timeout_ms
                                                 : KIRA_XDG_DEFAULT_PING_TIMEOUT_MS;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_title(kira_xdg_toplevel_t *tl,
                                           const char *title) {
    if (!tl || !title) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    kira_xdg_copy_str(tl->title, sizeof(tl->title), title);
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_app_id(kira_xdg_toplevel_t *tl,
                                            const char *app_id) {
    if (!tl || !app_id) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    kira_xdg_copy_str(tl->app_id, sizeof(tl->app_id), app_id);
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_parent(kira_xdg_toplevel_t *tl,
                                            uint32_t parent_id) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    if (parent_id == tl->id) {
        return KIRA_XDG_ERR_PROTOCOL;
    }
    tl->parent_id = parent_id;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_min_size(kira_xdg_toplevel_t *tl,
                                              int32_t min_width,
                                              int32_t min_height) {
    if (!tl || min_width < 0 || min_height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    tl->min_width = min_width;
    tl->min_height = min_height;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_max_size(kira_xdg_toplevel_t *tl,
                                              int32_t max_width,
                                              int32_t max_height) {
    if (!tl || max_width < 0 || max_height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    tl->max_width = max_width;
    tl->max_height = max_height;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_window_geometry(kira_xdg_toplevel_t *tl,
                                                     kira_xdg_rect_t geom) {
    if (!tl || geom.width <= 0 || geom.height <= 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    tl->window_geometry = geom;
    tl->has_window_geometry = true;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_clamp_size(const kira_xdg_toplevel_t *tl,
                                            int32_t req_width,
                                            int32_t req_height,
                                            int32_t *out_width,
                                            int32_t *out_height) {
    if (!tl || !out_width || !out_height || req_width < 0 || req_height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }

    int32_t w = req_width;
    int32_t h = req_height;

    if (w > 0) {
        if (tl->max_width > 0 && w > tl->max_width) {
            w = tl->max_width;
        }
        if (tl->min_width > 0 && w < tl->min_width) {
            w = tl->min_width;
        }
    }

    if (h > 0) {
        if (tl->max_height > 0 && h > tl->max_height) {
            h = tl->max_height;
        }
        if (tl->min_height > 0 && h < tl->min_height) {
            h = tl->min_height;
        }
    }

    *out_width = w;
    *out_height = h;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_send_configure(kira_xdg_toplevel_t *tl,
                                                int32_t width,
                                                int32_t height,
                                                uint32_t states,
                                                uint64_t now_ms,
                                                uint32_t *out_serial) {
    if (!tl || width < 0 || height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if ((states & ~KIRA_XDG_STATE_ALL_MASK) != 0u) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    if (tl->pending_count >= KIRA_XDG_MAX_PENDING_CONFIGURES) {
        return KIRA_XDG_ERR_QUEUE_FULL;
    }

    int32_t final_w = width;
    int32_t final_h = height;

    /* Respect min/max constraints for normal/resizing/tiled configures */
    if ((states & (KIRA_XDG_STATE_FULLSCREEN | KIRA_XDG_STATE_MAXIMIZED)) == 0u) {
        kira_xdg_err_t clamp_err = kira_xdg_toplevel_clamp_size(tl, width, height,
                                                                &final_w, &final_h);
        if (clamp_err != KIRA_XDG_OK) {
            return clamp_err;
        }
    }

    uint32_t serial = kira_xdg_next_serial(&tl->next_serial);
    kira_xdg_configure_t *slot = &tl->pending_configures[tl->pending_count++];
    slot->serial = serial;
    slot->width = final_w;
    slot->height = final_h;
    slot->states = states;
    slot->sent_ms = now_ms;

    tl->configure_count++;
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_UNINITIALIZED) {
        tl->lifecycle = KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT;
    }

    if (out_serial) {
        *out_serial = serial;
    }
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_set_maximized(kira_xdg_toplevel_t *tl,
                                               bool maximized,
                                               int32_t workarea_width,
                                               int32_t workarea_height,
                                               uint64_t now_ms,
                                               uint32_t *out_serial) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    uint32_t states = kira_xdg_effective_states(tl);
    int32_t target_w = 0;
    int32_t target_h = 0;

    if (maximized) {
        if (workarea_width <= 0 || workarea_height <= 0) {
            return KIRA_XDG_ERR_INVALID;
        }
        kira_xdg_save_restore_geometry(tl);
        states |= KIRA_XDG_STATE_MAXIMIZED;
        states &= ~KIRA_XDG_STATE_RESIZING;
        target_w = workarea_width;
        target_h = workarea_height;
    } else {
        states &= ~KIRA_XDG_STATE_MAXIMIZED;
        if (tl->has_saved_geometry && (states & KIRA_XDG_STATE_FULLSCREEN) == 0u) {
            target_w = tl->saved_geometry.width;
            target_h = tl->saved_geometry.height;
        }
    }

    return kira_xdg_toplevel_send_configure(tl, target_w, target_h,
                                            states, now_ms, out_serial);
}

kira_xdg_err_t kira_xdg_toplevel_set_fullscreen(kira_xdg_toplevel_t *tl,
                                                bool fullscreen,
                                                int32_t output_width,
                                                int32_t output_height,
                                                uint64_t now_ms,
                                                uint32_t *out_serial) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    uint32_t states = kira_xdg_effective_states(tl);
    int32_t target_w = 0;
    int32_t target_h = 0;

    if (fullscreen) {
        if (output_width <= 0 || output_height <= 0) {
            return KIRA_XDG_ERR_INVALID;
        }
        kira_xdg_save_restore_geometry(tl);
        states |= KIRA_XDG_STATE_FULLSCREEN;
        states &= ~KIRA_XDG_STATE_RESIZING;
        target_w = output_width;
        target_h = output_height;
    } else {
        states &= ~KIRA_XDG_STATE_FULLSCREEN;
        if (tl->has_saved_geometry && (states & KIRA_XDG_STATE_MAXIMIZED) == 0u) {
            target_w = tl->saved_geometry.width;
            target_h = tl->saved_geometry.height;
        }
    }

    return kira_xdg_toplevel_send_configure(tl, target_w, target_h,
                                            states, now_ms, out_serial);
}

kira_xdg_err_t kira_xdg_toplevel_set_activated(kira_xdg_toplevel_t *tl,
                                               bool activated,
                                               uint64_t now_ms,
                                               uint32_t *out_serial) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    uint32_t states = kira_xdg_effective_states(tl);
    int32_t cur_w = 0;
    int32_t cur_h = 0;
    kira_xdg_effective_size(tl, &cur_w, &cur_h);

    if (activated) {
        states |= KIRA_XDG_STATE_ACTIVATED;
    } else {
        states &= ~KIRA_XDG_STATE_ACTIVATED;
    }

    return kira_xdg_toplevel_send_configure(tl, cur_w, cur_h,
                                            states, now_ms, out_serial);
}

kira_xdg_err_t kira_xdg_toplevel_set_resizing(kira_xdg_toplevel_t *tl,
                                              bool resizing,
                                              int32_t width,
                                              int32_t height,
                                              uint64_t now_ms,
                                              uint32_t *out_serial) {
    if (!tl || width < 0 || height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    uint32_t states = kira_xdg_effective_states(tl);
    if (resizing) {
        states |= KIRA_XDG_STATE_RESIZING;
    } else {
        states &= ~KIRA_XDG_STATE_RESIZING;
    }

    return kira_xdg_toplevel_send_configure(tl, width, height,
                                            states, now_ms, out_serial);
}

kira_xdg_err_t kira_xdg_toplevel_set_tiled(kira_xdg_toplevel_t *tl,
                                           uint32_t tiled_edges,
                                           int32_t tile_width,
                                           int32_t tile_height,
                                           uint64_t now_ms,
                                           uint32_t *out_serial) {
    if (!tl || tile_width < 0 || tile_height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if ((tiled_edges & ~KIRA_XDG_STATE_TILED_MASK) != 0u) {
        return KIRA_XDG_ERR_INVALID;
    }

    uint32_t states = kira_xdg_effective_states(tl);
    states = (states & ~KIRA_XDG_STATE_TILED_MASK) | tiled_edges;

    return kira_xdg_toplevel_send_configure(tl, tile_width, tile_height,
                                            states, now_ms, out_serial);
}

kira_xdg_err_t kira_xdg_toplevel_ack_configure(kira_xdg_toplevel_t *tl,
                                               uint32_t serial) {
    if (!tl || serial == 0u) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }

    size_t match_idx = tl->pending_count;
    for (size_t i = 0; i < tl->pending_count; i++) {
        if (tl->pending_configures[i].serial == serial) {
            match_idx = i;
            break;
        }
    }

    if (match_idx == tl->pending_count) {
        return KIRA_XDG_ERR_SERIAL_UNKNOWN;
    }

    /* Acknowledge matched serial and drop all older unacked configures */
    tl->acked_pending = tl->pending_configures[match_idx];
    tl->has_acked_pending = true;
    tl->last_acked_serial = serial;
    tl->ack_count++;

    size_t remaining = tl->pending_count - (match_idx + 1u);
    if (remaining > 0u) {
        memmove(&tl->pending_configures[0],
                &tl->pending_configures[match_idx + 1u],
                remaining * sizeof(kira_xdg_configure_t));
    }
    tl->pending_count = remaining;

    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT) {
        tl->lifecycle = KIRA_XDG_LIFECYCLE_CONFIGURED;
    }

    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_commit(kira_xdg_toplevel_t *tl,
                                        bool has_buffer,
                                        int32_t buffer_width,
                                        int32_t buffer_height) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (has_buffer && (buffer_width <= 0 || buffer_height <= 0)) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }

    /* Per xdg_shell spec: attaching a buffer before initial configure ack is a protocol error */
    if (has_buffer &&
        (tl->lifecycle == KIRA_XDG_LIFECYCLE_UNINITIALIZED ||
         tl->lifecycle == KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT)) {
        return KIRA_XDG_ERR_PROTOCOL;
    }

    if (tl->has_acked_pending) {
        tl->states = tl->acked_pending.states;

        int32_t target_w = tl->acked_pending.width;
        int32_t target_h = tl->acked_pending.height;

        if (target_w == 0 && has_buffer) {
            target_w = buffer_width;
        }
        if (target_h == 0 && has_buffer) {
            target_h = buffer_height;
        }

        if (target_w > 0 && target_h > 0) {
            if ((tl->states & (KIRA_XDG_STATE_FULLSCREEN | KIRA_XDG_STATE_MAXIMIZED)) == 0u) {
                (void)kira_xdg_toplevel_clamp_size(tl, target_w, target_h,
                                                   &target_w, &target_h);
            }
            tl->width = target_w;
            tl->height = target_h;
        }
        tl->has_acked_pending = false;
    } else if (has_buffer) {
        int32_t w = buffer_width;
        int32_t h = buffer_height;
        if ((tl->states & (KIRA_XDG_STATE_FULLSCREEN | KIRA_XDG_STATE_MAXIMIZED)) == 0u) {
            (void)kira_xdg_toplevel_clamp_size(tl, w, h, &w, &h);
        }
        tl->width = w;
        tl->height = h;
    }

    if (has_buffer) {
        if (tl->lifecycle == KIRA_XDG_LIFECYCLE_CONFIGURED) {
            tl->lifecycle = KIRA_XDG_LIFECYCLE_MAPPED;
        }
        if (!tl->has_window_geometry && tl->width > 0 && tl->height > 0) {
            tl->window_geometry.x = 0;
            tl->window_geometry.y = 0;
            tl->window_geometry.width = tl->width;
            tl->window_geometry.height = tl->height;
            tl->has_window_geometry = true;
        }
    } else {
        /* Committing a NULL buffer unmaps a mapped xdg_surface */
        if (tl->lifecycle == KIRA_XDG_LIFECYCLE_MAPPED) {
            tl->lifecycle = KIRA_XDG_LIFECYCLE_UNINITIALIZED;
            tl->pending_count = 0u;
            tl->has_acked_pending = false;
        }
    }

    tl->commit_count++;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_request_close(kira_xdg_toplevel_t *tl) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    tl->close_requests++;
    tl->lifecycle = KIRA_XDG_LIFECYCLE_CLOSING;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_destroy(kira_xdg_toplevel_t *tl) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    tl->lifecycle = KIRA_XDG_LIFECYCLE_DESTROYED;
    tl->pending_count = 0u;
    tl->has_acked_pending = false;
    tl->ping.pending = false;
    tl->modal = false;
    tl->system_trusted = false;
    return KIRA_XDG_OK;
}

size_t kira_xdg_toplevel_pending_count(const kira_xdg_toplevel_t *tl) {
    if (!tl) {
        return 0u;
    }
    return tl->pending_count;
}

/* =========================================================================
 * xdg_wm_base Ping / Pong Responsiveness Implementation
 * ========================================================================= */

kira_xdg_err_t kira_xdg_toplevel_send_ping(kira_xdg_toplevel_t *tl,
                                           uint64_t now_ms,
                                           uint32_t *out_serial) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }

    /* If a previous ping was never answered, count it as missed */
    if (tl->ping.pending) {
        tl->ping.missed_pings++;
    }

    uint32_t serial = kira_xdg_next_serial(&tl->next_serial);
    tl->ping.pending = true;
    tl->ping.pending_serial = serial;
    tl->ping.ping_sent_ms = now_ms;
    tl->ping.pings_sent++;

    if (out_serial) {
        *out_serial = serial;
    }
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_toplevel_handle_pong(kira_xdg_toplevel_t *tl,
                                             uint32_t serial,
                                             uint64_t now_ms) {
    if (!tl || serial == 0u) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    if (!tl->ping.pending || tl->ping.pending_serial != serial) {
        return KIRA_XDG_ERR_SERIAL_UNKNOWN;
    }

    tl->ping.pending = false;
    tl->ping.last_pong_ms = now_ms;
    tl->ping.last_rtt_ms = (now_ms >= tl->ping.ping_sent_ms)
                               ? (now_ms - tl->ping.ping_sent_ms)
                               : 0u;
    tl->ping.pongs_received++;
    tl->ping.missed_pings = 0u;
    tl->ping.unresponsive = false;
    return KIRA_XDG_OK;
}

bool kira_xdg_toplevel_check_ping_timeout(kira_xdg_toplevel_t *tl,
                                          uint64_t now_ms) {
    if (!tl) {
        return false;
    }
    if (tl->ping.pending && now_ms >= tl->ping.ping_sent_ms) {
        uint64_t elapsed = now_ms - tl->ping.ping_sent_ms;
        if (elapsed >= tl->ping.timeout_ms) {
            if (!tl->ping.unresponsive) {
                tl->ping.unresponsive = true;
                tl->ping.missed_pings++;
            }
        }
    }
    return tl->ping.unresponsive;
}

/* =========================================================================
 * xdg_popup Constraint Solver & Lifecycle Implementation
 * ========================================================================= */

kira_xdg_err_t kira_xdg_position_popup(kira_xdg_rect_t parent_rect,
                                       const kira_xdg_positioner_t *positioner,
                                       kira_xdg_rect_t workarea,
                                       kira_xdg_popup_placement_t *out_placement) {
    if (!positioner || !out_placement) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (positioner->size.width <= 0 || positioner->size.height <= 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (positioner->anchor_rect.width < 0 || positioner->anchor_rect.height < 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (workarea.width <= 0 || workarea.height <= 0) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (!kira_xdg_valid_anchor(positioner->anchor) ||
        !kira_xdg_valid_gravity(positioner->gravity)) {
        return KIRA_XDG_ERR_INVALID;
    }
    if ((positioner->constraint_adjustment & ~KIRA_XDG_CONSTRAINT_ALL_MASK) != 0u) {
        return KIRA_XDG_ERR_INVALID;
    }

    memset(out_placement, 0, sizeof(*out_placement));

    kira_xdg_rect64_t abs_anchor;
    abs_anchor.x = (int64_t)parent_rect.x + (int64_t)positioner->anchor_rect.x;
    abs_anchor.y = (int64_t)parent_rect.y + (int64_t)positioner->anchor_rect.y;
    abs_anchor.width = (int64_t)positioner->anchor_rect.width;
    abs_anchor.height = (int64_t)positioner->anchor_rect.height;

    int64_t wa_x = (int64_t)workarea.x;
    int64_t wa_y = (int64_t)workarea.y;
    int64_t wa_w = (int64_t)workarea.width;
    int64_t wa_h = (int64_t)workarea.height;
    int64_t wa_right = wa_x + wa_w;
    int64_t wa_bottom = wa_y + wa_h;

    int64_t w = (int64_t)positioner->size.width;
    int64_t h = (int64_t)positioner->size.height;
    int64_t off_x = (int64_t)positioner->offset_x;
    int64_t off_y = (int64_t)positioner->offset_y;

    int64_t px = kira_xdg_compute_x(abs_anchor, positioner->anchor,
                                    positioner->gravity, w, off_x);
    int64_t py = kira_xdg_compute_y(abs_anchor, positioner->anchor,
                                    positioner->gravity, h, off_y);

    uint32_t adj = positioner->constraint_adjustment;

    /* Step 1: FLIP_X (if constrained horizontally and flipped placement fits) */
    if (!kira_xdg_axis_fits(px, w, wa_x, wa_w) &&
        (adj & KIRA_XDG_CONSTRAINT_FLIP_X) != 0u) {
        kira_xdg_anchor_t flipped_a = kira_xdg_flip_anchor_x(positioner->anchor);
        kira_xdg_gravity_t flipped_g = kira_xdg_flip_gravity_x(positioner->gravity);
        int64_t cand_x = kira_xdg_compute_x(abs_anchor, flipped_a, flipped_g,
                                            w, -off_x);
        if (kira_xdg_axis_fits(cand_x, w, wa_x, wa_w)) {
            px = cand_x;
            out_placement->flipped_x = true;
        }
    }

    /* Step 2: FLIP_Y (if constrained vertically and flipped placement fits) */
    if (!kira_xdg_axis_fits(py, h, wa_y, wa_h) &&
        (adj & KIRA_XDG_CONSTRAINT_FLIP_Y) != 0u) {
        kira_xdg_anchor_t flipped_a = kira_xdg_flip_anchor_y(positioner->anchor);
        kira_xdg_gravity_t flipped_g = kira_xdg_flip_gravity_y(positioner->gravity);
        int64_t cand_y = kira_xdg_compute_y(abs_anchor, flipped_a, flipped_g,
                                            h, -off_y);
        if (kira_xdg_axis_fits(cand_y, h, wa_y, wa_h)) {
            py = cand_y;
            out_placement->flipped_y = true;
        }
    }

    /* Step 3: SLIDE_X (if still constrained horizontally) */
    if (!kira_xdg_axis_fits(px, w, wa_x, wa_w) &&
        (adj & KIRA_XDG_CONSTRAINT_SLIDE_X) != 0u) {
        int64_t orig_x = px;
        if (px + w > wa_right) {
            px = wa_right - w;
        }
        if (px < wa_x) {
            px = wa_x;
        }
        if (px != orig_x) {
            out_placement->slid_x = true;
        }
    }

    /* Step 4: SLIDE_Y (if still constrained vertically) */
    if (!kira_xdg_axis_fits(py, h, wa_y, wa_h) &&
        (adj & KIRA_XDG_CONSTRAINT_SLIDE_Y) != 0u) {
        int64_t orig_y = py;
        if (py + h > wa_bottom) {
            py = wa_bottom - h;
        }
        if (py < wa_y) {
            py = wa_y;
        }
        if (py != orig_y) {
            out_placement->slid_y = true;
        }
    }

    /* Step 5: RESIZE_X (if still constrained horizontally) */
    if (!kira_xdg_axis_fits(px, w, wa_x, wa_w) &&
        (adj & KIRA_XDG_CONSTRAINT_RESIZE_X) != 0u) {
        int64_t left = (px < wa_x) ? wa_x : px;
        int64_t right = (px + w > wa_right) ? wa_right : (px + w);
        if (right <= left) {
            left = wa_x;
            right = wa_right;
        }
        px = left;
        w = right - left;
        if (w < 1) {
            w = 1;
        }
        out_placement->resized_x = true;
    }

    /* Step 6: RESIZE_Y (if still constrained vertically) */
    if (!kira_xdg_axis_fits(py, h, wa_y, wa_h) &&
        (adj & KIRA_XDG_CONSTRAINT_RESIZE_Y) != 0u) {
        int64_t top = (py < wa_y) ? wa_y : py;
        int64_t bottom = (py + h > wa_bottom) ? wa_bottom : (py + h);
        if (bottom <= top) {
            top = wa_y;
            bottom = wa_bottom;
        }
        py = top;
        h = bottom - top;
        if (h < 1) {
            h = 1;
        }
        out_placement->resized_y = true;
    }

    out_placement->global_rect.x = kira_xdg_clamp_i32(px);
    out_placement->global_rect.y = kira_xdg_clamp_i32(py);
    out_placement->global_rect.width = kira_xdg_clamp_i32(w);
    out_placement->global_rect.height = kira_xdg_clamp_i32(h);

    out_placement->relative_rect.x = kira_xdg_clamp_i32(px - (int64_t)parent_rect.x);
    out_placement->relative_rect.y = kira_xdg_clamp_i32(py - (int64_t)parent_rect.y);
    out_placement->relative_rect.width = kira_xdg_clamp_i32(w);
    out_placement->relative_rect.height = kira_xdg_clamp_i32(h);

    out_placement->clipped = !kira_xdg_axis_fits(px, w, wa_x, wa_w) ||
                             !kira_xdg_axis_fits(py, h, wa_y, wa_h);

    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_init(kira_xdg_popup_t *popup,
                                   uint32_t id,
                                   uint32_t surface_id,
                                   uint32_t parent_id,
                                   bool parent_is_popup,
                                   const kira_xdg_positioner_t *positioner) {
    if (!popup || !positioner || id == 0u || surface_id == 0u || parent_id == 0u) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (positioner->size.width <= 0 || positioner->size.height <= 0 ||
        positioner->anchor_rect.width < 0 || positioner->anchor_rect.height < 0 ||
        !kira_xdg_valid_anchor(positioner->anchor) ||
        !kira_xdg_valid_gravity(positioner->gravity) ||
        (positioner->constraint_adjustment & ~KIRA_XDG_CONSTRAINT_ALL_MASK) != 0u) {
        return KIRA_XDG_ERR_INVALID;
    }

    memset(popup, 0, sizeof(*popup));
    popup->id = id;
    popup->surface_id = surface_id;
    popup->parent_id = parent_id;
    popup->parent_is_popup = parent_is_popup;
    popup->lifecycle = KIRA_XDG_LIFECYCLE_UNINITIALIZED;
    popup->positioner = *positioner;
    popup->next_serial = 1u;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_configure(kira_xdg_popup_t *popup,
                                        kira_xdg_rect_t parent_rect,
                                        kira_xdg_rect_t workarea,
                                        uint32_t *out_serial) {
    if (!popup) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED || popup->dismissed) {
        return KIRA_XDG_ERR_STATE;
    }

    kira_xdg_err_t err = kira_xdg_position_popup(parent_rect, &popup->positioner,
                                                 workarea, &popup->placement);
    if (err != KIRA_XDG_OK) {
        return err;
    }

    uint32_t serial = kira_xdg_next_serial(&popup->next_serial);
    popup->last_configure_serial = serial;
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_UNINITIALIZED) {
        popup->lifecycle = KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT;
    }
    if (out_serial) {
        *out_serial = serial;
    }
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_reposition(kira_xdg_popup_t *popup,
                                         const kira_xdg_positioner_t *new_positioner,
                                         kira_xdg_rect_t parent_rect,
                                         kira_xdg_rect_t workarea,
                                         uint32_t token,
                                         uint32_t *out_serial) {
    if (!popup || !new_positioner) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED || popup->dismissed) {
        return KIRA_XDG_ERR_STATE;
    }

    kira_xdg_popup_placement_t next_placement;
    kira_xdg_err_t err = kira_xdg_position_popup(parent_rect, new_positioner,
                                                 workarea, &next_placement);
    if (err != KIRA_XDG_OK) {
        return err;
    }

    popup->positioner = *new_positioner;
    popup->placement = next_placement;
    popup->reposition_token = token;

    uint32_t serial = kira_xdg_next_serial(&popup->next_serial);
    popup->last_configure_serial = serial;
    if (out_serial) {
        *out_serial = serial;
    }
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_ack_configure(kira_xdg_popup_t *popup,
                                            uint32_t serial) {
    if (!popup || serial == 0u) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED || popup->dismissed) {
        return KIRA_XDG_ERR_STATE;
    }
    if (serial != popup->last_configure_serial) {
        return KIRA_XDG_ERR_SERIAL_UNKNOWN;
    }

    popup->last_acked_serial = serial;
    popup->has_acked_pending = true;
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT) {
        popup->lifecycle = KIRA_XDG_LIFECYCLE_CONFIGURED;
    }
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_commit(kira_xdg_popup_t *popup,
                                     bool has_buffer) {
    if (!popup) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED || popup->dismissed) {
        return KIRA_XDG_ERR_STATE;
    }
    if (has_buffer &&
        (popup->lifecycle == KIRA_XDG_LIFECYCLE_UNINITIALIZED ||
         popup->lifecycle == KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT)) {
        return KIRA_XDG_ERR_PROTOCOL;
    }

    popup->has_acked_pending = false;
    if (has_buffer && popup->lifecycle == KIRA_XDG_LIFECYCLE_CONFIGURED) {
        popup->lifecycle = KIRA_XDG_LIFECYCLE_MAPPED;
    } else if (!has_buffer && popup->lifecycle == KIRA_XDG_LIFECYCLE_MAPPED) {
        popup->lifecycle = KIRA_XDG_LIFECYCLE_UNINITIALIZED;
    }
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_grab(kira_xdg_popup_t *popup,
                                   uint32_t grab_serial) {
    if (!popup || grab_serial == 0u) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (popup->lifecycle == KIRA_XDG_LIFECYCLE_MAPPED ||
        popup->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED ||
        popup->dismissed) {
        /* Per xdg_shell spec: grab must be called before the popup is mapped */
        return KIRA_XDG_ERR_PROTOCOL;
    }
    popup->grabbed = true;
    popup->grab_serial = grab_serial;
    return KIRA_XDG_OK;
}

kira_xdg_err_t kira_xdg_popup_dismiss(kira_xdg_popup_t *popup) {
    if (!popup) {
        return KIRA_XDG_ERR_INVALID;
    }
    popup->dismissed = true;
    popup->grabbed = false;
    popup->lifecycle = KIRA_XDG_LIFECYCLE_DESTROYED;
    return KIRA_XDG_OK;
}

/* =========================================================================
 * xdg-dialog-v1 Modal Subtree & system_trusted Implementation (RFC-W29-T2 M2)
 * ========================================================================= */

int kira_xdg_dialog_set_modal(kira_xdg_toplevel_t *tl,
                              bool modal,
                              bool system_trusted) {
    if (!tl) {
        return KIRA_XDG_ERR_INVALID;
    }
    if (tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
        return KIRA_XDG_ERR_STATE;
    }
    tl->modal = modal;
    tl->system_trusted = modal ? system_trusted : false;
    return KIRA_XDG_OK;
}

static bool kira_xdg_dialog_blocks_ancestor(const kira_xdg_toplevel_t *tls,
                                            size_t count,
                                            uint32_t parent_id,
                                            uint32_t target_id) {
    uint32_t cur = parent_id;
    for (size_t depth = 0u; depth < count && cur != 0u; depth++) {
        if (cur == target_id) {
            return true;
        }
        uint32_t next_parent = 0u;
        for (size_t j = 0u; j < count; j++) {
            if (tls[j].id == cur &&
                tls[j].lifecycle != KIRA_XDG_LIFECYCLE_DESTROYED) {
                next_parent = tls[j].parent_id;
                break;
            }
        }
        cur = next_parent;
    }
    return false;
}

bool kira_xdg_subtree_blocked_by_modal(const kira_xdg_toplevel_t *tls,
                                       size_t count,
                                       uint32_t target_id,
                                       bool *out_system_modal_active) {
    bool system_modal_active = false;
    bool blocked = false;

    if (out_system_modal_active) {
        *out_system_modal_active = false;
    }
    if (!tls || count == 0u) {
        return false;
    }

    for (size_t i = 0u; i < count; i++) {
        const kira_xdg_toplevel_t *tl = &tls[i];
        if (!tl->modal || tl->lifecycle == KIRA_XDG_LIFECYCLE_DESTROYED) {
            continue;
        }
        if (tl->system_trusted) {
            system_modal_active = true;
            if (target_id != 0u && tl->id != target_id) {
                blocked = true;
            }
        } else if (target_id != 0u && tl->id != target_id && tl->parent_id != 0u) {
            if (kira_xdg_dialog_blocks_ancestor(tls, count, tl->parent_id, target_id)) {
                blocked = true;
            }
        }
    }

    if (out_system_modal_active) {
        *out_system_modal_active = system_modal_active;
    }
    return blocked;
}

int kira_xdg_dialog_w29_selftest(void) {
    kira_xdg_toplevel_t tls[3];
    if (kira_xdg_toplevel_init(&tls[0], 1u, 101u, 1000u) != KIRA_XDG_OK) return -1;
    if (kira_xdg_toplevel_init(&tls[1], 2u, 102u, 1000u) != KIRA_XDG_OK) return -2;
    if (kira_xdg_toplevel_init(&tls[2], 3u, 103u, 1000u) != KIRA_XDG_OK) return -3;

    if (tls[0].modal || tls[0].system_trusted) return -4;
    if (kira_xdg_toplevel_set_parent(&tls[2], 1u) != KIRA_XDG_OK) return -5;
    if (kira_xdg_dialog_set_modal(NULL, true, false) != KIRA_XDG_ERR_INVALID) return -6;

    /* Parent-scoped modal blocks parent (1), not unrelated (2) or self (3) */
    if (kira_xdg_dialog_set_modal(&tls[2], true, false) != KIRA_XDG_OK) return -7;
    bool sys_active = true;
    if (!kira_xdg_subtree_blocked_by_modal(tls, 3u, 1u, &sys_active) || sys_active) return -8;
    if (kira_xdg_subtree_blocked_by_modal(tls, 3u, 2u, &sys_active) || sys_active) return -9;
    if (kira_xdg_subtree_blocked_by_modal(tls, 3u, 3u, &sys_active) || sys_active) return -10;

    /* system_trusted modal blocks both parent (1) and unrelated (2), sets sys_active */
    if (kira_xdg_dialog_set_modal(&tls[2], true, true) != KIRA_XDG_OK) return -11;
    if (!kira_xdg_subtree_blocked_by_modal(tls, 3u, 1u, &sys_active) || !sys_active) return -12;
    if (!kira_xdg_subtree_blocked_by_modal(tls, 3u, 2u, &sys_active) || !sys_active) return -13;
    if (kira_xdg_subtree_blocked_by_modal(tls, 3u, 3u, &sys_active) || !sys_active) return -14;

    /* Clearing modal unblocks all windows and clears system_trusted */
    if (kira_xdg_dialog_set_modal(&tls[2], false, true) != KIRA_XDG_OK) return -15;
    if (tls[2].modal || tls[2].system_trusted) return -16;
    if (kira_xdg_subtree_blocked_by_modal(tls, 3u, 1u, &sys_active) || sys_active) return -17;
    if (kira_xdg_subtree_blocked_by_modal(tls, 3u, 2u, &sys_active) || sys_active) return -18;

    /* Destroyed toplevel rejects modal updates */
    if (kira_xdg_toplevel_destroy(&tls[2]) != KIRA_XDG_OK) return -19;
    if (kira_xdg_dialog_set_modal(&tls[2], true, false) != KIRA_XDG_ERR_STATE) return -20;

    return 0;
}

/* =========================================================================
 * Diagnostics Helpers
 * ========================================================================= */

const char *kira_xdg_err_str(kira_xdg_err_t err) {
    switch (err) {
        case KIRA_XDG_OK:                 return "OK";
        case KIRA_XDG_ERR_INVALID:        return "INVALID";
        case KIRA_XDG_ERR_STATE:          return "STATE";
        case KIRA_XDG_ERR_QUEUE_FULL:     return "QUEUE_FULL";
        case KIRA_XDG_ERR_SERIAL_UNKNOWN: return "SERIAL_UNKNOWN";
        case KIRA_XDG_ERR_NOT_FOUND:      return "NOT_FOUND";
        case KIRA_XDG_ERR_FULL:           return "FULL";
        case KIRA_XDG_ERR_PROTOCOL:       return "PROTOCOL";
        default:                          return "UNKNOWN";
    }
}

const char *kira_xdg_lifecycle_str(kira_xdg_lifecycle_t state) {
    switch (state) {
        case KIRA_XDG_LIFECYCLE_UNINITIALIZED:          return "UNINITIALIZED";
        case KIRA_XDG_LIFECYCLE_INITIAL_CONFIGURE_SENT: return "INITIAL_CONFIGURE_SENT";
        case KIRA_XDG_LIFECYCLE_CONFIGURED:             return "CONFIGURED";
        case KIRA_XDG_LIFECYCLE_MAPPED:                 return "MAPPED";
        case KIRA_XDG_LIFECYCLE_CLOSING:                return "CLOSING";
        case KIRA_XDG_LIFECYCLE_DESTROYED:              return "DESTROYED";
        default:                                        return "UNKNOWN";
    }
}
