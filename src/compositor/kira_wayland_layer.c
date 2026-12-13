#include "kira_wayland_layer.h"

#include <limits.h>
#include <string.h>

/*
 * KiraOS v0.1.0-alpha Wayland zwlr_layer_shell_v1 Layout Solver Implementation
 * + RFC-W19-T2 Session-Lock Exclusivity
 *
 * Follows the wlr-layer-shell-unstable-v1 protocol specification:
 *   1. Exclusive surfaces (exclusive_zone > 0) are arranged first in layer
 *      priority order (OVERLAY -> TOP -> BOTTOM -> BACKGROUND), each placed
 *      within the current usable_area and then shrinking usable_area along its
 *      deduced exclusive edge by (exclusive_zone + anchored_edge_margin).
 *   2. Non-exclusive surfaces (exclusive_zone <= 0) are arranged second:
 *        - exclusive_zone == -1 uses the full output area (wallpapers/lockscreens)
 *        - exclusive_zone ==  0 uses the final usable_area (desktop workarea)
 *   3. Session-lock exclusivity (RFC-W19-T2):
 *      While session_locked == true, ONLY lock_surface_id may receive keyboard
 *      or pointer input or render at top overlay z-order; all other layer
 *      surfaces are suppressed until unlock.
 */

static kira_wl_layer_session_lock_t g_session_lock = {
    false,
    0U
};

static bool kira_wlayer_layer_valid(kira_wlayer_layer_t layer) {
    return (int)layer >= (int)KIRA_WLAYER_LAYER_BACKGROUND &&
           (int)layer <= (int)KIRA_WLAYER_LAYER_OVERLAY;
}

static bool kira_wlayer_anchor_valid(uint32_t anchor) {
    return (anchor & ~(uint32_t)KIRA_WLAYER_ANCHOR_ALL) == 0U;
}

static bool kira_wlayer_kbd_valid(kira_wlayer_kbd_t mode) {
    return mode == KIRA_WLAYER_KBD_NONE ||
           mode == KIRA_WLAYER_KBD_EXCLUSIVE ||
           mode == KIRA_WLAYER_KBD_ON_DEMAND;
}

static int32_t kira_wlayer_clamp_i64_to_i32(int64_t v) {
    if (v < (int64_t)INT32_MIN) {
        return INT32_MIN;
    }
    if (v > (int64_t)INT32_MAX) {
        return INT32_MAX;
    }
    return (int32_t)v;
}

kira_wlayer_status_t kira_wl_layer_set_session_lock(bool locked,
                                                    uint32_t lock_surface_id) {
    if (locked) {
        if (lock_surface_id == 0U) {
            return KIRA_WLAYER_ERR_INVALID_ARG;
        }
        g_session_lock.session_locked = true;
        g_session_lock.lock_surface_id = lock_surface_id;
    } else {
        g_session_lock.session_locked = false;
        g_session_lock.lock_surface_id = 0U;
    }
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wl_layer_get_session_lock(kira_wl_layer_session_lock_t *out_state) {
    if (!out_state) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    *out_state = g_session_lock;
    return KIRA_WLAYER_OK;
}

bool kira_wl_layer_can_receive_input(const kira_wlayer_surface_t *surface) {
    if (!surface || !surface->mapped) {
        return false;
    }
    if (g_session_lock.session_locked) {
        return surface->id == g_session_lock.lock_surface_id;
    }
    return true;
}

kira_wlayer_status_t kira_wlayer_surface_init(kira_wlayer_surface_t *surface,
                                              uint32_t id,
                                              const char *namespace_name,
                                              kira_wlayer_layer_t layer) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (!kira_wlayer_layer_valid(layer)) {
        return KIRA_WLAYER_ERR_INVALID_LAYER;
    }

    memset(surface, 0, sizeof(*surface));
    surface->id = id;
    surface->layer = layer;
    surface->anchor = KIRA_WLAYER_ANCHOR_NONE;
    surface->exclusive_zone = 0;
    surface->keyboard_interactivity = KIRA_WLAYER_KBD_NONE;
    surface->mapped = true;

    if (namespace_name) {
        size_t len = strlen(namespace_name);
        if (len >= KIRA_WLAYER_NAMESPACE_MAX) {
            len = KIRA_WLAYER_NAMESPACE_MAX - 1U;
        }
        memcpy(surface->namespace_name, namespace_name, len);
        surface->namespace_name[len] = '\0';
    }

    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_size(kira_wlayer_surface_t *surface,
                                          uint32_t width,
                                          uint32_t height) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (width > (uint32_t)INT32_MAX || height > (uint32_t)INT32_MAX) {
        return KIRA_WLAYER_ERR_INVALID_SIZE;
    }
    surface->desired_w = width;
    surface->desired_h = height;
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_anchor(kira_wlayer_surface_t *surface,
                                            uint32_t anchor) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (!kira_wlayer_anchor_valid(anchor)) {
        return KIRA_WLAYER_ERR_INVALID_ANCHOR;
    }
    surface->anchor = anchor;
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_exclusive_zone(kira_wlayer_surface_t *surface,
                                                    int32_t zone) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (zone < -1) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    surface->exclusive_zone = zone;
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_margin(kira_wlayer_surface_t *surface,
                                            int32_t top,
                                            int32_t right,
                                            int32_t bottom,
                                            int32_t left) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    surface->margin.top = top;
    surface->margin.right = right;
    surface->margin.bottom = bottom;
    surface->margin.left = left;
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_keyboard_interactivity(kira_wlayer_surface_t *surface,
                                                            kira_wlayer_kbd_t mode) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (!kira_wlayer_kbd_valid(mode)) {
        return KIRA_WLAYER_ERR_INVALID_KBD;
    }
    surface->keyboard_interactivity = mode;
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_layer(kira_wlayer_surface_t *surface,
                                           kira_wlayer_layer_t layer) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (!kira_wlayer_layer_valid(layer)) {
        return KIRA_WLAYER_ERR_INVALID_LAYER;
    }
    surface->layer = layer;
    return KIRA_WLAYER_OK;
}

kira_wlayer_status_t kira_wlayer_set_mapped(kira_wlayer_surface_t *surface,
                                            bool mapped) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    surface->mapped = mapped;
    return KIRA_WLAYER_OK;
}

kira_wlayer_edge_t kira_wlayer_exclusive_edge(uint32_t anchor) {
    const uint32_t top    = KIRA_WLAYER_ANCHOR_TOP;
    const uint32_t bottom = KIRA_WLAYER_ANCHOR_BOTTOM;
    const uint32_t left   = KIRA_WLAYER_ANCHOR_LEFT;
    const uint32_t right  = KIRA_WLAYER_ANCHOR_RIGHT;

    if (anchor == top || anchor == (top | left | right)) {
        return KIRA_WLAYER_EDGE_TOP;
    }
    if (anchor == bottom || anchor == (bottom | left | right)) {
        return KIRA_WLAYER_EDGE_BOTTOM;
    }
    if (anchor == left || anchor == (left | top | bottom)) {
        return KIRA_WLAYER_EDGE_LEFT;
    }
    if (anchor == right || anchor == (right | top | bottom)) {
        return KIRA_WLAYER_EDGE_RIGHT;
    }
    return KIRA_WLAYER_EDGE_NONE;
}

kira_wlayer_status_t kira_wlayer_validate_surface(const kira_wlayer_surface_t *surface) {
    if (!surface) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (!kira_wlayer_layer_valid(surface->layer)) {
        return KIRA_WLAYER_ERR_INVALID_LAYER;
    }
    if (!kira_wlayer_anchor_valid(surface->anchor)) {
        return KIRA_WLAYER_ERR_INVALID_ANCHOR;
    }
    if (!kira_wlayer_kbd_valid(surface->keyboard_interactivity)) {
        return KIRA_WLAYER_ERR_INVALID_KBD;
    }
    if (surface->exclusive_zone < -1) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (surface->desired_w > (uint32_t)INT32_MAX ||
        surface->desired_h > (uint32_t)INT32_MAX) {
        return KIRA_WLAYER_ERR_INVALID_SIZE;
    }
    if (surface->mapped) {
        const uint32_t both_h = KIRA_WLAYER_ANCHOR_HORIZONTAL;
        const uint32_t both_v = KIRA_WLAYER_ANCHOR_VERTICAL;
        if (surface->desired_w == 0U && (surface->anchor & both_h) != both_h) {
            return KIRA_WLAYER_ERR_INVALID_SIZE;
        }
        if (surface->desired_h == 0U && (surface->anchor & both_v) != both_v) {
            return KIRA_WLAYER_ERR_INVALID_SIZE;
        }
    }
    return KIRA_WLAYER_OK;
}

static void kira_wlayer_apply_exclusive(kira_wlayer_rect_t *usable,
                                        uint32_t anchor,
                                        int32_t exclusive_zone,
                                        const kira_wlayer_margin_t *margin) {
    if (exclusive_zone <= 0) {
        return;
    }

    kira_wlayer_edge_t edge = kira_wlayer_exclusive_edge(anchor);
    int64_t reserve = 0;

    switch (edge) {
        case KIRA_WLAYER_EDGE_TOP:
            reserve = (int64_t)exclusive_zone + (int64_t)margin->top;
            if (reserve > 0) {
                if (reserve > (int64_t)usable->h) {
                    reserve = (int64_t)usable->h;
                }
                usable->y = kira_wlayer_clamp_i64_to_i32((int64_t)usable->y + reserve);
                usable->h = kira_wlayer_clamp_i64_to_i32((int64_t)usable->h - reserve);
            }
            break;

        case KIRA_WLAYER_EDGE_BOTTOM:
            reserve = (int64_t)exclusive_zone + (int64_t)margin->bottom;
            if (reserve > 0) {
                if (reserve > (int64_t)usable->h) {
                    reserve = (int64_t)usable->h;
                }
                usable->h = kira_wlayer_clamp_i64_to_i32((int64_t)usable->h - reserve);
            }
            break;

        case KIRA_WLAYER_EDGE_LEFT:
            reserve = (int64_t)exclusive_zone + (int64_t)margin->left;
            if (reserve > 0) {
                if (reserve > (int64_t)usable->w) {
                    reserve = (int64_t)usable->w;
                }
                usable->x = kira_wlayer_clamp_i64_to_i32((int64_t)usable->x + reserve);
                usable->w = kira_wlayer_clamp_i64_to_i32((int64_t)usable->w - reserve);
            }
            break;

        case KIRA_WLAYER_EDGE_RIGHT:
            reserve = (int64_t)exclusive_zone + (int64_t)margin->right;
            if (reserve > 0) {
                if (reserve > (int64_t)usable->w) {
                    reserve = (int64_t)usable->w;
                }
                usable->w = kira_wlayer_clamp_i64_to_i32((int64_t)usable->w - reserve);
            }
            break;

        case KIRA_WLAYER_EDGE_NONE:
        default:
            break;
    }
}

static kira_wlayer_rect_t kira_wlayer_compute_box(const kira_wlayer_surface_t *s,
                                                  const kira_wlayer_rect_t *bounds) {
    const uint32_t both_h = KIRA_WLAYER_ANCHOR_HORIZONTAL;
    const uint32_t both_v = KIRA_WLAYER_ANCHOR_VERTICAL;

    int64_t bx = bounds->x;
    int64_t by = bounds->y;
    int64_t bw = bounds->w;
    int64_t bh = bounds->h;

    int64_t x = bx;
    int64_t y = by;
    int64_t w = (int64_t)s->desired_w;
    int64_t h = (int64_t)s->desired_h;

    /* Horizontal placement and stretching */
    if (w == 0) {
        x = bx + (int64_t)s->margin.left;
        w = bw - ((int64_t)s->margin.left + (int64_t)s->margin.right);
    } else if ((s->anchor & both_h) == both_h) {
        x = bx + ((bw - w) / 2);
    } else if ((s->anchor & KIRA_WLAYER_ANCHOR_LEFT) != 0U) {
        x = bx + (int64_t)s->margin.left;
    } else if ((s->anchor & KIRA_WLAYER_ANCHOR_RIGHT) != 0U) {
        x = bx + (bw - w) - (int64_t)s->margin.right;
    } else {
        x = bx + ((bw - w) / 2);
    }

    /* Vertical placement and stretching */
    if (h == 0) {
        y = by + (int64_t)s->margin.top;
        h = bh - ((int64_t)s->margin.top + (int64_t)s->margin.bottom);
    } else if ((s->anchor & both_v) == both_v) {
        y = by + ((bh - h) / 2);
    } else if ((s->anchor & KIRA_WLAYER_ANCHOR_TOP) != 0U) {
        y = by + (int64_t)s->margin.top;
    } else if ((s->anchor & KIRA_WLAYER_ANCHOR_BOTTOM) != 0U) {
        y = by + (bh - h) - (int64_t)s->margin.bottom;
    } else {
        y = by + ((bh - h) / 2);
    }

    if (w < 0) {
        w = 0;
    }
    if (h < 0) {
        h = 0;
    }

    kira_wlayer_rect_t out;
    out.x = kira_wlayer_clamp_i64_to_i32(x);
    out.y = kira_wlayer_clamp_i64_to_i32(y);
    out.w = kira_wlayer_clamp_i64_to_i32(w);
    out.h = kira_wlayer_clamp_i64_to_i32(h);
    return out;
}

static void kira_wlayer_commit_geometry(kira_wlayer_surface_t *s,
                                        const kira_wlayer_rect_t *box) {
    bool changed = (s->configure_serial == 0U) ||
                   (s->geometry.x != box->x) ||
                   (s->geometry.y != box->y) ||
                   (s->geometry.w != box->w) ||
                   (s->geometry.h != box->h);
    s->geometry = *box;
    if (changed) {
        s->configure_serial++;
    }
}

kira_wlayer_status_t kira_wlayer_arrange(int32_t output_w,
                                         int32_t output_h,
                                         kira_wlayer_surface_t *surfaces,
                                         size_t count,
                                         kira_wlayer_rect_t *out_workarea) {
    if (!out_workarea) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }
    if (output_w <= 0 || output_h <= 0) {
        return KIRA_WLAYER_ERR_INVALID_SIZE;
    }
    if (count > 0U && !surfaces) {
        return KIRA_WLAYER_ERR_INVALID_ARG;
    }

    /* Validate all surfaces before mutating any state */
    for (size_t i = 0U; i < count; i++) {
        kira_wlayer_status_t st = kira_wlayer_validate_surface(&surfaces[i]);
        if (st != KIRA_WLAYER_OK) {
            return st;
        }
    }

    const kira_wlayer_rect_t full_area = { 0, 0, output_w, output_h };

    /*
     * RFC-W19-T2 Session-Lock Exclusivity:
     * While session_locked == true, suppress all non-lock surfaces and desktop
     * workarea; arrange ONLY lock_surface_id against the full output area.
     */
    if (g_session_lock.session_locked) {
        for (size_t i = 0U; i < count; i++) {
            kira_wlayer_surface_t *s = &surfaces[i];
            if (s->mapped && s->id == g_session_lock.lock_surface_id) {
                kira_wlayer_rect_t box = kira_wlayer_compute_box(s, &full_area);
                kira_wlayer_commit_geometry(s, &box);
            } else {
                s->geometry.x = 0;
                s->geometry.y = 0;
                s->geometry.w = 0;
                s->geometry.h = 0;
            }
        }
        out_workarea->x = 0;
        out_workarea->y = 0;
        out_workarea->w = 0;
        out_workarea->h = 0;
        return KIRA_WLAYER_OK;
    }

    kira_wlayer_rect_t usable_area = full_area;

    /* Zero out unmapped surfaces */
    for (size_t i = 0U; i < count; i++) {
        if (!surfaces[i].mapped) {
            surfaces[i].geometry.x = 0;
            surfaces[i].geometry.y = 0;
            surfaces[i].geometry.w = 0;
            surfaces[i].geometry.h = 0;
        }
    }

    /*
     * Layer priority order for exclusive-zone reservation:
     * OVERLAY -> TOP -> BOTTOM -> BACKGROUND
     */
    static const kira_wlayer_layer_t layer_order[KIRA_WLAYER_LAYER_COUNT] = {
        KIRA_WLAYER_LAYER_OVERLAY,
        KIRA_WLAYER_LAYER_TOP,
        KIRA_WLAYER_LAYER_BOTTOM,
        KIRA_WLAYER_LAYER_BACKGROUND
    };

    /* Pass 1: Arrange exclusive surfaces (exclusive_zone > 0) and shrink usable_area */
    for (size_t li = 0U; li < KIRA_WLAYER_LAYER_COUNT; li++) {
        kira_wlayer_layer_t target_layer = layer_order[li];
        for (size_t i = 0U; i < count; i++) {
            kira_wlayer_surface_t *s = &surfaces[i];
            if (!s->mapped || s->layer != target_layer || s->exclusive_zone <= 0) {
                continue;
            }
            kira_wlayer_rect_t box = kira_wlayer_compute_box(s, &usable_area);
            kira_wlayer_commit_geometry(s, &box);
            kira_wlayer_apply_exclusive(&usable_area,
                                        s->anchor,
                                        s->exclusive_zone,
                                        &s->margin);
        }
    }

    /* Pass 2: Arrange non-exclusive surfaces (exclusive_zone == 0 or -1) */
    for (size_t li = 0U; li < KIRA_WLAYER_LAYER_COUNT; li++) {
        kira_wlayer_layer_t target_layer = layer_order[li];
        for (size_t i = 0U; i < count; i++) {
            kira_wlayer_surface_t *s = &surfaces[i];
            if (!s->mapped || s->layer != target_layer || s->exclusive_zone > 0) {
                continue;
            }
            const kira_wlayer_rect_t *bounds =
                (s->exclusive_zone == -1) ? &full_area : &usable_area;
            kira_wlayer_rect_t box = kira_wlayer_compute_box(s, bounds);
            kira_wlayer_commit_geometry(s, &box);
        }
    }

    *out_workarea = usable_area;
    return KIRA_WLAYER_OK;
}

const kira_wlayer_surface_t *kira_wlayer_select_exclusive_kbd(const kira_wlayer_surface_t *surfaces,
                                                              size_t count) {
    if (!surfaces || count == 0U) {
        return NULL;
    }

    /*
     * RFC-W19-T2 Session-Lock Exclusivity:
     * While session_locked == true, ONLY lock_surface_id may receive keyboard
     * input (fail-closed to NULL if absent or unmapped).
     */
    if (g_session_lock.session_locked) {
        for (size_t i = count; i > 0U; i--) {
            const kira_wlayer_surface_t *s = &surfaces[i - 1U];
            if (s->mapped && s->id == g_session_lock.lock_surface_id) {
                return s;
            }
        }
        return NULL;
    }

    /*
     * Per zwlr_layer_shell_v1, EXCLUSIVE keyboard interactivity is honored
     * only for OVERLAY and TOP layers, with OVERLAY taking precedence over TOP.
     * Within the same layer, the last-mapped (topmost) surface wins.
     */
    static const kira_wlayer_layer_t kbd_layers[2] = {
        KIRA_WLAYER_LAYER_OVERLAY,
        KIRA_WLAYER_LAYER_TOP
    };

    for (size_t li = 0U; li < 2U; li++) {
        kira_wlayer_layer_t target = kbd_layers[li];
        for (size_t i = count; i > 0U; i--) {
            const kira_wlayer_surface_t *s = &surfaces[i - 1U];
            if (s->mapped &&
                s->layer == target &&
                s->keyboard_interactivity == KIRA_WLAYER_KBD_EXCLUSIVE) {
                return s;
            }
        }
    }
    return NULL;
}

const kira_wlayer_surface_t *kira_wlayer_hit_test(const kira_wlayer_surface_t *surfaces,
                                                  size_t count,
                                                  int32_t px,
                                                  int32_t py) {
    if (!surfaces || count == 0U) {
        return NULL;
    }

    /*
     * RFC-W19-T2 Session-Lock Exclusivity:
     * While session_locked == true, ONLY lock_surface_id may receive pointer
     * hit-test matches; all other surfaces are suppressed.
     */
    if (g_session_lock.session_locked) {
        for (size_t i = count; i > 0U; i--) {
            const kira_wlayer_surface_t *s = &surfaces[i - 1U];
            if (!s->mapped || s->id != g_session_lock.lock_surface_id) {
                continue;
            }
            if (s->geometry.w <= 0 || s->geometry.h <= 0) {
                continue;
            }
            int64_t x0 = s->geometry.x;
            int64_t y0 = s->geometry.y;
            int64_t x1 = x0 + (int64_t)s->geometry.w;
            int64_t y1 = y0 + (int64_t)s->geometry.h;
            if ((int64_t)px >= x0 && (int64_t)px < x1 &&
                (int64_t)py >= y0 && (int64_t)py < y1) {
                return s;
            }
        }
        return NULL;
    }

    static const kira_wlayer_layer_t hit_order[KIRA_WLAYER_LAYER_COUNT] = {
        KIRA_WLAYER_LAYER_OVERLAY,
        KIRA_WLAYER_LAYER_TOP,
        KIRA_WLAYER_LAYER_BOTTOM,
        KIRA_WLAYER_LAYER_BACKGROUND
    };

    for (size_t li = 0U; li < KIRA_WLAYER_LAYER_COUNT; li++) {
        kira_wlayer_layer_t target = hit_order[li];
        for (size_t i = count; i > 0U; i--) {
            const kira_wlayer_surface_t *s = &surfaces[i - 1U];
            if (!s->mapped || s->layer != target) {
                continue;
            }
            if (s->geometry.w <= 0 || s->geometry.h <= 0) {
                continue;
            }
            int64_t x0 = s->geometry.x;
            int64_t y0 = s->geometry.y;
            int64_t x1 = x0 + (int64_t)s->geometry.w;
            int64_t y1 = y0 + (int64_t)s->geometry.h;
            if ((int64_t)px >= x0 && (int64_t)px < x1 &&
                (int64_t)py >= y0 && (int64_t)py < y1) {
                return s;
            }
        }
    }
    return NULL;
}

size_t kira_wlayer_stack_order(const kira_wlayer_surface_t *surfaces,
                               size_t count,
                               size_t *out_indices,
                               size_t max_indices) {
    if (!surfaces || !out_indices || count == 0U || max_indices == 0U) {
        return 0U;
    }

    /*
     * RFC-W19-T2 Session-Lock Exclusivity:
     * While session_locked == true, ONLY lock_surface_id renders at top
     * overlay z-order; all other layer surfaces are suppressed until unlock.
     */
    if (g_session_lock.session_locked) {
        for (size_t i = 0U; i < count; i++) {
            if (surfaces[i].mapped && surfaces[i].id == g_session_lock.lock_surface_id) {
                out_indices[0] = i;
                return 1U;
            }
        }
        return 0U;
    }

    size_t written = 0U;
    for (int layer = (int)KIRA_WLAYER_LAYER_BACKGROUND;
         layer <= (int)KIRA_WLAYER_LAYER_OVERLAY;
         layer++) {
        for (size_t i = 0U; i < count && written < max_indices; i++) {
            if (surfaces[i].mapped && (int)surfaces[i].layer == layer) {
                out_indices[written++] = i;
            }
        }
    }
    return written;
}

const char *kira_wlayer_layer_name(kira_wlayer_layer_t layer) {
    switch (layer) {
        case KIRA_WLAYER_LAYER_BACKGROUND: return "BACKGROUND";
        case KIRA_WLAYER_LAYER_BOTTOM:     return "BOTTOM";
        case KIRA_WLAYER_LAYER_TOP:        return "TOP";
        case KIRA_WLAYER_LAYER_OVERLAY:    return "OVERLAY";
        default:                           return "UNKNOWN";
    }
}

const char *kira_wlayer_kbd_name(kira_wlayer_kbd_t mode) {
    switch (mode) {
        case KIRA_WLAYER_KBD_NONE:      return "NONE";
        case KIRA_WLAYER_KBD_EXCLUSIVE: return "EXCLUSIVE";
        case KIRA_WLAYER_KBD_ON_DEMAND: return "ON_DEMAND";
        default:                        return "UNKNOWN";
    }
}

const char *kira_wlayer_edge_name(kira_wlayer_edge_t edge) {
    switch (edge) {
        case KIRA_WLAYER_EDGE_NONE:   return "NONE";
        case KIRA_WLAYER_EDGE_TOP:    return "TOP";
        case KIRA_WLAYER_EDGE_BOTTOM: return "BOTTOM";
        case KIRA_WLAYER_EDGE_LEFT:   return "LEFT";
        case KIRA_WLAYER_EDGE_RIGHT:  return "RIGHT";
        default:                      return "UNKNOWN";
    }
}

const char *kira_wlayer_status_str(kira_wlayer_status_t status) {
    switch (status) {
        case KIRA_WLAYER_OK:                 return "OK";
        case KIRA_WLAYER_ERR_INVALID_ARG:    return "INVALID_ARG";
        case KIRA_WLAYER_ERR_INVALID_SIZE:   return "INVALID_SIZE";
        case KIRA_WLAYER_ERR_INVALID_LAYER:  return "INVALID_LAYER";
        case KIRA_WLAYER_ERR_INVALID_ANCHOR: return "INVALID_ANCHOR";
        case KIRA_WLAYER_ERR_INVALID_KBD:    return "INVALID_KBD";
        default:                             return "UNKNOWN";
    }
}
