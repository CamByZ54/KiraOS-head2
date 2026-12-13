#include "kira_drm_atomic.h"

#include <string.h>

static int find_crtc_index(const kira_drma_ctx_t *ctx, uint32_t crtc_id) {
    for (size_t i = 0; i < ctx->crtc_count; ++i) {
        if (ctx->crtcs[i].crtc_id == crtc_id) {
            return (int)i;
        }
    }
    return -1;
}

static int find_conn_index(const kira_drma_ctx_t *ctx, uint32_t conn_id) {
    for (size_t i = 0; i < ctx->conn_count; ++i) {
        if (ctx->conns[i].conn_id == conn_id) {
            return (int)i;
        }
    }
    return -1;
}

static int find_plane_index(const kira_drma_ctx_t *ctx, uint32_t plane_id) {
    for (size_t i = 0; i < ctx->plane_count; ++i) {
        if (ctx->planes[i].plane_id == plane_id) {
            return (int)i;
        }
    }
    return -1;
}

static int find_fb_index(const kira_drma_ctx_t *ctx, uint32_t fb_id) {
    for (size_t i = 0; i < ctx->fb_count; ++i) {
        if (ctx->fbs[i].fb_id == fb_id) {
            return (int)i;
        }
    }
    return -1;
}

static int req_append_prop(kira_drma_req_t *req, uint32_t obj_id,
                           uint32_t prop_id, uint64_t value) {
    if (req->prop_count >= KIRA_DRMA_MAX_REQ_PROPS) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    req->props[req->prop_count].obj_id = obj_id;
    req->props[req->prop_count].prop_id = prop_id;
    req->props[req->prop_count].value = value;
    req->prop_count++;
    return KIRA_DRMA_OK;
}

static bool modes_equal(const kira_drma_mode_t *a, const kira_drma_mode_t *b) {
    return a->mode_id == b->mode_id &&
           a->hdisplay == b->hdisplay &&
           a->vdisplay == b->vdisplay &&
           a->vrefresh_mhz == b->vrefresh_mhz &&
           a->clock_khz == b->clock_khz;
}

static bool rotation_is_valid(uint32_t rot, uint32_t supported) {
    if ((rot & ~KIRA_DRMA_ROTATION_ALL) != 0u) {
        return false;
    }
    uint32_t angle = rot & KIRA_DRMA_ROTATE_MASK;
    /* Exactly one rotation angle bit must be set */
    if (angle == 0u || (angle & (angle - 1u)) != 0u) {
        return false;
    }
    return (rot & supported) == rot;
}

static int fail_commit(kira_drma_ctx_t *ctx, int err, uint32_t obj_id) {
    ctx->last_error = err;
    ctx->last_error_obj_id = obj_id;
    return err;
}

void kira_drma_ctx_init(kira_drma_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
}

int kira_drma_add_crtc(kira_drma_ctx_t *ctx, uint32_t crtc_id) {
    if (!ctx || crtc_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    if (find_crtc_index(ctx, crtc_id) >= 0) {
        return KIRA_DRMA_ERR_DUPLICATE_OBJ;
    }
    if (ctx->crtc_count >= KIRA_DRMA_MAX_CRTCS) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    kira_drma_crtc_t *c = &ctx->crtcs[ctx->crtc_count++];
    memset(c, 0, sizeof(*c));
    c->crtc_id = crtc_id;
    return KIRA_DRMA_OK;
}

int kira_drma_add_connector(kira_drma_ctx_t *ctx, uint32_t conn_id,
                            kira_drma_conn_type_t type,
                            uint32_t possible_crtcs, bool connected) {
    if (!ctx || conn_id == 0u || possible_crtcs == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    if (find_conn_index(ctx, conn_id) >= 0) {
        return KIRA_DRMA_ERR_DUPLICATE_OBJ;
    }
    if (ctx->conn_count >= KIRA_DRMA_MAX_CONNECTORS) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    kira_drma_connector_t *conn = &ctx->conns[ctx->conn_count++];
    memset(conn, 0, sizeof(*conn));
    conn->conn_id = conn_id;
    conn->type = type;
    conn->possible_crtcs = possible_crtcs;
    conn->connected = connected;
    return KIRA_DRMA_OK;
}

int kira_drma_connector_add_mode(kira_drma_ctx_t *ctx, uint32_t conn_id,
                                 const kira_drma_mode_t *mode) {
    if (!ctx || !mode || mode->hdisplay == 0u || mode->vdisplay == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    int idx = find_conn_index(ctx, conn_id);
    if (idx < 0) {
        return KIRA_DRMA_ERR_NOT_FOUND;
    }
    kira_drma_connector_t *conn = &ctx->conns[idx];
    if (conn->mode_count >= KIRA_DRMA_MAX_MODES) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    conn->modes[conn->mode_count++] = *mode;
    return KIRA_DRMA_OK;
}

int kira_drma_add_plane(kira_drma_ctx_t *ctx, uint32_t plane_id,
                        kira_drma_plane_type_t type,
                        uint32_t possible_crtcs,
                        uint32_t supported_rotations,
                        uint32_t min_zpos, uint32_t max_zpos) {
    if (!ctx || plane_id == 0u || possible_crtcs == 0u || min_zpos > max_zpos) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    if (find_plane_index(ctx, plane_id) >= 0) {
        return KIRA_DRMA_ERR_DUPLICATE_OBJ;
    }
    if (ctx->plane_count >= KIRA_DRMA_MAX_PLANES) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    if (supported_rotations == 0u) {
        supported_rotations = KIRA_DRMA_ROTATE_0;
    }
    kira_drma_plane_t *p = &ctx->planes[ctx->plane_count++];
    memset(p, 0, sizeof(*p));
    p->plane_id = plane_id;
    p->type = type;
    p->possible_crtcs = possible_crtcs;
    p->supported_rotations = supported_rotations;
    p->min_zpos = min_zpos;
    p->max_zpos = max_zpos;
    p->state.zpos = min_zpos;
    p->state.alpha = KIRA_DRMA_ALPHA_OPAQUE;
    p->state.rotation = KIRA_DRMA_ROTATE_0;
    return KIRA_DRMA_OK;
}

int kira_drma_register_fb(kira_drma_ctx_t *ctx, uint32_t fb_id,
                          uint32_t width, uint32_t height,
                          uint32_t fourcc, uint32_t pitch) {
    if (!ctx || fb_id == 0u || width == 0u || height == 0u || pitch == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    int existing = find_fb_index(ctx, fb_id);
    if (existing >= 0) {
        ctx->fbs[existing].width = width;
        ctx->fbs[existing].height = height;
        ctx->fbs[existing].fourcc = fourcc;
        ctx->fbs[existing].pitch = pitch;
        return KIRA_DRMA_OK;
    }
    if (ctx->fb_count >= KIRA_DRMA_MAX_FBS) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    kira_drma_fb_t *fb = &ctx->fbs[ctx->fb_count++];
    fb->fb_id = fb_id;
    fb->width = width;
    fb->height = height;
    fb->fourcc = fourcc;
    fb->pitch = pitch;
    return KIRA_DRMA_OK;
}

int kira_drma_set_crtc_mode(kira_drma_ctx_t *ctx, uint32_t crtc_id,
                            uint32_t conn_id, const kira_drma_mode_t *mode,
                            bool active) {
    if (!ctx || !mode || mode->hdisplay == 0u || mode->vdisplay == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    int crtc_idx = find_crtc_index(ctx, crtc_id);
    if (crtc_idx < 0) {
        return KIRA_DRMA_ERR_NOT_FOUND;
    }
    if (conn_id != 0u) {
        int conn_idx = find_conn_index(ctx, conn_id);
        if (conn_idx < 0) {
            return KIRA_DRMA_ERR_NOT_FOUND;
        }
        kira_drma_connector_t *conn = &ctx->conns[conn_idx];
        if (!conn->connected) {
            return KIRA_DRMA_ERR_DISCONNECTED;
        }
        if ((conn->possible_crtcs & (1u << (uint32_t)crtc_idx)) == 0u) {
            return KIRA_DRMA_ERR_INCOMPAT_CRTC;
        }
        conn->crtc_id = crtc_id;
    }
    ctx->crtcs[crtc_idx].mode = *mode;
    ctx->crtcs[crtc_idx].active = active;
    return KIRA_DRMA_OK;
}

int kira_drma_req_begin(kira_drma_req_t *req) {
    if (!req) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    memset(req, 0, sizeof(*req));
    req->initialized = true;
    return KIRA_DRMA_OK;
}

int kira_drma_req_set_crtc(kira_drma_req_t *req, uint32_t crtc_id,
                           bool active, const kira_drma_mode_t *mode) {
    if (!req || !req->initialized || crtc_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < req->crtc_count; ++i) {
        if (req->crtcs[i].crtc_id == crtc_id) {
            return KIRA_DRMA_ERR_DUPLICATE_OBJ;
        }
    }
    size_t needed = mode ? 2u : 1u;
    if (req->crtc_count >= KIRA_DRMA_MAX_CRTCS ||
        req->prop_count > KIRA_DRMA_MAX_REQ_PROPS ||
        needed > KIRA_DRMA_MAX_REQ_PROPS - req->prop_count) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    kira_drma_crtc_cfg_t *c = &req->crtcs[req->crtc_count++];
    memset(c, 0, sizeof(*c));
    c->crtc_id = crtc_id;
    c->active = active;
    if (mode) {
        c->has_mode = true;
        c->mode = *mode;
    }
    int rc = req_append_prop(req, crtc_id, KIRA_DRMA_PROP_ACTIVE, active ? 1u : 0u);
    if (rc != KIRA_DRMA_OK) {
        return rc;
    }
    if (mode) {
        rc = req_append_prop(req, crtc_id, KIRA_DRMA_PROP_MODE_ID, mode->mode_id);
        if (rc != KIRA_DRMA_OK) {
            return rc;
        }
    }
    return KIRA_DRMA_OK;
}

int kira_drma_req_set_connector(kira_drma_req_t *req, uint32_t conn_id,
                                uint32_t crtc_id) {
    if (!req || !req->initialized || conn_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < req->conn_count; ++i) {
        if (req->conns[i].conn_id == conn_id) {
            return KIRA_DRMA_ERR_DUPLICATE_OBJ;
        }
    }
    const size_t needed = 1u;
    if (req->conn_count >= KIRA_DRMA_MAX_CONNECTORS ||
        req->prop_count > KIRA_DRMA_MAX_REQ_PROPS ||
        needed > KIRA_DRMA_MAX_REQ_PROPS - req->prop_count) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }
    req->conns[req->conn_count].conn_id = conn_id;
    req->conns[req->conn_count].crtc_id = crtc_id;
    req->conn_count++;
    return req_append_prop(req, conn_id, KIRA_DRMA_PROP_CRTC_ID, crtc_id);
}

int kira_drma_req_add_plane(kira_drma_req_t *req,
                            const kira_drma_plane_cfg_t *cfg) {
    if (!req || !req->initialized || !cfg || cfg->plane_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < req->plane_count; ++i) {
        if (req->planes[i].plane_id == cfg->plane_id) {
            return KIRA_DRMA_ERR_DUPLICATE_OBJ;
        }
    }
    kira_drma_plane_cfg_t normalized = *cfg;
    if (normalized.rotation == 0u) {
        normalized.rotation = KIRA_DRMA_ROTATE_0;
    }

    /* Record property entries matching libdrm atomic request semantics */
    const struct {
        uint32_t prop;
        uint64_t val;
    } entries[] = {
        { KIRA_DRMA_PROP_FB_ID,    normalized.fb_id },
        { KIRA_DRMA_PROP_CRTC_ID,  normalized.crtc_id },
        { KIRA_DRMA_PROP_CRTC_X,   (uint64_t)(int64_t)normalized.crtc_x },
        { KIRA_DRMA_PROP_CRTC_Y,   (uint64_t)(int64_t)normalized.crtc_y },
        { KIRA_DRMA_PROP_CRTC_W,   normalized.crtc_w },
        { KIRA_DRMA_PROP_CRTC_H,   normalized.crtc_h },
        { KIRA_DRMA_PROP_SRC_X,    normalized.src_x },
        { KIRA_DRMA_PROP_SRC_Y,    normalized.src_y },
        { KIRA_DRMA_PROP_SRC_W,    normalized.src_w },
        { KIRA_DRMA_PROP_SRC_H,    normalized.src_h },
        { KIRA_DRMA_PROP_ZPOS,     normalized.zpos },
        { KIRA_DRMA_PROP_ALPHA,    normalized.alpha },
        { KIRA_DRMA_PROP_ROTATION, normalized.rotation }
    };
    const size_t needed = sizeof(entries) / sizeof(entries[0]);

    if (req->plane_count >= KIRA_DRMA_MAX_PLANES ||
        req->prop_count > KIRA_DRMA_MAX_REQ_PROPS ||
        needed > KIRA_DRMA_MAX_REQ_PROPS - req->prop_count) {
        return KIRA_DRMA_ERR_NO_SPACE;
    }

    req->planes[req->plane_count++] = normalized;

    for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); ++i) {
        int rc = req_append_prop(req, normalized.plane_id,
                                 entries[i].prop, entries[i].val);
        if (rc != KIRA_DRMA_OK) {
            return rc;
        }
    }
    return KIRA_DRMA_OK;
}

int kira_drma_req_disable_plane(kira_drma_req_t *req, uint32_t plane_id) {
    kira_drma_plane_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.plane_id = plane_id;
    cfg.alpha = KIRA_DRMA_ALPHA_OPAQUE;
    cfg.rotation = KIRA_DRMA_ROTATE_0;
    return kira_drma_req_add_plane(req, &cfg);
}

static int validate_scaling(const kira_drma_plane_t *plane,
                            const kira_drma_plane_state_t *st) {
    bool swap_axes = ((st->rotation & (KIRA_DRMA_ROTATE_90 | KIRA_DRMA_ROTATE_270)) != 0u);
    uint64_t eff_src_w = swap_axes ? (uint64_t)st->src_h : (uint64_t)st->src_w;
    uint64_t eff_src_h = swap_axes ? (uint64_t)st->src_w : (uint64_t)st->src_h;
    uint64_t dst_w_fp = (uint64_t)st->crtc_w << KIRA_DRMA_FP16_SHIFT;
    uint64_t dst_h_fp = (uint64_t)st->crtc_h << KIRA_DRMA_FP16_SHIFT;

    if (eff_src_w == 0u || eff_src_h == 0u || dst_w_fp == 0u || dst_h_fp == 0u) {
        return KIRA_DRMA_ERR_INVALID_SCALE;
    }

    /* Hardware cursor planes require 1:1 scaling */
    if (plane->type == KIRA_DRMA_PLANE_CURSOR) {
        if (eff_src_w != dst_w_fp || eff_src_h != dst_h_fp) {
            return KIRA_DRMA_ERR_INVALID_SCALE;
        }
        return KIRA_DRMA_OK;
    }

    /* Reject > 4x upscale or > 4x downscale on either axis */
    if (dst_w_fp > eff_src_w * KIRA_DRMA_MAX_SCALE_FACTOR ||
        eff_src_w > dst_w_fp * KIRA_DRMA_MAX_SCALE_FACTOR ||
        dst_h_fp > eff_src_h * KIRA_DRMA_MAX_SCALE_FACTOR ||
        eff_src_h > dst_h_fp * KIRA_DRMA_MAX_SCALE_FACTOR) {
        return KIRA_DRMA_ERR_INVALID_SCALE;
    }

    return KIRA_DRMA_OK;
}

static int validate_plane_on_crtc(const kira_drma_ctx_t *staged,
                                  const kira_drma_plane_t *plane) {
    const kira_drma_plane_state_t *st = &plane->state;

    /* Disabled plane */
    if (st->fb_id == 0u && st->crtc_id == 0u) {
        return KIRA_DRMA_OK;
    }
    /* Partially bound plane is invalid in KMS */
    if (st->fb_id == 0u || st->crtc_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }

    int crtc_idx = find_crtc_index(staged, st->crtc_id);
    if (crtc_idx < 0) {
        return KIRA_DRMA_ERR_NOT_FOUND;
    }
    const kira_drma_crtc_t *crtc = &staged->crtcs[crtc_idx];
    if (!crtc->active || crtc->mode.hdisplay == 0u || crtc->mode.vdisplay == 0u) {
        return KIRA_DRMA_ERR_INACTIVE_CRTC;
    }

    if ((plane->possible_crtcs & (1u << (uint32_t)crtc_idx)) == 0u) {
        return KIRA_DRMA_ERR_INCOMPAT_CRTC;
    }

    if (!rotation_is_valid(st->rotation, plane->supported_rotations)) {
        return KIRA_DRMA_ERR_UNSUPPORTED_ROT;
    }

    if (st->zpos < plane->min_zpos || st->zpos > plane->max_zpos) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }

    if (st->crtc_w == 0u || st->crtc_h == 0u || st->src_w == 0u || st->src_h == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }

    /* Validate FB source rectangle bounds when FBs are registered */
    if (staged->fb_count > 0u) {
        int fb_idx = find_fb_index(staged, st->fb_id);
        if (fb_idx < 0) {
            return KIRA_DRMA_ERR_NOT_FOUND;
        }
        const kira_drma_fb_t *fb = &staged->fbs[fb_idx];
        uint64_t fb_w_fp = (uint64_t)fb->width << KIRA_DRMA_FP16_SHIFT;
        uint64_t fb_h_fp = (uint64_t)fb->height << KIRA_DRMA_FP16_SHIFT;
        if ((uint64_t)st->src_x + (uint64_t)st->src_w > fb_w_fp ||
            (uint64_t)st->src_y + (uint64_t)st->src_h > fb_h_fp) {
            return KIRA_DRMA_ERR_FB_BOUNDS;
        }
    }

    /* Validate CRTC active mode bounds */
    int64_t mode_w = (int64_t)crtc->mode.hdisplay;
    int64_t mode_h = (int64_t)crtc->mode.vdisplay;
    int64_t x0 = (int64_t)st->crtc_x;
    int64_t y0 = (int64_t)st->crtc_y;
    int64_t x1 = x0 + (int64_t)st->crtc_w;
    int64_t y1 = y0 + (int64_t)st->crtc_h;

    if (plane->type == KIRA_DRMA_PLANE_PRIMARY) {
        /* Primary plane must stay strictly within active CRTC mode bounds */
        if (x0 < 0 || y0 < 0 || x1 > mode_w || y1 > mode_h) {
            return KIRA_DRMA_ERR_OUT_OF_BOUNDS;
        }
    } else {
        /* Overlay / Cursor planes must at least intersect the active mode */
        if (x1 <= 0 || x0 >= mode_w || y1 <= 0 || y0 >= mode_h) {
            return KIRA_DRMA_ERR_OUT_OF_BOUNDS;
        }
    }

    return validate_scaling(plane, st);
}

int kira_drma_req_commit(kira_drma_ctx_t *ctx, const kira_drma_req_t *req,
                         uint32_t flags) {
    if (!ctx || !req || !req->initialized) {
        if (ctx) {
            return fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
        }
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    if ((flags & ~KIRA_DRMA_FLAGS_MASK) != 0u) {
        return fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
    }

    /* Async page flips cannot be combined with modesets */
    if ((flags & KIRA_DRMA_PAGE_FLIP_ASYNC) != 0u &&
        (flags & KIRA_DRMA_ALLOW_MODESET) != 0u) {
        return fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
    }

    /* Stage a full copy of live state so failed or TEST_ONLY commits never mutate ctx */
    kira_drma_ctx_t staged = *ctx;
    bool crtc_touched[KIRA_DRMA_MAX_CRTCS];
    memset(crtc_touched, 0, sizeof(crtc_touched));

    /* 1. Apply staged CRTC updates */
    for (size_t i = 0; i < req->crtc_count; ++i) {
        const kira_drma_crtc_cfg_t *cfg = &req->crtcs[i];
        int crtc_idx = find_crtc_index(&staged, cfg->crtc_id);
        if (crtc_idx < 0) {
            return fail_commit(ctx, KIRA_DRMA_ERR_NOT_FOUND, cfg->crtc_id);
        }
        kira_drma_crtc_t *crtc = &staged.crtcs[crtc_idx];
        bool needs_modeset = (crtc->active != cfg->active);
        if (cfg->has_mode) {
            if (cfg->mode.hdisplay == 0u || cfg->mode.vdisplay == 0u) {
                return fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, cfg->crtc_id);
            }
            if (!modes_equal(&crtc->mode, &cfg->mode)) {
                needs_modeset = true;
            }
        }
        if (needs_modeset && (flags & KIRA_DRMA_ALLOW_MODESET) == 0u) {
            return fail_commit(ctx, KIRA_DRMA_ERR_MODESET_REQ, cfg->crtc_id);
        }
        crtc->active = cfg->active;
        if (cfg->has_mode) {
            crtc->mode = cfg->mode;
        }
        crtc_touched[crtc_idx] = true;
    }

    /* 2. Apply staged Connector updates */
    for (size_t i = 0; i < req->conn_count; ++i) {
        const kira_drma_conn_cfg_t *cfg = &req->conns[i];
        int conn_idx = find_conn_index(&staged, cfg->conn_id);
        if (conn_idx < 0) {
            return fail_commit(ctx, KIRA_DRMA_ERR_NOT_FOUND, cfg->conn_id);
        }
        kira_drma_connector_t *conn = &staged.conns[conn_idx];
        if (conn->crtc_id != cfg->crtc_id &&
            (flags & KIRA_DRMA_ALLOW_MODESET) == 0u) {
            return fail_commit(ctx, KIRA_DRMA_ERR_MODESET_REQ, cfg->conn_id);
        }
        if (cfg->crtc_id != 0u) {
            if (!conn->connected) {
                return fail_commit(ctx, KIRA_DRMA_ERR_DISCONNECTED, cfg->conn_id);
            }
            int crtc_idx = find_crtc_index(&staged, cfg->crtc_id);
            if (crtc_idx < 0) {
                return fail_commit(ctx, KIRA_DRMA_ERR_NOT_FOUND, cfg->crtc_id);
            }
            if ((conn->possible_crtcs & (1u << (uint32_t)crtc_idx)) == 0u) {
                return fail_commit(ctx, KIRA_DRMA_ERR_INCOMPAT_CRTC, cfg->conn_id);
            }
            crtc_touched[crtc_idx] = true;
        }
        conn->crtc_id = cfg->crtc_id;
    }

    /* 3. Apply staged Plane updates */
    for (size_t i = 0; i < req->plane_count; ++i) {
        const kira_drma_plane_cfg_t *cfg = &req->planes[i];
        int p_idx = find_plane_index(&staged, cfg->plane_id);
        if (p_idx < 0) {
            return fail_commit(ctx, KIRA_DRMA_ERR_NOT_FOUND, cfg->plane_id);
        }
        kira_drma_plane_t *plane = &staged.planes[p_idx];
        if (plane->state.crtc_id != 0u) {
            int old_crtc = find_crtc_index(&staged, plane->state.crtc_id);
            if (old_crtc >= 0) {
                crtc_touched[old_crtc] = true;
            }
        }
        plane->state.fb_id = cfg->fb_id;
        plane->state.crtc_id = cfg->crtc_id;
        plane->state.crtc_x = cfg->crtc_x;
        plane->state.crtc_y = cfg->crtc_y;
        plane->state.crtc_w = cfg->crtc_w;
        plane->state.crtc_h = cfg->crtc_h;
        plane->state.src_x = cfg->src_x;
        plane->state.src_y = cfg->src_y;
        plane->state.src_w = cfg->src_w;
        plane->state.src_h = cfg->src_h;
        plane->state.zpos = cfg->zpos;
        plane->state.alpha = cfg->alpha;
        plane->state.rotation = cfg->rotation;

        if (cfg->crtc_id != 0u) {
            int new_crtc = find_crtc_index(&staged, cfg->crtc_id);
            if (new_crtc >= 0) {
                crtc_touched[new_crtc] = true;
            }
        }
    }

    /* 4. Reject if a touched CRTC already has a pending non-blocking flip (non-TEST_ONLY) */
    if ((flags & KIRA_DRMA_TEST_ONLY) == 0u) {
        for (size_t c = 0; c < staged.crtc_count; ++c) {
            if (crtc_touched[c] && staged.crtcs[c].flip_pending) {
                return fail_commit(ctx, KIRA_DRMA_ERR_BUSY, staged.crtcs[c].crtc_id);
            }
        }
    }

    /* 5. Validate every plane in the staged atomic state */
    for (size_t i = 0; i < staged.plane_count; ++i) {
        int rc = validate_plane_on_crtc(&staged, &staged.planes[i]);
        if (rc != KIRA_DRMA_OK) {
            return fail_commit(ctx, rc, staged.planes[i].plane_id);
        }
    }

    /* 6. Verify unique zpos ordering across all active planes per CRTC */
    for (size_t c = 0; c < staged.crtc_count; ++c) {
        uint32_t crtc_id = staged.crtcs[c].crtc_id;
        uint32_t seen_zpos[KIRA_DRMA_MAX_PLANES];
        size_t seen_count = 0u;
        bool has_primary = false;
        uint32_t primary_zpos = 0u;

        for (size_t i = 0; i < staged.plane_count; ++i) {
            const kira_drma_plane_t *p = &staged.planes[i];
            if (p->state.fb_id == 0u || p->state.crtc_id != crtc_id) {
                continue;
            }
            /* Reject non-privacy planes attempting to claim a reserved privacy max_zpos */
            if (staged.crtcs[c].privacy_reserved &&
                p->plane_id != staged.crtcs[c].privacy_plane_id &&
                p->state.zpos == staged.crtcs[c].privacy_zpos) {
                return fail_commit(ctx, KIRA_DRMA_ERR_DUPLICATE_ZPOS, p->plane_id);
            }
            for (size_t j = 0; j < seen_count; ++j) {
                if (seen_zpos[j] == p->state.zpos) {
                    return fail_commit(ctx, KIRA_DRMA_ERR_DUPLICATE_ZPOS, p->plane_id);
                }
            }
            seen_zpos[seen_count++] = p->state.zpos;
            if (p->type == KIRA_DRMA_PLANE_PRIMARY) {
                has_primary = true;
                primary_zpos = p->state.zpos;
            }
        }

        /* Ensure cursor planes sit above primary plane when both are active */
        if (has_primary) {
            for (size_t i = 0; i < staged.plane_count; ++i) {
                const kira_drma_plane_t *p = &staged.planes[i];
                if (p->state.fb_id != 0u && p->state.crtc_id == crtc_id &&
                    p->type == KIRA_DRMA_PLANE_CURSOR &&
                    p->state.zpos <= primary_zpos) {
                    return fail_commit(ctx, KIRA_DRMA_ERR_DUPLICATE_ZPOS, p->plane_id);
                }
            }
        }
    }

    /* 7. TEST_ONLY succeeds without modifying live state */
    if ((flags & KIRA_DRMA_TEST_ONLY) != 0u) {
        ctx->test_only_count++;
        ctx->last_error = KIRA_DRMA_OK;
        ctx->last_error_obj_id = 0u;
        return KIRA_DRMA_OK;
    }

    /* 8. Atomic state swap into live context */
    for (size_t c = 0; c < staged.crtc_count; ++c) {
        if (crtc_touched[c] && staged.crtcs[c].active) {
            if ((flags & KIRA_DRMA_NONBLOCK) != 0u) {
                staged.crtcs[c].flip_pending = true;
            } else {
                staged.crtcs[c].vblank_seq++;
            }
        }
    }

    staged.commit_count++;
    if ((flags & KIRA_DRMA_NONBLOCK) != 0u) {
        staged.nonblock_count++;
    }
    staged.last_error = KIRA_DRMA_OK;
    staged.last_error_obj_id = 0u;

    *ctx = staged;
    return KIRA_DRMA_OK;
}

kira_drma_err_t kira_drma_req_commit_ex(kira_drma_ctx_t *ctx,
                                        const kira_drma_req_t *req,
                                        const kira_drma_sync_ext_t *sync,
                                        uint32_t flags) {
    if (!ctx || !req || !req->initialized) {
        if (ctx) {
            return (kira_drma_err_t)fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
        }
        return KIRA_DRMA_ERR_INVALID_ARG;
    }

    if ((flags & ~KIRA_DRMA_FLAGS_MASK) != 0u) {
        return (kira_drma_err_t)fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
    }

    /* Async page flips cannot be combined with modesets */
    if ((flags & KIRA_DRMA_PAGE_FLIP_ASYNC) != 0u &&
        (flags & KIRA_DRMA_ALLOW_MODESET) != 0u) {
        return (kira_drma_err_t)fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
    }

    if (sync && sync->in_fence_fd < -1) {
        return (kira_drma_err_t)fail_commit(ctx, KIRA_DRMA_ERR_INVALID_ARG, 0u);
    }

    int rc = kira_drma_req_commit(ctx, req, flags);
    if (rc != KIRA_DRMA_OK) {
        return (kira_drma_err_t)rc;
    }

    /* TEST_ONLY must not mutate live VRR / modifier / async state */
    if ((flags & KIRA_DRMA_TEST_ONLY) != 0u) {
        return KIRA_DRMA_OK;
    }

    if ((flags & KIRA_DRMA_PAGE_FLIP_ASYNC) != 0u) {
        ctx->async_flip_count++;
    }

    if (sync) {
        ctx->vrr_enabled = sync->vrr_enabled;
        ctx->fb_modifier = sync->fb_modifier;
        if (sync->out_fence_fd_ptr) {
            *sync->out_fence_fd_ptr = -1;
        }
    }

    return KIRA_DRMA_OK;
}

int kira_drma_finish_nonblock(kira_drma_ctx_t *ctx, uint32_t crtc_id) {
    if (!ctx || crtc_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }
    int idx = find_crtc_index(ctx, crtc_id);
    if (idx < 0) {
        return KIRA_DRMA_ERR_NOT_FOUND;
    }
    if (ctx->crtcs[idx].flip_pending) {
        ctx->crtcs[idx].flip_pending = false;
        ctx->crtcs[idx].vblank_seq++;
    }
    return KIRA_DRMA_OK;
}

const kira_drma_crtc_t *kira_drma_get_crtc(const kira_drma_ctx_t *ctx,
                                           uint32_t crtc_id) {
    if (!ctx) {
        return NULL;
    }
    int idx = find_crtc_index(ctx, crtc_id);
    return (idx >= 0) ? &ctx->crtcs[idx] : NULL;
}

const kira_drma_connector_t *kira_drma_get_connector(const kira_drma_ctx_t *ctx,
                                                     uint32_t conn_id) {
    if (!ctx) {
        return NULL;
    }
    int idx = find_conn_index(ctx, conn_id);
    return (idx >= 0) ? &ctx->conns[idx] : NULL;
}

const kira_drma_plane_t *kira_drma_get_plane(const kira_drma_ctx_t *ctx,
                                             uint32_t plane_id) {
    if (!ctx) {
        return NULL;
    }
    int idx = find_plane_index(ctx, plane_id);
    return (idx >= 0) ? &ctx->planes[idx] : NULL;
}

size_t kira_drma_get_z_ordered_planes(const kira_drma_ctx_t *ctx,
                                      uint32_t crtc_id,
                                      uint32_t *out_plane_ids,
                                      size_t max_out) {
    if (!ctx || !out_plane_ids || max_out == 0u) {
        return 0u;
    }

    struct {
        uint32_t plane_id;
        uint32_t zpos;
    } items[KIRA_DRMA_MAX_PLANES];
    size_t count = 0u;

    for (size_t i = 0; i < ctx->plane_count; ++i) {
        const kira_drma_plane_t *p = &ctx->planes[i];
        if (p->state.fb_id != 0u && p->state.crtc_id == crtc_id) {
            items[count].plane_id = p->plane_id;
            items[count].zpos = p->state.zpos;
            count++;
        }
    }

    /* Insertion sort by ascending zpos */
    for (size_t i = 1u; i < count; ++i) {
        uint32_t pid = items[i].plane_id;
        uint32_t z = items[i].zpos;
        size_t j = i;
        while (j > 0u && items[j - 1u].zpos > z) {
            items[j] = items[j - 1u];
            j--;
        }
        items[j].plane_id = pid;
        items[j].zpos = z;
    }

    size_t n = (count < max_out) ? count : max_out;
    for (size_t i = 0; i < n; ++i) {
        out_plane_ids[i] = items[i].plane_id;
    }
    return n;
}

const char *kira_drma_err_str(int err) {
    switch (err) {
        case KIRA_DRMA_OK:                  return "OK";
        case KIRA_DRMA_ERR_INVALID_ARG:     return "INVALID_ARG";
        case KIRA_DRMA_ERR_NO_SPACE:        return "NO_SPACE";
        case KIRA_DRMA_ERR_NOT_FOUND:       return "NOT_FOUND";
        case KIRA_DRMA_ERR_INACTIVE_CRTC:   return "INACTIVE_CRTC";
        case KIRA_DRMA_ERR_OUT_OF_BOUNDS:   return "OUT_OF_BOUNDS";
        case KIRA_DRMA_ERR_INVALID_SCALE:   return "INVALID_SCALE";
        case KIRA_DRMA_ERR_DUPLICATE_ZPOS:  return "DUPLICATE_ZPOS";
        case KIRA_DRMA_ERR_UNSUPPORTED_ROT: return "UNSUPPORTED_ROTATION";
        case KIRA_DRMA_ERR_INCOMPAT_CRTC:   return "INCOMPATIBLE_CRTC";
        case KIRA_DRMA_ERR_MODESET_REQ:     return "ALLOW_MODESET_REQUIRED";
        case KIRA_DRMA_ERR_BUSY:            return "CRTC_FLIP_BUSY";
        case KIRA_DRMA_ERR_FB_BOUNDS:       return "FB_SRC_OUT_OF_BOUNDS";
        case KIRA_DRMA_ERR_DISCONNECTED:    return "CONNECTOR_DISCONNECTED";
        case KIRA_DRMA_ERR_DUPLICATE_OBJ:   return "DUPLICATE_OBJECT";
        default:                            return "UNKNOWN_ERROR";
    }
}

int kira_drma_reserve_privacy_plane(kira_drma_ctx_t *ctx, uint32_t crtc_id,
                                    kira_drma_privacy_dot_t *dot) {
    if (!ctx || !dot || crtc_id == 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }

    int crtc_idx = find_crtc_index(ctx, crtc_id);
    if (crtc_idx < 0) {
        return KIRA_DRMA_ERR_NOT_FOUND;
    }

    memset(dot, 0, sizeof(*dot));
    dot->crtc_id = crtc_id;
    dot->timeout_ms = KIRA_DRMA_PRIV_DEFAULT_TIMEOUT_MS;

    /* Idempotent if this CRTC already has a reserved privacy plane */
    if (ctx->crtcs[crtc_idx].privacy_reserved) {
        dot->plane_id = ctx->crtcs[crtc_idx].privacy_plane_id;
        dot->max_zpos = ctx->crtcs[crtc_idx].privacy_zpos;
        dot->reserved = true;
        dot->fallback_top_layer = false;
        return KIRA_DRMA_OK;
    }

    uint32_t crtc_bit = 1u << (uint32_t)crtc_idx;
    int best_idx = -1;
    uint32_t best_max_zpos = 0u;

    for (size_t i = 0; i < ctx->plane_count; ++i) {
        const kira_drma_plane_t *p = &ctx->planes[i];
        if (p->type != KIRA_DRMA_PLANE_OVERLAY) {
            continue;
        }
        if ((p->possible_crtcs & crtc_bit) == 0u) {
            continue;
        }
        if (p->privacy_reserved) {
            continue;
        }
        if (p->state.fb_id != 0u && p->state.crtc_id != crtc_id) {
            continue;
        }
        if (best_idx < 0 || p->max_zpos > best_max_zpos) {
            best_idx = (int)i;
            best_max_zpos = p->max_zpos;
        }
    }

    if (best_idx < 0) {
        dot->reserved = false;
        dot->fallback_top_layer = true;
        return KIRA_DRMA_OK;
    }

    kira_drma_plane_t *chosen = &ctx->planes[best_idx];
    chosen->privacy_reserved = true;
    chosen->privacy_crtc_id = crtc_id;

    ctx->crtcs[crtc_idx].privacy_reserved = true;
    ctx->crtcs[crtc_idx].privacy_plane_id = chosen->plane_id;
    ctx->crtcs[crtc_idx].privacy_zpos = chosen->max_zpos;

    dot->plane_id = chosen->plane_id;
    dot->max_zpos = chosen->max_zpos;
    dot->reserved = true;
    dot->fallback_top_layer = false;
    return KIRA_DRMA_OK;
}

uint32_t kira_drma_privacy_resolve_color(uint32_t active_mask) {
    if ((active_mask & (uint32_t)KIRA_DRMA_PRIV_CAMERA) != 0u) {
        return KIRA_DRMA_PRIV_COLOR_CAMERA;
    }
    if ((active_mask & (uint32_t)KIRA_DRMA_PRIV_MIC) != 0u) {
        return KIRA_DRMA_PRIV_COLOR_MIC;
    }
    if ((active_mask & (uint32_t)KIRA_DRMA_PRIV_SYS_AUDIO) != 0u) {
        return KIRA_DRMA_PRIV_COLOR_SYS_AUDIO;
    }
    return KIRA_DRMA_PRIV_COLOR_NONE;
}

int kira_drma_privacy_commit(kira_drma_ctx_t *ctx,
                             kira_drma_privacy_dot_t *dot,
                             uint32_t src_mask,
                             uint32_t elapsed_ms) {
    const uint32_t valid_mask = (uint32_t)KIRA_DRMA_PRIV_SYS_AUDIO |
                                (uint32_t)KIRA_DRMA_PRIV_MIC |
                                (uint32_t)KIRA_DRMA_PRIV_CAMERA;

    if (!ctx || !dot || dot->crtc_id == 0u || (src_mask & ~valid_mask) != 0u) {
        return KIRA_DRMA_ERR_INVALID_ARG;
    }

    if (find_crtc_index(ctx, dot->crtc_id) < 0) {
        return KIRA_DRMA_ERR_NOT_FOUND;
    }

    if (dot->reserved) {
        if (dot->plane_id == 0u || find_plane_index(ctx, dot->plane_id) < 0) {
            return KIRA_DRMA_ERR_NOT_FOUND;
        }
    } else {
        dot->fallback_top_layer = true;
    }

    uint32_t limit_ms = (dot->timeout_ms > 0u)
                            ? dot->timeout_ms
                            : KIRA_DRMA_PRIV_DEFAULT_TIMEOUT_MS;
    if (elapsed_ms > limit_ms) {
        dot->fallback_top_layer = true;
    }

    dot->active_mask = src_mask;
    dot->commit_seq++;
    return KIRA_DRMA_OK;
}
