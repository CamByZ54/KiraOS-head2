#include "kira_folio_pin.h"

#include <stddef.h>

static int folio_work_area_valid(int32_t work_x,
                                 int32_t work_y,
                                 int32_t work_w,
                                 int32_t work_h) {
    if (work_w <= 0 || work_h <= 0) {
        return 0;
    }
    int64_t wx1 = (int64_t)work_x + (int64_t)work_w;
    int64_t wy1 = (int64_t)work_y + (int64_t)work_h;
    if (wx1 > (int64_t)INT32_MAX || wy1 > (int64_t)INT32_MAX) {
        return 0;
    }
    return 1;
}

static int folio_surface_covers(const kira_folio_surface_t *occluder,
                                const kira_folio_surface_t *target) {
    if (occluder->opaque == 0u || occluder->z_order <= target->z_order) {
        return 0;
    }
    if (occluder->w <= 0 || occluder->h <= 0 ||
        target->w <= 0 || target->h <= 0) {
        return 0;
    }

    int64_t ox0 = (int64_t)occluder->x;
    int64_t oy0 = (int64_t)occluder->y;
    int64_t ox1 = ox0 + (int64_t)occluder->w;
    int64_t oy1 = oy0 + (int64_t)occluder->h;

    int64_t tx0 = (int64_t)target->x;
    int64_t ty0 = (int64_t)target->y;
    int64_t tx1 = tx0 + (int64_t)target->w;
    int64_t ty1 = ty0 + (int64_t)target->h;

    return (ox0 <= tx0 && oy0 <= ty0 && ox1 >= tx1 && oy1 >= ty1) ? 1 : 0;
}

int kira_folio_init(kira_folio_ctx_t *ctx,
                    int32_t work_x,
                    int32_t work_y,
                    int32_t work_w,
                    int32_t work_h) {
    if (ctx == NULL || !folio_work_area_valid(work_x, work_y, work_w, work_h)) {
        return -1;
    }
    *ctx = (kira_folio_ctx_t){0};
    ctx->work_x = work_x;
    ctx->work_y = work_y;
    ctx->work_w = work_w;
    ctx->work_h = work_h;
    return 0;
}

int kira_folio_pin_surface(kira_folio_ctx_t *ctx,
                           uint32_t id,
                           int32_t x,
                           int32_t y,
                           int32_t w,
                           int32_t h,
                           uint16_t z_order,
                           uint8_t opaque) {
    if (ctx == NULL || w <= 0 || h <= 0) {
        return -1;
    }
    if (!folio_work_area_valid(ctx->work_x, ctx->work_y,
                               ctx->work_w, ctx->work_h)) {
        return -1;
    }
    if (ctx->count > KIRA_FOLIO_MAX_SURFACES) {
        return -1;
    }

    int64_t wx0 = (int64_t)ctx->work_x;
    int64_t wy0 = (int64_t)ctx->work_y;
    int64_t wx1 = wx0 + (int64_t)ctx->work_w;
    int64_t wy1 = wy0 + (int64_t)ctx->work_h;

    int64_t cw = (int64_t)w > (int64_t)ctx->work_w ? (int64_t)ctx->work_w : (int64_t)w;
    int64_t ch = (int64_t)h > (int64_t)ctx->work_h ? (int64_t)ctx->work_h : (int64_t)h;

    int64_t cx = (int64_t)x;
    int64_t cy = (int64_t)y;

    if (cx < wx0) {
        cx = wx0;
    }
    if (cy < wy0) {
        cy = wy0;
    }
    if (cx > wx1 - cw) {
        cx = wx1 - cw;
    }
    if (cy > wy1 - ch) {
        cy = wy1 - ch;
    }

    kira_folio_surface_t entry;
    entry.id = id;
    entry.x = (int32_t)cx;
    entry.y = (int32_t)cy;
    entry.w = (int32_t)cw;
    entry.h = (int32_t)ch;
    entry.z_order = z_order;
    entry.pinned = 1u;
    entry.opaque = opaque != 0u ? 1u : 0u;
    entry.visible = 1u;
    entry._pad = 0u;

    for (uint32_t i = 0u; i < ctx->count; ++i) {
        if (ctx->surfaces[i].id == id) {
            ctx->surfaces[i] = entry;
            return 0;
        }
    }

    if (ctx->count >= KIRA_FOLIO_MAX_SURFACES) {
        return -2;
    }

    ctx->surfaces[ctx->count] = entry;
    ctx->count += 1u;
    return 0;
}

uint32_t kira_folio_cull_occluded(kira_folio_ctx_t *ctx) {
    if (ctx == NULL) {
        return 0u;
    }

    uint32_t n = ctx->count;
    if (n > KIRA_FOLIO_MAX_SURFACES) {
        n = KIRA_FOLIO_MAX_SURFACES;
    }

    uint32_t visible_count = 0u;
    for (uint32_t i = 0u; i < n; ++i) {
        kira_folio_surface_t *target = &ctx->surfaces[i];
        if (target->w <= 0 || target->h <= 0) {
            target->visible = 0u;
            continue;
        }

        int occluded = 0;
        for (uint32_t j = 0u; j < n; ++j) {
            if (j == i) {
                continue;
            }
            if (folio_surface_covers(&ctx->surfaces[j], target)) {
                occluded = 1;
                break;
            }
        }

        target->visible = occluded ? 0u : 1u;
        if (target->visible != 0u) {
            visible_count += 1u;
        }
    }

    return visible_count;
}

int kira_folio_selftest(void) {
    kira_folio_ctx_t ctx;

    /* 1. Null and invalid argument checks */
    if (kira_folio_init(NULL, 0, 32, 1920, 984) == 0) {
        return -1;
    }
    if (kira_folio_init(&ctx, 0, 32, 0, 984) == 0) {
        return -2;
    }
    if (kira_folio_init(&ctx, 0, 32, 1920, -10) == 0) {
        return -3;
    }
    if (kira_folio_init(&ctx, INT32_MAX, 0, 100, 100) == 0) {
        return -4;
    }
    if (kira_folio_pin_surface(NULL, 1u, 0, 0, 100, 100, 1u, 1u) == 0) {
        return -5;
    }
    if (kira_folio_cull_occluded(NULL) != 0u) {
        return -6;
    }

    /* 2. Valid work area: 1920x1080 display with 32px top bar and 64px dock */
    if (kira_folio_init(&ctx, 0, 32, 1920, 984) != 0) {
        return -7;
    }
    if (kira_folio_pin_surface(&ctx, 1u, 100, 100, 0, 100, 1u, 1u) == 0 ||
        kira_folio_pin_surface(&ctx, 1u, 100, 100, 100, -5, 1u, 1u) == 0) {
        return -8;
    }

    /* 3. Clamping inside work area (top bar, dock, overflow bounds) */
    if (kira_folio_pin_surface(&ctx, 1u, -200, 0, 400, 300, 1u, 1u) != 0) {
        return -9;
    }
    if (ctx.surfaces[0].x != 0 || ctx.surfaces[0].y != 32 ||
        ctx.surfaces[0].w != 400 || ctx.surfaces[0].h != 300 ||
        ctx.surfaces[0].pinned != 1u || ctx.surfaces[0].visible != 1u) {
        return -10;
    }

    /* Dock and right-edge overflow clamping */
    if (kira_folio_pin_surface(&ctx, 2u, INT32_MAX, INT32_MAX,
                               500, 200, 2u, 1u) != 0) {
        return -11;
    }
    if (ctx.surfaces[1].x != 1420 || ctx.surfaces[1].y != 816 ||
        ctx.surfaces[1].w != 500 || ctx.surfaces[1].h != 200) {
        return -12;
    }

    /* Oversized window + INT32_MIN coordinates clamping */
    if (kira_folio_pin_surface(&ctx, 3u, INT32_MIN, INT32_MIN,
                               INT32_MAX, INT32_MAX, 3u, 0u) != 0) {
        return -13;
    }
    if (ctx.surfaces[2].x != 0 || ctx.surfaces[2].y != 32 ||
        ctx.surfaces[2].w != 1920 || ctx.surfaces[2].h != 984 ||
        ctx.surfaces[2].opaque != 0u) {
        return -14;
    }

    /* 4. Duplicate ID update (must not increase count) */
    if (kira_folio_pin_surface(&ctx, 1u, 100, 100, 400, 300, 5u, 1u) != 0) {
        return -15;
    }
    if (ctx.count != 3u || ctx.surfaces[0].x != 100 ||
        ctx.surfaces[0].y != 100 || ctx.surfaces[0].z_order != 5u) {
        return -16;
    }

    /* 5. Z-order occlusion culling */
    /* Surface 3 is full-screen z=3, opaque=0 -> must NOT occlude anything */
    if (kira_folio_cull_occluded(&ctx) != 3u) {
        return -17;
    }

    /* Promote surface 3 to z=10, still transparent -> still must NOT occlude */
    if (kira_folio_pin_surface(&ctx, 3u, 0, 32, 1920, 984, 10u, 0u) != 0) {
        return -18;
    }
    if (kira_folio_cull_occluded(&ctx) != 3u) {
        return -19;
    }

    /* Make surface 3 opaque at z=10 -> completely covers surfaces 1 (z=5) & 2 (z=2) */
    if (kira_folio_pin_surface(&ctx, 3u, 0, 32, 1920, 984, 10u, 1u) != 0) {
        return -20;
    }
    if (kira_folio_cull_occluded(&ctx) != 1u ||
        ctx.surfaces[0].visible != 0u ||
        ctx.surfaces[1].visible != 0u ||
        ctx.surfaces[2].visible != 1u) {
        return -21;
    }

    /* Lower surface 3 to z=4 -> covers surface 2 (z=2), not surface 1 (z=5) */
    if (kira_folio_pin_surface(&ctx, 3u, 0, 32, 1920, 984, 4u, 1u) != 0) {
        return -22;
    }
    if (kira_folio_cull_occluded(&ctx) != 2u ||
        ctx.surfaces[0].visible != 1u ||
        ctx.surfaces[1].visible != 0u ||
        ctx.surfaces[2].visible != 1u) {
        return -23;
    }

    /* 6. Capacity bounds (fill to KIRA_FOLIO_MAX_SURFACES, reject overflow, allow update) */
    if (kira_folio_init(&ctx, 0, 32, 1920, 984) != 0) {
        return -24;
    }
    for (uint32_t i = 0u; i < KIRA_FOLIO_MAX_SURFACES; ++i) {
        if (kira_folio_pin_surface(&ctx, 100u + i,
                                   (int32_t)(i * 10u), 32,
                                   100, 100, (uint16_t)i, 1u) != 0) {
            return -25;
        }
    }
    if (ctx.count != KIRA_FOLIO_MAX_SURFACES) {
        return -26;
    }
    /* 17th distinct surface must fail */
    if (kira_folio_pin_surface(&ctx, 999u, 0, 32, 100, 100, 20u, 1u) == 0) {
        return -27;
    }
    if (ctx.count != KIRA_FOLIO_MAX_SURFACES) {
        return -28;
    }
    /* Updating an existing surface at full capacity must succeed */
    if (kira_folio_pin_surface(&ctx, 100u, 50, 50, 120, 120, 1u, 1u) != 0 ||
        ctx.count != KIRA_FOLIO_MAX_SURFACES ||
        ctx.surfaces[0].x != 50 || ctx.surfaces[0].w != 120) {
        return -29;
    }

    return 0;
}
