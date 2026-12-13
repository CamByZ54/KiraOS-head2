#include "kira_clip_damage.h"

#define KIRA_CD_WORK_CAP (KIRA_CD_MAX_RECTS * 4U)

static bool cd_clamp_rect(kira_cd_rect_t r,
                          int32_t viewport_w,
                          int32_t viewport_h,
                          kira_cd_rect_t *out) {
    if (viewport_w <= 0 || viewport_h <= 0 || r.w <= 0 || r.h <= 0) {
        return false;
    }
    int64_t x0 = (int64_t)r.x;
    int64_t y0 = (int64_t)r.y;
    int64_t x1 = x0 + (int64_t)r.w;
    int64_t y1 = y0 + (int64_t)r.h;

    if (x0 < 0) {
        x0 = 0;
    }
    if (y0 < 0) {
        y0 = 0;
    }
    if (x1 > (int64_t)viewport_w) {
        x1 = (int64_t)viewport_w;
    }
    if (y1 > (int64_t)viewport_h) {
        y1 = (int64_t)viewport_h;
    }
    if (x1 <= x0 || y1 <= y0) {
        return false;
    }

    out->x = (int32_t)x0;
    out->y = (int32_t)y0;
    out->w = (int32_t)(x1 - x0);
    out->h = (int32_t)(y1 - y0);
    return true;
}

static uint64_t cd_rect_area(kira_cd_rect_t r) {
    if (r.w <= 0 || r.h <= 0) {
        return 0u;
    }
    return (uint64_t)r.w * (uint64_t)r.h;
}

static bool cd_rects_overlap(kira_cd_rect_t a, kira_cd_rect_t b) {
    int64_t ax0 = (int64_t)a.x;
    int64_t ay0 = (int64_t)a.y;
    int64_t ax1 = ax0 + (int64_t)a.w;
    int64_t ay1 = ay0 + (int64_t)a.h;

    int64_t bx0 = (int64_t)b.x;
    int64_t by0 = (int64_t)b.y;
    int64_t bx1 = bx0 + (int64_t)b.w;
    int64_t by1 = by0 + (int64_t)b.h;

    return ax0 < bx1 && bx0 < ax1 && ay0 < by1 && by0 < ay1;
}

static bool cd_rects_exact_adjacent(kira_cd_rect_t a, kira_cd_rect_t b) {
    int64_t ax0 = (int64_t)a.x;
    int64_t ay0 = (int64_t)a.y;
    int64_t ax1 = ax0 + (int64_t)a.w;
    int64_t ay1 = ay0 + (int64_t)a.h;

    int64_t bx0 = (int64_t)b.x;
    int64_t by0 = (int64_t)b.y;
    int64_t bx1 = bx0 + (int64_t)b.w;
    int64_t by1 = by0 + (int64_t)b.h;

    if (a.y == b.y && a.h == b.h && (ax1 == bx0 || bx1 == ax0)) {
        return true;
    }
    if (a.x == b.x && a.w == b.w && (ay1 == by0 || by1 == ay0)) {
        return true;
    }
    return false;
}

static kira_cd_rect_t cd_rect_union(kira_cd_rect_t a, kira_cd_rect_t b) {
    int64_t ax0 = (int64_t)a.x;
    int64_t ay0 = (int64_t)a.y;
    int64_t ax1 = ax0 + (int64_t)a.w;
    int64_t ay1 = ay0 + (int64_t)a.h;

    int64_t bx0 = (int64_t)b.x;
    int64_t by0 = (int64_t)b.y;
    int64_t bx1 = bx0 + (int64_t)b.w;
    int64_t by1 = by0 + (int64_t)b.h;

    int64_t x0 = ax0 < bx0 ? ax0 : bx0;
    int64_t y0 = ay0 < by0 ? ay0 : by0;
    int64_t x1 = ax1 > bx1 ? ax1 : bx1;
    int64_t y1 = ay1 > by1 ? ay1 : by1;

    kira_cd_rect_t u;
    u.x = (int32_t)x0;
    u.y = (int32_t)y0;
    u.w = (int32_t)(x1 - x0);
    u.h = (int32_t)(y1 - y0);
    return u;
}

static void cd_coalesce_exact_adjacent(kira_cd_rect_t *rects,
                                       size_t *count,
                                       uint32_t *merges) {
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0u; i < *count && !changed; ++i) {
            for (size_t j = i + 1u; j < *count; ++j) {
                if (cd_rects_exact_adjacent(rects[i], rects[j])) {
                    rects[i] = cd_rect_union(rects[i], rects[j]);
                    rects[j] = rects[*count - 1u];
                    *count -= 1u;
                    if (merges != NULL) {
                        *merges += 1u;
                    }
                    changed = true;
                    break;
                }
            }
        }
    }
}

static void cd_coalesce_fixpoint(kira_cd_rect_t *rects,
                                 size_t *count,
                                 uint32_t *merges) {
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0u; i < *count && !changed; ++i) {
            for (size_t j = i + 1u; j < *count; ++j) {
                if (cd_rects_overlap(rects[i], rects[j]) ||
                    cd_rects_exact_adjacent(rects[i], rects[j])) {
                    rects[i] = cd_rect_union(rects[i], rects[j]);
                    rects[j] = rects[*count - 1u];
                    *count -= 1u;
                    if (merges != NULL) {
                        *merges += 1u;
                    }
                    changed = true;
                    break;
                }
            }
        }
    }
}

static void cd_reduce_to_capacity(kira_cd_rect_t *rects,
                                  size_t *count,
                                  uint32_t *merges) {
    while (*count > KIRA_CD_MAX_RECTS) {
        size_t best_i = 0u;
        size_t best_j = 1u;
        uint64_t best_waste = UINT64_MAX;
        uint64_t best_union_area = UINT64_MAX;

        for (size_t i = 0u; i < *count; ++i) {
            uint64_t ai = cd_rect_area(rects[i]);
            for (size_t j = i + 1u; j < *count; ++j) {
                kira_cd_rect_t u = cd_rect_union(rects[i], rects[j]);
                uint64_t ua = cd_rect_area(u);
                uint64_t sum = ai + cd_rect_area(rects[j]);
                uint64_t waste = ua > sum ? (ua - sum) : 0u;
                if (waste < best_waste ||
                    (waste == best_waste && ua < best_union_area)) {
                    best_waste = waste;
                    best_union_area = ua;
                    best_i = i;
                    best_j = j;
                }
            }
        }

        rects[best_i] = cd_rect_union(rects[best_i], rects[best_j]);
        rects[best_j] = rects[*count - 1u];
        *count -= 1u;
        if (merges != NULL) {
            *merges += 1u;
        }
        cd_coalesce_fixpoint(rects, count, merges);
    }
}

static size_t cd_subtract_rect(kira_cd_rect_t base,
                               kira_cd_rect_t occ,
                               kira_cd_rect_t out[4]) {
    int64_t rx0 = (int64_t)base.x;
    int64_t ry0 = (int64_t)base.y;
    int64_t rx1 = rx0 + (int64_t)base.w;
    int64_t ry1 = ry0 + (int64_t)base.h;

    int64_t ox0 = (int64_t)occ.x;
    int64_t oy0 = (int64_t)occ.y;
    int64_t ox1 = ox0 + (int64_t)occ.w;
    int64_t oy1 = oy0 + (int64_t)occ.h;

    int64_t ix0 = rx0 > ox0 ? rx0 : ox0;
    int64_t iy0 = ry0 > oy0 ? ry0 : oy0;
    int64_t ix1 = rx1 < ox1 ? rx1 : ox1;
    int64_t iy1 = ry1 < oy1 ? ry1 : oy1;

    if (ix1 <= ix0 || iy1 <= iy0) {
        out[0] = base;
        return 1u;
    }

    size_t n = 0u;
    /* Top strip */
    if (iy0 > ry0) {
        out[n].x = (int32_t)rx0;
        out[n].y = (int32_t)ry0;
        out[n].w = (int32_t)(rx1 - rx0);
        out[n].h = (int32_t)(iy0 - ry0);
        n += 1u;
    }
    /* Bottom strip */
    if (iy1 < ry1) {
        out[n].x = (int32_t)rx0;
        out[n].y = (int32_t)iy1;
        out[n].w = (int32_t)(rx1 - rx0);
        out[n].h = (int32_t)(ry1 - iy1);
        n += 1u;
    }
    /* Left strip */
    if (ix0 > rx0) {
        out[n].x = (int32_t)rx0;
        out[n].y = (int32_t)iy0;
        out[n].w = (int32_t)(ix0 - rx0);
        out[n].h = (int32_t)(iy1 - iy0);
        n += 1u;
    }
    /* Right strip */
    if (ix1 < rx1) {
        out[n].x = (int32_t)ix1;
        out[n].y = (int32_t)iy0;
        out[n].w = (int32_t)(rx1 - ix1);
        out[n].h = (int32_t)(iy1 - iy0);
        n += 1u;
    }
    return n;
}

bool kira_cd_init(kira_cd_region_t *region,
                  int32_t viewport_w,
                  int32_t viewport_h) {
    if (region == NULL || viewport_w < 0 || viewport_h < 0) {
        return false;
    }
    *region = (kira_cd_region_t){0};
    region->viewport_w = viewport_w;
    region->viewport_h = viewport_h;
    return true;
}

bool kira_cd_add_damage(kira_cd_region_t *region, kira_cd_rect_t rect) {
    if (region == NULL) {
        return false;
    }
    kira_cd_rect_t clamped;
    if (!cd_clamp_rect(rect, region->viewport_w, region->viewport_h, &clamped)) {
        return false;
    }

    kira_cd_rect_t work[KIRA_CD_MAX_RECTS + 1U];
    size_t work_count = region->count;
    if (work_count > KIRA_CD_MAX_RECTS) {
        work_count = KIRA_CD_MAX_RECTS;
    }
    for (size_t i = 0u; i < work_count; ++i) {
        work[i] = region->rects[i];
    }
    work[work_count] = clamped;
    work_count += 1u;

    cd_coalesce_fixpoint(work, &work_count, &region->coalesce_merges);
    if (work_count > KIRA_CD_MAX_RECTS) {
        cd_reduce_to_capacity(work, &work_count, &region->coalesce_merges);
    }

    for (size_t i = 0u; i < work_count; ++i) {
        region->rects[i] = work[i];
    }
    region->count = work_count;
    return true;
}

size_t kira_cd_cull_occluded(kira_cd_region_t *region,
                             int32_t target_z_order,
                             const kira_cd_surface_t *surfaces,
                             size_t surface_count) {
    if (region == NULL) {
        return 0u;
    }
    if (surfaces == NULL || surface_count == 0u || region->count == 0u) {
        return region->count;
    }

    for (size_t s = 0u; s < surface_count && region->count > 0u; ++s) {
        const kira_cd_surface_t *surf = &surfaces[s];
        if (!surf->visible || !surf->opaque || surf->z_order <= target_z_order) {
            continue;
        }
        kira_cd_rect_t occ;
        if (!cd_clamp_rect(surf->rect, region->viewport_w, region->viewport_h, &occ)) {
            continue;
        }

        kira_cd_rect_t next_rects[KIRA_CD_WORK_CAP];
        size_t next_count = 0u;

        for (size_t i = 0u; i < region->count; ++i) {
            kira_cd_rect_t cur = region->rects[i];
            if (!cd_rects_overlap(cur, occ)) {
                next_rects[next_count] = cur;
                next_count += 1u;
                continue;
            }
            kira_cd_rect_t parts[4];
            size_t part_count = cd_subtract_rect(cur, occ, parts);
            region->cull_splits += 1u;
            for (size_t p = 0u; p < part_count; ++p) {
                next_rects[next_count] = parts[p];
                next_count += 1u;
            }
        }

        cd_coalesce_exact_adjacent(next_rects, &next_count, &region->coalesce_merges);
        if (next_count > KIRA_CD_MAX_RECTS) {
            cd_reduce_to_capacity(next_rects, &next_count, &region->coalesce_merges);
        }

        for (size_t i = 0u; i < next_count; ++i) {
            region->rects[i] = next_rects[i];
        }
        region->count = next_count;
    }

    return region->count;
}

kira_cd_rect_t kira_cd_bounding_box(const kira_cd_region_t *region) {
    kira_cd_rect_t empty = {0, 0, 0, 0};
    if (region == NULL || region->count == 0u) {
        return empty;
    }
    int64_t min_x = (int64_t)region->rects[0].x;
    int64_t min_y = (int64_t)region->rects[0].y;
    int64_t max_x = min_x + (int64_t)region->rects[0].w;
    int64_t max_y = min_y + (int64_t)region->rects[0].h;

    for (size_t i = 1u; i < region->count; ++i) {
        int64_t rx0 = (int64_t)region->rects[i].x;
        int64_t ry0 = (int64_t)region->rects[i].y;
        int64_t rx1 = rx0 + (int64_t)region->rects[i].w;
        int64_t ry1 = ry0 + (int64_t)region->rects[i].h;
        if (rx0 < min_x) {
            min_x = rx0;
        }
        if (ry0 < min_y) {
            min_y = ry0;
        }
        if (rx1 > max_x) {
            max_x = rx1;
        }
        if (ry1 > max_y) {
            max_y = ry1;
        }
    }

    kira_cd_rect_t box;
    box.x = (int32_t)min_x;
    box.y = (int32_t)min_y;
    box.w = (int32_t)(max_x - min_x);
    box.h = (int32_t)(max_y - min_y);
    return box;
}

uint64_t kira_cd_dirty_area_px(const kira_cd_region_t *region) {
    if (region == NULL || region->count == 0u) {
        return 0u;
    }
    uint64_t total = 0u;
    for (size_t i = 0u; i < region->count; ++i) {
        total += cd_rect_area(region->rects[i]);
    }
    return total;
}

int kira_clip_damage_selftest(void) {
    kira_cd_region_t reg;
    if (!kira_cd_init(&reg, 1920, 1080)) {
        return -1;
    }

    /* Overflow-safe clamping */
    if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){-50, -50, 150, 150})) {
        return -2;
    }
    if (kira_cd_dirty_area_px(&reg) != 10000u) {
        return -3;
    }

    /* Adjacent coalescing: (0,0,100,100) + (100,0,100,100) => (0,0,200,100) */
    if (!kira_cd_add_damage(&reg, (kira_cd_rect_t){100, 0, 100, 100})) {
        return -4;
    }
    if (reg.count != 1u || kira_cd_dirty_area_px(&reg) != 20000u) {
        return -5;
    }

    /* Transparent higher-Z surface must not occlude */
    kira_cd_surface_t surfaces[2];
    surfaces[0] = (kira_cd_surface_t){
        .rect = {0, 0, 200, 100},
        .z_order = 10,
        .surface_id = 1u,
        .opaque = false,
        .visible = true,
    };
    /* Opaque higher-Z surface covering right half [100..200) x [0..100) */
    surfaces[1] = (kira_cd_surface_t){
        .rect = {100, 0, 100, 100},
        .z_order = 20,
        .surface_id = 2u,
        .opaque = true,
        .visible = true,
    };

    size_t rem = kira_cd_cull_occluded(&reg, 5, surfaces, 2u);
    if (rem != 1u || kira_cd_dirty_area_px(&reg) != 10000u) {
        return -6;
    }

    kira_cd_rect_t bb = kira_cd_bounding_box(&reg);
    if (bb.x != 0 || bb.y != 0 || bb.w != 100 || bb.h != 100) {
        return -7;
    }

    /* Full occlusion yields 0 remaining rects */
    kira_cd_surface_t full_occ = {
        .rect = {0, 0, 1920, 1080},
        .z_order = 30,
        .surface_id = 3u,
        .opaque = true,
        .visible = true,
    };
    if (kira_cd_cull_occluded(&reg, 5, &full_occ, 1u) != 0u ||
        kira_cd_dirty_area_px(&reg) != 0u) {
        return -8;
    }

    return 0;
}

/* =========================================================================
 * Kira-SurfaceScaler Implementation
 * ========================================================================= */

kira_scale_policy_t kira_surface_classify_scale(uint32_t output_scale_120,
                                                bool client_frac_aware,
                                                bool legacy_gpu) {
    if (output_scale_120 == 0u) {
        output_scale_120 = KIRA_SCALE_DENOM_120;
    }
    if ((output_scale_120 % KIRA_SCALE_DENOM_120) == 0u) {
        return KIRA_SCALE_INTEGER_2X_FAST;
    }
    if (client_frac_aware && !legacy_gpu) {
        return KIRA_SCALE_NATIVE_FRAC_120;
    }
    return KIRA_SCALE_LEGACY_SHARP_UP;
}

uint32_t kira_surface_scale_dim_120(uint32_t logical_px,
                                    uint32_t output_scale_120) {
    if (logical_px == 0u) {
        return 0u;
    }
    if (output_scale_120 == 0u) {
        output_scale_120 = KIRA_SCALE_DENOM_120;
    }
    uint64_t scaled = ((uint64_t)logical_px * (uint64_t)output_scale_120 +
                       (uint64_t)(KIRA_SCALE_DENOM_120 / 2U)) /
                      (uint64_t)KIRA_SCALE_DENOM_120;
    if (scaled == 0u) {
        return 1u;
    }
    if (scaled > (uint64_t)UINT32_MAX) {
        return UINT32_MAX;
    }
    return (uint32_t)scaled;
}

bool kira_surface_validate_blit_bounds(uint32_t width,
                                       uint32_t height,
                                       uint32_t bpp,
                                       size_t stride,
                                       size_t buf_size,
                                       int32_t rx,
                                       int32_t ry,
                                       int32_t rw,
                                       int32_t rh) {
    if (width == 0u || height == 0u || bpp == 0u) {
        return false;
    }
    /* Reject zero or negative-cast/wrapping stride and buffer sizes. */
    if (stride == 0u || stride > (size_t)PTRDIFF_MAX ||
        buf_size == 0u || buf_size > (size_t)PTRDIFF_MAX) {
        return false;
    }

    /* Overflow-safe row byte width: width * bpp <= stride. */
    if ((size_t)width > SIZE_MAX / (size_t)bpp) {
        return false;
    }
    size_t row_bytes = (size_t)width * (size_t)bpp;
    if (stride < row_bytes) {
        return false;
    }

    /* Overflow-safe total surface byte span: stride * height <= buf_size. */
    if ((size_t)height > SIZE_MAX / stride) {
        return false;
    }
    size_t total_bytes = stride * (size_t)height;
    if (total_bytes > buf_size) {
        return false;
    }

    /* Dirty rectangle must have non-negative origin, positive extent, and fit. */
    if (rx < 0 || ry < 0 || rw <= 0 || rh <= 0) {
        return false;
    }
    uint64_t rx_end = (uint64_t)rx + (uint64_t)rw;
    uint64_t ry_end = (uint64_t)ry + (uint64_t)rh;
    if (rx_end > (uint64_t)width || ry_end > (uint64_t)height) {
        return false;
    }

    return true;
}

void kira_surface_gpu_budget_init(kira_gpu_budget_t *b) {
    if (b == NULL) {
        return;
    }
    *b = (kira_gpu_budget_t){0};
    b->blur_enabled = true;
    b->initialized = true;
}

bool kira_surface_gpu_budget_step(kira_gpu_budget_t *b,
                                  uint32_t frame_us,
                                  bool is_legacy_haswell,
                                  bool fast_graphics_forced) {
    if (b == NULL) {
        return false;
    }
    if (!b->initialized) {
        kira_surface_gpu_budget_init(b);
    }

    b->samples_us[b->cursor] = frame_us;
    b->cursor = (b->cursor + 1u) % KIRA_GPU_BUDGET_WINDOW;
    if (b->sample_count < KIRA_GPU_BUDGET_WINDOW) {
        b->sample_count += 1u;
    }

    uint64_t sum = 0u;
    for (uint32_t i = 0u; i < b->sample_count; ++i) {
        sum += (uint64_t)b->samples_us[i];
    }
    b->rolling_avg_us = (uint32_t)(sum / (uint64_t)b->sample_count);

    if (is_legacy_haswell || fast_graphics_forced) {
        b->blur_enabled = false;
        b->below_threshold_streak = 0u;
        return false;
    }

    if (b->rolling_avg_us > KIRA_GPU_BLUR_DISABLE_US) {
        b->blur_enabled = false;
        b->below_threshold_streak = 0u;
        return false;
    }

    if (!b->blur_enabled) {
        if (b->rolling_avg_us <= KIRA_GPU_BLUR_REENABLE_US) {
            b->below_threshold_streak += 1u;
            if (b->below_threshold_streak >= KIRA_GPU_BLUR_HYSTERESIS_FRAMES) {
                b->blur_enabled = true;
                b->below_threshold_streak = 0u;
            }
        } else {
            b->below_threshold_streak = 0u;
        }
    }

    return b->blur_enabled;
}
