#include "kira_profiler_ui.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void kira_profui_sort_u32(uint32_t *arr, size_t n) {
    for (size_t i = 1U; i < n; ++i) {
        uint32_t key = arr[i];
        size_t j = i;
        while (j > 0U && arr[j - 1U] > key) {
            arr[j] = arr[j - 1U];
            --j;
        }
        arr[j] = key;
    }
}

static uint32_t kira_profui_percentile_sorted(const uint32_t *sorted,
                                              size_t n,
                                              uint32_t pct) {
    if (n == 0U) {
        return 0U;
    }
    /* Exact nearest-rank percentile: ceil(pct / 100 * n) - 1 */
    size_t rank = ((size_t)pct * n + 99U) / 100U;
    size_t idx = (rank > 0U) ? (rank - 1U) : 0U;
    if (idx >= n) {
        idx = n - 1U;
    }
    return sorted[idx];
}

static uint32_t kira_profui_get_chronological(const kira_profui_ctx_t *ctx,
                                              size_t index) {
    size_t oldest = (ctx->count < KIRA_PROFUI_RING_CAPACITY)
                        ? 0U
                        : ctx->head;
    size_t slot = (oldest + index) % KIRA_PROFUI_RING_CAPACITY;
    return ctx->frames_us[slot];
}

static void kira_profui_unpack_pixel(kira_profui_pixel_format_t fmt,
                                     uint32_t px,
                                     uint8_t *r,
                                     uint8_t *g,
                                     uint8_t *b,
                                     uint8_t *a) {
    if (fmt == KIRA_PROFUI_FMT_BGRA32) {
        *b = (uint8_t)((px >> 24) & 0xFFU);
        *g = (uint8_t)((px >> 16) & 0xFFU);
        *r = (uint8_t)((px >> 8) & 0xFFU);
        *a = (uint8_t)(px & 0xFFU);
    } else {
        *a = (uint8_t)((px >> 24) & 0xFFU);
        *r = (uint8_t)((px >> 16) & 0xFFU);
        *g = (uint8_t)((px >> 8) & 0xFFU);
        *b = (uint8_t)(px & 0xFFU);
    }
}

static uint32_t kira_profui_pack_pixel(kira_profui_pixel_format_t fmt,
                                       uint8_t r,
                                       uint8_t g,
                                       uint8_t b,
                                       uint8_t a) {
    if (fmt == KIRA_PROFUI_FMT_BGRA32) {
        return ((uint32_t)b << 24) |
               ((uint32_t)g << 16) |
               ((uint32_t)r << 8)  |
               (uint32_t)a;
    }
    return ((uint32_t)a << 24) |
           ((uint32_t)r << 16) |
           ((uint32_t)g << 8)  |
           (uint32_t)b;
}

static void kira_profui_blend_pixel(kira_profui_pixel_format_t fmt,
                                    uint32_t *fb,
                                    int32_t fb_w,
                                    int32_t fb_h,
                                    int32_t px,
                                    int32_t py,
                                    uint8_t sr,
                                    uint8_t sg,
                                    uint8_t sb,
                                    uint8_t sa) {
    if (px < 0 || py < 0 || px >= fb_w || py >= fb_h) {
        return;
    }

    size_t offset = (size_t)py * (size_t)fb_w + (size_t)px;
    uint8_t dr = 0U, dg = 0U, db = 0U, da = 0U;
    kira_profui_unpack_pixel(fmt, fb[offset], &dr, &dg, &db, &da);

    uint32_t alpha = (uint32_t)sa;
    uint32_t inv_alpha = 255U - alpha;

    uint8_t out_r = (uint8_t)(((uint32_t)sr * alpha + (uint32_t)dr * inv_alpha + 127U) / 255U);
    uint8_t out_g = (uint8_t)(((uint32_t)sg * alpha + (uint32_t)dg * inv_alpha + 127U) / 255U);
    uint8_t out_b = (uint8_t)(((uint32_t)sb * alpha + (uint32_t)db * inv_alpha + 127U) / 255U);
    uint8_t out_a = (uint8_t)(alpha + (((uint32_t)da * inv_alpha + 127U) / 255U));

    fb[offset] = kira_profui_pack_pixel(fmt, out_r, out_g, out_b, out_a);
}

static int32_t kira_profui_clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

int kira_profui_init(kira_profui_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_PROFUI_ERR_INVALID;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->pixel_format = KIRA_PROFUI_FMT_ARGB32;
    ctx->initialized = true;
    return KIRA_PROFUI_OK;
}

void kira_profui_reset(kira_profui_ctx_t *ctx) {
    if (ctx == NULL || !ctx->initialized) {
        return;
    }
    memset(ctx->frames_us, 0, sizeof(ctx->frames_us));
    ctx->head = 0U;
    ctx->count = 0U;
    ctx->total_frames = 0U;
}

int kira_profui_set_pixel_format(kira_profui_ctx_t *ctx,
                                 kira_profui_pixel_format_t format) {
    if (ctx == NULL || !ctx->initialized) {
        return KIRA_PROFUI_ERR_INVALID;
    }
    if (format != KIRA_PROFUI_FMT_ARGB32 && format != KIRA_PROFUI_FMT_BGRA32) {
        return KIRA_PROFUI_ERR_INVALID;
    }
    ctx->pixel_format = format;
    return KIRA_PROFUI_OK;
}

int kira_profui_record_frame(kira_profui_ctx_t *ctx, uint32_t frametime_us) {
    if (ctx == NULL || !ctx->initialized || frametime_us == 0U) {
        return KIRA_PROFUI_ERR_INVALID;
    }

    ctx->frames_us[ctx->head] = frametime_us;
    ctx->head = (ctx->head + 1U) % KIRA_PROFUI_RING_CAPACITY;
    if (ctx->count < KIRA_PROFUI_RING_CAPACITY) {
        ctx->count++;
    }
    ctx->total_frames++;
    return KIRA_PROFUI_OK;
}

int kira_profui_compute_stats(const kira_profui_ctx_t *ctx,
                              kira_profui_stats_t *out_stats) {
    if (ctx == NULL || !ctx->initialized || out_stats == NULL) {
        return KIRA_PROFUI_ERR_INVALID;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->sample_count = ctx->count;
    out_stats->total_frames = ctx->total_frames;

    if (ctx->count == 0U) {
        return KIRA_PROFUI_ERR_EMPTY;
    }

    uint32_t sorted[KIRA_PROFUI_RING_CAPACITY];
    uint64_t sum_us = 0U;
    uint32_t dropped = 0U;

    for (size_t i = 0U; i < ctx->count; ++i) {
        uint32_t sample = kira_profui_get_chronological(ctx, i);
        sorted[i] = sample;
        sum_us += (uint64_t)sample;
        if (sample > KIRA_PROFUI_TARGET_60FPS_US) {
            dropped++;
        }
    }

    kira_profui_sort_u32(sorted, ctx->count);

    out_stats->min_us = sorted[0];
    out_stats->max_us = sorted[ctx->count - 1U];
    out_stats->p50_us = kira_profui_percentile_sorted(sorted, ctx->count, 50U);
    out_stats->p95_us = kira_profui_percentile_sorted(sorted, ctx->count, 95U);
    out_stats->p99_us = kira_profui_percentile_sorted(sorted, ctx->count, 99U);
    out_stats->dropped_frames = dropped;
    out_stats->fps_avg = (sum_us > 0U)
                             ? ((double)ctx->count * 1000000.0 / (double)sum_us)
                             : 0.0;

    return KIRA_PROFUI_OK;
}

int kira_profui_render_overlay(const kira_profui_ctx_t *ctx,
                               uint32_t *fb,
                               int32_t fb_w,
                               int32_t fb_h,
                               int32_t x,
                               int32_t y,
                               int32_t w,
                               int32_t h) {
    if (ctx == NULL || !ctx->initialized || fb == NULL ||
        fb_w <= 0 || fb_h <= 0 || w <= 0 || h <= 0) {
        return KIRA_PROFUI_ERR_INVALID;
    }

    /* Compute 64-bit box bounds to avoid signed overflow when clipping */
    int64_t box_x0 = (int64_t)x;
    int64_t box_y0 = (int64_t)y;
    int64_t box_x1 = box_x0 + (int64_t)w;
    int64_t box_y1 = box_y0 + (int64_t)h;

    if (box_x1 <= 0 || box_y1 <= 0 || box_x0 >= (int64_t)fb_w || box_y0 >= (int64_t)fb_h) {
        return KIRA_PROFUI_OK; /* Fully outside framebuffer; nothing to draw */
    }

    int32_t clip_x0 = (int32_t)((box_x0 < 0) ? 0 : box_x0);
    int32_t clip_y0 = (int32_t)((box_y0 < 0) ? 0 : box_y0);
    int32_t clip_x1 = (int32_t)((box_x1 > (int64_t)fb_w) ? (int64_t)fb_w : box_x1);
    int32_t clip_y1 = (int32_t)((box_y1 > (int64_t)fb_h) ? (int64_t)fb_h : box_y1);

    /* 1. Translucent dark glass background fill */
    for (int32_t py = clip_y0; py < clip_y1; ++py) {
        for (int32_t px = clip_x0; px < clip_x1; ++px) {
            bool is_border = ((int64_t)px == box_x0 || (int64_t)px == box_x1 - 1 ||
                              (int64_t)py == box_y0 || (int64_t)py == box_y1 - 1);
            if (is_border) {
                kira_profui_blend_pixel(ctx->pixel_format, fb, fb_w, fb_h,
                                        px, py, 110U, 130U, 160U, 150U);
            } else {
                kira_profui_blend_pixel(ctx->pixel_format, fb, fb_w, fb_h,
                                        px, py, 14U, 18U, 26U, 204U);
            }
        }
    }

    /* Compute inner graph area with padding */
    int32_t pad_x = (w >= 16) ? 4 : 1;
    int32_t pad_top = (h >= 20) ? 6 : 1;
    int32_t pad_bot = (h >= 16) ? 4 : 1;

    int32_t graph_w = w - 2 * pad_x;
    int32_t graph_h = h - pad_top - pad_bot;
    if (graph_w <= 0 || graph_h <= 0) {
        return KIRA_PROFUI_OK;
    }

    int64_t graph_x0 = box_x0 + (int64_t)pad_x;
    int64_t graph_y0 = box_y0 + (int64_t)pad_top;
    int64_t graph_y1 = graph_y0 + (int64_t)graph_h; /* exclusive bottom */

    /* 2. Color-coded frame-time bars (oldest left -> newest right) */
    if (ctx->count > 0U) {
        int32_t vis_col_start = (int32_t)((clip_x0 > graph_x0) ? (clip_x0 - graph_x0) : 0);
        int32_t vis_col_end = (int32_t)((clip_x1 < graph_x0 + graph_w)
                                            ? (clip_x1 - graph_x0)
                                            : (int64_t)graph_w);

        for (int32_t col = vis_col_start; col < vis_col_end; ++col) {
            /* Map column into the 120-slot timeline, right-aligned to newest frame */
            size_t slot_idx = (size_t)(((uint64_t)col * (uint64_t)KIRA_PROFUI_RING_CAPACITY) /
                                       (uint64_t)graph_w);
            if (slot_idx >= KIRA_PROFUI_RING_CAPACITY) {
                slot_idx = KIRA_PROFUI_RING_CAPACITY - 1U;
            }

            size_t empty_slots = KIRA_PROFUI_RING_CAPACITY - ctx->count;
            if (slot_idx < empty_slots) {
                continue; /* No sample yet for this left-side slot */
            }

            size_t sample_idx = slot_idx - empty_slots;
            uint32_t ft_us = kira_profui_get_chronological(ctx, sample_idx);

            uint8_t br = 0U, bg = 0U, bb = 0U, ba = 235U;
            if (ft_us <= KIRA_PROFUI_TARGET_60FPS_US) {
                /* Green: <= 16.6ms */
                br = 46U;
                bg = 213U;
                bb = 115U;
            } else if (ft_us <= KIRA_PROFUI_WARN_30FPS_US) {
                /* Amber: <= 33.3ms */
                br = 255U;
                bg = 184U;
                bb = 48U;
            } else {
                /* Red: > 33.3ms */
                br = 255U;
                bg = 71U;
                bb = 87U;
                ba = 240U;
            }

            uint32_t clamped_us = (ft_us > KIRA_PROFUI_GRAPH_MAX_US)
                                      ? KIRA_PROFUI_GRAPH_MAX_US
                                      : ft_us;
            int32_t bar_h = (int32_t)(((uint64_t)clamped_us * (uint64_t)graph_h +
                                       (KIRA_PROFUI_GRAPH_MAX_US / 2U)) /
                                      (uint64_t)KIRA_PROFUI_GRAPH_MAX_US);
            bar_h = kira_profui_clamp_i32(bar_h, 1, graph_h);

            int32_t px = (int32_t)(graph_x0 + (int64_t)col);
            int64_t bar_top = graph_y1 - (int64_t)bar_h;

            int32_t py_start = (int32_t)((bar_top < (int64_t)clip_y0) ? (int64_t)clip_y0 : bar_top);
            int32_t py_end = (int32_t)((graph_y1 > (int64_t)clip_y1) ? (int64_t)clip_y1 : graph_y1);

            for (int32_t py = py_start; py < py_end; ++py) {
                kira_profui_blend_pixel(ctx->pixel_format, fb, fb_w, fb_h,
                                        px, py, br, bg, bb, ba);
            }
        }
    }

    /* 3. 60 FPS target line (16.667 ms) */
    int32_t target_offset = (int32_t)(((uint64_t)KIRA_PROFUI_TARGET_60FPS_US * (uint64_t)graph_h +
                                       (KIRA_PROFUI_GRAPH_MAX_US / 2U)) /
                                      (uint64_t)KIRA_PROFUI_GRAPH_MAX_US);
    target_offset = kira_profui_clamp_i32(target_offset, 1, graph_h);
    int64_t target_y64 = graph_y1 - (int64_t)target_offset;

    if (target_y64 >= (int64_t)clip_y0 && target_y64 < (int64_t)clip_y1) {
        int32_t target_y = (int32_t)target_y64;
        int32_t line_x0 = (int32_t)((graph_x0 < (int64_t)clip_x0) ? (int64_t)clip_x0 : graph_x0);
        int32_t line_x1 = (int32_t)((graph_x0 + (int64_t)graph_w > (int64_t)clip_x1)
                                        ? (int64_t)clip_x1
                                        : (graph_x0 + (int64_t)graph_w));
        for (int32_t px = line_x0; px < line_x1; ++px) {
            kira_profui_blend_pixel(ctx->pixel_format, fb, fb_w, fb_h,
                                    px, target_y, 120U, 225U, 255U, 210U);
        }
    }

    return KIRA_PROFUI_OK;
}

int kira_profui_export_json(const kira_profui_ctx_t *ctx,
                            char *buf,
                            size_t buf_size) {
    if (ctx == NULL || !ctx->initialized || buf == NULL || buf_size == 0U) {
        return KIRA_PROFUI_ERR_INVALID;
    }

    kira_profui_stats_t st;
    int rc = kira_profui_compute_stats(ctx, &st);
    if (rc != KIRA_PROFUI_OK && rc != KIRA_PROFUI_ERR_EMPTY) {
        return rc;
    }

    int written = snprintf(
        buf,
        buf_size,
        "{\"fps_avg\":%.2f,\"p50_us\":%" PRIu32 ",\"p95_us\":%" PRIu32
        ",\"p99_us\":%" PRIu32 ",\"min_us\":%" PRIu32 ",\"max_us\":%" PRIu32
        ",\"dropped_frames\":%" PRIu32 ",\"samples\":%zu,\"total_frames\":%" PRIu64 "}",
        st.fps_avg,
        st.p50_us,
        st.p95_us,
        st.p99_us,
        st.min_us,
        st.max_us,
        st.dropped_frames,
        st.sample_count,
        st.total_frames);

    if (written < 0) {
        return KIRA_PROFUI_ERR_INVALID;
    }
    if ((size_t)written >= buf_size) {
        return KIRA_PROFUI_ERR_BUFFER_SMALL;
    }
    return written;
}
