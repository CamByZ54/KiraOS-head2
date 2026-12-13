/*
 * KiraOS v1.1.0 — ARGB32 Sparkline & Telemetry Chart Renderer
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 */

#include "kira_chart.h"

#include <string.h>

/* =========================================================================
 * Internal Math & Pixel Helpers (Zero -lm)
 * ========================================================================= */

static inline bool kc_is_finite(float x)
{
    return (x == x) && ((x - x) == 0.0f);
}

static inline float kc_fabsf(float x)
{
    return (x < 0.0f) ? -x : x;
}

static inline float kc_clampf(float x, float lo, float hi)
{
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static inline int32_t kc_floor_i32(float x)
{
    int32_t i = (int32_t)x;
    return (x < (float)i) ? (i - 1) : i;
}

static inline float kc_fpart(float x)
{
    return x - (float)kc_floor_i32(x);
}

static inline uint8_t kc_float_to_u8(float x)
{
    if (x <= 0.0f) {
        return 0U;
    }
    if (x >= 1.0f) {
        return 255U;
    }
    return (uint8_t)(x * 255.0f + 0.5f);
}

static inline uint32_t kc_scale_alpha(uint32_t color, uint8_t coverage)
{
    if (coverage == 255U) {
        return color;
    }
    if (coverage == 0U) {
        return 0U;
    }
    uint32_t a = (color >> 24) & 0xFFU;
    uint32_t scaled_a = (a * (uint32_t)coverage + 127U) / 255U;
    return (scaled_a << 24) | (color & 0x00FFFFFFU);
}

typedef struct {
    int32_t x0;
    int32_t y0;
    int32_t x1; /* exclusive */
    int32_t y1; /* exclusive */
} kc_clip_t;

static kc_clip_t kc_compute_clip(uint32_t fb_w, uint32_t fb_h, kira_chart_rect_t r)
{
    int64_t rx0 = (int64_t)r.x;
    int64_t ry0 = (int64_t)r.y;
    int64_t rx1 = rx0 + (int64_t)r.w;
    int64_t ry1 = ry0 + (int64_t)r.h;

    if (rx0 < 0) {
        rx0 = 0;
    }
    if (ry0 < 0) {
        ry0 = 0;
    }
    if (rx1 > (int64_t)fb_w) {
        rx1 = (int64_t)fb_w;
    }
    if (ry1 > (int64_t)fb_h) {
        ry1 = (int64_t)fb_h;
    }

    kc_clip_t c;
    c.x0 = (int32_t)rx0;
    c.y0 = (int32_t)ry0;
    c.x1 = (int32_t)rx1;
    c.y1 = (int32_t)ry1;
    return c;
}

static inline void kc_plot(uint32_t *fb,
                           uint32_t stride,
                           kc_clip_t clip,
                           int32_t x,
                           int32_t y,
                           uint32_t color)
{
    if (x < clip.x0 || x >= clip.x1 || y < clip.y0 || y >= clip.y1) {
        return;
    }
    if ((color >> 24) == 0U) {
        return;
    }
    size_t idx = (size_t)(uint32_t)y * (size_t)stride + (size_t)(uint32_t)x;
    fb[idx] = kira_chart_blend_over(fb[idx], color);
}

static inline void kc_plot_cov(uint32_t *fb,
                               uint32_t stride,
                               kc_clip_t clip,
                               int32_t x,
                               int32_t y,
                               uint32_t color,
                               float cov)
{
    uint8_t c8 = kc_float_to_u8(cov);
    if (c8 == 0U) {
        return;
    }
    kc_plot(fb, stride, clip, x, y, kc_scale_alpha(color, c8));
}

/* =========================================================================
 * Public Pixel Blending & Fill Primitives
 * ========================================================================= */

uint32_t kira_chart_blend_over(uint32_t dst, uint32_t src)
{
    uint32_t sa = (src >> 24) & 0xFFU;
    if (sa == 0U) {
        return dst;
    }
    if (sa == 255U) {
        return src;
    }

    uint32_t sr = (src >> 16) & 0xFFU;
    uint32_t sg = (src >> 8)  & 0xFFU;
    uint32_t sb = src & 0xFFU;

    uint32_t da = (dst >> 24) & 0xFFU;
    uint32_t dr = (dst >> 16) & 0xFFU;
    uint32_t dg = (dst >> 8)  & 0xFFU;
    uint32_t db = dst & 0xFFU;

    uint32_t inv_sa = 255U - sa;

    if (da == 255U) {
        uint32_t out_r = (sr * sa + dr * inv_sa + 127U) / 255U;
        uint32_t out_g = (sg * sa + dg * inv_sa + 127U) / 255U;
        uint32_t out_b = (sb * sa + db * inv_sa + 127U) / 255U;
        return KIRA_CHART_ARGB(255U, out_r, out_g, out_b);
    }

    uint32_t dst_w = (da * inv_sa + 127U) / 255U;
    uint32_t out_a = sa + dst_w;
    if (out_a == 0U) {
        return 0U;
    }
    if (out_a > 255U) {
        out_a = 255U;
    }

    uint32_t half = out_a / 2U;
    uint32_t out_r = (sr * sa + dr * dst_w + half) / out_a;
    uint32_t out_g = (sg * sa + dg * dst_w + half) / out_a;
    uint32_t out_b = (sb * sa + db * dst_w + half) / out_a;
    if (out_r > 255U) { out_r = 255U; }
    if (out_g > 255U) { out_g = 255U; }
    if (out_b > 255U) { out_b = 255U; }

    return KIRA_CHART_ARGB(out_a, out_r, out_g, out_b);
}

uint32_t kira_chart_lerp_color(uint32_t c0, uint32_t c1, uint8_t t)
{
    if (t == 0U) {
        return c0;
    }
    if (t == 255U) {
        return c1;
    }

    uint32_t inv = 255U - (uint32_t)t;
    uint32_t a = (((c0 >> 24) & 0xFFU) * inv + ((c1 >> 24) & 0xFFU) * (uint32_t)t + 127U) / 255U;
    uint32_t r = (((c0 >> 16) & 0xFFU) * inv + ((c1 >> 16) & 0xFFU) * (uint32_t)t + 127U) / 255U;
    uint32_t g = (((c0 >> 8)  & 0xFFU) * inv + ((c1 >> 8)  & 0xFFU) * (uint32_t)t + 127U) / 255U;
    uint32_t b = ((c0 & 0xFFU)         * inv + (c1 & 0xFFU)         * (uint32_t)t + 127U) / 255U;
    return KIRA_CHART_ARGB(a, r, g, b);
}

void kira_chart_fill_rect(uint32_t *fb,
                          uint32_t fb_width,
                          uint32_t fb_height,
                          uint32_t fb_stride,
                          kira_chart_rect_t rect,
                          uint32_t color)
{
    if (fb == NULL || fb_width == 0U || fb_height == 0U || rect.w <= 0 || rect.h <= 0) {
        return;
    }
    uint32_t stride = (fb_stride == 0U) ? fb_width : fb_stride;
    if (stride < fb_width || (color >> 24) == 0U) {
        return;
    }

    kc_clip_t clip = kc_compute_clip(fb_width, fb_height, rect);
    if (clip.x0 >= clip.x1 || clip.y0 >= clip.y1) {
        return;
    }

    bool opaque = ((color >> 24) == 0xFFU);
    for (int32_t y = clip.y0; y < clip.y1; y++) {
        uint32_t *row = fb + (size_t)(uint32_t)y * (size_t)stride;
        if (opaque) {
            for (int32_t x = clip.x0; x < clip.x1; x++) {
                row[x] = color;
            }
        } else {
            for (int32_t x = clip.x0; x < clip.x1; x++) {
                row[x] = kira_chart_blend_over(row[x], color);
            }
        }
    }
}

/* =========================================================================
 * Ring-Buffered Telemetry History (kira_chart_series_t)
 * ========================================================================= */

int kira_chart_series_init(kira_chart_series_t *s,
                           uint32_t capacity,
                           float min_bound,
                           float max_bound,
                           bool auto_scale)
{
    if (s == NULL) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (capacity == 0U) {
        capacity = KIRA_CHART_DEFAULT_SAMPLES;
    }
    if (capacity > KIRA_CHART_MAX_SAMPLES) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (!auto_scale) {
        if (!kc_is_finite(min_bound) || !kc_is_finite(max_bound) || max_bound <= min_bound) {
            return KIRA_CHART_ERR_ARGS;
        }
    } else {
        if (!kc_is_finite(min_bound)) {
            min_bound = 0.0f;
        }
        if (!kc_is_finite(max_bound)) {
            max_bound = 100.0f;
        }
    }

    memset(s, 0, sizeof(*s));
    s->capacity = capacity;
    s->min_bound = min_bound;
    s->max_bound = max_bound;
    s->auto_scale = auto_scale;
    return KIRA_CHART_OK;
}

void kira_chart_series_clear(kira_chart_series_t *s)
{
    if (s == NULL) {
        return;
    }
    memset(s->samples, 0, sizeof(s->samples));
    s->head = 0U;
    s->count = 0U;
    s->total_pushed = 0U;
}

int kira_chart_series_push(kira_chart_series_t *s, float value)
{
    if (s == NULL || s->capacity == 0U || s->capacity > KIRA_CHART_MAX_SAMPLES) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (!kc_is_finite(value)) {
        return KIRA_CHART_ERR_ARGS;
    }

    s->samples[s->head] = value;
    s->head = (s->head + 1U) % s->capacity;
    if (s->count < s->capacity) {
        s->count++;
    }
    s->total_pushed++;
    return KIRA_CHART_OK;
}

uint32_t kira_chart_series_count(const kira_chart_series_t *s)
{
    if (s == NULL || s->capacity == 0U || s->capacity > KIRA_CHART_MAX_SAMPLES) {
        return 0U;
    }
    return (s->count <= s->capacity) ? s->count : s->capacity;
}

int kira_chart_series_get(const kira_chart_series_t *s,
                          uint32_t chronological_index,
                          float *out_val)
{
    if (s == NULL || out_val == NULL || s->capacity == 0U || s->capacity > KIRA_CHART_MAX_SAMPLES) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (chronological_index >= s->count) {
        return KIRA_CHART_ERR_BOUNDS;
    }

    uint32_t oldest = (s->count < s->capacity) ? 0U : s->head;
    uint32_t slot = (oldest + chronological_index) % s->capacity;
    *out_val = s->samples[slot];
    return KIRA_CHART_OK;
}

int kira_chart_series_latest(const kira_chart_series_t *s, float *out_val)
{
    if (s == NULL || out_val == NULL || s->capacity == 0U || s->capacity > KIRA_CHART_MAX_SAMPLES) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (s->count == 0U) {
        return KIRA_CHART_ERR_EMPTY;
    }
    uint32_t idx = (s->head + s->capacity - 1U) % s->capacity;
    *out_val = s->samples[idx];
    return KIRA_CHART_OK;
}

int kira_chart_series_stats(const kira_chart_series_t *s, kira_chart_stats_t *out_stats)
{
    if (s == NULL || out_stats == NULL || s->capacity == 0U || s->capacity > KIRA_CHART_MAX_SAMPLES) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (s->count == 0U) {
        memset(out_stats, 0, sizeof(*out_stats));
        return KIRA_CHART_ERR_EMPTY;
    }

    float first = 0.0f;
    (void)kira_chart_series_get(s, 0U, &first);

    float min_v = first;
    float max_v = first;
    double sum = 0.0;
    float last = first;

    for (uint32_t i = 0U; i < s->count; i++) {
        float v = 0.0f;
        (void)kira_chart_series_get(s, i, &v);
        if (v < min_v) {
            min_v = v;
        }
        if (v > max_v) {
            max_v = v;
        }
        sum += (double)v;
        last = v;
    }

    out_stats->count = s->count;
    out_stats->min_val = min_v;
    out_stats->max_val = max_v;
    out_stats->avg_val = (float)(sum / (double)s->count);
    out_stats->latest_val = last;
    out_stats->delta_val = last - first;
    return KIRA_CHART_OK;
}

/* =========================================================================
 * Default Styles
 * ========================================================================= */

void kira_chart_sparkline_style_default(kira_chart_sparkline_style_t *style)
{
    if (style == NULL) {
        return;
    }
    memset(style, 0, sizeof(*style));
    style->bg_color        = KIRA_CHART_COLOR_PANEL_BG;
    style->border_color    = KIRA_CHART_COLOR_PANEL_BORDER;
    style->grid_color      = KIRA_CHART_COLOR_GRID;
    style->fill_top_color  = KIRA_CHART_COLOR_CYAN_FILL_TOP;
    style->fill_bot_color  = KIRA_CHART_COLOR_CYAN_FILL_BOT;
    style->line_color      = KIRA_CHART_COLOR_CYAN_LINE;
    style->dot_color       = KIRA_CHART_COLOR_DOT_WHITE;
    style->threshold_color = 0U;
    style->threshold_value = 0.0f;
    style->grid_lines      = 3U;
    style->line_thickness  = 1U;
    style->padding         = 4U;
    style->antialiased     = true;
}

void kira_chart_bar_style_default(kira_chart_bar_style_t *style)
{
    if (style == NULL) {
        return;
    }
    memset(style, 0, sizeof(*style));
    style->track_color    = KIRA_CHART_COLOR_TRACK_BG;
    style->fill_color     = KIRA_CHART_COLOR_CYAN_LINE;
    style->fill_end_color = KIRA_CHART_COLOR_MINT_LINE;
    style->warn_color     = KIRA_CHART_COLOR_AMBER_WARN;
    style->crit_color     = KIRA_CHART_COLOR_CORAL_CRIT;
    style->border_color   = KIRA_CHART_COLOR_PANEL_BORDER;
    style->tick_color     = 0U;
    style->warn_threshold = 0.75f;
    style->crit_threshold = 0.90f;
    style->segments       = 0U;
    style->corner_radius  = 3U;
}

/* =========================================================================
 * Line Rasterizers (Xiaolin Wu Anti-Aliased + Bresenham)
 * ========================================================================= */

static void kc_draw_line_wu(uint32_t *fb,
                            uint32_t stride,
                            kc_clip_t clip,
                            float x0,
                            float y0,
                            float x1,
                            float y1,
                            uint32_t color)
{
    bool steep = kc_fabsf(y1 - y0) > kc_fabsf(x1 - x0);
    if (steep) {
        float tmp;
        tmp = x0; x0 = y0; y0 = tmp;
        tmp = x1; x1 = y1; y1 = tmp;
    }
    if (x0 > x1) {
        float tmp;
        tmp = x0; x0 = x1; x1 = tmp;
        tmp = y0; y0 = y1; y1 = tmp;
    }

    float dx = x1 - x0;
    float dy = y1 - y0;
    float gradient = (dx < 1e-6f) ? 0.0f : (dy / dx);

    /* First endpoint */
    float xend = (float)kc_floor_i32(x0 + 0.5f);
    float yend = y0 + gradient * (xend - x0);
    float xgap = 1.0f - kc_fpart(x0 + 0.5f);
    int32_t xpxl1 = (int32_t)xend;
    int32_t ypxl1 = kc_floor_i32(yend);
    if (steep) {
        kc_plot_cov(fb, stride, clip, ypxl1,     xpxl1, color, (1.0f - kc_fpart(yend)) * xgap);
        kc_plot_cov(fb, stride, clip, ypxl1 + 1, xpxl1, color, kc_fpart(yend) * xgap);
    } else {
        kc_plot_cov(fb, stride, clip, xpxl1, ypxl1,     color, (1.0f - kc_fpart(yend)) * xgap);
        kc_plot_cov(fb, stride, clip, xpxl1, ypxl1 + 1, color, kc_fpart(yend) * xgap);
    }
    float intery = yend + gradient;

    /* Second endpoint */
    xend = (float)kc_floor_i32(x1 + 0.5f);
    yend = y1 + gradient * (xend - x1);
    xgap = kc_fpart(x1 + 0.5f);
    int32_t xpxl2 = (int32_t)xend;
    int32_t ypxl2 = kc_floor_i32(yend);
    if (steep) {
        kc_plot_cov(fb, stride, clip, ypxl2,     xpxl2, color, (1.0f - kc_fpart(yend)) * xgap);
        kc_plot_cov(fb, stride, clip, ypxl2 + 1, xpxl2, color, kc_fpart(yend) * xgap);
    } else {
        kc_plot_cov(fb, stride, clip, xpxl2, ypxl2,     color, (1.0f - kc_fpart(yend)) * xgap);
        kc_plot_cov(fb, stride, clip, xpxl2, ypxl2 + 1, color, kc_fpart(yend) * xgap);
    }

    /* Main loop */
    if (steep) {
        for (int32_t x = xpxl1 + 1; x < xpxl2; x++) {
            int32_t iy = kc_floor_i32(intery);
            float f = kc_fpart(intery);
            kc_plot_cov(fb, stride, clip, iy,     x, color, 1.0f - f);
            kc_plot_cov(fb, stride, clip, iy + 1, x, color, f);
            intery += gradient;
        }
    } else {
        for (int32_t x = xpxl1 + 1; x < xpxl2; x++) {
            int32_t iy = kc_floor_i32(intery);
            float f = kc_fpart(intery);
            kc_plot_cov(fb, stride, clip, x, iy,     color, 1.0f - f);
            kc_plot_cov(fb, stride, clip, x, iy + 1, color, f);
            intery += gradient;
        }
    }
}

static void kc_draw_line_bresenham(uint32_t *fb,
                                   uint32_t stride,
                                   kc_clip_t clip,
                                   int32_t x0,
                                   int32_t y0,
                                   int32_t x1,
                                   int32_t y1,
                                   uint32_t color)
{
    int32_t dx = (x1 >= x0) ? (x1 - x0) : (x0 - x1);
    int32_t sx = (x0 < x1) ? 1 : -1;
    int32_t dy = (y1 >= y0) ? -(y1 - y0) : -(y0 - y1);
    int32_t sy = (y0 < y1) ? 1 : -1;
    int32_t err = dx + dy;

    for (;;) {
        kc_plot(fb, stride, clip, x0, y0, color);
        if (x0 == x1 && y0 == y1) {
            break;
        }
        int32_t e2 = 2 * err;
        if (e2 >= dy) {
            err += dy;
            x0 += sx;
        }
        if (e2 <= dx) {
            err += dx;
            y0 += sy;
        }
    }
}

static void kc_draw_stroke_segment(uint32_t *fb,
                                   uint32_t stride,
                                   kc_clip_t clip,
                                   float x0,
                                   float y0,
                                   float x1,
                                   float y1,
                                   uint32_t color,
                                   uint8_t thickness,
                                   bool antialiased)
{
    uint8_t t = (thickness == 0U) ? 1U : ((thickness > 4U) ? 4U : thickness);
    bool steep = kc_fabsf(y1 - y0) > kc_fabsf(x1 - x0);
    int32_t start = -((int32_t)t / 2);

    for (uint8_t k = 0U; k < t; k++) {
        float off = (float)(start + (int32_t)k);
        float ox = steep ? off : 0.0f;
        float oy = steep ? 0.0f : off;
        if (antialiased) {
            kc_draw_line_wu(fb, stride, clip, x0 + ox, y0 + oy, x1 + ox, y1 + oy, color);
        } else {
            kc_draw_line_bresenham(fb, stride, clip,
                                   kc_floor_i32(x0 + ox + 0.5f),
                                   kc_floor_i32(y0 + oy + 0.5f),
                                   kc_floor_i32(x1 + ox + 0.5f),
                                   kc_floor_i32(y1 + oy + 0.5f),
                                   color);
        }
    }
}

static void kc_draw_rect_border(uint32_t *fb,
                                uint32_t stride,
                                kc_clip_t clip,
                                kira_chart_rect_t rect,
                                uint32_t color)
{
    if ((color >> 24) == 0U || rect.w <= 0 || rect.h <= 0) {
        return;
    }
    int32_t x0 = rect.x;
    int32_t y0 = rect.y;
    int32_t x1 = rect.x + rect.w - 1;
    int32_t y1 = rect.y + rect.h - 1;

    for (int32_t x = x0; x <= x1; x++) {
        kc_plot(fb, stride, clip, x, y0, color);
        if (y1 != y0) {
            kc_plot(fb, stride, clip, x, y1, color);
        }
    }
    for (int32_t y = y0 + 1; y < y1; y++) {
        kc_plot(fb, stride, clip, x0, y, color);
        if (x1 != x0) {
            kc_plot(fb, stride, clip, x1, y, color);
        }
    }
}

/* =========================================================================
 * Area Sparkline Renderer (kira_chart_draw_sparkline)
 * ========================================================================= */

int kira_chart_draw_sparkline(uint32_t *fb,
                              uint32_t fb_width,
                              uint32_t fb_height,
                              uint32_t fb_stride,
                              kira_chart_rect_t rect,
                              const kira_chart_series_t *series,
                              const kira_chart_sparkline_style_t *style)
{
    if (fb == NULL || series == NULL || fb_width == 0U || fb_height == 0U ||
        rect.w <= 0 || rect.h <= 0) {
        return KIRA_CHART_ERR_ARGS;
    }
    if (series->capacity == 0U || series->capacity > KIRA_CHART_MAX_SAMPLES) {
        return KIRA_CHART_ERR_ARGS;
    }

    uint32_t stride = (fb_stride == 0U) ? fb_width : fb_stride;
    if (stride < fb_width) {
        return KIRA_CHART_ERR_ARGS;
    }

    kira_chart_sparkline_style_t def_style;
    if (style == NULL) {
        kira_chart_sparkline_style_default(&def_style);
        style = &def_style;
    }

    kc_clip_t clip = kc_compute_clip(fb_width, fb_height, rect);
    if (clip.x0 >= clip.x1 || clip.y0 >= clip.y1) {
        return KIRA_CHART_OK;
    }

    /* 1. Panel background */
    if ((style->bg_color >> 24) != 0U) {
        kira_chart_fill_rect(fb, fb_width, fb_height, stride, rect, style->bg_color);
    }

    /* Compute inner plot region */
    int32_t pad = (int32_t)style->padding;
    if (pad * 2 >= rect.w) {
        pad = (rect.w > 1) ? (rect.w - 1) / 2 : 0;
    }
    int32_t pad_y = (int32_t)style->padding;
    if (pad_y * 2 >= rect.h) {
        pad_y = (rect.h > 1) ? (rect.h - 1) / 2 : 0;
    }

    int32_t plot_x0 = rect.x + pad;
    int32_t plot_y0 = rect.y + pad_y;
    int32_t plot_w  = rect.w - 2 * pad;
    int32_t plot_h  = rect.h - 2 * pad_y;
    if (plot_w < 1) { plot_w = 1; }
    if (plot_h < 1) { plot_h = 1; }
    int32_t plot_x1 = plot_x0 + plot_w - 1;
    int32_t plot_y1 = plot_y0 + plot_h - 1;

    /* 2. Horizontal gridlines */
    if ((style->grid_color >> 24) != 0U && style->grid_lines > 0U && plot_h > 2) {
        uint8_t gl = (style->grid_lines > 8U) ? 8U : style->grid_lines;
        for (uint8_t i = 1U; i <= gl; i++) {
            int32_t gy = plot_y0 + (int32_t)(((int64_t)i * (plot_h - 1)) / (int64_t)(gl + 1U));
            for (int32_t gx = plot_x0; gx <= plot_x1; gx++) {
                kc_plot(fb, stride, clip, gx, gy, style->grid_color);
            }
        }
    }

    uint32_t n = kira_chart_series_count(series);
    if (n == 0U) {
        kc_draw_rect_border(fb, stride, clip, rect, style->border_color);
        return KIRA_CHART_OK;
    }

    /* Extract chronological values and determine Y scale */
    float vals[KIRA_CHART_MAX_SAMPLES];
    float y_min = series->min_bound;
    float y_max = series->max_bound;

    for (uint32_t i = 0U; i < n; i++) {
        (void)kira_chart_series_get(series, i, &vals[i]);
    }

    if (series->auto_scale) {
        y_min = vals[0];
        y_max = vals[0];
        for (uint32_t i = 1U; i < n; i++) {
            if (vals[i] < y_min) { y_min = vals[i]; }
            if (vals[i] > y_max) { y_max = vals[i]; }
        }
        if ((y_max - y_min) < 1e-6f) {
            float margin = kc_fabsf(y_min) * 0.1f;
            if (margin < 1.0f) {
                margin = 1.0f;
            }
            y_min -= margin;
            y_max += margin;
        }
    } else if (y_max <= y_min) {
        y_max = y_min + 1.0f;
    }

    float y_span = y_max - y_min;

    /* 3. Optional dashed threshold line */
    if ((style->threshold_color >> 24) != 0U && kc_is_finite(style->threshold_value)) {
        if (style->threshold_value >= y_min && style->threshold_value <= y_max) {
            float tn = (style->threshold_value - y_min) / y_span;
            int32_t ty = plot_y1 - kc_floor_i32(tn * (float)(plot_h - 1) + 0.5f);
            for (int32_t tx = plot_x0; tx <= plot_x1; tx++) {
                if (((tx - plot_x0) & 3) < 2) {
                    kc_plot(fb, stride, clip, tx, ty, style->threshold_color);
                }
            }
        }
    }

    /* Map samples to floating-point plot coordinates */
    float sx[KIRA_CHART_MAX_SAMPLES];
    float sy[KIRA_CHART_MAX_SAMPLES];

    for (uint32_t i = 0U; i < n; i++) {
        float norm = kc_clampf((vals[i] - y_min) / y_span, 0.0f, 1.0f);
        if (n == 1U) {
            sx[i] = (float)plot_x1;
        } else {
            sx[i] = (float)plot_x0 + ((float)i * (float)(plot_w - 1)) / (float)(n - 1U);
        }
        sy[i] = (float)plot_y1 - norm * (float)(plot_h - 1);
    }

    /* 4. Alpha-blended vertical-gradient area fill under curve */
    if (((style->fill_top_color >> 24) != 0U) || ((style->fill_bot_color >> 24) != 0U)) {
        int32_t fill_x0 = (plot_x0 > clip.x0) ? plot_x0 : clip.x0;
        int32_t fill_x1 = (plot_x1 < clip.x1 - 1) ? plot_x1 : (clip.x1 - 1);

        for (int32_t px = fill_x0; px <= fill_x1; px++) {
            float cy;
            if (n == 1U) {
                cy = sy[0];
            } else if (plot_w <= 1) {
                cy = sy[n - 1U];
            } else {
                float pos = ((float)(px - plot_x0) * (float)(n - 1U)) / (float)(plot_w - 1);
                uint32_t idx = (uint32_t)kc_floor_i32(pos);
                if (idx >= n - 1U) {
                    idx = n - 2U;
                }
                float frac = kc_clampf(pos - (float)idx, 0.0f, 1.0f);
                cy = sy[idx] + frac * (sy[idx + 1U] - sy[idx]);
            }

            int32_t y_top = kc_floor_i32(cy);
            float top_cov = 1.0f - (cy - (float)y_top);

            if (y_top >= plot_y0 && y_top <= plot_y1) {
                uint8_t gt = (plot_h > 1)
                    ? (uint8_t)(((y_top - plot_y0) * 255) / (plot_h - 1))
                    : 0U;
                uint32_t col = kira_chart_lerp_color(style->fill_top_color,
                                                     style->fill_bot_color, gt);
                kc_plot_cov(fb, stride, clip, px, y_top, col, top_cov);
            }

            int32_t y_start = y_top + 1;
            if (y_start < clip.y0) {
                y_start = clip.y0;
            }
            int32_t y_end = (plot_y1 < clip.y1 - 1) ? plot_y1 : (clip.y1 - 1);

            for (int32_t py = y_start; py <= y_end; py++) {
                uint8_t gt = (plot_h > 1)
                    ? (uint8_t)(((py - plot_y0) * 255) / (plot_h - 1))
                    : 255U;
                uint32_t col = kira_chart_lerp_color(style->fill_top_color,
                                                     style->fill_bot_color, gt);
                kc_plot(fb, stride, clip, px, py, col);
            }
        }
    }

    /* 5. Crisp sparkline stroke */
    if ((style->line_color >> 24) != 0U) {
        if (n == 1U) {
            kc_draw_stroke_segment(fb, stride, clip,
                                   (float)plot_x0, sy[0],
                                   (float)plot_x1, sy[0],
                                   style->line_color,
                                   style->line_thickness,
                                   style->antialiased);
        } else {
            for (uint32_t i = 0U; i + 1U < n; i++) {
                kc_draw_stroke_segment(fb, stride, clip,
                                       sx[i], sy[i],
                                       sx[i + 1U], sy[i + 1U],
                                       style->line_color,
                                       style->line_thickness,
                                       style->antialiased);
            }
        }
    }

    /* 6. Latest-sample highlight dot (3x3 anti-aliased diamond/disc) */
    if ((style->dot_color >> 24) != 0U) {
        int32_t dx = kc_floor_i32(sx[n - 1U] + 0.5f);
        int32_t dy = kc_floor_i32(sy[n - 1U] + 0.5f);
        kc_plot(fb, stride, clip, dx,     dy,     style->dot_color);
        kc_plot(fb, stride, clip, dx - 1, dy,     style->dot_color);
        kc_plot(fb, stride, clip, dx + 1, dy,     style->dot_color);
        kc_plot(fb, stride, clip, dx,     dy - 1, style->dot_color);
        kc_plot(fb, stride, clip, dx,     dy + 1, style->dot_color);
        uint32_t corner_dot = kc_scale_alpha(style->dot_color, 110U);
        kc_plot(fb, stride, clip, dx - 1, dy - 1, corner_dot);
        kc_plot(fb, stride, clip, dx + 1, dy - 1, corner_dot);
        kc_plot(fb, stride, clip, dx - 1, dy + 1, corner_dot);
        kc_plot(fb, stride, clip, dx + 1, dy + 1, corner_dot);
    }

    /* 7. Optional 1px border */
    kc_draw_rect_border(fb, stride, clip, rect, style->border_color);

    return KIRA_CHART_OK;
}

/* =========================================================================
 * Horizontal Usage Meter Renderer (kira_chart_draw_bar)
 * ========================================================================= */

/*
 * Pure integer 4x4 subpixel super-sampled rounded-rectangle coverage [0..255].
 * Zero sqrt() / -lm dependency; O(1) fast path for non-corner interior pixels.
 */
static uint8_t kc_rounded_cov(int32_t lx, int32_t ly, int32_t w, int32_t h, int32_t r)
{
    if (r <= 0) {
        return 255U;
    }

    int32_t cx = -1;
    int32_t cy = -1;

    if (lx < r && ly < r) {
        cx = r;
        cy = r;
    } else if (lx >= w - r && ly < r) {
        cx = w - r;
        cy = r;
    } else if (lx < r && ly >= h - r) {
        cx = r;
        cy = h - r;
    } else if (lx >= w - r && ly >= h - r) {
        cx = w - r;
        cy = h - r;
    } else {
        return 255U;
    }

    /* Subpixel grid at 1/8 offsets: {1, 3, 5, 7} inside pixel [lx, lx+1) */
    int32_t r8 = r * 8;
    int32_t r2 = r8 * r8;
    int32_t base_x = lx * 8 - cx * 8;
    int32_t base_y = ly * 8 - cy * 8;
    uint32_t hits = 0U;

    for (int32_t sy = 1; sy <= 7; sy += 2) {
        int32_t dy = base_y + sy;
        int32_t dy2 = dy * dy;
        for (int32_t sx = 1; sx <= 7; sx += 2) {
            int32_t dx = base_x + sx;
            if (dx * dx + dy2 <= r2) {
                hits++;
            }
        }
    }

    return (uint8_t)((hits * 255U + 8U) / 16U);
}

int kira_chart_draw_bar(uint32_t *fb,
                        uint32_t fb_width,
                        uint32_t fb_height,
                        uint32_t fb_stride,
                        kira_chart_rect_t rect,
                        float value,
                        float min_val,
                        float max_val,
                        const kira_chart_bar_style_t *style)
{
    if (fb == NULL || fb_width == 0U || fb_height == 0U || rect.w <= 0 || rect.h <= 0) {
        return KIRA_CHART_ERR_ARGS;
    }

    uint32_t stride = (fb_stride == 0U) ? fb_width : fb_stride;
    if (stride < fb_width) {
        return KIRA_CHART_ERR_ARGS;
    }

    kira_chart_bar_style_t def_style;
    if (style == NULL) {
        kira_chart_bar_style_default(&def_style);
        style = &def_style;
    }

    kc_clip_t clip = kc_compute_clip(fb_width, fb_height, rect);
    if (clip.x0 >= clip.x1 || clip.y0 >= clip.y1) {
        return KIRA_CHART_OK;
    }

    /* Normalize value into [0.0f, 1.0f] */
    float ratio = 0.0f;
    if (kc_is_finite(value) && kc_is_finite(min_val) && kc_is_finite(max_val) && max_val > min_val) {
        ratio = kc_clampf((value - min_val) / (max_val - min_val), 0.0f, 1.0f);
    }

    /* Determine active fill start/end colors based on warning/critical thresholds */
    uint32_t c_start = style->fill_color;
    uint32_t c_end   = (style->fill_end_color != 0U) ? style->fill_end_color : style->fill_color;

    if ((style->crit_color >> 24) != 0U &&
        kc_is_finite(style->crit_threshold) &&
        ratio >= style->crit_threshold) {
        c_start = style->crit_color;
        c_end   = style->crit_color;
    } else if ((style->warn_color >> 24) != 0U &&
               kc_is_finite(style->warn_threshold) &&
               ratio >= style->warn_threshold) {
        c_start = style->warn_color;
        c_end   = style->warn_color;
    }

    int32_t r = (int32_t)style->corner_radius;
    int32_t max_r = ((rect.w < rect.h) ? rect.w : rect.h) / 2;
    if (r > max_r) {
        r = max_r;
    }

    float fill_px = ratio * (float)rect.w;
    bool has_track  = ((style->track_color >> 24) != 0U);
    bool has_fill   = ((c_start >> 24) != 0U || (c_end >> 24) != 0U) && (fill_px > 0.0f);
    bool has_border = ((style->border_color >> 24) != 0U);

    for (int32_t py = clip.y0; py < clip.y1; py++) {
        int32_t ly = py - rect.y;
        uint32_t *row = fb + (size_t)(uint32_t)py * (size_t)stride;

        for (int32_t px = clip.x0; px < clip.x1; px++) {
            int32_t lx = px - rect.x;
            uint8_t mask = kc_rounded_cov(lx, ly, rect.w, rect.h, r);
            if (mask == 0U) {
                continue;
            }

            uint32_t dst = row[px];

            /* Track background */
            if (has_track) {
                dst = kira_chart_blend_over(dst, kc_scale_alpha(style->track_color, mask));
            }

            /* Horizontal usage fill with sub-pixel right-edge anti-aliasing */
            if (has_fill && (float)lx < fill_px) {
                uint8_t edge_cov = 255U;
                if ((float)(lx + 1) > fill_px) {
                    edge_cov = kc_float_to_u8(fill_px - (float)lx);
                }
                uint8_t cov = (uint8_t)(((uint32_t)mask * (uint32_t)edge_cov + 127U) / 255U);
                if (cov > 0U) {
                    uint8_t gt = (rect.w > 1)
                        ? (uint8_t)(((int64_t)lx * 255) / (rect.w - 1))
                        : 0U;
                    uint32_t col = kira_chart_lerp_color(c_start, c_end, gt);
                    dst = kira_chart_blend_over(dst, kc_scale_alpha(col, cov));
                }
            }

            /* Optional 1px border respecting rounded corners */
            if (has_border) {
                bool on_edge = (lx == 0 || lx == rect.w - 1 || ly == 0 || ly == rect.h - 1);
                if (!on_edge && r > 0) {
                    /* Inner pixel of a rounded corner arc if any 4-neighbor is outside */
                    uint8_t n_cov = kc_rounded_cov(lx - 1, ly, rect.w, rect.h, r);
                    uint8_t s_cov = kc_rounded_cov(lx + 1, ly, rect.w, rect.h, r);
                    uint8_t u_cov = kc_rounded_cov(lx, ly - 1, rect.w, rect.h, r);
                    uint8_t d_cov = kc_rounded_cov(lx, ly + 1, rect.w, rect.h, r);
                    if (n_cov < 128U || s_cov < 128U || u_cov < 128U || d_cov < 128U) {
                        on_edge = true;
                    }
                }
                if (on_edge) {
                    dst = kira_chart_blend_over(dst, kc_scale_alpha(style->border_color, mask));
                }
            }

            row[px] = dst;
        }
    }

    /* Optional segment tick dividers */
    if ((style->tick_color >> 24) != 0U && style->segments > 1U && rect.w > 2) {
        for (uint8_t s = 1U; s < style->segments; s++) {
            int32_t tx = rect.x + (int32_t)(((int64_t)s * (int64_t)rect.w) / (int64_t)style->segments);
            if (tx < clip.x0 || tx >= clip.x1) {
                continue;
            }
            int32_t lx = tx - rect.x;
            for (int32_t py = clip.y0; py < clip.y1; py++) {
                int32_t ly = py - rect.y;
                uint8_t mask = kc_rounded_cov(lx, ly, rect.w, rect.h, r);
                if (mask > 0U) {
                    kc_plot(fb, stride, clip, tx, py, kc_scale_alpha(style->tick_color, mask));
                }
            }
        }
    }

    return KIRA_CHART_OK;
}
