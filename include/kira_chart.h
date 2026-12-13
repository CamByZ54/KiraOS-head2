#ifndef KIRA_CHART_H
#define KIRA_CHART_H

/*
 * KiraOS v1.1.0 — ARGB32 Sparkline & Telemetry Chart Renderer
 *
 * Pure C11, 100% self-contained (zero -lm or external library dependencies).
 * Operates directly on a caller-supplied ARGB32 (0xAARRGGBB) framebuffer
 * (uint32_t *fb, width, height, stride_px) to render:
 *   - Fixed-capacity ring-buffered telemetry history (kira_chart_series_t)
 *     with O(1) push, chronological indexing, and live min/max/avg/delta stats
 *   - Crisp alpha-blended area sparklines (kira_chart_draw_sparkline) with
 *     vertical gradient fills, Xiaolin Wu anti-aliased strokes, gridlines,
 *     warning threshold lines, and latest-sample highlight markers
 *   - Horizontal usage meters / progress bars (kira_chart_draw_bar) with
 *     sub-pixel right-edge anti-aliasing, rounded corners, gradient fills,
 *     warning/critical threshold coloring, and segment ticks
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CHART_VERSION          "1.1.0"

/* Status / error codes */
#define KIRA_CHART_OK                0
#define KIRA_CHART_ERR_ARGS         -1
#define KIRA_CHART_ERR_BOUNDS       -2
#define KIRA_CHART_ERR_EMPTY        -3

/* Telemetry ring-buffer capacity bounds */
#define KIRA_CHART_MAX_SAMPLES      256U
#define KIRA_CHART_DEFAULT_SAMPLES  64U

/* Pack / unpack ARGB32 (0xAARRGGBB) channels */
#define KIRA_CHART_ARGB(a, r, g, b) \
    (((uint32_t)((a) & 0xFFU) << 24) | \
     ((uint32_t)((r) & 0xFFU) << 16) | \
     ((uint32_t)((g) & 0xFFU) << 8)  | \
     ((uint32_t)((b) & 0xFFU)))

static inline uint8_t kira_chart_argb_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_chart_argb_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_chart_argb_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_chart_argb_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* Default KiraOS telemetry palette (ARGB32) */
#define KIRA_CHART_COLOR_PANEL_BG       0xD8141822U
#define KIRA_CHART_COLOR_PANEL_BORDER   0x55425068U
#define KIRA_CHART_COLOR_GRID           0x2890A4C0U
#define KIRA_CHART_COLOR_CYAN_LINE      0xFF38BDF8U
#define KIRA_CHART_COLOR_CYAN_FILL_TOP  0x8838BDF8U
#define KIRA_CHART_COLOR_CYAN_FILL_BOT  0x0838BDF8U
#define KIRA_CHART_COLOR_MINT_LINE      0xFF34D399U
#define KIRA_CHART_COLOR_AMBER_WARN     0xFFFBBF24U
#define KIRA_CHART_COLOR_CORAL_CRIT     0xFFF87171U
#define KIRA_CHART_COLOR_TRACK_BG       0xB0222938U
#define KIRA_CHART_COLOR_DOT_WHITE      0xFFFFFFFFU

/* Signed pixel-space rectangle (automatically clipped to framebuffer bounds) */
typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_chart_rect_t;

/* =========================================================================
 * Ring-Buffered Telemetry History
 * ========================================================================= */

typedef struct {
    float    samples[KIRA_CHART_MAX_SAMPLES];
    uint32_t capacity;      /* Active window size [1..KIRA_CHART_MAX_SAMPLES] */
    uint32_t head;          /* Next write slot in samples[] */
    uint32_t count;         /* Valid samples stored (<= capacity) */
    uint64_t total_pushed;  /* Total valid samples pushed since init/clear */
    float    min_bound;     /* Fixed Y-axis min when auto_scale == false */
    float    max_bound;     /* Fixed Y-axis max when auto_scale == false */
    bool     auto_scale;    /* Dynamically scale Y-axis to window [min, max] */
} kira_chart_series_t;

typedef struct {
    uint32_t count;
    float    min_val;
    float    max_val;
    float    avg_val;
    float    latest_val;
    float    delta_val;     /* latest_val - oldest_val */
} kira_chart_stats_t;

/*
 * Initializes a ring-buffered telemetry series.
 * If capacity == 0, KIRA_CHART_DEFAULT_SAMPLES is used.
 * Returns KIRA_CHART_OK or KIRA_CHART_ERR_ARGS if s is NULL, capacity > max,
 * or bounds are non-finite / inverted when auto_scale is false.
 */
int kira_chart_series_init(kira_chart_series_t *s,
                           uint32_t capacity,
                           float min_bound,
                           float max_bound,
                           bool auto_scale);

/* Clears all samples while preserving capacity and Y-axis scaling settings. */
void kira_chart_series_clear(kira_chart_series_t *s);

/*
 * Pushes a new telemetry sample into the ring buffer in O(1) time.
 * Overwrites the oldest sample once full. Rejects NaN / Inf values.
 */
int kira_chart_series_push(kira_chart_series_t *s, float value);

/* Returns the number of valid samples currently stored in the series. */
uint32_t kira_chart_series_count(const kira_chart_series_t *s);

/*
 * Reads a sample by chronological index (0 = oldest, count - 1 = newest).
 * Returns KIRA_CHART_OK, KIRA_CHART_ERR_ARGS, or KIRA_CHART_ERR_BOUNDS.
 */
int kira_chart_series_get(const kira_chart_series_t *s,
                          uint32_t chronological_index,
                          float *out_val);

/* Reads the most recently pushed sample. Returns KIRA_CHART_ERR_EMPTY if empty. */
int kira_chart_series_latest(const kira_chart_series_t *s, float *out_val);

/* Computes min, max, average, latest, and delta over the active ring window. */
int kira_chart_series_stats(const kira_chart_series_t *s,
                            kira_chart_stats_t *out_stats);

/* =========================================================================
 * Sparkline & Horizontal Usage Meter Styles
 * ========================================================================= */

typedef struct {
    uint32_t bg_color;         /* Panel background fill (0 = transparent) */
    uint32_t border_color;     /* Optional 1px border (0 = none) */
    uint32_t grid_color;       /* Horizontal gridline color (0 = none) */
    uint32_t fill_top_color;   /* Area fill ARGB32 at curve top (0 = no fill) */
    uint32_t fill_bot_color;   /* Area fill ARGB32 at baseline */
    uint32_t line_color;       /* Sparkline stroke ARGB32 */
    uint32_t dot_color;        /* Latest-sample indicator dot (0 = none) */
    uint32_t threshold_color;  /* Optional dashed warning line (0 = none) */
    float    threshold_value;  /* Y value for threshold line */
    uint8_t  grid_lines;       /* Number of interior horizontal gridlines (0..8) */
    uint8_t  line_thickness;   /* Stroke thickness in pixels (1..4, default 1) */
    uint8_t  padding;          /* Inner plot padding in pixels */
    bool     antialiased;      /* Xiaolin Wu anti-aliased stroke rendering */
} kira_chart_sparkline_style_t;

typedef struct {
    uint32_t track_color;      /* Unfilled bar track background ARGB32 */
    uint32_t fill_color;       /* Primary fill color (or left gradient start) */
    uint32_t fill_end_color;   /* Optional right gradient end (0 = solid fill) */
    uint32_t warn_color;       /* Override color when ratio >= warn_threshold (0 = off) */
    uint32_t crit_color;       /* Override color when ratio >= crit_threshold (0 = off) */
    uint32_t border_color;     /* Optional 1px outer border (0 = none) */
    uint32_t tick_color;       /* Optional segment tick marks (0 = none) */
    float    warn_threshold;   /* Normalized [0..1] warning threshold (e.g. 0.75f) */
    float    crit_threshold;   /* Normalized [0..1] critical threshold (e.g. 0.90f) */
    uint8_t  segments;         /* Number of equal divisions for tick marks (0 = none) */
    uint8_t  corner_radius;    /* Anti-aliased rounded corner radius in pixels */
} kira_chart_bar_style_t;

/* Populates default KiraOS dark-glass styles. */
void kira_chart_sparkline_style_default(kira_chart_sparkline_style_t *style);
void kira_chart_bar_style_default(kira_chart_bar_style_t *style);

/* =========================================================================
 * ARGB32 Pixel Blending & Chart Rendering Functions
 * ========================================================================= */

/* Porter-Duff source-over alpha blend of straight-alpha ARGB32 src onto dst. */
uint32_t kira_chart_blend_over(uint32_t dst, uint32_t src);

/* Linearly interpolates two ARGB32 colors by factor t in [0..255]. */
uint32_t kira_chart_lerp_color(uint32_t c0, uint32_t c1, uint8_t t);

/* Alpha-blends a solid ARGB32 rectangle clipped to the framebuffer bounds. */
void kira_chart_fill_rect(uint32_t *fb,
                          uint32_t fb_width,
                          uint32_t fb_height,
                          uint32_t fb_stride,
                          kira_chart_rect_t rect,
                          uint32_t color);

/*
 * Renders an alpha-blended area sparkline from `series` into `rect` on the
 * caller-supplied ARGB32 framebuffer (`fb_stride` in pixels; 0 uses `fb_width`).
 * If `style` is NULL, default styling is applied.
 * Returns KIRA_CHART_OK on success or negative error code on invalid args.
 */
int kira_chart_draw_sparkline(uint32_t *fb,
                              uint32_t fb_width,
                              uint32_t fb_height,
                              uint32_t fb_stride,
                              kira_chart_rect_t rect,
                              const kira_chart_series_t *series,
                              const kira_chart_sparkline_style_t *style);

/*
 * Renders a horizontal usage meter / progress bar into `rect` on the
 * caller-supplied ARGB32 framebuffer (`fb_stride` in pixels; 0 uses `fb_width`).
 * `value` is normalized against [min_val, max_val] and clamped to [0, 1].
 * If `style` is NULL, default styling is applied.
 * Returns KIRA_CHART_OK on success or negative error code on invalid args.
 */
int kira_chart_draw_bar(uint32_t *fb,
                        uint32_t fb_width,
                        uint32_t fb_height,
                        uint32_t fb_stride,
                        kira_chart_rect_t rect,
                        float value,
                        float min_val,
                        float max_val,
                        const kira_chart_bar_style_t *style);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CHART_H */
