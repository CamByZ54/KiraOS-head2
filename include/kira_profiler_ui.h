#ifndef KIRA_PROFILER_UI_H
#define KIRA_PROFILER_UI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes */
#define KIRA_PROFUI_OK                0
#define KIRA_PROFUI_ERR_INVALID      (-1)
#define KIRA_PROFUI_ERR_EMPTY        (-2)
#define KIRA_PROFUI_ERR_BUFFER_SMALL (-3)

/* Profiler ring buffer and frame-time thresholds (microseconds) */
#define KIRA_PROFUI_RING_CAPACITY       120U
#define KIRA_PROFUI_TARGET_60FPS_US     16667U
#define KIRA_PROFUI_WARN_30FPS_US       33333U
#define KIRA_PROFUI_GRAPH_MAX_US        50000U

/* Framebuffer 32-bit pixel formats */
typedef enum {
    /* Packed 32-bit ARGB: bits [31:24]=A, [23:16]=R, [15:8]=G, [7:0]=B */
    KIRA_PROFUI_FMT_ARGB32 = 0,
    /* Packed 32-bit BGRA: bits [31:24]=B, [23:16]=G, [15:8]=R, [7:0]=A */
    KIRA_PROFUI_FMT_BGRA32 = 1
} kira_profui_pixel_format_t;

/* Computed frame-time statistics over the active rolling window */
typedef struct {
    double   fps_avg;
    uint32_t p50_us;
    uint32_t p95_us;
    uint32_t p99_us;
    uint32_t min_us;
    uint32_t max_us;
    uint32_t dropped_frames; /* Active-window frames with frametime > 16667 us */
    size_t   sample_count;   /* Active samples in ring buffer (0..120) */
    uint64_t total_frames;   /* Total frames recorded since init/reset */
} kira_profui_stats_t;

/* Compositor frame-time profiler & HUD overlay context */
typedef struct {
    uint32_t                   frames_us[KIRA_PROFUI_RING_CAPACITY];
    size_t                     head;
    size_t                     count;
    uint64_t                   total_frames;
    kira_profui_pixel_format_t pixel_format;
    bool                       initialized;
} kira_profui_ctx_t;

/* Initializes the profiler context (defaults to ARGB32 pixel format). */
int kira_profui_init(kira_profui_ctx_t *ctx);

/* Resets all recorded frame samples and counters while preserving pixel format. */
void kira_profui_reset(kira_profui_ctx_t *ctx);

/* Configures the target framebuffer pixel format (ARGB32 or BGRA32). */
int kira_profui_set_pixel_format(kira_profui_ctx_t *ctx,
                                 kira_profui_pixel_format_t format);

/* Records a single frame duration (microseconds, must be > 0) into the
 * 120-frame rolling ring buffer. */
int kira_profui_record_frame(kira_profui_ctx_t *ctx, uint32_t frametime_us);

/* Computes exact nearest-rank percentiles (p50/p95/p99), min/max, average FPS,
 * and dropped frame count (> 16667 us) over the active rolling window. */
int kira_profui_compute_stats(const kira_profui_ctx_t *ctx,
                              kira_profui_stats_t *out_stats);

/* Renders the translucent dark-glass HUD overlay with color-coded frame-time
 * bars (green <= 16.6ms, amber <= 33.3ms, red > 33.3ms) and a 60 FPS target
 * line directly into the ARGB32/BGRA32 framebuffer, strictly clipped to
 * [0, fb_w) x [0, fb_h). */
int kira_profui_render_overlay(const kira_profui_ctx_t *ctx,
                               uint32_t *fb,
                               int32_t fb_w,
                               int32_t fb_h,
                               int32_t x,
                               int32_t y,
                               int32_t w,
                               int32_t h);

/* Exports current profiler statistics as a compact JSON object into buf.
 * Returns the number of bytes written (excluding NUL) on success, or a
 * negative KIRA_PROFUI_ERR_* code on error. */
int kira_profui_export_json(const kira_profui_ctx_t *ctx,
                            char *buf,
                            size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROFILER_UI_H */
