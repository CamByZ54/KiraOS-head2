#ifndef KIRA_HUD_H
#define KIRA_HUD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_HUD_OK                0
#define KIRA_HUD_ERR_INVALID      -1
#define KIRA_HUD_ERR_EMPTY        -2
#define KIRA_HUD_ERR_BUFFER_SMALL -3

/* Ring buffer capacity (power of two for fast wrap-around) */
#define KIRA_HUD_RING_CAPACITY     256U
#define KIRA_HUD_MAX_TAG_LEN       32U
#define KIRA_HUD_DEFAULT_TARGET_FPS 60U
#define KIRA_HUD_DEFAULT_GRAPH_LEN 16U

typedef enum {
    KIRA_HUD_PACING_UNKNOWN = 0,
    KIRA_HUD_PACING_SMOOTH  = 1,
    KIRA_HUD_PACING_STUTTER = 2,
    KIRA_HUD_PACING_SEVERE  = 3
} kira_hud_pacing_grade_t;

typedef struct {
    uint32_t target_fps;           /* Reference FPS for budget/pacing (0 => 60) */
    uint32_t min_frame_us;         /* Optional clamp floor in us (0 => unclamped) */
    uint32_t max_frame_us;         /* Optional clamp ceiling in us (0 => unclamped) */
    uint32_t stutter_threshold_us; /* Explicit stutter threshold in us (0 => auto) */
    bool     show_graph;           /* Append compact ASCII frame-time sparkline */
    uint8_t  graph_width;          /* Sparkline width in chars (0 => default 16) */
    char     tag[KIRA_HUD_MAX_TAG_LEN]; /* HUD label prefix (default "KiraHUD") */
} kira_hud_config_t;

typedef struct {
    uint64_t                total_frames;  /* Total frames pushed since init/reset */
    size_t                  sample_count;  /* Active samples in ring buffer (0..256) */
    double                  fps;           /* Live average FPS over active window */
    double                  instant_fps;   /* Instantaneous FPS of most recent frame */
    double                  avg_frame_ms;  /* Average frame time in milliseconds */
    double                  min_frame_ms;  /* Fastest frame time in milliseconds */
    double                  max_spike_ms;  /* Worst frame-time spike in milliseconds */
    double                  p99_frame_ms;  /* Slowest 1% tail average frame time (ms) */
    double                  p999_frame_ms; /* Slowest 0.1% tail average frame time (ms) */
    double                  fps_1_low;     /* 1%-low FPS derived from slowest 1% frames */
    double                  fps_0_1_low;   /* 0.1%-low FPS derived from slowest 0.1% frames */
    double                  jitter_ms;     /* Mean absolute consecutive frame delta (ms) */
    double                  stddev_ms;     /* Frame-time standard deviation (ms) */
    uint32_t                stutter_count; /* Frames in window exceeding stutter threshold */
    kira_hud_pacing_grade_t pacing_grade;  /* Frame-pacing quality classification */
} kira_hud_metrics_t;

typedef struct {
    uint32_t          frames_us[KIRA_HUD_RING_CAPACITY];
    size_t            head;
    size_t            count;
    uint64_t          total_frames;
    uint64_t          sum_us;
    uint64_t          last_timestamp_us;
    bool              has_timestamp;
    uint32_t          last_frame_us;
    kira_hud_config_t config;
    bool              initialized;
} kira_hud_t;

/* Returns a default MangoHud-style configuration (60 FPS target, "KiraHUD" tag). */
kira_hud_config_t kira_hud_default_config(void);

/* Initializes the HUD engine. If config is NULL, uses kira_hud_default_config(). */
int kira_hud_init(kira_hud_t *hud, const kira_hud_config_t *config);

/* Resets all collected frame samples and counters while keeping configuration. */
void kira_hud_reset(kira_hud_t *hud);

/* Records a single frame duration in microseconds (must be > 0). */
int kira_hud_push_frame_us(kira_hud_t *hud, uint32_t frame_time_us);

/* Records a monotonic timestamp in microseconds. The first call establishes the
 * baseline timestamp; subsequent strictly increasing calls record the delta. */
int kira_hud_tick_us(kira_hud_t *hud, uint64_t now_us);

/* Computes live FPS, avg frame time, 1%-low FPS, 0.1%-low FPS, max spike,
 * jitter, stddev, stutter count, and pacing grade from the ring buffer. */
int kira_hud_compute(const kira_hud_t *hud, kira_hud_metrics_t *out);

/* Copies active frame times in chronological order (oldest to newest) into out_us.
 * Returns the number of samples copied. */
size_t kira_hud_copy_history(const kira_hud_t *hud,
                             uint32_t *out_us,
                             size_t max_count);

/* Renders a compact single-line ASCII frame-time graph of the most recent frames. */
int kira_hud_format_frametime_graph(const kira_hud_t *hud,
                                    char *buf,
                                    size_t cap,
                                    size_t width);

/* Formats a compact single-line gaming HUD overlay string from precomputed metrics.
 * Optional graph string may be NULL or empty. */
int kira_hud_format_metrics(const kira_hud_metrics_t *metrics,
                            const kira_hud_config_t *config,
                            const char *graph,
                            char *buf,
                            size_t cap);

/* Computes metrics and formats the compact single-line gaming HUD overlay string. */
int kira_hud_format_line(const kira_hud_t *hud, char *buf, size_t cap);

/* Returns a short human-readable string for a pacing grade. */
const char *kira_hud_pacing_grade_str(kira_hud_pacing_grade_t grade);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HUD_H */
