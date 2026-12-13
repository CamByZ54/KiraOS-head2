#ifndef KIRA_DAMAGE_H
#define KIRA_DAMAGE_H

/*
 * KiraOS v1.2.0 — Compositor Damage / Dirty-Rect Tracker
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 * Provides:
 *   - Viewport-clamped dirty rectangle tracking with zero heap allocation
 *   - Iterative fixpoint merging of overlapping and edge-adjacent rectangles
 *   - Minimum-waste coalescing on capacity overflow
 *   - Configurable full-frame damage fallback threshold (default 65% of screen)
 *   - Exact pixel area and savings computation (including sweep-line union area)
 *   - Damage expansion (for glassmorphic blur/shadow halos), moved-rect helper,
 *     multi-frame damage union (swapchain buffer age), and intersection queries
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DAMAGE_VERSION               "1.2.0"
#define KIRA_DAMAGE_MAX_RECTS             64U
#define KIRA_DAMAGE_DEFAULT_THRESHOLD_PCT 65.0f

/* =========================================================================
 * Rectangle Geometry
 * ========================================================================= */

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_damage_rect_t;

kira_damage_rect_t kira_damage_rect_make(int32_t x, int32_t y, int32_t w, int32_t h);
bool               kira_damage_rect_is_empty(kira_damage_rect_t r);
bool               kira_damage_rect_equals(kira_damage_rect_t a, kira_damage_rect_t b);
uint64_t           kira_damage_rect_area(kira_damage_rect_t r);
kira_damage_rect_t kira_damage_rect_clamp(kira_damage_rect_t r,
                                          int32_t viewport_w,
                                          int32_t viewport_h);
bool               kira_damage_rect_intersects(kira_damage_rect_t a, kira_damage_rect_t b);
bool               kira_damage_rect_touches_or_overlaps(kira_damage_rect_t a,
                                                        kira_damage_rect_t b);
kira_damage_rect_t kira_damage_rect_union(kira_damage_rect_t a, kira_damage_rect_t b);
kira_damage_rect_t kira_damage_rect_intersection(kira_damage_rect_t a, kira_damage_rect_t b);

/*
 * Computes the exact pixel area of the union of an arbitrary array of
 * rectangles (which may overlap arbitrarily) via coordinate-compressed
 * vertical sweep-line integration.
 */
uint64_t           kira_damage_exact_union_area(const kira_damage_rect_t *rects, size_t count);

/* =========================================================================
 * Damage Tracker State & Metrics
 * ========================================================================= */

typedef struct {
    int32_t            viewport_w;
    int32_t            viewport_h;
    float              threshold_pct; /* Full-frame fallback threshold (0..100) */
    kira_damage_rect_t rects[KIRA_DAMAGE_MAX_RECTS];
    size_t             count;
    uint32_t           submitted_rects;
    uint32_t           merge_count;
    bool               full_frame;
    bool               fallback_triggered;
} kira_damage_tracker_t;

typedef struct {
    uint64_t viewport_pixels;    /* viewport_w * viewport_h */
    uint64_t dirty_pixels;       /* Exact pixel area scheduled for repaint */
    uint64_t saved_pixels;       /* viewport_pixels - dirty_pixels */
    double   dirty_pct;          /* (dirty_pixels / viewport_pixels) * 100 */
    double   savings_pct;        /* (saved_pixels / viewport_pixels) * 100 */
    size_t   rect_count;         /* Active merged dirty rect count */
    uint32_t submitted_rects;    /* In-viewport rects submitted this frame */
    uint32_t merge_count;        /* Pairwise merges performed this frame */
    bool     full_frame;         /* True when full viewport is damaged */
    bool     fallback_triggered; /* True when threshold caused full-frame fallback */
} kira_damage_stats_t;

/*
 * Initializes a damage tracker for a viewport of (viewport_w, viewport_h).
 * If threshold_pct < 0.0f, KIRA_DAMAGE_DEFAULT_THRESHOLD_PCT (65.0f) is used.
 * Values > 100.0f are clamped to 100.0f.
 * Returns false if tracker is NULL or viewport dimensions are negative.
 */
bool kira_damage_init(kira_damage_tracker_t *tracker,
                      int32_t viewport_w,
                      int32_t viewport_h,
                      float threshold_pct);

/* Clears all dirty rectangles and per-frame counters while preserving viewport/threshold. */
void kira_damage_reset(kira_damage_tracker_t *tracker);

/* Updates viewport size, resets prior rects, and marks full-frame damage if non-empty. */
bool kira_damage_resize(kira_damage_tracker_t *tracker,
                        int32_t viewport_w,
                        int32_t viewport_h);

/* Updates full-frame fallback threshold (0..100; <0 uses default) and re-evaluates fallback. */
void kira_damage_set_threshold(kira_damage_tracker_t *tracker, float threshold_pct);

/*
 * Submits a dirty rectangle, clamping it to the viewport, merging overlapping
 * or edge-adjacent rectangles to fixpoint, and triggering full-frame fallback
 * if dirty pixel area exceeds threshold_pct of viewport area.
 * Returns true if the clamped rectangle was non-empty.
 */
bool kira_damage_add_rect(kira_damage_tracker_t *tracker, kira_damage_rect_t rect);

/* Convenience wrapper for kira_damage_add_rect(tracker, {x, y, w, h}). */
bool kira_damage_add_xywh(kira_damage_tracker_t *tracker,
                          int32_t x,
                          int32_t y,
                          int32_t w,
                          int32_t h);

/* Marks both old_rect and new_rect dirty (for moving windows, cursors, or sprites). */
bool kira_damage_add_moved_rect(kira_damage_tracker_t *tracker,
                                kira_damage_rect_t old_rect,
                                kira_damage_rect_t new_rect);

/* Marks the entire viewport as damaged. */
void kira_damage_mark_full(kira_damage_tracker_t *tracker);

/*
 * Expands every tracked dirty rectangle outward by pad_px pixels on all four
 * sides (clamped to viewport), re-merges newly overlapping/adjacent rects,
 * and re-evaluates the full-frame fallback threshold.
 */
void kira_damage_expand(kira_damage_tracker_t *tracker, int32_t pad_px);

/* Unions all dirty rectangles from src into dst (e.g., swapchain buffer-age accumulation). */
void kira_damage_union_tracker(kira_damage_tracker_t *dst,
                               const kira_damage_tracker_t *src);

/* Queries */
bool                      kira_damage_is_empty(const kira_damage_tracker_t *tracker);
bool                      kira_damage_is_full_frame(const kira_damage_tracker_t *tracker);
size_t                    kira_damage_rect_count(const kira_damage_tracker_t *tracker);
const kira_damage_rect_t *kira_damage_get_rects(const kira_damage_tracker_t *tracker,
                                                size_t *out_count);
kira_damage_rect_t        kira_damage_bounds(const kira_damage_tracker_t *tracker);
bool                      kira_damage_intersects(const kira_damage_tracker_t *tracker,
                                                 kira_damage_rect_t query);

/* Pixel area & savings */
uint64_t kira_damage_viewport_area(const kira_damage_tracker_t *tracker);
uint64_t kira_damage_dirty_area(const kira_damage_tracker_t *tracker);
uint64_t kira_damage_saved_area(const kira_damage_tracker_t *tracker);
double   kira_damage_savings_pct(const kira_damage_tracker_t *tracker);
void     kira_damage_get_stats(const kira_damage_tracker_t *tracker,
                               kira_damage_stats_t *out_stats);

/* =========================================================================
 * DRM FB_DAMAGE_CLIPS & 0%-Idle GPU Sleep Gate (K7 Phase-1)
 * ========================================================================= */

typedef struct {
    int32_t x1;
    int32_t y1;
    int32_t x2;
    int32_t y2;
} kira_damage_drm_clip_t;

/*
 * Converts tracked dirty rectangles into clamped [0..fb_w] x [0..fb_h]
 * DRM FB_DAMAGE_CLIPS (x1, y1, x2, y2 with x2 > x1 && y2 > y1).
 * When full-frame damage is set, emits 1 clip {0, 0, fb_w, fb_h}.
 * Zero heap allocations. Returns the number of emitted clips (<= cap).
 */
size_t kira_damage_build_drm_clips(const kira_damage_tracker_t *t,
                                   int32_t fb_w,
                                   int32_t fb_h,
                                   kira_damage_drm_clip_t *out,
                                   size_t cap);

/*
 * Returns true iff active_springs == 0 AND tracker has zero pending dirty
 * rectangles and !full_frame, enabling 0%-idle GPU RC6/GFXOFF sleep.
 */
bool kira_damage_can_gpu_sleep(const kira_damage_tracker_t *t,
                               size_t active_springs);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DAMAGE_H */
