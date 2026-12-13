/*
 * KiraOS v1.2.0 — Compositor Damage / Dirty-Rect Tracker
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 */

#include "kira_damage.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_DAMAGE_STACK_SWEEP_MAX 256U

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

static uint64_t sat_add_u64(uint64_t a, uint64_t b)
{
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

static uint64_t sat_mul_u64(uint64_t a, uint64_t b)
{
    if (a == 0ULL || b == 0ULL) {
        return 0ULL;
    }
    if (a > UINT64_MAX / b) {
        return UINT64_MAX;
    }
    return a * b;
}

static int64_t clamp_i64(int64_t v, int64_t lo, int64_t hi)
{
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static float sanitize_threshold(float threshold_pct)
{
    /* NaN check without <math.h>: NaN != NaN */
    if (threshold_pct != threshold_pct || threshold_pct < 0.0f) {
        return KIRA_DAMAGE_DEFAULT_THRESHOLD_PCT;
    }
    if (threshold_pct > 100.0f) {
        return 100.0f;
    }
    return threshold_pct;
}

static void sort_i64(int64_t *arr, size_t n)
{
    for (size_t i = 1; i < n; ++i) {
        int64_t key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            --j;
        }
        arr[j] = key;
    }
}

typedef struct {
    int64_t y1;
    int64_t y2;
} y_interval_t;

static void sort_y_intervals(y_interval_t *arr, size_t n)
{
    for (size_t i = 1; i < n; ++i) {
        y_interval_t key = arr[i];
        size_t j = i;
        while (j > 0 && (arr[j - 1].y1 > key.y1 ||
                         (arr[j - 1].y1 == key.y1 && arr[j - 1].y2 > key.y2))) {
            arr[j] = arr[j - 1];
            --j;
        }
        arr[j] = key;
    }
}

/* =========================================================================
 * Rectangle Geometry
 * ========================================================================= */

kira_damage_rect_t kira_damage_rect_make(int32_t x, int32_t y, int32_t w, int32_t h)
{
    kira_damage_rect_t r;
    r.x = x;
    r.y = y;
    r.w = w;
    r.h = h;
    return r;
}

bool kira_damage_rect_is_empty(kira_damage_rect_t r)
{
    return r.w <= 0 || r.h <= 0;
}

bool kira_damage_rect_equals(kira_damage_rect_t a, kira_damage_rect_t b)
{
    if (kira_damage_rect_is_empty(a) && kira_damage_rect_is_empty(b)) {
        return true;
    }
    return a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h;
}

uint64_t kira_damage_rect_area(kira_damage_rect_t r)
{
    if (kira_damage_rect_is_empty(r)) {
        return 0ULL;
    }
    return (uint64_t)(int64_t)r.w * (uint64_t)(int64_t)r.h;
}

kira_damage_rect_t kira_damage_rect_clamp(kira_damage_rect_t r,
                                          int32_t viewport_w,
                                          int32_t viewport_h)
{
    kira_damage_rect_t empty = {0, 0, 0, 0};
    if (viewport_w <= 0 || viewport_h <= 0 || kira_damage_rect_is_empty(r)) {
        return empty;
    }

    int64_t x1 = clamp_i64((int64_t)r.x, 0, (int64_t)viewport_w);
    int64_t y1 = clamp_i64((int64_t)r.y, 0, (int64_t)viewport_h);
    int64_t x2 = clamp_i64((int64_t)r.x + (int64_t)r.w, 0, (int64_t)viewport_w);
    int64_t y2 = clamp_i64((int64_t)r.y + (int64_t)r.h, 0, (int64_t)viewport_h);

    if (x2 <= x1 || y2 <= y1) {
        return empty;
    }

    kira_damage_rect_t out;
    out.x = (int32_t)x1;
    out.y = (int32_t)y1;
    out.w = (int32_t)(x2 - x1);
    out.h = (int32_t)(y2 - y1);
    return out;
}

bool kira_damage_rect_intersects(kira_damage_rect_t a, kira_damage_rect_t b)
{
    if (kira_damage_rect_is_empty(a) || kira_damage_rect_is_empty(b)) {
        return false;
    }
    int64_t ax1 = (int64_t)a.x;
    int64_t ay1 = (int64_t)a.y;
    int64_t ax2 = ax1 + (int64_t)a.w;
    int64_t ay2 = ay1 + (int64_t)a.h;

    int64_t bx1 = (int64_t)b.x;
    int64_t by1 = (int64_t)b.y;
    int64_t bx2 = bx1 + (int64_t)b.w;
    int64_t by2 = by1 + (int64_t)b.h;

    return ax1 < bx2 && bx1 < ax2 && ay1 < by2 && by1 < ay2;
}

bool kira_damage_rect_touches_or_overlaps(kira_damage_rect_t a, kira_damage_rect_t b)
{
    if (kira_damage_rect_is_empty(a) || kira_damage_rect_is_empty(b)) {
        return false;
    }
    int64_t ax1 = (int64_t)a.x;
    int64_t ay1 = (int64_t)a.y;
    int64_t ax2 = ax1 + (int64_t)a.w;
    int64_t ay2 = ay1 + (int64_t)a.h;

    int64_t bx1 = (int64_t)b.x;
    int64_t by1 = (int64_t)b.y;
    int64_t bx2 = bx1 + (int64_t)b.w;
    int64_t by2 = by1 + (int64_t)b.h;

    /*
     * Matches strict interior overlap as well as horizontal or vertical edge
     * adjacency, while intentionally excluding single-point corner contact.
     */
    bool h_touch_v_overlap = (ax1 <= bx2 && bx1 <= ax2) && (ay1 < by2 && by1 < ay2);
    bool v_touch_h_overlap = (ay1 <= by2 && by1 <= ay2) && (ax1 < bx2 && bx1 < ax2);
    return h_touch_v_overlap || v_touch_h_overlap;
}

kira_damage_rect_t kira_damage_rect_union(kira_damage_rect_t a, kira_damage_rect_t b)
{
    bool a_empty = kira_damage_rect_is_empty(a);
    bool b_empty = kira_damage_rect_is_empty(b);
    if (a_empty && b_empty) {
        return kira_damage_rect_make(0, 0, 0, 0);
    }
    if (a_empty) {
        return b;
    }
    if (b_empty) {
        return a;
    }

    int64_t ax1 = (int64_t)a.x;
    int64_t ay1 = (int64_t)a.y;
    int64_t ax2 = ax1 + (int64_t)a.w;
    int64_t ay2 = ay1 + (int64_t)a.h;

    int64_t bx1 = (int64_t)b.x;
    int64_t by1 = (int64_t)b.y;
    int64_t bx2 = bx1 + (int64_t)b.w;
    int64_t by2 = by1 + (int64_t)b.h;

    int64_t x1 = ax1 < bx1 ? ax1 : bx1;
    int64_t y1 = ay1 < by1 ? ay1 : by1;
    int64_t x2 = ax2 > bx2 ? ax2 : bx2;
    int64_t y2 = ay2 > by2 ? ay2 : by2;

    int64_t w = clamp_i64(x2 - x1, 0, (int64_t)INT32_MAX);
    int64_t h = clamp_i64(y2 - y1, 0, (int64_t)INT32_MAX);

    return kira_damage_rect_make((int32_t)x1, (int32_t)y1, (int32_t)w, (int32_t)h);
}

kira_damage_rect_t kira_damage_rect_intersection(kira_damage_rect_t a, kira_damage_rect_t b)
{
    kira_damage_rect_t empty = {0, 0, 0, 0};
    if (!kira_damage_rect_intersects(a, b)) {
        return empty;
    }

    int64_t ax1 = (int64_t)a.x;
    int64_t ay1 = (int64_t)a.y;
    int64_t ax2 = ax1 + (int64_t)a.w;
    int64_t ay2 = ay1 + (int64_t)a.h;

    int64_t bx1 = (int64_t)b.x;
    int64_t by1 = (int64_t)b.y;
    int64_t bx2 = bx1 + (int64_t)b.w;
    int64_t by2 = by1 + (int64_t)b.h;

    int64_t x1 = ax1 > bx1 ? ax1 : bx1;
    int64_t y1 = ay1 > by1 ? ay1 : by1;
    int64_t x2 = ax2 < bx2 ? ax2 : bx2;
    int64_t y2 = ay2 < by2 ? ay2 : by2;

    return kira_damage_rect_make((int32_t)x1, (int32_t)y1, (int32_t)(x2 - x1), (int32_t)(y2 - y1));
}

uint64_t kira_damage_exact_union_area(const kira_damage_rect_t *rects, size_t count)
{
    if (rects == NULL || count == 0) {
        return 0ULL;
    }

    int64_t      xs_stack[KIRA_DAMAGE_STACK_SWEEP_MAX * 2U];
    y_interval_t ys_stack[KIRA_DAMAGE_STACK_SWEEP_MAX];

    int64_t      *xs = xs_stack;
    y_interval_t *ys = ys_stack;
    bool          heap_used = false;

    if (count > KIRA_DAMAGE_STACK_SWEEP_MAX) {
        if (count > SIZE_MAX / (2U * sizeof(int64_t))) {
            return 0ULL;
        }
        xs = (int64_t *)malloc(count * 2U * sizeof(int64_t));
        ys = (y_interval_t *)malloc(count * sizeof(y_interval_t));
        if (xs == NULL || ys == NULL) {
            free(xs);
            free(ys);
            return 0ULL;
        }
        heap_used = true;
    }

    size_t x_count = 0;
    for (size_t i = 0; i < count; ++i) {
        if (kira_damage_rect_is_empty(rects[i])) {
            continue;
        }
        int64_t x1 = (int64_t)rects[i].x;
        int64_t x2 = x1 + (int64_t)rects[i].w;
        xs[x_count++] = x1;
        xs[x_count++] = x2;
    }

    if (x_count < 2U) {
        if (heap_used) {
            free(xs);
            free(ys);
        }
        return 0ULL;
    }

    sort_i64(xs, x_count);

    /* Deduplicate X coordinates */
    size_t unique_x = 1;
    for (size_t i = 1; i < x_count; ++i) {
        if (xs[i] != xs[unique_x - 1]) {
            xs[unique_x++] = xs[i];
        }
    }

    uint64_t total_area = 0ULL;
    for (size_t i = 0; i + 1 < unique_x; ++i) {
        int64_t strip_x1 = xs[i];
        int64_t strip_x2 = xs[i + 1];
        int64_t strip_w = strip_x2 - strip_x1;
        if (strip_w <= 0) {
            continue;
        }

        size_t y_count = 0;
        for (size_t r = 0; r < count; ++r) {
            if (kira_damage_rect_is_empty(rects[r])) {
                continue;
            }
            int64_t rx1 = (int64_t)rects[r].x;
            int64_t rx2 = rx1 + (int64_t)rects[r].w;
            if (rx1 <= strip_x1 && rx2 >= strip_x2) {
                ys[y_count].y1 = (int64_t)rects[r].y;
                ys[y_count].y2 = (int64_t)rects[r].y + (int64_t)rects[r].h;
                y_count++;
            }
        }

        if (y_count == 0) {
            continue;
        }

        sort_y_intervals(ys, y_count);

        int64_t cur_y1 = ys[0].y1;
        int64_t cur_y2 = ys[0].y2;
        uint64_t covered_y = 0ULL;
        for (size_t k = 1; k < y_count; ++k) {
            if (ys[k].y1 <= cur_y2) {
                if (ys[k].y2 > cur_y2) {
                    cur_y2 = ys[k].y2;
                }
            } else {
                covered_y = sat_add_u64(covered_y, (uint64_t)(cur_y2 - cur_y1));
                cur_y1 = ys[k].y1;
                cur_y2 = ys[k].y2;
            }
        }
        covered_y = sat_add_u64(covered_y, (uint64_t)(cur_y2 - cur_y1));

        uint64_t strip_area = sat_mul_u64((uint64_t)strip_w, covered_y);
        total_area = sat_add_u64(total_area, strip_area);
        if (total_area == UINT64_MAX) {
            break;
        }
    }

    if (heap_used) {
        free(xs);
        free(ys);
    }
    return total_area;
}

/* =========================================================================
 * Tracker Internal Maintenance
 * ========================================================================= */

static void remove_rect_at(kira_damage_tracker_t *tracker, size_t idx)
{
    if (idx + 1 < tracker->count) {
        memmove(&tracker->rects[idx],
                &tracker->rects[idx + 1],
                (tracker->count - idx - 1U) * sizeof(kira_damage_rect_t));
    }
    tracker->count--;
}

static void merge_to_fixpoint(kira_damage_tracker_t *tracker)
{
    bool merged = true;
    while (merged) {
        merged = false;
        for (size_t i = 0; i < tracker->count && !merged; ++i) {
            for (size_t j = i + 1; j < tracker->count; ++j) {
                if (kira_damage_rect_touches_or_overlaps(tracker->rects[i], tracker->rects[j])) {
                    tracker->rects[i] =
                        kira_damage_rect_union(tracker->rects[i], tracker->rects[j]);
                    remove_rect_at(tracker, j);
                    tracker->merge_count++;
                    merged = true;
                    break;
                }
            }
        }
    }
}

static uint64_t pair_merge_waste(kira_damage_rect_t a, kira_damage_rect_t b, uint64_t *out_union_area)
{
    kira_damage_rect_t u = kira_damage_rect_union(a, b);
    uint64_t ua = kira_damage_rect_area(u);
    uint64_t sum = kira_damage_rect_area(a) + kira_damage_rect_area(b);
    if (out_union_area != NULL) {
        *out_union_area = ua;
    }
    return ua > sum ? (ua - sum) : 0ULL;
}

static void insert_with_capacity_coalesce(kira_damage_tracker_t *tracker,
                                          kira_damage_rect_t incoming)
{
    /* First try merging directly with any existing overlapping/adjacent rect */
    for (size_t i = 0; i < tracker->count; ++i) {
        if (kira_damage_rect_touches_or_overlaps(tracker->rects[i], incoming)) {
            tracker->rects[i] = kira_damage_rect_union(tracker->rects[i], incoming);
            tracker->merge_count++;
            merge_to_fixpoint(tracker);
            return;
        }
    }

    if (tracker->count < KIRA_DAMAGE_MAX_RECTS) {
        tracker->rects[tracker->count++] = incoming;
        return;
    }

    /*
     * Capacity is full: find the pair among (existing + incoming) whose
     * bounding-box union introduces the least wasted area.
     */
    size_t   best_a = 0;
    size_t   best_b = tracker->count; /* sentinel meaning `incoming` */
    uint64_t best_waste = UINT64_MAX;
    uint64_t best_union_area = UINT64_MAX;

    for (size_t i = 0; i < tracker->count; ++i) {
        uint64_t ua = 0;
        uint64_t waste = pair_merge_waste(tracker->rects[i], incoming, &ua);
        if (waste < best_waste || (waste == best_waste && ua < best_union_area)) {
            best_waste = waste;
            best_union_area = ua;
            best_a = i;
            best_b = tracker->count;
        }
    }

    for (size_t i = 0; i < tracker->count; ++i) {
        for (size_t j = i + 1; j < tracker->count; ++j) {
            uint64_t ua = 0;
            uint64_t waste = pair_merge_waste(tracker->rects[i], tracker->rects[j], &ua);
            if (waste < best_waste || (waste == best_waste && ua < best_union_area)) {
                best_waste = waste;
                best_union_area = ua;
                best_a = i;
                best_b = j;
            }
        }
    }

    if (best_b == tracker->count) {
        tracker->rects[best_a] = kira_damage_rect_union(tracker->rects[best_a], incoming);
    } else {
        tracker->rects[best_a] =
            kira_damage_rect_union(tracker->rects[best_a], tracker->rects[best_b]);
        tracker->rects[best_b] = incoming;
    }
    tracker->merge_count++;

    /* Merging into a larger box may now overlap other tracked rects */
    merge_to_fixpoint(tracker);
}

static void evaluate_full_frame_threshold(kira_damage_tracker_t *tracker)
{
    uint64_t vp_area = kira_damage_viewport_area(tracker);
    if (vp_area == 0ULL) {
        tracker->count = 0;
        tracker->full_frame = false;
        tracker->fallback_triggered = false;
        return;
    }

    if (tracker->count == 0) {
        tracker->full_frame = false;
        tracker->fallback_triggered = false;
        return;
    }

    uint64_t dirty_area = 0ULL;
    for (size_t i = 0; i < tracker->count; ++i) {
        dirty_area = sat_add_u64(dirty_area, kira_damage_rect_area(tracker->rects[i]));
    }

    if (dirty_area >= vp_area) {
        tracker->rects[0] = kira_damage_rect_make(0, 0, tracker->viewport_w, tracker->viewport_h);
        tracker->count = 1;
        tracker->full_frame = true;
        return;
    }

    /* Collapse to full-frame when dirty area strictly exceeds threshold_pct% */
    if ((double)dirty_area * 100.0 > (double)vp_area * (double)tracker->threshold_pct) {
        tracker->rects[0] = kira_damage_rect_make(0, 0, tracker->viewport_w, tracker->viewport_h);
        tracker->count = 1;
        tracker->full_frame = true;
        tracker->fallback_triggered = true;
    }
}

/* =========================================================================
 * Public Tracker API
 * ========================================================================= */

bool kira_damage_init(kira_damage_tracker_t *tracker,
                      int32_t viewport_w,
                      int32_t viewport_h,
                      float threshold_pct)
{
    if (tracker == NULL || viewport_w < 0 || viewport_h < 0) {
        return false;
    }

    memset(tracker, 0, sizeof(*tracker));
    tracker->viewport_w = viewport_w;
    tracker->viewport_h = viewport_h;
    tracker->threshold_pct = sanitize_threshold(threshold_pct);
    return true;
}

void kira_damage_reset(kira_damage_tracker_t *tracker)
{
    if (tracker == NULL) {
        return;
    }
    tracker->count = 0;
    tracker->submitted_rects = 0;
    tracker->merge_count = 0;
    tracker->full_frame = false;
    tracker->fallback_triggered = false;
}

bool kira_damage_resize(kira_damage_tracker_t *tracker,
                        int32_t viewport_w,
                        int32_t viewport_h)
{
    if (tracker == NULL || viewport_w < 0 || viewport_h < 0) {
        return false;
    }

    tracker->viewport_w = viewport_w;
    tracker->viewport_h = viewport_h;
    kira_damage_reset(tracker);
    if (viewport_w > 0 && viewport_h > 0) {
        kira_damage_mark_full(tracker);
    }
    return true;
}

void kira_damage_set_threshold(kira_damage_tracker_t *tracker, float threshold_pct)
{
    if (tracker == NULL) {
        return;
    }
    tracker->threshold_pct = sanitize_threshold(threshold_pct);
    if (!tracker->full_frame) {
        evaluate_full_frame_threshold(tracker);
    }
}

bool kira_damage_add_rect(kira_damage_tracker_t *tracker, kira_damage_rect_t rect)
{
    if (tracker == NULL || tracker->viewport_w <= 0 || tracker->viewport_h <= 0) {
        return false;
    }

    kira_damage_rect_t clamped =
        kira_damage_rect_clamp(rect, tracker->viewport_w, tracker->viewport_h);
    if (kira_damage_rect_is_empty(clamped)) {
        return false;
    }

    tracker->submitted_rects++;

    if (tracker->full_frame) {
        return true;
    }

    insert_with_capacity_coalesce(tracker, clamped);
    evaluate_full_frame_threshold(tracker);
    return true;
}

bool kira_damage_add_xywh(kira_damage_tracker_t *tracker,
                          int32_t x,
                          int32_t y,
                          int32_t w,
                          int32_t h)
{
    return kira_damage_add_rect(tracker, kira_damage_rect_make(x, y, w, h));
}

bool kira_damage_add_moved_rect(kira_damage_tracker_t *tracker,
                                kira_damage_rect_t old_rect,
                                kira_damage_rect_t new_rect)
{
    bool a = kira_damage_add_rect(tracker, old_rect);
    bool b = kira_damage_add_rect(tracker, new_rect);
    return a || b;
}

void kira_damage_mark_full(kira_damage_tracker_t *tracker)
{
    if (tracker == NULL || tracker->viewport_w <= 0 || tracker->viewport_h <= 0) {
        return;
    }
    tracker->rects[0] = kira_damage_rect_make(0, 0, tracker->viewport_w, tracker->viewport_h);
    tracker->count = 1;
    tracker->full_frame = true;
}

void kira_damage_expand(kira_damage_tracker_t *tracker, int32_t pad_px)
{
    if (tracker == NULL || pad_px <= 0 || tracker->count == 0 || tracker->full_frame) {
        return;
    }

    int64_t pad = (int64_t)pad_px;
    for (size_t i = 0; i < tracker->count; ++i) {
        int64_t x1 = clamp_i64((int64_t)tracker->rects[i].x - pad, 0, (int64_t)tracker->viewport_w);
        int64_t y1 = clamp_i64((int64_t)tracker->rects[i].y - pad, 0, (int64_t)tracker->viewport_h);
        int64_t x2 = clamp_i64((int64_t)tracker->rects[i].x + (int64_t)tracker->rects[i].w + pad,
                               0,
                               (int64_t)tracker->viewport_w);
        int64_t y2 = clamp_i64((int64_t)tracker->rects[i].y + (int64_t)tracker->rects[i].h + pad,
                               0,
                               (int64_t)tracker->viewport_h);
        tracker->rects[i] = kira_damage_rect_make((int32_t)x1,
                                                  (int32_t)y1,
                                                  (int32_t)(x2 - x1),
                                                  (int32_t)(y2 - y1));
    }

    merge_to_fixpoint(tracker);
    evaluate_full_frame_threshold(tracker);
}

void kira_damage_union_tracker(kira_damage_tracker_t *dst,
                               const kira_damage_tracker_t *src)
{
    if (dst == NULL || src == NULL || dst == src) {
        return;
    }
    for (size_t i = 0; i < src->count; ++i) {
        (void)kira_damage_add_rect(dst, src->rects[i]);
    }
}

/* =========================================================================
 * Queries & Metrics
 * ========================================================================= */

bool kira_damage_is_empty(const kira_damage_tracker_t *tracker)
{
    if (tracker == NULL) {
        return true;
    }
    return tracker->count == 0;
}

bool kira_damage_is_full_frame(const kira_damage_tracker_t *tracker)
{
    if (tracker == NULL) {
        return false;
    }
    return tracker->full_frame;
}

size_t kira_damage_rect_count(const kira_damage_tracker_t *tracker)
{
    if (tracker == NULL) {
        return 0U;
    }
    return tracker->count;
}

const kira_damage_rect_t *kira_damage_get_rects(const kira_damage_tracker_t *tracker,
                                                size_t *out_count)
{
    if (tracker == NULL) {
        if (out_count != NULL) {
            *out_count = 0U;
        }
        return NULL;
    }
    if (out_count != NULL) {
        *out_count = tracker->count;
    }
    return tracker->rects;
}

kira_damage_rect_t kira_damage_bounds(const kira_damage_tracker_t *tracker)
{
    kira_damage_rect_t bounds = {0, 0, 0, 0};
    if (tracker == NULL || tracker->count == 0) {
        return bounds;
    }
    bounds = tracker->rects[0];
    for (size_t i = 1; i < tracker->count; ++i) {
        bounds = kira_damage_rect_union(bounds, tracker->rects[i]);
    }
    return bounds;
}

bool kira_damage_intersects(const kira_damage_tracker_t *tracker, kira_damage_rect_t query)
{
    if (tracker == NULL || tracker->count == 0 || kira_damage_rect_is_empty(query)) {
        return false;
    }
    for (size_t i = 0; i < tracker->count; ++i) {
        if (kira_damage_rect_intersects(tracker->rects[i], query)) {
            return true;
        }
    }
    return false;
}

uint64_t kira_damage_viewport_area(const kira_damage_tracker_t *tracker)
{
    if (tracker == NULL || tracker->viewport_w <= 0 || tracker->viewport_h <= 0) {
        return 0ULL;
    }
    return (uint64_t)(int64_t)tracker->viewport_w * (uint64_t)(int64_t)tracker->viewport_h;
}

uint64_t kira_damage_dirty_area(const kira_damage_tracker_t *tracker)
{
    if (tracker == NULL || tracker->count == 0) {
        return 0ULL;
    }
    if (tracker->full_frame) {
        return kira_damage_viewport_area(tracker);
    }

    /* Tracked rects are maintained pairwise disjoint, so sum == exact union area. */
    uint64_t area = 0ULL;
    for (size_t i = 0; i < tracker->count; ++i) {
        area = sat_add_u64(area, kira_damage_rect_area(tracker->rects[i]));
    }
    uint64_t vp = kira_damage_viewport_area(tracker);
    return area > vp ? vp : area;
}

uint64_t kira_damage_saved_area(const kira_damage_tracker_t *tracker)
{
    uint64_t vp = kira_damage_viewport_area(tracker);
    uint64_t dirty = kira_damage_dirty_area(tracker);
    return vp > dirty ? (vp - dirty) : 0ULL;
}

double kira_damage_savings_pct(const kira_damage_tracker_t *tracker)
{
    uint64_t vp = kira_damage_viewport_area(tracker);
    if (vp == 0ULL) {
        return 0.0;
    }
    uint64_t saved = kira_damage_saved_area(tracker);
    return ((double)saved * 100.0) / (double)vp;
}

void kira_damage_get_stats(const kira_damage_tracker_t *tracker,
                           kira_damage_stats_t *out_stats)
{
    if (out_stats == NULL) {
        return;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    if (tracker == NULL) {
        return;
    }

    uint64_t vp = kira_damage_viewport_area(tracker);
    uint64_t dirty = kira_damage_dirty_area(tracker);
    uint64_t saved = vp > dirty ? (vp - dirty) : 0ULL;

    out_stats->viewport_pixels = vp;
    out_stats->dirty_pixels = dirty;
    out_stats->saved_pixels = saved;
    if (vp > 0ULL) {
        out_stats->dirty_pct = ((double)dirty * 100.0) / (double)vp;
        out_stats->savings_pct = ((double)saved * 100.0) / (double)vp;
    }
    out_stats->rect_count = tracker->count;
    out_stats->submitted_rects = tracker->submitted_rects;
    out_stats->merge_count = tracker->merge_count;
    out_stats->full_frame = tracker->full_frame;
    out_stats->fallback_triggered = tracker->fallback_triggered;
}

/* =========================================================================
 * DRM FB_DAMAGE_CLIPS & 0%-Idle GPU Sleep Gate (K7 Phase-1)
 * ========================================================================= */

size_t kira_damage_build_drm_clips(const kira_damage_tracker_t *t,
                                   int32_t fb_w,
                                   int32_t fb_h,
                                   kira_damage_drm_clip_t *out,
                                   size_t cap)
{
    if (t == NULL || out == NULL || cap == 0U || fb_w <= 0 || fb_h <= 0) {
        return 0U;
    }

    if (t->full_frame) {
        out[0].x1 = 0;
        out[0].y1 = 0;
        out[0].x2 = fb_w;
        out[0].y2 = fb_h;
        return 1U;
    }

    size_t limit = t->count;
    if (limit > KIRA_DAMAGE_MAX_RECTS) {
        limit = KIRA_DAMAGE_MAX_RECTS;
    }

    size_t emitted = 0U;
    for (size_t i = 0U; i < limit && emitted < cap; ++i) {
        kira_damage_rect_t r = t->rects[i];
        if (kira_damage_rect_is_empty(r)) {
            continue;
        }
        int64_t x1 = clamp_i64((int64_t)r.x, 0, (int64_t)fb_w);
        int64_t y1 = clamp_i64((int64_t)r.y, 0, (int64_t)fb_h);
        int64_t x2 = clamp_i64((int64_t)r.x + (int64_t)r.w, 0, (int64_t)fb_w);
        int64_t y2 = clamp_i64((int64_t)r.y + (int64_t)r.h, 0, (int64_t)fb_h);
        if (x2 > x1 && y2 > y1) {
            out[emitted].x1 = (int32_t)x1;
            out[emitted].y1 = (int32_t)y1;
            out[emitted].x2 = (int32_t)x2;
            out[emitted].y2 = (int32_t)y2;
            emitted++;
        }
    }

    return emitted;
}

bool kira_damage_can_gpu_sleep(const kira_damage_tracker_t *t,
                               size_t active_springs)
{
    if (t == NULL) {
        return false;
    }
    return active_springs == 0U && t->count == 0U && !t->full_frame;
}
