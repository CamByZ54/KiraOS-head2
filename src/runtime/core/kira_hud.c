#include "kira_hud.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

/*
 * Contract: hud_sanitize_nonneg
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static double hud_sanitize_nonneg(double v) {
    if (!isfinite(v) || v < 0.0) {
        return 0.0;
    }
    return v;
}

static double hud_safe_fps_from_us(double us) {
    if (!isfinite(us) || us <= 0.0) {
        return 0.0;
    }
    double fps = 1000000.0 / us;
    return (isfinite(fps) && fps >= 0.0) ? fps : 0.0;
}

/*
 * Contract: hud_sqrt
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static double hud_sqrt(double x) {
    if (!isfinite(x) || x <= 0.0) {
        return 0.0;
    }
    double guess = (x >= 1.0) ? x : 1.0;
    for (int i = 0; i < 32; ++i) {
        double next = 0.5 * (guess + (x / guess));
        if (!isfinite(next)) {
            return 0.0;
        }
        double diff = next - guess;
        if (diff < 0.0) {
            diff = -diff;
        }
        guess = next;
        if (diff <= 1e-12 * (guess > 1.0 ? guess : 1.0)) {
            break;
        }
    }
    return hud_sanitize_nonneg(guess);
}

/*
 * Contract: hud_shell_sort_u32
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void hud_shell_sort_u32(uint32_t *arr, size_t n) {
    static const size_t gaps[] = { 132U, 57U, 23U, 10U, 4U, 1U };
    const size_t num_gaps = sizeof(gaps) / sizeof(gaps[0]);

    for (size_t g = 0; g < num_gaps; ++g) {
        size_t gap = gaps[g];
        if (gap >= n) {
            continue;
        }
        for (size_t i = gap; i < n; ++i) {
            uint32_t temp = arr[i];
            size_t j = i;
            while (j >= gap && arr[j - gap] > temp) {
                arr[j] = arr[j - gap];
                j -= gap;
            }
            arr[j] = temp;
        }
    }
}

/*
 * Contract: hud_effective_target_fps
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static uint32_t hud_effective_target_fps(const kira_hud_config_t *cfg) {
    if (cfg != NULL && cfg->target_fps > 0U) {
        return cfg->target_fps;
    }
    return KIRA_HUD_DEFAULT_TARGET_FPS;
}

static uint32_t hud_effective_stutter_threshold_us(const kira_hud_config_t *cfg,
                                                   double avg_us) {
    if (cfg != NULL && cfg->stutter_threshold_us > 0U) {
        return cfg->stutter_threshold_us;
    }
    /* Auto threshold: max(1.5 * avg_us, 1.5 * target_budget_us) */
    double safe_avg = hud_sanitize_nonneg(avg_us);
    uint32_t target_fps = hud_effective_target_fps(cfg);
    double budget_us = 1000000.0 / (double)target_fps;
    double ref_us = (safe_avg > budget_us) ? safe_avg : budget_us;
    double thresh = ref_us * 1.5;
    if (!isfinite(thresh) || thresh < 1.0) {
        return 1U;
    }
    if (thresh > 4000000000.0) {
        return 4000000000U;
    }
    return (uint32_t)thresh;
}

/*
 * Contract: kira_hud_default_config
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_hud_config_t kira_hud_default_config(void) {
    kira_hud_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.target_fps = KIRA_HUD_DEFAULT_TARGET_FPS;
    cfg.min_frame_us = 0U;
    cfg.max_frame_us = 0U;
    cfg.stutter_threshold_us = 0U;
    cfg.show_graph = false;
    cfg.graph_width = (uint8_t)KIRA_HUD_DEFAULT_GRAPH_LEN;
    (void)snprintf(cfg.tag, sizeof(cfg.tag), "%s", "KiraHUD");
    return cfg;
}

/*
 * Contract: kira_hud_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_hud_init(kira_hud_t *hud, const kira_hud_config_t *config) {
    if (hud == NULL) {
        return KIRA_HUD_ERR_INVALID;
    }

    kira_hud_config_t effective = (config != NULL) ? *config : kira_hud_default_config();
    if (effective.min_frame_us > 0U &&
        effective.max_frame_us > 0U &&
        effective.min_frame_us > effective.max_frame_us) {
        return KIRA_HUD_ERR_INVALID;
    }

    if (effective.tag[0] == '\0') {
        (void)snprintf(effective.tag, sizeof(effective.tag), "%s", "KiraHUD");
    } else {
        effective.tag[KIRA_HUD_MAX_TAG_LEN - 1U] = '\0';
    }

    memset(hud, 0, sizeof(*hud));
    hud->config = effective;
    hud->initialized = true;
    return KIRA_HUD_OK;
}

/*
 * Contract: kira_hud_reset
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
void kira_hud_reset(kira_hud_t *hud) {
    if (hud == NULL || !hud->initialized) {
        return;
    }
    memset(hud->frames_us, 0, sizeof(hud->frames_us));
    hud->head = 0U;
    hud->count = 0U;
    hud->total_frames = 0U;
    hud->sum_us = 0U;
    hud->last_timestamp_us = 0U;
    hud->has_timestamp = false;
    hud->last_frame_us = 0U;
}

/*
 * Contract: kira_hud_push_frame_us
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_hud_push_frame_us(kira_hud_t *hud, uint32_t frame_time_us) {
    if (hud == NULL || !hud->initialized || frame_time_us == 0U) {
        return KIRA_HUD_ERR_INVALID;
    }

    uint32_t clamped = frame_time_us;
    if (hud->config.min_frame_us > 0U && clamped < hud->config.min_frame_us) {
        clamped = hud->config.min_frame_us;
    }
    if (hud->config.max_frame_us > 0U && clamped > hud->config.max_frame_us) {
        clamped = hud->config.max_frame_us;
    }

    if (hud->head >= KIRA_HUD_RING_CAPACITY) {
        hud->head &= (KIRA_HUD_RING_CAPACITY - 1U);
    }
    if (hud->count >= KIRA_HUD_RING_CAPACITY) {
        hud->count = KIRA_HUD_RING_CAPACITY;
        hud->sum_us -= (uint64_t)hud->frames_us[hud->head];
    } else {
        hud->count++;
    }

    hud->frames_us[hud->head] = clamped;
    hud->sum_us += (uint64_t)clamped;
    hud->head = (hud->head + 1U) & (KIRA_HUD_RING_CAPACITY - 1U);
    hud->total_frames++;
    hud->last_frame_us = clamped;
    return KIRA_HUD_OK;
}

/*
 * Contract: kira_hud_tick_us
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_hud_tick_us(kira_hud_t *hud, uint64_t now_us) {
    if (hud == NULL || !hud->initialized) {
        return KIRA_HUD_ERR_INVALID;
    }

    if (!hud->has_timestamp) {
        hud->last_timestamp_us = now_us;
        hud->has_timestamp = true;
        return KIRA_HUD_OK;
    }

    if (now_us <= hud->last_timestamp_us) {
        return KIRA_HUD_ERR_INVALID;
    }

    uint64_t delta = now_us - hud->last_timestamp_us;
    hud->last_timestamp_us = now_us;

    uint32_t frame_us = (delta > (uint64_t)UINT32_MAX)
                            ? UINT32_MAX
                            : (uint32_t)delta;
    return kira_hud_push_frame_us(hud, frame_us);
}

/*
 * Contract: kira_hud_copy_history
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
size_t kira_hud_copy_history(const kira_hud_t *hud,
                             uint32_t *out_us,
                             size_t max_count) {
    if (hud == NULL || !hud->initialized || out_us == NULL ||
        max_count == 0U || hud->count == 0U ||
        hud->count > KIRA_HUD_RING_CAPACITY) {
        return 0U;
    }

    size_t to_copy = (hud->count < max_count) ? hud->count : max_count;
    /* Start from the oldest of the 'to_copy' most recent frames. */
    size_t start = (hud->head + KIRA_HUD_RING_CAPACITY - to_copy) &
                   (KIRA_HUD_RING_CAPACITY - 1U);

    for (size_t i = 0; i < to_copy; ++i) {
        size_t idx = (start + i) & (KIRA_HUD_RING_CAPACITY - 1U);
        out_us[i] = hud->frames_us[idx];
    }
    return to_copy;
}

/*
 * Contract: kira_hud_compute
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_hud_compute(const kira_hud_t *hud, kira_hud_metrics_t *out) {
    if (hud == NULL || !hud->initialized || out == NULL) {
        return KIRA_HUD_ERR_INVALID;
    }
    if (hud->count > KIRA_HUD_RING_CAPACITY) {
        return KIRA_HUD_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    if (hud->count == 0U) {
        out->pacing_grade = KIRA_HUD_PACING_UNKNOWN;
        return KIRA_HUD_ERR_EMPTY;
    }

    size_t n = hud->count;
    uint32_t ordered[KIRA_HUD_RING_CAPACITY];
    uint32_t sorted[KIRA_HUD_RING_CAPACITY];

    size_t copied = kira_hud_copy_history(hud, ordered, n);
    if (copied == 0U) {
        out->pacing_grade = KIRA_HUD_PACING_UNKNOWN;
        return KIRA_HUD_ERR_EMPTY;
    }
    n = copied;

    memcpy(sorted, ordered, n * sizeof(uint32_t));
    hud_shell_sort_u32(sorted, n);

    uint64_t sum_us = 0U;
    for (size_t i = 0; i < n; ++i) {
        sum_us += (uint64_t)ordered[i];
    }

    double avg_us = (double)sum_us / (double)n;
    double min_us = (double)sorted[0];
    double max_us = (double)sorted[n - 1U];

    /* Slowest 1% and 0.1% tail averages (MangoHud / PresentMon convention).
     * Ceiling division ensures at least 1 sample in each tail and guarantees
     * 0 < fps_0_1_low <= fps_1_low <= fps for all n >= 1 with positive samples. */
    size_t tail_1_count = (n + 99U) / 100U;
    size_t tail_01_count = (n + 999U) / 1000U;
    if (tail_1_count == 0U) {
        tail_1_count = 1U;
    }
    if (tail_01_count == 0U) {
        tail_01_count = 1U;
    }
    if (tail_1_count > n) {
        tail_1_count = n;
    }
    if (tail_01_count > n) {
        tail_01_count = n;
    }

    uint64_t tail_1_sum = 0U;
    for (size_t i = n - tail_1_count; i < n; ++i) {
        tail_1_sum += (uint64_t)sorted[i];
    }
    double p99_us = (double)tail_1_sum / (double)tail_1_count;

    uint64_t tail_01_sum = 0U;
    for (size_t i = n - tail_01_count; i < n; ++i) {
        tail_01_sum += (uint64_t)sorted[i];
    }
    double p999_us = (double)tail_01_sum / (double)tail_01_count;

    /* Compute jitter (mean absolute frame-to-frame delta), stddev, and stutters. */
    uint32_t stutter_thresh_us = hud_effective_stutter_threshold_us(&hud->config, avg_us);
    double var_sum = 0.0;
    double delta_sum = 0.0;
    uint32_t stutters = 0U;

    for (size_t i = 0; i < n; ++i) {
        double d = (double)ordered[i] - avg_us;
        var_sum += d * d;
        if (ordered[i] > stutter_thresh_us) {
            stutters++;
        }
        if (i > 0U) {
            double diff = (double)ordered[i] - (double)ordered[i - 1U];
            if (diff < 0.0) {
                diff = -diff;
            }
            delta_sum += diff;
        }
    }

    double jitter_us = (n > 1U) ? hud_sanitize_nonneg(delta_sum / (double)(n - 1U)) : 0.0;
    double stddev_us = hud_sqrt(var_sum / (double)n);

    out->total_frames = hud->total_frames;
    out->sample_count = n;
    out->avg_frame_ms = hud_sanitize_nonneg(avg_us / 1000.0);
    out->min_frame_ms = hud_sanitize_nonneg(min_us / 1000.0);
    out->max_spike_ms = hud_sanitize_nonneg(max_us / 1000.0);
    out->p99_frame_ms = hud_sanitize_nonneg(p99_us / 1000.0);
    out->p999_frame_ms = hud_sanitize_nonneg(p999_us / 1000.0);
    out->fps = hud_safe_fps_from_us(avg_us);
    out->instant_fps = hud_safe_fps_from_us((double)hud->last_frame_us);
    out->fps_1_low = hud_safe_fps_from_us(p99_us);
    out->fps_0_1_low = hud_safe_fps_from_us(p999_us);
    out->jitter_ms = hud_sanitize_nonneg(jitter_us / 1000.0);
    out->stddev_ms = hud_sanitize_nonneg(stddev_us / 1000.0);
    out->stutter_count = stutters;

    /* Classify frame-pacing quality (guard against zero/non-finite avg_us) */
    if (!isfinite(avg_us) || avg_us <= 0.0 || !isfinite(out->fps) || out->fps <= 0.0) {
        out->pacing_grade = KIRA_HUD_PACING_UNKNOWN;
        return KIRA_HUD_OK;
    }

    double ratio_1_low = hud_sanitize_nonneg(out->fps_1_low / out->fps);
    double ratio_01_low = hud_sanitize_nonneg(out->fps_0_1_low / out->fps);

    if (ratio_01_low < 0.50 || ratio_1_low < 0.65 || max_us > avg_us * 2.5) {
        out->pacing_grade = KIRA_HUD_PACING_SEVERE;
    } else if (ratio_1_low < 0.85 || stutters > 0U || jitter_us > avg_us * 0.25) {
        out->pacing_grade = KIRA_HUD_PACING_STUTTER;
    } else {
        out->pacing_grade = KIRA_HUD_PACING_SMOOTH;
    }

    return KIRA_HUD_OK;
}

/*
 * Contract: kira_hud_format_frametime_graph
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_hud_format_frametime_graph(const kira_hud_t *hud,
                                    char *buf,
                                    size_t cap,
                                    size_t width) {
    static const char k_levels[] = "._-=+*#";
    const size_t num_levels = sizeof(k_levels) - 1U;

    if (hud == NULL || !hud->initialized || buf == NULL || width == 0U ||
        hud->count > KIRA_HUD_RING_CAPACITY) {
        return KIRA_HUD_ERR_INVALID;
    }
    if (cap < width + 1U) {
        return KIRA_HUD_ERR_BUFFER_SMALL;
    }
    if (hud->count == 0U) {
        return KIRA_HUD_ERR_EMPTY;
    }

    size_t fetch = (width < KIRA_HUD_RING_CAPACITY) ? width : KIRA_HUD_RING_CAPACITY;
    uint32_t recent[KIRA_HUD_RING_CAPACITY];
    size_t got = kira_hud_copy_history(hud, recent, fetch);

    uint32_t max_us = 0U;
    for (size_t i = 0; i < got; ++i) {
        if (recent[i] > max_us) {
            max_us = recent[i];
        }
    }

    uint32_t target_fps = hud_effective_target_fps(&hud->config);
    uint64_t budget_us = (uint64_t)(1000000.0 / (double)target_fps);
    uint64_t budget2 = budget_us * 2ULL;
    uint64_t scale_max = ((uint64_t)max_us > budget2) ? (uint64_t)max_us : budget2;
    if (scale_max == 0ULL) {
        scale_max = 1ULL;
    }

    size_t pad = (width > got) ? (width - got) : 0U;
    for (size_t i = 0; i < pad; ++i) {
        buf[i] = ' ';
    }
    for (size_t i = 0; i < got; ++i) {
        uint64_t scaled = ((uint64_t)recent[i] * (uint64_t)(num_levels - 1U)) /
                          scale_max;
        if (scaled >= num_levels) {
            scaled = num_levels - 1U;
        }
        buf[pad + i] = k_levels[(size_t)scaled];
    }
    buf[width] = '\0';
    return KIRA_HUD_OK;
}

/*
 * Contract: kira_hud_pacing_grade_str
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_hud_pacing_grade_str(kira_hud_pacing_grade_t grade) {
    switch (grade) {
        case KIRA_HUD_PACING_SMOOTH:  return "SMOOTH";
        case KIRA_HUD_PACING_STUTTER: return "STUTTER";
        case KIRA_HUD_PACING_SEVERE:  return "SEVERE";
        case KIRA_HUD_PACING_UNKNOWN:
        default:                      return "UNKNOWN";
    }
}

int kira_hud_format_metrics(const kira_hud_metrics_t *metrics,
                            const kira_hud_config_t *config,
                            const char *graph,
                            char *buf,
                            size_t cap) {
    if (metrics == NULL || buf == NULL || cap == 0U) {
        return KIRA_HUD_ERR_INVALID;
    }

    const char *tag = (config != NULL && config->tag[0] != '\0')
                          ? config->tag
                          : "KiraHUD";
    const char *grade = kira_hud_pacing_grade_str(metrics->pacing_grade);

    double safe_fps      = hud_sanitize_nonneg(metrics->fps);
    double safe_avg_ms   = hud_sanitize_nonneg(metrics->avg_frame_ms);
    double safe_1_low    = hud_sanitize_nonneg(metrics->fps_1_low);
    double safe_01_low   = hud_sanitize_nonneg(metrics->fps_0_1_low);
    double safe_max_ms   = hud_sanitize_nonneg(metrics->max_spike_ms);

    int written;
    if (graph != NULL && graph[0] != '\0') {
        written = snprintf(
            buf, cap,
            "%.31s | FPS %.1f | AVG %.2fms | 1%%L %.1f | 0.1%%L %.1f | MAX %.2fms | %s | %s",
            tag,
            safe_fps,
            safe_avg_ms,
            safe_1_low,
            safe_01_low,
            safe_max_ms,
            grade,
            graph);
    } else {
        written = snprintf(
            buf, cap,
            "%.31s | FPS %.1f | AVG %.2fms | 1%%L %.1f | 0.1%%L %.1f | MAX %.2fms | %s",
            tag,
            safe_fps,
            safe_avg_ms,
            safe_1_low,
            safe_01_low,
            safe_max_ms,
            grade);
    }

    if (written < 0) {
        return KIRA_HUD_ERR_INVALID;
    }
    if ((size_t)written >= cap) {
        return KIRA_HUD_ERR_BUFFER_SMALL;
    }
    return KIRA_HUD_OK;
}

/*
 * Contract: kira_hud_format_line
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_hud_format_line(const kira_hud_t *hud, char *buf, size_t cap) {
    if (hud == NULL || !hud->initialized || buf == NULL || cap == 0U) {
        return KIRA_HUD_ERR_INVALID;
    }

    kira_hud_metrics_t m;
    int rc = kira_hud_compute(hud, &m);
    if (rc != KIRA_HUD_OK) {
        return rc;
    }

    char graph[65];
    const char *graph_ptr = NULL;
    if (hud->config.show_graph) {
        size_t w = (hud->config.graph_width > 0U)
                       ? (size_t)hud->config.graph_width
                       : KIRA_HUD_DEFAULT_GRAPH_LEN;
        if (w >= sizeof(graph)) {
            w = sizeof(graph) - 1U;
        }
        if (kira_hud_format_frametime_graph(hud, graph, sizeof(graph), w) == KIRA_HUD_OK) {
            graph_ptr = graph;
        }
    }

    return kira_hud_format_metrics(&m, &hud->config, graph_ptr, buf, cap);
}
