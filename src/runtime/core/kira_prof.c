#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_prof.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/*
 * Contract: compare_u64
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int compare_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    if (va < vb) {
        return -1;
    }
    if (va > vb) {
        return 1;
    }
    return 0;
}

/*
 * Contract: clamped_span_count
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static size_t clamped_span_count(const kira_prof_t *prof) {
    if (prof == NULL || !prof->initialized) {
        return 0U;
    }
    return (prof->span_count <= KIRA_PROF_MAX_SPANS)
               ? prof->span_count
               : KIRA_PROF_MAX_SPANS;
}

static uint64_t compute_percentile_sorted(const uint64_t *sorted, size_t n, uint32_t pct) {
    if (sorted == NULL || n == 0U) {
        return 0U;
    }
    if (pct > 100U) {
        pct = 100U;
    }
    if (pct == 0U) {
        return sorted[0];
    }
    if ((uint64_t)n > (UINT64_MAX - 99U) / 100U) {
        return sorted[n - 1U];
    }
    /* Nearest-rank percentile: ceil(pct / 100 * n), converted to 0-based index */
    uint64_t rank = ((uint64_t)pct * (uint64_t)n + 99U) / 100U;
    size_t idx = (rank > 0U) ? (size_t)(rank - 1U) : 0U;
    if (idx >= n) {
        idx = n - 1U;
    }
    return sorted[idx];
}

/*
 * Contract: find_span_index
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static int find_span_index(const kira_prof_t *prof, const char *name) {
    if (prof == NULL || name == NULL || name[0] == '\0') {
        return -1;
    }
    size_t limit = clamped_span_count(prof);
    for (size_t i = 0U; i < limit; i++) {
        if (prof->spans[i].in_use &&
            strncmp(prof->spans[i].name, name, KIRA_PROF_MAX_NAME_LEN) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/*
 * Contract: populate_stats
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void populate_stats(const kira_prof_span_t *span, kira_prof_stats_t *out) {
    memset(out, 0, sizeof(*out));
    memcpy(out->name, span->name, KIRA_PROF_MAX_NAME_LEN);
    out->name[KIRA_PROF_MAX_NAME_LEN - 1U] = '\0';

    size_t n = span->ring_count;
    if (n > KIRA_PROF_RING_CAPACITY) {
        n = KIRA_PROF_RING_CAPACITY;
    }

    out->count        = span->total_count;
    out->window_count = n;
    out->total_us     = span->total_us;

    if (span->total_count == 0U) {
        out->min_us = 0U;
        out->max_us = 0U;
        out->avg_us = 0.0;
        out->p50_us = 0U;
        out->p95_us = 0U;
        out->p99_us = 0U;
        return;
    }

    out->min_us = span->min_us;
    out->max_us = span->max_us;
    double avg = (double)span->total_us / (double)span->total_count;
    if (!isfinite(avg) || avg < 0.0) {
        avg = 0.0;
    }
    out->avg_us = avg;

    if (n > 0U) {
        uint64_t sorted[KIRA_PROF_RING_CAPACITY];
        memcpy(sorted, span->samples, n * sizeof(uint64_t));
        qsort(sorted, n, sizeof(uint64_t), compare_u64);

        out->p50_us = compute_percentile_sorted(sorted, n, 50U);
        out->p95_us = compute_percentile_sorted(sorted, n, 95U);
        out->p99_us = compute_percentile_sorted(sorted, n, 99U);
    }
}

/*
 * Contract: kira_prof_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_prof_init(kira_prof_t *prof) {
    if (prof == NULL) {
        return KIRA_PROF_ERR_INVALID;
    }
    memset(prof, 0, sizeof(*prof));
    prof->initialized = true;
    return KIRA_PROF_OK;
}

void kira_prof_reset(kira_prof_t *prof) {
    if (prof == NULL) {
        return;
    }
    memset(prof, 0, sizeof(*prof));
    prof->initialized = true;
}

/*
 * Contract: kira_prof_reset_span
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_prof_reset_span(kira_prof_t *prof, const char *name) {
    if (prof == NULL || !prof->initialized || name == NULL || name[0] == '\0') {
        return KIRA_PROF_ERR_INVALID;
    }
    int idx = find_span_index(prof, name);
    if (idx < 0) {
        return KIRA_PROF_ERR_NOTFOUND;
    }

    kira_prof_span_t *span = &prof->spans[(size_t)idx];
    span->total_count = 0U;
    span->total_us    = 0U;
    span->min_us      = 0U;
    span->max_us      = 0U;
    span->ring_head   = 0U;
    span->ring_count  = 0U;
    memset(span->samples, 0, sizeof(span->samples));
    return KIRA_PROF_OK;
}

/*
 * Contract: kira_prof_now_us
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint64_t kira_prof_now_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0U;
    }
    uint64_t sec = (uint64_t)ts.tv_sec;
    uint64_t usec = (uint64_t)ts.tv_nsec / 1000ULL;
    if (sec > (UINT64_MAX - usec) / 1000000ULL) {
        return UINT64_MAX;
    }
    return (sec * 1000000ULL) + usec;
}

/*
 * Contract: kira_prof_record_us
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_prof_record_us(kira_prof_t *prof, const char *name, uint64_t duration_us) {
    if (prof == NULL || !prof->initialized || name == NULL || name[0] == '\0') {
        return KIRA_PROF_ERR_INVALID;
    }

    int idx = find_span_index(prof, name);
    kira_prof_span_t *span = NULL;

    if (idx >= 0) {
        span = &prof->spans[(size_t)idx];
    } else {
        if (prof->span_count >= KIRA_PROF_MAX_SPANS) {
            return KIRA_PROF_ERR_FULL;
        }
        span = &prof->spans[prof->span_count];
        memset(span, 0, sizeof(*span));
        size_t name_len = strlen(name);
        if (name_len >= KIRA_PROF_MAX_NAME_LEN) {
            name_len = KIRA_PROF_MAX_NAME_LEN - 1U;
        }
        memcpy(span->name, name, name_len);
        span->name[name_len] = '\0';
        span->in_use = true;
        prof->span_count++;
    }

    if (span->total_count == 0U) {
        span->min_us = duration_us;
        span->max_us = duration_us;
    } else {
        if (duration_us < span->min_us) {
            span->min_us = duration_us;
        }
        if (duration_us > span->max_us) {
            span->max_us = duration_us;
        }
    }

    if (span->total_count < UINT64_MAX) {
        span->total_count++;
    }
    if (UINT64_MAX - span->total_us < duration_us) {
        span->total_us = UINT64_MAX;
    } else {
        span->total_us += duration_us;
    }

    if (span->ring_head >= KIRA_PROF_RING_CAPACITY) {
        span->ring_head %= KIRA_PROF_RING_CAPACITY;
    }
    span->samples[span->ring_head] = duration_us;
    span->ring_head = (span->ring_head + 1U) % KIRA_PROF_RING_CAPACITY;
    if (span->ring_count < KIRA_PROF_RING_CAPACITY) {
        span->ring_count++;
    } else if (span->ring_count > KIRA_PROF_RING_CAPACITY) {
        span->ring_count = KIRA_PROF_RING_CAPACITY;
    }

    return KIRA_PROF_OK;
}

/*
 * Contract: kira_prof_begin
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
kira_prof_scope_t kira_prof_begin(kira_prof_t *prof, const char *name) {
    kira_prof_scope_t scope;
    memset(&scope, 0, sizeof(scope));
    scope.pending = true;

    if (prof != NULL && prof->initialized && name != NULL && name[0] != '\0') {
        scope.prof     = prof;
        scope.name     = name;
        scope.start_us = kira_prof_now_us();
        scope.active   = true;
    }
    return scope;
}

/*
 * Contract: kira_prof_end
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_prof_end(kira_prof_scope_t *scope) {
    if (scope == NULL) {
        return KIRA_PROF_ERR_INVALID;
    }
    scope->pending = false;

    if (!scope->active || scope->prof == NULL || scope->name == NULL) {
        return KIRA_PROF_ERR_INVALID;
    }

    uint64_t end_us = kira_prof_now_us();
    uint64_t elapsed_us = (end_us >= scope->start_us) ? (end_us - scope->start_us) : 0U;
    scope->active = false;

    return kira_prof_record_us(scope->prof, scope->name, elapsed_us);
}

/*
 * Contract: kira_prof_span_count
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
size_t kira_prof_span_count(const kira_prof_t *prof) {
    return clamped_span_count(prof);
}

int kira_prof_get_stats(const kira_prof_t *prof,
                        const char *name,
                        kira_prof_stats_t *out_stats) {
    if (prof == NULL || !prof->initialized || name == NULL || name[0] == '\0' ||
        out_stats == NULL) {
        return KIRA_PROF_ERR_INVALID;
    }
    int idx = find_span_index(prof, name);
    if (idx < 0) {
        return KIRA_PROF_ERR_NOTFOUND;
    }
    populate_stats(&prof->spans[(size_t)idx], out_stats);
    return KIRA_PROF_OK;
}

/*
 * Contract: kira_prof_get_stats_at
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_prof_get_stats_at(const kira_prof_t *prof,
                           size_t index,
                           kira_prof_stats_t *out_stats) {
    if (prof == NULL || !prof->initialized || out_stats == NULL) {
        return KIRA_PROF_ERR_INVALID;
    }
    size_t limit = clamped_span_count(prof);
    if (index >= limit || !prof->spans[index].in_use) {
        return KIRA_PROF_ERR_NOTFOUND;
    }
    populate_stats(&prof->spans[index], out_stats);
    return KIRA_PROF_OK;
}

/*
 * Contract: append_fmt
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
static int append_fmt(char *buf, size_t buf_size, size_t *offset, const char *str, int n) {
    (void)str;
    if (n < 0) {
        return KIRA_PROF_ERR_INVALID;
    }
    if ((size_t)n >= buf_size - *offset) {
        if (buf_size > 0U) {
            buf[buf_size - 1U] = '\0';
        }
        return KIRA_PROF_ERR_NOMEM;
    }
    *offset += (size_t)n;
    return KIRA_PROF_OK;
}

/*
 * Contract: kira_prof_format_report
 *   requires:   output buffer non-NULL with cap > 0 when writing.
 *   ensures:    writes NUL-terminated formatted output bounded by cap; returns length or error on truncation/overflow.
 *   terminates: always (bounded by item count and cap).
 *   effects:    writes caller-provided output buffer.
 */
int kira_prof_format_report(const kira_prof_t *prof, char *buf, size_t buf_size) {
    if (prof == NULL || !prof->initialized || buf == NULL || buf_size == 0U) {
        return KIRA_PROF_ERR_INVALID;
    }
    if (buf_size > (size_t)INT_MAX) {
        buf_size = (size_t)INT_MAX;
    }

    size_t offset = 0U;
    buf[0] = '\0';

    int n = snprintf(buf + offset,
                     buf_size - offset,
                     "%-24s %8s %9s %9s %9s %9s %9s %9s\n",
                     "Span",
                     "Count",
                     "Min(us)",
                     "Avg(us)",
                     "P50(us)",
                     "P95(us)",
                     "P99(us)",
                     "Max(us)");
    int rc = append_fmt(buf, buf_size, &offset, buf, n);
    if (rc != KIRA_PROF_OK) {
        return rc;
    }

    n = snprintf(buf + offset,
                 buf_size - offset,
                 "----------------------------------------------------------------------------------------------\n");
    rc = append_fmt(buf, buf_size, &offset, buf, n);
    if (rc != KIRA_PROF_OK) {
        return rc;
    }

    size_t limit = clamped_span_count(prof);
    if (limit == 0U) {
        n = snprintf(buf + offset, buf_size - offset, "(no spans recorded)\n");
        rc = append_fmt(buf, buf_size, &offset, buf, n);
        if (rc != KIRA_PROF_OK) {
            return rc;
        }
        return (int)offset;
    }

    for (size_t i = 0U; i < limit; i++) {
        if (!prof->spans[i].in_use) {
            continue;
        }
        kira_prof_stats_t st;
        populate_stats(&prof->spans[i], &st);

        n = snprintf(buf + offset,
                     buf_size - offset,
                     "%-24.24s %8llu %9llu %9.1f %9llu %9llu %9llu %9llu\n",
                     st.name,
                     (unsigned long long)st.count,
                     (unsigned long long)st.min_us,
                     st.avg_us,
                     (unsigned long long)st.p50_us,
                     (unsigned long long)st.p95_us,
                     (unsigned long long)st.p99_us,
                     (unsigned long long)st.max_us);
        rc = append_fmt(buf, buf_size, &offset, buf, n);
        if (rc != KIRA_PROF_OK) {
            return rc;
        }
    }

    return (int)offset;
}
