/*
 * N157 Kira-SignpostRing (Wave 42 Team 2)
 * Pure ISO C11 compositor frame signpost ring buffer & integer percentile stats.
 *
 * Strictly 0 B static .bss, zero malloc, zero libm, stack-safe.
 */

#include "kira_signpost_ring.h"

#include <stdio.h>
#include <string.h>

static void kira_signpost_sort_u32(uint32_t *arr, uint32_t n) {
    for (uint32_t i = 1u; i < n; i++) {
        uint32_t key = arr[i];
        uint32_t j = i;
        while (j > 0u && arr[j - 1u] > key) {
            arr[j] = arr[j - 1u];
            j--;
        }
        arr[j] = key;
    }
}

static uint32_t kira_signpost_percentile_idx(uint32_t n, uint32_t pct) {
    /* Nearest-rank integer percentile: ceil((pct / 100) * n) - 1, clamped. */
    uint32_t rank = ((n * pct) + 99u) / 100u;
    if (rank == 0u) {
        return 0u;
    }
    if (rank > n) {
        return n - 1u;
    }
    return rank - 1u;
}

int kira_signpost_init(kira_signpost_ring_t *ring, uint32_t target_budget_us) {
    if (ring == NULL) {
        return -1;
    }
    memset(ring, 0, sizeof(*ring));
    ring->target_budget_us =
        (target_budget_us > 0u) ? target_budget_us : KIRA_SIGNPOST_DEFAULT_BUDGET_US;
    return 0;
}

int kira_signpost_record(kira_signpost_ring_t *ring,
                         uint32_t frame_id,
                         uint32_t duration_us,
                         uint16_t visible_surfaces,
                         uint16_t flags) {
    if (ring == NULL) {
        return -1;
    }

    uint32_t idx = ring->head & KIRA_SIGNPOST_RING_MASK;
    ring->entries[idx].frame_id = frame_id;
    ring->entries[idx].duration_us = duration_us;
    ring->entries[idx].visible_surfaces = visible_surfaces;
    ring->entries[idx].flags = flags;

    ring->head = (idx + 1u) & KIRA_SIGNPOST_RING_MASK;
    if (ring->count < KIRA_SIGNPOST_RING_CAP) {
        ring->count++;
    }

    if (ring->target_budget_us > 0u && duration_us > ring->target_budget_us) {
        if (ring->jank_frames < UINT32_MAX) {
            ring->jank_frames++;
        }
    }

    return 0;
}

int kira_signpost_compute_stats(const kira_signpost_ring_t *ring,
                                kira_signpost_stats_t *out) {
    if (ring == NULL || out == NULL) {
        return -1;
    }

    memset(out, 0, sizeof(*out));

    uint32_t n = ring->count;
    if (n > KIRA_SIGNPOST_RING_CAP) {
        n = KIRA_SIGNPOST_RING_CAP;
    }

    out->samples = n;
    out->jank_frames = ring->jank_frames;

    if (n == 0u) {
        return 0;
    }

    uint32_t sorted[KIRA_SIGNPOST_RING_CAP];
    uint32_t start = (ring->head + KIRA_SIGNPOST_RING_CAP - n) & KIRA_SIGNPOST_RING_MASK;
    uint64_t sum_us = 0ULL;

    for (uint32_t i = 0u; i < n; i++) {
        uint32_t d = ring->entries[(start + i) & KIRA_SIGNPOST_RING_MASK].duration_us;
        sorted[i] = d;
        sum_us += (uint64_t)d;
    }

    kira_signpost_sort_u32(sorted, n);

    out->p50_us = sorted[kira_signpost_percentile_idx(n, 50u)];
    out->p99_us = sorted[kira_signpost_percentile_idx(n, 99u)];
    out->max_us = sorted[n - 1u];

    if (sum_us > 0ULL) {
        uint64_t num = (uint64_t)n * 1000000ULL;
        uint64_t fps = (num + (sum_us / 2ULL)) / sum_us;
        if (fps > (uint64_t)UINT32_MAX) {
            fps = (uint64_t)UINT32_MAX;
        }
        out->est_fps = (uint32_t)fps;
    } else {
        out->est_fps = 0u;
    }

    return 0;
}

int kira_signpost_format_status(const kira_signpost_stats_t *st,
                                char *buf,
                                size_t buf_sz) {
    if (st == NULL || buf == NULL || buf_sz == 0u) {
        return -1;
    }

    uint64_t tenths_ms = ((uint64_t)st->p99_us + 50ULL) / 100ULL;
    uint32_t whole_ms = (uint32_t)(tenths_ms / 10ULL);
    uint32_t frac_ms = (uint32_t)(tenths_ms % 10ULL);

    int written = snprintf(buf,
                           buf_sz,
                           "%ufps p99:%u.%ums jank:%u",
                           (unsigned)st->est_fps,
                           (unsigned)whole_ms,
                           (unsigned)frac_ms,
                           (unsigned)st->jank_frames);
    if (written < 0 || (size_t)written >= buf_sz) {
        return -1;
    }

    return 0;
}

int kira_signpost_ring_selftest(void) {
    kira_signpost_ring_t ring = {0};
    kira_signpost_stats_t st;
    char buf[64];
    char tiny[4];

    /* 1. NULL and bounds guards */
    if (kira_signpost_init(NULL, KIRA_SIGNPOST_DEFAULT_BUDGET_US) == 0) {
        return -1;
    }
    if (kira_signpost_record(NULL, 1u, 1000u, 1u, 0u) == 0) {
        return -2;
    }
    if (kira_signpost_compute_stats(NULL, &st) == 0) {
        return -3;
    }
    if (kira_signpost_compute_stats(&ring, NULL) == 0) {
        return -4;
    }
    if (kira_signpost_format_status(NULL, buf, sizeof(buf)) == 0) {
        return -5;
    }
    if (kira_signpost_format_status(&st, NULL, sizeof(buf)) == 0) {
        return -6;
    }
    if (kira_signpost_format_status(&st, buf, 0u) == 0) {
        return -7;
    }

    /* 2. Init and empty stats check */
    if (kira_signpost_init(&ring, 0u) != 0) {
        return -8;
    }
    if (ring.target_budget_us != KIRA_SIGNPOST_DEFAULT_BUDGET_US) {
        return -9;
    }
    if (kira_signpost_compute_stats(&ring, &st) != 0) {
        return -10;
    }
    if (st.samples != 0u || st.p50_us != 0u || st.p99_us != 0u ||
        st.max_us != 0u || st.jank_frames != 0u || st.est_fps != 0u) {
        return -11;
    }

    /* 3. Wrap-around past 64 frames (100 total frames) + jank counting */
    if (kira_signpost_init(&ring, 16667u) != 0) {
        return -12;
    }

    /* First 36 frames are jank (25000 us) and will be overwritten on wrap. */
    for (uint32_t i = 0u; i < 36u; i++) {
        if (kira_signpost_record(&ring, i, 25000u, 3u, KIRA_SIGNPOST_FLAG_NONE) != 0) {
            return -13;
        }
    }

    /* Next 64 frames occupy the entire active ring window. */
    for (uint32_t k = 0u; k < KIRA_SIGNPOST_RING_CAP; k++) {
        uint32_t dur_us;
        if (k < 62u) {
            dur_us = 4000u + (k * 10u); /* 4000 .. 4610 us */
        } else if (k == 62u) {
            dur_us = 18000u; /* jank #37 */
        } else {
            dur_us = 20000u; /* jank #38 */
        }
        if (kira_signpost_record(&ring,
                                 36u + k,
                                 dur_us,
                                 (uint16_t)(k + 1u),
                                 KIRA_SIGNPOST_FLAG_VRR) != 0) {
            return -14;
        }
    }

    if (ring.count != KIRA_SIGNPOST_RING_CAP || ring.head != (100u & KIRA_SIGNPOST_RING_MASK)) {
        return -15;
    }
    /* Slot 0 was originally frame 0 and must now hold frame 64 after wrap. */
    if (ring.entries[0].frame_id != 64u) {
        return -16;
    }
    if (ring.jank_frames != 38u) {
        return -17;
    }

    /* 4. Percentile & FPS verification on wrapped window */
    if (kira_signpost_compute_stats(&ring, &st) != 0) {
        return -18;
    }
    if (st.samples != KIRA_SIGNPOST_RING_CAP || st.jank_frames != 38u) {
        return -19;
    }
    /* Sorted window: [4000, 4010, ..., 4610, 18000, 20000] -> idx 31 = 4310, idx 63 = 20000 */
    if (st.p50_us != 4310u || st.p99_us != 20000u || st.max_us != 20000u) {
        return -20;
    }
    if (st.est_fps == 0u) {
        return -21;
    }

    /* 5. Status formatting & truncation guard */
    kira_signpost_stats_t fmt_st;
    fmt_st.samples = 64u;
    fmt_st.p50_us = 3100u;
    fmt_st.p99_us = 4200u;
    fmt_st.max_us = 4200u;
    fmt_st.jank_frames = 0u;
    fmt_st.est_fps = 60u;

    if (kira_signpost_format_status(&fmt_st, buf, sizeof(buf)) != 0) {
        return -22;
    }
    if (strcmp(buf, "60fps p99:4.2ms jank:0") != 0) {
        return -23;
    }
    volatile size_t tiny_cap = sizeof(tiny);
    if (kira_signpost_format_status(&fmt_st, tiny, tiny_cap) == 0) {
        return -24;
    }

    return 0;
}
