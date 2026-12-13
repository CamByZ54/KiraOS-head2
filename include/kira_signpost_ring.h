#ifndef KIRA_SIGNPOST_RING_H
#define KIRA_SIGNPOST_RING_H

/*
 * N157 Kira-SignpostRing (Wave 42 Team 2)
 * Pure ISO C11 lock-free-friendly, caller-owned compositor frame signpost
 * ring buffer and integer percentile telemetry for KiraOS v0.1.0-alpha.
 *
 * Constraints:
 *   - Pure ISO C11, 0 B static .bss, zero malloc, zero libm.
 *   - GCC 15 -Wall -Wextra -Werror -D_FORTIFY_SOURCE=3 clean.
 *   - Power-of-two ring capacity (64 frames) with stack-only sorting.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SIGNPOST_RING_CAP          64u
#define KIRA_SIGNPOST_RING_MASK         (KIRA_SIGNPOST_RING_CAP - 1u)
#define KIRA_SIGNPOST_DEFAULT_BUDGET_US 16667u

#define KIRA_SIGNPOST_FLAG_NONE         0u
#define KIRA_SIGNPOST_FLAG_VRR          (1u << 0)
#define KIRA_SIGNPOST_FLAG_DROPPED      (1u << 1)
#define KIRA_SIGNPOST_FLAG_DAMAGE_FULL  (1u << 2)

typedef struct {
    uint32_t frame_id;
    uint32_t duration_us;
    uint16_t visible_surfaces;
    uint16_t flags;
} kira_signpost_entry_t;

typedef struct {
    kira_signpost_entry_t entries[KIRA_SIGNPOST_RING_CAP];
    uint32_t head;
    uint32_t count;
    uint32_t jank_frames;
    uint32_t target_budget_us;
} kira_signpost_ring_t;

typedef struct {
    uint32_t samples;
    uint32_t p50_us;
    uint32_t p99_us;
    uint32_t max_us;
    uint32_t jank_frames;
    uint32_t est_fps;
} kira_signpost_stats_t;

_Static_assert((KIRA_SIGNPOST_RING_CAP > 0u) &&
                   ((KIRA_SIGNPOST_RING_CAP & (KIRA_SIGNPOST_RING_CAP - 1u)) == 0u),
               "KIRA_SIGNPOST_RING_CAP must be a non-zero power of two");

/*
 * Initialize caller-owned signpost ring buffer.
 * If target_budget_us == 0, defaults to KIRA_SIGNPOST_DEFAULT_BUDGET_US (16667 us).
 * Returns 0 on success, -1 if ring is NULL.
 */
int kira_signpost_init(kira_signpost_ring_t *ring, uint32_t target_budget_us);

/*
 * Record a completed compositor frame sample into the ring buffer.
 * Overwrites the oldest slot when full and increments jank_frames whenever
 * duration_us exceeds target_budget_us.
 * Returns 0 on success, -1 if ring is NULL.
 */
int kira_signpost_record(kira_signpost_ring_t *ring,
                         uint32_t frame_id,
                         uint32_t duration_us,
                         uint16_t visible_surfaces,
                         uint16_t flags);

/*
 * Compute integer percentile statistics (p50, p99, max, estimated FPS) over
 * the active window using a stack-allocated copy sort (zero malloc, zero libm).
 * Returns 0 on success, -1 if ring or out is NULL.
 */
int kira_signpost_compute_stats(const kira_signpost_ring_t *ring,
                                kira_signpost_stats_t *out);

/*
 * Format a concise status line (e.g. "60fps p99:4.2ms jank:0") into buf.
 * Returns 0 on success, -1 on invalid arguments or buffer truncation.
 */
int kira_signpost_format_status(const kira_signpost_stats_t *st,
                                char *buf,
                                size_t buf_sz);

/*
 * Built-in self-test verifying wrap-around past 64 frames, p50/p99 calculation,
 * jank counting, status formatting, and NULL/bounds guards.
 * Returns 0 on PASS, non-zero on FAIL.
 */
int kira_signpost_ring_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SIGNPOST_RING_H */
