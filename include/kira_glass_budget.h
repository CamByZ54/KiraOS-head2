#ifndef KIRA_GLASS_BUDGET_H
#define KIRA_GLASS_BUDGET_H

/*
 * N151 Kira-GlassBudget (RFC-W39)
 * Pure ISO C11 Frame-Time Glassmorphism & Blur Budget Governor for
 * KiraOS v0.1.0-alpha.
 *
 * Complements Q7 Kira-GlassGuard (include/kira_glass_guard.h):
 *   - Kira-GlassBudget governs per-frame blur tier, blur radius, active glass
 *     surface count, and specular rim eligibility from frame-time headroom,
 *     glass area coverage, thermal pressure, and battery-saver state.
 *   - Kira-GlassGuard enforces post-blur WCAG 2.2 AA/AAA legibility on the
 *     resulting scrim without duplicating any KIRA_GG_* / kira_gg_* symbols.
 *
 * Constraints:
 *   - Clean-room pure ISO C11, 0 B static .bss, zero malloc, zero libm.
 *   - Stack-safe (<= 4 KiB), wrap-safe uint32_t frame_seq, explicit primed bit.
 *   - Asymmetric hysteresis: immediate downgrade on spikes/thermal/battery,
 *     held step-by-step recovery to eliminate visual flicker.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_GB_FLAG_PRIMED             (1U << 0)

#define KIRA_GB_DEFAULT_FPS             60U
#define KIRA_GB_MIN_FPS                 30U
#define KIRA_GB_MAX_FPS                 240U

#define KIRA_GB_DOWNGRADE_HOLD_FRAMES   12U
#define KIRA_GB_UPGRADE_HOLD_FRAMES     6U

#define KIRA_GB_THERMAL_WARN_PCT        75U
#define KIRA_GB_THERMAL_HIGH_PCT        85U
#define KIRA_GB_THERMAL_CRIT_PCT        95U

#define KIRA_GB_AREA_BALANCED_PERMILLE  450U
#define KIRA_GB_AREA_CRISP_PERMILLE     750U
#define KIRA_GB_SURFACE_CROWD_THRESHOLD 12U

#define KIRA_GB_ULTRA_BLUR_RADIUS_PX    24U
#define KIRA_GB_BALANCED_BLUR_RADIUS_PX 12U
#define KIRA_GB_ULTRA_MAX_SURFACES      8U
#define KIRA_GB_BALANCED_MAX_SURFACES   4U
#define KIRA_GB_CRISP_MAX_SURFACES      2U

typedef enum {
    KIRA_GLASS_TIER_ULTRA = 0,      /* Full 2-pass blur + specular rim */
    KIRA_GLASS_TIER_BALANCED = 1,   /* Half-res blur, no specular rim */
    KIRA_GLASS_TIER_CRISP_TINT = 2, /* Translucent tint fallback (0 blur) */
    KIRA_GLASS_TIER_SOLID = 3       /* Low-power / thermal emergency solid */
} kira_glass_tier_t;

typedef struct {
    uint32_t target_fps;          /* 60 or 120 (clamped to [30..240]) */
    uint32_t last_frame_us;       /* Last measured frame duration (us) */
    uint32_t glass_surface_count; /* Requested glass surfaces this frame */
    uint64_t glass_area_px;       /* Total requested glass area (px^2) */
    uint64_t screen_area_px;      /* Total active display area (px^2) */
    uint8_t thermal_pct;          /* Thermal pressure [0..100] */
    bool battery_saver;           /* True when low-power mode is active */
} kira_gb_frame_input_t;

typedef struct {
    kira_glass_tier_t tier;
    uint32_t max_blur_radius_px;
    uint32_t max_active_surfaces;
    bool allow_specular_rim;
    uint32_t hysteresis_hold_frames;
} kira_gb_decision_t;

typedef struct {
    uint32_t flags;
    uint32_t frame_seq;
    kira_glass_tier_t current_tier;
    uint32_t hold_frames_remaining;
    uint32_t downgrade_count;
    uint32_t upgrade_count;
    uint32_t last_frame_us;
    uint32_t ema_frame_us;
    kira_gb_decision_t last_decision;
} kira_glass_budget_t;

_Static_assert(sizeof(kira_gb_decision_t) <= 64U,
               "kira_gb_decision_t must remain compact (<= 64 B)");
_Static_assert(sizeof(kira_glass_budget_t) <= 256U,
               "kira_glass_budget_t must remain compact (<= 256 B)");

/*
 * Initialize caller-owned governor state. Safe if gb == NULL.
 */
void kira_gb_init(kira_glass_budget_t *gb);

/*
 * Evaluate per-frame glassmorphism quality tier and budget limits.
 * Applies immediate downgrade on frame-time spikes, thermal pressure,
 * battery-saver mode, or over-area coverage, with asymmetric hysteresis
 * hold and step-by-step upgrade recovery to prevent flicker.
 * Fail-safe: returns KIRA_GLASS_TIER_SOLID if gb == NULL or in == NULL.
 */
kira_gb_decision_t kira_gb_evaluate(kira_glass_budget_t *gb,
                                    const kira_gb_frame_input_t *in);

/*
 * Decide whether the N-th (0-indexed) glass surface is permitted under
 * the current frame decision given cumulative glass pixel area and screen area.
 */
bool kira_gb_surface_allowed(const kira_gb_decision_t *decision,
                             uint32_t surface_index,
                             uint64_t cumulative_glass_area_px,
                             uint64_t screen_area_px);

/*
 * Self-contained deterministic selftest. Returns 0 on PASS, non-zero on FAIL.
 */
int kira_glass_budget_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_GLASS_BUDGET_H */
