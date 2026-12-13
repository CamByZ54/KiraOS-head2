/*
 * N151 Kira-GlassBudget (RFC-W39)
 * Pure ISO C11 Frame-Time Glassmorphism & Blur Budget Governor.
 *
 * Zero malloc, zero static mutable globals (0 B .bss), stack-safe <= 4 KiB.
 */

#include "kira_glass_budget.h"

static uint32_t kira_gb_sanitize_fps(uint32_t target_fps) {
    if (target_fps == 0U) {
        return KIRA_GB_DEFAULT_FPS;
    }
    if (target_fps < KIRA_GB_MIN_FPS) {
        return KIRA_GB_MIN_FPS;
    }
    if (target_fps > KIRA_GB_MAX_FPS) {
        return KIRA_GB_MAX_FPS;
    }
    return target_fps;
}

static uint32_t kira_gb_load_permille(uint32_t frame_us, uint32_t budget_us) {
    if (budget_us == 0U) {
        return 10000U;
    }
    uint64_t pm = ((uint64_t)frame_us * 1000ULL) / (uint64_t)budget_us;
    if (pm > 10000ULL) {
        return 10000U;
    }
    return (uint32_t)pm;
}

static uint32_t kira_gb_area_permille(uint64_t glass_area_px,
                                      uint64_t screen_area_px) {
    if (screen_area_px == 0ULL) {
        return (glass_area_px > 0ULL) ? 1000U : 0U;
    }
    if (glass_area_px >= screen_area_px) {
        uint64_t ratio = glass_area_px / screen_area_px;
        if (ratio >= 2ULL) {
            return 2000U;
        }
    }
    uint64_t q = glass_area_px / screen_area_px;
    uint64_t r = glass_area_px % screen_area_px;
    uint64_t pm = q * 1000ULL + (r * 1000ULL) / screen_area_px;
    if (pm > 2000ULL) {
        return 2000U;
    }
    return (uint32_t)pm;
}

static kira_glass_tier_t kira_gb_tier_worse(kira_glass_tier_t a,
                                            kira_glass_tier_t b) {
    return (a >= b) ? a : b;
}

static kira_glass_tier_t kira_gb_tier_for_load(uint32_t load_pm) {
    if (load_pm <= 750U) {
        return KIRA_GLASS_TIER_ULTRA;
    }
    if (load_pm <= 920U) {
        return KIRA_GLASS_TIER_BALANCED;
    }
    if (load_pm <= 1250U) {
        return KIRA_GLASS_TIER_CRISP_TINT;
    }
    return KIRA_GLASS_TIER_SOLID;
}

static bool kira_gb_can_upgrade_to(kira_glass_tier_t candidate,
                                   uint32_t inst_load_pm,
                                   uint32_t ema_load_pm) {
    uint32_t max_pm = 0U;
    switch (candidate) {
    case KIRA_GLASS_TIER_ULTRA:
        max_pm = 650U;
        break;
    case KIRA_GLASS_TIER_BALANCED:
        max_pm = 820U;
        break;
    case KIRA_GLASS_TIER_CRISP_TINT:
        max_pm = 950U;
        break;
    case KIRA_GLASS_TIER_SOLID:
    default:
        return true;
    }
    return (inst_load_pm <= max_pm) && (ema_load_pm <= max_pm);
}

static kira_gb_decision_t kira_gb_build_decision(kira_glass_tier_t tier,
                                                 uint32_t hold_frames) {
    kira_gb_decision_t d;
    d.tier = tier;
    d.hysteresis_hold_frames = hold_frames;

    switch (tier) {
    case KIRA_GLASS_TIER_ULTRA:
        d.max_blur_radius_px = KIRA_GB_ULTRA_BLUR_RADIUS_PX;
        d.max_active_surfaces = KIRA_GB_ULTRA_MAX_SURFACES;
        d.allow_specular_rim = true;
        break;
    case KIRA_GLASS_TIER_BALANCED:
        d.max_blur_radius_px = KIRA_GB_BALANCED_BLUR_RADIUS_PX;
        d.max_active_surfaces = KIRA_GB_BALANCED_MAX_SURFACES;
        d.allow_specular_rim = false;
        break;
    case KIRA_GLASS_TIER_CRISP_TINT:
        d.max_blur_radius_px = 0U;
        d.max_active_surfaces = KIRA_GB_CRISP_MAX_SURFACES;
        d.allow_specular_rim = false;
        break;
    case KIRA_GLASS_TIER_SOLID:
    default:
        d.tier = KIRA_GLASS_TIER_SOLID;
        d.max_blur_radius_px = 0U;
        d.max_active_surfaces = 0U;
        d.allow_specular_rim = false;
        break;
    }
    return d;
}

void kira_gb_init(kira_glass_budget_t *gb) {
    if (gb == NULL) {
        return;
    }
    gb->flags = 0U;
    gb->frame_seq = 0U;
    gb->current_tier = KIRA_GLASS_TIER_ULTRA;
    gb->hold_frames_remaining = 0U;
    gb->downgrade_count = 0U;
    gb->upgrade_count = 0U;
    gb->last_frame_us = 0U;
    gb->ema_frame_us = 0U;
    gb->last_decision = kira_gb_build_decision(KIRA_GLASS_TIER_ULTRA, 0U);
}

kira_gb_decision_t kira_gb_evaluate(kira_glass_budget_t *gb,
                                    const kira_gb_frame_input_t *in) {
    if (gb == NULL || in == NULL) {
        return kira_gb_build_decision(KIRA_GLASS_TIER_SOLID,
                                      KIRA_GB_DOWNGRADE_HOLD_FRAMES);
    }

    uint32_t fps = kira_gb_sanitize_fps(in->target_fps);
    uint32_t budget_us = 1000000U / fps;
    uint32_t inst_load_pm = kira_gb_load_permille(in->last_frame_us, budget_us);

    bool is_primed = (gb->flags & KIRA_GB_FLAG_PRIMED) != 0U;
    uint32_t ema_us = in->last_frame_us;
    if (is_primed) {
        uint64_t weighted = (uint64_t)gb->ema_frame_us * 3ULL +
                            (uint64_t)in->last_frame_us + 2ULL;
        uint64_t avg = weighted / 4ULL;
        ema_us = (avg > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)avg;
    }
    uint32_t ema_load_pm = kira_gb_load_permille(ema_us, budget_us);

    /* 1. Frame-time tier (react immediately to spikes; respect EMA floor). */
    kira_glass_tier_t target_tier = kira_gb_tier_for_load(inst_load_pm);
    target_tier = kira_gb_tier_worse(target_tier,
                                     kira_gb_tier_for_load(ema_load_pm));

    /* 2. Thermal pressure caps. */
    uint8_t thermal = (in->thermal_pct > 100U) ? 100U : in->thermal_pct;
    if (thermal >= KIRA_GB_THERMAL_CRIT_PCT) {
        target_tier = kira_gb_tier_worse(target_tier, KIRA_GLASS_TIER_SOLID);
    } else if (thermal >= KIRA_GB_THERMAL_HIGH_PCT) {
        target_tier = kira_gb_tier_worse(target_tier,
                                         KIRA_GLASS_TIER_CRISP_TINT);
    } else if (thermal >= KIRA_GB_THERMAL_WARN_PCT) {
        target_tier = kira_gb_tier_worse(target_tier, KIRA_GLASS_TIER_BALANCED);
    }

    /* 3. Battery-saver cap (disable blur; drop to SOLID under high thermals). */
    if (in->battery_saver) {
        if (thermal >= KIRA_GB_THERMAL_HIGH_PCT) {
            target_tier = kira_gb_tier_worse(target_tier,
                                             KIRA_GLASS_TIER_SOLID);
        } else {
            target_tier = kira_gb_tier_worse(target_tier,
                                             KIRA_GLASS_TIER_CRISP_TINT);
        }
    }

    /* 4. Over-area and high surface-count caps. */
    uint32_t area_pm = kira_gb_area_permille(in->glass_area_px,
                                             in->screen_area_px);
    if (area_pm > KIRA_GB_AREA_CRISP_PERMILLE) {
        target_tier = kira_gb_tier_worse(target_tier,
                                         KIRA_GLASS_TIER_CRISP_TINT);
    } else if (area_pm > KIRA_GB_AREA_BALANCED_PERMILLE) {
        target_tier = kira_gb_tier_worse(target_tier, KIRA_GLASS_TIER_BALANCED);
    }

    if (in->glass_surface_count > KIRA_GB_SURFACE_CROWD_THRESHOLD) {
        target_tier = kira_gb_tier_worse(target_tier, KIRA_GLASS_TIER_BALANCED);
    }

    /* 5. Asymmetric hysteresis state machine. */
    if (!is_primed) {
        gb->flags |= KIRA_GB_FLAG_PRIMED;
        gb->current_tier = target_tier;
        gb->hold_frames_remaining =
            (target_tier > KIRA_GLASS_TIER_ULTRA) ? KIRA_GB_DOWNGRADE_HOLD_FRAMES
                                                  : 0U;
    } else if (target_tier > gb->current_tier) {
        /* Immediate downgrade on pressure/spike. */
        gb->current_tier = target_tier;
        gb->hold_frames_remaining = KIRA_GB_DOWNGRADE_HOLD_FRAMES;
        gb->downgrade_count += 1U;
    } else if (target_tier == gb->current_tier) {
        if (gb->hold_frames_remaining > 0U) {
            gb->hold_frames_remaining -= 1U;
        }
    } else {
        /* target_tier < gb->current_tier: candidate upgrade. */
        if (gb->hold_frames_remaining > 0U) {
            gb->hold_frames_remaining -= 1U;
        } else {
            kira_glass_tier_t candidate =
                (kira_glass_tier_t)((uint32_t)gb->current_tier - 1U);
            if (candidate >= target_tier &&
                kira_gb_can_upgrade_to(candidate, inst_load_pm, ema_load_pm)) {
                gb->current_tier = candidate;
                gb->upgrade_count += 1U;
                gb->hold_frames_remaining =
                    (candidate > KIRA_GLASS_TIER_ULTRA)
                        ? KIRA_GB_UPGRADE_HOLD_FRAMES
                        : 0U;
            }
        }
    }

    gb->frame_seq += 1U;
    gb->last_frame_us = in->last_frame_us;
    gb->ema_frame_us = ema_us;
    gb->last_decision = kira_gb_build_decision(gb->current_tier,
                                               gb->hold_frames_remaining);
    return gb->last_decision;
}

bool kira_gb_surface_allowed(const kira_gb_decision_t *decision,
                             uint32_t surface_index,
                             uint64_t cumulative_glass_area_px,
                             uint64_t screen_area_px) {
    if (decision == NULL) {
        return false;
    }
    if (decision->tier == KIRA_GLASS_TIER_SOLID ||
        decision->max_active_surfaces == 0U) {
        return false;
    }
    if (surface_index >= decision->max_active_surfaces) {
        return false;
    }
    if (screen_area_px == 0ULL) {
        return cumulative_glass_area_px == 0ULL;
    }

    uint64_t cap_pm = 0ULL;
    switch (decision->tier) {
    case KIRA_GLASS_TIER_ULTRA:
        cap_pm = 500ULL;
        break;
    case KIRA_GLASS_TIER_BALANCED:
        cap_pm = 750ULL;
        break;
    case KIRA_GLASS_TIER_CRISP_TINT:
        cap_pm = 1000ULL;
        break;
    case KIRA_GLASS_TIER_SOLID:
    default:
        return false;
    }

    uint64_t max_area = (screen_area_px / 1000ULL) * cap_pm +
                        ((screen_area_px % 1000ULL) * cap_pm) / 1000ULL;
    return cumulative_glass_area_px <= max_area;
}

int kira_glass_budget_selftest(void) {
    const uint64_t k_1080p = 1920ULL * 1080ULL;
    kira_glass_budget_t gb;
    kira_gb_init(&gb);

    /* 1. Fail-safe on NULL inputs. */
    kira_gb_decision_t null_dec = kira_gb_evaluate(NULL, NULL);
    if (null_dec.tier != KIRA_GLASS_TIER_SOLID ||
        null_dec.max_active_surfaces != 0U ||
        null_dec.allow_specular_rim) {
        return 1;
    }

    /* 2. 120Hz headroom -> ULTRA. */
    kira_gb_frame_input_t in = {
        .target_fps = 120U,
        .last_frame_us = 4000U,
        .glass_surface_count = 3U,
        .glass_area_px = k_1080p / 8ULL,
        .screen_area_px = k_1080p,
        .thermal_pct = 42U,
        .battery_saver = false
    };
    kira_gb_decision_t d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_ULTRA ||
        d.max_blur_radius_px != KIRA_GB_ULTRA_BLUR_RADIUS_PX ||
        d.max_active_surfaces != KIRA_GB_ULTRA_MAX_SURFACES ||
        !d.allow_specular_rim ||
        d.hysteresis_hold_frames != 0U) {
        return 2;
    }

    /* 3. Frame-time spike -> immediate downgrade + hysteresis hold. */
    in.last_frame_us = 9800U; /* ~117% of 8333us budget */
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT ||
        d.allow_specular_rim ||
        d.max_blur_radius_px != 0U ||
        d.hysteresis_hold_frames != KIRA_GB_DOWNGRADE_HOLD_FRAMES) {
        return 3;
    }

    /* 4. Hysteresis stability: healthy frames during hold must not flicker up. */
    in.last_frame_us = 3800U;
    for (uint32_t i = 0U; i < KIRA_GB_DOWNGRADE_HOLD_FRAMES; ++i) {
        d = kira_gb_evaluate(&gb, &in);
        if (d.tier != KIRA_GLASS_TIER_CRISP_TINT) {
            return 4;
        }
    }

    /* Next healthy frame after hold expires steps up by one tier -> BALANCED. */
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_BALANCED) {
        return 5;
    }

    /* 5. Battery saver & thermal downgrade. */
    in.battery_saver = true;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT || d.max_blur_radius_px != 0U) {
        return 6;
    }
    in.thermal_pct = 96U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_SOLID || d.max_active_surfaces != 0U) {
        return 7;
    }

    /* 6. Surface allowance & over-area capping. */
    kira_gb_decision_t ultra = kira_gb_build_decision(KIRA_GLASS_TIER_ULTRA, 0U);
    if (!kira_gb_surface_allowed(&ultra, 0U, k_1080p / 4ULL, k_1080p)) {
        return 8;
    }
    if (kira_gb_surface_allowed(&ultra, KIRA_GB_ULTRA_MAX_SURFACES,
                                k_1080p / 4ULL, k_1080p)) {
        return 9;
    }
    if (kira_gb_surface_allowed(&ultra, 1U, (k_1080p * 60ULL) / 100ULL,
                                k_1080p)) {
        return 10;
    }
    if (kira_gb_surface_allowed(&d, 0U, 0ULL, k_1080p)) {
        return 11;
    }

    return 0;
}
