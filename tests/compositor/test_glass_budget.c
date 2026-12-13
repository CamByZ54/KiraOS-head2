#include "kira_glass_budget.h"
#include "kira_glass_guard.h"

#include <stdio.h>

static int test_120hz_headroom_ultra(void) {
    const uint64_t screen_px = 2560ULL * 1440ULL;
    kira_glass_budget_t gb;
    kira_gb_init(&gb);

    kira_gb_frame_input_t in = {
        .target_fps = 120U,
        .last_frame_us = 4200U, /* ~50% of 8333 us budget */
        .glass_surface_count = 4U,
        .glass_area_px = screen_px / 5ULL, /* 20% coverage */
        .screen_area_px = screen_px,
        .thermal_pct = 45U,
        .battery_saver = false
    };

    kira_gb_decision_t d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_ULTRA ||
        d.max_blur_radius_px != KIRA_GB_ULTRA_BLUR_RADIUS_PX ||
        d.max_active_surfaces != KIRA_GB_ULTRA_MAX_SURFACES ||
        !d.allow_specular_rim ||
        d.hysteresis_hold_frames != 0U) {
        fprintf(stderr, "test_glass_budget: 120Hz headroom did not select ULTRA\n");
        return 1;
    }
    return 0;
}

static int test_frame_spike_downgrade(void) {
    const uint64_t screen_px = 1920ULL * 1080ULL;
    kira_glass_budget_t gb;
    kira_gb_init(&gb);

    kira_gb_frame_input_t in = {
        .target_fps = 120U,
        .last_frame_us = 4000U,
        .glass_surface_count = 2U,
        .glass_area_px = screen_px / 10ULL,
        .screen_area_px = screen_px,
        .thermal_pct = 40U,
        .battery_saver = false
    };

    kira_gb_decision_t d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_ULTRA) {
        fprintf(stderr, "test_glass_budget: initial ULTRA failed\n");
        return 1;
    }

    /* Moderate overload (~85% of 8333 us) -> BALANCED */
    in.last_frame_us = 7100U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_BALANCED ||
        d.max_blur_radius_px != KIRA_GB_BALANCED_BLUR_RADIUS_PX ||
        d.allow_specular_rim) {
        fprintf(stderr, "test_glass_budget: moderate spike did not drop to BALANCED\n");
        return 2;
    }

    /* Over-budget spike (~115% of 8333 us) -> CRISP_TINT */
    in.last_frame_us = 9600U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT ||
        d.max_blur_radius_px != 0U ||
        d.max_active_surfaces != KIRA_GB_CRISP_MAX_SURFACES) {
        fprintf(stderr, "test_glass_budget: spike did not drop to CRISP_TINT\n");
        return 3;
    }

    /* Severe spike (>125% of 8333 us) -> SOLID */
    in.last_frame_us = 12500U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_SOLID || d.max_active_surfaces != 0U) {
        fprintf(stderr, "test_glass_budget: severe spike did not drop to SOLID\n");
        return 4;
    }

    return 0;
}

static int test_hysteresis_stability(void) {
    const uint64_t screen_px = 1920ULL * 1080ULL;
    kira_glass_budget_t gb;
    kira_gb_init(&gb);

    kira_gb_frame_input_t in = {
        .target_fps = 120U,
        .last_frame_us = 4000U,
        .glass_surface_count = 2U,
        .glass_area_px = screen_px / 10ULL,
        .screen_area_px = screen_px,
        .thermal_pct = 40U,
        .battery_saver = false
    };

    /* Prime at ULTRA, then spike to CRISP_TINT. */
    (void)kira_gb_evaluate(&gb, &in);
    in.last_frame_us = 9500U;
    kira_gb_decision_t d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT ||
        d.hysteresis_hold_frames != KIRA_GB_DOWNGRADE_HOLD_FRAMES) {
        fprintf(stderr, "test_glass_budget: spike setup failed\n");
        return 1;
    }

    /* Feed healthy frames throughout the hold window: tier must stay stable. */
    in.last_frame_us = 3500U;
    for (uint32_t i = 0U; i < KIRA_GB_DOWNGRADE_HOLD_FRAMES; ++i) {
        d = kira_gb_evaluate(&gb, &in);
        if (d.tier != KIRA_GLASS_TIER_CRISP_TINT) {
            fprintf(stderr, "test_glass_budget: premature upgrade during hold at frame %u\n", i);
            return 2;
        }
    }

    /* Next frame steps up one tier to BALANCED (never jumps straight to ULTRA). */
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_BALANCED ||
        d.hysteresis_hold_frames != KIRA_GB_UPGRADE_HOLD_FRAMES) {
        fprintf(stderr, "test_glass_budget: expected step-up to BALANCED\n");
        return 3;
    }

    /* Hold at BALANCED during upgrade hold window. */
    for (uint32_t i = 0U; i < KIRA_GB_UPGRADE_HOLD_FRAMES; ++i) {
        d = kira_gb_evaluate(&gb, &in);
        if (d.tier != KIRA_GLASS_TIER_BALANCED) {
            fprintf(stderr, "test_glass_budget: premature ULTRA during upgrade hold\n");
            return 4;
        }
    }

    /* Final step-up back to ULTRA. */
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_ULTRA || !d.allow_specular_rim) {
        fprintf(stderr, "test_glass_budget: failed to recover to ULTRA\n");
        return 5;
    }

    return 0;
}

static int test_thermal_and_battery_downgrade(void) {
    const uint64_t screen_px = 1920ULL * 1080ULL;
    kira_glass_budget_t gb;
    kira_gb_init(&gb);

    kira_gb_frame_input_t in = {
        .target_fps = 60U,
        .last_frame_us = 6000U, /* ample 60Hz headroom */
        .glass_surface_count = 2U,
        .glass_area_px = screen_px / 10ULL,
        .screen_area_px = screen_px,
        .thermal_pct = 78U,
        .battery_saver = false
    };

    kira_gb_decision_t d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_BALANCED) {
        fprintf(stderr, "test_glass_budget: thermal 78%% should cap at BALANCED\n");
        return 1;
    }

    in.thermal_pct = 88U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT) {
        fprintf(stderr, "test_glass_budget: thermal 88%% should cap at CRISP_TINT\n");
        return 2;
    }

    in.thermal_pct = 96U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_SOLID || d.max_active_surfaces != 0U) {
        fprintf(stderr, "test_glass_budget: thermal 96%% should force SOLID\n");
        return 3;
    }

    /* Battery saver on a cool system must cap at CRISP_TINT (no blur). */
    kira_gb_init(&gb);
    in.thermal_pct = 40U;
    in.battery_saver = true;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT || d.max_blur_radius_px != 0U) {
        fprintf(stderr, "test_glass_budget: battery_saver should cap at CRISP_TINT\n");
        return 4;
    }

    /* Battery saver + high thermal pressure forces SOLID. */
    in.thermal_pct = 86U;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_SOLID) {
        fprintf(stderr, "test_glass_budget: battery_saver + 86%% thermal should force SOLID\n");
        return 5;
    }

    return 0;
}

static int test_over_area_capping(void) {
    const uint64_t screen_px = 1920ULL * 1080ULL;
    kira_glass_budget_t gb;
    kira_gb_init(&gb);

    kira_gb_frame_input_t in = {
        .target_fps = 120U,
        .last_frame_us = 3800U,
        .glass_surface_count = 3U,
        .glass_area_px = (screen_px * 55ULL) / 100ULL, /* 55% > 45% */
        .screen_area_px = screen_px,
        .thermal_pct = 35U,
        .battery_saver = false
    };

    kira_gb_decision_t d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_BALANCED) {
        fprintf(stderr, "test_glass_budget: 55%% area should cap at BALANCED\n");
        return 1;
    }

    in.glass_area_px = (screen_px * 80ULL) / 100ULL; /* 80% > 75% */
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_CRISP_TINT) {
        fprintf(stderr, "test_glass_budget: 80%% area should cap at CRISP_TINT\n");
        return 2;
    }

    /* Verify kira_gb_surface_allowed enforces surface index & cumulative area. */
    kira_gb_init(&gb);
    in.glass_area_px = screen_px / 5ULL;
    d = kira_gb_evaluate(&gb, &in);
    if (d.tier != KIRA_GLASS_TIER_ULTRA) {
        fprintf(stderr, "test_glass_budget: reset ULTRA failed\n");
        return 3;
    }
    if (!kira_gb_surface_allowed(&d, 0U, (screen_px * 25ULL) / 100ULL, screen_px)) {
        fprintf(stderr, "test_glass_budget: surface 0 at 25%% area should be allowed\n");
        return 4;
    }
    if (kira_gb_surface_allowed(&d, 1U, (screen_px * 55ULL) / 100ULL, screen_px)) {
        fprintf(stderr, "test_glass_budget: surface at 55%% area under ULTRA should be denied\n");
        return 5;
    }
    if (kira_gb_surface_allowed(&d, KIRA_GB_ULTRA_MAX_SURFACES,
                                (screen_px * 20ULL) / 100ULL, screen_px)) {
        fprintf(stderr, "test_glass_budget: surface >= max_active_surfaces should be denied\n");
        return 6;
    }

    /* Verify clean coexistence with kira_glass_guard.h in same translation unit. */
    kira_glass_guard_t gg;
    kira_gg_init(&gg, false);
    if (gg.last_ink_argb != KIRA_GG_INK_LIGHT) {
        fprintf(stderr, "test_glass_budget: glass_guard coexistence check failed\n");
        return 7;
    }

    return 0;
}

int main(void) {
    if (kira_glass_budget_selftest() != 0) {
        fprintf(stderr, "test_glass_budget: kira_glass_budget_selftest failed\n");
        return 1;
    }
    if (test_120hz_headroom_ultra() != 0) {
        return 2;
    }
    if (test_frame_spike_downgrade() != 0) {
        return 3;
    }
    if (test_hysteresis_stability() != 0) {
        return 4;
    }
    if (test_thermal_and_battery_downgrade() != 0) {
        return 5;
    }
    if (test_over_area_capping() != 0) {
        return 6;
    }

    printf("test_glass_budget: PASS (120Hz ULTRA + spike downgrade + hysteresis + thermal/battery + over-area + selftest)\n");
    return 0;
}
