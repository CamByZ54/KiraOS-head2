#include "kira_haptics.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v1.4.0 Gamepad Force-Feedback & Dual-Motor Haptics Verification Suite
 */

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        ++g_tests_run;                                                        \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            ++g_tests_failed;                                                 \
            return 0;                                                         \
        }                                                                     \
    } while (0)

static int abs_diff_u16(uint16_t a, uint16_t b)
{
    return (a >= b) ? (int)(a - b) : (int)(b - a);
}

static int test_stateless_adsr_curve(void)
{
    kira_haptics_adsr_t env = {
        .delay_ms = 10U,
        .attack_ms = 20U,
        .decay_ms = 20U,
        .sustain_ms = 50U,
        .sustain_level = 32768U,
        .release_ms = 40U
    };

    kira_haptics_phase_t phase = KIRA_HAPTICS_PHASE_IDLE;
    uint16_t lvl = 0U;

    /* Delay: [0, 10) */
    lvl = kira_haptics_eval_adsr(&env, 0U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_DELAY && lvl == 0U,
          "delay start is 0");
    lvl = kira_haptics_eval_adsr(&env, 9U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_DELAY && lvl == 0U,
          "delay end-1 is 0");

    /* Attack: [10, 30) */
    lvl = kira_haptics_eval_adsr(&env, 10U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_ATTACK && lvl == 0U,
          "attack start is 0");
    lvl = kira_haptics_eval_adsr(&env, 20U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_ATTACK && abs_diff_u16(lvl, 32768U) <= 1,
          "attack midpoint is ~50%");

    /* Decay: [30, 50) */
    lvl = kira_haptics_eval_adsr(&env, 30U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_DECAY && lvl == 65535U,
          "decay start is full peak 65535");
    lvl = kira_haptics_eval_adsr(&env, 40U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_DECAY && abs_diff_u16(lvl, 49152U) <= 1,
          "decay midpoint is ~75%");

    /* Sustain: [50, 100) */
    lvl = kira_haptics_eval_adsr(&env, 50U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_SUSTAIN && lvl == 32768U,
          "sustain start matches sustain_level");
    lvl = kira_haptics_eval_adsr(&env, 99U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_SUSTAIN && lvl == 32768U,
          "sustain holds constant");

    /* Release: [100, 140) */
    lvl = kira_haptics_eval_adsr(&env, 100U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_RELEASE && lvl == 32768U,
          "release starts at sustain_level");
    lvl = kira_haptics_eval_adsr(&env, 120U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_RELEASE && abs_diff_u16(lvl, 16384U) <= 1,
          "release midpoint is ~25%");

    /* Done: >= 140 */
    lvl = kira_haptics_eval_adsr(&env, 140U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_DONE && lvl == 0U,
          "post-release phase is DONE with level 0");

    /* Instant attack + release impulse (no decay, no sustain) */
    kira_haptics_adsr_t impulse = {
        .delay_ms = 0U,
        .attack_ms = 0U,
        .decay_ms = 0U,
        .sustain_ms = 0U,
        .sustain_level = 0U,
        .release_ms = 20U
    };
    lvl = kira_haptics_eval_adsr(&impulse, 0U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_RELEASE && lvl == 65535U,
          "zero-ADS impulse starts release at full peak");
    lvl = kira_haptics_eval_adsr(&impulse, 10U, &phase);
    CHECK(phase == KIRA_HAPTICS_PHASE_RELEASE && abs_diff_u16(lvl, 32768U) <= 1,
          "impulse midpoint is ~50%");

    return 1;
}

static int test_engine_step_matches_adsr(void)
{
    kira_haptics_engine_t eng;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "engine init succeeds");

    kira_haptics_effect_desc_t desc = {
        .strong_peak = 60000U,
        .weak_peak = 30000U,
        .env = {
            .delay_ms = 5U,
            .attack_ms = 10U,
            .decay_ms = 10U,
            .sustain_ms = 20U,
            .sustain_level = 32768U,
            .release_ms = 20U
        },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 100U,
        .repeat_count = 0U,
        .repeat_gap_ms = 0U
    };

    kira_haptics_handle_t h = KIRA_HAPTICS_INVALID_HANDLE;
    CHECK(kira_haptics_play(&eng, &desc, &h) == KIRA_HAPTICS_OK, "play succeeds");
    CHECK(h != KIRA_HAPTICS_INVALID_HANDLE, "valid handle returned");
    CHECK(kira_haptics_is_active(&eng, h), "handle is active");

    kira_haptics_output_t out;
    /* t = 0..65 in 1ms steps: verify exact agreement with stateless ADSR */
    for (uint32_t t = 0U; t <= 70U; ++t) {
        if (t > 0U) {
            CHECK(kira_haptics_step(&eng, 1U, &out) == KIRA_HAPTICS_OK,
                  "1ms step succeeds");
        } else {
            CHECK(kira_haptics_evaluate(&eng, &out) == KIRA_HAPTICS_OK,
                  "t=0 evaluate succeeds");
        }

        kira_haptics_phase_t exp_phase = KIRA_HAPTICS_PHASE_IDLE;
        uint16_t exp_lvl = kira_haptics_eval_adsr(&desc.env, t, &exp_phase);
        uint16_t exp_strong = (uint16_t)(((uint32_t)desc.strong_peak * exp_lvl + 32767U) / 65535U);
        uint16_t exp_weak = (uint16_t)(((uint32_t)desc.weak_peak * exp_lvl + 32767U) / 65535U);

        CHECK(abs_diff_u16(out.strong_magnitude, exp_strong) <= 1,
              "stepped strong motor matches stateless ADSR");
        CHECK(abs_diff_u16(out.weak_magnitude, exp_weak) <= 1,
              "stepped weak motor matches stateless ADSR");

        if (exp_phase == KIRA_HAPTICS_PHASE_DONE) {
            CHECK(!kira_haptics_is_active(&eng, h), "effect completes on time");
            CHECK(out.active_effects == 0U, "active_effects drops to 0");
        } else {
            kira_haptics_phase_t cur_phase = KIRA_HAPTICS_PHASE_IDLE;
            CHECK(kira_haptics_get_phase(&eng, h, &cur_phase) == KIRA_HAPTICS_OK,
                  "get_phase succeeds while active");
            CHECK(cur_phase == exp_phase, "phase matches expected ADSR phase");
        }
    }

    return 1;
}

static int test_concurrent_presets_and_clipping(void)
{
    kira_haptics_engine_t eng;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init succeeds");

    kira_haptics_handle_t h_exp = 0U, h_step = 0U, h_click = 0U;
    CHECK(kira_haptics_play_preset(&eng, KIRA_HAPTICS_PRESET_EXPLOSION,
                                   KIRA_HAPTICS_GAIN_FULL, &h_exp) == KIRA_HAPTICS_OK,
          "play explosion preset");
    CHECK(kira_haptics_play_preset(&eng, KIRA_HAPTICS_PRESET_FOOTSTEP,
                                   KIRA_HAPTICS_GAIN_FULL, &h_step) == KIRA_HAPTICS_OK,
          "play footstep preset");
    CHECK(kira_haptics_play_preset(&eng, KIRA_HAPTICS_PRESET_UI_CLICK,
                                   KIRA_HAPTICS_GAIN_FULL, &h_click) == KIRA_HAPTICS_OK,
          "play UI click preset");

    CHECK(kira_haptics_active_count(&eng) == 3U, "3 concurrent effects active");

    kira_haptics_output_t out;
    /* At t = 2ms: UI click is at peak (weak=24000), footstep & explosion ramping */
    CHECK(kira_haptics_step(&eng, 2U, &out) == KIRA_HAPTICS_OK, "step 2ms");
    CHECK(out.active_effects == 3U, "all 3 still active at 2ms");
    CHECK(out.weak_magnitude > 24000U, "weak motor mixes UI click + others");
    CHECK(out.strong_magnitude > 0U, "strong motor active from footstep + explosion");

    /* At t = 15ms: explosion hits peak (strong=65535, weak=52000) while footstep is active */
    CHECK(kira_haptics_step(&eng, 13U, &out) == KIRA_HAPTICS_OK, "step to 15ms");
    CHECK(out.strong_magnitude == KIRA_HAPTICS_MOTOR_MAX,
          "additive mix saturates strong motor at 65535");
    CHECK(out.clipped, "clipped flag set when additive sum exceeds 65535");

    /* Switch to MIX_MAX mode: no clipping, takes per-motor maximum */
    CHECK(kira_haptics_set_mix_mode(&eng, KIRA_HAPTICS_MIX_MAX) == KIRA_HAPTICS_OK,
          "switch to MIX_MAX mode");
    CHECK(kira_haptics_evaluate(&eng, &out) == KIRA_HAPTICS_OK, "evaluate MIX_MAX");
    CHECK(!out.clipped, "MIX_MAX does not clip");
    CHECK(out.strong_magnitude == 65535U, "MIX_MAX strong equals explosion peak");

    /* At t = 25ms: UI click (2+8+10 = 20ms) has finished; footstep & explosion active */
    CHECK(kira_haptics_step(&eng, 10U, &out) == KIRA_HAPTICS_OK, "step to 25ms");
    CHECK(!kira_haptics_is_active(&eng, h_click), "UI click finished by 25ms");
    CHECK(kira_haptics_is_active(&eng, h_step), "footstep still active at 25ms");
    CHECK(kira_haptics_is_active(&eng, h_exp), "explosion still active at 25ms");

    /* At t = 80ms: footstep (5+25+10+35 = 75ms) finished; explosion still active */
    CHECK(kira_haptics_step(&eng, 55U, &out) == KIRA_HAPTICS_OK, "step to 80ms");
    CHECK(!kira_haptics_is_active(&eng, h_step), "footstep finished by 80ms");
    CHECK(kira_haptics_is_active(&eng, h_exp), "explosion still active at 80ms");

    /* At t = 800ms: explosion (15+120+180+450 = 765ms) finished */
    CHECK(kira_haptics_step(&eng, 720U, &out) == KIRA_HAPTICS_OK, "step to 800ms");
    CHECK(!kira_haptics_is_active(&eng, h_exp), "explosion finished by 800ms");
    CHECK(out.strong_magnitude == 0U && out.weak_magnitude == 0U && out.active_effects == 0U,
          "all motors return to zero after effects end");

    return 1;
}

static int test_master_intensity_mute_pause(void)
{
    kira_haptics_engine_t eng;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init succeeds");

    kira_haptics_effect_desc_t desc = {
        .strong_peak = 40000U,
        .weak_peak = 20000U,
        .env = {
            .delay_ms = 0U,
            .attack_ms = 0U,
            .decay_ms = 0U,
            .sustain_ms = 100U,
            .sustain_level = 65535U,
            .release_ms = 0U
        },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 50U
    };

    kira_haptics_handle_t h = 0U;
    CHECK(kira_haptics_play(&eng, &desc, &h) == KIRA_HAPTICS_OK, "play succeeds");

    kira_haptics_output_t out;
    CHECK(kira_haptics_evaluate(&eng, &out) == KIRA_HAPTICS_OK, "eval 100%");
    CHECK(out.strong_magnitude == 40000U && out.weak_magnitude == 20000U,
          "full master intensity outputs exact peaks");

    /* Master intensity 50% */
    CHECK(kira_haptics_set_master_percent(&eng, 50U) == KIRA_HAPTICS_OK,
          "set master 50%");
    CHECK(kira_haptics_evaluate(&eng, &out) == KIRA_HAPTICS_OK, "eval 50%");
    CHECK(abs_diff_u16(out.strong_magnitude, 20000U) <= 1, "strong scaled to 50%");
    CHECK(abs_diff_u16(out.weak_magnitude, 10000U) <= 1, "weak scaled to 50%");

    /* Per-effect dynamic gain modulation to 50% -> combined 25% */
    CHECK(kira_haptics_set_effect_gain(&eng, h, 32768U) == KIRA_HAPTICS_OK,
          "set effect gain 50%");
    CHECK(kira_haptics_evaluate(&eng, &out) == KIRA_HAPTICS_OK, "eval 25%");
    CHECK(abs_diff_u16(out.strong_magnitude, 10000U) <= 2, "strong scaled to 25%");
    CHECK(abs_diff_u16(out.weak_magnitude, 5000U) <= 2, "weak scaled to 25%");

    /* Mute: outputs 0, but clock still advances */
    CHECK(kira_haptics_set_muted(&eng, true) == KIRA_HAPTICS_OK, "mute");
    CHECK(kira_haptics_step(&eng, 40U, &out) == KIRA_HAPTICS_OK, "step while muted");
    CHECK(out.strong_magnitude == 0U && out.weak_magnitude == 0U, "muted output is 0");
    CHECK(eng.elapsed_ms == 40U, "clock advances while muted");
    CHECK(kira_haptics_set_muted(&eng, false) == KIRA_HAPTICS_OK, "unmute");

    /* Pause: outputs 0 and freezes clock */
    CHECK(kira_haptics_set_paused(&eng, true) == KIRA_HAPTICS_OK, "pause");
    CHECK(kira_haptics_step(&eng, 500U, &out) == KIRA_HAPTICS_OK, "step while paused");
    CHECK(out.strong_magnitude == 0U && out.weak_magnitude == 0U, "paused output is 0");
    CHECK(eng.elapsed_ms == 40U, "clock frozen while paused");
    CHECK(kira_haptics_is_active(&eng, h), "effect still alive while paused");

    /* Unpause: effect still has 60ms remaining */
    CHECK(kira_haptics_set_paused(&eng, false) == KIRA_HAPTICS_OK, "unpause");
    CHECK(kira_haptics_step(&eng, 50U, &out) == KIRA_HAPTICS_OK, "step 50ms post-unpause");
    CHECK(kira_haptics_is_active(&eng, h) && out.strong_magnitude > 0U,
          "effect resumes with remaining duration");
    CHECK(kira_haptics_step(&eng, 15U, &out) == KIRA_HAPTICS_OK, "step past end");
    CHECK(!kira_haptics_is_active(&eng, h), "effect finishes at total 100ms");

    return 1;
}

static int test_infinite_sustain_and_smooth_early_release(void)
{
    kira_haptics_engine_t eng;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init succeeds");

    /* Infinite-sustain engine idle preset */
    kira_haptics_handle_t h_eng = 0U;
    CHECK(kira_haptics_play_preset(&eng, KIRA_HAPTICS_PRESET_ENGINE_IDLE,
                                   KIRA_HAPTICS_GAIN_FULL, &h_eng) == KIRA_HAPTICS_OK,
          "play engine idle");

    kira_haptics_output_t out;
    /* Advance 10 seconds: should remain steadily in SUSTAIN */
    CHECK(kira_haptics_step(&eng, 10000U, &out) == KIRA_HAPTICS_OK, "step 10s");
    kira_haptics_phase_t phase = KIRA_HAPTICS_PHASE_IDLE;
    CHECK(kira_haptics_get_phase(&eng, h_eng, &phase) == KIRA_HAPTICS_OK, "get_phase");
    CHECK(phase == KIRA_HAPTICS_PHASE_SUSTAIN, "infinite sustain stays in SUSTAIN");
    uint16_t sustain_strong = out.strong_magnitude;
    CHECK(sustain_strong > 0U, "engine idle producing strong rumble");

    /* Release smoothly: release_ms = 200ms */
    CHECK(kira_haptics_release(&eng, h_eng) == KIRA_HAPTICS_OK, "release engine idle");
    CHECK(kira_haptics_get_phase(&eng, h_eng, &phase) == KIRA_HAPTICS_OK, "phase after release");
    CHECK(phase == KIRA_HAPTICS_PHASE_RELEASE, "transitioned to RELEASE");

    /* Halfway through release (100ms): magnitude should be ~50% of sustain */
    CHECK(kira_haptics_step(&eng, 100U, &out) == KIRA_HAPTICS_OK, "step 100ms into release");
    CHECK(abs_diff_u16(out.strong_magnitude, (uint16_t)(sustain_strong / 2U)) <= 2,
          "release midpoint is ~50% of sustain level");

    /* Complete release */
    CHECK(kira_haptics_step(&eng, 100U, &out) == KIRA_HAPTICS_OK, "step end of release");
    CHECK(!kira_haptics_is_active(&eng, h_eng), "engine idle finished after release");

    /* Early release during ATTACK (must ramp from current level, not jump to peak) */
    kira_haptics_effect_desc_t ramp = {
        .strong_peak = 60000U,
        .weak_peak = 0U,
        .env = {
            .attack_ms = 100U,
            .decay_ms = 50U,
            .sustain_ms = 100U,
            .sustain_level = 65535U,
            .release_ms = 100U
        },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 100U
    };
    kira_haptics_handle_t h_ramp = 0U;
    CHECK(kira_haptics_play(&eng, &ramp, &h_ramp) == KIRA_HAPTICS_OK, "play ramp");
    CHECK(kira_haptics_step(&eng, 50U, &out) == KIRA_HAPTICS_OK, "50% through attack");
    CHECK(abs_diff_u16(out.strong_magnitude, 30000U) <= 2, "mid-attack is ~30000");

    CHECK(kira_haptics_release(&eng, h_ramp) == KIRA_HAPTICS_OK, "early release mid-attack");
    CHECK(kira_haptics_evaluate(&eng, &out) == KIRA_HAPTICS_OK, "eval immediately after release");
    CHECK(abs_diff_u16(out.strong_magnitude, 30000U) <= 2,
          "early release preserves current level without jump");
    CHECK(kira_haptics_step(&eng, 50U, &out) == KIRA_HAPTICS_OK, "50% through early release");
    CHECK(abs_diff_u16(out.strong_magnitude, 15000U) <= 2,
          "early release decays smoothly from 30000 to 15000");
    CHECK(kira_haptics_step(&eng, 50U, &out) == KIRA_HAPTICS_OK, "finish early release");
    CHECK(!kira_haptics_is_active(&eng, h_ramp), "early released effect finishes");

    return 1;
}

static int test_priority_eviction_and_stale_handles(void)
{
    kira_haptics_engine_t eng;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init succeeds");

    kira_haptics_effect_desc_t low_desc = {
        .strong_peak = 10000U,
        .weak_peak = 10000U,
        .env = { .sustain_ms = 1000U, .sustain_level = 65535U },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 20U
    };

    kira_haptics_handle_t handles[KIRA_HAPTICS_MAX_EFFECTS];
    for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
        low_desc.priority = (i == 5U) ? 10U : 20U; /* slot 5 has lowest priority */
        CHECK(kira_haptics_play(&eng, &low_desc, &handles[i]) == KIRA_HAPTICS_OK,
              "fill effect slot");
    }
    CHECK(kira_haptics_active_count(&eng) == KIRA_HAPTICS_MAX_EFFECTS,
          "all 16 slots occupied");

    /* Another priority-10 effect cannot evict any slot (no strictly lower priority) */
    low_desc.priority = 10U;
    kira_haptics_handle_t rejected = 0U;
    CHECK(kira_haptics_play(&eng, &low_desc, &rejected) == KIRA_HAPTICS_ERR_FULL,
          "equal/lower priority rejected when full");
    CHECK(rejected == KIRA_HAPTICS_INVALID_HANDLE, "rejected handle is invalid");

    /* High-priority explosion evicts slot 5 (priority 10) */
    kira_haptics_handle_t h_high = 0U;
    CHECK(kira_haptics_play_preset(&eng, KIRA_HAPTICS_PRESET_EXPLOSION,
                                   KIRA_HAPTICS_GAIN_FULL, &h_high) == KIRA_HAPTICS_OK,
          "high-priority effect evicts lowest-priority slot");
    CHECK(kira_haptics_is_active(&eng, h_high), "new high-priority handle active");
    CHECK(!kira_haptics_is_active(&eng, handles[5]), "evicted handle is now stale");

    /* Stale handle must NOT stop the newly allocated high-priority effect */
    CHECK(kira_haptics_stop(&eng, handles[5]) == KIRA_HAPTICS_ERR_NOT_FOUND,
          "stopping stale handle returns NOT_FOUND");
    CHECK(kira_haptics_is_active(&eng, h_high),
          "new effect in same slot unaffected by stale handle");

    CHECK(kira_haptics_stop_all(&eng) == KIRA_HAPTICS_OK, "stop_all succeeds");
    CHECK(kira_haptics_active_count(&eng) == 0U, "0 active effects after stop_all");

    return 1;
}

static int test_repeat_and_gap(void)
{
    kira_haptics_engine_t eng;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init succeeds");

    /* 20ms pulse, 30ms gap, repeated 2 additional times (3 pulses total) */
    kira_haptics_effect_desc_t pulse = {
        .strong_peak = 30000U,
        .weak_peak = 0U,
        .env = {
            .sustain_ms = 20U,
            .sustain_level = 65535U
        },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 50U,
        .repeat_count = 2U,
        .repeat_gap_ms = 30U
    };

    kira_haptics_handle_t h = 0U;
    CHECK(kira_haptics_play(&eng, &pulse, &h) == KIRA_HAPTICS_OK, "play repeating pulse");

    kira_haptics_output_t out;
    /* Pulse 1: [0, 20) */
    CHECK(kira_haptics_step(&eng, 10U, &out) == KIRA_HAPTICS_OK, "t=10");
    CHECK(out.strong_magnitude == 30000U, "pulse 1 active");

    /* Gap 1: [20, 50) */
    CHECK(kira_haptics_step(&eng, 20U, &out) == KIRA_HAPTICS_OK, "t=30");
    CHECK(out.strong_magnitude == 0U && kira_haptics_is_active(&eng, h),
          "gap 1 silent while active");

    /* Pulse 2: [50, 70) */
    CHECK(kira_haptics_step(&eng, 30U, &out) == KIRA_HAPTICS_OK, "t=60");
    CHECK(out.strong_magnitude == 30000U, "pulse 2 active");

    /* Gap 2: [70, 100) */
    CHECK(kira_haptics_step(&eng, 20U, &out) == KIRA_HAPTICS_OK, "t=80");
    CHECK(out.strong_magnitude == 0U && kira_haptics_is_active(&eng, h),
          "gap 2 silent while active");

    /* Pulse 3: [100, 120) */
    CHECK(kira_haptics_step(&eng, 30U, &out) == KIRA_HAPTICS_OK, "t=110");
    CHECK(out.strong_magnitude == 30000U, "pulse 3 active");

    /* Done at t=120 */
    CHECK(kira_haptics_step(&eng, 10U, &out) == KIRA_HAPTICS_OK, "t=120");
    CHECK(out.strong_magnitude == 0U && !kira_haptics_is_active(&eng, h),
          "repeating pulse finishes cleanly after 3rd cycle");

    return 1;
}

static int test_error_handling_and_edge_cases(void)
{
    kira_haptics_engine_t eng;
    kira_haptics_output_t out;
    kira_haptics_effect_desc_t desc;
    kira_haptics_phase_t phase;

    CHECK(kira_haptics_init(NULL) == KIRA_HAPTICS_ERR_ARGS, "init(NULL)");
    CHECK(kira_haptics_reset(NULL) == KIRA_HAPTICS_ERR_ARGS, "reset(NULL)");
    CHECK(kira_haptics_set_master_percent(NULL, 50U) == KIRA_HAPTICS_ERR_ARGS,
          "set_master_percent(NULL)");
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init ok");
    CHECK(kira_haptics_set_master_percent(&eng, 101U) == KIRA_HAPTICS_ERR_ARGS,
          "percent > 100 rejected");
    CHECK(kira_haptics_set_mix_mode(&eng, (kira_haptics_mix_mode_t)99) == KIRA_HAPTICS_ERR_ARGS,
          "invalid mix mode rejected");
    CHECK(kira_haptics_preset_desc((kira_haptics_preset_t)99, &desc) == KIRA_HAPTICS_ERR_ARGS,
          "invalid preset rejected");
    CHECK(kira_haptics_preset_desc(KIRA_HAPTICS_PRESET_UI_CLICK, NULL) == KIRA_HAPTICS_ERR_ARGS,
          "preset_desc(NULL)");

    /* Zero-duration envelope rejected */
    memset(&desc, 0, sizeof(desc));
    desc.strong_peak = 50000U;
    desc.gain = KIRA_HAPTICS_GAIN_FULL;
    CHECK(kira_haptics_play(&eng, &desc, NULL) == KIRA_HAPTICS_ERR_ARGS,
          "zero-duration envelope rejected");

    CHECK(kira_haptics_evaluate(&eng, NULL) == KIRA_HAPTICS_ERR_ARGS, "eval(NULL)");
    CHECK(kira_haptics_step(NULL, 10U, &out) == KIRA_HAPTICS_ERR_ARGS, "step(NULL)");
    CHECK(kira_haptics_get_phase(&eng, KIRA_HAPTICS_INVALID_HANDLE, &phase) == KIRA_HAPTICS_ERR_NOT_FOUND,
          "get_phase invalid handle");
    CHECK(kira_haptics_release(&eng, 0x12340000U) == KIRA_HAPTICS_ERR_NOT_FOUND,
          "release unknown handle");
    CHECK(kira_haptics_get_master_intensity(NULL) == 0U, "get_master(NULL) == 0");
    CHECK(kira_haptics_active_count(NULL) == 0U, "active_count(NULL) == 0");

    /* Reset preserves master_intensity */
    CHECK(kira_haptics_set_master_intensity(&eng, 12345U) == KIRA_HAPTICS_OK,
          "set master intensity");
    CHECK(kira_haptics_play_preset(&eng, KIRA_HAPTICS_PRESET_GUNSHOT,
                                   KIRA_HAPTICS_GAIN_FULL, NULL) == KIRA_HAPTICS_OK,
          "play gunshot fire-and-forget");
    CHECK(kira_haptics_reset(&eng) == KIRA_HAPTICS_OK, "reset ok");
    CHECK(kira_haptics_active_count(&eng) == 0U, "reset clears effects");
    CHECK(kira_haptics_get_master_intensity(&eng) == 12345U,
          "reset preserves master_intensity");

    return 1;
}

static int test_adversarial_duration_repeat_overflow_and_step_dos(void)
{
    kira_haptics_engine_t eng;
    kira_haptics_output_t out;
    CHECK(kira_haptics_init(&eng) == KIRA_HAPTICS_OK, "init succeeds");

    /* Extreme finite durations and repeat counts are capped cleanly */
    kira_haptics_effect_desc_t extreme = {
        .strong_peak = 50000U,
        .weak_peak = 25000U,
        .env = {
            .delay_ms = UINT32_MAX,
            .attack_ms = UINT32_MAX,
            .decay_ms = UINT32_MAX,
            .sustain_ms = UINT32_MAX - 1U,
            .sustain_level = 32768U,
            .release_ms = UINT32_MAX
        },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 100U,
        .repeat_count = 60000U,
        .repeat_gap_ms = UINT32_MAX
    };
    kira_haptics_handle_t h = 0U;
    CHECK(kira_haptics_play(&eng, &extreme, &h) == KIRA_HAPTICS_OK,
          "extreme finite descriptor accepted and capped");
    CHECK(eng.slots[0].desc.env.delay_ms <= 3600000U &&
          eng.slots[0].desc.env.attack_ms <= 3600000U &&
          eng.slots[0].desc.env.sustain_ms <= 3600000U &&
          eng.slots[0].desc.repeat_gap_ms <= 3600000U,
          "finite durations capped against overflow");
    CHECK(eng.slots[0].desc.repeat_count <= 10000U,
          "finite repeat_count capped against overflow");
    CHECK(kira_haptics_stop(&eng, h) == KIRA_HAPTICS_OK, "stop extreme effect");

    /* Infinite repeat + 1ms pulse + UINT32_MAX dt_ms must complete in O(1) */
    kira_haptics_effect_desc_t inf_loop = {
        .strong_peak = 40000U,
        .weak_peak = 0U,
        .env = { .sustain_ms = 1U, .sustain_level = 65535U },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 50U,
        .repeat_count = KIRA_HAPTICS_REPEAT_INFINITE,
        .repeat_gap_ms = 0U
    };
    CHECK(kira_haptics_play(&eng, &inf_loop, &h) == KIRA_HAPTICS_OK,
          "play infinite-repeat 1ms pulse");
    CHECK(kira_haptics_step(&eng, UINT32_MAX, &out) == KIRA_HAPTICS_OK,
          "UINT32_MAX step on infinite-repeat completes without hang");
    CHECK(kira_haptics_is_active(&eng, h) && out.strong_magnitude == 40000U,
          "infinite-repeat pulse stays active after huge step");
    CHECK(kira_haptics_stop(&eng, h) == KIRA_HAPTICS_OK, "stop infinite-repeat");

    /* Finite repeat O(1) fast-forward matches step-by-step semantics */
    kira_haptics_effect_desc_t pulse = {
        .strong_peak = 30000U,
        .weak_peak = 0U,
        .env = { .sustain_ms = 20U, .sustain_level = 65535U },
        .gain = KIRA_HAPTICS_GAIN_FULL,
        .priority = 50U,
        .repeat_count = 2U,
        .repeat_gap_ms = 30U
    };
    CHECK(kira_haptics_play(&eng, &pulse, &h) == KIRA_HAPTICS_OK, "play finite repeat");
    CHECK(kira_haptics_step(&eng, 110U, &out) == KIRA_HAPTICS_OK, "single 110ms jump");
    CHECK(kira_haptics_is_active(&eng, h) && out.strong_magnitude == 30000U,
          "fast-forward lands inside 3rd pulse");
    CHECK(kira_haptics_step(&eng, 10U, &out) == KIRA_HAPTICS_OK, "finish 3rd pulse");
    CHECK(!kira_haptics_is_active(&eng, h), "effect finishes at exact 120ms");

    /* elapsed_ms saturates at UINT64_MAX */
    eng.elapsed_ms = UINT64_MAX - 5U;
    CHECK(kira_haptics_step(&eng, 100U, &out) == KIRA_HAPTICS_OK, "step near UINT64_MAX");
    CHECK(eng.elapsed_ms == UINT64_MAX, "elapsed_ms saturates without wraparound");

    /* Invalid preset clears out_handle */
    h = 0xDEADBEEFU;
    CHECK(kira_haptics_play_preset(&eng, (kira_haptics_preset_t)99,
                                   KIRA_HAPTICS_GAIN_FULL, &h) == KIRA_HAPTICS_ERR_ARGS,
          "invalid preset fails");
    CHECK(h == KIRA_HAPTICS_INVALID_HANDLE, "invalid preset clears out_handle");

    return 1;
}

int main(void)
{
    int ok = 1;
    ok &= test_stateless_adsr_curve();
    ok &= test_engine_step_matches_adsr();
    ok &= test_concurrent_presets_and_clipping();
    ok &= test_master_intensity_mute_pause();
    ok &= test_infinite_sustain_and_smooth_early_release();
    ok &= test_priority_eviction_and_stale_handles();
    ok &= test_repeat_and_gap();
    ok &= test_error_handling_and_edge_cases();
    ok &= test_adversarial_duration_repeat_overflow_and_step_dos();

    if (ok && g_tests_failed == 0) {
        printf("PASS: kira_haptics (%d/%d assertions passed)\n",
               g_tests_run, g_tests_run);
        return 0;
    }

    fprintf(stderr, "FAIL: kira_haptics (%d/%d assertions failed)\n",
            g_tests_failed, g_tests_run);
    return 1;
}
