#include "kira_haptics.h"

#include <string.h>

/*
 * Handle bit layout:
 *   bits [31:8] : 24-bit non-zero monotonic generation counter
 *   bits [7:0]  : slot index (0 .. KIRA_HAPTICS_MAX_EFFECTS - 1)
 */
#define KIRA_HAPTICS_SLOT_MASK        0xFFU
#define KIRA_HAPTICS_GEN_SHIFT        8U
#define KIRA_HAPTICS_GEN_MAX          0x00FFFFFFU
#define KIRA_HAPTICS_MAX_PHASE_MS     3600000U
#define KIRA_HAPTICS_MAX_REPEAT_COUNT 10000U

/*
 * Contract: clamp_u32
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static uint32_t clamp_u32(uint32_t v, uint32_t max_v)
{
    return (v > max_v) ? max_v : v;
}

static uint64_t env_finite_duration_ms(const kira_haptics_adsr_t *env)
{
    return (uint64_t)env->delay_ms +
           (uint64_t)env->attack_ms +
           (uint64_t)env->decay_ms +
           (uint64_t)env->sustain_ms +
           (uint64_t)env->release_ms;
}

/*
 * Contract: scale_u16
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static uint16_t scale_u16(uint16_t val, uint16_t scale)
{
    uint32_t prod = (uint32_t)val * (uint32_t)scale;
    return (uint16_t)((prod + 32767U) / 65535U);
}

static uint16_t lerp_u16(uint16_t a, uint16_t b,
                         uint32_t elapsed, uint32_t duration)
{
    if (duration == 0U || elapsed >= duration) {
        return b;
    }
    if (b >= a) {
        uint64_t diff = (uint64_t)(b - a);
        uint64_t delta = (diff * (uint64_t)elapsed + (uint64_t)(duration / 2U)) /
                         (uint64_t)duration;
        return (uint16_t)(a + (uint16_t)delta);
    } else {
        uint64_t diff = (uint64_t)(a - b);
        uint64_t delta = (diff * (uint64_t)elapsed + (uint64_t)(duration / 2U)) /
                         (uint64_t)duration;
        return (uint16_t)(a - (uint16_t)delta);
    }
}

/*
 * Contract: make_handle
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static kira_haptics_handle_t make_handle(uint32_t slot_idx, uint32_t generation)
{
    return (kira_haptics_handle_t)((generation << KIRA_HAPTICS_GEN_SHIFT) |
                                   (slot_idx & KIRA_HAPTICS_SLOT_MASK));
}

static uint32_t next_gen(kira_haptics_engine_t *engine)
{
    uint32_t g = engine->next_generation;
    if (g == 0U || g > KIRA_HAPTICS_GEN_MAX) {
        g = 1U;
    }
    engine->next_generation = (g >= KIRA_HAPTICS_GEN_MAX) ? 1U : (g + 1U);
    return g;
}

/*
 * Contract: find_slot_mut
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static kira_haptics_slot_t *find_slot_mut(kira_haptics_engine_t *engine,
                                          kira_haptics_handle_t handle)
{
    if (engine == NULL || handle == KIRA_HAPTICS_INVALID_HANDLE) {
        return NULL;
    }
    uint32_t idx = (uint32_t)(handle & KIRA_HAPTICS_SLOT_MASK);
    uint32_t gen = (uint32_t)(handle >> KIRA_HAPTICS_GEN_SHIFT);
    if (idx >= KIRA_HAPTICS_MAX_EFFECTS || gen == 0U) {
        return NULL;
    }
    kira_haptics_slot_t *slot = &engine->slots[idx];
    if (!slot->active || slot->generation != gen) {
        return NULL;
    }
    return slot;
}

/*
 * Contract: find_slot_const
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static const kira_haptics_slot_t *find_slot_const(const kira_haptics_engine_t *engine,
                                                  kira_haptics_handle_t handle)
{
    if (engine == NULL || handle == KIRA_HAPTICS_INVALID_HANDLE) {
        return NULL;
    }
    uint32_t idx = (uint32_t)(handle & KIRA_HAPTICS_SLOT_MASK);
    uint32_t gen = (uint32_t)(handle >> KIRA_HAPTICS_GEN_SHIFT);
    if (idx >= KIRA_HAPTICS_MAX_EFFECTS || gen == 0U) {
        return NULL;
    }
    const kira_haptics_slot_t *slot = &engine->slots[idx];
    if (!slot->active || slot->generation != gen) {
        return NULL;
    }
    return slot;
}

/*
 * Determine the starting phase for a cycle of `slot->desc.env`, skipping any
 * zero-duration phases while computing the proper release_start_level if we
 * land directly in RELEASE.
 */
/*
 * Contract: start_envelope_cycle
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void start_envelope_cycle(kira_haptics_slot_t *slot)
{
    const kira_haptics_adsr_t *env = &slot->desc.env;
    slot->phase_elapsed_ms = 0U;
    slot->in_repeat_gap = false;

    if (env->delay_ms > 0U) {
        slot->phase = KIRA_HAPTICS_PHASE_DELAY;
        slot->release_start_level = 0U;
        return;
    }
    if (env->attack_ms > 0U) {
        slot->phase = KIRA_HAPTICS_PHASE_ATTACK;
        slot->release_start_level = 0U;
        return;
    }
    if (env->decay_ms > 0U) {
        slot->phase = KIRA_HAPTICS_PHASE_DECAY;
        slot->release_start_level = KIRA_HAPTICS_MOTOR_MAX;
        return;
    }
    if (env->sustain_ms > 0U) {
        slot->phase = KIRA_HAPTICS_PHASE_SUSTAIN;
        slot->release_start_level = env->sustain_level;
        return;
    }
    if (env->release_ms > 0U) {
        /* Pure instant-attack -> release impulse starts from peak (65535) */
        slot->phase = KIRA_HAPTICS_PHASE_RELEASE;
        slot->release_start_level = KIRA_HAPTICS_MOTOR_MAX;
        return;
    }

    slot->phase = KIRA_HAPTICS_PHASE_DONE;
    slot->release_start_level = 0U;
}

/* Evaluate the current normalized envelope level (0..65535) of an active slot */
/*
 * Contract: slot_current_level
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static uint16_t slot_current_level(const kira_haptics_slot_t *slot)
{
    if (!slot->active || slot->in_repeat_gap) {
        return 0U;
    }

    const kira_haptics_adsr_t *env = &slot->desc.env;

    switch (slot->phase) {
    case KIRA_HAPTICS_PHASE_DELAY:
        return 0U;
    case KIRA_HAPTICS_PHASE_ATTACK:
        return lerp_u16(0U, KIRA_HAPTICS_MOTOR_MAX,
                        slot->phase_elapsed_ms, env->attack_ms);
    case KIRA_HAPTICS_PHASE_DECAY:
        return lerp_u16(KIRA_HAPTICS_MOTOR_MAX, env->sustain_level,
                        slot->phase_elapsed_ms, env->decay_ms);
    case KIRA_HAPTICS_PHASE_SUSTAIN:
        return env->sustain_level;
    case KIRA_HAPTICS_PHASE_RELEASE:
        return lerp_u16(slot->release_start_level, 0U,
                        slot->phase_elapsed_ms, env->release_ms);
    case KIRA_HAPTICS_PHASE_IDLE:
    case KIRA_HAPTICS_PHASE_DONE:
    default:
        return 0U;
    }
}

/* Transition from the end of one phase to the next non-zero phase */
/*
 * Contract: advance_phase_after
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void advance_phase_after(kira_haptics_slot_t *slot,
                                kira_haptics_phase_t finished_phase)
{
    const kira_haptics_adsr_t *env = &slot->desc.env;
    slot->phase_elapsed_ms = 0U;

    if (finished_phase == KIRA_HAPTICS_PHASE_DELAY) {
        if (env->attack_ms > 0U) {
            slot->phase = KIRA_HAPTICS_PHASE_ATTACK;
            return;
        }
        finished_phase = KIRA_HAPTICS_PHASE_ATTACK;
    }

    if (finished_phase == KIRA_HAPTICS_PHASE_ATTACK) {
        if (env->decay_ms > 0U) {
            slot->phase = KIRA_HAPTICS_PHASE_DECAY;
            return;
        }
        if (env->sustain_ms > 0U) {
            slot->phase = KIRA_HAPTICS_PHASE_SUSTAIN;
            return;
        }
        if (env->release_ms > 0U) {
            slot->release_start_level = KIRA_HAPTICS_MOTOR_MAX;
            slot->phase = KIRA_HAPTICS_PHASE_RELEASE;
            return;
        }
        slot->phase = KIRA_HAPTICS_PHASE_DONE;
        return;
    }

    if (finished_phase == KIRA_HAPTICS_PHASE_DECAY) {
        if (env->sustain_ms > 0U) {
            slot->phase = KIRA_HAPTICS_PHASE_SUSTAIN;
            return;
        }
        if (env->release_ms > 0U) {
            slot->release_start_level = env->sustain_level;
            slot->phase = KIRA_HAPTICS_PHASE_RELEASE;
            return;
        }
        slot->phase = KIRA_HAPTICS_PHASE_DONE;
        return;
    }

    if (finished_phase == KIRA_HAPTICS_PHASE_SUSTAIN) {
        if (env->release_ms > 0U) {
            slot->release_start_level = env->sustain_level;
            slot->phase = KIRA_HAPTICS_PHASE_RELEASE;
            return;
        }
        slot->phase = KIRA_HAPTICS_PHASE_DONE;
        return;
    }

    slot->phase = KIRA_HAPTICS_PHASE_DONE;
}

/* Advance a single active slot by `dt_ms` milliseconds */
/*
 * Contract: step_slot
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void step_slot(kira_haptics_slot_t *slot, uint32_t dt_ms)
{
    uint32_t remaining = dt_ms;

    while (slot->active && remaining > 0U) {
        if (slot->in_repeat_gap) {
            uint32_t gap = slot->desc.repeat_gap_ms;
            if (slot->phase_elapsed_ms >= gap) {
                start_envelope_cycle(slot);
                if (slot->phase == KIRA_HAPTICS_PHASE_DONE) {
                    slot->active = false;
                }
                continue;
            }
            uint32_t to_end = gap - slot->phase_elapsed_ms;
            if (remaining < to_end) {
                slot->phase_elapsed_ms += remaining;
                remaining = 0U;
            } else {
                remaining -= to_end;
                start_envelope_cycle(slot);
                if (slot->phase == KIRA_HAPTICS_PHASE_DONE) {
                    slot->active = false;
                }
            }
            continue;
        }

        const kira_haptics_adsr_t *env = &slot->desc.env;
        uint32_t phase_dur = 0U;

        switch (slot->phase) {
        case KIRA_HAPTICS_PHASE_DELAY:
            phase_dur = env->delay_ms;
            break;
        case KIRA_HAPTICS_PHASE_ATTACK:
            phase_dur = env->attack_ms;
            break;
        case KIRA_HAPTICS_PHASE_DECAY:
            phase_dur = env->decay_ms;
            break;
        case KIRA_HAPTICS_PHASE_SUSTAIN:
            if (env->sustain_ms == KIRA_HAPTICS_SUSTAIN_INFINITE) {
                /* Hold indefinitely until kira_haptics_release() is called */
                if (UINT32_MAX - slot->phase_elapsed_ms > remaining) {
                    slot->phase_elapsed_ms += remaining;
                } else {
                    slot->phase_elapsed_ms = UINT32_MAX;
                }
                return;
            }
            phase_dur = env->sustain_ms;
            break;
        case KIRA_HAPTICS_PHASE_RELEASE:
            phase_dur = env->release_ms;
            break;
        case KIRA_HAPTICS_PHASE_DONE:
        case KIRA_HAPTICS_PHASE_IDLE:
        default:
            slot->active = false;
            return;
        }

        uint32_t to_end = (phase_dur > slot->phase_elapsed_ms)
                              ? (phase_dur - slot->phase_elapsed_ms)
                              : 0U;

        if (remaining < to_end) {
            slot->phase_elapsed_ms += remaining;
            remaining = 0U;
        } else {
            remaining -= to_end;
            advance_phase_after(slot, slot->phase);

            if (slot->phase == KIRA_HAPTICS_PHASE_DONE) {
                if (slot->repeats_remaining > 0U) {
                    /* Fast-forward whole repeat cycles in O(1) to prevent CPU DoS on huge dt_ms */
                    if (env->sustain_ms != KIRA_HAPTICS_SUSTAIN_INFINITE) {
                        uint64_t period = (uint64_t)slot->desc.repeat_gap_ms +
                                          env_finite_duration_ms(env);
                        if (period == 0U) {
                            slot->active = false;
                            return;
                        }
                        if ((uint64_t)remaining >= period) {
                            if (slot->repeats_remaining == KIRA_HAPTICS_REPEAT_INFINITE) {
                                remaining = (uint32_t)((uint64_t)remaining % period);
                            } else {
                                uint64_t full_skips = (uint64_t)remaining / period;
                                if (full_skips >= (uint64_t)slot->repeats_remaining) {
                                    slot->repeats_remaining = 0U;
                                    slot->active = false;
                                    return;
                                }
                                slot->repeats_remaining =
                                    (uint16_t)(slot->repeats_remaining - (uint16_t)full_skips);
                                remaining =
                                    (uint32_t)((uint64_t)remaining - full_skips * period);
                            }
                        }
                    }

                    if (slot->repeats_remaining != KIRA_HAPTICS_REPEAT_INFINITE) {
                        slot->repeats_remaining--;
                    }
                    if (slot->desc.repeat_gap_ms > 0U) {
                        slot->in_repeat_gap = true;
                        slot->phase = KIRA_HAPTICS_PHASE_DELAY;
                        slot->phase_elapsed_ms = 0U;
                    } else {
                        /* Guard against zero-duration infinite loop */
                        start_envelope_cycle(slot);
                        if (slot->phase == KIRA_HAPTICS_PHASE_DONE) {
                            slot->active = false;
                            return;
                        }
                    }
                } else {
                    slot->active = false;
                    return;
                }
            }
        }
    }
}

/*
 * Contract: kira_haptics_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_haptics_init(kira_haptics_engine_t *engine)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    memset(engine, 0, sizeof(*engine));
    engine->master_intensity = KIRA_HAPTICS_GAIN_FULL;
    engine->muted = false;
    engine->paused = false;
    engine->mix_mode = KIRA_HAPTICS_MIX_ADDITIVE_CLAMP;
    engine->next_generation = 1U;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_reset
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_haptics_reset(kira_haptics_engine_t *engine)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    memset(engine->slots, 0, sizeof(engine->slots));
    engine->elapsed_ms = 0U;
    memset(&engine->last_output, 0, sizeof(engine->last_output));
    return KIRA_HAPTICS_OK;
}

int kira_haptics_set_master_intensity(kira_haptics_engine_t *engine,
                                      uint16_t intensity)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    engine->master_intensity = intensity;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_get_master_intensity
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint16_t kira_haptics_get_master_intensity(const kira_haptics_engine_t *engine)
{
    if (engine == NULL) {
        return 0U;
    }
    return engine->master_intensity;
}

int kira_haptics_set_master_percent(kira_haptics_engine_t *engine,
                                    uint8_t percent)
{
    if (engine == NULL || percent > 100U) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    uint32_t scaled = ((uint32_t)percent * KIRA_HAPTICS_MOTOR_MAX + 50U) / 100U;
    engine->master_intensity = (uint16_t)scaled;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_set_muted
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_set_muted(kira_haptics_engine_t *engine, bool muted)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    engine->muted = muted;
    return KIRA_HAPTICS_OK;
}

int kira_haptics_set_paused(kira_haptics_engine_t *engine, bool paused)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    engine->paused = paused;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_set_mix_mode
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_set_mix_mode(kira_haptics_engine_t *engine,
                              kira_haptics_mix_mode_t mode)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    if (mode != KIRA_HAPTICS_MIX_ADDITIVE_CLAMP &&
        mode != KIRA_HAPTICS_MIX_MAX) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    engine->mix_mode = mode;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_preset_desc
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_haptics_preset_desc(kira_haptics_preset_t preset,
                             kira_haptics_effect_desc_t *out_desc)
{
    if (out_desc == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    memset(out_desc, 0, sizeof(*out_desc));
    out_desc->gain = KIRA_HAPTICS_GAIN_FULL;

    switch (preset) {
    case KIRA_HAPTICS_PRESET_UI_CLICK:
        /* Crisp, ultra-short high-frequency haptic tap */
        out_desc->strong_peak = 0U;
        out_desc->weak_peak = 24000U;
        out_desc->env.attack_ms = 2U;
        out_desc->env.decay_ms = 8U;
        out_desc->env.sustain_ms = 0U;
        out_desc->env.sustain_level = 8000U;
        out_desc->env.release_ms = 10U;
        out_desc->priority = 40U;
        return KIRA_HAPTICS_OK;

    case KIRA_HAPTICS_PRESET_FOOTSTEP:
        /* Subtle low-frequency thump with light surface grit */
        out_desc->strong_peak = 22000U;
        out_desc->weak_peak = 10000U;
        out_desc->env.attack_ms = 5U;
        out_desc->env.decay_ms = 25U;
        out_desc->env.sustain_ms = 10U;
        out_desc->env.sustain_level = 20000U;
        out_desc->env.release_ms = 35U;
        out_desc->priority = 80U;
        return KIRA_HAPTICS_OK;

    case KIRA_HAPTICS_PRESET_EXPLOSION:
        /* Full-power dual-motor blast with long decaying rumble tail */
        out_desc->strong_peak = 65535U;
        out_desc->weak_peak = 52000U;
        out_desc->env.attack_ms = 15U;
        out_desc->env.decay_ms = 120U;
        out_desc->env.sustain_ms = 180U;
        out_desc->env.sustain_level = 38000U;
        out_desc->env.release_ms = 450U;
        out_desc->priority = 220U;
        return KIRA_HAPTICS_OK;

    case KIRA_HAPTICS_PRESET_GUNSHOT:
        /* Punchy recoil kick */
        out_desc->strong_peak = 48000U;
        out_desc->weak_peak = 40000U;
        out_desc->env.attack_ms = 2U;
        out_desc->env.decay_ms = 30U;
        out_desc->env.sustain_ms = 0U;
        out_desc->env.sustain_level = 16000U;
        out_desc->env.release_ms = 45U;
        out_desc->priority = 160U;
        return KIRA_HAPTICS_OK;

    case KIRA_HAPTICS_PRESET_ENGINE_IDLE:
        /* Continuous low-end rumble held until explicitly released */
        out_desc->strong_peak = 18000U;
        out_desc->weak_peak = 8000U;
        out_desc->env.attack_ms = 120U;
        out_desc->env.decay_ms = 80U;
        out_desc->env.sustain_ms = KIRA_HAPTICS_SUSTAIN_INFINITE;
        out_desc->env.sustain_level = 45000U;
        out_desc->env.release_ms = 200U;
        out_desc->priority = 60U;
        return KIRA_HAPTICS_OK;

    case KIRA_HAPTICS_PRESET_DAMAGE_HIT:
        /* Heavy directional impact */
        out_desc->strong_peak = 58000U;
        out_desc->weak_peak = 36000U;
        out_desc->env.attack_ms = 5U;
        out_desc->env.decay_ms = 60U;
        out_desc->env.sustain_ms = 40U;
        out_desc->env.sustain_level = 32768U;
        out_desc->env.release_ms = 120U;
        out_desc->priority = 200U;
        return KIRA_HAPTICS_OK;

    default:
        return KIRA_HAPTICS_ERR_ARGS;
    }
}

/*
 * Contract: kira_haptics_play
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_play(kira_haptics_engine_t *engine,
                      const kira_haptics_effect_desc_t *desc,
                      kira_haptics_handle_t *out_handle)
{
    if (engine == NULL || desc == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    if (out_handle != NULL) {
        *out_handle = KIRA_HAPTICS_INVALID_HANDLE;
    }

    /* Reject completely zero-duration envelopes */
    const kira_haptics_adsr_t *e = &desc->env;
    if (e->delay_ms == 0U && e->attack_ms == 0U && e->decay_ms == 0U &&
        e->sustain_ms == 0U && e->release_ms == 0U) {
        return KIRA_HAPTICS_ERR_ARGS;
    }

    /* Find first free slot; otherwise look for lowest-priority evictable slot */
    int chosen = -1;
    int victim = -1;
    uint8_t lowest_prio = 255U;

    for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
        if (!engine->slots[i].active) {
            chosen = (int)i;
            break;
        }
        if (engine->slots[i].desc.priority < desc->priority) {
            if (victim < 0 || engine->slots[i].desc.priority < lowest_prio) {
                victim = (int)i;
                lowest_prio = engine->slots[i].desc.priority;
            }
        }
    }

    if (chosen < 0) {
        if (victim < 0) {
            return KIRA_HAPTICS_ERR_FULL;
        }
        chosen = victim;
    }

    kira_haptics_slot_t *slot = &engine->slots[chosen];
    memset(slot, 0, sizeof(*slot));
    slot->active = true;
    slot->generation = next_gen(engine);
    slot->desc = *desc;
    slot->desc.env.delay_ms = clamp_u32(slot->desc.env.delay_ms, KIRA_HAPTICS_MAX_PHASE_MS);
    slot->desc.env.attack_ms = clamp_u32(slot->desc.env.attack_ms, KIRA_HAPTICS_MAX_PHASE_MS);
    slot->desc.env.decay_ms = clamp_u32(slot->desc.env.decay_ms, KIRA_HAPTICS_MAX_PHASE_MS);
    if (slot->desc.env.sustain_ms != KIRA_HAPTICS_SUSTAIN_INFINITE) {
        slot->desc.env.sustain_ms =
            clamp_u32(slot->desc.env.sustain_ms, KIRA_HAPTICS_MAX_PHASE_MS);
    }
    slot->desc.env.release_ms = clamp_u32(slot->desc.env.release_ms, KIRA_HAPTICS_MAX_PHASE_MS);
    slot->desc.repeat_gap_ms = clamp_u32(slot->desc.repeat_gap_ms, KIRA_HAPTICS_MAX_PHASE_MS);
    if (slot->desc.repeat_count != KIRA_HAPTICS_REPEAT_INFINITE &&
        slot->desc.repeat_count > KIRA_HAPTICS_MAX_REPEAT_COUNT) {
        slot->desc.repeat_count = KIRA_HAPTICS_MAX_REPEAT_COUNT;
    }
    slot->repeats_remaining = slot->desc.repeat_count;
    start_envelope_cycle(slot);

    if (slot->phase == KIRA_HAPTICS_PHASE_DONE) {
        slot->active = false;
        return KIRA_HAPTICS_ERR_ARGS;
    }

    if (out_handle != NULL) {
        *out_handle = make_handle((uint32_t)chosen, slot->generation);
    }
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_play_preset
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
int kira_haptics_play_preset(kira_haptics_engine_t *engine,
                             kira_haptics_preset_t preset,
                             uint16_t gain,
                             kira_haptics_handle_t *out_handle)
{
    if (out_handle != NULL) {
        *out_handle = KIRA_HAPTICS_INVALID_HANDLE;
    }
    kira_haptics_effect_desc_t desc;
    int rc = kira_haptics_preset_desc(preset, &desc);
    if (rc != KIRA_HAPTICS_OK) {
        return rc;
    }
    desc.gain = gain;
    return kira_haptics_play(engine, &desc, out_handle);
}

/*
 * Contract: release_slot
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static void release_slot(kira_haptics_slot_t *slot)
{
    /* Cancel any pending repeats */
    slot->repeats_remaining = 0U;

    if (slot->in_repeat_gap || slot->phase == KIRA_HAPTICS_PHASE_DELAY) {
        slot->active = false;
        slot->phase = KIRA_HAPTICS_PHASE_DONE;
        return;
    }

    if (slot->phase == KIRA_HAPTICS_PHASE_RELEASE) {
        /* Already releasing smoothly */
        return;
    }

    uint16_t cur_level = slot_current_level(slot);
    if (cur_level == 0U || slot->desc.env.release_ms == 0U) {
        slot->active = false;
        slot->phase = KIRA_HAPTICS_PHASE_DONE;
        return;
    }

    slot->release_start_level = cur_level;
    slot->phase = KIRA_HAPTICS_PHASE_RELEASE;
    slot->phase_elapsed_ms = 0U;
}

/*
 * Contract: kira_haptics_release
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_release(kira_haptics_engine_t *engine,
                         kira_haptics_handle_t handle)
{
    kira_haptics_slot_t *slot = find_slot_mut(engine, handle);
    if (slot == NULL) {
        return (engine == NULL) ? KIRA_HAPTICS_ERR_ARGS : KIRA_HAPTICS_ERR_NOT_FOUND;
    }
    release_slot(slot);
    return KIRA_HAPTICS_OK;
}

int kira_haptics_stop(kira_haptics_engine_t *engine,
                      kira_haptics_handle_t handle)
{
    kira_haptics_slot_t *slot = find_slot_mut(engine, handle);
    if (slot == NULL) {
        return (engine == NULL) ? KIRA_HAPTICS_ERR_ARGS : KIRA_HAPTICS_ERR_NOT_FOUND;
    }
    slot->active = false;
    slot->phase = KIRA_HAPTICS_PHASE_DONE;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_release_all
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_release_all(kira_haptics_engine_t *engine)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
        if (engine->slots[i].active) {
            release_slot(&engine->slots[i]);
        }
    }
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_stop_all
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_stop_all(kira_haptics_engine_t *engine)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
        engine->slots[i].active = false;
        engine->slots[i].phase = KIRA_HAPTICS_PHASE_DONE;
    }
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_set_effect_gain
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_set_effect_gain(kira_haptics_engine_t *engine,
                                 kira_haptics_handle_t handle,
                                 uint16_t gain)
{
    kira_haptics_slot_t *slot = find_slot_mut(engine, handle);
    if (slot == NULL) {
        return (engine == NULL) ? KIRA_HAPTICS_ERR_ARGS : KIRA_HAPTICS_ERR_NOT_FOUND;
    }
    slot->desc.gain = gain;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_eval_adsr
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint16_t kira_haptics_eval_adsr(const kira_haptics_adsr_t *env,
                                uint32_t elapsed_ms,
                                kira_haptics_phase_t *out_phase)
{
    if (env == NULL) {
        if (out_phase != NULL) {
            *out_phase = KIRA_HAPTICS_PHASE_IDLE;
        }
        return 0U;
    }

    uint64_t t = (uint64_t)elapsed_ms;
    uint64_t cursor = 0U;

    /* 1. Delay */
    if (env->delay_ms > 0U) {
        if (t < env->delay_ms) {
            if (out_phase != NULL) {
                *out_phase = KIRA_HAPTICS_PHASE_DELAY;
            }
            return 0U;
        }
        cursor += env->delay_ms;
    }

    /* 2. Attack */
    if (env->attack_ms > 0U) {
        if (t < cursor + env->attack_ms) {
            if (out_phase != NULL) {
                *out_phase = KIRA_HAPTICS_PHASE_ATTACK;
            }
            return lerp_u16(0U, KIRA_HAPTICS_MOTOR_MAX,
                            (uint32_t)(t - cursor), env->attack_ms);
        }
        cursor += env->attack_ms;
    }

    /* 3. Decay */
    if (env->decay_ms > 0U) {
        if (t < cursor + env->decay_ms) {
            if (out_phase != NULL) {
                *out_phase = KIRA_HAPTICS_PHASE_DECAY;
            }
            return lerp_u16(KIRA_HAPTICS_MOTOR_MAX, env->sustain_level,
                            (uint32_t)(t - cursor), env->decay_ms);
        }
        cursor += env->decay_ms;
    }

    /* 4. Sustain */
    if (env->sustain_ms == KIRA_HAPTICS_SUSTAIN_INFINITE) {
        if (out_phase != NULL) {
            *out_phase = KIRA_HAPTICS_PHASE_SUSTAIN;
        }
        return env->sustain_level;
    }
    if (env->sustain_ms > 0U) {
        if (t < cursor + env->sustain_ms) {
            if (out_phase != NULL) {
                *out_phase = KIRA_HAPTICS_PHASE_SUSTAIN;
            }
            return env->sustain_level;
        }
        cursor += env->sustain_ms;
    }

    /* 5. Release */
    if (env->release_ms > 0U) {
        if (t < cursor + env->release_ms) {
            uint16_t start_lvl = (env->decay_ms > 0U || env->sustain_ms > 0U)
                                     ? env->sustain_level
                                     : KIRA_HAPTICS_MOTOR_MAX;
            if (out_phase != NULL) {
                *out_phase = KIRA_HAPTICS_PHASE_RELEASE;
            }
            return lerp_u16(start_lvl, 0U,
                            (uint32_t)(t - cursor), env->release_ms);
        }
    }

    if (out_phase != NULL) {
        *out_phase = KIRA_HAPTICS_PHASE_DONE;
    }
    return 0U;
}

/*
 * Contract: kira_haptics_evaluate
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_evaluate(const kira_haptics_engine_t *engine,
                          kira_haptics_output_t *out_motors)
{
    if (engine == NULL || out_motors == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }

    uint32_t strong_acc = 0U;
    uint32_t weak_acc = 0U;
    uint32_t active_cnt = 0U;

    for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
        const kira_haptics_slot_t *slot = &engine->slots[i];
        if (!slot->active) {
            continue;
        }
        active_cnt++;

        uint16_t env_lvl = slot_current_level(slot);
        uint16_t eff_scale = scale_u16(env_lvl, slot->desc.gain);
        uint16_t s = scale_u16(slot->desc.strong_peak, eff_scale);
        uint16_t w = scale_u16(slot->desc.weak_peak, eff_scale);

        if (engine->mix_mode == KIRA_HAPTICS_MIX_MAX) {
            if (s > strong_acc) {
                strong_acc = s;
            }
            if (w > weak_acc) {
                weak_acc = w;
            }
        } else {
            strong_acc += s;
            weak_acc += w;
        }
    }

    bool clipped = false;
    if (strong_acc > KIRA_HAPTICS_MOTOR_MAX) {
        strong_acc = KIRA_HAPTICS_MOTOR_MAX;
        clipped = true;
    }
    if (weak_acc > KIRA_HAPTICS_MOTOR_MAX) {
        weak_acc = KIRA_HAPTICS_MOTOR_MAX;
        clipped = true;
    }

    out_motors->active_effects = active_cnt;
    out_motors->clipped = clipped;

    if (engine->muted || engine->paused || engine->master_intensity == 0U) {
        out_motors->strong_magnitude = 0U;
        out_motors->weak_magnitude = 0U;
        return KIRA_HAPTICS_OK;
    }

    out_motors->strong_magnitude =
        scale_u16((uint16_t)strong_acc, engine->master_intensity);
    out_motors->weak_magnitude =
        scale_u16((uint16_t)weak_acc, engine->master_intensity);

    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_step
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
int kira_haptics_step(kira_haptics_engine_t *engine,
                      uint32_t dt_ms,
                      kira_haptics_output_t *out_motors)
{
    if (engine == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }

    if (!engine->paused && dt_ms > 0U) {
        if (UINT64_MAX - engine->elapsed_ms < (uint64_t)dt_ms) {
            engine->elapsed_ms = UINT64_MAX;
        } else {
            engine->elapsed_ms += (uint64_t)dt_ms;
        }
        for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
            if (engine->slots[i].active) {
                step_slot(&engine->slots[i], dt_ms);
            }
        }
    }

    kira_haptics_output_t out;
    int rc = kira_haptics_evaluate(engine, &out);
    if (rc != KIRA_HAPTICS_OK) {
        return rc;
    }

    engine->last_output = out;
    if (out_motors != NULL) {
        *out_motors = out;
    }
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_is_active
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
bool kira_haptics_is_active(const kira_haptics_engine_t *engine,
                            kira_haptics_handle_t handle)
{
    return find_slot_const(engine, handle) != NULL;
}

int kira_haptics_get_phase(const kira_haptics_engine_t *engine,
                           kira_haptics_handle_t handle,
                           kira_haptics_phase_t *out_phase)
{
    if (engine == NULL || out_phase == NULL) {
        return KIRA_HAPTICS_ERR_ARGS;
    }
    const kira_haptics_slot_t *slot = find_slot_const(engine, handle);
    if (slot == NULL) {
        return KIRA_HAPTICS_ERR_NOT_FOUND;
    }
    *out_phase = slot->phase;
    return KIRA_HAPTICS_OK;
}

/*
 * Contract: kira_haptics_active_count
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint32_t kira_haptics_active_count(const kira_haptics_engine_t *engine)
{
    if (engine == NULL) {
        return 0U;
    }
    uint32_t count = 0U;
    for (uint32_t i = 0U; i < KIRA_HAPTICS_MAX_EFFECTS; ++i) {
        if (engine->slots[i].active) {
            count++;
        }
    }
    return count;
}
