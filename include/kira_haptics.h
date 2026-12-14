#ifndef KIRA_HAPTICS_H
#define KIRA_HAPTICS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.4.0 Gamepad Force-Feedback & Dual-Motor Haptics Envelope Engine
 * 100% self-contained pure C11, zero external libraries, zero -lm dependency.
 *
 * Capabilities:
 *   - ADSR (Delay / Attack / Decay / Sustain / Release) envelope generator
 *     supporting both timed and infinite-sustain (held) effects
 *   - Dual-motor (strong low-frequency / weak high-frequency, 0..65535)
 *     concurrent polyphonic rumble mixer (up to KIRA_HAPTICS_MAX_EFFECTS)
 *   - Priority-based voice eviction when all effect slots are occupied
 *   - Built-in presets (explosion, footsteps, UI click, gunshot, engine idle,
 *     damage hit) with per-effect gain modulation and repeat/loop support
 *   - Master intensity scaling, mute/pause controls, additive-clamp and max
 *     mix modes, and deterministic time-stepped motor output evaluation
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_HAPTICS_OK                 0
#define KIRA_HAPTICS_ERR_ARGS          -1
#define KIRA_HAPTICS_ERR_FULL          -2
#define KIRA_HAPTICS_ERR_NOT_FOUND     -3
#define KIRA_HAPTICS_ERR_INVALID_STATE -4

/* Engine limits and scale constants */
#define KIRA_HAPTICS_MAX_EFFECTS       16U
#define KIRA_HAPTICS_MOTOR_MAX         65535U
#define KIRA_HAPTICS_GAIN_FULL         65535U
#define KIRA_HAPTICS_SUSTAIN_INFINITE  UINT32_MAX
#define KIRA_HAPTICS_REPEAT_INFINITE   UINT16_MAX
#define KIRA_HAPTICS_INVALID_HANDLE    0U

/* Opaque handle identifying a playing effect instance (slot + generation) */
typedef uint32_t kira_haptics_handle_t;

/* ADSR envelope execution phases */
typedef enum {
    KIRA_HAPTICS_PHASE_IDLE = 0,
    KIRA_HAPTICS_PHASE_DELAY,
    KIRA_HAPTICS_PHASE_ATTACK,
    KIRA_HAPTICS_PHASE_DECAY,
    KIRA_HAPTICS_PHASE_SUSTAIN,
    KIRA_HAPTICS_PHASE_RELEASE,
    KIRA_HAPTICS_PHASE_DONE
} kira_haptics_phase_t;

/* Built-in gamepad haptics effect presets */
typedef enum {
    KIRA_HAPTICS_PRESET_UI_CLICK = 0,
    KIRA_HAPTICS_PRESET_FOOTSTEP,
    KIRA_HAPTICS_PRESET_EXPLOSION,
    KIRA_HAPTICS_PRESET_GUNSHOT,
    KIRA_HAPTICS_PRESET_ENGINE_IDLE,
    KIRA_HAPTICS_PRESET_DAMAGE_HIT
} kira_haptics_preset_t;

/* Multi-effect mixing policy */
typedef enum {
    KIRA_HAPTICS_MIX_ADDITIVE_CLAMP = 0, /* Sum active effects, saturate at 65535 */
    KIRA_HAPTICS_MIX_MAX            = 1  /* Per-motor maximum across active effects */
} kira_haptics_mix_mode_t;

/* ADSR envelope specification (times in milliseconds, sustain_level in 0..65535) */
typedef struct {
    uint32_t delay_ms;      /* Pre-delay before attack (0 = start immediately) */
    uint32_t attack_ms;     /* Ramp 0 -> 65535 (0 = instant peak) */
    uint32_t decay_ms;      /* Ramp 65535 -> sustain_level (0 = instant) */
    uint32_t sustain_ms;    /* Hold duration (KIRA_HAPTICS_SUSTAIN_INFINITE = held) */
    uint16_t sustain_level; /* Sustain amplitude 0..65535 (65535 = 100% peak) */
    uint32_t release_ms;    /* Ramp release_start_level -> 0 (0 = instant stop) */
} kira_haptics_adsr_t;

/* Full descriptor for triggering a dual-motor rumble effect */
typedef struct {
    uint16_t strong_peak;      /* Heavy / low-frequency motor peak (0..65535) */
    uint16_t weak_peak;        /* Light / high-frequency motor peak (0..65535) */
    kira_haptics_adsr_t env;   /* ADSR envelope parameters */
    uint16_t gain;             /* Per-effect intensity scale (0..65535) */
    uint8_t  priority;         /* 0..255; higher may evict lower when full */
    uint16_t repeat_count;     /* Additional plays (0 = once, UINT16_MAX = loop) */
    uint32_t repeat_gap_ms;    /* Silence gap between repeats in ms */
} kira_haptics_effect_desc_t;

/* Evaluated dual-motor hardware command output */
typedef struct {
    uint16_t strong_magnitude; /* Final strong motor command (0..65535) */
    uint16_t weak_magnitude;   /* Final weak motor command (0..65535) */
    uint32_t active_effects;   /* Number of currently active effects */
    bool     clipped;          /* True if additive sum exceeded 65535 pre-clamp */
} kira_haptics_output_t;

/* Internal voice slot (exposed for stack/static allocation without malloc) */
typedef struct {
    bool                       active;
    uint32_t                   generation;
    kira_haptics_effect_desc_t desc;
    kira_haptics_phase_t       phase;
    uint32_t                   phase_elapsed_ms;
    uint16_t                   release_start_level;
    uint16_t                   repeats_remaining;
    bool                       in_repeat_gap;
} kira_haptics_slot_t;

/* Self-contained haptics mixer engine state */
typedef struct {
    kira_haptics_slot_t     slots[KIRA_HAPTICS_MAX_EFFECTS];
    uint16_t                master_intensity; /* 0..65535 (default 65535) */
    bool                    muted;
    bool                    paused;
    kira_haptics_mix_mode_t mix_mode;
    uint32_t                next_generation;
    uint64_t                elapsed_ms;
    kira_haptics_output_t   last_output;
} kira_haptics_engine_t;

/*
 * Initialize the haptics engine to defaults:
 *   - master_intensity = 65535 (100%)
 *   - muted = false, paused = false
 *   - mix_mode = KIRA_HAPTICS_MIX_ADDITIVE_CLAMP
 *   - all effect slots cleared
 */
int kira_haptics_init(kira_haptics_engine_t *engine);

/*
 * Stop all active effects and reset the engine clock and last output,
 * while preserving master_intensity, muted/paused flags, and mix_mode.
 */
int kira_haptics_reset(kira_haptics_engine_t *engine);

/* Master intensity & mixer controls */
int      kira_haptics_set_master_intensity(kira_haptics_engine_t *engine,
                                           uint16_t intensity);
uint16_t kira_haptics_get_master_intensity(const kira_haptics_engine_t *engine);
int      kira_haptics_set_master_percent(kira_haptics_engine_t *engine,
                                         uint8_t percent);
int      kira_haptics_set_muted(kira_haptics_engine_t *engine, bool muted);
int      kira_haptics_set_paused(kira_haptics_engine_t *engine, bool paused);
int      kira_haptics_set_mix_mode(kira_haptics_engine_t *engine,
                                   kira_haptics_mix_mode_t mode);

/* Populate a descriptor with a built-in KiraOS haptics preset */
int kira_haptics_preset_desc(kira_haptics_preset_t preset,
                             kira_haptics_effect_desc_t *out_desc);

/*
 * Start a new dual-motor effect. If all slots are occupied, the engine evicts
 * the lowest-priority active effect whose priority is strictly less than
 * `desc->priority` (breaking ties by oldest/lowest slot index).
 * `out_handle` is optional (may be NULL for fire-and-forget effects).
 */
int kira_haptics_play(kira_haptics_engine_t *engine,
                      const kira_haptics_effect_desc_t *desc,
                      kira_haptics_handle_t *out_handle);

/* Convenience wrapper to play a built-in preset with custom per-effect gain */
int kira_haptics_play_preset(kira_haptics_engine_t *engine,
                             kira_haptics_preset_t preset,
                             uint16_t gain,
                             kira_haptics_handle_t *out_handle);

/*
 * Smoothly transition an active effect into its RELEASE phase from its current
 * envelope level (preventing abrupt motor jumps). Required to end effects with
 * `sustain_ms == KIRA_HAPTICS_SUSTAIN_INFINITE`, and also cancels remaining
 * repeats.
 */
int kira_haptics_release(kira_haptics_engine_t *engine,
                         kira_haptics_handle_t handle);

/* Immediately stop an active effect and free its slot */
int kira_haptics_stop(kira_haptics_engine_t *engine,
                      kira_haptics_handle_t handle);

/* Smoothly release or immediately stop all active effects */
int kira_haptics_release_all(kira_haptics_engine_t *engine);
int kira_haptics_stop_all(kira_haptics_engine_t *engine);

/* Dynamically update an active effect's gain (0..65535) in real time */
int kira_haptics_set_effect_gain(kira_haptics_engine_t *engine,
                                 kira_haptics_handle_t handle,
                                 uint16_t gain);

/*
 * Stateless ADSR evaluator: compute the normalized envelope level (0..65535)
 * and phase at timestamp `elapsed_ms` for an uninterrupted ADSR descriptor.
 */
uint16_t kira_haptics_eval_adsr(const kira_haptics_adsr_t *env,
                                uint32_t elapsed_ms,
                                kira_haptics_phase_t *out_phase);

/*
 * Evaluate the current mixed, master-scaled dual-motor output without
 * advancing engine time.
 */
int kira_haptics_evaluate(const kira_haptics_engine_t *engine,
                          kira_haptics_output_t *out_motors);

/*
 * Advance the engine simulation by `dt_ms` milliseconds, updating all active
 * ADSR envelopes, handling repeats and completed voices, and writing the
 * resulting dual-motor command to `out_motors` (optional, may be NULL).
 */
int kira_haptics_step(kira_haptics_engine_t *engine,
                      uint32_t dt_ms,
                      kira_haptics_output_t *out_motors);

/* State inspection helpers */
bool     kira_haptics_is_active(const kira_haptics_engine_t *engine,
                                kira_haptics_handle_t handle);
int      kira_haptics_get_phase(const kira_haptics_engine_t *engine,
                                kira_haptics_handle_t handle,
                                kira_haptics_phase_t *out_phase);
uint32_t kira_haptics_active_count(const kira_haptics_engine_t *engine);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HAPTICS_H */
