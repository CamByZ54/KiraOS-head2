#ifndef KIRA_EQ_H
#define KIRA_EQ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.5.0 5-Band Fixed-Point Audio Equalizer DSP
 * Pure C11, 100% self-contained, zero external dependencies (zero -lm).
 *
 * Implements:
 *   - 5-band cascaded biquad equalizer (60 Hz Low-Shelf, 230 Hz Peaking,
 *     910 Hz Peaking, 3600 Hz Peaking, 14000 Hz High-Shelf)
 *   - Pure integer fixed-point Direct Form II Transposed (DF-II-T) processing
 *     in Q5.27 coefficient format with 64-bit internal accumulator headroom
 *   - Mono (1-ch) and interleaved Stereo (2-ch) 16-bit signed PCM (int16_t)
 *     processing with in-place support and saturation clamping to [INT16_MIN, INT16_MAX]
 *   - Built-in presets: FLAT, BASS_BOOST, GAMING_FOOTSTEPS, VOCAL_CLEAR
 *   - Per-band gain control (-12..+12 dB, or -120..+120 tenths of a dB)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Equalizer constants */
#define KIRA_EQ_NUM_BANDS           5U
#define KIRA_EQ_MAX_CHANNELS        2U
#define KIRA_EQ_CHANNELS_MONO       1U
#define KIRA_EQ_CHANNELS_STEREO     2U

#define KIRA_EQ_MIN_GAIN_DB         (-12)
#define KIRA_EQ_MAX_GAIN_DB         12
#define KIRA_EQ_MIN_GAIN_TENTH_DB   (-120)
#define KIRA_EQ_MAX_GAIN_TENTH_DB   120

#define KIRA_EQ_DEFAULT_SAMPLE_RATE 48000U
#define KIRA_EQ_MIN_SAMPLE_RATE     8000U
#define KIRA_EQ_MAX_SAMPLE_RATE     192000U

/* Fixed-point coefficient format: Q5.27 (range [-16.0, +16.0)) */
#define KIRA_EQ_COEFF_SHIFT         27
#define KIRA_EQ_COEFF_ONE           (1 << KIRA_EQ_COEFF_SHIFT)

/* Status / error codes */
#define KIRA_EQ_OK                  0
#define KIRA_EQ_ERR_ARGS            (-1)
#define KIRA_EQ_ERR_RANGE           (-2)

/* Built-in equalizer presets */
typedef enum {
    KIRA_EQ_PRESET_FLAT = 0,
    KIRA_EQ_PRESET_BASS_BOOST,
    KIRA_EQ_PRESET_GAMING_FOOTSTEPS,
    KIRA_EQ_PRESET_VOCAL_CLEAR,
    KIRA_EQ_PRESET_CUSTOM
} kira_eq_preset_t;

/* Biquad filter topology per band */
typedef enum {
    KIRA_EQ_FILTER_LOW_SHELF = 0,
    KIRA_EQ_FILTER_PEAKING,
    KIRA_EQ_FILTER_HIGH_SHELF
} kira_eq_filter_type_t;

/* Normalized Q5.27 fixed-point biquad coefficients (a0 = 1.0) */
typedef struct {
    int32_t b0;
    int32_t b1;
    int32_t b2;
    int32_t a1;
    int32_t a2;
} kira_eq_biquad_coeffs_t;

/* Direct Form II Transposed fixed-point delay state (Qx.12 internal signal) */
typedef struct {
    int64_t z1;
    int64_t z2;
} kira_eq_biquad_state_t;

/* Configuration and runtime state for a single EQ band */
typedef struct {
    uint32_t                freq_hz;
    uint16_t                q_milli;       /* Q factor * 1000 (e.g., 1000 = Q 1.0, 707 = 0.707) */
    kira_eq_filter_type_t   type;
    int16_t                 gain_tenth_db; /* Clamped to [-120, +120] */
    kira_eq_biquad_coeffs_t coeffs;
    kira_eq_biquad_state_t  state[KIRA_EQ_MAX_CHANNELS];
} kira_eq_band_t;

/* Processing counters */
typedef struct {
    uint64_t frames_processed;
    uint64_t samples_processed;
    uint64_t clipped_samples;
} kira_eq_stats_t;

/* 5-Band Fixed-Point Audio Equalizer context */
typedef struct {
    uint32_t         sample_rate;
    uint8_t          channels;
    bool             enabled;
    kira_eq_preset_t preset;
    kira_eq_band_t   bands[KIRA_EQ_NUM_BANDS];
    kira_eq_stats_t  stats;
} kira_eq_ctx_t;

/*
 * Initialize a 5-band EQ context with standard band frequencies
 * (60, 230, 910, 3600, 14000 Hz) and the FLAT preset.
 * `sample_rate` must be in [8000, 192000]; `channels` must be 1 (mono) or 2 (stereo).
 * Returns KIRA_EQ_OK on success, KIRA_EQ_ERR_ARGS on NULL, KIRA_EQ_ERR_RANGE on bad params.
 */
int kira_eq_init(kira_eq_ctx_t *ctx, uint32_t sample_rate, uint8_t channels);

/* Zero all biquad delay registers (z1, z2) without altering gains or config. */
void kira_eq_reset_state(kira_eq_ctx_t *ctx);

/* Enable or bypass EQ processing. When disabled, input is copied directly to output. */
int  kira_eq_set_enabled(kira_eq_ctx_t *ctx, bool enabled);
bool kira_eq_is_enabled(const kira_eq_ctx_t *ctx);

/* Apply one of the built-in presets (FLAT, BASS_BOOST, GAMING_FOOTSTEPS, VOCAL_CLEAR). */
int              kira_eq_apply_preset(kira_eq_ctx_t *ctx, kira_eq_preset_t preset);
kira_eq_preset_t kira_eq_get_preset(const kira_eq_ctx_t *ctx);
const char      *kira_eq_preset_name(kira_eq_preset_t preset);

/*
 * Set or query per-band gain in integer dB (clamped to [-12, +12] dB)
 * or tenths of a dB (clamped to [-120, +120]).
 * Modifying a band gain transitions the active preset to KIRA_EQ_PRESET_CUSTOM.
 */
int kira_eq_set_band_gain_db(kira_eq_ctx_t *ctx, size_t band_idx, int gain_db);
int kira_eq_set_band_gain_tenth_db(kira_eq_ctx_t *ctx, size_t band_idx, int gain_tenth_db);
int kira_eq_get_band_gain_db(const kira_eq_ctx_t *ctx, size_t band_idx);
int kira_eq_get_band_gain_tenth_db(const kira_eq_ctx_t *ctx, size_t band_idx);

/* Set all 5 band gains (in integer dB, each clamped to [-12, +12]) atomically. */
int kira_eq_set_all_gains_db(kira_eq_ctx_t *ctx, const int gains_db[KIRA_EQ_NUM_BANDS]);

/* Customize a band's center frequency, Q factor (in milli-Q, 100..20000), and filter type. */
int kira_eq_set_band_config(kira_eq_ctx_t *ctx,
                            size_t band_idx,
                            uint32_t freq_hz,
                            uint16_t q_milli,
                            kira_eq_filter_type_t type);

/* Inspect the active Q5.27 fixed-point biquad coefficients for a band. */
int kira_eq_get_band_coeffs(const kira_eq_ctx_t *ctx,
                            size_t band_idx,
                            kira_eq_biquad_coeffs_t *out_coeffs);

/*
 * Process 16-bit signed PCM audio frames through the 5-band fixed-point biquad chain
 * with saturation clamping to [INT16_MIN, INT16_MAX].
 *
 * - For mono (channels == 1), `in` and `out` contain `frame_count` int16_t samples.
 * - For stereo (channels == 2), `in` and `out` contain `frame_count * 2` interleaved
 *   int16_t samples ([L0, R0, L1, R1, ...]).
 * - In-place processing (`in == out`) is fully supported.
 * - Returns number of frames processed (0 on invalid arguments or frame_count == 0).
 */
size_t kira_eq_process_pcm16(kira_eq_ctx_t *ctx,
                             const int16_t *in,
                             int16_t *out,
                             size_t frame_count);

/* Explicit mono/stereo entry points that verify ctx->channels matches. */
size_t kira_eq_process_mono(kira_eq_ctx_t *ctx,
                            const int16_t *in,
                            int16_t *out,
                            size_t frame_count);

size_t kira_eq_process_stereo(kira_eq_ctx_t *ctx,
                              const int16_t *in,
                              int16_t *out,
                              size_t frame_count);

/* Retrieve or reset processing statistics (frames, samples, clipped samples). */
int  kira_eq_get_stats(const kira_eq_ctx_t *ctx, kira_eq_stats_t *out_stats);
void kira_eq_reset_stats(kira_eq_ctx_t *ctx);

/* Format a concise single-line EQ status summary for KiraOS IPC or status bar. */
int kira_eq_format_status(const kira_eq_ctx_t *ctx, char *buf, size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EQ_H */
