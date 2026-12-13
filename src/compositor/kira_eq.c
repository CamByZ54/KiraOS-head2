/*
 * KiraOS v1.5.0 5-Band Fixed-Point Audio Equalizer DSP
 * Pure C11, 100% self-contained, zero external libraries (zero -lm).
 */

#include "kira_eq.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* Mathematical constants (avoiding <math.h> / -lm) */
#define KIRA_EQ_PI      3.14159265358979323846
#define KIRA_EQ_TWO_PI  6.28318530717958647692
#define KIRA_EQ_HALF_PI 1.57079632679489661923
#define KIRA_EQ_LN2     0.69314718055994530942
#define KIRA_EQ_LN10    2.30258509299404568402

/* Internal fixed-point signal precision: 12 fractional guard bits beyond int16_t */
#define KIRA_EQ_SIGNAL_SHIFT 12
#define KIRA_EQ_SIGNAL_HALF  (1LL << (KIRA_EQ_SIGNAL_SHIFT - 1))
#define KIRA_EQ_COEFF_HALF   (1LL << (KIRA_EQ_COEFF_SHIFT - 1))

/*
 * Internal headroom limit: +/- (16 * 32768) in Qx.12 (+24 dB above full scale).
 * Guarantees |val| <= 2^31 so |val * coeff_q27| < 2^62 (zero int64_t overflow).
 */
#define KIRA_EQ_INTERNAL_MAX (((int64_t)32768 * 16LL) << KIRA_EQ_SIGNAL_SHIFT)

#define KIRA_EQ_MIN_Q_MILLI 100U
#define KIRA_EQ_MAX_Q_MILLI 20000U

typedef struct {
    uint32_t              freq_hz;
    uint16_t              q_milli;
    kira_eq_filter_type_t type;
} eq_band_default_t;

static const eq_band_default_t g_default_bands[KIRA_EQ_NUM_BANDS] = {
    { 60U,    707U,  KIRA_EQ_FILTER_LOW_SHELF  },
    { 230U,   1000U, KIRA_EQ_FILTER_PEAKING    },
    { 910U,   1000U, KIRA_EQ_FILTER_PEAKING    },
    { 3600U,  1000U, KIRA_EQ_FILTER_PEAKING    },
    { 14000U, 707U,  KIRA_EQ_FILTER_HIGH_SHELF }
};

/* Preset gain tables in integer dB (converted to tenths of dB on apply) */
static const int g_preset_gains_db[4][KIRA_EQ_NUM_BANDS] = {
    /* KIRA_EQ_PRESET_FLAT */
    {  0,  0,  0,  0,  0 },
    /* KIRA_EQ_PRESET_BASS_BOOST */
    {  8,  4,  0, -1,  1 },
    /* KIRA_EQ_PRESET_GAMING_FOOTSTEPS */
    { -4, -2,  2,  7,  4 },
    /* KIRA_EQ_PRESET_VOCAL_CLEAR */
    { -3, -1,  5,  4,  1 }
};

/* -------------------------------------------------------------------------
 * Self-contained pure C11 math helpers (control-rate coefficient synthesis)
 * ------------------------------------------------------------------------- */

static double eq_reduce_angle(double x) {
    /* Bring x into [-pi, pi] */
    if (x > KIRA_EQ_PI || x < -KIRA_EQ_PI) {
        int64_t k = (int64_t)(x / KIRA_EQ_TWO_PI);
        x -= (double)k * KIRA_EQ_TWO_PI;
        while (x > KIRA_EQ_PI) {
            x -= KIRA_EQ_TWO_PI;
        }
        while (x < -KIRA_EQ_PI) {
            x += KIRA_EQ_TWO_PI;
        }
    }
    return x;
}

static double eq_sin(double x) {
    x = eq_reduce_angle(x);

    /* Fold into [-pi/2, pi/2] using sin(pi - x) = sin(x) */
    if (x > KIRA_EQ_HALF_PI) {
        x = KIRA_EQ_PI - x;
    } else if (x < -KIRA_EQ_HALF_PI) {
        x = -KIRA_EQ_PI - x;
    }

    double x2   = x * x;
    double term = x;
    double sum  = x;
    for (int n = 1; n <= 12; n++) {
        term *= -x2 / (double)((2 * n) * (2 * n + 1));
        sum += term;
    }
    return sum;
}

static double eq_cos(double x) {
    x = eq_reduce_angle(x);

    /* Fold into [-pi/2, pi/2] using cos(pi - x) = -cos(x) */
    double sign = 1.0;
    if (x > KIRA_EQ_HALF_PI) {
        x    = KIRA_EQ_PI - x;
        sign = -1.0;
    } else if (x < -KIRA_EQ_HALF_PI) {
        x    = -KIRA_EQ_PI - x;
        sign = -1.0;
    }

    double x2   = x * x;
    double term = 1.0;
    double sum  = 1.0;
    for (int n = 1; n <= 12; n++) {
        term *= -x2 / (double)((2 * n - 1) * (2 * n));
        sum += term;
    }
    return sign * sum;
}

static double eq_exp(double x) {
    /* Range reduction: x = k * ln(2) + r, |r| <= ln(2)/2 */
    int k = 0;
    if (x >= 0.0) {
        k = (int)(x / KIRA_EQ_LN2 + 0.5);
    } else {
        k = (int)(x / KIRA_EQ_LN2 - 0.5);
    }
    double r = x - (double)k * KIRA_EQ_LN2;

    double term = 1.0;
    double sum  = 1.0;
    for (int n = 1; n <= 18; n++) {
        term *= r / (double)n;
        sum += term;
    }

    /* Scale by 2^k */
    if (k > 0) {
        for (int i = 0; i < k; i++) {
            sum *= 2.0;
        }
    } else if (k < 0) {
        for (int i = 0; i < -k; i++) {
            sum *= 0.5;
        }
    }
    return sum;
}

static double eq_pow10(double x) {
    return eq_exp(x * KIRA_EQ_LN10);
}

static double eq_sqrt(double x) {
    if (x <= 0.0) {
        return 0.0;
    }

    /* Normalize into [0.5, 2.0] for rapid Newton-Raphson convergence */
    double norm  = x;
    int    shift = 0;
    while (norm >= 2.0) {
        norm *= 0.25;
        shift++;
    }
    while (norm < 0.5) {
        norm *= 4.0;
        shift--;
    }

    double y = 0.5 * (norm + 1.0);
    for (int i = 0; i < 12; i++) {
        y = 0.5 * (y + norm / y);
    }

    if (shift > 0) {
        for (int i = 0; i < shift; i++) {
            y *= 2.0;
        }
    } else if (shift < 0) {
        for (int i = 0; i < -shift; i++) {
            y *= 0.5;
        }
    }
    return y;
}

static int32_t eq_double_to_q27(double v) {
    double scaled = v * (double)KIRA_EQ_COEFF_ONE;
    if (scaled >= (double)INT32_MAX) {
        return INT32_MAX;
    }
    if (scaled <= (double)INT32_MIN) {
        return INT32_MIN;
    }
    if (scaled >= 0.0) {
        return (int32_t)(scaled + 0.5);
    }
    return (int32_t)(scaled - 0.5);
}

/* -------------------------------------------------------------------------
 * RBJ Audio EQ Cookbook biquad synthesis -> Q5.27 fixed-point coefficients
 * ------------------------------------------------------------------------- */

static void eq_recompute_band_coeffs(kira_eq_band_t *band, uint32_t sample_rate) {
    /* Exact bit-identical unity passthrough when gain is 0.0 dB */
    if (band->gain_tenth_db == 0) {
        band->coeffs.b0 = KIRA_EQ_COEFF_ONE;
        band->coeffs.b1 = 0;
        band->coeffs.b2 = 0;
        band->coeffs.a1 = 0;
        band->coeffs.a2 = 0;
        return;
    }

    double fs = (double)sample_rate;
    double fc = (double)band->freq_hz;
    double max_fc = 0.45 * fs;
    if (fc < 10.0) {
        fc = 10.0;
    } else if (fc > max_fc) {
        fc = max_fc;
    }

    double q       = (double)band->q_milli / 1000.0;
    double gain_db = (double)band->gain_tenth_db / 10.0;

    double A      = eq_pow10(gain_db / 40.0);
    double w0     = KIRA_EQ_TWO_PI * fc / fs;
    double cos_w0 = eq_cos(w0);
    double sin_w0 = eq_sin(w0);
    double alpha  = sin_w0 / (2.0 * q);

    double b0 = 1.0, b1 = 0.0, b2 = 0.0;
    double a0 = 1.0, a1 = 0.0, a2 = 0.0;

    if (band->type == KIRA_EQ_FILTER_LOW_SHELF) {
        double two_sqrt_a_alpha = 2.0 * eq_sqrt(A) * alpha;
        b0 = A * ((A + 1.0) - (A - 1.0) * cos_w0 + two_sqrt_a_alpha);
        b1 = 2.0 * A * ((A - 1.0) - (A + 1.0) * cos_w0);
        b2 = A * ((A + 1.0) - (A - 1.0) * cos_w0 - two_sqrt_a_alpha);
        a0 = (A + 1.0) + (A - 1.0) * cos_w0 + two_sqrt_a_alpha;
        a1 = -2.0 * ((A - 1.0) + (A + 1.0) * cos_w0);
        a2 = (A + 1.0) + (A - 1.0) * cos_w0 - two_sqrt_a_alpha;
    } else if (band->type == KIRA_EQ_FILTER_HIGH_SHELF) {
        double two_sqrt_a_alpha = 2.0 * eq_sqrt(A) * alpha;
        b0 = A * ((A + 1.0) + (A - 1.0) * cos_w0 + two_sqrt_a_alpha);
        b1 = -2.0 * A * ((A - 1.0) + (A + 1.0) * cos_w0);
        b2 = A * ((A + 1.0) + (A - 1.0) * cos_w0 - two_sqrt_a_alpha);
        a0 = (A + 1.0) - (A - 1.0) * cos_w0 + two_sqrt_a_alpha;
        a1 = 2.0 * ((A - 1.0) - (A + 1.0) * cos_w0);
        a2 = (A + 1.0) - (A - 1.0) * cos_w0 - two_sqrt_a_alpha;
    } else {
        /* KIRA_EQ_FILTER_PEAKING */
        b0 = 1.0 + alpha * A;
        b1 = -2.0 * cos_w0;
        b2 = 1.0 - alpha * A;
        a0 = 1.0 + alpha / A;
        a1 = -2.0 * cos_w0;
        a2 = 1.0 - alpha / A;
    }

    double inv_a0 = 1.0 / a0;
    band->coeffs.b0 = eq_double_to_q27(b0 * inv_a0);
    band->coeffs.b1 = eq_double_to_q27(b1 * inv_a0);
    band->coeffs.b2 = eq_double_to_q27(b2 * inv_a0);
    band->coeffs.a1 = eq_double_to_q27(a1 * inv_a0);
    band->coeffs.a2 = eq_double_to_q27(a2 * inv_a0);
}

/* -------------------------------------------------------------------------
 * Fixed-point DSP primitives (100% integer arithmetic, zero floats)
 * ------------------------------------------------------------------------- */

static inline int64_t eq_clamp_internal(int64_t x) {
    if (x > KIRA_EQ_INTERNAL_MAX) {
        return KIRA_EQ_INTERNAL_MAX;
    }
    if (x < -KIRA_EQ_INTERNAL_MAX) {
        return -KIRA_EQ_INTERNAL_MAX;
    }
    return x;
}

/* Multiply Qx.12 signal by Q5.27 coefficient -> rounded Qx.12 result */
static inline int64_t eq_qmul_q27(int64_t val, int32_t coeff_q27) {
    int64_t prod = val * (int64_t)coeff_q27;
    if (prod >= 0) {
        return (prod + KIRA_EQ_COEFF_HALF) >> KIRA_EQ_COEFF_SHIFT;
    }
    return -((-prod + KIRA_EQ_COEFF_HALF) >> KIRA_EQ_COEFF_SHIFT);
}

/* Process one sample through the 5-band cascaded DF-II-T biquad chain */
static inline int16_t eq_process_sample(kira_eq_ctx_t *ctx,
                                        int16_t sample,
                                        uint8_t ch) {
    int64_t x = ((int64_t)sample) << KIRA_EQ_SIGNAL_SHIFT;

    for (size_t b = 0; b < KIRA_EQ_NUM_BANDS; b++) {
        const kira_eq_biquad_coeffs_t *c = &ctx->bands[b].coeffs;
        kira_eq_biquad_state_t        *s = &ctx->bands[b].state[ch];

        int64_t y = eq_qmul_q27(x, c->b0) + s->z1;
        y = eq_clamp_internal(y);

        int64_t new_z1 = eq_qmul_q27(x, c->b1) - eq_qmul_q27(y, c->a1) + s->z2;
        int64_t new_z2 = eq_qmul_q27(x, c->b2) - eq_qmul_q27(y, c->a2);

        s->z1 = eq_clamp_internal(new_z1);
        s->z2 = eq_clamp_internal(new_z2);
        x     = y;
    }

    /* Round Qx.12 back to integer PCM sample */
    int64_t rounded;
    if (x >= 0) {
        rounded = (x + KIRA_EQ_SIGNAL_HALF) >> KIRA_EQ_SIGNAL_SHIFT;
    } else {
        rounded = -((-x + KIRA_EQ_SIGNAL_HALF) >> KIRA_EQ_SIGNAL_SHIFT);
    }

    /* Saturation clamping to [INT16_MIN, INT16_MAX] */
    if (rounded > (int64_t)INT16_MAX) {
        ctx->stats.clipped_samples++;
        return INT16_MAX;
    }
    if (rounded < (int64_t)INT16_MIN) {
        ctx->stats.clipped_samples++;
        return INT16_MIN;
    }
    return (int16_t)rounded;
}

static int eq_clamp_gain_tenth_db(int gain_tenth_db) {
    if (gain_tenth_db < KIRA_EQ_MIN_GAIN_TENTH_DB) {
        return KIRA_EQ_MIN_GAIN_TENTH_DB;
    }
    if (gain_tenth_db > KIRA_EQ_MAX_GAIN_TENTH_DB) {
        return KIRA_EQ_MAX_GAIN_TENTH_DB;
    }
    return gain_tenth_db;
}

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

int kira_eq_init(kira_eq_ctx_t *ctx, uint32_t sample_rate, uint8_t channels) {
    if (ctx == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    if (sample_rate < KIRA_EQ_MIN_SAMPLE_RATE || sample_rate > KIRA_EQ_MAX_SAMPLE_RATE) {
        return KIRA_EQ_ERR_RANGE;
    }
    if (channels != KIRA_EQ_CHANNELS_MONO && channels != KIRA_EQ_CHANNELS_STEREO) {
        return KIRA_EQ_ERR_RANGE;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->sample_rate = sample_rate;
    ctx->channels    = channels;
    ctx->enabled     = true;
    ctx->preset      = KIRA_EQ_PRESET_FLAT;

    for (size_t i = 0; i < KIRA_EQ_NUM_BANDS; i++) {
        ctx->bands[i].freq_hz       = g_default_bands[i].freq_hz;
        ctx->bands[i].q_milli       = g_default_bands[i].q_milli;
        ctx->bands[i].type          = g_default_bands[i].type;
        ctx->bands[i].gain_tenth_db = 0;
        eq_recompute_band_coeffs(&ctx->bands[i], ctx->sample_rate);
    }

    return KIRA_EQ_OK;
}

void kira_eq_reset_state(kira_eq_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    for (size_t i = 0; i < KIRA_EQ_NUM_BANDS; i++) {
        for (size_t ch = 0; ch < KIRA_EQ_MAX_CHANNELS; ch++) {
            ctx->bands[i].state[ch].z1 = 0;
            ctx->bands[i].state[ch].z2 = 0;
        }
    }
}

int kira_eq_set_enabled(kira_eq_ctx_t *ctx, bool enabled) {
    if (ctx == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    ctx->enabled = enabled;
    return KIRA_EQ_OK;
}

bool kira_eq_is_enabled(const kira_eq_ctx_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    return ctx->enabled;
}

int kira_eq_apply_preset(kira_eq_ctx_t *ctx, kira_eq_preset_t preset) {
    if (ctx == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    if (preset < KIRA_EQ_PRESET_FLAT || preset > KIRA_EQ_PRESET_VOCAL_CLEAR) {
        return KIRA_EQ_ERR_RANGE;
    }

    const int *gains = g_preset_gains_db[(int)preset];
    for (size_t i = 0; i < KIRA_EQ_NUM_BANDS; i++) {
        ctx->bands[i].gain_tenth_db = (int16_t)eq_clamp_gain_tenth_db(gains[i] * 10);
        eq_recompute_band_coeffs(&ctx->bands[i], ctx->sample_rate);
    }
    ctx->preset = preset;
    return KIRA_EQ_OK;
}

kira_eq_preset_t kira_eq_get_preset(const kira_eq_ctx_t *ctx) {
    if (ctx == NULL) {
        return KIRA_EQ_PRESET_FLAT;
    }
    return ctx->preset;
}

const char *kira_eq_preset_name(kira_eq_preset_t preset) {
    switch (preset) {
        case KIRA_EQ_PRESET_FLAT:             return "FLAT";
        case KIRA_EQ_PRESET_BASS_BOOST:       return "BASS_BOOST";
        case KIRA_EQ_PRESET_GAMING_FOOTSTEPS: return "GAMING_FOOTSTEPS";
        case KIRA_EQ_PRESET_VOCAL_CLEAR:      return "VOCAL_CLEAR";
        case KIRA_EQ_PRESET_CUSTOM:           return "CUSTOM";
        default:                              return "UNKNOWN";
    }
}

int kira_eq_set_band_gain_tenth_db(kira_eq_ctx_t *ctx, size_t band_idx, int gain_tenth_db) {
    if (ctx == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    if (band_idx >= KIRA_EQ_NUM_BANDS) {
        return KIRA_EQ_ERR_RANGE;
    }

    ctx->bands[band_idx].gain_tenth_db = (int16_t)eq_clamp_gain_tenth_db(gain_tenth_db);
    eq_recompute_band_coeffs(&ctx->bands[band_idx], ctx->sample_rate);
    ctx->preset = KIRA_EQ_PRESET_CUSTOM;
    return KIRA_EQ_OK;
}

int kira_eq_set_band_gain_db(kira_eq_ctx_t *ctx, size_t band_idx, int gain_db) {
    if (gain_db < KIRA_EQ_MIN_GAIN_DB) {
        gain_db = KIRA_EQ_MIN_GAIN_DB;
    } else if (gain_db > KIRA_EQ_MAX_GAIN_DB) {
        gain_db = KIRA_EQ_MAX_GAIN_DB;
    }
    return kira_eq_set_band_gain_tenth_db(ctx, band_idx, gain_db * 10);
}

int kira_eq_get_band_gain_tenth_db(const kira_eq_ctx_t *ctx, size_t band_idx) {
    if (ctx == NULL || band_idx >= KIRA_EQ_NUM_BANDS) {
        return 0;
    }
    return (int)ctx->bands[band_idx].gain_tenth_db;
}

int kira_eq_get_band_gain_db(const kira_eq_ctx_t *ctx, size_t band_idx) {
    if (ctx == NULL || band_idx >= KIRA_EQ_NUM_BANDS) {
        return 0;
    }
    int tenth = (int)ctx->bands[band_idx].gain_tenth_db;
    if (tenth >= 0) {
        return (tenth + 5) / 10;
    }
    return (tenth - 5) / 10;
}

int kira_eq_set_all_gains_db(kira_eq_ctx_t *ctx, const int gains_db[KIRA_EQ_NUM_BANDS]) {
    if (ctx == NULL || gains_db == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    for (size_t i = 0; i < KIRA_EQ_NUM_BANDS; i++) {
        int g = gains_db[i];
        if (g < KIRA_EQ_MIN_GAIN_DB) {
            g = KIRA_EQ_MIN_GAIN_DB;
        } else if (g > KIRA_EQ_MAX_GAIN_DB) {
            g = KIRA_EQ_MAX_GAIN_DB;
        }
        ctx->bands[i].gain_tenth_db = (int16_t)(g * 10);
        eq_recompute_band_coeffs(&ctx->bands[i], ctx->sample_rate);
    }
    ctx->preset = KIRA_EQ_PRESET_CUSTOM;
    return KIRA_EQ_OK;
}

int kira_eq_set_band_config(kira_eq_ctx_t *ctx,
                            size_t band_idx,
                            uint32_t freq_hz,
                            uint16_t q_milli,
                            kira_eq_filter_type_t type) {
    if (ctx == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    if (band_idx >= KIRA_EQ_NUM_BANDS) {
        return KIRA_EQ_ERR_RANGE;
    }
    if (freq_hz < 10U || freq_hz >= ctx->sample_rate / 2U) {
        return KIRA_EQ_ERR_RANGE;
    }
    if (q_milli < KIRA_EQ_MIN_Q_MILLI || q_milli > KIRA_EQ_MAX_Q_MILLI) {
        return KIRA_EQ_ERR_RANGE;
    }
    if (type < KIRA_EQ_FILTER_LOW_SHELF || type > KIRA_EQ_FILTER_HIGH_SHELF) {
        return KIRA_EQ_ERR_RANGE;
    }

    ctx->bands[band_idx].freq_hz = freq_hz;
    ctx->bands[band_idx].q_milli = q_milli;
    ctx->bands[band_idx].type    = type;
    eq_recompute_band_coeffs(&ctx->bands[band_idx], ctx->sample_rate);
    return KIRA_EQ_OK;
}

int kira_eq_get_band_coeffs(const kira_eq_ctx_t *ctx,
                            size_t band_idx,
                            kira_eq_biquad_coeffs_t *out_coeffs) {
    if (ctx == NULL || out_coeffs == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    if (band_idx >= KIRA_EQ_NUM_BANDS) {
        return KIRA_EQ_ERR_RANGE;
    }
    *out_coeffs = ctx->bands[band_idx].coeffs;
    return KIRA_EQ_OK;
}

size_t kira_eq_process_pcm16(kira_eq_ctx_t *ctx,
                             const int16_t *in,
                             int16_t *out,
                             size_t frame_count) {
    if (ctx == NULL || in == NULL || out == NULL || frame_count == 0U) {
        return 0U;
    }
    if (ctx->channels != KIRA_EQ_CHANNELS_MONO && ctx->channels != KIRA_EQ_CHANNELS_STEREO) {
        return 0U;
    }

    size_t total_samples = frame_count * (size_t)ctx->channels;

    if (!ctx->enabled) {
        if (in != out) {
            memcpy(out, in, total_samples * sizeof(int16_t));
        }
        ctx->stats.frames_processed  += frame_count;
        ctx->stats.samples_processed += total_samples;
        return frame_count;
    }

    if (ctx->channels == KIRA_EQ_CHANNELS_MONO) {
        for (size_t i = 0; i < frame_count; i++) {
            out[i] = eq_process_sample(ctx, in[i], 0U);
        }
    } else {
        for (size_t i = 0; i < frame_count; i++) {
            size_t idx = i * 2U;
            out[idx]      = eq_process_sample(ctx, in[idx], 0U);
            out[idx + 1U] = eq_process_sample(ctx, in[idx + 1U], 1U);
        }
    }

    ctx->stats.frames_processed  += frame_count;
    ctx->stats.samples_processed += total_samples;
    return frame_count;
}

size_t kira_eq_process_mono(kira_eq_ctx_t *ctx,
                            const int16_t *in,
                            int16_t *out,
                            size_t frame_count) {
    if (ctx == NULL || ctx->channels != KIRA_EQ_CHANNELS_MONO) {
        return 0U;
    }
    return kira_eq_process_pcm16(ctx, in, out, frame_count);
}

size_t kira_eq_process_stereo(kira_eq_ctx_t *ctx,
                              const int16_t *in,
                              int16_t *out,
                              size_t frame_count) {
    if (ctx == NULL || ctx->channels != KIRA_EQ_CHANNELS_STEREO) {
        return 0U;
    }
    return kira_eq_process_pcm16(ctx, in, out, frame_count);
}

int kira_eq_get_stats(const kira_eq_ctx_t *ctx, kira_eq_stats_t *out_stats) {
    if (ctx == NULL || out_stats == NULL) {
        return KIRA_EQ_ERR_ARGS;
    }
    *out_stats = ctx->stats;
    return KIRA_EQ_OK;
}

void kira_eq_reset_stats(kira_eq_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    memset(&ctx->stats, 0, sizeof(ctx->stats));
}

int kira_eq_format_status(const kira_eq_ctx_t *ctx, char *buf, size_t buf_cap) {
    if (ctx == NULL || buf == NULL || buf_cap == 0U) {
        return KIRA_EQ_ERR_ARGS;
    }

    int written = snprintf(
        buf,
        buf_cap,
        "eq=%s preset=%s rate=%u ch=%u bands=[%+d,%+d,%+d,%+d,%+d]dB clipped=%llu",
        ctx->enabled ? "on" : "bypass",
        kira_eq_preset_name(ctx->preset),
        (unsigned)ctx->sample_rate,
        (unsigned)ctx->channels,
        kira_eq_get_band_gain_db(ctx, 0U),
        kira_eq_get_band_gain_db(ctx, 1U),
        kira_eq_get_band_gain_db(ctx, 2U),
        kira_eq_get_band_gain_db(ctx, 3U),
        kira_eq_get_band_gain_db(ctx, 4U),
        (unsigned long long)ctx->stats.clipped_samples
    );

    if (written < 0) {
        return KIRA_EQ_ERR_ARGS;
    }
    return written;
}
