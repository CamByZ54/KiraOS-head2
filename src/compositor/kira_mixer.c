#include "kira_mixer.h"

#include <limits.h>
#include <math.h>
#include <string.h>

#define KIRA_MIXER_PI 3.14159265358979323846f

static float kira_mixer_clampf(float v, float lo, float hi) {
    if (isnan(v)) {
        return 0.0f;
    }
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static bool kira_mixer_valid_channel(const kira_mixer_t *mixer, int channel_id) {
    if (mixer == NULL || channel_id < 0 ||
        (size_t)channel_id >= KIRA_MIXER_MAX_CHANNELS) {
        return false;
    }
    return mixer->channels[channel_id].active;
}

static void kira_mixer_compute_pan_gains(float pan,
                                         kira_mixer_pan_law_t law,
                                         float *out_l,
                                         float *out_r) {
    float p = kira_mixer_clampf(pan, -1.0f, 1.0f);

    if (p <= -1.0f) {
        *out_l = 1.0f;
        *out_r = 0.0f;
        return;
    }
    if (p >= 1.0f) {
        *out_l = 0.0f;
        *out_r = 1.0f;
        return;
    }

    if (law == KIRA_MIXER_PAN_LINEAR) {
        *out_l = (p <= 0.0f) ? 1.0f : (1.0f - p);
        *out_r = (p >= 0.0f) ? 1.0f : (1.0f + p);
    } else {
        /* Constant-power equal-energy pan law: gL^2 + gR^2 = 1.0 */
        float angle = (p + 1.0f) * 0.25f * KIRA_MIXER_PI;
        *out_l = cosf(angle);
        *out_r = sinf(angle);
    }
}

static int16_t kira_mixer_f32_to_i16(float sample) {
    float s = kira_mixer_clampf(sample, -1.0f, 1.0f);
    if (s >= 1.0f) {
        return INT16_MAX;
    }
    if (s <= -1.0f) {
        return INT16_MIN;
    }
    float scaled = (s >= 0.0f) ? (s * 32767.0f) : (s * 32768.0f);
    long rounded = lroundf(scaled);
    if (rounded > (long)INT16_MAX) {
        return INT16_MAX;
    }
    if (rounded < (long)INT16_MIN) {
        return INT16_MIN;
    }
    return (int16_t)rounded;
}

int kira_mixer_init(kira_mixer_t *mixer, uint32_t sample_rate) {
    if (mixer == NULL || sample_rate < KIRA_MIXER_MIN_SAMPLE_RATE ||
        sample_rate > KIRA_MIXER_MAX_SAMPLE_RATE) {
        return -1;
    }
    memset(mixer, 0, sizeof(*mixer));
    mixer->sample_rate       = sample_rate;
    mixer->master_gain       = 1.0f;
    mixer->master_mute       = false;
    mixer->pan_law           = KIRA_MIXER_PAN_CONSTANT_POWER;
    mixer->limiter_mode      = KIRA_MIXER_LIMITER_SOFT_KNEE;
    mixer->limiter_threshold = KIRA_MIXER_DEFAULT_LIMITER_THRESH;
    mixer->active_channels   = 0U;

    for (size_t i = 0; i < KIRA_MIXER_MAX_CHANNELS; ++i) {
        mixer->channels[i].id = (int)i;
    }

    mixer->last_meter.peak_l_dbfs = KIRA_MIXER_DBFS_FLOOR;
    mixer->last_meter.peak_r_dbfs = KIRA_MIXER_DBFS_FLOOR;
    mixer->last_meter.rms_l_dbfs  = KIRA_MIXER_DBFS_FLOOR;
    mixer->last_meter.rms_r_dbfs  = KIRA_MIXER_DBFS_FLOOR;
    return 0;
}

void kira_mixer_reset(kira_mixer_t *mixer) {
    if (mixer == NULL) {
        return;
    }
    uint32_t sr = mixer->sample_rate;
    if (sr < KIRA_MIXER_MIN_SAMPLE_RATE || sr > KIRA_MIXER_MAX_SAMPLE_RATE) {
        sr = 48000U;
    }
    (void)kira_mixer_init(mixer, sr);
}

int kira_mixer_set_master_gain(kira_mixer_t *mixer, float gain) {
    if (mixer == NULL || isnan(gain) || isinf(gain) || gain < 0.0f) {
        return -1;
    }
    mixer->master_gain = gain;
    return 0;
}

int kira_mixer_set_master_mute(kira_mixer_t *mixer, bool muted) {
    if (mixer == NULL) {
        return -1;
    }
    mixer->master_mute = muted;
    return 0;
}

int kira_mixer_set_pan_law(kira_mixer_t *mixer, kira_mixer_pan_law_t pan_law) {
    if (mixer == NULL || (pan_law != KIRA_MIXER_PAN_CONSTANT_POWER &&
                          pan_law != KIRA_MIXER_PAN_LINEAR)) {
        return -1;
    }
    mixer->pan_law = pan_law;
    return 0;
}

int kira_mixer_set_limiter(kira_mixer_t *mixer, kira_mixer_limiter_mode_t mode,
                           float threshold) {
    if (mixer == NULL || isnan(threshold) || isinf(threshold) ||
        threshold < 0.1f || threshold > 0.999f) {
        return -1;
    }
    if (mode != KIRA_MIXER_LIMITER_SOFT_KNEE &&
        mode != KIRA_MIXER_LIMITER_TANH &&
        mode != KIRA_MIXER_LIMITER_HARD_CLAMP) {
        return -1;
    }
    mixer->limiter_mode      = mode;
    mixer->limiter_threshold = threshold;
    return 0;
}

int kira_mixer_add_channel(kira_mixer_t *mixer, const char *name,
                           float gain, float pan) {
    if (mixer == NULL || isnan(gain) || isinf(gain) || gain < 0.0f ||
        isnan(pan) || isinf(pan)) {
        return -1;
    }

    for (size_t i = 0; i < KIRA_MIXER_MAX_CHANNELS; ++i) {
        if (!mixer->channels[i].active) {
            kira_mixer_channel_t *ch = &mixer->channels[i];
            memset(ch, 0, sizeof(*ch));
            ch->active = true;
            ch->id     = (int)i;
            ch->gain   = gain;
            ch->pan    = kira_mixer_clampf(pan, -1.0f, 1.0f);
            ch->muted  = false;
            ch->solo   = false;
            if (name != NULL) {
                size_t len = strlen(name);
                if (len >= KIRA_MIXER_NAME_MAX) {
                    len = KIRA_MIXER_NAME_MAX - 1U;
                }
                memcpy(ch->name, name, len);
                ch->name[len] = '\0';
            }
            mixer->active_channels++;
            return (int)i;
        }
    }
    return -1;
}

int kira_mixer_remove_channel(kira_mixer_t *mixer, int channel_id) {
    if (!kira_mixer_valid_channel(mixer, channel_id)) {
        return -1;
    }
    memset(&mixer->channels[channel_id], 0, sizeof(mixer->channels[channel_id]));
    mixer->channels[channel_id].id = channel_id;
    if (mixer->active_channels > 0U) {
        mixer->active_channels--;
    }
    return 0;
}

int kira_mixer_set_gain(kira_mixer_t *mixer, int channel_id, float gain) {
    if (!kira_mixer_valid_channel(mixer, channel_id) ||
        isnan(gain) || isinf(gain) || gain < 0.0f) {
        return -1;
    }
    mixer->channels[channel_id].gain = gain;
    return 0;
}

int kira_mixer_set_pan(kira_mixer_t *mixer, int channel_id, float pan) {
    if (!kira_mixer_valid_channel(mixer, channel_id) ||
        isnan(pan) || isinf(pan)) {
        return -1;
    }
    mixer->channels[channel_id].pan = kira_mixer_clampf(pan, -1.0f, 1.0f);
    return 0;
}

int kira_mixer_set_mute(kira_mixer_t *mixer, int channel_id, bool muted) {
    if (!kira_mixer_valid_channel(mixer, channel_id)) {
        return -1;
    }
    mixer->channels[channel_id].muted = muted;
    return 0;
}

int kira_mixer_set_solo(kira_mixer_t *mixer, int channel_id, bool solo) {
    if (!kira_mixer_valid_channel(mixer, channel_id)) {
        return -1;
    }
    mixer->channels[channel_id].solo = solo;
    return 0;
}

int kira_mixer_set_channel_buffer(kira_mixer_t *mixer, int channel_id,
                                  const float *stereo_pcm, size_t frames) {
    if (!kira_mixer_valid_channel(mixer, channel_id)) {
        return -1;
    }
    if (frames > 0U && stereo_pcm == NULL) {
        return -1;
    }
    mixer->channels[channel_id].input_pcm    = stereo_pcm;
    mixer->channels[channel_id].input_frames = frames;
    return 0;
}

float kira_mixer_soft_clip(float sample, kira_mixer_limiter_mode_t mode,
                           float threshold, bool *engaged) {
    if (engaged != NULL) {
        *engaged = false;
    }
    if (isnan(sample)) {
        return 0.0f;
    }
    if (isinf(sample)) {
        if (engaged != NULL) {
            *engaged = true;
        }
        return (sample > 0.0f) ? 1.0f : -1.0f;
    }

    float th = kira_mixer_clampf(threshold, 0.1f, 0.999f);
    float ax = fabsf(sample);

    if (mode == KIRA_MIXER_LIMITER_HARD_CLAMP) {
        if (ax > 1.0f) {
            if (engaged != NULL) {
                *engaged = true;
            }
            return (sample > 0.0f) ? 1.0f : -1.0f;
        }
        return sample;
    }

    if (mode == KIRA_MIXER_LIMITER_TANH) {
        if (ax > th && engaged != NULL) {
            *engaged = true;
        }
        return kira_mixer_clampf(tanhf(sample), -1.0f, 1.0f);
    }

    /* KIRA_MIXER_LIMITER_SOFT_KNEE:
     * Linear (1:1) for |x| <= th; C1-smooth hyperbolic tangent compression
     * asymptotically approaching +/-1.0 for |x| > th.
     */
    if (ax <= th) {
        return sample;
    }
    if (engaged != NULL) {
        *engaged = true;
    }
    float headroom = 1.0f - th;
    float excess   = (ax - th) / headroom;
    float shaped   = th + headroom * tanhf(excess);
    float signed_y = (sample >= 0.0f) ? shaped : -shaped;
    return kira_mixer_clampf(signed_y, -1.0f, 1.0f);
}

float kira_mixer_linear_to_dbfs(float linear) {
    if (isnan(linear) || linear <= 1e-6f) {
        return KIRA_MIXER_DBFS_FLOOR;
    }
    float db = 20.0f * log10f(linear);
    if (db < KIRA_MIXER_DBFS_FLOOR) {
        return KIRA_MIXER_DBFS_FLOOR;
    }
    return db;
}

float kira_mixer_db_to_linear(float db) {
    if (isnan(db) || db <= KIRA_MIXER_DBFS_FLOOR) {
        return 0.0f;
    }
    return powf(10.0f, db / 20.0f);
}

typedef struct {
    const float *pcm;
    size_t       frames;
    float        gain_l;
    float        gain_r;
} kira_mixer_active_bus_t;

static size_t kira_mixer_collect_buses(const kira_mixer_t *mixer,
                                       kira_mixer_active_bus_t *buses) {
    bool any_solo = false;
    for (size_t i = 0; i < KIRA_MIXER_MAX_CHANNELS; ++i) {
        if (mixer->channels[i].active && mixer->channels[i].solo) {
            any_solo = true;
            break;
        }
    }

    size_t count = 0U;
    for (size_t i = 0; i < KIRA_MIXER_MAX_CHANNELS; ++i) {
        const kira_mixer_channel_t *ch = &mixer->channels[i];
        if (!ch->active || ch->muted || ch->input_pcm == NULL ||
            ch->input_frames == 0U || ch->gain <= 0.0f) {
            continue;
        }
        if (any_solo && !ch->solo) {
            continue;
        }
        float pan_l = 0.0f;
        float pan_r = 0.0f;
        kira_mixer_compute_pan_gains(ch->pan, mixer->pan_law, &pan_l, &pan_r);
        buses[count].pcm    = ch->input_pcm;
        buses[count].frames = ch->input_frames;
        buses[count].gain_l = ch->gain * pan_l;
        buses[count].gain_r = ch->gain * pan_r;
        count++;
    }
    return count;
}

static void kira_mixer_finalize_meter(kira_mixer_meter_t *meter,
                                      float peak_l, float peak_r,
                                      double sum_sq_l, double sum_sq_r,
                                      size_t frames, uint64_t clipped) {
    meter->peak_l          = peak_l;
    meter->peak_r          = peak_r;
    meter->rms_l           = (frames > 0U) ? (float)sqrt(sum_sq_l / (double)frames) : 0.0f;
    meter->rms_r           = (frames > 0U) ? (float)sqrt(sum_sq_r / (double)frames) : 0.0f;
    meter->peak_l_dbfs     = kira_mixer_linear_to_dbfs(meter->peak_l);
    meter->peak_r_dbfs     = kira_mixer_linear_to_dbfs(meter->peak_r);
    meter->rms_l_dbfs      = kira_mixer_linear_to_dbfs(meter->rms_l);
    meter->rms_r_dbfs      = kira_mixer_linear_to_dbfs(meter->rms_r);
    meter->clipped_samples = clipped;
}

int kira_mixer_mix_f32(kira_mixer_t *mixer, float *out_stereo, size_t frames,
                       kira_mixer_meter_t *out_meter) {
    if (mixer == NULL || (frames > 0U && out_stereo == NULL)) {
        return -1;
    }

    kira_mixer_meter_t meter;
    memset(&meter, 0, sizeof(meter));

    if (frames == 0U) {
        kira_mixer_finalize_meter(&meter, 0.0f, 0.0f, 0.0, 0.0, 0U, 0U);
        mixer->last_meter = meter;
        if (out_meter != NULL) {
            *out_meter = meter;
        }
        return 0;
    }

    if (mixer->master_mute || mixer->master_gain <= 0.0f) {
        memset(out_stereo, 0, frames * KIRA_MIXER_STEREO_CHANNELS * sizeof(float));
        kira_mixer_finalize_meter(&meter, 0.0f, 0.0f, 0.0, 0.0, frames, 0U);
        mixer->last_meter = meter;
        if (out_meter != NULL) {
            *out_meter = meter;
        }
        return 0;
    }

    kira_mixer_active_bus_t buses[KIRA_MIXER_MAX_CHANNELS];
    size_t bus_count = kira_mixer_collect_buses(mixer, buses);

    float    peak_l   = 0.0f;
    float    peak_r   = 0.0f;
    double   sum_sq_l = 0.0;
    double   sum_sq_r = 0.0;
    uint64_t clipped  = 0U;

    for (size_t f = 0; f < frames; ++f) {
        float acc_l = 0.0f;
        float acc_r = 0.0f;

        for (size_t b = 0; b < bus_count; ++b) {
            if (f < buses[b].frames) {
                size_t idx = f * 2U;
                acc_l += buses[b].pcm[idx] * buses[b].gain_l;
                acc_r += buses[b].pcm[idx + 1U] * buses[b].gain_r;
            }
        }

        acc_l *= mixer->master_gain;
        acc_r *= mixer->master_gain;

        bool eng_l = false;
        bool eng_r = false;
        float lim_l = kira_mixer_soft_clip(acc_l, mixer->limiter_mode,
                                           mixer->limiter_threshold, &eng_l);
        float lim_r = kira_mixer_soft_clip(acc_r, mixer->limiter_mode,
                                           mixer->limiter_threshold, &eng_r);
        if (eng_l) {
            clipped++;
        }
        if (eng_r) {
            clipped++;
        }

        out_stereo[f * 2U]      = lim_l;
        out_stereo[f * 2U + 1U] = lim_r;

        float al = fabsf(lim_l);
        float ar = fabsf(lim_r);
        if (al > peak_l) {
            peak_l = al;
        }
        if (ar > peak_r) {
            peak_r = ar;
        }
        sum_sq_l += (double)lim_l * (double)lim_l;
        sum_sq_r += (double)lim_r * (double)lim_r;
    }

    kira_mixer_finalize_meter(&meter, peak_l, peak_r, sum_sq_l, sum_sq_r,
                              frames, clipped);
    mixer->last_meter = meter;
    if (out_meter != NULL) {
        *out_meter = meter;
    }
    return 0;
}

int kira_mixer_mix_i16(kira_mixer_t *mixer, int16_t *out_stereo, size_t frames,
                       kira_mixer_meter_t *out_meter) {
    if (mixer == NULL || (frames > 0U && out_stereo == NULL)) {
        return -1;
    }

    kira_mixer_meter_t meter;
    memset(&meter, 0, sizeof(meter));

    if (frames == 0U) {
        kira_mixer_finalize_meter(&meter, 0.0f, 0.0f, 0.0, 0.0, 0U, 0U);
        mixer->last_meter = meter;
        if (out_meter != NULL) {
            *out_meter = meter;
        }
        return 0;
    }

    if (mixer->master_mute || mixer->master_gain <= 0.0f) {
        memset(out_stereo, 0, frames * KIRA_MIXER_STEREO_CHANNELS * sizeof(int16_t));
        kira_mixer_finalize_meter(&meter, 0.0f, 0.0f, 0.0, 0.0, frames, 0U);
        mixer->last_meter = meter;
        if (out_meter != NULL) {
            *out_meter = meter;
        }
        return 0;
    }

    kira_mixer_active_bus_t buses[KIRA_MIXER_MAX_CHANNELS];
    size_t bus_count = kira_mixer_collect_buses(mixer, buses);

    float    peak_l   = 0.0f;
    float    peak_r   = 0.0f;
    double   sum_sq_l = 0.0;
    double   sum_sq_r = 0.0;
    uint64_t clipped  = 0U;

    for (size_t f = 0; f < frames; ++f) {
        float acc_l = 0.0f;
        float acc_r = 0.0f;

        for (size_t b = 0; b < bus_count; ++b) {
            if (f < buses[b].frames) {
                size_t idx = f * 2U;
                acc_l += buses[b].pcm[idx] * buses[b].gain_l;
                acc_r += buses[b].pcm[idx + 1U] * buses[b].gain_r;
            }
        }

        acc_l *= mixer->master_gain;
        acc_r *= mixer->master_gain;

        bool eng_l = false;
        bool eng_r = false;
        float lim_l = kira_mixer_soft_clip(acc_l, mixer->limiter_mode,
                                           mixer->limiter_threshold, &eng_l);
        float lim_r = kira_mixer_soft_clip(acc_r, mixer->limiter_mode,
                                           mixer->limiter_threshold, &eng_r);
        if (eng_l) {
            clipped++;
        }
        if (eng_r) {
            clipped++;
        }

        out_stereo[f * 2U]      = kira_mixer_f32_to_i16(lim_l);
        out_stereo[f * 2U + 1U] = kira_mixer_f32_to_i16(lim_r);

        float al = fabsf(lim_l);
        float ar = fabsf(lim_r);
        if (al > peak_l) {
            peak_l = al;
        }
        if (ar > peak_r) {
            peak_r = ar;
        }
        sum_sq_l += (double)lim_l * (double)lim_l;
        sum_sq_r += (double)lim_r * (double)lim_r;
    }

    kira_mixer_finalize_meter(&meter, peak_l, peak_r, sum_sq_l, sum_sq_r,
                              frames, clipped);
    mixer->last_meter = meter;
    if (out_meter != NULL) {
        *out_meter = meter;
    }
    return 0;
}

size_t kira_mixer_resample_calc_out_frames(size_t in_frames,
                                           uint32_t in_rate,
                                           uint32_t out_rate) {
    if (in_frames == 0U || in_rate == 0U || out_rate == 0U) {
        return 0U;
    }
    if (in_rate == out_rate) {
        return in_frames;
    }
    uint64_t num = (uint64_t)in_frames * (uint64_t)out_rate + ((uint64_t)in_rate / 2U);
    uint64_t out = num / (uint64_t)in_rate;
    return (out == 0U) ? 1U : (size_t)out;
}

int kira_mixer_resample_linear(const float *in_stereo, size_t in_frames,
                               uint32_t in_rate,
                               float *out_stereo, size_t out_capacity,
                               uint32_t out_rate,
                               size_t *out_frames_written) {
    if (in_rate < KIRA_MIXER_MIN_SAMPLE_RATE || in_rate > KIRA_MIXER_MAX_SAMPLE_RATE ||
        out_rate < KIRA_MIXER_MIN_SAMPLE_RATE || out_rate > KIRA_MIXER_MAX_SAMPLE_RATE) {
        return -1;
    }
    if (in_frames == 0U) {
        if (out_frames_written != NULL) {
            *out_frames_written = 0U;
        }
        return 0;
    }
    if (in_stereo == NULL || out_stereo == NULL) {
        return -1;
    }

    size_t out_frames = kira_mixer_resample_calc_out_frames(in_frames, in_rate, out_rate);
    if (out_capacity < out_frames) {
        return -1;
    }

    if (in_rate == out_rate) {
        memcpy(out_stereo, in_stereo,
               in_frames * KIRA_MIXER_STEREO_CHANNELS * sizeof(float));
        if (out_frames_written != NULL) {
            *out_frames_written = in_frames;
        }
        return 0;
    }

    double step = (double)in_rate / (double)out_rate;
    for (size_t i = 0; i < out_frames; ++i) {
        double src_pos = (double)i * step;
        size_t idx0    = (size_t)src_pos;
        size_t idx1    = idx0 + 1U;
        double frac    = src_pos - (double)idx0;

        if (idx0 >= in_frames - 1U) {
            idx0 = in_frames - 1U;
            idx1 = in_frames - 1U;
            frac = 0.0;
        }

        double w0 = 1.0 - frac;
        double w1 = frac;

        out_stereo[i * 2U] = (float)(w0 * (double)in_stereo[idx0 * 2U] +
                                     w1 * (double)in_stereo[idx1 * 2U]);
        out_stereo[i * 2U + 1U] = (float)(w0 * (double)in_stereo[idx0 * 2U + 1U] +
                                          w1 * (double)in_stereo[idx1 * 2U + 1U]);
    }

    if (out_frames_written != NULL) {
        *out_frames_written = out_frames;
    }
    return 0;
}
