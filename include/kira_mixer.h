#ifndef KIRA_MIXER_H
#define KIRA_MIXER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.1.0 Multi-Channel Audio Mixer, Soft-Clip Limiter, RMS Meter &
 * Linear Resampler
 * Pure C11, self-contained (requires only standard C11 library + -lm).
 *
 * Implements:
 *   - Up to 16 concurrent interleaved stereo float channels
 *   - Per-channel gain, pan (constant-power or linear), mute, and solo
 *   - Master gain, master mute, and C1-continuous soft-clip limiter
 *   - Float32 (kira_mixer_mix_f32) and Int16 (kira_mixer_mix_i16) mixdown
 *   - Per-render L/R peak and RMS metering (linear and dBFS)
 *   - Linear-interpolation stereo PCM resampler (e.g. 44.1 kHz <-> 48 kHz)
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_MIXER_MAX_CHANNELS             16U
#define KIRA_MIXER_STEREO_CHANNELS          2U
#define KIRA_MIXER_NAME_MAX                 32U
#define KIRA_MIXER_MIN_SAMPLE_RATE          8000U
#define KIRA_MIXER_MAX_SAMPLE_RATE          192000U
#define KIRA_MIXER_DBFS_FLOOR               (-120.0f)
#define KIRA_MIXER_DEFAULT_LIMITER_THRESH   0.85f

typedef enum {
    KIRA_MIXER_PAN_CONSTANT_POWER = 0,
    KIRA_MIXER_PAN_LINEAR         = 1
} kira_mixer_pan_law_t;

typedef enum {
    KIRA_MIXER_LIMITER_SOFT_KNEE  = 0,
    KIRA_MIXER_LIMITER_TANH       = 1,
    KIRA_MIXER_LIMITER_HARD_CLAMP = 2
} kira_mixer_limiter_mode_t;

typedef struct {
    float    peak_l;
    float    peak_r;
    float    rms_l;
    float    rms_r;
    float    peak_l_dbfs;
    float    peak_r_dbfs;
    float    rms_l_dbfs;
    float    rms_r_dbfs;
    uint64_t clipped_samples;
} kira_mixer_meter_t;

typedef struct {
    bool         active;
    int          id;
    char         name[KIRA_MIXER_NAME_MAX];
    float        gain;
    float        pan;
    bool         muted;
    bool         solo;
    const float *input_pcm;
    size_t       input_frames;
} kira_mixer_channel_t;

typedef struct {
    uint32_t                  sample_rate;
    float                     master_gain;
    bool                      master_mute;
    kira_mixer_pan_law_t      pan_law;
    kira_mixer_limiter_mode_t limiter_mode;
    float                     limiter_threshold;
    size_t                    active_channels;
    kira_mixer_channel_t      channels[KIRA_MIXER_MAX_CHANNELS];
    kira_mixer_meter_t        last_meter;
} kira_mixer_t;

/* Lifecycle & master configuration */
int  kira_mixer_init(kira_mixer_t *mixer, uint32_t sample_rate);
void kira_mixer_reset(kira_mixer_t *mixer);
int  kira_mixer_set_master_gain(kira_mixer_t *mixer, float gain);
int  kira_mixer_set_master_mute(kira_mixer_t *mixer, bool muted);
int  kira_mixer_set_pan_law(kira_mixer_t *mixer, kira_mixer_pan_law_t pan_law);
int  kira_mixer_set_limiter(kira_mixer_t *mixer, kira_mixer_limiter_mode_t mode,
                            float threshold);

/* Channel management (up to KIRA_MIXER_MAX_CHANNELS = 16 stereo channels) */
int  kira_mixer_add_channel(kira_mixer_t *mixer, const char *name,
                            float gain, float pan);
int  kira_mixer_remove_channel(kira_mixer_t *mixer, int channel_id);
int  kira_mixer_set_gain(kira_mixer_t *mixer, int channel_id, float gain);
int  kira_mixer_set_pan(kira_mixer_t *mixer, int channel_id, float pan);
int  kira_mixer_set_mute(kira_mixer_t *mixer, int channel_id, bool muted);
int  kira_mixer_set_solo(kira_mixer_t *mixer, int channel_id, bool solo);
int  kira_mixer_set_channel_buffer(kira_mixer_t *mixer, int channel_id,
                                   const float *stereo_pcm, size_t frames);

/* DSP utilities */
float kira_mixer_soft_clip(float sample, kira_mixer_limiter_mode_t mode,
                           float threshold, bool *engaged);
float kira_mixer_linear_to_dbfs(float linear);
float kira_mixer_db_to_linear(float db);

/* Real-time stereo mixdown with soft-clip limiting and peak/RMS metering */
int kira_mixer_mix_f32(kira_mixer_t *mixer, float *out_stereo, size_t frames,
                       kira_mixer_meter_t *out_meter);
int kira_mixer_mix_i16(kira_mixer_t *mixer, int16_t *out_stereo, size_t frames,
                       kira_mixer_meter_t *out_meter);

/* Linear-interpolation stereo PCM resampler */
size_t kira_mixer_resample_calc_out_frames(size_t in_frames,
                                           uint32_t in_rate,
                                           uint32_t out_rate);
int    kira_mixer_resample_linear(const float *in_stereo, size_t in_frames,
                                  uint32_t in_rate,
                                  float *out_stereo, size_t out_capacity,
                                  uint32_t out_rate,
                                  size_t *out_frames_written);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MIXER_H */
