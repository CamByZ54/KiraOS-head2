#include "kira_mixer.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_PI 3.14159265358979323846

static void gen_stereo_sine(float *buf, size_t frames, uint32_t sample_rate,
                            double freq_l, double amp_l,
                            double freq_r, double amp_r) {
    for (size_t i = 0; i < frames; ++i) {
        double t = (double)i / (double)sample_rate;
        buf[i * 2U]      = (float)(amp_l * sin(2.0 * TEST_PI * freq_l * t));
        buf[i * 2U + 1U] = (float)(amp_r * sin(2.0 * TEST_PI * freq_r * t));
    }
}

static void test_channel_lifecycle_and_capacity(void) {
    kira_mixer_t mixer;
    assert(kira_mixer_init(&mixer, 48000U) == 0);
    assert(mixer.active_channels == 0U);

    int ids[KIRA_MIXER_MAX_CHANNELS];
    for (size_t i = 0; i < KIRA_MIXER_MAX_CHANNELS; ++i) {
        char name[16];
        snprintf(name, sizeof(name), "ch_%zu", i);
        ids[i] = kira_mixer_add_channel(&mixer, name, 1.0f, 0.0f);
        assert(ids[i] == (int)i);
    }
    assert(mixer.active_channels == KIRA_MIXER_MAX_CHANNELS);

    /* 17th channel must fail */
    assert(kira_mixer_add_channel(&mixer, "overflow", 1.0f, 0.0f) == -1);

    /* Remove one channel and verify slot reuse */
    assert(kira_mixer_remove_channel(&mixer, ids[5]) == 0);
    assert(mixer.active_channels == KIRA_MIXER_MAX_CHANNELS - 1U);
    assert(kira_mixer_remove_channel(&mixer, ids[5]) == -1);
    int reused = kira_mixer_add_channel(&mixer, "reused", 0.5f, -0.5f);
    assert(reused == 5);
    assert(mixer.active_channels == KIRA_MIXER_MAX_CHANNELS);
}

static void test_multichannel_sine_mixing(void) {
    enum { FRAMES = 960 };
    const uint32_t sr = 48000U;
    float ch0_buf[FRAMES * 2];
    float ch1_buf[FRAMES * 2];
    float out_f32[FRAMES * 2];

    gen_stereo_sine(ch0_buf, FRAMES, sr, 440.0, 0.25, 440.0, 0.25);
    gen_stereo_sine(ch1_buf, FRAMES, sr, 880.0, 0.20, 880.0, 0.20);

    kira_mixer_t mixer;
    assert(kira_mixer_init(&mixer, sr) == 0);
    assert(kira_mixer_set_pan_law(&mixer, KIRA_MIXER_PAN_LINEAR) == 0);

    int c0 = kira_mixer_add_channel(&mixer, "sine440", 1.0f, 0.0f);
    int c1 = kira_mixer_add_channel(&mixer, "sine880", 1.0f, 0.0f);
    assert(c0 >= 0 && c1 >= 0);
    assert(kira_mixer_set_channel_buffer(&mixer, c0, ch0_buf, FRAMES) == 0);
    assert(kira_mixer_set_channel_buffer(&mixer, c1, ch1_buf, FRAMES) == 0);

    kira_mixer_meter_t meter;
    assert(kira_mixer_mix_f32(&mixer, out_f32, FRAMES, &meter) == 0);
    assert(meter.clipped_samples == 0U);

    /* Below soft-clip threshold (0.45 < 0.85), mix must be exact sum */
    for (size_t i = 0; i < FRAMES * 2U; ++i) {
        float expected = ch0_buf[i] + ch1_buf[i];
        assert(fabsf(out_f32[i] - expected) < 1e-6f);
    }
}

static void test_mute_and_pan_isolation(void) {
    enum { FRAMES = 480 };
    const uint32_t sr = 48000U;
    float ch0_buf[FRAMES * 2];
    float ch1_buf[FRAMES * 2];
    float out_f32[FRAMES * 2];

    gen_stereo_sine(ch0_buf, FRAMES, sr, 500.0, 0.5, 500.0, 0.5);
    gen_stereo_sine(ch1_buf, FRAMES, sr, 1000.0, 0.4, 1000.0, 0.4);

    kira_mixer_t mixer;
    assert(kira_mixer_init(&mixer, sr) == 0);
    assert(kira_mixer_set_pan_law(&mixer, KIRA_MIXER_PAN_CONSTANT_POWER) == 0);

    int c0 = kira_mixer_add_channel(&mixer, "left_only", 1.0f, -1.0f);
    int c1 = kira_mixer_add_channel(&mixer, "right_muted", 1.0f, 1.0f);
    assert(kira_mixer_set_channel_buffer(&mixer, c0, ch0_buf, FRAMES) == 0);
    assert(kira_mixer_set_channel_buffer(&mixer, c1, ch1_buf, FRAMES) == 0);
    assert(kira_mixer_set_mute(&mixer, c1, true) == 0);

    kira_mixer_meter_t meter;
    assert(kira_mixer_mix_f32(&mixer, out_f32, FRAMES, &meter) == 0);

    /* Hard-left ch0 + muted ch1 => right channel must be exact silence */
    for (size_t f = 0; f < FRAMES; ++f) {
        assert(fabsf(out_f32[f * 2U] - ch0_buf[f * 2U]) < 1e-6f);
        assert(fabsf(out_f32[f * 2U + 1U]) < 1e-7f);
    }
    assert(meter.peak_l > 0.49f);
    assert(meter.peak_r == 0.0f);
    assert(meter.rms_r_dbfs <= KIRA_MIXER_DBFS_FLOOR + 0.01f);

    /* Now unmute ch1 (hard right) and pan ch0 to hard right -> left silent */
    assert(kira_mixer_set_mute(&mixer, c1, false) == 0);
    assert(kira_mixer_set_pan(&mixer, c0, 1.0f) == 0);
    assert(kira_mixer_set_gain(&mixer, c0, 0.5f) == 0);
    assert(kira_mixer_mix_f32(&mixer, out_f32, FRAMES, &meter) == 0);

    for (size_t f = 0; f < FRAMES; ++f) {
        assert(fabsf(out_f32[f * 2U]) < 1e-7f);
        float exp_r = 0.5f * ch0_buf[f * 2U + 1U] + ch1_buf[f * 2U + 1U];
        assert(fabsf(out_f32[f * 2U + 1U] - exp_r) < 1e-5f);
    }
    assert(meter.peak_l == 0.0f);
    assert(meter.peak_r > 0.5f);
}

static void test_soft_clip_limiter_bounds(void) {
    enum { FRAMES = 1024 };
    const uint32_t sr = 48000U;
    float hot_buf[FRAMES * 2];
    float out_f32[FRAMES * 2];
    int16_t out_i16[FRAMES * 2];

    /* 8 channels each with amplitude 0.9 -> raw sum peaks at 7.2 */
    gen_stereo_sine(hot_buf, FRAMES, sr, 300.0, 0.9, 600.0, 0.9);

    kira_mixer_t mixer;
    assert(kira_mixer_init(&mixer, sr) == 0);
    assert(kira_mixer_set_pan_law(&mixer, KIRA_MIXER_PAN_LINEAR) == 0);
    assert(kira_mixer_set_limiter(&mixer, KIRA_MIXER_LIMITER_SOFT_KNEE, 0.85f) == 0);
    assert(kira_mixer_set_master_gain(&mixer, 1.2f) == 0);

    for (int i = 0; i < 8; ++i) {
        int id = kira_mixer_add_channel(&mixer, "hot", 1.0f, 0.0f);
        assert(id == i);
        assert(kira_mixer_set_channel_buffer(&mixer, id, hot_buf, FRAMES) == 0);
    }

    kira_mixer_meter_t meter_f32;
    assert(kira_mixer_mix_f32(&mixer, out_f32, FRAMES, &meter_f32) == 0);
    assert(meter_f32.clipped_samples > 0U);
    assert(meter_f32.peak_l <= 1.0f && meter_f32.peak_l > 0.95f);
    assert(meter_f32.peak_r <= 1.0f && meter_f32.peak_r > 0.95f);

    for (size_t i = 0; i < FRAMES * 2U; ++i) {
        assert(!isnan(out_f32[i]) && !isinf(out_f32[i]));
        assert(out_f32[i] >= -1.0f && out_f32[i] <= 1.0f);
    }

    kira_mixer_meter_t meter_i16;
    assert(kira_mixer_mix_i16(&mixer, out_i16, FRAMES, &meter_i16) == 0);
    assert(meter_i16.clipped_samples == meter_f32.clipped_samples);

    int32_t min_s = 32767;
    int32_t max_s = -32768;
    for (size_t i = 0; i < FRAMES * 2U; ++i) {
        assert(out_i16[i] >= -32768 && out_i16[i] <= 32767);
        if (out_i16[i] < min_s) {
            min_s = out_i16[i];
        }
        if (out_i16[i] > max_s) {
            max_s = out_i16[i];
        }
    }
    assert(max_s > 31000 && min_s < -31000);
}

static void test_rms_metering_accuracy(void) {
    /* Exact integer number of cycles (10 cycles of 480 Hz at 48 kHz = 1000 frames) */
    enum { FRAMES = 1000 };
    const uint32_t sr = 48000U;
    float sine_buf[FRAMES * 2];
    float out_f32[FRAMES * 2];

    const double amp_l = 0.5;
    const double amp_r = 0.25;
    gen_stereo_sine(sine_buf, FRAMES, sr, 480.0, amp_l, 480.0, amp_r);

    kira_mixer_t mixer;
    assert(kira_mixer_init(&mixer, sr) == 0);
    assert(kira_mixer_set_pan_law(&mixer, KIRA_MIXER_PAN_LINEAR) == 0);

    int c0 = kira_mixer_add_channel(&mixer, "cal", 1.0f, 0.0f);
    assert(kira_mixer_set_channel_buffer(&mixer, c0, sine_buf, FRAMES) == 0);

    kira_mixer_meter_t meter;
    assert(kira_mixer_mix_f32(&mixer, out_f32, FRAMES, &meter) == 0);

    float expected_rms_l      = (float)(amp_l / sqrt(2.0));
    float expected_rms_r      = (float)(amp_r / sqrt(2.0));
    float expected_rms_l_dbfs = 20.0f * log10f(expected_rms_l);
    float expected_rms_r_dbfs = 20.0f * log10f(expected_rms_r);

    assert(fabsf(meter.rms_l - expected_rms_l) < 1e-4f);
    assert(fabsf(meter.rms_r - expected_rms_r) < 1e-4f);
    assert(fabsf(meter.rms_l_dbfs - expected_rms_l_dbfs) < 0.02f);
    assert(fabsf(meter.rms_r_dbfs - expected_rms_r_dbfs) < 0.02f);
    assert(fabsf(meter.peak_l - (float)amp_l) < 1e-3f);
    assert(fabsf(meter.peak_r - (float)amp_r) < 1e-3f);
    assert(fabsf((meter.rms_l_dbfs - meter.rms_r_dbfs) - 6.0206f) < 0.02f);
}

static void test_linear_resampler_441_48(void) {
    /* 100 ms of 440 Hz (L) / 880 Hz (R) at 44100 Hz = 4410 frames -> 4800 frames at 48000 Hz */
    enum { IN_FRAMES_441 = 4410, OUT_FRAMES_48 = 4800 };
    static float in_441[IN_FRAMES_441 * 2];
    static float out_48[OUT_FRAMES_48 * 2];
    static float back_441[IN_FRAMES_441 * 2];

    gen_stereo_sine(in_441, IN_FRAMES_441, 44100U, 440.0, 0.7, 880.0, 0.5);

    size_t written = 0U;
    assert(kira_mixer_resample_calc_out_frames(IN_FRAMES_441, 44100U, 48000U) == OUT_FRAMES_48);
    assert(kira_mixer_resample_linear(in_441, IN_FRAMES_441, 44100U,
                                      out_48, OUT_FRAMES_48, 48000U,
                                      &written) == 0);
    assert(written == OUT_FRAMES_48);

    /* Verify continuity and waveform fidelity against analytical 48 kHz sine */
    float max_err_l = 0.0f;
    float max_step_l = 0.0f;
    for (size_t i = 0; i < OUT_FRAMES_48; ++i) {
        double t = (double)i / 48000.0;
        float ref_l = (float)(0.7 * sin(2.0 * TEST_PI * 440.0 * t));
        float err_l = fabsf(out_48[i * 2U] - ref_l);
        if (err_l > max_err_l) {
            max_err_l = err_l;
        }
        if (i > 0U) {
            float step = fabsf(out_48[i * 2U] - out_48[(i - 1U) * 2U]);
            if (step > max_step_l) {
                max_step_l = step;
            }
        }
    }
    /* Theoretical max sample-to-sample step for 0.7 * sin(2*pi*440*t) at 48kHz is ~0.0403 */
    assert(max_err_l < 0.01f);
    assert(max_step_l < 0.045f);

    /* Downsample 48 kHz -> 44.1 kHz and verify frame count & continuity */
    size_t written_back = 0U;
    assert(kira_mixer_resample_calc_out_frames(OUT_FRAMES_48, 48000U, 44100U) == IN_FRAMES_441);
    assert(kira_mixer_resample_linear(out_48, OUT_FRAMES_48, 48000U,
                                      back_441, IN_FRAMES_441, 44100U,
                                      &written_back) == 0);
    assert(written_back == IN_FRAMES_441);

    float max_rt_err = 0.0f;
    for (size_t i = 0; i < IN_FRAMES_441 - 1U; ++i) {
        float err = fabsf(back_441[i * 2U] - in_441[i * 2U]);
        if (err > max_rt_err) {
            max_rt_err = err;
        }
    }
    assert(max_rt_err < 0.015f);
}

int main(void) {
    test_channel_lifecycle_and_capacity();
    test_multichannel_sine_mixing();
    test_mute_and_pan_isolation();
    test_soft_clip_limiter_bounds();
    test_rms_metering_accuracy();
    test_linear_resampler_441_48();

    printf("PASS: test_mixer (16-ch lifecycle, sine mix, mute/pan isolation, soft-clip f32/i16 bounds, RMS dBFS meter, 44.1kHz<->48kHz resampler)\n");
    return 0;
}
